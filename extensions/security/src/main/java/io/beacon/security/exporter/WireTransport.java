/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.concurrent.TimeUnit.MILLISECONDS;

import com.google.protobuf.Message;
import io.beacon.security.core.Identity;
import io.beacon.security.proto.v1.ExportFindingsRequest;
import io.beacon.security.proto.v1.ExportFindingsResponse;
import io.beacon.security.proto.v1.PartialSuccess;
import io.beacon.security.proto.v1.PublishSbomRequest;
import io.beacon.security.proto.v1.PublishSbomResponse;
import io.beacon.security.proto.v1.SecurityExportServiceGrpc;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.stub.MetadataUtils;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.GZIPOutputStream;
import okhttp3.Call;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okhttp3.tls.HandshakeCertificates;
import okhttp3.tls.HeldCertificate;

/** A cancellable request, including connection setup and complete response consumption. */
final class WireTransport implements AutoCloseable {
  private static final MediaType PROTOBUF = MediaType.get("application/x-protobuf");
  private static final String USER_AGENT = "beacon-java/" + Identity.VERSION;
  private final ExportSettings settings;
  private final OkHttpClient http;
  private final ManagedChannel channel;
  private final SecurityExportServiceGrpc.SecurityExportServiceBlockingStub grpc;
  private final AtomicReference<Call> active = new AtomicReference<>();
  private volatile boolean closed;

  WireTransport(ExportSettings settings) throws IOException {
    this(settings, new OkHttpClient.Builder());
  }

  WireTransport(ExportSettings settings, OkHttpClient.Builder httpBuilder) throws IOException {
    this.settings = settings;
    // Redirects could forward credentials or silently change the protobuf route.
    httpBuilder.followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false);
    if (!settings.caFile.isEmpty() || !settings.certFile.isEmpty()) {
      HandshakeCertificates.Builder certificates = new HandshakeCertificates.Builder();
      if (settings.caFile.isEmpty()) {
        certificates.addPlatformTrustedCertificates();
      } else {
        try (InputStream input = Files.newInputStream(new File(settings.caFile).toPath())) {
          for (Certificate certificate :
              CertificateFactory.getInstance("X.509").generateCertificates(input)) {
            certificates.addTrustedCertificate((X509Certificate) certificate);
          }
        } catch (CertificateException error) {
          throw new IOException("invalid_security_tls_configuration", error);
        }
      }
      if (!settings.certFile.isEmpty()) {
        String key = new String(Files.readAllBytes(new File(settings.keyFile).toPath()), UTF_8);
        try (InputStream input = Files.newInputStream(new File(settings.certFile).toPath())) {
          List<Certificate> chain =
              new ArrayList<>(CertificateFactory.getInstance("X.509").generateCertificates(input));
          if (chain.isEmpty()) {
            throw new IOException("invalid_security_tls_configuration");
          }
          String leaf =
              "-----BEGIN CERTIFICATE-----\n"
                  + Base64.getMimeEncoder(64, new byte[] {'\n'})
                      .encodeToString(chain.remove(0).getEncoded())
                  + "\n-----END CERTIFICATE-----\n";
          certificates.heldCertificate(
              HeldCertificate.decode(leaf + key), chain.toArray(new X509Certificate[0]));
        } catch (CertificateException error) {
          throw new IOException("invalid_security_tls_configuration", error);
        }
      }
      HandshakeCertificates tls = certificates.build();
      httpBuilder.sslSocketFactory(tls.sslSocketFactory(), tls.trustManager());
    }
    http = httpBuilder.build();
    if (settings.mode.equals("grpc")) {
      int port =
          settings.endpoint.getPort() < 0
              ? (settings.endpoint.getScheme().equals("https") ? 443 : 80)
              : settings.endpoint.getPort();
      NettyChannelBuilder builder =
          NettyChannelBuilder.forAddress(settings.endpoint.getHost(), port)
              .userAgent(USER_AGENT)
              .disableRetry()
              .maxInboundMessageSize(1048576);
      if (settings.endpoint.getScheme().equals("https")) {
        SslContextBuilder tls = GrpcSslContexts.forClient();
        if (!settings.caFile.isEmpty()) {
          tls.trustManager(new File(settings.caFile));
        }
        if (!settings.certFile.isEmpty()) {
          tls.keyManager(new File(settings.certFile), new File(settings.keyFile));
        }
        builder.sslContext(tls.build());
      } else {
        builder.usePlaintext();
      }
      channel = builder.build();
      Metadata metadata = new Metadata();
      settings.headers.forEach(
          (key, value) ->
              metadata.put(Metadata.Key.of(key, Metadata.ASCII_STRING_MARSHALLER), value));
      SecurityExportServiceGrpc.SecurityExportServiceBlockingStub stub =
          SecurityExportServiceGrpc.newBlockingStub(channel)
              .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata));
      grpc = settings.gzip ? stub.withCompression("gzip") : stub;
    } else {
      channel = null;
      grpc = null;
    }
  }

  Result send(Message request, long deadline) throws IOException {
    long attemptDeadline =
        Math.min(deadline, System.nanoTime() + MILLISECONDS.toNanos(settings.timeoutMillis));
    long remaining = attemptDeadline - System.nanoTime();
    if (closed || remaining <= 0) {
      return Result.failure(false, false, 0);
    }
    if (grpc != null) {
      try {
        SecurityExportServiceGrpc.SecurityExportServiceBlockingStub stub =
            grpc.withDeadlineAfter(Duration.ofNanos(remaining));
        PartialSuccess partial =
            request instanceof ExportFindingsRequest
                ? stub.exportFindings((ExportFindingsRequest) request).getPartialSuccess()
                : stub.publishSbom((PublishSbomRequest) request).getPartialSuccess();
        return Result.success(partial, 0);
      } catch (StatusRuntimeException error) {
        Status.Code code = error.getStatus().getCode();
        return Result.failure(
            code == Status.Code.UNAVAILABLE
                || code == Status.Code.RESOURCE_EXHAUSTED
                || code == Status.Code.DEADLINE_EXCEEDED,
            code == Status.Code.RESOURCE_EXHAUSTED && isMessageSizeLimit(error),
            0);
      }
    }
    byte[] bytes = request.toByteArray();
    if (settings.gzip) {
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
        gzip.write(bytes);
      }
      bytes = output.toByteArray();
    }
    Request.Builder builder =
        new Request.Builder()
            .url(settings.endpoint.toString())
            .header("User-Agent", USER_AGENT)
            .header("Accept", PROTOBUF.toString())
            .post(RequestBody.create(bytes, PROTOBUF));
    for (Map.Entry<String, String> header : settings.headers.entrySet()) {
      builder.header(header.getKey(), header.getValue());
    }
    if (settings.gzip) {
      builder.header("Content-Encoding", "gzip");
    }
    Call call = http.newCall(builder.build());
    call.timeout().deadlineNanoTime(attemptDeadline);
    active.set(call);
    if (closed || System.nanoTime() >= attemptDeadline) {
      call.cancel();
    }
    try (Response response = call.execute()) {
      long hint = retryAfter(response.header("Retry-After"));
      if (response.code() < 200 || response.code() >= 300) {
        return Result.failure(
            response.code() == 429 || response.code() == 503 || response.code() == 413,
            response.code() == 413,
            hint);
      }
      String type = response.header("Content-Type", "").split(";", 2)[0].trim();
      if (!type.equalsIgnoreCase("application/x-protobuf")) {
        return Result.failure(false, false, 0);
      }
      byte[] body = readBounded(response.body());
      return Result.success(
          settings.sbom
              ? PublishSbomResponse.parseFrom(body).getPartialSuccess()
              : ExportFindingsResponse.parseFrom(body).getPartialSuccess(),
          hint);
    } finally {
      active.compareAndSet(call, null);
    }
  }

  private static boolean isMessageSizeLimit(StatusRuntimeException error) {
    // RESOURCE_EXHAUSTED also means quota/rate limiting. Only the pinned gRPC
    // deframer's explicit size error identifies a batch that should be split;
    // unknown reasons retain bounded backoff retries, including single events.
    String description = error.getStatus().getDescription();
    return description != null
        && description.matches("gRPC message exceeds maximum size [0-9]+: [0-9]+");
  }

  private static byte[] readBounded(ResponseBody body) throws IOException {
    if (body == null) {
      return new byte[0];
    }
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    InputStream input = body.byteStream();
    byte[] buffer = new byte[4096];
    int count;
    while ((count = input.read(buffer)) != -1) {
      if (output.size() + count > 1048576) {
        throw new IOException("security_response_too_large");
      }
      output.write(buffer, 0, count);
    }
    return output.toByteArray();
  }

  private static long retryAfter(String value) {
    if (value == null) {
      return 0;
    }
    try {
      return Math.max(0, Math.multiplyExact(Long.parseLong(value.trim()), 1000));
    } catch (NumberFormatException | ArithmeticException error) {
      try {
        return Math.max(
            0,
            ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME)
                    .toInstant()
                    .toEpochMilli()
                - System.currentTimeMillis());
      } catch (DateTimeParseException ignored) {
        return 0;
      }
    }
  }

  @Override
  public void close() {
    closed = true;
    Call call = active.get();
    if (call != null) {
      call.cancel();
    }
    if (channel != null) {
      channel.shutdownNow();
    }
    http.dispatcher().cancelAll();
    http.dispatcher().executorService().shutdown();
    http.connectionPool().evictAll();
  }

  static final class Result {
    final PartialSuccess partial;
    final boolean retryable;
    final boolean tooLarge;
    final long retryAfterMillis;

    private Result(PartialSuccess partial, boolean retryable, boolean tooLarge, long hint) {
      this.partial = partial;
      this.retryable = retryable;
      this.tooLarge = tooLarge;
      this.retryAfterMillis = hint;
    }

    static Result success(PartialSuccess partial, long hint) {
      return new Result(partial, false, false, hint);
    }

    static Result failure(boolean retryable, boolean tooLarge, long hint) {
      return new Result(null, retryable, tooLarge, hint);
    }
  }
}
