/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.util.Arrays.asList;
import static java.util.Collections.singletonList;
import static java.util.concurrent.TimeUnit.MILLISECONDS;

import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import io.beacon.security.core.Identity;
import io.beacon.security.proto.v1.ExportFindingsRequest;
import io.beacon.security.proto.v1.ExportFindingsResponse;
import io.beacon.security.proto.v1.PartialSuccess;
import io.beacon.security.proto.v1.PublishSbomResponse;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;
import okhttp3.Call;
import okhttp3.Headers;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okio.BufferedSink;

/** Security unary calls over the pinned Agent's existing OkHttp engine. */
final class WireTransport implements AutoCloseable {
  private static final int MAX_RESPONSE_BYTES = 1048576;
  private static final Pattern GRPC_STATUS = Pattern.compile("(?:[0-9]|1[0-6])");
  private static final Pattern GRPC_SIZE_LIMIT =
      Pattern.compile("gRPC message exceeds maximum size [0-9]+: [0-9]+");
  private static final MediaType PROTOBUF = MediaType.get("application/x-protobuf");
  private static final MediaType GRPC = MediaType.get("application/grpc");
  private static final String USER_AGENT = "beacon-java/" + Identity.VERSION;
  private static final String SERVICE = "/beacon.security.v1.SecurityExportService/";
  private final ExportSettings settings;
  private final OkHttpClient http;
  private final boolean grpc;
  private final AtomicReference<Call> active = new AtomicReference<>();
  private volatile boolean closed;

  WireTransport(ExportSettings settings) throws IOException {
    this(settings, new OkHttpClient.Builder());
  }

  WireTransport(ExportSettings settings, OkHttpClient.Builder httpBuilder) throws IOException {
    this.settings = settings;
    grpc = settings.mode.equals("grpc");
    // Own client/pool, shared engine classes. Closing Security must not close SDK exporters.
    // The absolute Call deadline owns connect, TLS, write and complete-body timeout.
    // Independent OkHttp defaults would otherwise shorten configured timeouts above 10 seconds.
    httpBuilder
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .connectTimeout(Duration.ZERO)
        .readTimeout(Duration.ZERO)
        .writeTimeout(Duration.ZERO);
    if (grpc) {
      httpBuilder.protocols(
          settings.endpoint.getScheme().equals("http")
              ? singletonList(Protocol.H2_PRIOR_KNOWLEDGE)
              : asList(Protocol.HTTP_2, Protocol.HTTP_1_1));
    }
    if (!settings.caFile.isEmpty() || !settings.certFile.isEmpty()) {
      TlsMaterial tls = new TlsMaterial(settings);
      httpBuilder.sslSocketFactory(tls.context.getSocketFactory(), tls.trust);
    }
    http = httpBuilder.build();
  }

  Result send(Message request, long deadline) throws IOException {
    long attemptDeadline =
        Math.min(deadline, System.nanoTime() + MILLISECONDS.toNanos(settings.timeoutMillis));
    if (closed || System.nanoTime() >= attemptDeadline) {
      return Result.failure(false, false, 0);
    }
    byte[] bytes = request.toByteArray();
    if (settings.gzip) {
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
        gzip.write(bytes);
      }
      bytes = output.toByteArray();
    }
    URI endpoint = settings.endpoint;
    if (grpc) {
      endpoint =
          endpoint.resolve(
              SERVICE
                  + (request instanceof ExportFindingsRequest ? "ExportFindings" : "PublishSbom"));
      ByteArrayOutputStream framed = new ByteArrayOutputStream(bytes.length + 5);
      DataOutputStream output = new DataOutputStream(framed);
      output.writeByte(settings.gzip ? 1 : 0);
      output.writeInt(bytes.length);
      output.write(bytes);
      bytes = framed.toByteArray();
    }
    Request.Builder builder =
        new Request.Builder()
            .url(endpoint.toString())
            .header("User-Agent", USER_AGENT)
            .post(oneShotBody(bytes, grpc ? GRPC : PROTOBUF));
    for (Map.Entry<String, String> header : settings.headers.entrySet()) {
      builder.header(header.getKey(), header.getValue());
    }
    if (grpc) {
      builder.header("te", "trailers").header("grpc-accept-encoding", "identity,gzip");
      builder.header("grpc-timeout", grpcTimeout(Math.max(1, attemptDeadline - System.nanoTime())));
      if (settings.gzip) {
        builder.header("grpc-encoding", "gzip");
      }
    } else {
      builder.header("Accept", PROTOBUF.toString());
      if (settings.gzip) {
        builder.header("Content-Encoding", "gzip");
      }
    }
    Call call = http.newCall(builder.build());
    call.timeout().deadlineNanoTime(attemptDeadline);
    active.set(call);
    if (closed || System.nanoTime() >= attemptDeadline) {
      call.cancel();
    }
    try (Response response = call.execute()) {
      return grpc ? grpcResponse(response) : httpResponse(response);
    } finally {
      active.compareAndSet(call, null);
    }
  }

  private static RequestBody oneShotBody(byte[] bytes, MediaType contentType) {
    return new RequestBody() {
      @Override
      public MediaType contentType() {
        return contentType;
      }

      @Override
      public long contentLength() {
        return bytes.length;
      }

      @Override
      public boolean isOneShot() {
        // Only RemoteExporter may retry, count attempts and apply backoff (including HTTP 503).
        return true;
      }

      @Override
      public void writeTo(BufferedSink sink) throws IOException {
        sink.write(bytes);
      }
    };
  }

  private Result httpResponse(Response response) throws IOException {
    long hint = retryAfter(response.header("Retry-After"));
    if (response.code() != 200) {
      return Result.failure(
          response.code() == 429 || response.code() == 503 || response.code() == 413,
          response.code() == 413,
          hint);
    }
    if (!contentType(response).equals("application/x-protobuf")) {
      throw invalidResponse();
    }
    return accepted(readBounded(response.body(), MAX_RESPONSE_BYTES), hint);
  }

  private Result grpcResponse(Response response) throws IOException {
    if (response.code() != 200) {
      return Result.failure(
          response.code() == 429
              || response.code() == 502
              || response.code() == 503
              || response.code() == 504,
          false,
          retryAfter(response.header("Retry-After")));
    }
    if ((response.protocol() != Protocol.HTTP_2
            && response.protocol() != Protocol.H2_PRIOR_KNOWLEDGE)
        || !(contentType(response).equals("application/grpc")
            || contentType(response).equals("application/grpc+proto"))) {
      throw invalidResponse();
    }
    // Consume completely before consulting trailers. Unlike the generic SDK Sender SPI,
    // this retains framing, response headers, and truncation errors needed by Security.
    byte[] frame = readBounded(response.body(), MAX_RESPONSE_BYTES + 5);
    Headers trailers = response.trailers();
    String status = trailers.get("grpc-status");
    String description = trailers.get("grpc-message");
    if (status == null) {
      status = response.header("grpc-status");
      description = response.header("grpc-message");
    }
    if (status == null || !GRPC_STATUS.matcher(status).matches()) {
      throw invalidResponse();
    }
    int code = Integer.parseInt(status);
    if (code != 0) {
      return Result.failure(
          code == 8 || code == 14 || code == 4, code == 8 && messageSizeLimit(description), 0);
    }
    if (frame.length < 5) {
      throw invalidResponse();
    }
    long length = ByteBuffer.wrap(frame, 1, 4).getInt() & 0xffffffffL;
    if (length != frame.length - 5L || (frame[0] != 0 && frame[0] != 1)) {
      throw invalidResponse();
    }
    try {
      InputStream input = new ByteArrayInputStream(frame, 5, frame.length - 5);
      if (frame[0] == 1) {
        if (!"gzip".equals(response.header("grpc-encoding"))) {
          throw invalidResponse();
        }
        input = new GZIPInputStream(input);
      }
      try (InputStream payload = input) {
        return accepted(readBounded(payload, MAX_RESPONSE_BYTES), 0);
      }
    } catch (IOException e) {
      // The complete network body is already in memory: a gzip/parse failure is permanent.
      throw new InvalidProtocolBufferException(e);
    }
  }

  private Result accepted(byte[] bytes, long hint) throws InvalidProtocolBufferException {
    return Result.success(
        settings.sbom
            ? PublishSbomResponse.parseFrom(bytes).getPartialSuccess()
            : ExportFindingsResponse.parseFrom(bytes).getPartialSuccess(),
        hint);
  }

  private static String contentType(Response response) {
    return response.header("Content-Type", "").split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
  }

  private static boolean messageSizeLimit(String description) throws IOException {
    if (description == null) {
      return false;
    }
    try {
      return GRPC_SIZE_LIMIT
          .matcher(URLDecoder.decode(description.replace("+", "%2B"), "UTF-8"))
          .matches();
    } catch (IllegalArgumentException ignored) {
      return false;
    }
  }

  private static String grpcTimeout(long nanos) {
    long[] units = {1, 1000, 1000000, 1000000000};
    String[] suffixes = {"n", "u", "m", "S"};
    for (int index = 0; index < units.length; index++) {
      long value = nanos / units[index] + (nanos % units[index] == 0 ? 0 : 1);
      if (value < 100000000) {
        return value + suffixes[index];
      }
    }
    throw new IllegalArgumentException("invalid_security_timeout");
  }

  private static InvalidProtocolBufferException invalidResponse() {
    return new InvalidProtocolBufferException("invalid_security_response");
  }

  private static byte[] readBounded(ResponseBody body, int limit) throws IOException {
    return body == null ? new byte[0] : readBounded(body.byteStream(), limit);
  }

  private static byte[] readBounded(InputStream input, int limit) throws IOException {
    ByteArrayOutputStream output = new ByteArrayOutputStream();
    byte[] buffer = new byte[4096];
    int count;
    while ((count = input.read(buffer)) != -1) {
      if (output.size() + count > limit) {
        throw invalidResponse();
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
    } catch (NumberFormatException | ArithmeticException ignored) {
      try {
        return Math.max(
            0,
            ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME)
                    .toInstant()
                    .toEpochMilli()
                - System.currentTimeMillis());
      } catch (DateTimeParseException ignore) {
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
