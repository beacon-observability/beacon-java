/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static io.beacon.security.core.Values.map;
import static io.opentelemetry.api.common.AttributeKey.stringArrayKey;
import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;
import static java.util.Collections.emptyMap;
import static java.util.Collections.singletonList;
import static java.util.concurrent.TimeUnit.MILLISECONDS;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.protobuf.Message;
import io.beacon.security.core.Identity;
import io.beacon.security.proto.v1.ArrayValue;
import io.beacon.security.proto.v1.AttributeValue;
import io.beacon.security.proto.v1.ExportContext;
import io.beacon.security.proto.v1.ExportFindingsRequest;
import io.beacon.security.proto.v1.ExportFindingsResponse;
import io.beacon.security.proto.v1.KeyValue;
import io.beacon.security.proto.v1.PartialSuccess;
import io.beacon.security.proto.v1.PublishSbomRequest;
import io.beacon.security.proto.v1.PublishSbomResponse;
import io.beacon.security.proto.v1.RejectedEvent;
import io.beacon.security.proto.v1.SecurityExportServiceGrpc;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.logs.LoggerProvider;
import io.opentelemetry.api.trace.TracerProvider;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.propagation.ContextPropagators;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.zip.GZIPInputStream;
import okhttp3.Dns;
import okhttp3.Headers;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;
import okhttp3.tls.HandshakeCertificates;
import okhttp3.tls.HeldCertificate;
import okio.Buffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class WireTransportTest {
  private Properties original;
  @TempDir Path directory;

  @BeforeEach
  void configure() {
    original = (Properties) System.getProperties().clone();
    System.setProperty("otel.logs.exporter", "none");
    System.setProperty("beacon.security.exporter.compression", "none");
    System.setProperty("beacon.security.exporter.batch.flush_interval_ms", "20");
    System.setProperty("beacon.security.exporter.retry.initial_backoff_ms", "10");
    System.setProperty("beacon.security.exporter.retry.max_backoff_ms", "20");
    System.setProperty("beacon.security.exporter.timeout_ms", "1000");
    System.setProperty("beacon.security.local-output.enabled", "false");
    GlobalOpenTelemetry.resetForTest();
  }

  @AfterEach
  void restore() {
    List<String> keys = new ArrayList<>(System.getProperties().stringPropertyNames());
    for (String key : keys) {
      if (key.startsWith("beacon.security.") || key.equals("otel.logs.exporter")) {
        if (original.containsKey(key)) {
          System.setProperty(key, original.getProperty(key));
        } else {
          System.clearProperty(key);
        }
      }
    }
    GlobalOpenTelemetry.resetForTest();
  }

  @ParameterizedTest
  @CsvSource({
    "http, none, plain",
    "http, gzip, plain",
    "http, gzip, ec",
    "http, none, rsa",
    "http, gzip, server",
    "grpc, none, plain",
    "grpc, gzip, plain",
    "grpc, gzip, ec",
    "grpc, none, rsa",
    "grpc, gzip, server"
  })
  void usesRealSignalRoutesAndMessagesWithLogsDisabled(
      String mode, String compression, String tlsMode) throws Exception {
    boolean tls = !tlsMode.equals("plain");
    boolean mutual = tls && !tlsMode.equals("server");
    System.setProperty("beacon.security.exporter.mode", mode);
    System.setProperty("beacon.security.exporter.timeout_ms", "5000");
    System.setProperty("beacon.security.exporter.compression", compression);
    System.setProperty(
        "beacon.security.exporter.headers", "Authorization=Bearer%20fixture+a%2Cb=1");
    AtomicInteger logsAccess = new AtomicInteger();
    OpenTelemetry otel =
        new OpenTelemetry() {
          @Override
          public TracerProvider getTracerProvider() {
            return TracerProvider.noop();
          }

          @Override
          public ContextPropagators getPropagators() {
            return ContextPropagators.noop();
          }

          @Override
          public LoggerProvider getLogsBridge() {
            logsAccess.incrementAndGet();
            throw new AssertionError("Security accessed OTel Logs");
          }
        };
    GlobalOpenTelemetry.set(otel);
    List<Message> received = new CopyOnWriteArrayList<>();
    List<String> authentication = new CopyOnWriteArrayList<>();
    List<String> userAgents = new CopyOnWriteArrayList<>();
    HeldCertificate ca =
        new HeldCertificate.Builder().certificateAuthority(1).commonName("fixture CA").build();
    HeldCertificate serverCertificate =
        new HeldCertificate.Builder()
            .commonName("localhost")
            .addSubjectAlternativeName("localhost")
            .signedBy(ca)
            .build();
    HeldCertificate.Builder clientBuilder =
        new HeldCertificate.Builder().commonName("producer").signedBy(ca);
    if (tlsMode.equals("rsa")) {
      clientBuilder.rsa2048();
    }
    HeldCertificate clientCertificate = clientBuilder.build();
    Path caFile = directory.resolve("ca.pem");
    Path certFile = directory.resolve("client.pem");
    Path keyFile = directory.resolve("client-key.pem");
    Files.write(caFile, ca.certificatePem().getBytes(UTF_8));
    Files.write(
        certFile, (clientCertificate.certificatePem() + ca.certificatePem()).getBytes(UTF_8));
    Files.write(keyFile, clientCertificate.privateKeyPkcs8Pem().getBytes(UTF_8));
    if (tls) {
      System.setProperty("beacon.security.exporter.tls.ca_file", caFile.toString());
      if (mutual) {
        System.setProperty("beacon.security.exporter.tls.cert_file", certFile.toString());
        System.setProperty("beacon.security.exporter.tls.key_file", keyFile.toString());
      }
    }
    MockWebServer http = new MockWebServer();
    Server grpc = null;
    try {
      if (mode.equals("http")) {
        if (tls) {
          HandshakeCertificates certificates =
              new HandshakeCertificates.Builder()
                  .heldCertificate(serverCertificate, ca.certificate())
                  .addTrustedCertificate(ca.certificate())
                  .build();
          http.useHttps(certificates.sslSocketFactory(), false);
          if (mutual) {
            http.requireClientAuth();
          }
        }
        http.setDispatcher(
            new Dispatcher() {
              @Override
              public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
                try {
                  byte[] bytes = body(request);
                  if (request.getPath().equals("/v1/security/findings")) {
                    ExportFindingsRequest value = ExportFindingsRequest.parseFrom(bytes);
                    value.getFindingsList().forEach(WireMapper::validate);
                    received.add(value);
                  } else {
                    assertThat(request.getPath()).isEqualTo("/v1/security/sbom/snapshots");
                    PublishSbomRequest value = PublishSbomRequest.parseFrom(bytes);
                    WireMapper.validate(value.getSnapshot());
                    received.add(value);
                  }
                  assertThat(request.getHeader("Content-Type")).isEqualTo("application/x-protobuf");
                  assertThat(request.getHeader("Accept")).isEqualTo("application/x-protobuf");
                  assertThat(request.getHeader("Content-Encoding"))
                      .isEqualTo(compression.equals("gzip") ? "gzip" : null);
                  authentication.add(request.getHeader("Authorization"));
                  userAgents.add(request.getHeader("User-Agent"));
                  return accepted();
                } catch (IOException error) {
                  throw new AssertionError(error);
                }
              }
            });
        http.start();
        System.setProperty("beacon.security.exporter.endpoint", http.url("/").toString());
      } else {
        NettyServerBuilder builder = NettyServerBuilder.forPort(0);
        if (tls) {
          Path serverCert = directory.resolve("server.pem");
          Path serverKey = directory.resolve("server-key.pem");
          Files.write(
              serverCert,
              (serverCertificate.certificatePem() + ca.certificatePem()).getBytes(UTF_8));
          Files.write(serverKey, serverCertificate.privateKeyPkcs8Pem().getBytes(UTF_8));
          builder.sslContext(
              GrpcSslContexts.forServer(serverCert.toFile(), serverKey.toFile())
                  .trustManager(caFile.toFile())
                  .clientAuth(mutual ? ClientAuth.REQUIRE : ClientAuth.NONE)
                  .build());
        }
        SecurityExportServiceGrpc.SecurityExportServiceImplBase service =
            new SecurityExportServiceGrpc.SecurityExportServiceImplBase() {
              @Override
              public void exportFindings(
                  ExportFindingsRequest request, StreamObserver<ExportFindingsResponse> response) {
                assertThat(io.grpc.Context.current().getDeadline()).isNotNull();
                if (compression.equals("gzip")) {
                  ((ServerCallStreamObserver<ExportFindingsResponse>) response)
                      .setCompression("gzip");
                }
                request.getFindingsList().forEach(WireMapper::validate);
                received.add(request);
                response.onNext(ExportFindingsResponse.getDefaultInstance());
                response.onCompleted();
              }

              @Override
              public void publishSbom(
                  PublishSbomRequest request, StreamObserver<PublishSbomResponse> response) {
                WireMapper.validate(request.getSnapshot());
                received.add(request);
                response.onNext(PublishSbomResponse.getDefaultInstance());
                response.onCompleted();
              }
            };
        grpc =
            builder
                .addService(
                    ServerInterceptors.intercept(
                        service,
                        new ServerInterceptor() {
                          @Override
                          public <R, S> ServerCall.Listener<R> interceptCall(
                              ServerCall<R, S> call,
                              Metadata headers,
                              ServerCallHandler<R, S> next) {
                            authentication.add(
                                headers.get(
                                    Metadata.Key.of(
                                        "authorization", Metadata.ASCII_STRING_MARSHALLER)));
                            userAgents.add(
                                headers.get(
                                    Metadata.Key.of(
                                        "user-agent", Metadata.ASCII_STRING_MARSHALLER)));
                            return next.startCall(call, headers);
                          }
                        }))
                .build()
                .start();
        System.setProperty(
            "beacon.security.exporter.endpoint",
            (tls ? "https" : "http") + "://localhost:" + grpc.getPort());
      }
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        assertThat(exporter.emit(finding("native-id"), Context.root(), false)).isTrue();
        assertThat(
                exporter.emit(
                    map(
                        "event_name",
                        "beacon.security.sbom.inventory",
                        "dependencies",
                        emptyList()),
                    Context.root(),
                    false))
            .isTrue();
        await(() -> received.size() == 2);
      } finally {
        exporter.close();
      }
      assertThat(logsAccess.get()).isZero();
      assertThat(authentication).containsOnly("Bearer fixture+a,b=1").hasSize(2);
      assertThat(userAgents)
          .hasSize(2)
          .allSatisfy(value -> assertThat(value).startsWith("beacon-java/" + Identity.VERSION));
      assertThat(counter(exporter, "security.remote.accepted")).isEqualTo(1);
      assertThat(counter(exporter, "sbom.remote.accepted")).isEqualTo(1);
      assertThat(exporter.dropped()).isZero();
      ExportFindingsRequest finding =
          (ExportFindingsRequest)
              received.stream().filter(ExportFindingsRequest.class::isInstance).findFirst().get();
      assertThat(finding.getFindings(0).getEventId()).isEqualTo("native-id");
      assertThat(finding.getContext().getProducer().getLanguage()).isEqualTo("java");
    } finally {
      if (grpc != null) {
        grpc.shutdownNow().awaitTermination(5, SECONDS);
      }
      http.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {429, 503})
  void grpcHonorsGatewayRetryAfter(int status) throws Exception {
    try (MockWebServer server = new MockWebServer()) {
      server.setProtocols(singletonList(Protocol.H2_PRIOR_KNOWLEDGE));
      List<Long> times = new CopyOnWriteArrayList<>();
      server.setDispatcher(
          new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
              times.add(System.nanoTime());
              if (times.size() == 1) {
                return new MockResponse().setResponseCode(status).setHeader("Retry-After", "1");
              }
              return new MockResponse()
                  .setHeader("Content-Type", "application/grpc")
                  .setBody(new Buffer().writeByte(0).writeInt(0))
                  .setTrailers(new Headers.Builder().add("grpc-status", "0").build());
            }
          });
      server.start();
      System.setProperty("beacon.security.exporter.mode", "grpc");
      System.setProperty("beacon.security.exporter.endpoint", server.url("/").toString());
      try (EvidenceExporter exporter = new EvidenceExporter()) {
        exporter.emit(finding("gateway"), Context.root(), false);
        await(() -> counter(exporter, "security.remote.accepted") == 1);
        assertThat(times).hasSize(2);
        assertThat(times.get(1) - times.get(0)).isGreaterThanOrEqualTo(SECONDS.toNanos(1));
        assertThat(exporter.dropped()).isZero();
      }
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {1, 2})
  void retriesGrpcQuotaExhaustionWithBackoffWithoutSplittingOrDropping(int batchSize)
      throws Exception {
    List<ExportFindingsRequest> received = new CopyOnWriteArrayList<>();
    List<Long> times = new CopyOnWriteArrayList<>();
    Server server =
        NettyServerBuilder.forPort(0)
            .addService(
                new SecurityExportServiceGrpc.SecurityExportServiceImplBase() {
                  @Override
                  public void exportFindings(
                      ExportFindingsRequest request,
                      StreamObserver<ExportFindingsResponse> response) {
                    request.getFindingsList().forEach(WireMapper::validate);
                    received.add(request);
                    times.add(System.nanoTime());
                    if (received.size() == 1) {
                      response.onError(Status.RESOURCE_EXHAUSTED.asRuntimeException());
                    } else {
                      response.onNext(ExportFindingsResponse.getDefaultInstance());
                      response.onCompleted();
                    }
                  }
                })
            .build()
            .start();
    try {
      System.setProperty("beacon.security.exporter.mode", "grpc");
      System.setProperty(
          "beacon.security.exporter.endpoint", "http://localhost:" + server.getPort());
      System.setProperty("beacon.security.exporter.batch.flush_interval_ms", "100");
      System.setProperty("beacon.security.exporter.retry.initial_backoff_ms", "100");
      System.setProperty("beacon.security.exporter.retry.max_backoff_ms", "100");
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        for (int index = 0; index < batchSize; index++) {
          exporter.emit(finding("quota-" + index), Context.root(), false);
        }
        await(() -> counter(exporter, "security.remote.accepted") == batchSize);
      } finally {
        exporter.close();
      }
      assertThat(received).hasSize(2);
      assertThat(received.get(0).getFindingsCount()).isEqualTo(batchSize);
      assertThat(received.get(1)).isEqualTo(received.get(0));
      assertThat(times.get(1) - times.get(0)).isGreaterThanOrEqualTo(MILLISECONDS.toNanos(50));
      assertThat(exporter.dropped()).isZero();
    } finally {
      server.shutdownNow().awaitTermination(5, SECONDS);
    }
  }

  @Test
  void splitsGrpcBatchesWhenTheReceiverExplicitlyReportsItsMessageSizeLimit() throws Exception {
    int singleBytes =
        ExportFindingsRequest.newBuilder()
            .setContext(WireMapper.context())
            .addFindings(WireMapper.finding(finding("a")))
            .build()
            .getSerializedSize();
    List<ExportFindingsRequest> received = new CopyOnWriteArrayList<>();
    Server server =
        NettyServerBuilder.forPort(0)
            .maxInboundMessageSize(singleBytes)
            .addService(
                new SecurityExportServiceGrpc.SecurityExportServiceImplBase() {
                  @Override
                  public void exportFindings(
                      ExportFindingsRequest request,
                      StreamObserver<ExportFindingsResponse> response) {
                    request.getFindingsList().forEach(WireMapper::validate);
                    received.add(request);
                    response.onNext(ExportFindingsResponse.getDefaultInstance());
                    response.onCompleted();
                  }
                })
            .build()
            .start();
    try {
      System.setProperty("beacon.security.exporter.mode", "grpc");
      System.setProperty(
          "beacon.security.exporter.endpoint", "http://localhost:" + server.getPort());
      System.setProperty("beacon.security.exporter.batch.flush_interval_ms", "100");
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(finding("a"), Context.root(), false);
        exporter.emit(finding("b"), Context.root(), false);
        await(() -> counter(exporter, "security.remote.accepted") == 2);
      } finally {
        exporter.close();
      }
      assertThat(received).hasSize(2);
      assertThat(received).allSatisfy(request -> assertThat(request.getFindingsList()).hasSize(1));
      assertThat(counter(exporter, "security.remote.attempted")).isEqualTo(3);
      assertThat(exporter.dropped()).isZero();
    } finally {
      server.shutdownNow().awaitTermination(5, SECONDS);
    }
  }

  @Test
  void retriesOnlyExplicitRetryableEventsAndKeepsOriginalPayload() throws Exception {
    MockWebServer server = server();
    try {
      PartialSuccess partial =
          PartialSuccess.newBuilder()
              .setRejectedEvents(2)
              .addRejected(
                  RejectedEvent.newBuilder()
                      .setEventId("b")
                      .setRetryable(true)
                      .setCode("quota_exceeded"))
              .addRejected(RejectedEvent.newBuilder().setEventId("c").setCode("invalid_event"))
              .setRetryAfterMs(20)
              .build();
      server.enqueue(
          accepted()
              .setBody(
                  new Buffer()
                      .write(
                          ExportFindingsResponse.newBuilder()
                              .setPartialSuccess(partial)
                              .build()
                              .toByteArray())));
      server.enqueue(accepted());
      System.setProperty("beacon.security.exporter.batch.flush_interval_ms", "100");
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        for (String id : asList("a", "b", "c")) {
          exporter.emit(finding(id), Context.root(), false);
        }
        ExportFindingsRequest first = request(server);
        ExportFindingsRequest retry = request(server);
        assertThat(first.getFindingsList()).hasSize(3);
        assertThat(retry.getFindingsList()).containsExactly(first.getFindings(1));
      } finally {
        exporter.close();
      }
      assertThat(counter(exporter, "security.remote.accepted")).isEqualTo(2);
      assertThat(counter(exporter, "security.remote.rejected")).isEqualTo(1);
      assertThat(server.getRequestCount()).isEqualTo(2);
    } finally {
      server.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {429, 503, 413})
  void retriesTransientStatusAndSplitsOversizedBatches(int status) throws Exception {
    MockWebServer server = server();
    try {
      server.enqueue(new MockResponse().setResponseCode(status).setHeader("Retry-After", "0"));
      server.enqueue(accepted());
      server.enqueue(accepted());
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(finding("a"), Context.root(), false);
        exporter.emit(finding("b"), Context.root(), false);
        ExportFindingsRequest first = request(server);
        assertThat(first.getFindingsList()).hasSize(2);
        ExportFindingsRequest second = request(server);
        if (status == 413) {
          assertThat(second.getFindingsList()).containsExactly(first.getFindings(0));
          assertThat(request(server).getFindingsList()).containsExactly(first.getFindings(1));
        } else {
          assertThat(second).isEqualTo(first);
        }
      } finally {
        exporter.close();
      }
      assertThat(exporter.dropped()).isZero();
    } finally {
      server.shutdown();
    }
  }

  @ParameterizedTest
  @CsvSource({"1, false, false", "2, true, false", "3, true, true"})
  void oversizedBatchSharesThePerEventAttemptBudget(
      int maxAttempts, boolean transientFirst, boolean canSplit) throws Exception {
    MockWebServer server = server();
    try {
      if (transientFirst) {
        server.enqueue(new MockResponse().setResponseCode(503));
      }
      server.enqueue(new MockResponse().setResponseCode(413));
      server.enqueue(accepted());
      server.enqueue(accepted());
      System.setProperty(
          "beacon.security.exporter.retry.max_attempts", String.valueOf(maxAttempts));
      System.setProperty("beacon.security.exporter.batch.max_events", "2");
      System.setProperty("beacon.security.exporter.batch.flush_interval_ms", "5000");
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(finding("a"), Context.root(), false);
        exporter.emit(finding("b"), Context.root(), false);
        ExportFindingsRequest first = request(server);
        assertThat(first.getFindingsList()).hasSize(2);
        if (transientFirst) {
          assertThat(request(server)).isEqualTo(first);
        }
        if (canSplit) {
          assertThat(request(server).getFindingsList()).containsExactly(first.getFindings(0));
          assertThat(request(server).getFindingsList()).containsExactly(first.getFindings(1));
        }
        String outcome = canSplit ? "security.remote.accepted" : "security.remote.retry_exhausted";
        await(() -> counter(exporter, outcome) == 2);
      } finally {
        exporter.close();
      }
      int requests = (transientFirst ? 2 : 1) + (canSplit ? 2 : 0);
      assertThat(server.getRequestCount()).isEqualTo(requests);
      assertThat(counter(exporter, "security.remote.attempted")).isEqualTo(requests);
      assertThat(counter(exporter, "security.remote.accepted")).isEqualTo(canSplit ? 2 : 0);
      assertThat(counter(exporter, "security.remote.retry_exhausted")).isEqualTo(canSplit ? 0 : 2);
      assertThat(exporter.dropped()).isEqualTo(canSplit ? 0 : 2);
    } finally {
      server.shutdown();
    }
  }

  @Test
  void malformedPartialSuccessIsNotAcceptanceOrAnImplicitRetry() throws Exception {
    MockWebServer server = server();
    try {
      server.enqueue(
          accepted()
              .setBody(
                  new Buffer()
                      .write(
                          ExportFindingsResponse.newBuilder()
                              .setPartialSuccess(PartialSuccess.newBuilder().setRejectedEvents(1))
                              .build()
                              .toByteArray())));
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(finding("a"), Context.root(), false);
        await(() -> counter(exporter, "security.remote.invalid_response") == 1);
      } finally {
        exporter.close();
      }
      assertThat(counter(exporter, "security.remote.accepted")).isZero();
      assertThat(server.getRequestCount()).isEqualTo(1);
      assertThat(exporter.dropped()).isEqualTo(1);
    } finally {
      server.shutdown();
    }
  }

  @Test
  void slowSbomDoesNotBlockFindingsAndShutdownCountsInflightLossOnce() throws Exception {
    MockWebServer server = server();
    try {
      server.setDispatcher(
          new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
              return request.getPath().contains("sbom")
                  ? new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE)
                  : accepted();
            }
          });
      System.setProperty("beacon.security.exporter.timeout_ms", "10000");
      System.setProperty("beacon.security.export.close.timeout.millis", "300");
      EvidenceExporter exporter = new EvidenceExporter();
      exporter.emit(
          map("event_name", "beacon.security.sbom.inventory", "dependencies", emptyList()),
          Context.root(),
          false);
      assertThat(server.takeRequest(5, SECONDS)).isNotNull();
      exporter.emit(finding("priority"), Context.root(), false);
      await(() -> counter(exporter, "security.remote.accepted") == 1);
      long start = System.nanoTime();
      exporter.close();
      exporter.close();
      assertThat(System.nanoTime() - start).isLessThan(SECONDS.toNanos(2));
      assertThat(counter(exporter, "sbom.remote.shutdown_pending")).isEqualTo(1);
      assertThat(exporter.dropped()).isEqualTo(1);
    } finally {
      server.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"http", "grpc"})
  void canonicalDeadlineOverridesIndependentClientPhaseTimeouts(String mode) throws Exception {
    try (MockWebServer server = new MockWebServer()) {
      if (mode.equals("grpc")) {
        server.setProtocols(singletonList(Protocol.H2_PRIOR_KNOWLEDGE));
      }
      server.start();
      System.setProperty("beacon.security.exporter.mode", mode);
      System.setProperty("beacon.security.exporter.endpoint", server.url("/").toString());
      System.setProperty("beacon.security.exporter.timeout_ms", "2000");
      byte[] payload =
          ExportFindingsResponse.newBuilder()
              .setPartialSuccess(PartialSuccess.getDefaultInstance())
              .build()
              .toByteArray();
      MockResponse response;
      if (mode.equals("grpc")) {
        response =
            new MockResponse()
                .setHeader("Content-Type", "application/grpc")
                .setTrailers(new Headers.Builder().add("grpc-status", "0").build())
                .setBody(
                    new Buffer()
                        .write(
                            ByteBuffer.allocate(payload.length + 5)
                                .put((byte) 0)
                                .putInt(payload.length)
                                .put(payload)
                                .array()));
      } else {
        response = accepted().setBody(new Buffer().write(payload));
      }
      server.enqueue(response.setBodyDelay(200, MILLISECONDS));
      // Magnify the hidden phase timeout without making the regression take over 10 seconds.
      OkHttpClient.Builder client =
          new OkHttpClient.Builder()
              .connectTimeout(Duration.ofMillis(1))
              .readTimeout(Duration.ofMillis(1))
              .writeTimeout(Duration.ofMillis(1));
      try (WireTransport transport = new WireTransport(new ExportSettings(false), client)) {
        assertThat(
                transport.send(ExportFindingsRequest.getDefaultInstance(), Long.MAX_VALUE).partial)
            .isNotNull();
      }
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"http", "grpc"})
  void unsupportedHeaderDisablesRemoteWhileKeepingLocalEvidence(String mode) throws Exception {
    System.setProperty("beacon.security.exporter.mode", mode);
    System.setProperty("beacon.security.exporter.endpoint", "http://127.0.0.1:1");
    System.setProperty("beacon.security.exporter.headers", "authorization=private-%E4%B8%AD");
    Path evidence = directory.resolve("header-error.jsonl");
    System.setProperty("beacon.security.evidence.file", evidence.toString());
    EvidenceExporter exporter = new EvidenceExporter();
    try {
      assertThat(exporter.emit(finding("local-after-header-error"), Context.root(), true)).isTrue();
    } finally {
      exporter.close();
    }
    assertThat(counter(exporter, "security.remote.configuration_error")).isEqualTo(1);
    assertThat(counter(exporter, "security.remote.worker_error")).isZero();
    assertThat(new String(Files.readAllBytes(evidence), UTF_8))
        .contains("local-after-header-error");
  }

  @Test
  void absoluteDeadlineIncludesSlowResponseBody() throws Exception {
    MockWebServer server = server();
    try {
      // Initialize the HTTP platform and codec outside this response-body
      // assertion; a cold platform may legitimately expire before sending.
      System.setProperty("beacon.security.exporter.timeout_ms", "5000");
      server.enqueue(accepted());
      try (WireTransport warmup = new WireTransport(new ExportSettings(false))) {
        assertThat(
                warmup.send(
                        ExportFindingsRequest.newBuilder()
                            .setContext(WireMapper.context())
                            .addFindings(WireMapper.finding(finding("warmup")))
                            .build(),
                        System.nanoTime() + SECONDS.toNanos(5))
                    .partial)
            .isNotNull();
      }
      assertThat(server.takeRequest(5, SECONDS)).isNotNull();
      // Supply throttling only after the request has been read. A queued
      // MockResponse's throttle also slows MockWebServer's request-body read.
      server.setDispatcher(
          new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
              return accepted()
                  .setBody(new Buffer().write(new byte[100]))
                  .throttleBody(1, 100, MILLISECONDS);
            }
          });
      System.setProperty("beacon.security.exporter.timeout_ms", "500");
      System.setProperty("beacon.security.exporter.retry.max_attempts", "1");
      ExportFindingsRequest message =
          ExportFindingsRequest.newBuilder()
              .setContext(WireMapper.context())
              .addFindings(WireMapper.finding(finding("slow")))
              .build();
      try (WireTransport transport = new WireTransport(new ExportSettings(false))) {
        long start = System.nanoTime();
        assertThatThrownBy(() -> transport.send(message, start + SECONDS.toNanos(5)))
            .isInstanceOf(IOException.class);
        assertThat(System.nanoTime() - start).isLessThan(SECONDS.toNanos(2));
      }
      assertThat(server.takeRequest(5, SECONDS)).isNotNull();
      assertThat(server.getRequestCount()).isEqualTo(2);
    } finally {
      server.shutdown();
    }
  }

  @Test
  void expiredDnsCannotSendALateRequest() throws Exception {
    MockWebServer server = server();
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch entered = new CountDownLatch(1);
    AtomicLong elapsed = new AtomicLong();
    try {
      System.setProperty("beacon.security.exporter.timeout_ms", "100");
      OkHttpClient.Builder client =
          new OkHttpClient.Builder()
              .dns(
                  host -> {
                    entered.countDown();
                    try {
                      release.await(5, SECONDS);
                    } catch (InterruptedException interrupted) {
                      Thread.currentThread().interrupt();
                    }
                    return Dns.SYSTEM.lookup(host);
                  });
      try (WireTransport transport = new WireTransport(new ExportSettings(false), client)) {
        Thread sender =
            new Thread(
                () -> {
                  long start = System.nanoTime();
                  try {
                    transport.send(
                        ExportFindingsRequest.newBuilder()
                            .setContext(WireMapper.context())
                            .addFindings(WireMapper.finding(finding("dns")))
                            .build(),
                        start + MILLISECONDS.toNanos(100));
                  } catch (IOException expected) {
                    elapsed.set(System.nanoTime() - start);
                  }
                });
        sender.start();
        assertThat(entered.await(5, SECONDS)).isTrue();
        Thread.sleep(200);
        release.countDown();
        sender.join(5000);
        assertThat(sender.isAlive()).isFalse();
        assertThat(elapsed.get()).isPositive();
        assertThat(server.getRequestCount()).isZero();
      }
    } finally {
      release.countDown();
      server.shutdown();
    }
  }

  @Test
  void headersPreservePlusAndEncodedCommasAndRejectUnsafeOverrides() {
    assertThat(ExportSettings.headers("AUTHORIZATION=Bearer%20a+b%2Cc=1"))
        .containsEntry("authorization", "Bearer a+b,c=1");
    for (String value :
        asList(
            "authorization=x%0D%0Ay",
            "Host=x",
            "accept=x",
            "grpc-timeout=1n",
            "grpc-encoding=snappy",
            "te=x",
            "bad",
            "x=y,")) {
      assertThatThrownBy(() -> ExportSettings.headers(value))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  static Map<String, Object> finding(String id) {
    return map(
        "event_name",
        "beacon.security.finding",
        "occurrence_id",
        id,
        "observed_at",
        "2026-12-08T03:00:00.123456789Z",
        "finding_id",
        "finding-fixture",
        "fingerprint_version",
        1,
        "rule",
        "sql_injection",
        "sink",
        emptyMap(),
        "attack_evidence",
        map("status", "unknown", "reason", "analysis_unavailable"),
        "collection_complete",
        true,
        "evidence_sampled",
        false);
  }

  private static MockWebServer server() throws IOException {
    MockWebServer server = new MockWebServer();
    server.start();
    System.setProperty("beacon.security.exporter.mode", "http");
    System.setProperty("beacon.security.exporter.endpoint", server.url("/").toString());
    return server;
  }

  private static MockResponse accepted() {
    return new MockResponse().setHeader("Content-Type", "application/x-protobuf");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void batchesRespectActualEnvelopeBytesAndEventCount(boolean byteLimit) throws Exception {
    MockWebServer server = server();
    try {
      ExportFindingsRequest single =
          ExportFindingsRequest.newBuilder()
              .setContext(WireMapper.context())
              .addFindings(WireMapper.finding(finding("a")))
              .build();
      if (byteLimit) {
        System.setProperty(
            "beacon.security.exporter.batch.max_bytes",
            Integer.toString(single.getSerializedSize()));
      } else {
        System.setProperty("beacon.security.exporter.batch.max_events", "1");
      }
      for (int index = 0; index < 3; index++) {
        server.enqueue(accepted());
      }
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        for (String id : asList("a", "b", "c")) {
          exporter.emit(finding(id), Context.root(), false);
        }
        List<String> ids = new ArrayList<>();
        for (int index = 0; index < 3; index++) {
          ExportFindingsRequest batch = request(server);
          assertThat(batch.getFindingsCount()).isEqualTo(1);
          if (byteLimit) {
            assertThat(batch.getSerializedSize()).isLessThanOrEqualTo(single.getSerializedSize());
          }
          ids.add(batch.getFindings(0).getEventId());
        }
        assertThat(ids).containsExactly("a", "b", "c");
      } finally {
        exporter.close();
      }
      assertThat(exporter.dropped()).isZero();
    } finally {
      server.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void securitySignalsOmitCommandLinesAndRetainOtherTypedAttributes(boolean sbom)
      throws IOException, InterruptedException {
    Attributes sdk =
        Attributes.builder()
            .put("service.name", "orders")
            .put("process.command", "java")
            .put("process.owner", "arbitrary-secret")
            .put("apiKey", "arbitrary-secret")
            .put(stringArrayKey("links"), asList("https://example.invalid/?token=arbitrary-secret"))
            .put("process.command_line", "java app.jar --password arbitrary-secret")
            .put(
                stringArrayKey("process.command_args"),
                asList("java", "app.jar", "--api-key", "arbitrary-secret"))
            .put("workers", 4L)
            .put("canary", true)
            .put("ratio", 0.5)
            .put(stringArrayKey("regions"), asList("east", "west"))
            .build();
    WireMapper.configureResource(sdk);
    MockWebServer server = server();
    try {
      server.enqueue(accepted());
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(
            sbom
                ? map("event_name", "beacon.security.sbom.inventory", "dependencies", emptyList())
                : finding("privacy"),
            Context.root(),
            false);
        RecordedRequest received = server.takeRequest(5, SECONDS);
        assertThat(received).isNotNull();
        byte[] bytes = body(received);
        ExportContext context =
            sbom
                ? PublishSbomRequest.parseFrom(bytes).getContext()
                : ExportFindingsRequest.parseFrom(bytes).getContext();
        assertThat(context.getResource().getAttributesList())
            .extracting(KeyValue::getKey)
            .doesNotContain(
                "process.command", "process.owner", "process.command_args", "process.command_line");
        assertThat(context.toString()).doesNotContain("arbitrary-secret");
        Map<String, AttributeValue> attributes = new HashMap<>();
        context
            .getResource()
            .getAttributesList()
            .forEach(row -> attributes.put(row.getKey(), row.getValue()));
        assertThat(attributes)
            .containsEntry(
                "service.name", AttributeValue.newBuilder().setStringValue("orders").build())
            .containsEntry("workers", AttributeValue.newBuilder().setIntValue(4).build())
            .containsEntry("canary", AttributeValue.newBuilder().setBoolValue(true).build())
            .containsEntry("ratio", AttributeValue.newBuilder().setDoubleValue(0.5).build())
            .containsEntry(
                "regions",
                AttributeValue.newBuilder()
                    .setArrayValue(
                        ArrayValue.newBuilder()
                            .addValues(AttributeValue.newBuilder().setStringValue("east"))
                            .addValues(AttributeValue.newBuilder().setStringValue("west")))
                    .build())
            .hasSize(5);
        assertThat(sdk.get(stringKey("process.command_line"))).contains("arbitrary-secret");
      } finally {
        exporter.close();
      }
    } finally {
      WireMapper.configureResource(Attributes.empty());
      server.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {1, 2})
  void everyHttpPostConsumesAnExporterAttempt(int attempts) throws Exception {
    MockWebServer server = server();
    try {
      server.enqueue(new MockResponse().setResponseCode(503).setHeader("Retry-After", "0"));
      server.enqueue(accepted());
      System.setProperty("beacon.security.exporter.retry.max_attempts", Integer.toString(attempts));
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(finding("attempt-budget"), Context.root(), false);
        await(
            () ->
                counter(exporter, "security.remote.accepted")
                        + counter(exporter, "security.remote.retry_exhausted")
                    == 1);
      } finally {
        exporter.close();
      }
      assertThat(server.getRequestCount()).isEqualTo(attempts);
      assertThat(counter(exporter, "security.remote.attempted")).isEqualTo(attempts);
      assertThat(counter(exporter, "security.remote.accepted")).isEqualTo(attempts - 1);
      assertThat(exporter.dropped()).isEqualTo(2 - attempts);
      ExportFindingsRequest first = request(server);
      if (attempts == 2) {
        assertThat(request(server)).isEqualTo(first);
      }
    } finally {
      server.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {202, 204, 401})
  void nonRetryableHttpStatusIsNotAcceptedOrRetried(int status) throws Exception {
    MockWebServer server = server();
    try {
      server.enqueue(accepted().setResponseCode(status));
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        exporter.emit(finding("http-status"), Context.root(), false);
        await(
            () ->
                counter(exporter, "security.remote.transport_rejected")
                        + counter(exporter, "security.remote.accepted")
                    == 1);
      } finally {
        exporter.close();
      }
      assertThat(server.getRequestCount()).isEqualTo(1);
      assertThat(counter(exporter, "security.remote.accepted")).isZero();
      assertThat(counter(exporter, "security.remote.transport_rejected")).isEqualTo(1);
      assertThat(exporter.dropped()).isEqualTo(1);
    } finally {
      server.shutdown();
    }
  }

  @ParameterizedTest
  @ValueSource(ints = {503, 413})
  void receiverRetryHintCannotExceedTheTotalDeliveryBudget(int status) throws Exception {
    MockWebServer server = server();
    try {
      server.enqueue(new MockResponse().setResponseCode(status).setHeader("Retry-After", "60"));
      System.setProperty("beacon.security.exporter.retry.max_elapsed_ms", "300");
      EvidenceExporter exporter = new EvidenceExporter();
      long start = System.nanoTime();
      try {
        exporter.emit(finding("hint"), Context.root(), false);
        exporter.emit(finding("second"), Context.root(), false);
        await(() -> counter(exporter, "security.remote.retry_exhausted") == 2);
      } finally {
        exporter.close();
      }
      assertThat(System.nanoTime() - start).isLessThan(SECONDS.toNanos(2));
      assertThat(server.getRequestCount()).isEqualTo(1);
      assertThat(exporter.dropped()).isEqualTo(2);
    } finally {
      server.shutdown();
    }
  }

  @Test
  void boundedRemoteQueueDropsOnceAndKeepsThePriorityReserve() throws Exception {
    MockWebServer server = server();
    try {
      server.setDispatcher(
          new Dispatcher() {
            @Override
            public MockResponse dispatch(RecordedRequest request) {
              return new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE);
            }
          });
      System.setProperty("beacon.security.export.queue.size", "1");
      System.setProperty("beacon.security.exporter.batch.max_events", "1");
      System.setProperty("beacon.security.export.close.timeout.millis", "100");
      System.setProperty("beacon.security.export.security.events-per-second", "10000");
      System.setProperty("beacon.security.export.security.bytes-per-second", "10000000");
      System.setProperty("beacon.security.exporter.timeout_ms", "10000");
      EvidenceExporter exporter = new EvidenceExporter();
      exporter.emit(finding("inflight"), Context.root(), false);
      assertThat(server.takeRequest(5, SECONDS)).isNotNull();
      for (int index = 0; index < 10; index++) {
        assertThat(exporter.emit(finding("queued-" + index), Context.root(), false)).isTrue();
        long processed = index + 2L;
        await(() -> counter(exporter, "security.processed") == processed);
      }
      await(() -> counter(exporter, "security.remote.queue_full") > 0);
      Map<String, Object> attack = finding("priority");
      attack.put("attack_evidence", map("status", "suspected"));
      exporter.emit(attack, Context.root(), false);
      await(() -> counter(exporter, "security.remote.queued") == 3);
      exporter.close();
      long dropped = exporter.dropped();
      exporter.close();
      assertThat(exporter.dropped()).isEqualTo(dropped);
      assertThat(counter(exporter, "security.remote.shutdown_pending")).isEqualTo(3);
      assertThat(counter(exporter, "security.remote.queue_full")).isPositive();
    } finally {
      server.shutdown();
    }
  }

  private static byte[] body(RecordedRequest request) throws IOException {
    byte[] bytes = request.getBody().readByteArray();
    if (!"gzip".equals(request.getHeader("Content-Encoding"))) {
      return bytes;
    }
    try (GZIPInputStream input = new GZIPInputStream(new ByteArrayInputStream(bytes))) {
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      int count;
      while ((count = input.read(buffer)) != -1) {
        output.write(buffer, 0, count);
      }
      return output.toByteArray();
    }
  }

  private static ExportFindingsRequest request(MockWebServer server) throws Exception {
    RecordedRequest request = server.takeRequest(5, SECONDS);
    assertThat(request).isNotNull();
    return ExportFindingsRequest.parseFrom(body(request));
  }

  private static long counter(EvidenceExporter exporter, String name) {
    Object value = ((Map<?, ?>) exporter.delivery().get("counters")).get(name);
    return value instanceof Number ? ((Number) value).longValue() : 0;
  }

  private static void await(BooleanSupplier ready) throws InterruptedException {
    long end = System.nanoTime() + SECONDS.toNanos(5);
    while (!ready.getAsBoolean() && System.nanoTime() < end) {
      Thread.sleep(10);
    }
    assertThat(ready.getAsBoolean()).isTrue();
  }
}
