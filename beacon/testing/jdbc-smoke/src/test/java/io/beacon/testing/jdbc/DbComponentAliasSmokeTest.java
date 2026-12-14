/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.testing.jdbc;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest;
import io.opentelemetry.proto.common.v1.AnyValue;
import io.opentelemetry.proto.common.v1.KeyValue;
import io.opentelemetry.proto.trace.v1.Span;
import io.opentelemetry.proto.trace.v1.Span.SpanKind;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.lifecycle.Startables;
import org.testcontainers.postgresql.PostgreSQLContainer;

class DbComponentAliasSmokeTest {

  private static final String ALIAS_ATTRIBUTE = "db.system.alias";
  private static final String SERVICE_NAME = "beacon-db-alias-smoke";
  private static final String SEMCONV = "database/dup,service.peer/dup";
  private static final int REDIS_PORT = 6379;
  private static final int MONGO_PORT = 27017;

  @TempDir Path directory;

  @Test
  void exportsAliasesIndependentlyOfEndpointPeerRules() throws Exception {
    try (var postgresHit = new PostgreSQLContainer("postgres:16.15");
        var postgresMiss = new PostgreSQLContainer("postgres:16.15");
        var redisHit = new GenericContainer<>("redis:6.2.3-alpine").withExposedPorts(REDIS_PORT);
        var redisMiss = new GenericContainer<>("redis:6.2.3-alpine").withExposedPorts(REDIS_PORT);
        var mongo = new GenericContainer<>("mongo:7.0.28").withExposedPorts(MONGO_PORT)) {
      Startables.deepStart(postgresHit, postgresMiss, redisHit, redisMiss, mongo).join();

      int mongoPort = mongo.getMappedPort(MONGO_PORT);
      List<String> arguments =
          List.of(
              postgresHit.getJdbcUrl(),
              postgresMiss.getJdbcUrl(),
              postgresHit.getUsername(),
              postgresHit.getPassword(),
              redisHit.getHost(),
              redisHit.getMappedPort(REDIS_PORT).toString(),
              redisMiss.getMappedPort(REDIS_PORT).toString(),
              "mongodb://" + mongo.getHost() + ":" + mongoPort);
      int postgresHitPort = postgresHit.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT);
      int postgresMissPort = postgresMiss.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT);
      int redisHitPort = redisHit.getMappedPort(REDIS_PORT);
      int redisMissPort = redisMiss.getMappedPort(REDIS_PORT);
      String postgresPeer = postgresHit.getHost() + ":" + postgresHitPort;
      String redisPeer = redisHit.getHost() + ":" + redisHitPort;

      var disabled = export(arguments, postgresPeer, redisPeer, false, false);
      var enabled = export(arguments, postgresPeer, redisPeer, true, false);
      var declarative = export(arguments, postgresPeer, redisPeer, true, true);

      assertThat(enabled.keySet()).containsExactlyInAnyOrderElementsOf(disabled.keySet());
      assertThat(declarative.keySet()).containsExactlyInAnyOrderElementsOf(disabled.keySet());
      for (var result :
          List.of(
              new Result(disabled, false),
              new Result(enabled, true),
              new Result(declarative, true))) {
        var spans = result.spans();
        boolean mapped = result.aliasEnabled();
        assertEndpoint(
            spans,
            "jdbc",
            postgresHitPort,
            "postgresql",
            "billing-db",
            mapped ? "Orders DB" : null);
        assertEndpoint(
            spans, "jdbc", postgresMissPort, "postgresql", null, mapped ? "Orders DB" : null);
        assertEndpoint(
            spans,
            "jedis-3.0",
            redisHitPort,
            "redis",
            "billing-cache",
            mapped ? "Orders Cache" : null);
        assertEndpoint(
            spans, "jedis-3.0", redisMissPort, "redis", null, mapped ? "Orders Cache" : null);
        // This Lettuce command probe supplies the Redis endpoint. Peer mapping is provided by the
        // Lettuce connection probe on the advice-based path.
        assertEndpoint(
            spans, "lettuce-5.1", redisHitPort, "redis", null, mapped ? "Orders Cache" : null);
        assertEndpoint(
            spans, "lettuce-5.1", redisMissPort, "redis", null, mapped ? "Orders Cache" : null);
        assertEndpoint(
            spans, "mongo-4.0", mongoPort, "mongodb", null, mapped ? "orders-mongo" : null);
      }

      for (var entry : disabled.entrySet()) {
        for (var spans : List.of(enabled, declarative)) {
          var expected = entry.getValue();
          var actual = spans.get(entry.getKey());
          assertThat(actual.name()).isEqualTo(expected.name());
          assertThat(actual.attributes())
              .containsAllEntriesOf(expected.attributes())
              .hasSize(expected.attributes().size() + 1);
        }
      }
    }
  }

  private Map<Endpoint, ExportedSpan> export(
      List<String> arguments,
      String postgresPeer,
      String redisPeer,
      boolean enabled,
      boolean declarative)
      throws Exception {
    var batches = new ConcurrentLinkedQueue<ExportTraceServiceRequest>();
    var errors = new ConcurrentLinkedQueue<IOException>();
    var receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    receiver.createContext(
        "/v1/traces",
        exchange -> {
          try (exchange) {
            batches.add(ExportTraceServiceRequest.parseFrom(exchange.getRequestBody()));
            exchange.getResponseHeaders().set("Content-Type", "application/x-protobuf");
            exchange.sendResponseHeaders(200, -1);
          } catch (IOException error) {
            errors.add(error);
          }
        });

    String mode = declarative ? "declarative" : enabled ? "enabled" : "disabled";
    Path log = directory.resolve(mode + ".log");
    String exporterUrl = "http://127.0.0.1:" + receiver.getAddress().getPort();
    var command =
        new ArrayList<>(
            List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-javaagent:" + System.getProperty("agentPath"),
                "-cp",
                System.getProperty("fixturePath"),
                DbComponentAliasSmokeApplication.class.getName()));
    command.addAll(arguments);
    var builder =
        new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile());
    builder
        .environment()
        .keySet()
        .removeIf(
            key ->
                key.startsWith("OTEL_")
                    || key.startsWith("BEACON_")
                    || List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
                        .contains(key));
    builder
        .environment()
        .putAll(
            Map.of(
                "OTEL_TRACES_EXPORTER", "otlp",
                "OTEL_LOGS_EXPORTER", "none",
                "OTEL_METRICS_EXPORTER", "none",
                "OTEL_EXPORTER_OTLP_ENDPOINT", exporterUrl,
                "OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf",
                "OTEL_SERVICE_NAME", SERVICE_NAME,
                "OTEL_SEMCONV_STABILITY_OPT_IN", SEMCONV,
                "OTEL_INSTRUMENTATION_COMMON_PEER_SERVICE_MAPPING",
                    postgresPeer + "=billing-db," + redisPeer + "=billing-cache",
                "BEACON_SECURITY_ENABLED", "false"));
    if (enabled) {
      builder
          .environment()
          .put(
              "BEACON_SERVICE_MAPPING",
              " POSTGRES = Orders DB ,redis=Orders Cache,mongodb=orders-mongo");
    }
    if (declarative) {
      Path config = directory.resolve("otel.yaml");
      Files.writeString(
          config,
          """
          file_format: 1.1
          tracer_provider:
            processors:
              - batch:
                  exporter:
                    otlp_http:
                      endpoint: %s/v1/traces
          resource:
            attributes:
              - name: service.name
                value: %s
          instrumentation/development:
            general:
              stability_opt_in_list: %s
            java:
              common:
                service_peer_mapping:
                  - peer: %s
                    service_name: billing-db
                  - peer: %s
                    service_name: billing-cache
          """
              .formatted(exporterUrl, SERVICE_NAME, SEMCONV, postgresPeer, redisPeer));
      builder.environment().put("OTEL_CONFIG_FILE", config.toString());
    }

    Process application = null;
    receiver.start();
    try {
      application = builder.start();
      assertThat(application.waitFor(60, TimeUnit.SECONDS))
          .as("fixture exited in " + mode)
          .isTrue();
      assertThat(application.exitValue()).as("fixture output\n%s", Files.readString(log)).isZero();
      assertThat(errors).isEmpty();
      var selected = new HashMap<Endpoint, ExportedSpan>();
      for (var batch : batches) {
        for (var resource : batch.getResourceSpansList()) {
          for (var scope : resource.getScopeSpansList()) {
            for (var span : scope.getSpansList()) {
              assertDatabaseSpan(
                  selected,
                  scope.getScope().getName(),
                  span,
                  resource.getResource().getAttributesList());
            }
          }
        }
      }
      assertThat(selected)
          .as("exported JDBC, Jedis, Lettuce, and MongoDB operations in %s", mode)
          .hasSize(7);
      return selected;
    } finally {
      if (application != null && application.isAlive()) {
        application.destroyForcibly();
        application.waitFor(10, TimeUnit.SECONDS);
      }
      receiver.stop(0);
      if (Files.exists(log)) {
        System.out.println(Files.readString(log));
      }
    }
  }

  private static void assertDatabaseSpan(
      Map<Endpoint, ExportedSpan> selected, String scope, Span span, List<KeyValue> resource) {
    Map<String, AnyValue> attributes = attributes(span.getAttributesList());
    boolean fixtureOperation =
        switch (scope) {
          case "io.opentelemetry.jdbc" -> {
            String query = text(attributes, "db.query.text");
            yield query != null && query.contains("beacon_alias_probe");
          }
          case "io.opentelemetry.jedis-3.0", "io.opentelemetry.lettuce-5.1" ->
              "GET".equals(text(attributes, "db.operation.name"));
          case "io.opentelemetry.mongo-4.0" ->
              "find".equals(text(attributes, "db.operation.name"))
                  && "alias_probe".equals(text(attributes, "db.collection.name"));
          default -> false;
        };
    if (!fixtureOperation) {
      return;
    }
    assertThat(span.getKind()).isEqualTo(SpanKind.SPAN_KIND_CLIENT);
    assertThat(span.getTraceId().size()).isEqualTo(16);
    assertThat(text(attributes(resource), "service.name")).isEqualTo(SERVICE_NAME);
    assertThat(text(attributes, "server.address")).isNotBlank();
    int port = Math.toIntExact(attributes.get("server.port").getIntValue());
    // Socket port and thread bookkeeping are process-specific.
    attributes.remove("network.local.port");
    attributes.remove("net.sock.host.port");
    attributes.remove("thread.id");
    attributes.remove("thread.name");
    var endpoint = new Endpoint(scope.substring("io.opentelemetry.".length()), port);
    assertThat(selected.put(endpoint, new ExportedSpan(span.getName(), attributes)))
        .as("one operation per probe and endpoint %s", endpoint)
        .isNull();
  }

  private static void assertEndpoint(
      Map<Endpoint, ExportedSpan> spans,
      String scope,
      int port,
      String system,
      String peer,
      String alias) {
    var endpoint = new Endpoint(scope, port);
    assertThat(spans).containsKey(endpoint);
    var attributes = spans.get(endpoint).attributes();
    assertThat(text(attributes, "db.system")).isEqualTo(system);
    assertThat(text(attributes, "db.system.name")).isEqualTo(system);
    assertThat(text(attributes, "peer.service")).isEqualTo(peer);
    assertThat(text(attributes, "service.peer.name")).isEqualTo(peer);
    assertThat(text(attributes, ALIAS_ATTRIBUTE)).isEqualTo(alias);
  }

  private static Map<String, AnyValue> attributes(List<KeyValue> values) {
    return values.stream().collect(Collectors.toMap(KeyValue::getKey, KeyValue::getValue));
  }

  private static String text(Map<String, AnyValue> attributes, String key) {
    AnyValue value = attributes.get(key);
    return value == null ? null : value.getStringValue();
  }

  private record Result(Map<Endpoint, ExportedSpan> spans, boolean aliasEnabled) {}

  private record Endpoint(String scope, int port) {}

  private record ExportedSpan(String name, Map<String, AnyValue> attributes) {}
}
