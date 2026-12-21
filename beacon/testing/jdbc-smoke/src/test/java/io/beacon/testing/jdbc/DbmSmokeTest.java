/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.testing.jdbc;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest;
import io.opentelemetry.proto.trace.v1.Span;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;

class DbmSmokeTest {
  @TempDir Path directory;

  @Test
  void correlatesServerQueriesWithJdbcSpans() throws Exception {
    try (var postgres = new PostgreSQLContainer("postgres:16.15");
        var mysql = database("mysql:8.4");
        var maria = database("mariadb:11.4")) {
      postgres.withCommand("postgres", "-c", "log_statement=all");
      postgres.start();
      mysql.start();
      maria.start();
      for (String mode : List.of("disabled", "service", "full")) {
        verify(
            mode,
            postgres.getJdbcUrl(),
            "jdbc:mysql://"
                + mysql.getHost()
                + ":"
                + mysql.getMappedPort(3306)
                + "/test?allowPublicKeyRetrieval=true&useSSL=false",
            "jdbc:mariadb://" + maria.getHost() + ":" + maria.getMappedPort(3306) + "/test");
      }
      // PostgreSQL indents continuation lines in the server log.
      assertThat(postgres.getLogs())
          .containsPattern("SELECT 314159 -- dbm-end;\\n\\s*/\\*db\\.namespace=");
      for (var server : List.of(mysql, maria)) {
        var result = server.execInContainer("cat", "/var/lib/mysql/dbm.log");
        assertThat(result.getExitCode()).isZero();
        assertThat(result.getStdout())
            .containsPattern("SELECT 314159 # dbm-end;\\r?\\n/\\*db\\.namespace=");
      }
    }
  }

  private static GenericContainer<?> database(String image) {
    return new GenericContainer<>(image)
        .withEnv(
            Map.of(
                "MYSQL_ROOT_PASSWORD",
                "root",
                "MYSQL_DATABASE",
                "test",
                "MYSQL_USER",
                "test",
                "MYSQL_PASSWORD",
                "test"))
        .withCommand("--general-log=1", "--general-log-file=/var/lib/mysql/dbm.log")
        .withExposedPorts(3306)
        .withStartupTimeout(Duration.ofMinutes(3));
  }

  private void verify(String mode, String postgres, String mysql, String maria) throws Exception {
    var spans = new ConcurrentLinkedQueue<Span>();
    var receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    receiver.createContext(
        "/v1/traces",
        exchange -> {
          try (exchange) {
            for (var resource :
                ExportTraceServiceRequest.parseFrom(exchange.getRequestBody())
                    .getResourceSpansList()) {
              for (var scope : resource.getScopeSpansList()) {
                if (scope.getScope().getName().equals("io.opentelemetry.jdbc")) {
                  spans.addAll(scope.getSpansList());
                }
              }
            }
            exchange.getResponseHeaders().set("Content-Type", "application/x-protobuf");
            exchange.sendResponseHeaders(200, -1);
          }
        });
    receiver.start();
    Path log = directory.resolve(mode + ".log");
    try {
      var builder =
          new ProcessBuilder(
                  Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                  "-javaagent:" + System.getProperty("agentPath"),
                  "-Djava.io.tmpdir=" + directory,
                  "-Dotel.instrumentation.jdbc.experimental.sqlcommenter.enabled=true",
                  "-cp",
                  System.getProperty("dbmClasspath"),
                  DbmProbe.class.getName(),
                  postgres,
                  mysql,
                  maria)
              .redirectErrorStream(true)
              .redirectOutput(log.toFile());
      var env = builder.environment();
      env.keySet()
          .removeIf(
              key ->
                  key.startsWith("OTEL_")
                      || key.startsWith("BEACON_")
                      || List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
                          .contains(key));
      env.putAll(
          Map.of(
              "OTEL_SERVICE_NAME",
              "dbm-probe",
              "OTEL_METRICS_EXPORTER",
              "none",
              "OTEL_LOGS_EXPORTER",
              "none",
              "OTEL_EXPORTER_OTLP_ENDPOINT",
              "http://127.0.0.1:" + receiver.getAddress().getPort(),
              "OTEL_EXPORTER_OTLP_PROTOCOL",
              "http/protobuf",
              "OTEL_SEMCONV_STABILITY_OPT_IN",
              "database/dup",
              "BEACON_SECURITY_ENABLED",
              "false",
              "BEACON_SERVICE_MAPPING",
              "postgres=orders,mysql=orders,mariadb=orders",
              "BEACON_DBM_PROPAGATION_MODE",
              mode,
              "BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT",
              Boolean.toString(mode.equals("service"))));
      Process child = builder.start();
      try {
        assertThat(child.waitFor(120, TimeUnit.SECONDS)).isTrue();
        if (child.exitValue() != 0) {
          throw new AssertionError(Files.readString(log));
        }
      } finally {
        child.destroyForcibly();
      }
    } finally {
      receiver.stop(0);
    }
    assertThat(spans).isNotEmpty();
    for (Span span : spans) {
      assertThat(span.toString()).doesNotContain("traceparent=", "service.name='dbm-probe'");
    }
    if (mode.equals("full")) {
      var wires =
          Files.readAllLines(log).stream().filter(line -> line.startsWith("WIRE ")).toList();
      assertThat(wires).hasSize(9);
      assertThat(wires.stream().filter(line -> line.startsWith("WIRE root "))).hasSize(3);
      for (String wire : wires) {
        String parent = wire.split(" ", 3)[1];
        assertThat(spans)
            .anySatisfy(
                span -> {
                  assertThat(span.getKind()).isEqualTo(Span.SpanKind.SPAN_KIND_CLIENT);
                  if (parent.equals("root")) {
                    assertThat(span.getParentSpanId().isEmpty()).isTrue();
                  } else {
                    assertThat(HexFormat.of().formatHex(span.getParentSpanId().toByteArray()))
                        .isEqualTo(parent);
                    assertThat(span.getSpanId()).isNotEqualTo(span.getParentSpanId());
                  }
                  assertThat(span.getFlags() & 1).isOne();
                  assertThat(wire)
                      .contains(
                          "traceparent='00-"
                              + HexFormat.of().formatHex(span.getTraceId().toByteArray())
                              + "-"
                              + HexFormat.of().formatHex(span.getSpanId().toByteArray())
                              + "-"
                              + HexFormat.of().toHexDigits((byte) span.getFlags())
                              + "'");
                  String sql = wire.substring(wire.indexOf("*/ ") + 3);
                  assertThat(span.getAttributesList())
                      .extracting(attribute -> attribute.getKey())
                      .contains("db.query.text", "db.statement", "db.system.alias");
                  for (var attribute : span.getAttributesList()) {
                    if (List.of("db.query.text", "db.statement").contains(attribute.getKey())) {
                      assertThat(attribute.getValue().getStringValue()).isEqualTo(sql);
                    }
                  }
                });
      }
    }
  }
}
