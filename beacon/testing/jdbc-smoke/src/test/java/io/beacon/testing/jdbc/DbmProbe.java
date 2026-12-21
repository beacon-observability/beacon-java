/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.testing.jdbc;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.TraceFlags;
import io.opentelemetry.api.trace.TraceState;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public final class DbmProbe {
  private DbmProbe() {}

  public static void main(String[] args) throws SQLException {
    String mode = System.getenv("BEACON_DBM_PROPAGATION_MODE");
    for (String url : args) {
      boolean postgres = url.startsWith("jdbc:postgresql:");
      String system = url.split(":")[1];
      if (system.equals("mariadb")) {
        verifyFirstPrepare(url, mode);
      }
      String view =
          postgres
              ? "query FROM pg_stat_activity WHERE pid = pg_backend_pid()"
              : "INFO FROM information_schema.PROCESSLIST WHERE ID = CONNECTION_ID()";
      String direct = "SELECT " + view;
      HikariConfig config = new HikariConfig();
      config.setJdbcUrl(url);
      config.setUsername("test");
      config.setPassword("test");
      config.setMaximumPoolSize(1);
      try (var pool = new HikariDataSource(config);
          var connection = pool.getConnection();
          var statement = connection.createStatement()) {
        String wire = read(statement.executeQuery(direct));
        if ("disabled".equals(mode)) {
          assertThat(wire).isEqualTo(direct);
          continue;
        }
        assertThat(wire)
            .containsOnlyOnce("service.name='dbm-probe'")
            .contains(
                "db.system.name='" + system + "'",
                "db.system.alias='orders'",
                postgres ? "db.namespace='test%7Ctest'" : "db.namespace='test'");
        if ("service".equals(mode)) {
          assertThat(wire).startsWith(direct + " /*").doesNotContain("traceparent");
          if (postgres) {
            String forced = direct + " AND '/*+' IS NOT NULL";
            assertThat(read(statement.executeQuery(forced))).startsWith(forced + " /*");
          }
          // Check the server log separately. A query view can also contain an inert block
          // mistakenly inserted inside a line comment.
          String query = postgres ? "SELECT 314159 -- dbm-end;\n" : "SELECT 314159 # dbm-end;\r\n";
          assertThat(read(statement.executeQuery(query))).isEqualTo("314159");
          continue;
        }
        assertThat(wire).startsWith("/*").endsWith("*/ " + direct).containsOnlyOnce("traceparent=");
        System.out.println("WIRE root " + wire);
        if (postgres) {
          verifyPostgresHints(statement, direct);
        }
        Span parent =
            Span.wrap(
                SpanContext.create(
                    "4bf92f3577b34da6a3ce929d0e0e4736",
                    "00f067aa0ba902b7",
                    TraceFlags.getDefault(),
                    TraceState.getDefault()));
        try (var scope = parent.makeCurrent()) {
          assertThat(read(statement.executeQuery(direct)))
              .containsPattern("traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-[0-9a-f]{16}-00'")
              .doesNotContain("00f067aa0ba902b7");
        }
        String template = direct + " AND ? > 0";
        try (var prepared = connection.prepareStatement(template)) {
          String previous = null;
          String previousComment = null;
          for (int value : new int[] {78513, 93247}) {
            Span request =
                GlobalOpenTelemetry.getTracer("dbm-probe")
                    .spanBuilder("request")
                    .setNoParent()
                    .startSpan();
            try (var scope = request.makeCurrent()) {
              assertThat(request.getSpanContext().isValid()).isTrue();
              assertThat(request.getSpanContext().getTraceId()).isNotEqualTo(previous);
              previous = request.getSpanContext().getTraceId();
              String child = read(statement.executeQuery(direct));
              assertThat(child)
                  .containsOnlyOnce(
                      "traceparent='00-" + request.getSpanContext().getTraceId() + "-")
                  .doesNotContain("-" + request.getSpanContext().getSpanId() + "-");
              System.out.println("WIRE " + request.getSpanContext().getSpanId() + " " + child);
              prepared.setInt(1, value);
              String query = read(prepared.executeQuery());
              assertThat(query)
                  .containsOnlyOnce("service.name='dbm-probe'")
                  .doesNotContain("traceparent");
              String comment = query.substring(0, query.indexOf("*/"));
              assertThat(comment).doesNotContain(Integer.toString(value));
              if (previousComment != null) {
                assertThat(comment).isEqualTo(previousComment);
              }
              previousComment = comment;
            } finally {
              request.end();
            }
          }
        }
      }
    }
  }

  private static void verifyPostgresHints(Statement statement, String direct) throws SQLException {
    // Read pg_stat_activity from the same statement to verify the exact server-side SQL.
    for (String sql :
        new String[] {
          direct + " AND '/*+' IS NOT NULL",
          direct + " AND E'it\\'s /*+' IS NOT NULL",
          direct.replace("query FROM", "query AS \"/*+\" FROM"),
          direct + " AND $tag$/*+$tag$ IS NOT NULL",
          direct + " /* outer /*+ nested */ */",
          direct + " -- /*+"
        }) {
      assertThat(read(statement.executeQuery(sql)))
          .startsWith("/*")
          .containsOnlyOnce("traceparent=")
          .endsWith("*/ " + sql);
    }
    statement.execute("CREATE PROCEDURE dbm_call(text) LANGUAGE SQL AS $$ SELECT 1 $$");
    statement.execute("CALL dbm_call('/*+')");
    String hint = direct + " /*+ real */";
    assertThat(read(statement.executeQuery(hint)))
        .startsWith(hint + " /*")
        .containsOnlyOnce("traceparent=");
    String tail = hint + " -- end;";
    assertThat(read(statement.executeQuery(tail))).isEqualTo(tail);
    assertThat(read(statement.executeQuery(tail + "\n")))
        .startsWith(tail + "\n/*")
        .containsOnlyOnce("traceparent=");
  }

  private static void verifyFirstPrepare(String url, String mode) throws SQLException {
    // No pool validation query or earlier statement may populate connection metadata.
    for (boolean server : new boolean[] {true, false}) {
      try (var connection =
              DriverManager.getConnection(url + "?useServerPrepStmts=" + server, "test", "test");
          var prepared =
              connection.prepareStatement("SELECT ? AS first_prepare_" + mode + "_" + server)) {
        String previousTrace = null;
        for (int value : new int[] {72301, 72302}) {
          Span request =
              GlobalOpenTelemetry.getTracer("dbm-probe")
                  .spanBuilder("first")
                  .setNoParent()
                  .startSpan();
          try (var scope = request.makeCurrent()) {
            assertThat(request.getSpanContext().isValid()).isTrue();
            assertThat(request.getSpanContext().getTraceId()).isNotEqualTo(previousTrace);
            previousTrace = request.getSpanContext().getTraceId();
            prepared.setInt(1, value);
            assertThat(read(prepared.executeQuery())).isEqualTo(Integer.toString(value));
          } finally {
            request.end();
          }
        }
      }
    }
  }

  private static String read(ResultSet results) throws SQLException {
    try (results) {
      assertThat(results.next()).isTrue();
      return results.getString(1);
    }
  }
}
