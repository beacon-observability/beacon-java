/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static io.opentelemetry.javaagent.tooling.db.DbmPropagation.first;
import static java.util.Objects.requireNonNull;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.TraceFlags;
import io.opentelemetry.api.trace.TraceState;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import javax.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class DbmPropagationTest {
  // Unmodified fixture from beacon-spec 96826568a93065c906321b1726124d141a2bcf5f.
  private static Stream<Arguments> cases(String group, int count) throws IOException {
    try (InputStream resource =
        requireNonNull(
            DbmPropagationTest.class.getResourceAsStream("/trace-dbm-context-propagation.json"))) {
      JsonNode cases = new ObjectMapper().readTree(resource).path(group);
      assertThat(cases.size()).isEqualTo(count);
      return StreamSupport.stream(cases.spliterator(), false)
          .map(row -> argumentSet(row.path("name").asText(), row));
    }
  }

  private static Stream<Arguments> configurations() throws IOException {
    return cases("config_cases", 10);
  }

  private static Stream<Arguments> formats() throws IOException {
    return cases("format_cases", 4);
  }

  private static Stream<Arguments> statements() throws IOException {
    return cases("sql_cases", 51);
  }

  @ParameterizedTest
  @MethodSource("configurations")
  void configuration(JsonNode row) {
    List<String> warnings = new ArrayList<>();
    DbmConfig config =
        new DbmConfig(
            key -> row.path("properties").path(key).asText(null),
            key -> row.path("env").path(key).asText(null),
            warnings::add);
    JsonNode expected = row.path("expected");
    assertThat(config.mode).isEqualTo(expected.path("propagation_mode").asText());
    assertThat(config.append).isEqualTo(expected.path("always_append_sql_comment").asBoolean());
    assertThat(warnings).hasSize(expected.path("warn_once").asBoolean() ? 1 : 0);
  }

  @ParameterizedTest
  @MethodSource("formats")
  void format(JsonNode row) {
    JsonNode attributes = row.path("attributes");
    String comment =
        propagation(row, attributes)
            .format(
                system(attributes),
                namespace(attributes),
                attributes.path("server.address").asText(null),
                span(row));
    assertThat(comment).isEqualTo(row.path("expected_comment").asText());
  }

  @ParameterizedTest
  @MethodSource("statements")
  void statement(JsonNode row) {
    JsonNode context = row.path("context");
    JsonNode attributes = context.path("attributes");
    String kind = context.path("span_kind").asText(null);
    String sql =
        propagation(row, attributes)
            .propagate(
                row.path("sql").asText(),
                context.path("supported").asBoolean(),
                "prepared".equals(context.path("statement_type").asText()),
                system(attributes),
                namespace(attributes),
                attributes.path("server.address").asText(null),
                kind == null ? null : SpanKind.valueOf(kind),
                span(context));
    assertThat(sql).isEqualTo(row.path("expected_sql").asText());
  }

  @Nullable
  private static String system(JsonNode attributes) {
    return DbComponentAliasMapping.normalizeSystem(
        DbComponentAliasMapping.trimAsciiWhitespace(
            first(
                attributes.path("db.system.name").asText(null),
                attributes.path("db.system").asText(null))));
  }

  private static String namespace(JsonNode attributes) {
    return first(
        attributes.path("db.namespace").asText(null), attributes.path("db.name").asText(null));
  }

  private static DbmPropagation propagation(JsonNode row, JsonNode attributes) {
    AttributesBuilder resource = Attributes.builder();
    attributes
        .properties()
        .forEach(
            entry -> {
              if (entry.getValue().isTextual()) {
                resource.put(stringKey(entry.getKey()), entry.getValue().asText());
              }
            });
    JsonNode config = row.path("config");
    DbmConfig settings =
        new DbmConfig(
            key -> null,
            key ->
                key.equals("BEACON_DBM_PROPAGATION_MODE")
                    ? config.path("propagation_mode").asText("full")
                    : config.path("always_append_sql_comment").asText("false"),
            message -> {
              throw new AssertionError(message);
            });
    String alias = attributes.path("db.system.alias").asText(null);
    return new DbmPropagation(
        settings,
        resource.build(),
        DbComponentAliasMapping.parse(alias == null ? null : system(attributes) + "=" + alias));
  }

  @Nullable
  private static SpanContext span(JsonNode row) {
    String value = row.path("traceparent").asText(null);
    if (value == null) {
      return null;
    }
    String[] parts = value.split("-");
    return SpanContext.create(
        parts[1], parts[2], TraceFlags.fromHex(parts[3], 0), TraceState.getDefault());
  }

  @Test
  void jdbcUsesOnlyVerifiedDynamicSystems() {
    DbmPropagation dbm =
        new DbmPropagation(
            new DbmConfig(
                key -> null,
                key -> key.endsWith("MODE") ? "full" : null,
                message -> {
                  throw new AssertionError(message);
                }),
            Attributes.of(stringKey("service.name"), "é~"),
            DbComponentAliasMapping.parse(null));
    SpanContext client =
        SpanContext.create(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            TraceFlags.getSampled(),
            TraceState.getDefault());
    assertThat(dbm.rewrite("SELECT 1", false, null, "postgres", null, "test", null, client))
        .contains(
            "db.namespace='test',db.system.name='postgresql',service.name='%C3%A9~',traceparent=");
    assertThat(dbm.rewrite("SELECT 1", false, "unknown", null, null, null, null, client))
        .isEqualTo("SELECT 1");
    assertThat(dbm.rewrite("SELECT 1", false, "oracle", null, null, null, null, client))
        .doesNotContain("traceparent");
    assertThat(dbm.rewrite("SELECT 1", true, "mssql", null, null, null, null, client))
        .startsWith("SELECT 1 /*")
        .doesNotContain("traceparent");
  }

  @Test
  void rejectsAmbiguousAppendBoundaries() {
    for (String query :
        new String[] {
          "SELECT 'open;",
          "SELECT \"open;",
          "SELECT /* open;",
          "SELECT $x$open;",
          "SELECT E'open\\';"
        }) {
      assertThat(DbmSql.inject(query, "/*x*/", "postgresql", false, true)).isSameAs(query);
    }
    String bracket = "SELECT [unclosed]];";
    assertThat(DbmSql.inject(bracket, "/*x*/", "microsoft.sql_server", true, false))
        .isSameAs(bracket);
    String quoted = "SELECT nq'<it's -- ok>' FROM dual;";
    assertThat(DbmSql.inject(quoted, "/*x*/", "oracle.db", false, true)).endsWith("dual /*x*/;");
  }

  @Test
  void preservesWhitespaceAndSkipsExistingCommentsAcrossPlacementChanges() {
    String comment = "/*service.name='orders'*/";
    String sql = " \tSELECT 1  ;\n";
    String prefix = DbmSql.inject(sql, comment, "mariadb", false, false);
    String suffix = DbmSql.inject(sql, comment, "mariadb", false, true);
    assertThat(prefix).isEqualTo(" \t" + comment + " SELECT 1  ;\n");
    assertThat(suffix).isEqualTo(" \tSELECT 1  " + comment + ";\n");
    assertThat(DbmSql.inject(prefix, comment, "mariadb", false, true)).isSameAs(prefix);
    assertThat(DbmSql.inject(suffix, comment, "mariadb", false, false)).isSameAs(suffix);
  }

  @Test
  void invalidValuesAreNeverEchoed() {
    List<String> warnings = new ArrayList<>();
    DbmConfig config = new DbmConfig(key -> "sensitive", key -> null, warnings::add);
    assertThat(config.configured).isTrue();
    assertThat(warnings)
        .hasSize(2)
        .allSatisfy(message -> assertThat(message).doesNotContain("sensitive"));
  }

  private static Stream<Arguments> appendBoundaries() {
    return Stream.of(
        argumentSet("LF", "postgresql", "SELECT 1 -- note;\n", true, "SELECT 1 -- note;\n/*x*/"),
        argumentSet(
            "PostgreSQL CR", "postgresql", "SELECT 1 -- 字;\r", true, "SELECT 1 -- 字;\r/*x*/"),
        argumentSet(
            "MySQL CRLF", "mysql", "SELECT 1 # note;\r\n", true, "SELECT 1 # note;\r\n/*x*/"),
        argumentSet("MariaDB LF", "mariadb", "SELECT 1 # 注释;\n", true, "SELECT 1 # 注释;\n/*x*/"),
        argumentSet("MySQL bare CR", "mysql", "SELECT 1 # note;\r", true, "SELECT 1 # note;\r"),
        argumentSet(
            "Unterminated line", "postgresql", "SELECT 1 -- note;", true, "SELECT 1 -- note;"),
        argumentSet(
            "CALL fallback", "mysql", "CALL p() -- note;\n", false, "CALL p() -- note;\n/*x*/"),
        argumentSet(
            "Real terminator",
            "postgresql",
            "SELECT '字;' -- note;\n;\t",
            true,
            "SELECT '字;' -- note;\n/*x*/;\t"),
        argumentSet(
            "Block and literal",
            "mariadb",
            "SELECT ';' /* ; */;\n",
            true,
            "SELECT ';' /* ; */ /*x*/;\n"),
        argumentSet(
            "Trailing whitespace",
            "mysql",
            "SELECT 1 -- note; \r\n  ",
            true,
            "SELECT 1 -- note; \r\n  /*x*/"));
  }

  @ParameterizedTest
  @MethodSource("appendBoundaries")
  void appendsOutsideComments(String system, String sql, boolean append, String expected) {
    assertThat(DbmSql.inject(sql, "/*x*/", system, false, append)).isEqualTo(expected);
  }

  private static Stream<Arguments> postgresHints() {
    return Stream.of(
        argumentSet("Single quote", "SELECT '/*+'", false, "/*x*/ SELECT '/*+'"),
        argumentSet("Escape quote", "SELECT E'it\\'s /*+'", false, "/*x*/ SELECT E'it\\'s /*+'"),
        argumentSet("Quoted identifier", "SELECT 1 AS \"/*+\"", false, "/*x*/ SELECT 1 AS \"/*+\""),
        argumentSet("Dollar quote", "SELECT $tag$/*+$tag$", false, "/*x*/ SELECT $tag$/*+$tag$"),
        argumentSet(
            "Nested comment",
            "SELECT /* outer /*+ nested */ */ 1",
            false,
            "/*x*/ SELECT /* outer /*+ nested */ */ 1"),
        argumentSet("Line comment", "SELECT 1 -- /*+", false, "/*x*/ SELECT 1 -- /*+"),
        argumentSet("Real hint", "SELECT /*+ real */ 1;", false, "SELECT /*+ real */ 1 /*x*/;"),
        argumentSet(
            "Hint and active line",
            "SELECT /*+ real */ 1 -- end;",
            false,
            "SELECT /*+ real */ 1 -- end;"),
        argumentSet(
            "Hint and newline",
            "SELECT /*+ real */ 1 -- end;\n",
            false,
            "SELECT /*+ real */ 1 -- end;\n/*x*/"),
        argumentSet("CALL", "CALL p('/*+')", false, "CALL p('/*+') /*x*/"),
        argumentSet("Forced append", "SELECT '/*+';", true, "SELECT '/*+' /*x*/;"));
  }

  @ParameterizedTest
  @MethodSource("postgresHints")
  void recognizesOnlyTopLevelPostgresHints(String sql, boolean append, String expected) {
    assertThat(DbmSql.inject(sql, "/*x*/", "postgresql", false, append)).isEqualTo(expected);
  }
}
