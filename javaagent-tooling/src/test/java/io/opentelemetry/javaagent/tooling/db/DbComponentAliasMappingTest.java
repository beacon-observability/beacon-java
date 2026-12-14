/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static java.util.Objects.requireNonNull;
import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.sdk.trace.ReadableSpan;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class DbComponentAliasMappingTest {

  // Vendored unchanged from beacon-observability/beacon-spec at
  // f261913dfae2778f49f8aa7d4235555c430944b4 (test-vectors/trace-db-service-mapping.json).
  @ParameterizedTest(name = "{0}")
  @MethodSource("cases")
  void conformsToSharedVectors(String name, JsonNode testCase) {
    DbComponentAliasMapping mapping =
        DbComponentAliasMapping.parse(testCase.path("config").asText(null));
    try (SdkTracerProvider provider =
        SdkTracerProvider.builder()
            .addSpanProcessor(new DbComponentAliasSpanProcessor(mapping))
            .build()) {
      String scope =
          testCase.path("supported").asBoolean()
              ? "io.opentelemetry.jdbc"
              : "io.opentelemetry.mongodb-3.1";
      Span span =
          provider
              .get(scope)
              .spanBuilder(name)
              .setSpanKind(SpanKind.valueOf(testCase.path("span_kind").asText()))
              .startSpan();
      // Set the attributes after start to exercise the processor's ending hook.
      testCase
          .path("attributes")
          .properties()
          .forEach(
              entry -> {
                JsonNode value = entry.getValue();
                if (value.isTextual()) {
                  span.setAttribute(entry.getKey(), value.asText());
                } else if (value.isIntegralNumber()) {
                  span.setAttribute(entry.getKey(), value.asLong());
                } else {
                  throw new AssertionError(
                      "Unsupported vector attribute type: " + value.getNodeType());
                }
              });
      span.end();
      JsonNode expectedAttributes = testCase.required("expected").required("attributes");
      assertThat(expectedAttributes.isObject()).isTrue();
      assertThat(
              ((ReadableSpan) span).toSpanData().getAttributes().get(stringKey("db.system.alias")))
          .isEqualTo(expectedAttributes.path("db.system.alias").asText(null));
    }
  }

  @Test
  void normalizesEveryDatabaseSystemAliasFromTheSharedTable() throws IOException {
    vectors()
        .path("system_aliases")
        .properties()
        .forEach(
            entry -> {
              String legacy = entry.getKey();
              String stable = entry.getValue().asText();
              assertThat(DbComponentAliasMapping.parse(legacy + "=Alias").resolve(stable, null))
                  .as("legacy configuration key %s", legacy)
                  .isEqualTo("Alias");
              assertThat(DbComponentAliasMapping.parse(stable + "=Alias").resolve(null, legacy))
                  .as("legacy span value %s", legacy)
                  .isEqualTo("Alias");
            });
  }

  @Test
  void logsOnlyCountsForInvalidEntriesAndConflicts() {
    Logger logger = Logger.getLogger(DbComponentAliasMapping.class.getName());
    List<String> messages = new ArrayList<>();
    Handler handler =
        new Handler() {
          @Override
          public void publish(LogRecord record) {
            messages.add(new SimpleFormatter().formatMessage(record));
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    char kelvinSign = 0x212a;
    logger.addHandler(handler);
    try {
      DbComponentAliasMapping mapping =
          DbComponentAliasMapping.parse(
              "postgres=hidden-alias,POSTGRESQL=other-hidden-alias,"
                  + kelvinSign
                  + "=hidden-fold,"
                  + " bad\u0000key=hidden-control,redis=Orders Cache");
      assertThat(mapping.resolve("REDIS", null)).isEqualTo("Orders Cache");
      assertThat(mapping.resolve("postgres", null)).isNull();
      assertThat(messages)
          .containsExactly(
              "BEACON_SERVICE_MAPPING ignored 2 malformed entries and 1 conflicting"
                  + " database system keys");
    } finally {
      logger.removeHandler(handler);
    }
  }

  private static Stream<Arguments> cases() throws IOException {
    return StreamSupport.stream(vectors().path("cases").spliterator(), false)
        .map(testCase -> Arguments.of(testCase.path("name").asText(), testCase));
  }

  private static JsonNode vectors() throws IOException {
    try (InputStream resource =
        requireNonNull(
            DbComponentAliasMappingTest.class.getResourceAsStream(
                "/trace-db-service-mapping.json"))) {
      return new ObjectMapper().readTree(resource);
    }
  }
}
