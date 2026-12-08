/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static io.beacon.security.core.Values.map;
import static io.opentelemetry.api.common.AttributeKey.stringArrayKey;
import static java.util.Arrays.asList;
import static java.util.Collections.singletonList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.beacon.security.core.AttackEvidence;
import io.beacon.security.core.SecurityState;
import io.beacon.security.proto.v1.AttributeValue;
import io.beacon.security.proto.v1.Finding;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class WireMapperTest {
  @Test
  void credentialsInJvmConfigurationCannotEnterTheWireResource() {
    AttributeKey<List<String>> args = stringArrayKey("process.command_args");
    Attributes sdk =
        Attributes.builder()
            .put("service.name", "orders")
            .put(
                args,
                asList(
                    "java",
                    "-Dbeacon.security.exporter.headers=Authorization=Bearer secret-fixture-key",
                    "app.jar"))
            .put(
                "process.command_line",
                "java -Dbeacon.security.exporter.headers=Authorization=Bearer secret-fixture-key app.jar")
            .build();
    WireMapper.configureResource(sdk);
    assertThat(WireMapper.context().toString()).doesNotContain("secret-fixture-key");
    assertThat(WireMapper.context().getResource().getAttributesList())
        .anySatisfy(
            row -> {
              assertThat(row.getKey()).isEqualTo("process.command_args");
              assertThat(row.getValue().getArrayValue().getValuesCount()).isEqualTo(3);
              assertThat(row.getValue().getArrayValue().getValues(0).getStringValue())
                  .isEqualTo("java");
              assertThat(row.getValue().getArrayValue().getValues(2).getStringValue())
                  .isEqualTo("app.jar");
            });
    assertThat(sdk.get(args))
        .contains("-Dbeacon.security.exporter.headers=Authorization=Bearer secret-fixture-key");
  }

  @AfterEach
  void resetResource() {
    WireMapper.configureResource(Attributes.empty());
  }

  @Test
  void retainsNativeNanosecondsAndOptionalZerosWithoutInventingTraceCorrelation()
      throws IOException {
    Map<String, Object> event = WireTransportTest.finding("native");
    event.put("request", map("status_code", 0));
    event.put("sources", singletonList(map("id", "source", "value_length", 0)));
    event.put("propagation", singletonList(map("id", 1, "parent_id", 0)));
    event.put(
        "ranges",
        singletonList(
            map("source_id", "source", "start", 0L, "end", 0L, "unit", "utf16_code_unit")));
    Finding finding = WireMapper.finding(event);
    assertThat(finding.getTimeUnixNano()).isEqualTo(1796698800123456789L);
    assertThat(finding.getRequest().hasStatusCode()).isTrue();
    assertThat(finding.getRequest().getStatusCode()).isZero();
    assertThat(finding.getEvidence().getSources(0).hasValueLength()).isTrue();
    assertThat(finding.getEvidence().getPropagation(0).hasParentId()).isTrue();
    assertThat(finding.getEvidence().getRanges(0).hasEnd()).isTrue();
    assertThat(finding.hasSink()).isTrue();
    assertThat(finding.hasCoverage()).isTrue();
    assertThat(finding.hasTrace()).isFalse();
    assertThat(WireMapper.finding(event)).isEqualTo(finding);
  }

  @Test
  void preservesTypedSdkResourceAndEmptyArrayPositions() {
    WireMapper.configureResource(
        Attributes.builder()
            .put("service.name", "orders")
            .put("workers", 4L)
            .put("canary", true)
            .put(stringArrayKey("regions"), asList("east", "west"))
            .build());
    assertThat(WireMapper.context().getResource().getAttributesList())
        .anySatisfy(
            row -> {
              assertThat(row.getKey()).isEqualTo("workers");
              assertThat(row.getValue().getValueCase())
                  .isEqualTo(AttributeValue.ValueCase.INT_VALUE);
              assertThat(row.getValue().getIntValue()).isEqualTo(4);
            });
    AttributeValue array = WireMapper.attribute(asList(null, "tail"));
    assertThat(array.getArrayValue().getValuesCount()).isEqualTo(2);
    assertThat(array.getArrayValue().getValues(0).getValueCase())
        .isEqualTo(AttributeValue.ValueCase.VALUE_NOT_SET);
    assertThat(array.getArrayValue().getValues(1).getStringValue()).isEqualTo("tail");
  }

  @ParameterizedTest
  @ValueSource(strings = {"unknown", "no_evidence", "suspected"})
  void keepsValidAttackStatusesIncludingAnEmptyReason(String status) throws IOException {
    Map<String, Object> event = WireTransportTest.finding("status");
    event.put("attack_evidence", map("status", status, "reason", ""));
    Finding finding = WireMapper.finding(event);
    assertThat(finding.getAttackEvidence().getStatus()).isEqualTo(status);
    assertThat(finding.getAttackEvidence().getReason()).isEmpty();
  }

  @Test
  void unavailableAnalysisIsUnknownButExplicitInvalidInputIsRejected() throws IOException {
    Map<String, Object> event = WireTransportTest.finding("status");
    event.remove("attack_evidence");
    assertThat(WireMapper.finding(event).getAttackEvidence().getReason())
        .isEqualTo("analysis_unavailable");
    for (Object value :
        asList(
            null,
            "unknown",
            map(),
            map("status", ""),
            map("status", "bad"),
            map("status", "unknown", "reason", 1))) {
      event.put("attack_evidence", value);
      assertThatThrownBy(() -> WireMapper.finding(event))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void correlatedSpanIsTheInvocationSpanAndDoesNotChangeFindingIdentity() throws IOException {
    Map<String, Object> event = WireTransportTest.finding("trace");
    event.put("trace_id", "0123456789abcdef0123456789abcdef");
    event.put("server_span_id", "1111111111111111");
    event.put("current_span_id", "2222222222222222");
    event.put("trace_flags", 0);
    Finding finding = WireMapper.finding(event);
    assertThat(finding.getTrace().getSpanId()).isEqualTo("2222222222222222");
    assertThat(finding.getTrace().getTraceFlags()).isZero();
    assertThat(finding.getFindingId()).isEqualTo("finding-fixture");
    event.remove("current_span_id");
    assertThat(WireMapper.finding(event).getTrace().getSpanId()).isEmpty();
  }

  @Test
  void mapsRealCollectedStructuralFlowWithoutRawValues() throws IOException {
    try (SecurityState state = new SecurityState()) {
      String value = new String("private-request-value");
      state.source(value, "http.parameter", "id", "fixture:source");
      Map<String, Object> event =
          state.evidence(
              "sql_injection",
              "sql_template",
              "Statement.execute",
              "fixture:sink",
              state.marks(value),
              "",
              AttackEvidence.suspected("tainted_sql_structure"));
      Finding finding = WireMapper.finding(event);
      assertThat(finding.getEvidence().getSourcesList()).hasSize(1);
      assertThat(finding.getEvidence().getRanges(0).getUnit()).isEqualTo("utf16_code_unit");
      assertThat(finding.toString()).doesNotContain(value);
      assertThat(finding.getAttackEvidence().getStatus()).isEqualTo("suspected");
    }
  }
}
