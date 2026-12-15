/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.util.Collections.emptyList;
import static java.util.Collections.singletonList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.argumentSet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.Message;
import com.google.protobuf.UnknownFieldSet;
import com.google.protobuf.util.JsonFormat;
import io.beacon.security.proto.v1.Component;
import io.beacon.security.proto.v1.ExportFindingsRequest;
import io.beacon.security.proto.v1.Finding;
import io.beacon.security.proto.v1.PartialSuccess;
import io.beacon.security.proto.v1.PublishSbomRequest;
import io.beacon.security.proto.v1.RejectedEvent;
import io.beacon.security.proto.v1.SbomSnapshot;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class WireConformanceTest {
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final String ROOT = "/security-wire-v1/";

  @ParameterizedTest
  @MethodSource("requests")
  void decodesSharedBytesAndRetainsKnownTypesAndPresence(JsonNode vector) throws IOException {
    String name = vector.get("name").asText();
    boolean finding = vector.get("type").asText().endsWith("ExportFindingsRequest");
    byte[] bytes = bytes(name + "/request.bin");
    Message decoded =
        finding ? ExportFindingsRequest.parseFrom(bytes) : PublishSbomRequest.parseFrom(bytes);
    Message.Builder expected =
        finding ? ExportFindingsRequest.newBuilder() : PublishSbomRequest.newBuilder();
    JsonFormat.parser().merge(load(name + "/request.json").toString(), expected);
    assertThat(decoded.toBuilder().setUnknownFields(UnknownFieldSet.getDefaultInstance()).build())
        .isEqualTo(expected.build());
    assertThat(decoded.getParserForType().parseFrom(decoded.toByteArray())).isEqualTo(decoded);
    FixtureReceiver receiver = new FixtureReceiver();
    List<String> rejected =
        finding
            ? receiver.apply((ExportFindingsRequest) decoded)
            : receiver.apply((PublishSbomRequest) decoded);
    JsonNode response = load(name + "/response.json").path("partial_success");
    assertThat(response.path("rejected_events").asInt()).isEqualTo(rejected.size());
    List<String> expectedIds = new ArrayList<>();
    for (JsonNode row : response.path("rejected")) {
      expectedIds.add(row.path("event_id").asText(""));
      assertThat(row.path("code").asText()).isEqualTo("invalid_event");
      assertThat(row.path("retryable").booleanValue()).isFalse();
    }
    assertThat(rejected).containsExactlyInAnyOrderElementsOf(expectedIds);
    boolean valid = true;
    if (finding) {
      for (Finding row : ((ExportFindingsRequest) decoded).getFindingsList()) {
        try {
          WireMapper.validate(row);
        } catch (IllegalArgumentException invalid) {
          valid = false;
        }
      }
    } else {
      try {
        WireMapper.validate(((PublishSbomRequest) decoded).getSnapshot());
      } catch (IllegalArgumentException invalid) {
        valid = false;
      }
    }
    assertThat(valid).isEqualTo(vector.get("valid").asBoolean());
  }

  private static Stream<Arguments> requests() throws IOException {
    return arguments(load("manifest.json").get("vectors"));
  }

  @ParameterizedTest
  @MethodSource("hashes")
  void hashesFullCollectionUsingCanonicalUtf8(JsonNode vector) throws IOException {
    List<Component> dependencies = components(vector.get("dependencies"));
    assertThat(SnapshotHash.canonical(dependencies))
        .isEqualTo(vector.get("canonical_json").asText());
    assertThat(SnapshotHash.hash(dependencies)).isEqualTo(vector.get("sha256").asText());
    Collections.reverse(dependencies);
    assertThat(SnapshotHash.hash(dependencies)).isEqualTo(vector.get("sha256").asText());
  }

  private static Stream<Arguments> hashes() throws IOException {
    return arguments(load("snapshot-hash-v1.json").get("vectors"));
  }

  @ParameterizedTest
  @MethodSource("invalidHashes")
  void rejectsInvalidCanonicalHashInputs(JsonNode vector) {
    assertThatThrownBy(
            () -> {
              List<Component> dependencies = new ArrayList<>();
              for (JsonNode row : vector.get("dependencies")) {
                @SuppressWarnings("unchecked")
                Map<String, Object> values = JSON.convertValue(row, Map.class);
                dependencies.add(WireMapper.component(values));
              }
              SnapshotHash.hash(dependencies);
            })
        .isInstanceOf(RuntimeException.class);
  }

  private static Stream<Arguments> invalidHashes() throws IOException {
    return arguments(load("snapshot-hash-v1.json").get("invalid_inputs"));
  }

  @ParameterizedTest
  @MethodSource("partials")
  void validatesPartialSuccessAndSelectsOnlyExplicitRetries(JsonNode vector) throws IOException {
    List<String> ids = new ArrayList<>();
    vector.get("request_event_ids").forEach(id -> ids.add(id.asText()));
    PartialSuccess.Builder partial = PartialSuccess.newBuilder();
    JsonFormat.parser()
        .merge(
            vector.get("response").path("partial_success").isMissingNode()
                ? "{}"
                : vector.get("response").get("partial_success").toString(),
            partial);
    if (!vector.get("valid").asBoolean()) {
      assertThatThrownBy(() -> RemoteExporter.rejections(ids, partial.build()))
          .isInstanceOf(IllegalArgumentException.class);
      return;
    }
    Map<String, RejectedEvent> rejected = RemoteExporter.rejections(ids, partial.build());
    List<String> retry = new ArrayList<>();
    List<String> failed = new ArrayList<>();
    for (RejectedEvent row : partial.getRejectedList()) {
      (row.getRetryable() ? retry : failed).add(rejected.get(row.getEventId()).getEventId());
    }
    assertThat(JSON.<JsonNode>valueToTree(retry)).isEqualTo(vector.get("retry_event_ids"));
    assertThat(JSON.<JsonNode>valueToTree(failed)).isEqualTo(vector.get("failed_event_ids"));
  }

  private static Stream<Arguments> partials() throws IOException {
    return arguments(load("partial-success-v1.json").get("vectors"));
  }

  @ParameterizedTest
  @MethodSource("scenarios")
  void receiverAdapterChecksStateAfterEveryStep(JsonNode scenario) throws IOException {
    FixtureReceiver receiver = new FixtureReceiver();
    for (JsonNode step : scenario.get("steps")) {
      String name = step.get("request").asText();
      JsonNode request = load(name + "/request.json");
      JsonNode expected = step.get("expect");
      List<String> rejected;
      if (request.has("findings")) {
        rejected = receiver.apply(ExportFindingsRequest.parseFrom(bytes(name + "/request.bin")));
      } else {
        rejected = receiver.apply(PublishSbomRequest.parseFrom(bytes(name + "/request.bin")));
      }
      assertThat(JSON.<JsonNode>valueToTree(rejected))
          .isEqualTo(expected.get("rejected_event_ids"));
      assertThat(
              JSON.<JsonNode>valueToTree(
                  new ArrayList<>(new TreeMap<>(receiver.findings).keySet())))
          .isEqualTo(expected.get("finding_event_ids"));
      JsonNode inventory = expected.get("inventory");
      if (inventory.isNull()) {
        assertThat(receiver.inventories).isEmpty();
      } else {
        assertThat(receiver.inventories).hasSize(1);
        SbomSnapshot actual = receiver.inventories.values().iterator().next();
        assertThat(actual.getInstanceId()).isEqualTo(inventory.get("instance_id").asText());
        assertThat(actual.getCollectionId()).isEqualTo(inventory.get("collection_id").asText());
        assertThat(actual.getSnapshotHash()).isEqualTo(inventory.get("snapshot_hash").asText());
        assertThat(SnapshotHash.canonical(actual.getDependenciesList()))
            .isEqualTo(SnapshotHash.canonical(components(inventory.get("dependencies"))));
        List<String> eventIds = new ArrayList<>();
        inventory.get("event_ids").forEach(id -> eventIds.add(id.asText()));
        assertThat(receiver.inventoryIds.get(actual.getInstanceId()))
            .containsExactlyInAnyOrderElementsOf(eventIds);
      }
    }
  }

  private static Stream<Arguments> scenarios() throws IOException {
    return arguments(load("receiver-scenarios.json").get("scenarios"));
  }

  private static Stream<Arguments> arguments(JsonNode rows) {
    List<Arguments> result = new ArrayList<>();
    rows.forEach(row -> result.add(argumentSet(row.get("name").asText(), row)));
    return result.stream();
  }

  private static List<Component> components(JsonNode rows) throws IOException {
    List<Component> result = new ArrayList<>();
    for (JsonNode row : rows) {
      Component.Builder value = Component.newBuilder();
      JsonFormat.parser().merge(row.toString(), value);
      result.add(value.build());
    }
    return result;
  }

  private static JsonNode load(String name) throws IOException {
    return JSON.readTree(bytes(name));
  }

  private static byte[] bytes(String name) throws IOException {
    try (InputStream input = WireConformanceTest.class.getResourceAsStream(ROOT + name)) {
      if (input == null) {
        throw new IOException("missing_fixture: " + name);
      }
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      byte[] buffer = new byte[8192];
      int count;
      while ((count = input.read(buffer)) != -1) {
        output.write(buffer, 0, count);
      }
      return output.toByteArray();
    }
  }

  // Test-only semantic adapter. It exercises the production Java codec/hash and
  // validators, without claiming to be DataKit or a backend storage implementation.
  private static final class FixtureReceiver {
    final Map<String, Finding> findings = new LinkedHashMap<>();
    final Map<String, TreeMap<Integer, SbomSnapshot>> parts = new HashMap<>();
    final Map<String, SbomSnapshot> inventories = new LinkedHashMap<>();
    final Map<String, List<String>> inventoryIds = new HashMap<>();

    List<String> apply(ExportFindingsRequest request) {
      List<String> rejected = new ArrayList<>();
      for (Finding row : request.getFindingsList()) {
        try {
          WireMapper.validate(row);
          Finding previous = findings.get(row.getEventId());
          if (previous != null && !previous.equals(row)) {
            throw new IllegalArgumentException("conflicting_event");
          }
          findings.put(row.getEventId(), row);
        } catch (IllegalArgumentException error) {
          rejected.add(row.getEventId());
        }
      }
      return rejected;
    }

    List<String> apply(PublishSbomRequest request) {
      SbomSnapshot row = request.getSnapshot();
      try {
        WireMapper.validate(row);
        SbomSnapshot previous = inventories.get(row.getInstanceId());
        if (previous != null && row.getTimeUnixNano() < previous.getTimeUnixNano()) {
          return emptyList();
        }
        TreeMap<Integer, SbomSnapshot> collection =
            parts.computeIfAbsent(
                row.getInstanceId() + ":" + row.getCollectionId(), ignored -> new TreeMap<>());
        SbomSnapshot duplicate = collection.get(row.getPartIndex());
        if (duplicate != null) {
          if (!duplicate.equals(row)) {
            throw new IllegalArgumentException("conflicting_part");
          }
          return emptyList();
        }
        if (!collection.isEmpty()) {
          SbomSnapshot first = collection.firstEntry().getValue();
          if (first.getTimeUnixNano() != row.getTimeUnixNano()
              || first.hasStartedAtUnixNano() != row.hasStartedAtUnixNano()
              || first.getStartedAtUnixNano() != row.getStartedAtUnixNano()
              || first.hasUptimeMs() != row.hasUptimeMs()
              || first.getUptimeMs() != row.getUptimeMs()
              || first.hasPartCount() != row.hasPartCount()
              || first.getPartCount() != row.getPartCount()
              || !first.getSnapshotHash().equals(row.getSnapshotHash())) {
            throw new IllegalArgumentException("inconsistent_part");
          }
        }
        collection.put(row.getPartIndex(), row);
        if (collection.size() == (row.hasPartCount() ? row.getPartCount() : 1)) {
          SbomSnapshot.Builder complete = row.toBuilder().clearDependencies();
          List<String> ids = new ArrayList<>();
          for (SbomSnapshot part : collection.values()) {
            complete.addAllDependencies(part.getDependenciesList());
            ids.add(part.getEventId());
          }
          if (!SnapshotHash.hash(complete.getDependenciesList()).equals(row.getSnapshotHash())) {
            collection.remove(row.getPartIndex());
            throw new IllegalArgumentException("invalid_snapshot_hash");
          }
          inventories.put(row.getInstanceId(), complete.build());
          inventoryIds.put(row.getInstanceId(), ids);
        }
        return emptyList();
      } catch (IllegalArgumentException error) {
        return singletonList(row.getEventId());
      }
    }
  }
}
