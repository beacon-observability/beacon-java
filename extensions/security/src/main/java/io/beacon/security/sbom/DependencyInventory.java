/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.sbom;

import static io.beacon.security.core.Values.map;
import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.CodedOutputStream;
import io.beacon.security.core.Events;
import io.beacon.security.core.SecurityLogRecord;
import io.beacon.security.core.Settings;
import io.beacon.security.exporter.SnapshotHash;
import io.beacon.security.exporter.WireMapper;
import io.beacon.security.proto.v1.Component;
import io.beacon.security.proto.v1.PublishSbomRequest;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

final class DependencyInventory {
  private static final ObjectMapper json = new ObjectMapper();

  private DependencyInventory() {}

  // CycloneDX properties and hashes are validated as lists of objects before publication.
  @SuppressWarnings("unchecked")
  static List<Map<String, Object>> dependencies(Iterable<Map<String, Object>> records)
      throws IOException {
    Map<String, Map<String, Object>> unique = new TreeMap<>();
    for (Map<String, Object> record : records) {
      boolean loaded = false;
      for (Map<String, Object> property :
          (List<Map<String, Object>>) record.getOrDefault("properties", emptyList())) {
        loaded |=
            "beacon:security:sbom:loaded".equals(property.get("name"))
                && "true".equals(property.get("value"));
      }
      if (!loaded || !"library".equals(record.get("type"))) {
        continue;
      }
      Map<String, Object> row = dependency(record);
      unique.put(json.writeValueAsString(row), row);
    }
    return new ArrayList<>(unique.values());
  }

  static List<Map<String, Object>> events(
      Map<String, Object> event, List<Map<String, Object>> dependencies) throws IOException {
    return events(event, dependencies, 0);
  }

  static List<Map<String, Object>> events(
      Map<String, Object> event, List<Map<String, Object>> dependencies, int wireMaximum)
      throws IOException {
    boolean remoteEnabled = wireMaximum > 0;
    Map<String, Object> envelope = Events.record(event);
    envelope.put("event_name", "beacon.security.sbom.inventory");
    envelope.put("part_index", Integer.MAX_VALUE);
    envelope.put("part_count", Integer.MAX_VALUE);
    envelope.put("dependencies", emptyList());
    List<Component> wireDependencies = new ArrayList<>();
    for (Map<String, Object> row : dependencies) {
      wireDependencies.add(WireMapper.component(row));
    }
    String collectionId = "collection-" + UUID.randomUUID();
    envelope.put("_wire_collection_id", collectionId);
    envelope.put("_wire_snapshot_hash", SnapshotHash.hash(wireDependencies));
    envelope.put("_wire_event_id", collectionId + "-2147483646");
    // Reserve length-prefix growth around the nested snapshot/request. Each
    // component contributes its exact tag, length and serialized message bytes.
    int wireOverhead = remoteEnabled ? wireSize(envelope, emptyList()) + 10 : 0;
    if (remoteEnabled && wireOverhead > wireMaximum) {
      throw new IOException("dependency_snapshot_envelope_exceeds_wire_budget");
    }
    int maximum =
        Math.min(
            Settings.limit("beacon.security.evidence.max.bytes", 65536),
            Settings.limit("beacon.security.export.sbom.bytes-per-second", 262144));
    int overhead = SecurityLogRecord.encodeBody(json, envelope).length;
    if (overhead > maximum) {
      throw new IOException("dependency_snapshot_envelope_exceeds_budget");
    }
    List<List<Map<String, Object>>> chunks = new ArrayList<>();
    List<Map<String, Object>> chunk = new ArrayList<>();
    chunks.add(chunk);
    int bytes = overhead;
    int wireBytes = wireOverhead;
    for (int dependencyIndex = 0; dependencyIndex < dependencies.size(); dependencyIndex++) {
      Map<String, Object> row = dependencies.get(dependencyIndex);
      // Rows are embedded once in the compact Body, not escaped inside a message string.
      int size = json.writeValueAsBytes(row).length;
      if (overhead + size > maximum) {
        throw new IOException("dependency_snapshot_item_exceeds_budget");
      }
      int componentSize = wireDependencies.get(dependencyIndex).getSerializedSize();
      int wireSize =
          CodedOutputStream.computeTagSize(9)
              + CodedOutputStream.computeUInt32SizeNoTag(componentSize)
              + componentSize;
      if (bytes + size + (chunk.isEmpty() ? 0 : 1) > maximum
          || (remoteEnabled && wireBytes + wireSize > wireMaximum)) {
        chunk = new ArrayList<>();
        chunks.add(chunk);
        bytes = overhead;
        wireBytes = wireOverhead;
      }
      if (remoteEnabled && wireOverhead + wireSize > wireMaximum) {
        throw new IOException("dependency_snapshot_item_exceeds_wire_budget");
      }
      bytes += size + (chunk.isEmpty() ? 0 : 1);
      wireBytes += wireSize;
      chunk.add(row);
    }
    List<Map<String, Object>> result = new ArrayList<>();
    for (int index = 0; index < chunks.size(); index++) {
      Map<String, Object> part = new LinkedHashMap<>(envelope);
      part.put("_wire_event_id", collectionId + "-" + index);
      part.put("dependencies", chunks.get(index));
      if (chunks.size() > 1) {
        part.put("part_index", index);
        part.put("part_count", chunks.size());
      } else {
        part.remove("part_index");
        part.remove("part_count");
      }
      result.add(part);
    }
    return result;
  }

  private static int wireSize(Map<String, Object> envelope, List<Map<String, Object>> dependencies)
      throws IOException {
    Map<String, Object> probe = new LinkedHashMap<>(envelope);
    probe.put("dependencies", dependencies);
    probe.put("part_index", Integer.MAX_VALUE - 1);
    return PublishSbomRequest.newBuilder()
        .setContext(WireMapper.context())
        .setSnapshot(WireMapper.snapshot(probe))
        .build()
        .getSerializedSize();
  }

  static Map<String, Object> dependency(Map<String, Object> record) {
    String group = String.valueOf(record.getOrDefault("group", ""));
    String artifact = String.valueOf(record.getOrDefault("name", ""));
    String version = String.valueOf(record.getOrDefault("version", ""));
    String name = (group.isEmpty() ? "" : group + ":") + artifact;
    return map(
        "name", name,
        "version", version,
        "hash", identityHash(name, version));
  }

  static String identityHash(String name, String version) {
    try {
      // This MD5 is a coordinate deduplication key, never an artifact-integrity checksum.
      return io.beacon.security.sbom.Component.hex(
          MessageDigest.getInstance("MD5").digest(json.writeValueAsBytes(asList(name, version))));
    } catch (IOException | NoSuchAlgorithmException error) {
      throw new IllegalStateException("Unable to encode dependency coordinates", error);
    }
  }
}
