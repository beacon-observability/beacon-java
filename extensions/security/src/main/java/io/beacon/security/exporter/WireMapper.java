/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;
import static java.util.Collections.emptyMap;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.protobuf.ByteString;
import com.google.protobuf.Descriptors.FieldDescriptor;
import com.google.protobuf.Message;
import io.beacon.security.core.Events;
import io.beacon.security.core.Identity;
import io.beacon.security.core.SecurityLogRecord;
import io.beacon.security.proto.v1.ArrayValue;
import io.beacon.security.proto.v1.AttributeValue;
import io.beacon.security.proto.v1.Component;
import io.beacon.security.proto.v1.ExportContext;
import io.beacon.security.proto.v1.Finding;
import io.beacon.security.proto.v1.InstrumentationScope;
import io.beacon.security.proto.v1.KeyValue;
import io.beacon.security.proto.v1.KeyValueList;
import io.beacon.security.proto.v1.ProducerInfo;
import io.beacon.security.proto.v1.Resource;
import io.beacon.security.proto.v1.SbomSnapshot;
import io.opentelemetry.api.common.Attributes;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Projects collected structural evidence onto the fixed Security v1 schema. */
public final class WireMapper {
  private static final Pattern TRACE_ID = Pattern.compile("[0-9a-f]{32}");
  private static final Pattern SPAN_ID = Pattern.compile("[0-9a-f]{16}");
  private static final Pattern SNAPSHOT_HASH = Pattern.compile("[0-9a-f]{64}");
  private static final List<String> REDACTED_ARGUMENTS =
      asList(
          "-Dbeacon.security.exporter.headers=", "-Dbeacon.security.exporter.endpoint=",
          "-Dbeacon.security.findings.exporter.endpoint=",
              "-Dbeacon.security.sbom.exporter.endpoint=",
          "-Dotel.exporter.otlp.headers=", "-Dotel.exporter.otlp.traces.headers=",
          "-Dotel.exporter.otlp.metrics.headers=", "-Dotel.exporter.otlp.logs.headers=",
          "-Dotel.exporter.otlp.endpoint=", "-Dotel.exporter.otlp.traces.endpoint=",
          "-Dotel.exporter.otlp.metrics.endpoint=", "-Dotel.exporter.otlp.logs.endpoint=");
  private static final ObjectMapper JSON = new ObjectMapper();
  private static volatile Attributes resourceAttributes = Attributes.empty();

  private WireMapper() {}

  public static void configureResource(Attributes attributes) {
    resourceAttributes = attributes;
  }

  public static ExportContext context() {
    Resource.Builder resource = Resource.newBuilder();
    Attributes attributes = resourceAttributes;
    attributes.forEach(
        (key, value) ->
            resource.addAttributes(keyValue(key.getKey(), resourceValue(key.getKey(), value))));
    if (resource.getAttributesList().stream()
        .noneMatch(row -> row.getKey().equals("service.name"))) {
      resource.addAttributes(
          keyValue(
              "service.name",
              Identity.resourceAttributes()
                  .getOrDefault("service.name", "unknown-java-application")));
    }
    return ExportContext.newBuilder()
        .setProducer(
            ProducerInfo.newBuilder()
                .setLanguage("java")
                .setLanguageVersion(SecurityLogRecord.JAVA_LANGUAGE_VERSION)
                .setImplementation("beacon-java")
                .setImplementationVersion(Identity.VERSION))
        .setResource(resource)
        .setScope(
            InstrumentationScope.newBuilder().setName(Events.PRODUCT).setVersion(Identity.VERSION))
        .build();
  }

  public static AttributeValue attribute(Object value) {
    AttributeValue.Builder result = AttributeValue.newBuilder();
    if (value == null) {
      return result.build();
    }
    if (value instanceof String) {
      result.setStringValue((String) value);
    } else if (value instanceof Boolean) {
      result.setBoolValue((Boolean) value);
    } else if (value instanceof Float || value instanceof Double) {
      result.setDoubleValue(((Number) value).doubleValue());
    } else if (value instanceof Number) {
      result.setIntValue(((Number) value).longValue());
    } else if (value instanceof byte[]) {
      result.setBytesValue(ByteString.copyFrom((byte[]) value));
    } else if (value instanceof List) {
      ArrayValue.Builder array = ArrayValue.newBuilder();
      for (Object item : (List<?>) value) {
        array.addValues(attribute(item));
      }
      result.setArrayValue(array);
    } else if (value instanceof Map) {
      KeyValueList.Builder values = KeyValueList.newBuilder();
      ((Map<?, ?>) value).forEach((key, item) -> values.addValues(keyValue((String) key, item)));
      result.setKvlistValue(values);
    } else {
      throw new IllegalArgumentException("invalid_resource_value");
    }
    return result.build();
  }

  private static Object resourceValue(String key, Object value) {
    if (!key.startsWith("process.command")) {
      return value;
    }
    if (value instanceof List) {
      List<Object> arguments = new ArrayList<>();
      for (Object argument : (List<?>) value) {
        arguments.add(argument instanceof String ? redactCommand((String) argument) : argument);
      }
      return arguments;
    }
    return value instanceof String ? redactCommand((String) value) : value;
  }

  private static String redactCommand(String value) {
    for (String prefix : REDACTED_ARGUMENTS) {
      if (value.startsWith(prefix)) {
        return prefix + "<redacted>";
      }
      if (value.contains(prefix)) {
        return "<redacted process command>";
      }
    }
    return value;
  }

  private static KeyValue keyValue(String key, Object value) {
    return KeyValue.newBuilder().setKey(key).setValue(attribute(value)).build();
  }

  public static void validateAttackInput(Map<String, Object> event) {
    if (!event.containsKey("attack_evidence")) {
      return;
    }
    Object value = event.get("attack_evidence");
    if (!(value instanceof Map)) {
      throw new IllegalArgumentException("invalid_attack_evidence");
    }
    Map<?, ?> evidence = (Map<?, ?>) value;
    if (!asList("unknown", "no_evidence", "suspected").contains(evidence.get("status"))
        || (evidence.containsKey("reason") && !(evidence.get("reason") instanceof String))) {
      throw new IllegalArgumentException("invalid_attack_evidence");
    }
  }

  public static Finding finding(Map<String, Object> input) throws IOException {
    validateAttackInput(input);
    Map<String, Object> event = Events.exported(Events.record(input));
    SecurityLogRecord metadata = SecurityLogRecord.create(JSON, event, new byte[0]);
    Map<String, Object> wire = new LinkedHashMap<>(event);
    wire.put("event_id", metadata.eventId);
    wire.put("time_unix_nano", metadata.timeUnixNano);
    wire.put("sink", input.getOrDefault("sink", emptyMap()));
    wire.put(
        "coverage",
        select(
            event,
            "evidence_sampled",
            "evidence_sample_reason",
            "collection_complete",
            "coverage_gaps",
            "truncated",
            "truncation_reason"));
    Map<String, Object> evidence = select(event, "sources", "propagation", "ranges", "stack");
    if (!evidence.isEmpty()) {
      wire.put("evidence", evidence);
    }
    if (event.containsKey("trace_id") || event.containsKey("span_id")) {
      wire.put("trace", select(event, "trace_id", "span_id", "trace_flags"));
    }
    if (event.get("component") instanceof Map) {
      wire.put("component", componentMap((Map<?, ?>) event.get("component")));
    }
    Finding.Builder result = Finding.newBuilder();
    merge(result, wire);
    Finding finding = result.build();
    validate(finding);
    return finding;
  }

  public static Component component(Map<?, ?> row) {
    Component.Builder result = Component.newBuilder();
    merge(result, componentMap(row));
    Component value = result.build();
    if (value.getName().isEmpty()) {
      throw new IllegalArgumentException("invalid_component_name");
    }
    return value;
  }

  private static Map<String, Object> componentMap(Map<?, ?> row) {
    Map<String, Object> result = new LinkedHashMap<>();
    for (String key : asList("name", "version", "identity_hash", "artifact_sha256")) {
      if (row.containsKey(key)) {
        if (!(row.get(key) instanceof String)) {
          throw new IllegalArgumentException("invalid_component_field");
        }
        result.put(key, row.get(key));
      }
    }
    if (!result.containsKey("identity_hash") && row.containsKey("hash")) {
      if (!(row.get("hash") instanceof String)) {
        throw new IllegalArgumentException("invalid_component_identity_hash");
      }
      result.put("identity_hash", row.get("hash"));
    }
    return result;
  }

  public static SbomSnapshot snapshot(Map<String, Object> event) throws IOException {
    SecurityLogRecord metadata = SecurityLogRecord.create(JSON, event, new byte[0]);
    SbomSnapshot.Builder result =
        SbomSnapshot.newBuilder()
            .setEventId(text(event, "_wire_event_id", metadata.eventId))
            .setCollectionId(text(event, "_wire_collection_id", "collection-" + metadata.eventId))
            .setTimeUnixNano(metadata.timeUnixNano)
            .setInstanceId(text(event, "instance_id", ""));
    if (event.get("started_at") instanceof String) {
      result.setStartedAtUnixNano(nanos((String) event.get("started_at")));
    }
    if (event.get("uptime_ms") != null) {
      result.setUptimeMs(((Number) event.get("uptime_ms")).longValue());
    }
    if (event.containsKey("part_index")) {
      result.setPartIndex(((Number) event.get("part_index")).intValue());
      result.setPartCount(((Number) event.get("part_count")).intValue());
    }
    for (Object dependency : (List<?>) event.getOrDefault("dependencies", emptyList())) {
      result.addDependencies(component((Map<?, ?>) dependency));
    }
    result.setSnapshotHash(
        text(event, "_wire_snapshot_hash", SnapshotHash.hash(result.getDependenciesList())));
    SbomSnapshot snapshot = result.build();
    validate(snapshot);
    return snapshot;
  }

  public static long nanos(String timestamp) {
    Instant time = Instant.parse(timestamp);
    return Math.addExact(Math.multiplyExact(time.getEpochSecond(), 1000000000L), time.getNano());
  }

  public static void validate(Finding finding) {
    if (finding.getEventId().isEmpty()
        || finding.getTimeUnixNano() <= 0
        || finding.getInstanceId().isEmpty()
        || finding.getFindingId().isEmpty()
        || finding.getFingerprintVersion() != 1
        || finding.getRule().isEmpty()
        || !finding.hasSink()
        || !finding.hasCoverage()
        || !finding.hasAttackEvidence()
        || !asList("unknown", "no_evidence", "suspected")
            .contains(finding.getAttackEvidence().getStatus())
        || (finding.hasComponent() && finding.getComponent().getName().isEmpty())
        || (!finding.getTrace().getTraceId().isEmpty()
            && !TRACE_ID.matcher(finding.getTrace().getTraceId()).matches())
        || (!finding.getTrace().getSpanId().isEmpty()
            && !SPAN_ID.matcher(finding.getTrace().getSpanId()).matches())
        || Integer.compareUnsigned(finding.getTrace().getTraceFlags(), 255) > 0) {
      throw new IllegalArgumentException("invalid_event");
    }
  }

  public static void validate(SbomSnapshot snapshot) {
    boolean multipart = snapshot.hasPartIndex() || snapshot.hasPartCount();
    if (snapshot.getEventId().isEmpty()
        || snapshot.getCollectionId().isEmpty()
        || snapshot.getTimeUnixNano() <= 0
        || snapshot.getInstanceId().isEmpty()
        || !SNAPSHOT_HASH.matcher(snapshot.getSnapshotHash()).matches()
        || (snapshot.hasStartedAtUnixNano() && snapshot.getStartedAtUnixNano() <= 0)
        || snapshot.getDependenciesList().stream().anyMatch(row -> row.getName().isEmpty())
        || (multipart
            && (!snapshot.hasPartCount()
                || !snapshot.hasPartIndex()
                || snapshot.getPartCount() < 2
                || snapshot.getPartIndex() < 0
                || snapshot.getPartIndex() >= snapshot.getPartCount()))
        || (!multipart
            && !SnapshotHash.hash(snapshot.getDependenciesList())
                .equals(snapshot.getSnapshotHash()))) {
      throw new IllegalArgumentException("invalid_event");
    }
  }

  private static String text(Map<String, Object> event, String key, String fallback) {
    return event.containsKey(key) ? (String) event.get(key) : fallback;
  }

  private static Map<String, Object> select(Map<String, Object> event, String... keys) {
    Map<String, Object> result = new LinkedHashMap<>();
    for (String key : keys) {
      if (event.get(key) != null) {
        result.put(key, event.get(key));
      }
    }
    return result;
  }

  // Only fields declared in the generated schema cross the wire. Null optional
  // collector values remain absent; empty maps retain message presence.
  private static void merge(Message.Builder builder, Map<?, ?> fields) {
    for (FieldDescriptor field : builder.getDescriptorForType().getFields()) {
      Object value = fields.get(field.getName());
      if (value == null) {
        continue;
      }
      if (field.isRepeated()) {
        for (Object item : (List<?>) value) {
          builder.addRepeatedField(field, scalar(builder, field, item));
        }
      } else {
        builder.setField(field, scalar(builder, field, value));
      }
    }
  }

  private static Object scalar(Message.Builder parent, FieldDescriptor field, Object value) {
    switch (field.getJavaType()) {
      case MESSAGE:
        Message.Builder nested = parent.newBuilderForField(field);
        merge(nested, (Map<?, ?>) value);
        return nested.build();
      case STRING:
        return (String) value;
      case BOOLEAN:
        return (Boolean) value;
      case INT:
      case LONG:
        BigInteger number = new BigDecimal(value.toString()).toBigIntegerExact();
        switch (field.getType()) {
          case UINT32:
            if (number.signum() < 0 || number.bitLength() > 32) {
              throw new IllegalArgumentException("invalid_uint32");
            }
            return number.intValue();
          case UINT64:
            if (number.signum() < 0 || number.bitLength() > 64) {
              throw new IllegalArgumentException("invalid_uint64");
            }
            return number.longValue();
          default:
            return field.getJavaType() == FieldDescriptor.JavaType.INT
                ? (Object) number.intValueExact()
                : number.longValueExact();
        }
      default:
        throw new IllegalArgumentException("unsupported_security_field");
    }
  }
}
