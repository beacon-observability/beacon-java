/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static io.beacon.security.core.Values.map;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.Arrays.asList;
import static java.util.Collections.emptyList;
import static java.util.Collections.emptyMap;
import static java.util.Collections.singletonList;
import static java.util.concurrent.TimeUnit.MILLISECONDS;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.beacon.security.core.Identity;
import io.beacon.security.core.SecurityState;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.context.Context;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EvidenceExporterTest {
  private static final String[] SETTINGS = {
    "beacon.security.exporter.mode",
    "beacon.security.exporter.endpoint",
    "beacon.security.enabled",
    "beacon.security.export.no-evidence.enabled",
    "beacon.security.export.queue.size",
    "beacon.security.export.sbom.queue.size",
    "beacon.security.export.security.events-per-second",
    "beacon.security.export.security.bytes-per-second",
    "beacon.security.export.sbom.events-per-second",
    "beacon.security.export.sbom.bytes-per-second",
    "beacon.security.evidence.max.bytes",
    "beacon.security.evidence.file",
    "beacon.security.evidence.file.max.bytes",
    "beacon.security.evidence.file.backups",
    "beacon.security.export.close.timeout.millis",
    "beacon.security.local-output.enabled",
    "beacon.security.output"
  };

  private final Map<String, String> previousSettings = new HashMap<>();
  private final ObjectMapper json = new ObjectMapper();

  @Test
  void suspectedFindingsKeepTheReservedRateBudget(@TempDir Path temp) throws Exception {
    Path file = temp.resolve("priority.jsonl");
    System.setProperty("beacon.security.evidence.file", file.toString());
    AtomicLong clock = new AtomicLong();
    EvidenceExporter exporter = new EvidenceExporter(clock::get);
    try {
      for (int index = 0; index < 120; index++) {
        exporter.emit(WireTransportTest.finding("ordinary-" + index), Context.root(), true);
      }
      assertThat(await(() -> counter(exporter.delivery(), "security.budget_exceeded") > 0, 5000))
          .isTrue();
      Map<String, Object> suspected = WireTransportTest.finding("attack-upgrade");
      suspected.put("attack_evidence", map("status", "suspected"));
      exporter.emit(suspected, Context.root(), true);
      assertThat(
              await(
                  () -> {
                    try {
                      return new String(Files.readAllBytes(file), UTF_8).contains("attack-upgrade");
                    } catch (IOException ignored) {
                      return false;
                    }
                  },
                  5000))
          .isTrue();
      exporter.close();
      clock.set(SECONDS.toNanos(61));
      assertThat(exporter.delivery().get("security_loss_recent")).isEqualTo(false);
      assertThat(exporter.dropped()).isPositive();
    } finally {
      exporter.close();
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"none", "http", "invalid"})
  void localDiagnosticsSurviveDisabledOrMisconfiguredRemote(String mode, @TempDir Path temp)
      throws IOException {
    System.setProperty("beacon.security.exporter.mode", mode);
    System.setProperty("beacon.security.evidence.file", temp.resolve("evidence.jsonl").toString());
    EvidenceExporter exporter = new EvidenceExporter();
    exporter.emit(WireTransportTest.finding("local"), Context.root(), true);
    exporter.close();
    Map<?, ?> record =
        json.readValue(Files.readAllLines(temp.resolve("evidence.jsonl")).get(0), Map.class);
    assertThat(((Map<?, ?>) record.get("attributes")).get("event_id")).isEqualTo("local");
    assertThat(record.get("time_unix_nano")).isEqualTo("1796698800123456789");
    assertThat(record.get("body").toString())
        .doesNotContain("_wire_", "collection_id", "snapshot_hash");
    assertThat(exporter.delivery().get("backend_acknowledgement")).isEqualTo("unknown");
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void filtersNoEvidenceBeforeQueueAdmissionWithoutCountingLoss(boolean include, @TempDir Path temp)
      throws IOException {
    System.setProperty("beacon.security.export.no-evidence.enabled", Boolean.toString(include));
    System.setProperty("beacon.security.evidence.file", temp.resolve("filtered.jsonl").toString());
    EvidenceExporter exporter = new EvidenceExporter();
    for (String status : asList("unknown", "no_evidence", "suspected")) {
      Map<String, Object> event = WireTransportTest.finding(status);
      event.put("attack_evidence", map("status", status));
      assertThat(exporter.emit(event, Context.root(), true))
          .isEqualTo(include || !status.equals("no_evidence"));
    }
    exporter.close();
    assertThat(counter(exporter.delivery(), "security.queued")).isEqualTo(include ? 3 : 2);
    assertThat(Files.readAllLines(temp.resolve("filtered.jsonl"))).hasSize(include ? 3 : 2);
    assertThat(exporter.dropped()).isZero();
  }

  @Test
  void rejectsExplicitInvalidAttackEvidenceBeforeQueueAdmission() {
    EvidenceExporter exporter = new EvidenceExporter();
    try {
      Map<String, Object> event = WireTransportTest.finding("invalid");
      event.put("attack_evidence", map("status", "invalid"));
      assertThat(exporter.emit(event, Context.root(), true)).isFalse();
      assertThat(counter(exporter.delivery(), "security.queued")).isZero();
      assertThat(counter(exporter.delivery(), "security.invalid_event")).isEqualTo(1);
    } finally {
      exporter.close();
    }
  }

  @Test
  void truncatesStructuralEvidenceButRetainsFindingAndQualityFlags(@TempDir Path temp)
      throws IOException {
    Path file = temp.resolve("truncated.jsonl");
    System.setProperty("beacon.security.evidence.file", file.toString());
    System.setProperty("beacon.security.evidence.max.bytes", "2048");
    Map<String, Object> event = WireTransportTest.finding("large");
    event.put("stack", singletonList(repeat('x', 4000)));
    EvidenceExporter exporter = new EvidenceExporter();
    exporter.emit(event, Context.root(), true);
    exporter.close();
    Map<?, ?> record = json.readValue(Files.readAllLines(file).get(0), Map.class);
    Map<?, ?> body = json.readValue(record.get("body").toString(), Map.class);
    assertThat(body.get("finding_id")).isEqualTo("finding-fixture");
    assertThat(body.get("truncated")).isEqualTo(true);
    assertThat(body.get("evidence_sampled")).isEqualTo(false);
    assertThat(body.get("truncation_reason")).isEqualTo("record_byte_limit");
    assertThat(body.containsKey("stack")).isFalse();
    assertThat(record.get("body").toString().getBytes(UTF_8).length).isLessThanOrEqualTo(2048);
  }

  @BeforeEach
  void captureSettings() {
    for (String key : SETTINGS) {
      previousSettings.put(key, System.getProperty(key));
    }
    System.setProperty("beacon.security.local-output.enabled", "true");
    System.setProperty("beacon.security.exporter.mode", "none");
    GlobalOpenTelemetry.resetForTest();
  }

  @AfterEach
  void restoreSettings() {
    GlobalOpenTelemetry.resetForTest();
    Identity.configure(emptyMap());
    for (String key : SETTINGS) {
      String value = previousSettings.get(key);
      if (value == null) {
        System.clearProperty(key);
      } else {
        System.setProperty(key, value);
      }
    }
  }

  @Test
  void enforcesIndependentPerChannelBudgets(@TempDir Path temp) throws Exception {
    System.setProperty("beacon.security.output", temp.resolve("ledger").toString());
    System.setProperty("beacon.security.export.security.events-per-second", "1");
    System.setProperty("beacon.security.export.sbom.events-per-second", "1");
    System.setProperty("beacon.security.export.security.bytes-per-second", "65536");
    System.setProperty("beacon.security.export.sbom.bytes-per-second", "65536");
    EvidenceExporter exporter = new EvidenceExporter();
    try {
      for (int i = 0; i < 3; i++) {
        emit(
            exporter,
            map("event_name", "beacon.security.finding", "index", i),
            Context.root(),
            false);
        emit(
            exporter,
            map(
                "event_name",
                "beacon.security.sbom.inventory",
                "dependencies",
                emptyList(),
                "index",
                i),
            Context.root(),
            false);
      }
      assertTrue(await(() -> counter(exporter.delivery(), "security.budget_exceeded") > 0, 5000));
      assertTrue(await(() -> counter(exporter.delivery(), "sbom.processed") == 3, 5000));
      assertTrue(counter(exporter.delivery(), "sbom.budget_deferred") > 0);
      assertEquals(0, counter(exporter.delivery(), "sbom.budget_exceeded"));
    } finally {
      exporter.close();
    }
  }

  @Test
  void enforcesPerChannelByteBudgets(@TempDir Path temp) throws Exception {
    System.setProperty("beacon.security.output", temp.resolve("ledger").toString());
    System.setProperty("beacon.security.export.security.events-per-second", "100");
    System.setProperty("beacon.security.export.sbom.events-per-second", "100");
    System.setProperty("beacon.security.export.security.bytes-per-second", "256");
    System.setProperty("beacon.security.export.sbom.bytes-per-second", "256");
    EvidenceExporter exporter = new EvidenceExporter();
    try {
      for (int i = 0; i < 4; i++) {
        emit(
            exporter,
            map("event_name", "beacon.security.finding", "payload", repeat('b', 200)),
            Context.root(),
            false);
        emit(
            exporter,
            map(
                "event_name",
                "beacon.security.sbom.inventory",
                "dependencies",
                singletonList(map("name", repeat('s', 200), "version", "1"))),
            Context.root(),
            false);
      }
      assertTrue(await(() -> counter(exporter.delivery(), "security.budget_exceeded") > 0, 5000));
      assertTrue(await(() -> counter(exporter.delivery(), "sbom.budget_exceeded") > 0, 5000));
    } finally {
      exporter.close();
    }
  }

  @Test
  void rotatesEvidenceFilesWithinBackupLimit(@TempDir Path temp) throws Exception {
    System.setProperty("beacon.security.evidence.file.max.bytes", "256");
    System.setProperty("beacon.security.evidence.file.backups", "2");
    Path file = temp.resolve("rotating.jsonl");
    System.setProperty("beacon.security.evidence.file", file.toString());
    EvidenceExporter exporter = new EvidenceExporter();
    try {
      for (int i = 0; i < 30; i++) {
        emit(
            exporter,
            map("event_name", "beacon.security.finding", "index", i, "payload", repeat('r', 80)),
            Context.root(),
            true);
      }
    } finally {
      exporter.close();
    }

    assertTrue(Files.exists(file));
    assertTrue(Files.exists(temp.resolve("rotating.jsonl.1")));
    assertTrue(Files.exists(temp.resolve("rotating.jsonl.2")));
    for (Path candidate :
        asList(file, temp.resolve("rotating.jsonl.1"), temp.resolve("rotating.jsonl.2"))) {
      for (String line : Files.readAllLines(candidate, UTF_8)) {
        assertNotNull(json.readValue(line, Map.class));
      }
    }
  }

  @Test
  void anUnwritableEvidenceDirectoryDoesNotBreakTheCaller(@TempDir Path temp) throws Exception {
    Path parent = temp.resolve("unwritable");
    Files.createDirectories(parent);
    Path file = parent.resolve("evidence.jsonl");
    Set<PosixFilePermission> writable = PosixFilePermissions.fromString("rwx------");
    Set<PosixFilePermission> readOnly = PosixFilePermissions.fromString("r-x------");
    try {
      Files.setPosixFilePermissions(parent, readOnly);
    } catch (UnsupportedOperationException error) {
      return;
    }
    try {
      assumeTrue(!Files.isWritable(parent), "requires a non-root POSIX test process");
      System.setProperty("beacon.security.evidence.file", file.toString());
      EvidenceExporter exporter = new EvidenceExporter();
      try {
        emit(exporter, map("event_name", "beacon.security.finding"), Context.root(), true);
      } finally {
        exporter.close();
      }
      assertFalse(Files.exists(file));
    } finally {
      Files.setPosixFilePermissions(parent, writable);
    }
  }

  @Test
  void closeDeadlineCoversABlockedMonitorAndRepeatedClose(@TempDir Path temp) throws Exception {
    System.setProperty("beacon.security.output", temp.toString());
    System.setProperty("beacon.security.export.close.timeout.millis", "60");
    Path control = temp.resolve("control.json");
    Files.write(
        control,
        json.writeValueAsBytes(
            map(
                "revision",
                "start",
                "run",
                map(
                    "run_id",
                    "closing",
                    "case_id",
                    "closing",
                    "rule",
                    "sql_injection",
                    "expires_at",
                    Instant.now().plusSeconds(60).toString(),
                    "conditions",
                    map("suite", "close", "fixture", "close", "expected_requests", 1)))));
    EvidenceExporter exporter = new EvidenceExporter();
    exporter.ledger().tick(exporter.delivery(), true);
    SecurityState request = new SecurityState();
    exporter.ledger().begin(request);
    exporter.ledger().end(request);
    request.close();
    Files.write(control, json.writeValueAsBytes(map("revision", "stop")));
    exporter.ledger().tick(exporter.delivery(), true);
    ExecutorService thread = Executors.newSingleThreadExecutor();
    try {
      synchronized (exporter.ledger()) {
        thread.submit(exporter::close).get(1, SECONDS);
        thread.submit(exporter::close).get(1, SECONDS);
        assertEquals(1L, counter(exporter.delivery(), "beacon.security.shutdown_failed"));
      }
      assertTrue(
          await(
              () -> {
                try {
                  Map<?, ?> health =
                      json.readValue(Files.readAllBytes(temp.resolve("health.json")), Map.class);
                  return ((Number) health.get("delivery_loss")).longValue() > 0;
                } catch (IOException error) {
                  return false;
                }
              },
              3000));
      Map<?, ?> run =
          (Map<?, ?>)
              ((List<?>)
                      json.readValue(Files.readAllBytes(temp.resolve("runs.json")), Map.class)
                          .get("runs"))
                  .get(0);
      assertTrue(((Number) run.get("delivery_loss")).longValue() > 0);
      assertTrue(((Number) run.get("incomplete_requests")).longValue() > 0);
    } finally {
      exporter.close();
      awaitMonitorTermination(exporter);
      thread.shutdownNow();
      assertTrue(thread.awaitTermination(2, SECONDS));
    }
  }

  private static void awaitMonitorTermination(EvidenceExporter exporter) throws Exception {
    Field field = EvidenceExporter.class.getDeclaredField("monitor");
    field.setAccessible(true);
    assertTrue(((ExecutorService) field.get(exporter)).awaitTermination(3, SECONDS));
  }

  private static void emit(
      EvidenceExporter exporter, Map<String, Object> event, Context context, boolean evidence) {
    Map<String, Object> valid = new LinkedHashMap<>(event);
    if ("beacon.security.finding".equals(valid.get("event_name"))) {
      valid.putIfAbsent("occurrence_id", "ev-test-occurrence");
    }
    exporter.emit(valid, context, evidence);
  }

  private static String repeat(char value, int count) {
    StringBuilder result = new StringBuilder(count);
    for (int i = 0; i < count; i++) {
      result.append(value);
    }
    return result.toString();
  }

  @SuppressWarnings("unchecked")
  private static long counter(Map<String, Object> delivery, String key) {
    Object counters = delivery.get("counters");
    if (!(counters instanceof Map)) {
      return 0;
    }
    Object value = ((Map<String, Object>) counters).get(key);
    return value instanceof Number ? ((Number) value).longValue() : 0;
  }

  private static boolean await(BooleanSupplier condition, long timeoutMillis)
      throws InterruptedException {
    long deadline = System.nanoTime() + MILLISECONDS.toNanos(timeoutMillis);
    do {
      if (condition.getAsBoolean()) {
        return true;
      }
      Thread.sleep(25);
    } while (System.nanoTime() < deadline);
    return condition.getAsBoolean();
  }
}
