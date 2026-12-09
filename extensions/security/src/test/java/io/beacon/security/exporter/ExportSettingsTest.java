/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Properties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ExportSettingsTest {
  private Properties previous;

  @BeforeEach
  void capture() {
    previous = (Properties) System.getProperties().clone();
  }

  @AfterEach
  void restore() {
    for (String key : new ArrayList<>(System.getProperties().stringPropertyNames())) {
      if (key.startsWith("beacon.security.")) {
        if (previous.containsKey(key)) {
          System.setProperty(key, previous.getProperty(key));
        } else {
          System.clearProperty(key);
        }
      }
    }
  }

  @Test
  void signalOverridesAreFullUrlsAndDisablementIsIndependent() {
    System.setProperty("beacon.security.exporter.mode", "http");
    System.setProperty("beacon.security.exporter.endpoint", "http://localhost:9529/ingest/");
    System.setProperty(
        "beacon.security.findings.exporter.endpoint", "http://localhost:9999/custom");
    assertThat(new ExportSettings(false).endpoint.toString())
        .isEqualTo("http://localhost:9999/custom");
    assertThat(new ExportSettings(true).endpoint.toString())
        .isEqualTo("http://localhost:9529/ingest/v1/security/sbom/snapshots");
    System.setProperty("beacon.security.sbom.exporter.enabled", "false");
    assertThat(new ExportSettings(true).endpoint).isNull();
    assertThat(new ExportSettings(false).endpoint).isNotNull();
  }

  @Test
  void defaultModeAndMissingEndpointDoNotFallBackToLogs() {
    assertThat(new ExportSettings(false).mode).isEqualTo("none");
    assertThat(new ExportSettings(false).endpoint).isNull();
    System.setProperty("beacon.security.exporter.mode", "grpc");
    assertThat(new ExportSettings(true).endpoint).isNull();
  }

  @Test
  void commonRequestByteLimitUsesTheCanonicalConfigurationDefaultForBothSignals() {
    assertThat(new ExportSettings(false).maxBytes).isEqualTo(1048576);
    assertThat(new ExportSettings(true).maxBytes).isEqualTo(1048576);
  }

  @ParameterizedTest
  @CsvSource({
    "mode, broken",
    "compression, brotli",
    "timeout_ms, 0",
    "retry.max_attempts, -1",
    "retry.max_elapsed_ms, secret-value",
    "batch.max_bytes, nope",
    "headers, authorization=private-%E4%B8%AD",
    "headers, authorization=private-%C2%85"
  })
  void invalidConfigurationFailsClosedWithoutEchoingValues(String key, String value) {
    System.setProperty("beacon.security.exporter." + key, value);
    assertThatThrownBy(() -> new ExportSettings(false))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageNotContaining(value);
  }

  @Test
  void grpcRejectsRpcPathsAndUriErrorsDoNotRetainCredentials() {
    System.setProperty("beacon.security.exporter.mode", "grpc");
    System.setProperty("beacon.security.exporter.endpoint", "http://localhost:4317/service/method");
    assertThatThrownBy(() -> new ExportSettings(false))
        .isInstanceOf(IllegalArgumentException.class);
    System.setProperty(
        "beacon.security.exporter.endpoint", "http://private-user:private-password@localhost:4317");
    assertThatThrownBy(() -> new ExportSettings(false))
        .hasMessageNotContaining("private-password")
        .hasNoCause();
    System.setProperty("beacon.security.exporter.endpoint", "http://private-password@ malformed");
    assertThatThrownBy(() -> new ExportSettings(false))
        .hasMessageNotContaining("private-password")
        .hasNoCause();
  }
}
