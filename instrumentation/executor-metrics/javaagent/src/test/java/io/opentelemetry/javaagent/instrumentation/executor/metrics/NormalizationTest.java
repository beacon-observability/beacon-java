/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static io.opentelemetry.instrumentation.executor.metrics.JvmExecutorMetricsAssertions.snapshot;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import io.opentelemetry.instrumentation.executor.metrics.JvmExecutorMetricsAssertions;
import io.opentelemetry.instrumentation.testing.junit.AgentInstrumentationExtension;
import io.opentelemetry.instrumentation.testing.junit.InstrumentationExtension;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadPoolExecutor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class NormalizationTest {
  @RegisterExtension
  static final InstrumentationExtension testing = AgentInstrumentationExtension.create();

  @Test
  void workerName() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(1, r -> new Thread(r, "pool-1-thread-3"));
    try {
      pool.submit(() -> {}).get(10, SECONDS);
      String name =
          JvmExecutorMetricsAssertions.allDigits() ? "pool-*-thread-*" : "pool-1-thread-*";
      if (System.getProperty("otel.config.file") != null) {
        // YAML installs a separate periodic reader, so the testing extension cannot flush it.
        await()
            .atMost(Duration.ofSeconds(30))
            .untilAsserted(
                () ->
                    assertThat(
                            testing.metrics().stream()
                                .filter(
                                    metric -> metric.getName().equals("jvm.executor.thread.count"))
                                .flatMap(metric -> metric.getLongSumData().getPoints().stream()))
                        .anyMatch(
                            point ->
                                name.equals(
                                    point.getAttributes().get(stringKey("jvm.executor.name")))));
      } else {
        Map<String, Long> data = snapshot(testing, name, ThreadPoolExecutor.class.getName(), null);
        assertThat(data).containsKey("thread.count.active");
      }
    } finally {
      pool.shutdownNow();
    }
  }
}
