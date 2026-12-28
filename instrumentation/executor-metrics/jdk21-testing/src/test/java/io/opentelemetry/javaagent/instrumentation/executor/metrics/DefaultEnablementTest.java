/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import static io.opentelemetry.instrumentation.executor.metrics.JvmExecutorMetricsAssertions.snapshot;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.instrumentation.testing.junit.AgentInstrumentationExtension;
import io.opentelemetry.instrumentation.testing.junit.InstrumentationExtension;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class DefaultEnablementTest {
  @RegisterExtension
  static final InstrumentationExtension testing = AgentInstrumentationExtension.create();

  @Test
  void workerName() throws Exception {
    ExecutorService pool =
        Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("orders-2-vt-", 0).factory());
    try {
      pool.submit(() -> {}).get(10, SECONDS);
      String name = "orders-2-vt-*";
      Map<String, Long> data =
          snapshot(testing, name, "java.util.concurrent.ThreadPerTaskExecutor", null);
      if (Boolean.getBoolean("otel.instrumentation.executor-metrics.enabled")) {
        assertThat(data).containsKey("thread.count.active");
      } else {
        assertThat(data).isEmpty();
        assertThat(testing.metrics())
            .noneMatch(metric -> metric.getName().startsWith("jvm.executor."));
      }
    } finally {
      pool.shutdownNow();
    }
  }
}
