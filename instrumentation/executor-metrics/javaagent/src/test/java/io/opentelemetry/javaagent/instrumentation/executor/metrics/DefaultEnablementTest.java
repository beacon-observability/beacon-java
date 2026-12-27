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
import java.util.concurrent.ThreadPoolExecutor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class DefaultEnablementTest {
  @RegisterExtension
  static final InstrumentationExtension testing = AgentInstrumentationExtension.create();

  @Test
  void workerName() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(1, r -> new Thread(r, "pool-1-thread-3"));
    try {
      pool.submit(() -> {}).get(10, SECONDS);
      String name = "pool-1-thread-*";
      Map<String, Long> data = snapshot(testing, name, ThreadPoolExecutor.class.getName(), null);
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
