/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import static io.opentelemetry.instrumentation.executor.metrics.JvmExecutorMetricsAssertions.snapshot;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import io.opentelemetry.instrumentation.testing.junit.AgentInstrumentationExtension;
import io.opentelemetry.instrumentation.testing.junit.InstrumentationExtension;
import io.opentelemetry.javaagent.bootstrap.executor.metrics.JdkExecutorMetrics;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

class ThreadPerTaskExecutorMetricsTest {
  @RegisterExtension
  static final InstrumentationExtension testing = AgentInstrumentationExtension.create();

  @Test
  void anonymousVirtualThreads() throws Exception {
    check(Executors.newVirtualThreadPerTaskExecutor(), "unknown", null);
  }

  @Test
  void ownerBeforeFirstWorker() throws Exception {
    ExecutorService pool =
        Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("orders-vt-", 0).factory());
    JdkExecutorMetrics.reregister(pool, "orders", "trailing");
    check(pool, "orders-vt-*", "orders");
  }

  private static void check(ExecutorService pool, String name, String owner) throws Exception {
    String type = "java.util.concurrent.ThreadPerTaskExecutor";
    CountDownLatch first = new CountDownLatch(1);
    CountDownLatch second = new CountDownLatch(1);
    try {
      Future<?> task =
          pool.submit(
              () -> {
                first.await();
                return null;
              });
      pool.submit(
          () -> {
            second.await();
            return null;
          });
      assertThat(snapshot(testing, name, type, owner))
          .containsOnly(Map.entry("thread.count.active", 2L));
      first.countDown();
      task.get(10, SECONDS);
      await()
          .untilAsserted(
              () ->
                  assertThat(snapshot(testing, name, type, owner))
                      .containsOnly(Map.entry("thread.count.active", 1L)));
    } finally {
      first.countDown();
      second.countDown();
      pool.shutdownNow();
    }
    assertThat(pool.awaitTermination(10, SECONDS)).isTrue();
    await().untilAsserted(() -> assertThat(snapshot(testing, name, type, owner)).isEmpty());
  }
}
