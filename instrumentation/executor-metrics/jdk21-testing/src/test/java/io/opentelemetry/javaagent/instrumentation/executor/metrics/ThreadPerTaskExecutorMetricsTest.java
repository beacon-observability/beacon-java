/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import static io.opentelemetry.instrumentation.executor.metrics.JvmExecutorMetricsAssertions.snapshot;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

import io.opentelemetry.instrumentation.testing.junit.AgentInstrumentationExtension;
import io.opentelemetry.instrumentation.testing.junit.InstrumentationExtension;
import io.opentelemetry.javaagent.bootstrap.executor.metrics.JdkExecutorMetrics;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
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

  @Test
  void failedStartDoesNotBindName() throws Exception {
    Thread used = Thread.ofVirtual().name("failed-vt-1").start(() -> {});
    used.join();
    AtomicBoolean first = new AtomicBoolean(true);
    try (ExecutorService pool =
        Executors.newThreadPerTaskExecutor(
            task ->
                first.getAndSet(false)
                    ? used
                    : Thread.ofVirtual().name("retry-vt-1").unstarted(task))) {
      // Returning a terminated worker forces start(Thread) to throw inside the JDK.
      assertThatThrownBy(() -> pool.execute(() -> {}))
          .isInstanceOf(IllegalThreadStateException.class);
      assertThat(snapshot(testing, "failed-vt-*", pool.getClass().getName(), null)).isEmpty();
      pool.submit(() -> {}).get(10, SECONDS);
      assertThat(snapshot(testing, "retry-vt-*", pool.getClass().getName(), null))
          .containsOnlyKeys("thread.count.active");
      assertThat(snapshot(testing, "failed-vt-*", pool.getClass().getName(), null)).isEmpty();
    }
  }

  @Test
  void firstWorkerCanTerminateBeforeFirstCollection() throws Exception {
    for (int i = 0; i < 10; i++) {
      try (ExecutorService pool =
          Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("rapid-vt-", 0).factory())) {
        pool.execute(pool::shutdown);
        assertThat(pool.awaitTermination(10, SECONDS)).isTrue();
        assertThat(snapshot(testing, "rapid-vt-*", pool.getClass().getName(), null)).isEmpty();
      }
    }
    check(
        Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("rapid-vt-", 0).factory()),
        "rapid-vt-*",
        null);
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
