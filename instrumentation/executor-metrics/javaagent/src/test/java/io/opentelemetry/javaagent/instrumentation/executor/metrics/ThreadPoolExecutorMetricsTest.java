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

import io.opentelemetry.api.trace.Span;
import io.opentelemetry.instrumentation.testing.junit.AgentInstrumentationExtension;
import io.opentelemetry.instrumentation.testing.junit.InstrumentationExtension;
import io.opentelemetry.javaagent.bootstrap.executor.metrics.JdkExecutorMetrics;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class ThreadPoolExecutorMetricsTest {
  @RegisterExtension
  static final InstrumentationExtension testing = AgentInstrumentationExtension.create();

  private static Map<String, Long> data(String name) {
    return snapshot(testing, name, ThreadPoolExecutor.class.getName(), null);
  }

  @Test
  void boundedPoolWithPropagationAndShutdown() throws Exception {
    ThreadPoolExecutor pool =
        new ThreadPoolExecutor(
            1, 1, 0, SECONDS, new ArrayBlockingQueue<>(1), r -> new Thread(r, "orders-async-12"));
    CountDownLatch release = new CountDownLatch(1);
    CountDownLatch ready = new CountDownLatch(1);
    String name = "orders-async-*";
    try {
      testing.runWithSpan(
          "parent",
          () -> {
            String trace = Span.current().getSpanContext().getTraceId();
            assertThat(trace).isNotEqualTo("00000000000000000000000000000000");
            assertThat(
                    pool.submit(() -> Span.current().getSpanContext().getTraceId())
                        .get(10, SECONDS))
                .isEqualTo(trace);
          });
      pool.submit(
          () -> {
            ready.countDown();
            release.await();
            return null;
          });
      assertThat(ready.await(10, SECONDS)).isTrue();
      pool.execute(() -> {});
      assertThat(data(name))
          .hasSize(8)
          .containsEntry("thread.count.active", 1L)
          .containsEntry("thread.count.idle", 0L)
          .containsEntry("thread.core", 1L)
          .containsEntry("thread.limit", 1L)
          .containsEntry("queue.size", 1L)
          .containsEntry("queue.capacity", 1L)
          .containsEntry("task.completed", 1L)
          .containsEntry("task.rejected", 0L);
      assertThatThrownBy(() -> pool.execute(() -> {}))
          .isInstanceOf(RejectedExecutionException.class);
      pool.shutdown();
      assertThat(data(name))
          .containsEntry("task.rejected", 1L)
          .containsEntry("thread.count.active", 1L);
    } finally {
      release.countDown();
      pool.shutdown();
    }
    assertThat(pool.awaitTermination(10, SECONDS)).isTrue();
    await()
        .untilAsserted(
            () -> assertThat(data(name)).containsOnlyKeys("task.completed", "task.rejected"));
  }

  @Test
  void ownerAndNameStayBoundAfterTermination() throws Exception {
    ThreadPoolExecutor pool =
        (ThreadPoolExecutor)
            Executors.newFixedThreadPool(1, r -> new Thread(r, "invoices-4-worker-1"));
    String type = pool.getClass().getName();
    String name = "invoices-*-worker-*";
    try {
      JdkExecutorMetrics.reregister(pool, "billing", "all");
      pool.submit(() -> {}).get(10, SECONDS);
      JdkExecutorMetrics.reregister(pool, "changed", "trailing");
      assertThat(snapshot(testing, name, type, "billing"))
          .containsEntry("task.rejected", 0L)
          .containsKey("thread.core");
      assertThat(snapshot(testing, "invoices-4-worker-*", type, "changed")).isEmpty();
    } finally {
      pool.shutdown();
    }
    assertThat(pool.awaitTermination(10, SECONDS)).isTrue();
    await()
        .untilAsserted(
            () ->
                assertThat(snapshot(testing, name, type, "billing"))
                    .containsOnlyKeys("task.completed", "task.rejected"));
    assertThatThrownBy(() -> pool.execute(() -> {})).isInstanceOf(RejectedExecutionException.class);
    assertThat(snapshot(testing, name, type, "billing"))
        .containsOnlyKeys("task.completed", "task.rejected")
        .containsEntry("task.rejected", 1L);
  }

  @Test
  void unbounded() throws Exception {
    ExecutorService cached = Executors.newCachedThreadPool(r -> new Thread(r, "cached"));
    ExecutorService fixed = Executors.newFixedThreadPool(1, r -> new Thread(r, "fixed"));
    try {
      cached.submit(() -> {}).get(10, SECONDS);
      fixed.submit(() -> {}).get(10, SECONDS);
      assertThat(data("cached"))
          .containsEntry("queue.capacity", 0L)
          .doesNotContainKey("thread.limit");
      assertThat(data("fixed"))
          .containsEntry("thread.limit", 1L)
          .doesNotContainKey("queue.capacity");
    } finally {
      cached.shutdownNow();
      fixed.shutdownNow();
    }
  }

  @Test
  void scheduled() throws Exception {
    ScheduledThreadPoolExecutor pool =
        new ScheduledThreadPoolExecutor(1, r -> new Thread(r, "scheduled"));
    try {
      pool.submit(() -> {}).get(10, SECONDS);
      assertThat(snapshot(testing, "scheduled", pool.getClass().getName(), null)).isEmpty();
    } finally {
      pool.shutdownNow();
    }
  }

  private static Stream<RejectedExecutionHandler> handlers() {
    return Stream.of(
        new ThreadPoolExecutor.AbortPolicy(),
        new ThreadPoolExecutor.CallerRunsPolicy(),
        new ThreadPoolExecutor.DiscardPolicy(),
        new ThreadPoolExecutor.DiscardOldestPolicy(),
        (task, pool) -> {});
  }

  @ParameterizedTest
  @MethodSource("handlers")
  void rejection(RejectedExecutionHandler handler) throws Exception {
    String name =
        handler instanceof ThreadPoolExecutor.AbortPolicy
            ? "abort"
            : handler instanceof ThreadPoolExecutor.DiscardPolicy
                ? "discard"
                : handler instanceof ThreadPoolExecutor.DiscardOldestPolicy
                    ? "oldest"
                    : handler instanceof ThreadPoolExecutor.CallerRunsPolicy ? "caller" : "custom";
    ThreadPoolExecutor pool =
        new ThreadPoolExecutor(
            1, 1, 0, SECONDS, new ArrayBlockingQueue<>(1), r -> new Thread(r, name), handler);
    CountDownLatch release = new CountDownLatch(1);
    try {
      pool.submit(
          () -> {
            release.await();
            return null;
          });
      pool.execute(() -> {});
      if (handler instanceof ThreadPoolExecutor.AbortPolicy) {
        assertThatThrownBy(() -> pool.execute(() -> {}))
            .isInstanceOf(RejectedExecutionException.class);
      } else {
        pool.execute(() -> {});
      }
      await().untilAsserted(() -> assertThat(data(name)).containsEntry("task.rejected", 1L));
    } finally {
      release.countDown();
      pool.shutdownNow();
    }
  }

  @Test
  void rejectedBeforeWorker() throws Exception {
    ThreadFactory unavailable = task -> null;
    ThreadPoolExecutor pool =
        new ThreadPoolExecutor(
            1,
            1,
            0,
            SECONDS,
            new SynchronousQueue<>(),
            unavailable,
            new ThreadPoolExecutor.DiscardPolicy());
    try {
      pool.execute(() -> {});
      pool.setThreadFactory(r -> new Thread(r, "pending"));
      pool.submit(() -> {}).get(10, SECONDS);
      assertThat(data("pending")).containsEntry("task.rejected", 1L);
    } finally {
      pool.shutdownNow();
    }
  }
}
