/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static java.util.concurrent.TimeUnit.SECONDS;
import static java.util.logging.Level.WARNING;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.metrics.BatchCallback;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.LongPointData;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import java.lang.ref.WeakReference;
import java.util.Collection;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class ExecutorMetricsRegistryTest {
  private final InMemoryMetricReader reader = InMemoryMetricReader.create();
  private final InMemoryMetricReader slow = InMemoryMetricReader.create();
  private final SdkMeterProvider provider =
      SdkMeterProvider.builder().registerMetricReader(reader).registerMetricReader(slow).build();
  private final ExecutorMetricsRegistry registry =
      new ExecutorMetricsRegistry(provider.get("test"), "trailing");

  @AfterEach
  void close() {
    provider.close();
  }

  @Test
  void normalize() {
    assertThat(ExecutorMetricsRegistry.normalize(" pool-1-thread-3 ", "trailing"))
        .isEqualTo("pool-1-thread-*");
    assertThat(ExecutorMetricsRegistry.normalize("pool-1-thread-3", "all"))
        .isEqualTo("pool-*-thread-*");
    assertThat(ExecutorMetricsRegistry.normalize("pool-1-thread-3", "invalid"))
        .isEqualTo("pool-1-thread-*");
    assertThat(ExecutorMetricsRegistry.normalize(null, "all")).isEqualTo("unknown");
    assertThat(ExecutorMetricsRegistry.normalize("", "all")).isEqualTo("unknown");
    assertThat(ExecutorMetricsRegistry.normalize("   ", "all")).isEqualTo("unknown");
  }

  @Test
  void lastUnknownSlotDoesNotConsumeOverflowWarning() {
    Logger logger = Logger.getLogger(ExecutorMetricsRegistry.class.getName());
    AtomicInteger warnings = new AtomicInteger();
    Handler handler =
        new Handler() {
          @Override
          public void publish(LogRecord record) {
            if (record.getLevel() == WARNING) {
              warnings.incrementAndGet();
            }
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    logger.addHandler(handler);
    try {
      for (int i = 0; i < 253; i++) {
        registry.resolve("name-" + i + "-worker", ThreadPoolExecutor.class.getName(), null, null);
      }
      assertThat(registry.size()).isEqualTo(255);
      SeriesAggregator last = registry.resolve("unknown", "custom", "orders", null);
      assertThat(last).isNotNull();
      assertThat(registry.size()).isEqualTo(256);
      assertThat(warnings.get()).isZero();
      assertThat(registry.resolve("extra", "custom", "orders", null)).isSameAs(last);
      assertThat(warnings.get()).isOne();
      assertThat(registry.resolve("another", "custom", "orders", null)).isSameAs(last);
      assertThat(warnings.get()).isOne();
    } finally {
      logger.removeHandler(handler);
    }
  }

  @Test
  void concurrentAddDuringFailedCloseRegistersReplacement() {
    Meter meter = mock(Meter.class);
    Meter delegate = provider.get("close");
    when(meter.counterBuilder(any())).thenAnswer(delegatesTo(delegate));
    when(meter.upDownCounterBuilder(any())).thenAnswer(delegatesTo(delegate));
    BatchCallback failing = mock(BatchCallback.class);
    BatchCallback replacement = mock(BatchCallback.class);
    AtomicReference<Runnable> collect = new AtomicReference<>();
    AtomicInteger callbacks = new AtomicInteger();
    SeriesAggregator series =
        new SeriesAggregator(new JvmExecutorMetrics(meter), Attributes.empty());
    when(meter.batchCallback(any(), any(), any(), any(), any(), any(), any()))
        .thenAnswer(
            invocation -> {
              assertThat(Thread.holdsLock(series)).isFalse();
              collect.set(invocation.getArgument(0));
              return callbacks.incrementAndGet() == 1 ? failing : replacement;
            });
    ActivePoolRef first = new ActivePoolRef(Runnable::run, 0, new PerTaskWorkers());
    ActivePoolRef second = new ActivePoolRef(Runnable::run, 0, new PerTaskWorkers());
    ExecutorService worker = Executors.newSingleThreadExecutor();
    try {
      doAnswer(
              invocation -> {
                assertThat(Thread.holdsLock(series)).isFalse();
                worker.submit(() -> series.add(second)).get(10, SECONDS);
                throw new IllegalStateException("close failed");
              })
          .when(failing)
          .close();
      series.add(first);
      series.retire(first, 0);
      assertThatThrownBy(() -> collect.get().run())
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("close failed");
      assertThat(callbacks.get()).isEqualTo(2);
      series.retire(second, 0);
      collect.get().run();
      verify(replacement).close();
    } finally {
      worker.shutdownNow();
    }
  }

  @Test
  void boundIncludesOwnersAndTypes() {
    SeriesAggregator first = registry.resolve("first", "pool", "orders", null);
    for (int i = 0; i < 512; i++) {
      registry.resolve("worker-" + i + "-name", "pool", "orders", null);
    }
    assertThat(registry.size()).isEqualTo(256);
    assertThat(registry.resolve("first", "pool", "orders", null)).isSameAs(first);
    SeriesAggregator overflow = registry.resolve("extra", "pool", "orders", null);
    assertThat(overflow.attributes.get(stringKey("jvm.executor.name"))).isEqualTo("unknown");
    assertThat(overflow.attributes.get(stringKey("jvm.executor.owner.name"))).isEqualTo("orders");
    for (int i = 0; i < 512; i++) {
      assertThat(registry.resolve("extra", "type" + i, "owner" + i, null)).isNull();
    }
    assertThat(registry.size()).isEqualTo(256);
  }

  @Test
  void bothStandardExecutorsHaveReservedOverflowSlots() {
    String worker = ThreadPoolExecutor.class.getName();
    String perTask = "java.util.concurrent.ThreadPerTaskExecutor";
    for (int i = 0; i < 512; i++) {
      registry.resolve("name-" + i + "-worker", worker, null, null);
    }
    for (String type : new String[] {worker, perTask}) {
      SeriesAggregator fallback = registry.resolve("new", type, null, null);
      assertThat(fallback.attributes)
          .isEqualTo(
              Attributes.builder()
                  .put("jvm.executor.name", "unknown")
                  .put("jvm.executor.type", type)
                  .build());
    }
    assertThat(registry.size()).isEqualTo(256);
  }

  @Test
  void rapidRetirementReleasesSdkCallback() {
    WeakReference<SeriesAggregator> series = retireBeforeFirstCollection();
    assertThat(reader.collectAllMetrics()).isEmpty();
    // A registered method reference would keep the series reachable through the live SDK.
    await()
        .untilAsserted(
            () -> {
              System.gc();
              assertThat(series.get()).isNull();
            });
  }

  private WeakReference<SeriesAggregator> retireBeforeFirstCollection() {
    SeriesAggregator series =
        new SeriesAggregator(new JvmExecutorMetrics(provider.get("rapid")), Attributes.empty());
    ActivePoolRef ref = new ActivePoolRef(Runnable::run, 0, new PerTaskWorkers());
    series.add(ref);
    series.retire(ref, 0);
    return new WeakReference<>(series);
  }

  private static class Pool extends ThreadPoolExecutor {
    long tasks;

    Pool(long tasks) {
      super(1, 1, 0, SECONDS, new LinkedBlockingQueue<>());
      this.tasks = tasks;
    }

    @Override
    public long getCompletedTaskCount() {
      return tasks;
    }
  }

  private ExecutorRegistration start(Pool pool) {
    ExecutorRegistration registration = new ExecutorRegistration(10, null);
    registration.reregister("orders", "all");
    registration.reject();
    registration.start(registry, pool, "pool-2-thread-3");
    registration.reregister("other", "trailing");
    registration.reject();
    return registration;
  }

  private void totals(long completed, long rejected) {
    Collection<MetricData> metrics = reader.collectAllMetrics();
    assertThat(value(metrics, "task.completed")).isEqualTo(completed);
    assertThat(value(metrics, "task.rejected")).isEqualTo(rejected);
  }

  private static long value(Collection<MetricData> metrics, String suffix) {
    MetricData metric =
        metrics.stream()
            .filter(m -> m.getName().equals("jvm.executor." + suffix))
            .findFirst()
            .get();
    Collection<LongPointData> points = metric.getLongSumData().getPoints();
    assertThat(points).hasSize(1);
    LongPointData point = points.iterator().next();
    assertThat(point.getAttributes().get(stringKey("jvm.executor.owner.name"))).isEqualTo("orders");
    assertThat(point.getAttributes().get(stringKey("jvm.executor.name")))
        .isEqualTo("pool-*-thread-*");
    return point.getValue();
  }

  @Test
  void staggeredReadersSeeEveryRetiredTotal() {
    Pool first = new Pool(5);
    start(first).close(first);
    assertRetired(reader, 5);
    assertRetired(slow, 5);
    assertRetired(reader, 5);

    Pool second = new Pool(3);
    ExecutorRegistration registration = start(second);
    totals(8, 4);
    assertThat(value(slow.collectAllMetrics(), "task.completed")).isEqualTo(8);
    second.tasks += 4;
    registration.close(second);
    assertRetired(slow, 12);
    assertRetired(reader, 12);
    assertRetired(slow, 12);
  }

  private static void assertRetired(InMemoryMetricReader source, long expected) {
    Collection<MetricData> metrics = source.collectAllMetrics();
    assertThat(metrics)
        .extracting(MetricData::getName)
        .containsExactlyInAnyOrder("jvm.executor.task.completed", "jvm.executor.task.rejected");
    assertThat(value(metrics, "task.completed")).isEqualTo(expected);
  }

  @Test
  void retirementAndReopening() {
    Pool first = new Pool(3);
    Pool second = new Pool(5);
    ExecutorRegistration a = start(first);
    ExecutorRegistration b = start(second);
    totals(8, 4);
    first.tasks++;
    a.close(first);
    a.close(first);
    totals(9, 4);
    b.close(second);
    totals(9, 4);
    assertRetired(reader, 9);
    Pool third = new Pool(7);
    ExecutorRegistration c = start(third);
    totals(16, 6);
    c.close(third);
  }

  private WeakReference<Pool> abandoned() {
    Pool pool = new Pool(4);
    start(pool);
    totals(7, 4);
    return new WeakReference<>(pool);
  }

  @Test
  void garbageCollection() {
    Pool pool = new Pool(3);
    ExecutorRegistration registration = start(pool);
    WeakReference<Pool> abandoned = abandoned();
    await()
        .untilAsserted(
            () -> {
              System.gc();
              assertThat(abandoned.get()).isNull();
            });
    totals(7, 4);
    registration.close(pool);
    totals(7, 4);
    assertRetired(reader, 7);
  }

  @Test
  void closeDuringRegistration() throws Exception {
    ExecutorService worker = Executors.newFixedThreadPool(2);
    try {
      long expected = 0;
      for (int i = 0; i < 100; i++) {
        Pool pool = new Pool(1);
        ExecutorRegistration registration = new ExecutorRegistration(1, null);
        registration.reregister("orders", "all");
        Future<?> start =
            worker.submit(() -> registration.start(registry, pool, "pool-2-thread-3"));
        Future<?> close = worker.submit(() -> registration.close(pool));
        start.get(10, SECONDS);
        close.get(10, SECONDS);
        if (registration.boundSeries() != null) {
          expected++;
        }
        if (expected == 0) {
          assertThat(reader.collectAllMetrics()).isEmpty();
        } else {
          assertRetired(reader, expected);
        }
      }
    } finally {
      worker.shutdownNow();
    }
  }
}
