/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.metrics.MeterBuilder;
import io.opentelemetry.instrumentation.api.incubator.config.internal.DeclarativeConfigUtil;
import io.opentelemetry.instrumentation.api.internal.EmbeddedInstrumentationProperties;
import io.opentelemetry.instrumentation.api.util.VirtualField;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;

public final class JdkExecutorMetrics {
  private static final String SCOPE = "io.opentelemetry.executor-metrics";
  private static volatile VirtualField<ThreadPoolExecutor, ExecutorRegistration> poolField;
  private static volatile VirtualField<Executor, ExecutorRegistration> perTaskField;

  public static void reregister(Executor executor, String owner, String normalization) {
    ExecutorRegistration registration;
    if (executor instanceof ThreadPoolExecutor) {
      registration = poolField == null ? null : poolField.get((ThreadPoolExecutor) executor);
    } else {
      registration = perTaskField == null ? null : perTaskField.get(executor);
    }
    if (registration != null) {
      registration.reregister(owner, normalization);
    }
  }

  private static final class Holder {
    static final ExecutorMetricsRegistry REGISTRY = create();

    private static ExecutorMetricsRegistry create() {
      OpenTelemetry otel = GlobalOpenTelemetry.get();
      MeterBuilder builder = otel.meterBuilder(SCOPE);
      String version = EmbeddedInstrumentationProperties.findVersion(SCOPE);
      if (version != null) {
        builder.setInstrumentationVersion(version);
      }
      String normalization =
          DeclarativeConfigUtil.getInstrumentationConfig(otel, "executor_metrics")
              .getString("name_normalization/development", "trailing");
      return new ExecutorMetricsRegistry(builder.build(), normalization);
    }
  }

  public static void register(
      VirtualField<ThreadPoolExecutor, ExecutorRegistration> field,
      ThreadPoolExecutor pool,
      BlockingQueue<?> queue) {
    if (!(pool instanceof ScheduledThreadPoolExecutor)) {
      poolField = field;
      field.set(
          pool, new ExecutorRegistration((long) queue.size() + queue.remainingCapacity(), null));
    }
  }

  public static void registerPerTask(
      VirtualField<Executor, ExecutorRegistration> field, Executor executor) {
    perTaskField = field;
    field.set(executor, new ExecutorRegistration(0, new PerTaskWorkers()));
  }

  public static void onWorkerThreadStarted(
      ExecutorRegistration registration, Executor executor, Thread worker) {
    if (registration == null) {
      return;
    }
    if (registration.workers != null) {
      registration.workers.started(worker);
    }
    if (registration.awaitingWorkerThread) {
      registration.start(Holder.REGISTRY, executor, worker.getName());
    }
  }

  public static void reject(
      ExecutorRegistration registration,
      VirtualField<ThreadPoolExecutor, SeriesAggregator> retired,
      ThreadPoolExecutor pool) {
    if (registration != null) {
      registration.reject();
    } else {
      SeriesAggregator series = retired.get(pool);
      if (series != null) {
        series.reject(1);
      }
    }
  }

  public static void unregisterPool(
      VirtualField<ThreadPoolExecutor, ExecutorRegistration> field,
      VirtualField<ThreadPoolExecutor, SeriesAggregator> retired,
      ThreadPoolExecutor pool) {
    ExecutorRegistration registration = field.get(pool);
    if (registration != null && pool.isTerminated()) {
      // reject() can still run after termination. Publish its identity before detaching live state.
      retired.set(pool, registration.boundSeries());
      field.set(pool, null);
      registration.close(pool);
    }
  }

  public static void unregisterPerTask(
      VirtualField<Executor, ExecutorRegistration> field, Executor executor) {
    ExecutorRegistration registration = field.get(executor);
    if (registration != null && ((ExecutorService) executor).isTerminated()) {
      field.set(executor, null);
      registration.close(executor);
    }
  }

  private JdkExecutorMetrics() {}
}
