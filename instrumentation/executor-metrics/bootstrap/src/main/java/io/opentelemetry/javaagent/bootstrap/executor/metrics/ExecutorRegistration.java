/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import java.lang.ref.WeakReference;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;
import javax.annotation.Nullable;

public final class ExecutorRegistration {
  private final long capacity;
  // A running thread may itself reference the executor. Keep the fallback VirtualField value weak.
  @Nullable private final WeakReference<Set<Thread>> threads;
  volatile boolean awaitingWorkerThread = true;
  @Nullable private String owner;
  @Nullable private String normalization;
  private long pending;
  private boolean closed;
  @Nullable private SeriesAggregator series;
  @Nullable private ActivePoolRef ref;

  ExecutorRegistration(long capacity, @Nullable Set<Thread> threads) {
    this.capacity = capacity;
    this.threads = threads == null ? null : new WeakReference<>(threads);
  }

  public synchronized void reregister(String owner, String normalization) {
    if (awaitingWorkerThread) {
      this.owner = owner;
      this.normalization = normalization;
    }
  }

  void start(ExecutorMetricsRegistry registry, Executor pool, String name) {
    synchronized (this) {
      if (!awaitingWorkerThread) {
        return;
      }
      awaitingWorkerThread = false;
    }
    // Identity is now immutable. Never call the SDK under the registration lock.
    SeriesAggregator target =
        registry.resolve(name, pool.getClass().getName(), owner, normalization);
    if (target == null) {
      return;
    }
    ActivePoolRef active = new ActivePoolRef(pool, capacity, threads);
    target.add(active);
    long rejected;
    boolean retire;
    synchronized (this) {
      series = target;
      ref = active;
      rejected = pending;
      retire = closed;
    }
    if (retire) {
      target.retire(active, completed(pool));
    }
    if (threads == null) {
      target.reject(rejected);
    }
  }

  @Nullable
  synchronized SeriesAggregator boundSeries() {
    return series;
  }

  void reject() {
    SeriesAggregator target;
    synchronized (this) {
      target = series;
      if (target == null) {
        pending++;
        return;
      }
    }
    target.reject(1);
  }

  void close(Executor pool) {
    SeriesAggregator target;
    ActivePoolRef active;
    synchronized (this) {
      closed = true;
      awaitingWorkerThread = false;
      target = series;
      active = ref;
    }
    if (target != null && active != null) {
      target.retire(active, completed(pool));
    }
  }

  private static long completed(Executor pool) {
    return pool instanceof ThreadPoolExecutor
        ? ((ThreadPoolExecutor) pool).getCompletedTaskCount()
        : 0;
  }
}
