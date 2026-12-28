/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.metrics.BatchCallback;
import java.util.Iterator;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicInteger;
import javax.annotation.Nullable;

public final class SeriesAggregator {
  private final JvmExecutorMetrics metrics;
  final Attributes attributes;
  private final Attributes active;
  private final Attributes idle;
  private final Set<ActivePoolRef> pools = ConcurrentHashMap.newKeySet();
  private final AtomicInteger untilSweep = new AtomicInteger(64);
  @Nullable private BatchCallback callback;
  private boolean changingCallback;
  // Credit only positive deltas, so the total already includes every retired pool.
  private long completed;
  private volatile boolean perTask;

  SeriesAggregator(JvmExecutorMetrics metrics, Attributes attributes) {
    this.metrics = metrics;
    this.attributes = attributes;
    active = attributes.toBuilder().put("jvm.executor.thread.state", "active").build();
    idle = attributes.toBuilder().put("jvm.executor.thread.state", "idle").build();
  }

  void reject(long count) {
    metrics.rejected.add(count, attributes);
  }

  void add(ActivePoolRef pool) {
    perTask = pool.workers != null;
    // Also reclaim drained pools when the SDK has no readers.
    if (perTask && untilSweep.decrementAndGet() == 0) {
      pools.removeIf(ref -> ref.get() == null && ref.workers != null && ref.workers.active() == 0);
      untilSweep.set(Math.max(64, pools.size()));
    }
    pools.add(pool);
    ensureCallback();
  }

  private void ensureCallback() {
    synchronized (this) {
      if (changingCallback || callback != null || pools.isEmpty()) {
        return;
      }
      changingCallback = true;
    }
    BatchCallback created = null;
    try {
      created =
          metrics.meter.batchCallback(
              this::collect,
              metrics.count,
              metrics.core,
              metrics.limit,
              metrics.size,
              metrics.capacity,
              metrics.completed);
    } finally {
      synchronized (this) {
        callback = created;
        changingCallback = false;
      }
    }
  }

  private synchronized void credit(ActivePoolRef ref, long value) {
    if (value > ref.lastObservedCompleted) {
      completed += value - ref.lastObservedCompleted;
      ref.lastObservedCompleted = value;
    }
  }

  void retire(ActivePoolRef ref, long value) {
    if (ref.workers != null) {
      // JDK 21 can terminate the executor before cancelled workers exit.
      ref.clear();
      if (ref.workers.active() != 0) {
        return;
      }
    } else {
      credit(ref, value);
    }
    pools.remove(ref);
  }

  private void collect() {
    long busy = 0;
    long available = 0;
    long core = 0;
    long limit = 0;
    long queued = 0;
    long capacity = 0;
    boolean boundedThreads = true;
    boolean boundedQueue = true;
    boolean live = false;
    for (Iterator<ActivePoolRef> it = pools.iterator(); it.hasNext(); ) {
      ActivePoolRef ref = it.next();
      Executor executor = ref.get();
      if (ref.workers != null) {
        int running = ref.workers.active();
        if (executor == null && running == 0) {
          it.remove();
        } else {
          busy += running;
          live = true;
        }
      } else if (executor == null) {
        it.remove();
      } else {
        ThreadPoolExecutor pool = (ThreadPoolExecutor) executor;
        int running = pool.getActiveCount();
        busy += running;
        available += Math.max(pool.getPoolSize() - running, 0);
        core += pool.getCorePoolSize();
        int maximum = pool.getMaximumPoolSize();
        boundedThreads &= maximum < Integer.MAX_VALUE;
        limit += maximum;
        queued += pool.getQueue().size();
        boundedQueue &= ref.capacity < Integer.MAX_VALUE;
        capacity += ref.capacity;
        credit(ref, pool.getCompletedTaskCount());
        live = true;
      }
    }
    if (live) {
      metrics.count.record(busy, active);
      if (!perTask) {
        metrics.count.record(available, idle);
        metrics.core.record(core, attributes);
        metrics.size.record(queued, attributes);
        if (boundedThreads) {
          metrics.limit.record(limit, attributes);
        }
        if (boundedQueue) {
          metrics.capacity.record(capacity, attributes);
        }
      }
    }
    long total;
    BatchCallback closing = null;
    synchronized (this) {
      total = completed;
      // Each reader collects independently. Keep the bounded cumulative series observable.
      if (perTask && pools.isEmpty() && callback != null) {
        closing = callback;
        callback = null;
        changingCallback = true;
      }
    }
    if (!perTask) {
      metrics.completed.record(total, attributes);
    }
    if (closing != null) {
      try {
        closing.close();
      } finally {
        synchronized (this) {
          changingCallback = false;
        }
        // A pool added during close could not register its callback, even if close threw.
        ensureCallback();
      }
    }
  }
}
