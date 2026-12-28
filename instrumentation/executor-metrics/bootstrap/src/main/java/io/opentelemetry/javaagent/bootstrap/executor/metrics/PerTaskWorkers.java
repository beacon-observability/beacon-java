/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import java.lang.ref.WeakReference;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

// JDK 21 removes a thread from the executor on Future.cancel(), even if it keeps running.
// Observe successful starts directly. Workers can reference the executor, so keep only weak links.
final class PerTaskWorkers {
  private final Set<WeakReference<Thread>> workers = ConcurrentHashMap.newKeySet();
  private final AtomicInteger untilSweep = new AtomicInteger(64);

  void started(Thread worker) {
    if (worker.isAlive()) {
      workers.add(new WeakReference<>(worker));
      // Amortize cleanup over starts even when metrics are never collected.
      if (untilSweep.decrementAndGet() == 0) {
        untilSweep.set(Math.max(64, active()));
      }
    }
  }

  int active() {
    workers.removeIf(
        ref -> {
          Thread worker = ref.get();
          return worker == null || !worker.isAlive();
        });
    return workers.size();
  }
}
