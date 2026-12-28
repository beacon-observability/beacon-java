/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import java.lang.ref.WeakReference;
import java.util.concurrent.Executor;
import javax.annotation.Nullable;

final class ActivePoolRef extends WeakReference<Executor> {
  final long capacity;
  @Nullable final PerTaskWorkers workers;
  long lastObservedCompleted;

  ActivePoolRef(Executor pool, long capacity, @Nullable PerTaskWorkers workers) {
    super(pool);
    this.capacity = capacity;
    this.workers = workers;
  }
}
