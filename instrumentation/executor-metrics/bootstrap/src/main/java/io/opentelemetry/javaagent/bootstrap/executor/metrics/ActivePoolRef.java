/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import java.lang.ref.WeakReference;
import java.util.Set;
import java.util.concurrent.Executor;
import javax.annotation.Nullable;

final class ActivePoolRef extends WeakReference<Executor> {
  final long capacity;
  @Nullable final WeakReference<Set<Thread>> threads;
  long lastObservedCompleted;

  ActivePoolRef(Executor pool, long capacity, @Nullable WeakReference<Set<Thread>> threads) {
    super(pool);
    this.capacity = capacity;
    this.threads = threads;
  }
}
