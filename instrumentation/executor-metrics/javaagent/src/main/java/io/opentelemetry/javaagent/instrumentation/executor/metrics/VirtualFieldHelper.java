/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.executor.metrics;

import io.opentelemetry.instrumentation.api.util.VirtualField;
import io.opentelemetry.javaagent.bootstrap.executor.metrics.ExecutorRegistration;
import io.opentelemetry.javaagent.bootstrap.executor.metrics.SeriesAggregator;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadPoolExecutor;

public final class VirtualFieldHelper {
  public static final VirtualField<ThreadPoolExecutor, ExecutorRegistration> POOLS =
      VirtualField.find(ThreadPoolExecutor.class, ExecutorRegistration.class);
  public static final VirtualField<ThreadPoolExecutor, SeriesAggregator> RETIRED =
      VirtualField.find(ThreadPoolExecutor.class, SeriesAggregator.class);
  // ThreadPerTaskExecutor is package-private and unavailable on Java 8.
  public static final VirtualField<Executor, ExecutorRegistration> PER_TASK =
      VirtualField.find(Executor.class, ExecutorRegistration.class);

  private VirtualFieldHelper() {}
}
