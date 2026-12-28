/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.metrics.Meter;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import javax.annotation.Nullable;

final class ExecutorMetricsRegistry {
  static final int MAX_TRACKED_SERIES = 256;
  private static final Logger logger = Logger.getLogger(ExecutorMetricsRegistry.class.getName());
  private static final Pattern ALL = Pattern.compile("\\d+");
  private static final Pattern TRAILING = Pattern.compile("\\d+$");
  private final Map<Attributes, SeriesAggregator> series = new HashMap<>();
  private final AtomicBoolean warned = new AtomicBoolean();
  private final JvmExecutorMetrics metrics;
  private final String normalization;

  ExecutorMetricsRegistry(Meter meter, String normalization) {
    metrics = new JvmExecutorMetrics(meter);
    this.normalization = normalization;
    // Neither standard executor may consume the other's unowned overflow slot.
    reserve("java.util.concurrent.ThreadPoolExecutor");
    reserve("java.util.concurrent.ThreadPerTaskExecutor");
  }

  private void reserve(String type) {
    Attributes key =
        Attributes.builder()
            .put("jvm.executor.type", type)
            .put("jvm.executor.name", "unknown")
            .build();
    series.put(key, new SeriesAggregator(metrics, key));
  }

  static String normalize(@Nullable String name, String mode) {
    if (name == null || name.trim().isEmpty()) {
      return "unknown";
    }
    return ("all".equals(mode) ? ALL : TRAILING).matcher(name.trim()).replaceAll("*");
  }

  @Nullable
  SeriesAggregator resolve(
      String name, String type, @Nullable String owner, @Nullable String mode) {
    AttributesBuilder key = Attributes.builder().put("jvm.executor.type", type);
    if (owner != null) {
      key.put("jvm.executor.owner.name", owner);
    }
    Attributes requested =
        key.put("jvm.executor.name", normalize(name, mode == null ? normalization : mode)).build();
    Attributes fallback = key.put("jvm.executor.name", "unknown").build();
    SeriesAggregator overflow;
    synchronized (series) {
      SeriesAggregator existing = series.get(requested);
      if (existing != null) {
        return existing;
      }
      // Reserve one overflow slot per admitted type/owner, including it in the global bound.
      if (series.size() < MAX_TRACKED_SERIES) {
        SeriesAggregator reserved =
            series.computeIfAbsent(fallback, k -> new SeriesAggregator(metrics, k));
        if (requested.equals(fallback)) {
          return reserved;
        }
      }
      if (series.size() < MAX_TRACKED_SERIES) {
        return series.computeIfAbsent(requested, k -> new SeriesAggregator(metrics, k));
      }
      overflow = series.get(fallback);
    }
    if (warned.compareAndSet(false, true)) {
      logger.warning(
          "Executor metric series limit reached. Using unknown names and skipping new type/owner combinations.");
    }
    return overflow;
  }

  int size() {
    synchronized (series) {
      return series.size();
    }
  }
}
