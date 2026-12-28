/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.executor.metrics;

import io.opentelemetry.api.metrics.LongCounter;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.metrics.ObservableLongMeasurement;

final class JvmExecutorMetrics {
  final Meter meter;
  final ObservableLongMeasurement count;
  final ObservableLongMeasurement core;
  final ObservableLongMeasurement limit;
  final ObservableLongMeasurement size;
  final ObservableLongMeasurement capacity;
  final ObservableLongMeasurement completed;
  final LongCounter rejected;

  JvmExecutorMetrics(Meter meter) {
    this.meter = meter;
    count = measurement("thread.count", "{thread}", "Number of executor threads.");
    core = measurement("thread.core", "{thread}", "Core number of executor threads.");
    limit = measurement("thread.limit", "{thread}", "Maximum number of executor threads.");
    size = measurement("queue.size", "{task}", "Number of tasks waiting in the queue.");
    capacity = measurement("queue.capacity", "{task}", "Maximum number of tasks in the queue.");
    completed =
        meter
            .counterBuilder("jvm.executor.task.completed")
            .setUnit("{task}")
            .setDescription("Number of tasks completed by the executor.")
            .buildObserver();
    rejected =
        meter
            .counterBuilder("jvm.executor.task.rejected")
            .setUnit("{task}")
            .setDescription("Number of tasks rejected by the executor.")
            .build();
  }

  private ObservableLongMeasurement measurement(String suffix, String unit, String description) {
    return meter
        .upDownCounterBuilder("jvm.executor." + suffix)
        .setDescription(description)
        .setUnit(unit)
        .buildObserver();
  }
}
