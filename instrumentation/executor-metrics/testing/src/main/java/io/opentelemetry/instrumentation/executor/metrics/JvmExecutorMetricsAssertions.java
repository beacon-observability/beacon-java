/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.instrumentation.executor.metrics;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.instrumentation.testing.junit.InstrumentationExtension;
import io.opentelemetry.sdk.metrics.data.LongPointData;
import io.opentelemetry.sdk.metrics.data.MetricData;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import javax.annotation.Nullable;

public final class JvmExecutorMetricsAssertions {
  public static Map<String, Long> snapshot(
      InstrumentationExtension testing, String name, String type, @Nullable String owner) {
    testing.clearData();
    Map<String, Long> result = new HashMap<>();
    for (MetricData metric : testing.metrics()) {
      if (!metric.getName().startsWith("jvm.executor.")) {
        continue;
      }
      if (!metric
          .getInstrumentationScopeInfo()
          .getName()
          .equals("io.opentelemetry.executor-metrics")) {
        throw new AssertionError(metric.getInstrumentationScopeInfo());
      }
      for (LongPointData point : metric.getLongSumData().getPoints()) {
        Attributes attrs = point.getAttributes();
        if (name.equals(attrs.get(AttributeKey.stringKey("jvm.executor.name")))
            && type.equals(attrs.get(AttributeKey.stringKey("jvm.executor.type")))
            && Objects.equals(
                owner, attrs.get(AttributeKey.stringKey("jvm.executor.owner.name")))) {
          String state = attrs.get(AttributeKey.stringKey("jvm.executor.thread.state"));
          String key =
              metric.getName().substring("jvm.executor.".length())
                  + (state == null ? "" : "." + state);
          if (result.put(key, point.getValue()) != null) {
            throw new AssertionError("Duplicate point " + key);
          }
        }
      }
    }
    return result;
  }

  public static boolean allDigits() {
    return System.getProperty("otel.config.file") != null
        || "all"
            .equals(
                System.getProperty(
                    "otel.instrumentation.executor-metrics.experimental.name-normalization"));
  }

  private JvmExecutorMetricsAssertions() {}
}
