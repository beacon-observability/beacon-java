/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.bootstrap.internal.sqlcommenter;

import io.opentelemetry.api.trace.SpanContext;
import javax.annotation.Nullable;

/**
 * This class is internal and is hence not for public use. Its APIs are unstable and can change at
 * any time.
 *
 * <p>Bridges injected JDBC helpers and the startup configuration in the agent class loader.
 */
public abstract class DbmCommenter {
  @Nullable private static volatile DbmCommenter instance;

  protected static void install(DbmCommenter commenter) {
    instance = commenter;
  }

  /** Null leaves the upstream SQLCommenter configuration in control. */
  @Nullable
  public static DbmCommenter get() {
    return instance;
  }

  public abstract boolean enabled();

  public abstract String rewrite(
      String sql,
      boolean prepared,
      @Nullable String system,
      @Nullable String legacySystem,
      @Nullable String namespace,
      @Nullable String name,
      @Nullable String address,
      @Nullable SpanContext client);
}
