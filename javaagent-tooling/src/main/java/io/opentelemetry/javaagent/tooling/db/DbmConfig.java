/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static io.opentelemetry.javaagent.tooling.db.DbComponentAliasMapping.trimAsciiWhitespace;

import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Function;
import javax.annotation.Nullable;

final class DbmConfig {
  final String mode;
  final boolean append;
  final boolean configured;

  DbmConfig(
      Function<String, String> property, Function<String, String> env, Consumer<String> warn) {
    String selected =
        select(
            property.apply("beacon.dbm.propagation.mode"),
            env.apply("BEACON_DBM_PROPAGATION_MODE"));
    String position =
        select(
            property.apply("beacon.dbm.always-append-sql-comment"),
            env.apply("BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT"));
    configured = !selected.isEmpty() || !position.isEmpty();
    if ("service".equals(selected) || "full".equals(selected)) {
      mode = selected;
    } else {
      mode = "disabled";
      if (!selected.isEmpty() && !"disabled".equals(selected)) {
        warn.accept("Invalid BEACON_DBM_PROPAGATION_MODE, using disabled");
      }
    }
    append = "true".equals(position);
    if (!append && !position.isEmpty() && !"false".equals(position)) {
      warn.accept("Invalid BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT, using false");
    }
  }

  private static String select(@Nullable String property, @Nullable String env) {
    String value = property == null ? "" : trimAsciiWhitespace(property);
    if (value.isEmpty() && env != null) {
      value = trimAsciiWhitespace(env);
    }
    return value.toLowerCase(Locale.ROOT);
  }
}
