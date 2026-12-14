/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static java.util.Arrays.asList;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.context.Context;
import io.opentelemetry.sdk.trace.ReadWriteSpan;
import io.opentelemetry.sdk.trace.ReadableSpan;
import io.opentelemetry.sdk.trace.internal.ExtendedSpanProcessor;
import java.util.HashSet;
import java.util.Set;

final class DbComponentAliasSpanProcessor implements ExtendedSpanProcessor {

  // Agent scopes from JdbcInstrumenterFactory, the Jedis and Lettuce singletons,
  // LettuceTelemetry, and the MongoDB 4.0 agent's MongoInstrumentationSingletons.
  private static final Set<String> SUPPORTED_SCOPES =
      new HashSet<>(
          asList(
              "io.opentelemetry.jdbc",
              "io.opentelemetry.jedis-1.4",
              "io.opentelemetry.jedis-2.0",
              "io.opentelemetry.jedis-3.0",
              "io.opentelemetry.jedis-4.0",
              "io.opentelemetry.lettuce-4.0",
              "io.opentelemetry.lettuce-5.0",
              "io.opentelemetry.lettuce-5.1",
              "io.opentelemetry.mongo-4.0"));

  private static final AttributeKey<String> DB_SYSTEM_NAME = stringKey("db.system.name");
  private static final AttributeKey<String> DB_SYSTEM = stringKey("db.system");
  private static final AttributeKey<String> DB_SYSTEM_ALIAS = stringKey("db.system.alias");

  private final DbComponentAliasMapping mapping;

  DbComponentAliasSpanProcessor(DbComponentAliasMapping mapping) {
    this.mapping = mapping;
  }

  @Override
  public void onEnding(ReadWriteSpan span) {
    if (span.getKind() != SpanKind.CLIENT
        || !SUPPORTED_SCOPES.contains(span.getInstrumentationScopeInfo().getName())) {
      return;
    }

    String alias = mapping.resolve(span.getAttribute(DB_SYSTEM_NAME), span.getAttribute(DB_SYSTEM));
    if (alias != null) {
      span.setAttribute(DB_SYSTEM_ALIAS, alias);
    }
  }

  @Override
  public boolean isOnEndingRequired() {
    return true;
  }

  @Override
  public void onStart(Context parentContext, ReadWriteSpan span) {}

  @Override
  public boolean isStartRequired() {
    return false;
  }

  @Override
  public void onEnd(ReadableSpan span) {}

  @Override
  public boolean isEndRequired() {
    return false;
  }
}
