/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static io.opentelemetry.api.common.AttributeKey.stringKey;
import static io.opentelemetry.javaagent.tooling.db.DbComponentAliasMapping.normalizeSystem;
import static io.opentelemetry.javaagent.tooling.db.DbComponentAliasMapping.trimAsciiWhitespace;
import static java.nio.charset.StandardCharsets.UTF_8;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.SpanContext;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.javaagent.bootstrap.internal.sqlcommenter.DbmCommenter;
import java.util.StringJoiner;
import java.util.logging.Logger;
import javax.annotation.Nullable;

public final class DbmPropagation extends DbmCommenter {
  private static final String HEX = "0123456789ABCDEF";
  private final DbmConfig config;
  private final DbComponentAliasMapping aliases;
  @Nullable private final String environment;
  @Nullable private final String service;
  @Nullable private final String version;

  public static void initialize(Attributes resource) {
    Logger logger = Logger.getLogger(DbmPropagation.class.getName());
    DbmConfig config = new DbmConfig(System::getProperty, System::getenv, logger::warning);
    if (config.configured) {
      install(new DbmPropagation(config, resource, DbComponentAliasCustomizerProvider.MAPPING));
    }
  }

  DbmPropagation(DbmConfig config, Attributes resource, DbComponentAliasMapping aliases) {
    this.config = config;
    this.aliases = aliases;
    environment =
        first(
            resource.get(stringKey("deployment.environment.name")),
            resource.get(stringKey("deployment.environment")));
    service = resource.get(stringKey("service.name"));
    version = resource.get(stringKey("service.version"));
  }

  @Override
  public boolean enabled() {
    return !"disabled".equals(config.mode);
  }

  @Override
  public String rewrite(
      String sql,
      boolean prepared,
      @Nullable String system,
      @Nullable String legacySystem,
      @Nullable String namespace,
      @Nullable String name,
      @Nullable String address,
      @Nullable SpanContext client) {
    String normalized = normalizeSystem(trimAsciiWhitespace(first(system, legacySystem)));
    boolean supported =
        "postgresql".equals(normalized)
            || "mysql".equals(normalized)
            || "mariadb".equals(normalized)
            || "oracle.db".equals(normalized)
            || "microsoft.sql_server".equals(normalized);
    return propagate(
        sql,
        supported,
        prepared,
        normalized,
        first(namespace, name),
        address,
        client == null ? null : SpanKind.CLIENT,
        client);
  }

  String propagate(
      String sql,
      boolean supported,
      boolean prepared,
      @Nullable String system,
      String namespace,
      @Nullable String address,
      @Nullable SpanKind kind,
      @Nullable SpanContext client) {
    if (!enabled() || !supported || system == null || (kind != null && kind != SpanKind.CLIENT)) {
      return sql;
    }
    boolean dynamic =
        !prepared
            && "full".equals(config.mode)
            && kind == SpanKind.CLIENT
            && ("postgresql".equals(system) || "mysql".equals(system) || "mariadb".equals(system));
    String comment = format(system, namespace, address, dynamic ? client : null);
    return DbmSql.inject(sql, comment, system, prepared, config.append);
  }

  String format(
      @Nullable String system,
      String namespace,
      @Nullable String address,
      @Nullable SpanContext client) {
    StringJoiner fields = new StringJoiner(",", "/*", "*/").setEmptyValue("");
    add(fields, "db.namespace", namespace);
    add(fields, "db.system.alias", aliases.resolve(system, null));
    add(fields, "db.system.name", system);
    add(fields, "deployment.environment.name", environment);
    add(fields, "server.address", address);
    add(fields, "service.name", service);
    add(fields, "service.version", version);
    if (client != null && client.isValid()) {
      add(
          fields,
          "traceparent",
          "00-"
              + client.getTraceId()
              + "-"
              + client.getSpanId()
              + "-"
              + client.getTraceFlags().asHex());
    }
    return fields.toString();
  }

  static String first(@Nullable String value, @Nullable String fallback) {
    if (value != null && !trimAsciiWhitespace(value).isEmpty()) {
      return value;
    }
    return fallback == null ? "" : fallback;
  }

  private static void add(StringJoiner fields, String key, @Nullable String value) {
    if (value == null || trimAsciiWhitespace(value).isEmpty()) {
      return;
    }
    StringBuilder field = new StringBuilder(key).append("='");
    for (byte b : value.getBytes(UTF_8)) {
      int c = b & 255;
      if ((c >= 'a' && c <= 'z')
          || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9')
          || "-._~".indexOf(c) >= 0) {
        field.append((char) c);
      } else {
        field.append('%').append(HEX.charAt(c >>> 4)).append(HEX.charAt(c & 15));
      }
    }
    fields.add(field.append('\'').toString());
  }
}
