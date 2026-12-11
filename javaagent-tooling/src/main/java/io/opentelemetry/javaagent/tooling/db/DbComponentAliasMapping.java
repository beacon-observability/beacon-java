/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static java.util.Collections.emptyMap;
import static java.util.logging.Level.WARNING;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import javax.annotation.Nullable;

final class DbComponentAliasMapping {

  private static final Logger logger = Logger.getLogger(DbComponentAliasMapping.class.getName());
  private static final Pattern SYSTEM_KEY = Pattern.compile("[A-Za-z][A-Za-z0-9._-]*");
  private static final Pattern CONTROL_CHARACTER = Pattern.compile("[\\x00-\\x1f\\x7f]");
  private static final Map<String, String> SYSTEM_ALIASES = systemAliases();

  private final Map<String, String> aliases;

  static DbComponentAliasMapping parse(@Nullable String config) {
    if (config == null || trimAsciiWhitespace(config).isEmpty()) {
      return new DbComponentAliasMapping(emptyMap());
    }

    Map<String, String> aliases = new HashMap<>();
    Set<String> conflicts = new HashSet<>();
    int malformed = 0;
    for (String entry : config.split(",", -1)) {
      if (trimAsciiWhitespace(entry).isEmpty()) {
        continue;
      }

      int separator = entry.indexOf('=');
      if (separator < 0 || separator != entry.lastIndexOf('=')) {
        malformed++;
        continue;
      }

      String system = normalizeSystem(trimAsciiWhitespace(entry.substring(0, separator)));
      String alias = trimAsciiWhitespace(entry.substring(separator + 1));
      if (system == null || alias.isEmpty() || CONTROL_CHARACTER.matcher(alias).find()) {
        malformed++;
        continue;
      }

      if (!conflicts.contains(system)) {
        String previous = aliases.putIfAbsent(system, alias);
        if (previous != null && !previous.equals(alias)) {
          aliases.remove(system);
          conflicts.add(system);
        }
      }
    }

    if (malformed > 0 || !conflicts.isEmpty()) {
      logger.log(
          WARNING,
          "BEACON_TRACE_DB_SERVICE_MAPPING ignored {0} malformed entries and {1} conflicting"
              + " database system keys",
          new Object[] {malformed, conflicts.size()});
    }

    return new DbComponentAliasMapping(Collections.unmodifiableMap(aliases));
  }

  private DbComponentAliasMapping(Map<String, String> aliases) {
    this.aliases = aliases;
  }

  boolean isEmpty() {
    return aliases.isEmpty();
  }

  @Nullable
  String resolve(@Nullable String stableSystem, @Nullable String legacySystem) {
    String system = stableSystem == null ? "" : trimAsciiWhitespace(stableSystem);
    if (system.isEmpty() && legacySystem != null) {
      system = trimAsciiWhitespace(legacySystem);
    }
    String normalized = normalizeSystem(system);
    return normalized == null ? null : aliases.get(normalized);
  }

  @Nullable
  private static String normalizeSystem(String system) {
    // Validate ASCII before lowercasing so Unicode case folds cannot produce valid keys.
    if (!SYSTEM_KEY.matcher(system).matches()) {
      return null;
    }
    String lowercase = system.toLowerCase(Locale.ROOT);
    return SYSTEM_ALIASES.getOrDefault(lowercase, lowercase);
  }

  private static String trimAsciiWhitespace(String value) {
    int start = 0;
    int end = value.length();
    while (start < end && isAsciiWhitespace(value.charAt(start))) {
      start++;
    }
    while (end > start && isAsciiWhitespace(value.charAt(end - 1))) {
      end--;
    }
    return value.substring(start, end);
  }

  private static boolean isAsciiWhitespace(char value) {
    return value == ' ' || (value >= '\t' && value <= '\r');
  }

  private static Map<String, String> systemAliases() {
    // Kept in sync with system_aliases in the pinned beacon-spec conformance vectors.
    Map<String, String> aliases = new HashMap<>();
    aliases.put("adabas", "softwareag.adabas");
    aliases.put("cosmosdb", "azure.cosmosdb");
    aliases.put("db2", "ibm.db2");
    aliases.put("dynamodb", "aws.dynamodb");
    aliases.put("firebird", "firebirdsql");
    aliases.put("h2", "h2database");
    aliases.put("hanadb", "sap.hana");
    aliases.put("informix", "ibm.informix");
    aliases.put("ingres", "actian.ingres");
    aliases.put("intersystems_cache", "intersystems.cache");
    aliases.put("maxdb", "sap.maxdb");
    aliases.put("mssql", "microsoft.sql_server");
    aliases.put("netezza", "ibm.netezza");
    aliases.put("oracle", "oracle.db");
    aliases.put("postgres", "postgresql");
    aliases.put("redshift", "aws.redshift");
    aliases.put("spanner", "gcp.spanner");
    return Collections.unmodifiableMap(aliases);
  }
}
