/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import static io.opentelemetry.javaagent.tooling.db.DbComponentAliasMapping.isAsciiWhitespace;

import java.util.regex.Pattern;

final class DbmSql {
  private static final Pattern MARKER =
      Pattern.compile(
          "(?:db\\.namespace|db\\.system\\.(?:alias|name)|deployment\\.environment\\.name|server\\.address|service\\.(?:name|version)|traceparent)='");

  static String inject(
      String sql, String comment, String system, boolean prepared, boolean append) {
    if (sql == null || comment.isEmpty()) {
      return sql;
    }
    int start = 0;
    while (start < sql.length() && isAsciiWhitespace(sql.charAt(start))) {
      start++;
    }
    int end = trimEnd(sql, sql.length());
    int last = end;
    while (last > start && sql.charAt(last - 1) == ';') {
      last = trimEnd(sql, last - 1);
    }
    if (last <= start) {
      return sql;
    }
    DbmSql scanner = new DbmSql(sql, system);
    boolean escape = sql.charAt(start) == '{';
    if (scanner.postgres && escape) {
      return sql;
    }
    boolean call =
        sql.regionMatches(true, start, "CALL", 0, 4)
            && start + 4 < end
            && (isAsciiWhitespace(sql.charAt(start + 4)) || sql.charAt(start + 4) == '(');
    scanner.append =
        append || call || (scanner.mysql && escape) || (scanner.sqlServer && (prepared || escape));
    // The substring only triggers a scan. A hint must start a top-level block.
    if (scanner.append
        || (scanner.postgres && sql.contains("/*+"))
        || sql.startsWith("/*", start)
        || sql.startsWith("*/", last - 2)) {
      if (!scanner.safe(start, last)) {
        return sql;
      }
    }
    if (!scanner.append) {
      return sql.substring(0, start) + comment + " " + sql.substring(start);
    }
    // A semicolon before a terminating newline can be part of the line comment.
    int index = scanner.lastSemicolon == end - 1 ? end - 1 : sql.length();
    return sql.substring(0, index)
        + (isAsciiWhitespace(sql.charAt(index - 1)) ? "" : " ")
        + comment
        + sql.substring(index);
  }

  private static int trimEnd(String sql, int end) {
    while (end > 0 && isAsciiWhitespace(sql.charAt(end - 1))) {
      end--;
    }
    return end;
  }

  private final String sql;
  private final boolean postgres;
  private final boolean mysql;
  private final boolean sqlServer;
  private final boolean oracle;
  private boolean append;
  private int lastSemicolon = -1;

  private DbmSql(String sql, String system) {
    this.sql = sql;
    postgres = "postgresql".equals(system);
    mysql = "mysql".equals(system) || "mariadb".equals(system);
    sqlServer = "microsoft.sql_server".equals(system);
    oracle = "oracle.db".equals(system);
  }

  // Skip complete tokens. Only an unquoted boundary block can suppress an injection.
  private boolean safe(int start, int last) {
    int i = start;
    while (i < sql.length()) {
      char c = sql.charAt(i);
      if (sql.startsWith("/*", i)) {
        if (postgres && sql.startsWith("/*+", i)) {
          append = true;
        }
        int end = blockEnd(i);
        if (end < 0) {
          return !append;
        }
        if ((i == start || end == last) && MARKER.matcher(sql).region(i, end).find()) {
          return false;
        }
        i = end;
      } else if ((mysql && c == '#')
          || (sql.startsWith("--", i)
              && (!mysql || i + 2 == sql.length() || sql.charAt(i + 2) <= ' '))) {
        while (i < sql.length() && sql.charAt(i) != '\n' && (mysql || sql.charAt(i) != '\r')) {
          i++;
        }
        if (i == sql.length()) {
          return !append;
        }
      } else if (postgres && c == '$' && boundary(i)) {
        i = dollarEnd(i);
      } else if (oracle && c == '\'' && oraclePrefix(i) && i + 1 < sql.length()) {
        char open = sql.charAt(i + 1);
        int pair = "[{(<".indexOf(open);
        char close = pair < 0 ? open : "]})>".charAt(pair);
        int end = sql.indexOf(close + "'", i + 2);
        i = end < 0 ? -1 : end + 2;
      } else if (c == '\'' || c == '"' || (mysql && c == '`') || (sqlServer && c == '[')) {
        boolean escape =
            postgres
                && c == '\''
                && i > 0
                && boundary(i - 1)
                && sql.regionMatches(true, i - 1, "E", 0, 1);
        i = quoteEnd(i, c == '[' ? ']' : c, escape);
      } else {
        if (c == ';') {
          lastSemicolon = i;
        }
        i++;
      }
      if (i < 0) {
        return !append;
      }
    }
    return true;
  }

  private boolean oraclePrefix(int i) {
    return (i >= 1 && boundary(i - 1) && sql.regionMatches(true, i - 1, "q", 0, 1))
        || (i >= 2 && boundary(i - 2) && sql.regionMatches(true, i - 2, "nq", 0, 2));
  }

  private boolean boundary(int i) {
    return i == 0
        || (sql.charAt(i - 1) != '$' && !Character.isUnicodeIdentifierPart(sql.codePointBefore(i)));
  }

  private int dollarEnd(int start) {
    int i = start + 1;
    while (i < sql.length() && sql.charAt(i) != '$') {
      int cp = sql.codePointAt(i);
      if (!Character.isUnicodeIdentifierPart(cp) || (i == start + 1 && Character.isDigit(cp))) {
        return start + 1;
      }
      i += Character.charCount(cp);
    }
    if (i == sql.length()) {
      return start + 1;
    }
    String delimiter = sql.substring(start, i + 1);
    int end = sql.indexOf(delimiter, i + 1);
    return end < 0 ? -1 : end + delimiter.length();
  }

  private int quoteEnd(int start, char close, boolean escape) {
    for (int i = start + 1; i < sql.length(); i++) {
      char c = sql.charAt(i);
      if (c == close) {
        if (i + 1 == sql.length() || sql.charAt(i + 1) != close) {
          return i + 1;
        }
        i++;
      } else if (c == '\\') {
        if (mysql && close != '`') {
          return -1;
        }
        if (escape) {
          i++;
        }
      }
    }
    return -1;
  }

  private int blockEnd(int start) {
    int depth = 1;
    for (int i = start + 2; i < sql.length() - 1; i++) {
      if ((postgres || sqlServer) && sql.startsWith("/*", i)) {
        depth++;
        i++;
      } else if (sql.startsWith("*/", i)) {
        depth--;
        if (depth == 0) {
          return i + 2;
        }
        i++;
      }
    }
    return -1;
  }
}
