/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.exporter;

import static java.util.Arrays.asList;
import static java.util.Collections.emptyMap;

import io.beacon.security.core.Settings;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Immutable, credential-free-to-diagnose configuration for one signal. */
final class ExportSettings {
  private static final String PREFIX = "beacon.security.exporter.";
  private static final Set<String> RESERVED =
      new HashSet<>(
          asList(
              "content-type",
              "accept",
              "content-encoding",
              "content-length",
              "host",
              "user-agent",
              "grpc-timeout",
              "grpc-encoding",
              "grpc-accept-encoding",
              "te",
              "connection"));
  final boolean sbom;
  final String mode;
  final URI endpoint;
  final Map<String, String> headers;
  final boolean gzip;
  final int timeoutMillis;
  final int maxAttempts;
  final int maxElapsedMillis;
  final int initialBackoffMillis;
  final int maxBackoffMillis;
  final int maxEvents;
  final int maxBytes;
  final int flushMillis;
  final String caFile;
  final String certFile;
  final String keyFile;

  ExportSettings(boolean sbom) {
    this.sbom = sbom;
    String signal = "beacon.security." + (sbom ? "sbom" : "findings") + ".exporter.";
    mode = Settings.text(PREFIX + "mode", "none");
    if (!asList("none", "http", "grpc").contains(mode)) {
      throw invalid();
    }
    boolean enabled = booleanSetting(signal + "enabled", true);
    String override = Settings.text(signal + "endpoint", "");
    String address = override.isEmpty() ? Settings.text(PREFIX + "endpoint", "") : override;
    endpoint =
        mode.equals("none") || !enabled || address.isEmpty()
            ? null
            : endpoint(address, !override.isEmpty(), sbom, mode);
    headers = headers(Settings.text(PREFIX + "headers", ""));
    String compression = Settings.text(PREFIX + "compression", "gzip");
    if (!compression.equals("gzip") && !compression.equals("none")) {
      throw invalid();
    }
    gzip = compression.equals("gzip");
    timeoutMillis = positive("timeout_ms", 10000);
    maxAttempts = positive("retry.max_attempts", 5);
    maxElapsedMillis = positive("retry.max_elapsed_ms", 30000);
    initialBackoffMillis = positive("retry.initial_backoff_ms", 200);
    maxBackoffMillis = positive("retry.max_backoff_ms", 10000);
    maxEvents = Math.min(1000, positive("batch.max_events", 1000));
    maxBytes = positive("batch.max_bytes", 1048576);
    flushMillis = positive("batch.flush_interval_ms", 5000);
    caFile = Settings.text(PREFIX + "tls.ca_file", "");
    certFile = Settings.text(PREFIX + "tls.cert_file", "");
    keyFile = Settings.text(PREFIX + "tls.key_file", "");
    if (certFile.isEmpty() != keyFile.isEmpty()) {
      throw invalid();
    }
  }

  private static boolean booleanSetting(String key, boolean fallback) {
    String value = Settings.text(key, Boolean.toString(fallback));
    if (!value.equals("true") && !value.equals("false")) {
      throw invalid();
    }
    return Boolean.parseBoolean(value);
  }

  private static int positive(String key, int fallback) {
    try {
      int value = Integer.parseInt(Settings.text(PREFIX + key, Integer.toString(fallback)));
      if (value > 0) {
        return value;
      }
    } catch (NumberFormatException ignored) {
      // Do not include the configured value, which may contain credentials.
    }
    throw invalid();
  }

  private static URI endpoint(String address, boolean override, boolean sbom, String mode) {
    try {
      URI uri = new URI(address.contains("://") ? address : "http://" + address);
      if (uri.getHost() == null
          || uri.getRawUserInfo() != null
          || uri.getRawQuery() != null
          || uri.getRawFragment() != null
          || !asList("http", "https").contains(uri.getScheme())
          || uri.getPort() < -1
          || uri.getPort() > 65535
          || (mode.equals("grpc")
              && !uri.getRawPath().isEmpty()
              && !uri.getRawPath().equals("/"))) {
        throw invalid();
      }
      if (mode.equals("http") && !override) {
        String base = uri.toASCIIString().replaceFirst("/+$", "");
        return new URI(base + (sbom ? "/v1/security/sbom/snapshots" : "/v1/security/findings"));
      }
      return uri;
    } catch (URISyntaxException error) {
      throw invalid(error);
    }
  }

  static Map<String, String> headers(String text) {
    Map<String, String> headers = new LinkedHashMap<>();
    if (text.isEmpty()) {
      return emptyMap();
    }
    for (String pair : text.split(",", -1)) {
      int equals = pair.indexOf('=');
      if (equals <= 0) {
        throw invalid();
      }
      String name = pair.substring(0, equals).trim().toLowerCase(Locale.ROOT);
      String value;
      try {
        value = URLDecoder.decode(pair.substring(equals + 1).replace("+", "%2B"), "UTF-8");
      } catch (UnsupportedEncodingException | IllegalArgumentException error) {
        throw invalid(error);
      }
      if (!name.matches("[!#$%&'*+.^_`|~0-9a-z-]+")
          || RESERVED.contains(name)
          || value.chars().anyMatch(character -> character < 32 || character == 127)
          || headers.put(name, value) != null) {
        throw invalid();
      }
    }
    return Collections.unmodifiableMap(headers);
  }

  private static IllegalArgumentException invalid(Throwable error) {
    // Preserve the failure category without retaining a URI/header value in a cause.
    return new IllegalArgumentException(
        "invalid_security_export_configuration_" + error.getClass().getSimpleName());
  }

  private static IllegalArgumentException invalid() {
    return new IllegalArgumentException("invalid_security_export_configuration");
  }
}
