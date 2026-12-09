/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.security.extension;

import static java.util.Collections.emptyMap;

import io.beacon.security.core.Identity;
import io.beacon.security.core.Settings;
import io.beacon.security.exporter.WireMapper;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.sdk.autoconfigure.spi.AutoConfigurationCustomizer;
import io.opentelemetry.sdk.autoconfigure.spi.AutoConfigurationCustomizerProvider;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public final class SecurityConfiguration implements AutoConfigurationCustomizerProvider {
  static volatile Map<String, String> applicationIdentity = emptyMap();

  @Override
  public void customize(AutoConfigurationCustomizer customizer) {
    customizer.addResourceCustomizer(
        (resource, config) -> {
          configure(resource.getAttributes());
          return resource;
        });
  }

  static void configure(Attributes attributes) {
    Map<String, String> identity = new LinkedHashMap<>();
    attributes.forEach(
        (key, value) -> {
          String name = key.getKey();
          if (name.equals("service.name")
              || name.equals("tenant.id")
              || name.equals("service.version")
              || name.equals("service.namespace")
              || name.equals("service.instance.id")
              || name.equals("deployment.environment.name")
              || name.equals("vcs.repository.url.full")
              || name.equals("vcs.ref.head.revision")) {
            identity.put(name, String.valueOf(value));
          }
        });
    applicationIdentity = Collections.unmodifiableMap(identity);
    Identity.configure(identity);
    if (Settings.enabled("beacon.security.enabled", false)) {
      WireMapper.configureResource(attributes);
    }
  }
}
