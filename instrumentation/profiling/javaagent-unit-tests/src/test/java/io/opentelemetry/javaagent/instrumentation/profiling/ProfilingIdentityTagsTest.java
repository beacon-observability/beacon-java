/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.profiling;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.sdk.resources.Resource;
import org.junit.jupiter.api.Test;

class ProfilingIdentityTagsTest {

  @Test
  void omitsEmptyAndMissingResourceAttributes() {
    Resource resource =
        Resource.create(
            Attributes.builder()
                .put("service.name", "")
                .put("deployment.environment.name", "")
                .put("deployment.environment", "staging")
                .build());

    assertThat(DatakitProfilingTags.create(resource))
        .doesNotContainKeys(
            "service.name",
            "deployment.environment.name",
            "deployment.environment",
            "service.version")
        .doesNotContainKeys("service", "env", "version", "service_version");
  }

  @Test
  void exportsOnlyStandardServiceIdentityKeys() {
    Resource resource =
        Resource.create(
            Attributes.builder()
                .put("service.name", "orders")
                .put("deployment.environment.name", "prod")
                .put("deployment.environment", "legacy")
                .put("service.version", "1.2.3")
                .build());

    assertThat(DatakitProfilingTags.create(resource))
        .containsEntry("service.name", "orders")
        .containsEntry("deployment.environment.name", "prod")
        .containsEntry("service.version", "1.2.3")
        .doesNotContainKeys(
            "service", "env", "version", "service_version", "deployment.environment");
  }
}
