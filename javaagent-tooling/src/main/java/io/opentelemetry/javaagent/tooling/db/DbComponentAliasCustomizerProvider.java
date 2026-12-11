/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.tooling.db;

import com.google.auto.service.AutoService;
import io.opentelemetry.api.incubator.config.DeclarativeConfigProperties;
import io.opentelemetry.sdk.autoconfigure.declarativeconfig.DeclarativeConfigurationCustomizer;
import io.opentelemetry.sdk.autoconfigure.declarativeconfig.DeclarativeConfigurationCustomizerProvider;
import io.opentelemetry.sdk.autoconfigure.declarativeconfig.model.SpanProcessorModel;
import io.opentelemetry.sdk.autoconfigure.declarativeconfig.model.TracerProviderModel;
import io.opentelemetry.sdk.autoconfigure.spi.AutoConfigurationCustomizer;
import io.opentelemetry.sdk.autoconfigure.spi.AutoConfigurationCustomizerProvider;
import io.opentelemetry.sdk.autoconfigure.spi.internal.ComponentProvider;
import io.opentelemetry.sdk.trace.SpanProcessor;
import java.util.ArrayList;
import java.util.List;

@AutoService({
  AutoConfigurationCustomizerProvider.class,
  DeclarativeConfigurationCustomizerProvider.class
})
public final class DbComponentAliasCustomizerProvider
    implements AutoConfigurationCustomizerProvider, DeclarativeConfigurationCustomizerProvider {

  private static final String PROCESSOR_NAME = "beacon_db_component_alias";
  private static final DbComponentAliasMapping MAPPING =
      DbComponentAliasMapping.parse(System.getenv("BEACON_TRACE_DB_SERVICE_MAPPING"));

  @Override
  public void customize(AutoConfigurationCustomizer customizer) {
    if (!MAPPING.isEmpty()) {
      customizer.addTracerProviderCustomizer(
          (builder, config) ->
              builder.addSpanProcessor(new DbComponentAliasSpanProcessor(MAPPING)));
    }
  }

  @Override
  public void customize(DeclarativeConfigurationCustomizer customizer) {
    if (MAPPING.isEmpty()) {
      return;
    }

    customizer.addModelCustomizer(
        model -> {
          TracerProviderModel tracerProvider = model.getTracerProvider();
          if (tracerProvider == null) {
            return model;
          }

          List<SpanProcessorModel> processors = tracerProvider.getProcessors();
          if (processors == null) {
            processors = new ArrayList<>();
            tracerProvider.setProcessors(processors);
          }
          processors.add(new SpanProcessorModel().setExtensionProperty(PROCESSOR_NAME, null));
          return model;
        });
  }

  @AutoService(ComponentProvider.class)
  public static final class AliasProcessorComponentProvider implements ComponentProvider {

    @Override
    public String getName() {
      return PROCESSOR_NAME;
    }

    @Override
    public Class<SpanProcessor> getType() {
      return SpanProcessor.class;
    }

    @Override
    public SpanProcessor create(DeclarativeConfigProperties config) {
      return MAPPING.isEmpty()
          ? SpanProcessor.composite()
          : new DbComponentAliasSpanProcessor(MAPPING);
    }
  }
}
