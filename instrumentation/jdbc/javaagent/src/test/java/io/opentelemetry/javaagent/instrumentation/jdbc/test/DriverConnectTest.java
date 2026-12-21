/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.javaagent.instrumentation.jdbc.test;

import static org.assertj.core.api.Assertions.assertThat;

import io.opentelemetry.instrumentation.jdbc.TestConnection;
import io.opentelemetry.instrumentation.jdbc.TestDriver;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.SQLException;
import java.util.Properties;
import org.junit.jupiter.api.Test;

class DriverConnectTest {
  private static final String URL = "jdbc:test://localhost/orders";

  @Test
  void readsConnectionMetadataOnceForInterfaceAndCovariantReturns() throws SQLException {
    for (Driver driver : new Driver[] {new TestDriver(), new CovariantDriver()}) {
      CountingProperties properties = new CountingProperties();
      // Dispatch through Driver to exercise the compiler-generated bridge.
      try (Connection connection = driver.connect(URL, properties)) {
        assertThat(connection).isInstanceOf(TestConnection.class);
        assertThat(properties.reads).isOne();
      }
    }
  }

  @Test
  void helpersAndOverloadsCannotReplaceConnectionMetadata() throws SQLException {
    CovariantDriver driver = new CovariantDriver();
    CountingProperties properties = new CountingProperties();
    try (TestConnection connection = driver.connect(URL, properties)) {
      assertThat(driver.connectHelper(URL, properties)).isSameAs(connection);
      assertThat(driver.connect(URL, properties, 0)).isSameAs(connection);
      assertThat(properties.reads).isOne();
    }
  }

  static class CovariantDriver extends TestDriver {
    private final TestConnection connection = new TestConnection();

    @Override
    public TestConnection connect(String url, Properties info) {
      return connection;
    }

    public Connection connect(String url, Properties info, int timeout) {
      return connection;
    }

    public TestConnection connectHelper(String url, Properties info) {
      return connection;
    }
  }

  private static final class CountingProperties extends Properties {
    private static final long serialVersionUID = 1L;
    int reads;

    @Override
    public String getProperty(String key) {
      // The generic URL parser reads this property once per metadata extraction.
      if ("serverName".equals(key)) {
        reads++;
      }
      return super.getProperty(key);
    }
  }
}
