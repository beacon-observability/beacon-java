/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.beacon.testing.security;

import com.google.protobuf.Empty;
import io.grpc.MethodDescriptor;
import io.grpc.protobuf.ProtoUtils;
import java.sql.Connection;
import java.sql.Statement;
import javax.sql.DataSource;
import okhttp3.OkHttp;
import okhttp3.OkHttpClient;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class SecuritySmokeApplication {

  public static void main(String[] args) throws ReflectiveOperationException {
    // Exercise the application's older protobuf/gRPC and OkHttp before booting. The
    // embedded exporter must neither replace nor link against these classes.
    Empty empty = Empty.getDefaultInstance();
    MethodDescriptor.Marshaller<Empty> marshaller =
        ProtoUtils.marshaller(empty);
    if (!marshaller.parse(marshaller.stream(empty)).equals(empty)) {
      throw new IllegalStateException("Application protobuf/gRPC collision");
    }
    OkHttpClient client = new OkHttpClient();
    if (!"4.12.0".equals(OkHttp.class.getField("VERSION").get(null))
        || client.dispatcher() == null) {
      throw new IllegalStateException("Application OkHttp collision");
    }
    System.out.println("BEACON_WIRE_APP_DEPENDENCIES_OK");
    SpringApplication application = new SpringApplication(SecuritySmokeApplication.class);
    application.setWebApplicationType(WebApplicationType.SERVLET);
    application.run(args);
  }

  @Bean
  CommandLineRunner initialize(DataSource dataSource) {
    return args -> {
      try (Connection connection = dataSource.getConnection();
          Statement statement = connection.createStatement()) {
        statement.execute("CREATE TABLE IF NOT EXISTS demo_users (name VARCHAR(128))");
        statement.execute(
            "INSERT INTO demo_users(name) SELECT 'guest' WHERE NOT EXISTS (SELECT 1 FROM demo_users)");
      }
    };
  }
}
