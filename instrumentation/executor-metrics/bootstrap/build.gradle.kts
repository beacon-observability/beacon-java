plugins {
  id("otel.javaagent-bootstrap")
}

dependencies {
  testImplementation("io.opentelemetry:opentelemetry-sdk-testing")
}
