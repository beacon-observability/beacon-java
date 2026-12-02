plugins {
  id("otel.java-conventions")
}

repositories {
  mavenCentral()
  maven("https://nexus.xwiki.org/nexus/content/groups/public/") {
    content {
      includeGroup("org.restlet.jse")
    }
  }
  mavenLocal()
}

dependencies {
  api("io.opentelemetry.javaagent:opentelemetry-testing-common")

  implementation("org.restlet.jse:org.restlet:2.0.2")
  implementation("org.restlet.jse:org.restlet.ext.spring:2.0.2")
}
