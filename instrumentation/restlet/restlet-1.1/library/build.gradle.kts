plugins {
  id("otel.library-instrumentation")
}

repositories {
  mavenCentral()
  maven("https://nexus.xwiki.org/nexus/content/groups/public/") {
    content {
      includeGroup("org.restlet")
      includeGroup("com.noelios.restlet")
    }
  }
  mavenLocal()
}

dependencies {

  library("org.restlet:org.restlet:1.1.5")
  library("com.noelios.restlet:com.noelios.restlet:1.1.5")

  testImplementation(project(":instrumentation:restlet:restlet-1.1:testing"))

  latestDepTestLibrary("org.restlet:org.restlet:1.+") // see restlet-2.0 module
}

tasks.test {
  systemProperty("collectMetadata", otelProps.collectMetadata)
}
