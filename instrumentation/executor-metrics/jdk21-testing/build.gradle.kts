plugins {
  id("otel.javaagent-testing")
}

otelJava {
  minJavaVersionSupported.set(JavaVersion.VERSION_21)
}

dependencies {
  testInstrumentation(project(":instrumentation:executor-metrics:javaagent"))
  testCompileOnly(project(":instrumentation:executor-metrics:bootstrap"))
  testImplementation(project(":instrumentation:executor-metrics:testing"))
}

tasks.test {
  systemProperty("otel.instrumentation.executor-metrics.enabled", true)
}

testing {
  suites {
    register<JvmTestSuite>("testDisabled") {
      sources.java.setSrcDirs(listOf("src/test/java"))
      dependencies {
        implementation(project(":instrumentation:executor-metrics:testing"))
        compileOnly(project(":instrumentation:executor-metrics:bootstrap"))
      }
      targets.all {
        testTask.configure {
          filter.includeTestsMatching("*DefaultEnablementTest")
        }
      }
    }
    register<JvmTestSuite>("testAll") {
      sources.java.setSrcDirs(listOf("src/test/java"))
      dependencies {
        implementation(project(":instrumentation:executor-metrics:testing"))
        compileOnly(project(":instrumentation:executor-metrics:bootstrap"))
      }
      targets.all {
        testTask.configure {
          filter.includeTestsMatching("*NormalizationTest")
          systemProperty("otel.instrumentation.executor-metrics.enabled", true)
          systemProperty("otel.instrumentation.executor-metrics.experimental.name-normalization", "all")
        }
      }
    }
  }
}

tasks.check {
  dependsOn(testing.suites)
}

tasks.withType<Test>().configureEach {
  // clearData flushes the reader. Assert absolute pool sizes and cumulative counters.
  systemProperty("otel.javaagent.testing.exporter.temporality", "cumulative")
}
