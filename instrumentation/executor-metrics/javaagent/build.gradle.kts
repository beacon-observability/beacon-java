plugins {
  id("otel.javaagent-instrumentation")
}

muzzle {
  pass {
    coreJdk.set(true)
  }
}

dependencies {
  bootstrap(project(":instrumentation:executor-metrics:bootstrap"))
  testInstrumentation(project(":instrumentation:executors:javaagent"))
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

testing.suites.register<JvmTestSuite>("declarativeConfigTest") {
  sources.java.setSrcDirs(listOf("src/test/java"))
  dependencies {
    compileOnly(project(":instrumentation:executor-metrics:bootstrap"))
    implementation(project(":instrumentation:executor-metrics:testing"))
  }
  targets.all {
    testTask.configure {
      filter.includeTestsMatching("*NormalizationTest")
      systemProperty("otel.config.file", "$projectDir/src/test/resources/declarative-thread-name-normalization.yaml")
    }
  }
}

tasks.withType<Test>().configureEach {
  // clearData flushes the reader. Assert absolute pool sizes and cumulative counters.
  systemProperty("otel.javaagent.testing.exporter.temporality", "cumulative")
}
