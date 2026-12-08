import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar
import com.google.protobuf.gradle.*
import org.gradle.api.tasks.WriteProperties
import java.util.Properties

plugins {
  `java-library`
  id("otel.java-conventions")
  id("otel.nullaway-conventions")
  id("io.opentelemetry.instrumentation.javaagent-shadowing")
  id("com.google.protobuf")
}

description = "Beacon Security embedded Java agent extension"

val beaconVersion = Properties().apply {
  load(
    providers.fileContents(rootProject.layout.projectDirectory.file("beacon/version.properties"))
      .asText.get().reader()
  )
}.getProperty("version") ?: error("Missing Beacon product version")
version = beaconVersion
val securitySpec = Properties().apply {
  load(
    providers.fileContents(rootProject.layout.projectDirectory.file("beacon/security-spec.properties"))
      .asText.get().reader()
  )
}
val securitySpecRepository = securitySpec.getProperty("repository")
  ?: error("Missing Beacon Security specification repository")
val securitySpecRevision = securitySpec.getProperty("revision")
  ?: error("Missing Beacon Security specification revision")
val securitySchemaVersion = securitySpec.getProperty("schemaVersion")
  ?: error("Missing Beacon Security schema version")
val securityFingerprintVersion = securitySpec.getProperty("fingerprintVersion")
  ?: error("Missing Beacon Security fingerprint version")
val securityWireProfile = securitySpec.getProperty("wireProfile")
  ?: error("Missing Beacon Security wire profile")
val protocVersion = securitySpec.getProperty("protocVersion")
val grpcVersion = securitySpec.getProperty("grpcVersion")
val protobufRuntimeVersion = securitySpec.getProperty("protobufRuntimeVersion")

dependencies {
  compileOnly(project(":javaagent-extension-api"))
  compileOnly(project(":javaagent-tooling"))
  compileOnly(project(":instrumentation-api"))
  compileOnly(project(":instrumentation-api-incubator"))
  compileOnly("io.opentelemetry:opentelemetry-sdk-extension-autoconfigure")

  implementation("com.fasterxml.jackson.core:jackson-databind")
  implementation("com.google.protobuf:protobuf-java:$protobufRuntimeVersion")
  implementation("io.grpc:grpc-protobuf:$grpcVersion")
  implementation("io.grpc:grpc-stub:$grpcVersion")
  implementation("io.grpc:grpc-netty-shaded:$grpcVersion")
  implementation("com.squareup.okhttp3:okhttp:4.12.0")
  implementation("com.squareup.okhttp3:okhttp-tls:4.12.0")
  compileOnly("javax.annotation:javax.annotation-api:1.3.2")

  testImplementation("io.opentelemetry:opentelemetry-api-incubator")
  testImplementation("io.opentelemetry:opentelemetry-sdk")
  testImplementation(project(":declarative-config-bridge"))
  testImplementation(project(":javaagent-extension-api"))
  testImplementation("org.junit.jupiter:junit-jupiter")
  testImplementation("com.google.protobuf:protobuf-java-util:$protobufRuntimeVersion")
  testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
  testCompileOnly("com.google.code.findbugs:jsr305")
}

// The ASM visitors use byte-buddy-dep, whose public API uses org.objectweb.asm.
configurations.testRuntimeClasspath {
  exclude("net.bytebuddy", "byte-buddy")
}

tasks.withType<Jar>().configureEach {
  manifest.attributes(
    "Implementation-Title" to "Beacon Security for Java",
    "Implementation-Version" to beaconVersion,
    "Implementation-Vendor" to "Beacon Observability",
    "Beacon-Version" to beaconVersion,
  )
}

tasks.named<ShadowJar>("shadowJar") {
  archiveFileName.set("beacon-security-extension.jar")
  relocate("com.fasterxml.jackson", "io.beacon.security.shaded.jackson")
  relocate("com.google", "io.beacon.security.shaded.google")
  relocate("io.grpc", "io.beacon.security.shaded.grpc")
  relocate("io.perfmark", "io.beacon.security.shaded.perfmark")
  relocate("okhttp3", "io.beacon.security.shaded.okhttp3")
  relocate("okio", "io.beacon.security.shaded.okio")
  relocate("kotlin", "io.beacon.security.shaded.kotlin")
  mergeServiceFiles()
}

sourceSets {
  main { proto { srcDir(rootProject.file("beacon/security-spec/proto")) } }
  test { resources { srcDir(rootProject.file("beacon/security-spec/test-vectors")) } }
}

protobuf {
  protoc { artifact = "com.google.protobuf:protoc:$protocVersion" }
  plugins { id("grpc") { artifact = "io.grpc:protoc-gen-grpc-java:$grpcVersion" } }
  generateProtoTasks { all().configureEach { plugins { id("grpc") } } }
}

val verifySecuritySpec = tasks.register<Exec>("verifySecuritySpec") {
  inputs.dir(rootProject.file("beacon/security-spec"))
  inputs.file(rootProject.file("beacon/security-spec.properties"))
  inputs.file(rootProject.file("beacon/scripts/check-security-spec.cjs"))
  commandLine("node", rootProject.file("beacon/scripts/check-security-spec.cjs"))
}

tasks.named("generateProto") { dependsOn(verifySecuritySpec) }

tasks.named<Checkstyle>("checkstyleMain") {
  // Fixed compiler output, regenerated from the separately verified source.
  exclude("**/io/beacon/security/proto/v1/**")
}

val generatedSecurityResources = layout.buildDirectory.dir("generated/security-resources")
val generateSecurityVersionProperties =
  tasks.register<WriteProperties>("generateSecurityVersionProperties") {
    destinationFile.set(
      generatedSecurityResources.map { it.file("META-INF/beacon/security-version.properties") }
    )
    property("version", beaconVersion)
    property("spec.repository", securitySpecRepository)
    property("spec.revision", securitySpecRevision)
    property("schema.version", securitySchemaVersion)
    property("fingerprint.version", securityFingerprintVersion)
    property("wire.profile", securityWireProfile)
    property("protoc.version", protocVersion)
    property("grpc.version", grpcVersion)
    property("protobuf.runtime.version", protobufRuntimeVersion)
  }

tasks.processResources {
  dependsOn(generateSecurityVersionProperties)
  from(generatedSecurityResources)
}

tasks.named("assemble") {
  dependsOn(tasks.named("shadowJar"))
}

tasks.test {
  useJUnitPlatform()
  systemProperty("beacon.security.spec.schema-version", securitySchemaVersion)
  systemProperty("beacon.security.spec.fingerprint-version", securityFingerprintVersion)
  systemProperty("beacon.security.spec.wire-profile", securityWireProfile)
}
