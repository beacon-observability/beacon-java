# Beacon Java Changelog

This file records Beacon product changes only. The root [CHANGELOG.md](../CHANGELOG.md) retains the upstream changelog. The OTel tag and full commit are recorded in the [baseline file](upstream.lock.json).

## Unreleased

## Version 1.5.5 (2026-12-28)

### Added

- Set `OTEL_INSTRUMENTATION_EXECUTOR_METRICS_ENABLED=true` to collect [JVM executor metrics](https://github.com/beacon-observability/beacon-java/blob/v1.5.5/beacon/EXECUTOR-METRICS.md). The default is off. Supported `ThreadPoolExecutor` pools report worker usage, queue pressure, completed tasks and rejections. All metric readers can observe final completion totals after shutdown. Java 21+ thread-per-task executors report only active threads, counting workers until they exit even after cancellation. Scheduled pools and `ForkJoinPool` are excluded. ([#95](https://github.com/beacon-observability/beacon-java/pull/95))

**Full Changelog**: [v1.5.4...v1.5.5](https://github.com/beacon-observability/beacon-java/compare/v1.5.4...v1.5.5)

## Version 1.5.4 (2026-12-22)

### Added

- Set `BEACON_DBM_PROPAGATION_MODE=service` to include service and database metadata in [synchronous JDBC SQL comments](https://github.com/beacon-observability/beacon-java/blob/v1.5.4/beacon/TRACE-DBM.md). The default is `disabled`. In `full` mode, eligible direct PostgreSQL, MySQL and MariaDB statements also carry the database span’s `traceparent`. Prepared statements, Oracle and SQL Server receive only static metadata. Comments can appear in database logs. ([#93](https://github.com/beacon-observability/beacon-java/pull/93))

**Full Changelog**: [v1.5.3...v1.5.4](https://github.com/beacon-observability/beacon-java/compare/v1.5.3...v1.5.4)

## Version 1.5.3 (2026-12-15)

### Breaking Changes

- Security findings and runtime SBOM snapshots now use Security Wire v1 (`beacon-security-proto-v1`) over HTTP/protobuf or gRPC. OTLP Logs settings no longer deliver Security data. There is no dual write or automatic fallback to Logs. Application traces, metrics and logs keep their existing configuration. ([#90](https://github.com/beacon-observability/beacon-java/pull/90))
- Experimental HTTP Profiling uploads replace `service`, `env` and `version` with `service.name`, `deployment.environment.name` and `service.version`, respectively. Update receiver mappings before upgrading and set `deployment.environment.name` for environment grouping. ([#87](https://github.com/beacon-observability/beacon-java/pull/87))

### Added

- Set `BEACON_SERVICE_MAPPING` (for example, `postgresql=orders-db,redis=orders-cache,mongodb=orders-docs`) to add `db.system.alias` to matching JDBC, Jedis, Lettuce and MongoDB Java driver 4.0+ client spans. Mapping is off by default and preserves existing database and peer attributes. Display and grouping depend on the receiver. ([#91](https://github.com/beacon-observability/beacon-java/pull/91))

### Changed

- Runtime SBOM collection defaults to every 300 seconds. The agent sends the first complete snapshot and changes, then resends unchanged inventories after 1,800 seconds by default. Account for `otel.instrumentation.beacon-security.sbom.resend-interval-seconds` when checking freshness. Local CycloneDX JSON is compact, with optional `package` mode to omit locations and repeated lifecycle properties. ([#85](https://github.com/beacon-observability/beacon-java/pull/85))
- Security delivery shares the agent’s isolated OkHttp engine and supports TLS/mTLS, gzip and bounded retries. Local evidence, ledger and CycloneDX diagnostics remain available.

### Upgrade

- Verify that your receiver supports [Security Wire v1](https://github.com/beacon-observability/beacon-java/blob/v1.5.3/extensions/security/WIRE-PROTOCOL.md). Security is off by default. Set `BEACON_SECURITY_ENABLED=true` to enable it, including runtime SBOM unless `BEACON_SECURITY_SBOM_ENABLED=false`.
- For remote delivery, set `BEACON_SECURITY_EXPORTER_MODE=http` or `grpc` and configure `BEACON_SECURITY_EXPORTER_ENDPOINT` with the HTTP base URL or gRPC endpoint. The default mode is `none`. Signals without a configured endpoint stay local. HTTP appends `/v1/security/findings` and `/v1/security/sbom/snapshots` to the base URL.
- If your receiver still requires Security over OTLP Logs, stay on or restore the [v1.5.2 agent](https://github.com/beacon-observability/beacon-java/releases/tag/v1.5.2) with its previous Logs configuration. Restore the previous Profiling mappings if rolling back.

**Full Changelog**: [v1.5.2...v1.5.3](https://github.com/beacon-observability/beacon-java/compare/v1.5.2...v1.5.3)

## Version 1.5.2 (2026-12-03)

### Added

- Report the Java runtime major version (for example, `8` or `21`) as a string in the
  `language_version` LogRecord attribute on Security findings and runtime SBOM inventory records.
  ([#82](https://github.com/beacon-observability/beacon-java/pull/82))

### Fixed

- Restore clean builds of the Restlet 1.1 and 2.0 instrumentations by resolving their dependencies
  from a working Maven repository.
  ([#83](https://github.com/beacon-observability/beacon-java/pull/83))

**Full Changelog**: [v1.5.1...v1.5.2](https://github.com/beacon-observability/beacon-java/compare/v1.5.1...v1.5.2)

## Version 1.5.1 (2026-11-26)

- **Breaking:** Correct Security Logs to the merged `beacon-security-log-record-v1`
  binding: export compact JSON directly as Body, move `observed_at` to native
  `time_unix_nano` and finding `occurrence_id` to `attributes.event_id`, and omit
  both moved fields from Body. All other Body fields and nesting remain unchanged.
  Remove the SIEM/`message` wrapper, budget and split inventory by final Body bytes,
  and preserve exact event time and stable IDs across queued export. Evidence JSONL
  stores a file-only record containing native metadata and the identical Body.
  See [receiver and evidence-file migration](../extensions/security/LOG-OUTPUT.md).

- Add opt-in HTTP server response trace ID injection with default header `btrace-id`,
  configurable names, valid unsampled context support, and preservation of application
  headers. Implement Tomcat commit and Netty 4.1 HTTP/1 paths; see
  [configuration and verification scope](HTTP-RESPONSE-TRACE-ID.md).

## Version 1.5.0 (2026-11-23)

- **Breaking:** Security OTel Logs and evidence JSONL now use the `beacon-security-siem-v1`
  SIEM envelope with fifteen base fields plus required process identity and available trace
  correlation. Parse `message` to recover the complete serialized v2 finding or
  dependency inventory, including detailed evidence and multipart metadata. Preserve process and
  available trace correlation directly in the envelope. Fingerprint v1, detection, sampling, and default `no_evidence`
  filtering are unchanged. Use configured Resource `tenant.id` when present, otherwise `default`;
  unavailable actor/client IP remain empty. Include envelope and escaping overhead in byte budgets
  and inventory splitting; do not silently shorten the original message on conversion overflow.
  Inventory byte planning uses the exporter's UTF-8 serialization path, including supplementary
  Unicode escaping, so near-limit dependency parts remain exportable.
  Manifest and embedded specification provenance record the wire profile separately from schema v2.
  Within finding `message`, remove `server_span_id` and rename `current_span_id` to `span_id`,
  including when it equals the HTTP server span ID. Preserve numeric `trace_flags`; associate
  the native log with the invocation span and omit unknown spans without a request-entry fallback.

## Version 1.4.2 (2026-11-23)

- Reject profiling HTTP timeouts below one millisecond so they cannot become infinite waits.

- Restore the existing DataKit-compatible multipart/JFR upload for the `http` profiling
  exporter name. Preserve `datakit` as an alias and `OTEL_PROFILING_ENDPOINT`; no
  OTLP Profiles receiver or gRPC service is required. Reserve `otlp` for a future
  OTLP Profiles implementation; it is no longer accepted as a multipart exporter name.

## Version 1.4.1 (2026-11-20)

- Integrated official OTel Java Instrumentation [v2.34.0](https://github.com/open-telemetry/opentelemetry-java-instrumentation/releases/tag/v2.34.0), pinned to `c220c0c83d8bdf04be7d41276624dfb83b1c91fd`, with its SDK and build constraints. Review the root upstream changelog for compatibility and migration notes; Beacon product versioning remains independent.

## Version 1.4.0 (2026-11-12)

- **Breaking:** replace the dedicated multipart profiling exporter with OTLP Profiles
  over HTTP/protobuf or gRPC. `OTEL_PROFILING_EXPORTER` accepts `otlp` and `file`.
  OTLP uses `OTEL_EXPORTER_OTLP_PROFILES_*`; file export uses the
  `OTEL_PROFILING_FILE_PATH` directory and ignores endpoint settings.

- Fix container packaging of CI-promoted releases: validate the retained SBOM against its
  recorded build commit while checking that build and release source trees are identical.
  Keep historical release versions and distribution names valid in container smoke tests.

## Version 1.3.5 (2026-11-06)

- Report `telemetry.distro.name=beacon-java-instrumentation` in both flat and declarative
  Agent configuration, paired with the Beacon product version. Update filters and dashboards
  matching the previous defaults, `opentelemetry-java-instrumentation` or
  `opentelemetry-javaagent`, when upgrading. SDK identity remains unchanged.

## Version 1.3.4 (2026-11-03)

- Exclude `no_evidence` Security findings from event export by default. Set
  `BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED=true` to restore their export;
  retain `unknown`, `suspected`, and request-level evidence upgrades.
- Add opt-in automatic `service.name`, trace ID, and span ID fields to Logback and Log4j
  text patterns with `otel.instrumentation.logging.pattern-injection.enabled`.
  Preserve the date prefix and existing MDC converters; service name is available outside spans.

## Version 1.3.3 (2026-10-30)

- Reduce full CI matrix batching with up to 16 concurrent test jobs while retaining all 48
  JDK/mode/partition combinations. Discover test partitions without resolving the complete
  `check` task graph while preserving dependency/JDK suite selection and verifying exact legacy
  partition coverage. Refresh read-only test caches from trusted main on pushes and daily by
  downloading external dependency JARs for baseline/latest classpaths, and retain verbose
  per-test output in reports instead of streaming it for successful tests. Distributable Agent
  builds and formal release candidates remain isolated from restored dependency caches.

- SBOM scanning skips unrelated ZIP entry contents, avoiding false byte-limit failures on large
  resources. Nested JARs use bounded temporary files instead of whole-archive heap buffers and are
  hashed during copying in diagnostic mode. Production resolves only loaded artifact origins and
  their exact nested entry chains without hashing artifact contents. Successful parses are reused
  until file attributes change; `beacon.security.sbom.cache.seconds` no longer triggers periodic
  rescans. Complete periodic
  inventory updates and full local diagnostic scans are preserved. Byte-limit warnings identify
  the affected artifact/entry and distinguish nested archive, metadata, and total read limits;
  failed collections retain the previous inventory.

- Dependency `name` preserves `groupId:artifactId` when Maven metadata is available; fallback names
  retain the actual artifact identity instead of shared product titles such as `Apache Tomcat`.
  A unique filename-matching Maven coordinate identifies the primary artifact in shaded JARs.
  Exclude JDK installation libraries, including Java 8 extension JARs, from application inventory.
  Exported `hash` now contains the lowercase MD5 of UTF-8 compact JSON `[name,version]` for
  deduplication, including finding components. Migrate consumers that treated this field as an
  artifact SHA-256; equal coordinates now deduplicate across physical copies. The existing
  `name`/`version`/`hash` field layout and schema version 2 remain unchanged. Local CycloneDX
  content hashes retain their standard SHA-256 meaning.

- Integrated official OTel Java Instrumentation [v2.33.1](https://github.com/open-telemetry/opentelemetry-java-instrumentation/releases/tag/v2.33.1), pinned to `d9045e02e0711837d54f0fd058cd55f77742506d`, with its SDK and build constraints. Review the root upstream changelog for compatibility and migration notes; Beacon product versioning remains independent.

- Avoid publishing an empty premain dependency list: retry collection every second until the first
  dependency is observed, then use the configured refresh interval. Preserve empty updates when
  previously loaded dependencies disappear. Exclude generated class directories from dependency
  and finding component identities. Recover explicit Manifest coordinates when artifact and
  version agree, without guessing Maven groups from vendor or OSGi names.

- Add a separate GHCR distribution workflow for already published stable Agent JARs, with native
  amd64/arm64 image acceptance, protected promotion, and a Kubernetes init-container smoke test.

- Dependency inventory includes `started_at` (JVM process start time) and `uptime_ms`
  (uptime at collection start), obtained from RuntimeMXBean without an additional timer.

- Security schema version 2 exports only request findings and periodic dependency inventory.
  Inventory now defaults to a configurable 300-second collection delay and sends every result,
  even when unchanged; failed collections emit nothing so consumers retain the previous valid list.
  Remove inventory status/error. Findings retain unknown/no_evidence/suspected attack-evidence
  classification; all Security logs use OTel INFO severity.
  Compact finding bodies by removing Resource duplicates, fixed assessment/validation placeholders,
  outcome, redundant span IDs and empty fields. Preserve non-empty evidence, sampling quality,
  stable fingerprints and classification reasons; consumers must accept omitted evidence arrays.
  Remove independent health, summary, diagnostic, loss, and truncated-record events, the diagnostic
  queue, pending-loss reporting, and SBOM history/revision/release identifiers. Production no longer
  retains full local finding representatives or runs the local snapshot timer unless enabled.
- Consumers must support `beacon.security.sbom.inventory` and complete multipart updates, replace
  `evidence_id` with `occurrence_id`, read direct component name/version/hash, and aggregate finding
  counts themselves. `application_id` is removed; reuse the runtime `instance_id`. Fingerprint v1
  and finding IDs are unchanged. Exception scopes now require only stable `scope.finding_id`.
  Sampling omission no longer implies truncation; `collection_complete` describes observation
  quality. Runtime object names constructed by collectors must also use the UUID directly.
  The pinned schema-v2 contract and collector migration must be adopted before deployment.

## Version 1.3.2 (2026-10-26)

- Preserve PostgreSQL JDBC client spans when Security is enabled together with tracing, logs,
  and metrics. Security now computes frames for its own rewritten methods before tracing advice
  is applied, avoiding class-wide frame resolution of injected tracing helpers.

## Version 1.3.1 (2026-10-22)

- Security call sites check collection activity before allocating argument arrays or boxing values.
  Request settings and rules are cached, untracked string propagation avoids building call records,
  and Java 9+ stack capture stops at bounded business frames. Request evidence preparation runs
  outside the global ledger lock; triage decisions are indexed and cached until policy expiry.
- Abandoned Security request states now release active-request and process-byte budgets through
  Java 8 compatible reference cleanup. Suspected attack evidence and operational diagnostics have
  separate bounded priority queues and reserved export budget. Recent delivery health recovers
  after 60 seconds without hiding cumulative loss or historical incomplete requests.
- Security detects tainted SQL quote boundaries and covers file reader/writer APIs, HTTPS connection
  subclasses, JDBC batch and large-update sinks. Batch evidence is tracked per statement and cleared
  after successful execution or clearBatch. Fixed prepared-statement bindings remain non-findings.
  Logical business-site lookup continues past classes unavailable to the current context loader.

- Spring AI chat and Alibaba tool spans now scope child work correctly. Optional content telemetry
  failures no longer interrupt model calls or streams. Streaming telemetry keeps separate bounded
  choice buffers, ignores null text, preserves finish reasons through usage-only chunks, and releases
  spans on completion, failure, and cancellation. The new experimental Spring AI
  `stream-content.max-length` setting defaults to 65536 total characters per stream.
- Alibaba tool arguments and results are now omitted unless
  `otel.instrumentation.genai.capture-message-content=true`. Opted-in payloads are limited to 8192
  characters by default through the experimental `spring-ai-alibaba-agent.tool-content.max-length`
  setting and report truncation. Deployments relying on tool payloads must explicitly opt in.

- Profiling now serializes its final export after in-flight work, includes the remaining interval
  after earlier successful exports, and bounds close waiting to ten seconds. Empty JFR intervals
  produce no file or upload. Startup failures no longer interrupt the remaining agent listeners,
  and unused exporter configuration is not parsed.
- Profiling preserves final JFR chunks in detached temporary files before the JDK shutdown hook
  removes its repository. `temp-dir` now selects the staging directory; files are deleted after
  export. `stack-depth` reports that it requires JVM-wide
  `-XX:FlightRecorderOptions=stackdepth=<depth>` configuration. The agent does not mutate other
  recordings' global settings.
- The JDBC `otel.jdbc.sql.obfuscation` compatibility alias now works through configuration files
  and environment variables. Either effective flat key being true enables parameter capture,
  including when the other key is explicitly false. The alias retains its historical meaning:
  enabling it captures parameters and disables query sanitization.

## Version 1.3.0 (2026-10-19)

- Use `beacon-java` as the Gradle root project name in build output and CI summaries.
- Security now exports a finding occurrence for every request that triggers it, preserving trace
  correlation independently of full-evidence sampling. Sampled-out evidence is explicitly marked;
  consumers must honor `evidence_sampled` and `truncated`. Log volume can increase for repeated findings.
- Security findings now carry request-specific attack evidence independently of code risk. Bounded
  analysis supports an opt-in ANSI SQL lexical subset and simple POSIX shell scripts; unsupported
  syntax, imprecise taint, and missing boundary policies remain unknown. No result claims successful
  exploitation. Stronger evidence bypasses ordinary sampling and is retained across later ordinary requests.

## Version 1.2.0 (2026-10-16)

- Integrated official OTel Java Instrumentation [v2.32.0](https://github.com/open-telemetry/opentelemetry-java-instrumentation/releases/tag/v2.32.0), pinned to `1b8644f8eb11d90295b1c313391aa84edeeec6e2`, with its SDK and build constraints. Review the root upstream changelog for compatibility and migration notes; Beacon product versioning remains independent.

### Upstream synchronization

- Updated the adopted baseline from OTel Java Instrumentation v2.31.1 to
  [v2.32.0](https://github.com/open-telemetry/opentelemetry-java-instrumentation/releases/tag/v2.32.0),
  pinned to `1b8644f8eb11d90295b1c313391aa84edeeec6e2`, with SDK 1.66.0 and the matching build constraints.
  Beacon product versioning remains independent of the upstream version.
- Preserved Beacon's JDBC, experimental Profiling, Spring AI / Alibaba Agent, and embedded Security
  enhancements. Security remains opt-in and is distributed in the complete Agent JAR.

### Compatibility and build requirements

- Building from source now requires **JDK 25**, matching the upstream build. This is a build
  requirement and does not by itself change or expand the supported application runtime matrix.
- Adapted Spring AI instrumentation to the new GenAI streaming interface. Streaming requests emit
  `gen_ai.request.stream=true`; ordinary calls omit that attribute.
- Before upgrading, review the v2.32.0 entry in the root [upstream changelog](../CHANGELOG.md),
  especially unstable API changes, the JMX SPI, and configuration deprecations. Validate custom
  extensions and affected configuration against the new baseline.
- Profiling remains experimental. Runtime support and release acceptance remain tied to the
  published artifact's validation evidence; no new platform support is claimed by this update.

### Release preparation

- Prepared the independent Beacon 1.2.0 product version in the upstream synchronization PR.
  Formal publication still requires full Beacon CI on the exact merge commit and the controlled
  candidate build and approval process.

## Version 1.1.0 (2026-10-02)

This release adds Beacon Security to the complete Beacon Java agent as an opt-in capability. The
publication scope is the versioned complete Agent JAR; it does not include a standalone Security
extension JAR or a Beacon-owned container image.

### Beacon Security

- Migrated the Java runtime data-flow and runtime SBOM implementation into the internal
  `extensions/security` module and embedded it in the complete Beacon Java agent. Applications use
  one Agent JAR, while Security remains disabled by default and shares OpenTelemetry resource
  identity and OTLP Logs delivery.
- Established the initial `beacon.security.*` configuration and `beacon.security.*` event contract
  without legacy compatibility aliases, added local diagnostic output as an explicit opt-in, and
  added a Boot 2 end-to-end smoke test plus a native Kubernetes initContainer deployment example.
- Pinned the language-neutral
  [Beacon Security specification](https://github.com/beacon-observability/beacon-security-spec) by
  immutable commit and embedded its repository, revision, schema version, and fingerprint version
  in the complete Agent artifact provenance.
- Published Security as part of `beacon-javaagent-1.1.0.jar`, disabled by default. The Kubernetes
  initContainer manifest is a deployment example and does not imply publication of a Beacon-owned
  container image.

### Engineering and release

- Added Beacon-owned release preparation and controlled publication workflows. A formal release is
  bound to a successful full Beacon CI run for the exact source commit, promotes one tested Agent
  candidate without rebuilding it, and publishes its checksum, SPDX SBOM, provenance, licenses,
  notices, and GitHub build-provenance attestations.
- Added a repository-owned Spring Boot 2 fixture and made the packaged-agent CI path verify dynamic
  SQL detection, prepared-statement suppression, runtime SBOM output, and delivery health.

## Version 1.0.0 (2026-09-28)

This is the first public stable release of Beacon Java. The actual support scope is defined by acceptance records bound to the artifact digest.

### Removed capabilities

- Temporarily removed the Taobao HSF Javaagent and library modules together with the `hsf-sdk` dependency, eliminating the build's dependency on developer-local artifacts. The current agent no longer provides HSF auto-instrumentation, and the former `otel.instrumentation.hsf.enabled` and `otel.instrumentation.hsf-client.enabled` switches cannot restore it. Users who depend on HSF trace collection should migrate only after support has been restored and validated. The historical source remains in Git history.

### Upstream synchronization

- Integrated official OTel Java Instrumentation [v2.31.1](https://github.com/open-telemetry/opentelemetry-java-instrumentation/releases/tag/v2.31.1), pinned to commit `8ad06a082e051f366f19c16ad95a7b68edf30afd`, together with its SDK 1.65.0, dependency constraints, and Gradle Wrapper.
- Retained downstream implementations for legacy JDBC configuration compatibility, Profiling, Spring AI, and Alibaba Agent, together with Beacon packaging and workflow isolation. HSF is temporarily removed as described above. Beacon product version `1.0.0` is the first public stable release.
- Upstream 2.31.x includes unstable API changes and configuration deprecations. Review the root [upstream changelog](../CHANGELOG.md) when upgrading. Version 2.31.1 fixes the stable semantic-convention API compile dependency for Spring Boot autoconfigure and starter.
- Corrected YAML description syntax and default-value representation in the Profiling metadata, and documented the actual default file export path. Runtime configuration and behavior are unchanged.

### Engineering and release

- Migrated the source repository to `beacon-observability/beacon-java` and updated Beacon CI repository-isolation conditions, project entry links, and product vendor identity.
- Added a dedicated Beacon CI entry point. Regular pull requests use a reduced JDK matrix while retaining all test partitions and both Indy modes; changes to shared core code or the upstream baseline automatically expand validation. Heavy compatibility testing is available through a manual entry point, and upstream pull-request image builds no longer run automatically in Beacon. Independent security checks remain enabled, and the packaged agent now has HTTP, TraceContext, and OTLP trace export smoke tests.
- Established `main` as the product development branch while retaining full upstream history and existing downstream enhancements.
- Introduced independent product versioning, beginning with public stable release `1.0.0`.
- Named the complete agent `beacon-javaagent-<Beacon-version>.jar`. Its Manifest records the Beacon version, module build version, upstream tag, and upstream commit, and the artifact embeds provenance records.
- Isolated inherited release and repository-management automation while retaining build checks, and established independent Beacon synchronization and release processes.
- Established this changelog as the product change record instead of maintaining a separate downstream delta ledger.

### Initial import

- Imported the complete source tree from historical downstream commit `73a8f7edd0415f0e8651d3d1f3f295e6e6d4d1ea`. The adopted official release ancestor was OTel Java Instrumentation `v2.30.0`.
- Inherited legacy JDBC configuration compatibility, experimental JFR Profiling and DataKit export, Spring AI, Spring AI Alibaba Agent, and HSF instrumentation. These implementations existed in the previous branch; they were not newly developed after migration and had not completed Beacon acceptance at import time.

### Known limitations

- Profiling remains an inherited experimental implementation, and migration to an Extension is not complete. See the [development guide](README.md#profiling-extension-boundary) for the intended direction.
- The startup log prefix and default `telemetry.distro.name` still come from the inherited implementation. The Beacon agent file name and Manifest identity do not imply that every runtime identifier has been rebranded.
