# Security protobuf transport

The development agent implements `beacon-security-proto-v1`, independently of OTel Logs.
The immutable spec commit and compiler/runtime versions are recorded in
[`security-spec.properties`](../../beacon/security-spec.properties). Exact protocol sources,
normative documents and shared vectors are vendored in [`beacon/security-spec`](../../beacon/security-spec).
Fingerprint v1 and retained local diagnostic formats remain unchanged.

## Agent transport reuse

Security uses the complete Agent's pinned OkHttp engine (5.5.1) through its public API and
isolated Agent class loader. It does not bundle another OkHttp/Kotlin stack, grpc-java, Netty
or native TLS libraries. Each signal owns its client, connection pool and cancellation lifecycle;
closing Security does not close the SDK's Trace, Logs or Metrics senders. Application-provided
OkHttp versions are not used by the embedded extension.

The SDK's generic Sender SPI was evaluated. Its HTTP response omits Content-Type and Retry-After,
and it does not expose redirect controls or individual call cancellation. Its gRPC response
abstraction also hides framing/truncation checks. Security therefore retains a small unary
HTTP/2 protocol adapter on the shared engine, preserving those checks, bounded responses,
absolute deadlines, gzip, retries and partial-success semantics. TLS/mTLS uses signal-local
JDK trust/key managers (PEM certificate chains and RSA/EC PKCS#8 keys), without modifying global
SSL settings. Java 8, 17 and 21 remain supported.

## Migration and configuration

Older releases send Security JSON through OTLP Logs. Upgrading requires a compatible receiver
and explicit Security exporter configuration. There is no implicit Logs fallback or dual write.
Application Trace, Logs and Metrics retain their existing configuration.

```sh
BEACON_SECURITY_ENABLED=true \
BEACON_SECURITY_EXPORTER_MODE=http \
BEACON_SECURITY_EXPORTER_ENDPOINT=http://127.0.0.1:9529 \
OTEL_SERVICE_NAME=orders \
OTEL_LOGS_EXPORTER=none \
java -javaagent:/opt/beacon/beacon-javaagent-<version>.jar -jar orders.jar
```

For gRPC use `BEACON_SECURITY_EXPORTER_MODE=grpc` and, for example, `http://127.0.0.1:4317`.
HTTPS uses TLS with hostname verification. The full canonical configuration table and defaults
are in the [pinned protocol](../../beacon/security-spec/spec/security/wire-protocol.md#configuration).
All listed keys and environment bindings are supported; JVM properties take precedence.
Default mode is `none`; unset corresponding endpoints disable remote delivery. Invalid
configuration closes the affected signal, counts a configuration error and preserves local output.

HTTP base URLs append `/v1/security/findings` or `/v1/security/sbom/snapshots`; per-signal HTTP
overrides are full URLs. gRPC endpoints are authorities without RPC paths. Headers split on commas
and the first `=` before percent-decoding values: `%2C` is a comma, `%20` a space, and `+` remains
literal. Header values must be printable ASCII after decoding. Transport-controlled headers,
malformed pairs, non-ASCII/control characters and credentials in URLs are rejected during
configuration, without starting a remote worker.
Both transports identify the producer with `beacon-java/<version>` in the User-Agent.
Errors do not echo configured secrets. `tls.ca_file` accepts a PEM trust bundle; mTLS requires
both a PEM client certificate (optionally followed by its chain) and unencrypted PEM PKCS#8 key.
Security findings and SBOM omit `process.command_args` and `process.command_line` by default:
application arguments can contain credentials unrelated to exporter configuration. Other Resource
attributes retain their types and array positions. This does not mutate the SDK Resource used by
other signals.

Service identity and typed attributes come from the final SDK Resource. Producer build identity
and Security instrumentation scope are separate. Exact event nanoseconds and invocation trace/span
correlation are retained. Unavailable analysis generates explicit `unknown/analysis_unavailable`;
explicit invalid attack-evidence status/reason values are rejected before queue admission.

## Delivery, SBOM and local output

Local processing remains bounded and applies existing per-signal rate/byte budgets. Independent
remote finding/SBOM workers use bounded queues, with reserved priority capacity for suspected
findings. Default `no_evidence` filtering precedes admission and is not loss. Use
`beacon.security.export.no-evidence.enabled=true` to include those findings.

Accepted records leave the pending set. Only explicitly retryable per-event rejections are retried,
with unchanged IDs/content. Rejection counts, uniqueness and request membership are validated;
malformed replies are not successful delivery. Transport retries have bounded attempts, jittered
backoff, retry-hint handling and total elapsed time. One-shot request bodies prevent OkHttp
from silently replaying POSTs. The exporter owns and counts each network attempt.

### HTTP 413 and the attempt limit

`beacon.security.exporter.retry.max_attempts` (default `5`) counts network attempts per event,
including the initial request. Splitting a batch locally before transmission costs no attempt.
An HTTP `413` consumes one attempt for every finding in the request. With attempts and time
remaining, the exporter honors backoff and `Retry-After`, then splits the batch in half. Both
halves keep the original event IDs, attempt history and elapsed-time deadline.

| Attempt limit | Responses for a two-finding batch | Result |
| --- | --- | --- |
| 1 | 413 | One request. Both findings exhaust their budget. |
| 2 | 503, then 413 | Two requests for the same batch. Both findings exhaust their budget. |
| 3 | 503, then 413, then two successes | The third attempt for each finding is a separate request. Four requests in total. |

A final-attempt `413` on a multi-finding batch increments `security.remote.retry_exhausted` and
the loss count once per remaining finding. No split requests are sent. A single finding or SBOM
part cannot be split further and is counted as `too_large` on a size rejection.

Generic gRPC `RESOURCE_EXHAUSTED` uses bounded backoff retries with unchanged payloads;
only an explicit message-size error from the pinned gRPC implementation triggers splitting.

### SBOM and shutdown

All SBOM parts share a collection ID, collection time and mandatory hash of the complete dependency
multiset. Canonicalization uses unsigned UTF-8 sorting, exact escaping, optional hash presence,
and duplicate retention; unpaired surrogates are rejected. Metadata identity hashes are distinct
from artifact digests. Parts fit the complete protobuf envelope and retained local JSON budget.
Failed collections never publish successful empty inventories. Local CycloneDX writes and component
resolution precede export batching and continue if batching fails. Wire-size limits apply only when
the SBOM remote transport is active. Batching failures are logged and exposed separately as
`last_export_failure_at` / `last_export_error_type` in inventory health; the next refresh retries.

Shutdown flushes within `beacon.security.export.close.timeout.millis` (default 3000), then cancels
requests/backoff and counts abandoned pending records once. OS DNS can outlive cancellation on a
daemon worker; caller shutdown stays bounded and the canceled/expired call cannot issue a late
HTTP request after resolution returns. No durable replay, exactly-once or at-least-once guarantee
is provided. Queue admission and per-event acceptance do not establish backend storage.

The ledger exposes local processing and `security.remote.*` / `sbom.remote.*` counters.
`backend_acknowledgement` remains `unknown` without external query evidence. Evidence JSONL,
ledger and CycloneDX formats remain independent; [local evidence](LOG-OUTPUT.md) never contains
wire-only collection metadata. Local writes are flushed, not fsynced.

## Verification

Use JDK 25 for the build, then test the supported application JVMs separately:

```sh
node beacon/scripts/check-security-spec.cjs
./gradlew :extensions:security:test :javaagent:assemble
./gradlew -p beacon/testing/security-smoke-fixture shadowJar
node beacon/scripts/security-smoke.cjs <agent.jar> <fixture.jar>
```

Pinned Gradle tools generate production Java messages and test-only gRPC server stubs; no runtime
compiler or sibling SDK checkout is required. The recorded grpc.version pins that test toolchain,
not a bundled grpc-java runtime. `verifySecuritySpec` rejects vendored source/vector drift before generation.
Tests consume shared request bytes, hashes/invalid inputs, partial-success cases and receiver
scenarios, plus real HTTP/gRPC servers, gzip, CA/mTLS, deadlines and shutdown. The packaged-agent
HTTP smoke uses Logs disabled and compares semantic fields to retained local evidence. Its
test-only receiver adapter is not a production storage implementation.

Backend acceptance additionally requires fresh service/run/instance and exact event/collection IDs,
a receiver version/workspace, an absolute query window, pagination/indexing-delay handling,
field types, full SBOM/hash and replacement-state checks. Report conformance levels, runtime
coverage and external gaps in the implementation PR. Local/CI success alone does not certify a
deployed DataKit, center storage or released agent.
