# Security Wire Protocol

## Status

This document proposes a new Beacon Security ingest protocol. It is not a
transport binding for the existing OpenTelemetry Logs contract and does not
guarantee wire compatibility with it. Producers that adopt this protocol use the
protobuf messages in [`proto/beacon/security/v1`](../../proto/beacon/security/v1)
as the source of truth.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, and MAY are to be
interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## Scope

The protocol carries two event families:

| Event family | Transport unit | Purpose |
| --- | --- | --- |
| Finding | Batch of occurrences | A modeled source-to-sink runtime observation. |
| Runtime SBOM snapshot | One snapshot part | The dependencies observed loading in one runtime process. |

The protocol does not carry application logs, traces, metrics, profiles,
application health, or arbitrary diagnostic events. Those remain separate
signals.

## Non-goals

- The protocol does not replace OpenTelemetry traces, metrics, logs, or
  profiles.
- The protocol does not guarantee durable delivery, replay, or exactly-once
  processing.
- The protocol does not establish that a finding is a confirmed vulnerability or
  that exploitation succeeded.
- The protocol does not define backend storage, query, or presentation models.

## Layering

```text
Event model        Finding and SbomSnapshot semantics
Wire model         protobuf messages in proto/beacon/security/v1
Transport bindings gRPC unary and HTTP/protobuf
Receiver contract  validation, idempotency, assembly, partial success
```

The event model is defined in [event-model.md](event-model.md). The receiver
contract is defined in [receiver-contract.md](receiver-contract.md).

## Protobuf source of truth

The protobuf package is `beacon.security.v1`. Language repositories generate
bindings from a pinned `beacon-spec` commit. Producers MUST NOT maintain a
hand-written copy of the message definitions.

The package version is the wire schema version. Messages do not carry a
redundant `schema_version` field. Event family is identified by the RPC method
and by the request message type.

Versioning rules:

- Fields may be added in `beacon.security.v1`.
- Existing field numbers, types, and meanings MUST NOT be reused.
- Removed fields MUST be reserved.
- Breaking changes require a new package version, for example
  `beacon.security.v2`.

Finding fingerprint version 1 is independent of the wire package version and
remains unchanged.

## Request context and identity

Every request carries one `ExportContext`:

```text
ExportContext
  ProducerInfo producer
  Resource resource
  InstrumentationScope scope
```

`Resource` and `InstrumentationScope` are Beacon-owned wire-compatible mirrors of
the OpenTelemetry data model. Producers SHOULD map the SDK resource and scope
directly. Service identity, deployment environment, host, container, and VCS
attributes remain ordinary resource attributes; the protocol does not introduce
a second service-name setting.

`ProducerInfo` identifies the Beacon implementation and runtime. It MUST NOT be
used as the observed application identity.

`instance_id` is carried per event and identifies one runtime process. It is not
the finding occurrence ID and is not a service identity.

## Transport bindings

### gRPC

```text
/beacon.security.v1.SecurityExportService/ExportFindings
/beacon.security.v1.SecurityExportService/PublishSbom
```

The initial contract uses unary RPCs. Producers batch findings in the request.
Streaming methods may be added later without changing the unary contract.

gRPC requirements:

- Use the standard `authorization` metadata for credentials unless deployment
  uses mutual TLS.
- Use gzip when compression is enabled.
- Send a deadline with every call.
- Set a bounded maximum receive message size on the receiver.
- Return transport-level failures with standard gRPC status codes.
- Return per-event rejections in `partial_success` while the RPC status is `OK`.

Retryable gRPC status codes include `UNAVAILABLE`, `RESOURCE_EXHAUSTED`, and
`DEADLINE_EXCEEDED`. Status codes such as `INVALID_ARGUMENT`,
`UNAUTHENTICATED`, `PERMISSION_DENIED`, and `UNIMPLEMENTED` are not retryable
without a configuration or payload change.

### HTTP

```text
POST /v1/security/findings
POST /v1/security/sbom/snapshots
```

The request body is the serialized `ExportFindingsRequest` or
`PublishSbomRequest`. The response body is the corresponding response message.

| Item | Requirement |
| --- | --- |
| Request `Content-Type` | `application/x-protobuf` |
| Request `Accept` | `application/x-protobuf` |
| Response `Content-Type` | `application/x-protobuf` |
| Compression | `Content-Encoding: gzip` when enabled |
| Authentication | `Authorization: Bearer <token>` or deployment-defined headers |
| User agent | `beacon-<language>/<implementation-version>` |

HTTP status mapping:

| Status | Meaning | Retryable |
| --- | --- | --- |
| `200` | Request accepted; inspect `partial_success` for per-event rejections. | No |
| `400` | Malformed request or invalid message. | No |
| `401` | Missing or invalid credentials. | No |
| `403` | Authenticated but not permitted. | No |
| `413` | Request or decompressed body exceeds receiver limits. | No, unless the producer splits the batch. |
| `415` | Unsupported content type or encoding. | No |
| `429` | Rate or quota exceeded. Honor `Retry-After`. | Yes |
| `503` | Receiver temporarily unavailable. Honor `Retry-After`. | Yes |

The receiver MAY return `google.rpc.Status` as the protobuf error body for
non-2xx responses. HTTP is a binding, not a second message model: payload
semantics MUST match gRPC.

## Batching and limits

Findings are batched by the producer. A request MUST contain findings from one
`instance_id`; producers SHOULD NOT mix processes in one request.

Recommended defaults:

| Limit | Finding batch | SBOM part |
| --- | --- | --- |
| Maximum events | 1000 | 1 snapshot part |
| Maximum uncompressed bytes | 1 MiB | 4 MiB |
| Flush interval | 5 seconds | Immediate after collection |

Receivers MUST enforce bound limits on compressed and uncompressed payload size,
event count, field count, string length, and decompressed body size. Producers
MUST split batches or SBOM snapshots before sending an oversized request. A
producer that receives `413` or `RESOURCE_EXHAUSTED` SHOULD reduce the next batch
size and retry the affected events.

## Delivery semantics

The protocol is bounded best effort.

- Producers MUST use bounded queues.
- Findings and SBOM MUST use independent queues so a large SBOM cannot block
  findings.
- Producers MUST retain the original `event_id` across retries.
- Producers MUST NOT reuse an `event_id` for different content.
- Producers SHOULD prefer suspected-attack findings over ordinary findings when
  capacity is limited.
- Producers MUST NOT replay events from unbounded disk queues as part of this
  protocol.
- On shutdown, producers SHOULD flush until their configured deadline, then drop
  remaining events and report loss through local diagnostics.

Retries can deliver a record more than once, while admission, retry exhaustion,
or shutdown can lose it. This bounded best-effort protocol does not guarantee
at-least-once delivery. Receivers MUST make processing idempotent by `event_id`.
For SBOM, the idempotency key is
`instance_id`, `collection_id`, and `part_index`.

An accepted request means the receiver accepted the request for processing. It
is not a guarantee that a backend query, correlation, or alert has completed.

## Partial success and retry

`PartialSuccess` reports per-event rejections:

```text
PartialSuccess
  rejected_events
  rejected[]
    event_id
    code
    retryable
    message
  error_message
  retry_after_ms
```

Producers MUST:

- retry only events marked `retryable=true`;
- drop non-retryable events and count them as loss;
- honor `retry_after_ms` and HTTP `Retry-After`;
- use exponential backoff with jitter;
- cap retry attempts and elapsed retry time;
- keep `event_id` unchanged for a retried event.

The total elapsed retry budget and each attempt deadline include connection
setup, TLS, sending, response headers, and response body consumption. A peer
that trickles bytes MUST NOT reset that budget. Shutdown MUST stop new attempts
and retry waits within the caller's deadline and account for each abandoned
queued or in-flight event once. If an OS operation such as DNS cannot be
cancelled, the component MUST document that limit, bound caller shutdown, and
prevent an expired operation from sending a late request.

An invalid PartialSuccess (mismatched count, duplicate IDs, or IDs outside the
request) MUST NOT be treated as successful delivery. Only explicitly retryable
per-event failures are eligible for per-event retry.

Receivers SHOULD return stable rejection codes such as `invalid_event`,
`too_large`, `duplicate`, `quota_exceeded`, and `unsupported_field`.

## Authentication and transport security

- TLS SHOULD be enabled for every non-loopback endpoint.
- Receivers SHOULD verify client identity with bearer credentials or mutual TLS.
- Producers MUST NOT put credentials in URLs or protobuf payloads.
- Producers MUST NOT log authorization headers or full payloads.
- Receivers SHOULD enforce per-tenant or per-service rate limits after
  authentication.
- Tenant identity is derived from the authenticated principal, not from a
  producer-supplied tenant field.

The protocol does not define a control plane. Runtime policy updates, pause and
resume, and triage remain separate capabilities.

## Configuration

Implementations that adopt this protocol use canonical `beacon.security.*`
configuration keys. These keys are specifically for the Beacon Security
transport; they do not reuse the OTLP Logs exporter settings.

| Canonical key | Environment binding | Default | Meaning |
| --- | --- | --- | --- |
| `beacon.security.exporter.mode` | `BEACON_SECURITY_EXPORTER_MODE` | `none` | `none`, `http`, or `grpc`. |
| `beacon.security.exporter.endpoint` | `BEACON_SECURITY_EXPORTER_ENDPOINT` | unset | Base endpoint. Required for remote export. |
| `beacon.security.exporter.headers` | `BEACON_SECURITY_EXPORTER_HEADERS` | unset | Comma-separated authentication or deployment headers. |
| `beacon.security.exporter.compression` | `BEACON_SECURITY_EXPORTER_COMPRESSION` | `gzip` | `gzip` or `none`. |
| `beacon.security.exporter.timeout_ms` | `BEACON_SECURITY_EXPORTER_TIMEOUT_MS` | `10000` | Per-request timeout. |
| `beacon.security.exporter.tls.ca_file` | `BEACON_SECURITY_EXPORTER_TLS_CA_FILE` | unset | Custom CA bundle. |
| `beacon.security.exporter.tls.cert_file` | `BEACON_SECURITY_EXPORTER_TLS_CERT_FILE` | unset | Client certificate for mutual TLS. |
| `beacon.security.exporter.tls.key_file` | `BEACON_SECURITY_EXPORTER_TLS_KEY_FILE` | unset | Client private key for mutual TLS. |
| `beacon.security.exporter.retry.max_attempts` | `BEACON_SECURITY_EXPORTER_RETRY_MAX_ATTEMPTS` | `5` | Maximum attempts for a retryable event. |
| `beacon.security.exporter.retry.max_elapsed_ms` | `BEACON_SECURITY_EXPORTER_RETRY_MAX_ELAPSED_MS` | `30000` | Total elapsed budget for one delivery operation, including waits. |
| `beacon.security.exporter.retry.initial_backoff_ms` | `BEACON_SECURITY_EXPORTER_RETRY_INITIAL_BACKOFF_MS` | `200` | Initial retry delay. |
| `beacon.security.exporter.retry.max_backoff_ms` | `BEACON_SECURITY_EXPORTER_RETRY_MAX_BACKOFF_MS` | `10000` | Maximum retry delay. |
| `beacon.security.exporter.batch.max_events` | `BEACON_SECURITY_EXPORTER_BATCH_MAX_EVENTS` | `1000` | Maximum findings in one request. |
| `beacon.security.exporter.batch.max_bytes` | `BEACON_SECURITY_EXPORTER_BATCH_MAX_BYTES` | `1048576` | Maximum uncompressed request bytes. |
| `beacon.security.exporter.batch.flush_interval_ms` | `BEACON_SECURITY_EXPORTER_BATCH_FLUSH_INTERVAL_MS` | `5000` | Maximum delay before flushing a finding batch. |
| `beacon.security.findings.exporter.enabled` | `BEACON_SECURITY_FINDINGS_EXPORTER_ENABLED` | `true` | Enable finding export when Security is enabled. |
| `beacon.security.sbom.exporter.enabled` | `BEACON_SECURITY_SBOM_EXPORTER_ENABLED` | `true` | Enable SBOM export when Security is enabled. |
| `beacon.security.findings.exporter.endpoint` | `BEACON_SECURITY_FINDINGS_EXPORTER_ENDPOINT` | unset | Optional finding endpoint override. |
| `beacon.security.sbom.exporter.endpoint` | `BEACON_SECURITY_SBOM_EXPORTER_ENDPOINT` | unset | Optional SBOM endpoint override. |

Rules:

- When `beacon.security.exporter.endpoint` is unset and no signal-specific
  endpoint is set, remote export is disabled. Local diagnostic output remains
  independent.
- The exporter MUST NOT fall back to `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` or
  `otel.logs.exporter`.
- Service identity continues to use `OTEL_SERVICE_NAME`,
  `OTEL_RESOURCE_ATTRIBUTES`, and the SDK resource.
- Implementations may add bounded tuning settings in their own repository, but
  the cross-language keys above use the documented meanings.

HTTP base endpoints append `/v1/security/findings` and
`/v1/security/sbom/snapshots`. A per-signal HTTP endpoint is already the complete
target URL; gRPC endpoints identify the channel authority, not an RPC path.
Headers are comma-separated `name=value` pairs. Split on commas and the first
`=` before percent-decoding each value; a literal comma is encoded as `%2C`.
Spaces may be written literally or as `%20`. A literal `+` stays `+`; this is
not HTML form decoding. Names are trimmed and case-insensitive. Reject control
characters (including decoded CR/LF) and malformed header pairs.
Implementations MUST reject
configuration that tries to replace transport-controlled Content-Type, Accept,
Content-Encoding, Content-Length, Host, or User-Agent. Do not include credentials
in endpoint URLs or configuration error messages. Unset endpoints disable the
corresponding signal; an enabled signal with malformed configuration fails
closed and reports a credential-free local diagnostic.

## Conformance

A producer conforms to this protocol when it:

1. generates bindings from the pinned protobuf package;
2. emits valid findings and SBOM snapshots for its declared event families;
3. passes the shared wire test vectors;
4. sends conformant gRPC or HTTP requests to the reference receiver;
5. implements partial success, retry, and idempotency rules;
6. reports its implemented transports, event families, and conformance results
   in its own repository.

Follow the [cross-language conformance guide](conformance.md) before claiming
producer, transport, receiver, or backend acceptance. Proto3 encodability alone
does not establish semantic validity. Changes in this revision clarify required
attack-evidence presence and make the full-inventory snapshot hash mandatory;
the protobuf field numbers/types and package remain unchanged. Implementations
must pin this revision explicitly rather than assume an old pin has adopted
these stricter validation requirements.

The shared vectors are described in
[security-wire-v1](../../test-vectors/security-wire-v1/README.md). Repository
validation includes `node scripts/check.mjs`, the pinned offline protobuf check,
and its failure-detection tests. The vector README lists reproducible commands.
Protobuf linting and binary compatibility checks use the Buf configuration at
the repository root; passing those checks does not replace semantic validation.

## Adoption

The protocol is a new capability. Producers and receivers may adopt it without
dual-writing the legacy OTLP Logs binding. A deployment that adopts the new
protocol configures `beacon.security.exporter.*` and disables the legacy security
log path. Local diagnostic files remain available regardless of remote transport.
