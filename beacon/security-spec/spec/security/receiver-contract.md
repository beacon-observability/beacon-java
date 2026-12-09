# Security Receiver Contract

## Scope

This document defines the behavior required of a receiver that accepts the
[Security wire protocol](wire-protocol.md). It applies to both gRPC and HTTP
bindings.

## Request validation

A receiver MUST validate:

- the protobuf message is well-formed and within configured size limits;
- a findings request contains at least one finding;
- `ExportContext.resource` identifies the authenticated service; a
  producer-supplied service identity MUST NOT override the authenticated tenant;
- `event_id` is present and non-empty;
- `time_unix_nano` is positive;
- `instance_id` is present and non-empty;
- `finding_id` is present for findings;
- `fingerprint_version` is `1`;
- `sink` and `coverage` are present for findings;
- `attack_evidence` is present and its status is exactly `unknown`,
  `no_evidence`, or `suspected` (missing/empty/other values are invalid);
- all findings in one request share the same `instance_id`;
- `collection_id` is present for SBOM snapshots;
- `part_index` and `part_count` are either both present or both absent;
- `part_count` is at least 2 when present;
- `part_index` is in `[0, part_count)`;
- `snapshot_hash` is a lowercase SHA-256 digest of the full canonical inventory;
- dependency entries use the `Component` shape;
- strings are valid UTF-8 and within configured field limits.

Unknown protobuf fields MUST be preserved or ignored according to the receiver's
storage model. A receiver MUST NOT reject a request solely because it contains a
newer additive field.

A receiver SHOULD reject the whole request with `INVALID_ARGUMENT` or HTTP 400
when the request itself is malformed. Per-event semantic errors SHOULD be
reported through `partial_success` so valid events in the same batch are not
discarded.

Missing or invalid required finding attack evidence MUST receive a nonretryable
`invalid_event` per-event rejection. Receivers MUST NOT guess `no_evidence` or
`suspected`, and MUST NOT turn a malformed network event into an apparently
valid assessment. Unavailable analysis is represented by the producer as an
explicit `unknown` before transmission.

## Idempotency

The receiver MUST make event processing idempotent:

- Findings: the idempotency key is `event_id`. A repeated `event_id` with
  identical content is a duplicate and MUST NOT create a second occurrence.
- SBOM: the idempotency key is `instance_id`, `collection_id`, and `part_index`.
  A repeated part with identical content is a duplicate.

A receiver MAY store a digest of accepted content to detect conflicting reuse of
an `event_id`. Conflicting content for an existing `event_id` is a validation
error and SHOULD be reported as a non-retryable rejection.

## Findings

A receiver MUST:

- store the event time from `time_unix_nano`, not the receipt time;
- retain `event_id` and `finding_id` without recomputation;
- retain the resource and scope context supplied with the batch;
- honor `Coverage` fields and MUST NOT treat omitted evidence as proof of safety;
- accept all three `attack_evidence.status` values;
- accept `no_evidence` findings when a producer enables their export;
- avoid adding raw request values that the producer did not send.

A receiver MAY aggregate occurrences by `finding_id`. It MUST NOT present the
number of received occurrences as a confirmed attack count.

## SBOM assembly

A receiver MUST:

- group parts by `instance_id` and `collection_id`;
- verify that all parts of a collection share `time_unix_nano`,
  `started_at_unix_nano`, and `uptime_ms`;
- verify that `part_index` values are unique and cover the complete range;
- verify that `snapshot_hash` is identical across parts of the same collection;
- after assembly, recompute it using [snapshot-hash.md](snapshot-hash.md) and
  reject a mismatch without replacing the previous inventory;
- assemble dependencies exactly once;
- replace the previous inventory only after every part is present;
- leave the previous inventory intact when parts are missing;
- ignore late parts from an older completed collection when a newer complete
  collection exists;
- accept a complete empty snapshot and clear the previous dependency list.

A receiver MUST NOT treat a single missing part as an empty or incomplete
inventory.

For a single-part collection, the part key is logical index zero even though
both part fields are absent. All parts MUST also agree on part count and on the
presence as well as the values of optional start/uptime fields. Conflicting
content at an existing part index MUST NOT be appended twice or replace a
previous valid inventory. Temporary assemblies MUST have documented bounded
size and expiry; expiry leaves the last complete inventory intact.

## Partial success

A receiver SHOULD return `PartialSuccess` with per-event rejections:

- `rejected_events` is the number of rejected events;
- each `RejectedEvent` identifies `event_id`, a stable code, whether the event is
  retryable, and a bounded message;
- `retry_after_ms` is a hint for retryable rejections;
- an absent `partial_success` means every event was accepted.

`rejected_events` MUST equal the length of `rejected`. Rejected IDs MUST be
unique and belong to the current request. Do not use only an aggregate rejection
count when the producer needs per-event retry decisions. A receiver may
acknowledge an identical duplicate or reject it with nonretryable `duplicate`;
either outcome MUST be idempotent. A well-formed receiver reply is processing
evidence, not a backend ingestion assertion.

Codes SHOULD be stable across receiver versions. Recommended codes include
`invalid_event`, `too_large`, `duplicate`, `quota_exceeded`, and
`unsupported_field`.

## Transport errors and retry

A receiver MUST use transport-level errors for failures that affect the whole
request:

| Condition | gRPC | HTTP |
| --- | --- | --- |
| Malformed request | `INVALID_ARGUMENT` | 400 |
| Missing or invalid credentials | `UNAUTHENTICATED` | 401 |
| Authenticated but not permitted | `PERMISSION_DENIED` | 403 |
| Request too large | `RESOURCE_EXHAUSTED` | 413 |
| Rate or quota exceeded | `RESOURCE_EXHAUSTED` | 429 + `Retry-After` |
| Temporary unavailability | `UNAVAILABLE` | 503 + `Retry-After` |
| Unsupported method or message | `UNIMPLEMENTED` | 404 or 501 |

A receiver SHOULD include retry guidance for retryable conditions. It MUST NOT
return a retryable error for a payload that will never be accepted.

## Resource and tenant identity

The receiver derives tenant identity from the authenticated principal. The
`Resource` in the request describes the observed application and MUST NOT be
used to grant access.

A receiver MUST associate events with the resource supplied in the request. It
SHOULD reject or flag a request whose resource identity conflicts with a
previously authenticated service when the deployment requires a fixed mapping.

## Limits and backpressure

A receiver MUST enforce:

- maximum compressed and uncompressed request size;
- maximum findings per request;
- maximum SBOM part size;
- maximum string and repeated-field lengths;
- per-tenant or per-service request and byte rate limits;
- decompression limits that prevent decompression bombs;
- request timeouts.

When a producer exceeds a limit, the receiver SHOULD return a non-retryable
`too_large` rejection or a `413` response with a hint that the producer must
split the request. When a rate limit is exceeded, the receiver SHOULD return
`RESOURCE_EXHAUSTED` or HTTP 429 with `Retry-After`.

## Storage and acknowledgement

Accepting a request acknowledges that the receiver has taken responsibility for
processing it. It does not mean that the event has been analyzed, correlated,
indexed, or shown in a user interface.

A receiver SHOULD:

- persist accepted events before returning success when durability is part of
  the deployment contract;
- keep raw wire data or a canonical decoded form for audit and replay;
- record rejection and loss counters;
- expose delivery and ingestion health separately from producer-side delivery
  status.

A receiver MUST NOT claim exactly-once processing. Duplicate events within the
idempotency keys above are expected under retry.

## Security

A receiver SHOULD:

- require TLS for every non-loopback deployment;
- authenticate producers with bearer credentials or mutual TLS;
- avoid logging authorization headers or complete payloads;
- isolate tenants at storage and access-control boundaries;
- validate all lengths before allocation;
- apply rate limits after authentication;
- protect against decompression and protobuf parsing resource exhaustion.

## Conformance

A receiver conforms to this contract when it:

1. decodes the pinned `beacon.security.v1` messages;
2. validates the required fields and limits;
3. implements idempotency and SBOM assembly;
4. returns partial success and transport errors as described;
5. passes the shared receiver conformance scenarios;
6. documents its supported transports, limits, and retention behavior.

The shared conformance scenarios are described in
[security-wire-v1](../../test-vectors/security-wire-v1/README.md).
