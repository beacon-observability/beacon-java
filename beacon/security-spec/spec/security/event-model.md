# Security Event Model

## Status

This document defines the logical event model carried by the
[Security wire protocol](wire-protocol.md). It is a new protocol rather than a
new binding for the existing OpenTelemetry Logs record. The model is derived
from the v2 Security semantics, but the wire shape is the protobuf package
`beacon.security.v1`.

Finding fingerprint version 1 remains unchanged.

## Common event identity

| Concept | Field | Meaning |
| --- | --- | --- |
| Occurrence | `Finding.event_id` | Identifies one occurrence. Retries retain the value. |
| Fingerprint | `Finding.finding_id` | Stable identity shared by equivalent observations. |
| Process | `Finding.instance_id`, `SbomSnapshot.instance_id` | Identifies one runtime process. |
| Collection | `SbomSnapshot.collection_id` | Identifies one SBOM collection round across parts. |
| Time | `time_unix_nano` | Event observation or collection time. Never replaced by export time. |

Service, deployment, host, container, and VCS identity are carried by
`ExportContext.resource`, not repeated in each event.

## Finding

A finding records a source-to-sink observation. It does not establish that the
input was malicious, that a vulnerability exists, or that exploitation
succeeded.

### Identity fields

| Field | Required | Meaning |
| --- | --- | --- |
| `event_id` | Yes | Per-occurrence identity. Must be non-empty and stable across retries. |
| `time_unix_nano` | Yes | Positive signed 64-bit Unix epoch nanoseconds. |
| `instance_id` | Yes | Runtime process identity, normally a UUID. |
| `finding_id` | Yes | Stable fingerprint, normally `finding-` plus a lowercase SHA-256 hex digest. |
| `fingerprint_version` | Yes | `1`. |
| `rule` | Yes | Open vocabulary; canonical values are documented below. |
| `precision` | SHOULD | Retained flow precision, for example `exact`. |
| `attack_evidence` | Yes | Present message with a valid, non-empty status. |
| `sink` | Yes | Present message; it may be empty when details are unavailable. |
| `coverage` | Yes | Present message even when all scalar values are defaults. |

Canonical rule values are `sql_injection`, `command_injection`,
`command_execution`, `ssrf`, `http_request_input`, and `path_traversal`.
Implementations MUST document the rules they actually emit.

### Attack evidence

Every Finding MUST carry `attack_evidence` and its non-empty `status`.
These are semantic requirements: proto3 can serialize an absent message or an
empty string, but that does not make the finding valid. Producers MUST validate
the modeled event before network delivery. When analysis is unavailable, they
MUST generate `unknown`; the standard reason for that case is
`analysis_unavailable`. Explicit invalid statuses MUST NOT be silently converted
into a different assessment.

`attack_evidence.status` is one of:

| Status | Meaning |
| --- | --- |
| `unknown` | Analysis is unavailable, unsupported, imprecise, or requires missing policy. |
| `no_evidence` | Supported analysis found no attack evidence. This is not a safety verdict. |
| `suspected` | Supported analysis found a possible attack feature. This is not proof of exploit success. |

`attack_evidence.reason` is a bounded machine-readable string. It MUST NOT
contain raw request values. The empty string is valid when no reason is known;
an absent proto3 scalar has that same meaning. This does not relax the required
message or status. SBOM snapshots do not carry attack evidence.

By default, producers do not export findings with status `no_evidence`.
`unknown` and `suspected` remain eligible. Filtering happens before queue
admission and is not export loss. The setting is
`beacon.security.export.no-evidence.enabled`.

### Request, sink, trace, and component

`RequestContext` contains the available method, route, HTTP status code, and
non-empty error type. The protocol does not add client IP, user identity, tenant,
or other request fields that the producer did not observe.

`SinkContext` describes the modeled sink. Canonical roles include
`sql_template`, `shell_script`, `argument`, `executable`,
`destination_address`, `destination_unknown`, `file_path`, and
`path_or_query`. File operations use `read`, `write`, `copy`, `rename`,
`delete`, or `unknown`. Path roles use `source`, `target`, or `unknown`. HTTP
input parts use `path`, `query`, or `path_or_query`.

`TraceContext` contains lowercase hexadecimal trace and span IDs and the W3C
trace-flags byte. `span_id` is the span active at detection. A trace ID does not
guarantee that the backend retained the trace.

`Component` identifies the artifact that contains the observed sink. It contains
`name`, `version`, `identity_hash`, and optional `artifact_sha256`.
`identity_hash` is a metadata deduplication key. `artifact_sha256` is the digest
of an actual observed artifact and is not a synthetic metadata digest.
Dependency names MUST be non-empty. An unknown version is the empty string;
producers MUST NOT invent a version. Optional identity/artifact hash absence is
different from an explicitly present empty string.

### Evidence

`Evidence` contains structural taint information:

- `Source`: `id`, `type`, `name`, `location`, `value_type`, optional
  `value_length`.
- `Propagation`: `id`, optional `parent_id`, `source_id`, `operation`,
  `location`.
- `EvidenceRange`: `source_id`, `start`, optional `end`, `exact`, `unit`.
- `stack`: call-stack frames as strings.

Evidence MUST NOT contain raw request values, SQL text, shell scripts, or other
captured input.

Range units are `utf16_code_unit`, `unicode_code_point`, and `byte`. Ranges are
zero-based half-open intervals.

### Coverage

`Coverage` describes collection and evidence quality:

| Field | Meaning |
| --- | --- |
| `evidence_sampled` | Whether detailed evidence was retained for this occurrence. |
| `evidence_sample_reason` | Why evidence was retained or omitted. |
| `collection_complete` | Whether collection completed for this observation. |
| `coverage_gaps` | Known collection or modeling gaps. |
| `truncated` | Whether a collection or encoding limit reduced the record. |
| `truncation_reason` | Why the record was reduced. |

Omitted evidence arrays do not mean that no taint was observed. Consumers MUST
honor sampling and coverage fields and MUST NOT treat an empty evidence object as
proof of safety.

## Runtime SBOM snapshot

`SbomSnapshot` publishes a dependency inventory collected from one runtime
process.

### Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `event_id` | Yes | Identity of this part. Stable across retries. |
| `collection_id` | Yes | Identity of the collection round shared by all parts. |
| `time_unix_nano` | Yes | Collection time, identical for all parts. |
| `instance_id` | Yes | Runtime process identity. |
| `started_at_unix_nano` | SHOULD | Process start time; absence means unknown. |
| `uptime_ms` | SHOULD | Process uptime at collection start; absence means unknown. |
| `part_index`, `part_count` | Conditional | Absent for a single-part snapshot. |
| `dependencies` | Yes | Complete dependency list for this part. |
| `snapshot_hash` | Yes | Lowercase SHA-256 of the full canonical dependency list. |

`part_index` is zero-based. `part_count` MUST be at least 2 when present. Both
fields MUST be supplied together.

`dependencies` entries use the `Component` shape. Implementations MUST NOT invent
missing versions or label metadata digests as artifact digests.

### Collection and publication

Collection runs serially. The default delay after a completed collection is 300
seconds.

A producer publishes a snapshot when:

- it completes the first valid collection for the runtime instance;
- the canonical dependency list differs from the last snapshot accepted by the
  local export path;
- the unchanged-snapshot resend interval has elapsed; or
- local admission of any part of the previous attempted snapshot failed.

The default unchanged-snapshot resend interval is 1,800 seconds. Elapsed time is
measured on a monotonic clock from the collection that produced the last
snapshot whose parts were all accepted locally.

A valid empty list is a complete empty snapshot and can clear a previous
inventory. Failed collection or scan errors emit no snapshot and leave the
publication baseline intact.

### Multipart assembly

A producer splits an oversized snapshot into parts. All parts share
`instance_id`, `collection_id`, `time_unix_nano`, `started_at_unix_nano`, and
`uptime_ms`.

Receivers MUST assemble every part of a collection before atomically replacing
the previous dependency list. Missing parts MUST NOT clear or partially replace
the previous list. A late older collection MUST NOT overwrite a newer completed
collection.

Each part retains every dependency exactly once across the collection. The
`snapshot_hash` is computed over the complete canonical dependency list and is
identical across parts.

The exact, language-independent byte algorithm and edge cases are normative in
[snapshot-hash.md](snapshot-hash.md). It includes empty versions, optional-field
presence, JSON escaping, Unicode ordering, and the complete empty snapshot.

## Protobuf presence and Resource values

Consumers MUST preserve optional zero values (`part_index=0`, `uptime_ms=0`,
`parent_id=0`, `value_length=0`, `end=0`) separately from absence. Proto3 default
scalars such as `coverage.evidence_sampled=false` remain meaningful even when
not encoded. Do not drop the required `sink` or `coverage` message just because
all its children have default values.

Resource and scope attributes retain their declared value kinds. An empty
`AttributeValue` in an array occupies a position and MUST NOT be removed or
shift later elements. Service identity comes from the SDK Resource, not
ProducerInfo or a second Security-specific service setting. Runtime process
`instance_id`, per-occurrence `event_id`, and stable `finding_id` remain separate
identities; an SDK `service.instance.id` is not a substitute for an event ID.

## Fingerprint

Fingerprint version 1 is unchanged and remains the normative algorithm in
[identity-and-fingerprint.md](../identity-and-fingerprint.md). Producers compute
`finding_id` before wire encoding. Receivers MUST NOT recompute a fingerprint
from sampled-out evidence.

## Privacy

The protocol carries structural metadata only. It MUST NOT introduce raw request
values, raw SQL, raw shell scripts, credentials, or personal data. Stack frames
and component locations may still be operationally sensitive; deployments
SHOULD protect the transport and backend access accordingly.

## Relationship to the existing v2 contract

The logical semantics are intentionally close to the existing v2 event contract,
but the new protocol:

- uses typed protobuf messages instead of a JSON body;
- carries event type through the RPC and message type instead of `event_name`;
- carries service identity through `ExportContext.resource` instead of repeated
  body maps;
- adds `collection_id` and `snapshot_hash` for robust SBOM assembly and change
  detection;
- does not define a compatibility bridge to the OTLP Logs binding.
