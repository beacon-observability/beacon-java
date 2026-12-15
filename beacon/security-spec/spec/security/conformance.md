# Cross-language Security wire conformance

Use this guide when implementing or migrating Java or another producer. The
normative model is [event-model.md](event-model.md); validation and assembly are
in [receiver-contract.md](receiver-contract.md). Language implementation,
packaging, runtime support, and release evidence stay in that component's repo.

## 1. Pin and generate

- Pin an immutable `beacon-spec` commit and report
  `wireProfile=beacon-security-proto-v1` and fingerprint version 1. Record the
  vendored proto/generated artifact provenance and compiler versions.
- Generate from `proto/beacon/security/v1`; do not copy a language repository's
  generated implementation as the contract. Check regeneration drift in CI.
- Ship generated bindings in installable artifacts; a compiler must not be
  required at application startup. Test an installed build, not only a source
  checkout.
- A package's install/codec support and its runtime analysis support are
  different claims. Test the declared runtime gate: unsupported environments
  remain disabled without creating false findings or crashing applications.

## 2. Validate the model and codecs

Consume [the manifest](../../test-vectors/security-wire-v1/manifest.json) and
all its committed requests and expected responses. Required-field validation
is a business rule applied after decoding; proto3 parsers accept some negative
fixtures intentionally.

| Surface | Required assertions |
| --- | --- |
| Finding | Required IDs/time, fingerprint v1, present sink/coverage/attack evidence, all three valid statuses, missing/empty/invalid status rejected. Unavailable analysis is explicit unknown. |
| Structural evidence | No raw captured input; exact value types; Unicode and escapes; omitted sampled evidence distinct from actual truncation. |
| Correlation | Observation time retains int64 nanoseconds; invocation trace/span and flags survive; retries preserve event ID and fingerprint. |
| Presence | Empty required messages and optional zero values survive. Empty Resource array slots preserve later positions. |
| Resource | Use SDK service identity and typed attributes; producer metadata is not observed service identity. |
| SBOM | Unknown versions, complete empty lists, optional identity/artifact hashes, and every [canonical hash vector](snapshot-hash.md). |
| Evolution | Preserve or ignore unknown additive protobuf fields; they alone must not make a valid request invalid. |

`request.bin` is a reference input. Decode it and compare known fields, values,
types, oneof selection, and optional presence to `request.json`; encode your own
message and decode it again. Different valid protobuf field ordering is allowed:
byte equality across different language encoders is **not** a conformance
requirement. The pinned generator's deterministic byte check only detects
changes to the committed reference files. ProtoJSON uses strings for int64;
keep those strings out of JavaScript floating-point arithmetic when checking
exact nanosecond values.

Use generated presence accessors rather than default getters for required
messages and optional scalars. For example, Java must check `hasAttackEvidence()`,
`hasSink()` and `hasCoverage()`; an absent message's default instance is not
proof of presence. Likewise `getPartIndex() == 0` does not distinguish absent
from present zero; use `hasPartIndex()`.

## 3. Exercise real transports and delivery

Run the same cases over a capturing HTTP server and a gRPC server with
`OTEL_LOGS_EXPORTER=none` or the equivalent Logs pipeline disabled. Check the
actual endpoint/RPC, protobuf bodies, headers/metadata, gzip, TLS/mTLS and
deadlines. Verify that no OTel Logs logger/provider is accessed or flushed.

Add component tests for:

- finding event/byte batch limits and split-on-oversize behavior;
- partial success that accepts some records, permanently rejects others, and
  retries only specified retryable IDs with unchanged content;
- malformed partial-success replies, HTTP 429/503, retry hints, transport errors,
  bounded attempts/elapsed time, and cancellation during backoff;
- absolute deadlines for connect/TLS, slow headers and slow body reads; expired
  connection setup cannot issue a late request;
- independent finding/SBOM workers so a stalled inventory cannot block findings;
- bounded queues, prioritization and loss accounting; shutdown abandons active
  records once without missing or double-counting loss;
- local diagnostic output surviving disabled/misconfigured/failed remote export,
  with wire-only collection fields kept out of retained local formats.

Do not label a transport validated merely because a mock returns its preloaded
fixture response. A semantic receiver check must also interpret the incoming
payload. The shared offline checker verifies fixture validity; component tests
must verify their implementation's actual input and output.

## 4. Exercise receiver state

Run [receiver-scenarios.json](../../test-vectors/security-wire-v1/receiver-scenarios.json)
in a fresh receiver state per scenario. Compare the inventory after **each**
step, not just the final count. Cover incomplete/duplicate/out-of-order parts,
metadata conflicts, hash mismatch, empty replacement, and late older collections.
Record accepted duplicates separately from new occurrences. A producer need not
implement receiver storage to claim producer codec or HTTP/gRPC conformance.

## 5. Separate acceptance stages

| Evidence | Establishes | Does not establish |
| --- | --- | --- |
| Producer queue admission | Local bounded queue accepted the event | Network delivery |
| HTTP 200 / gRPC OK | Request reached a responding receiver | All events accepted; inspect PartialSuccess |
| Receiver per-event acceptance | Receiver processed that event | Durable storage or searchable backend data |
| Backend query by exact IDs | Specific records/objects were found in that workspace and window | Complete trace retention, alerting, exploit success, or all deployments |

For end-to-end acceptance, use a fresh run ID, service/instance IDs, and event /
collection IDs. Confirm the target site/workspace without printing keys. Query
the relevant absolute time window, allow bounded indexing delay, and inspect
internal errors, partial results, and pagination. Compare accepted and rejected
IDs, exact data types, original time/correlation, full dependencies and hash,
then every SBOM scenario's final state. Receiver/backend field names and object
classes are adapter details; they must not redefine the protobuf contract.

Document credential-free results in the component repo: tested source/build,
spec pin, receiver version, site/workspace, absolute window, expected/actual IDs,
conformance levels, and known gaps. A merged PR, green CI, or local ingestion
test is not a released or universally certified implementation.

## Existing migration evidence

[Python PR #88](https://github.com/beacon-observability/beacon-python/pull/88),
merged as [4408eaa2](https://github.com/beacon-observability/beacon-python/commit/4408eaa2a5a75e1da36f34a99401831af3e502d7),
provided the initial required-status, deadline, shutdown, Resource-presence and
SBOM scenarios. It pinned the earlier specification revision. These learnings
inform this shared contract; the Python merge does not automatically claim
conformance to a later spec revision. Java and other implementations must pin
the adopted revision and run their own component and receiver acceptance.
