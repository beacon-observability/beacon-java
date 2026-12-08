# Retained local Security evidence

Remote delivery now uses [`beacon-security-proto-v1`](WIRE-PROTOCOL.md), independently of OTel Logs.
The earlier `beacon-security-log-record-v1` JSON layout remains a local diagnostic format, not the
new network protocol or wire-profile provenance.

Evidence JSONL retains a file-only record with `time_unix_nano` as an exact decimal string,
`body` as compact JSON, and `attributes.event_id`, `source`, `event.name`, and `language_version`.
Body omits `observed_at` and `occurrence_id`; nested structural evidence, local schema v2 and
fingerprint v1 retain their meanings. No SIEM or `message` wrapper is added. Body-only archives
cannot recover the moved time or occurrence ID. Historical records are not rewritten.

The [body schema](schema-log-body-v1.json), [record schema](schema-log-record-v1.json) and
[historical fixtures](src/test/resources/log-record-v1/) describe these local records. Rotation
counts actual escaped JSONL bytes. Local evidence truncation and file-write failure counters are
independent of remote delivery. Writes are flushed, not fsynced.

Local SBOM records retain their existing fields and deterministic inventory part IDs. Wire-only
collection IDs, event IDs and full-collection hashes do not enter retained local bodies.
`findings.json`, `health.json`, `runs.json` and `application.cdx.json` remain optional local
inspection output, not durable queues or backend acknowledgements.

Receivers must implement the dedicated protobuf endpoints/RPCs and the fixed spec's assembly/hash
rules. See [configuration and receiver migration](WIRE-PROTOCOL.md). The packaged-agent smoke
compares decoded protocol fields with the retained local evidence and does not certify a deployed
DataKit version or center storage.
