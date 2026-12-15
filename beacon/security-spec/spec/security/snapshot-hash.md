# Runtime SBOM snapshot hash v1

This is the normative `SbomSnapshot.snapshot_hash` algorithm for
`beacon-security-proto-v1`. It is independent of the producer language and of
protobuf serialization order. All parts of a collection carry the same hash of
the **complete** dependency list, including a complete empty list.

## Canonical bytes

1. Project every wire `Component` into an object containing `name` and `version`,
   including `version: ""` when the version is unknown. Include `identity_hash`
   and `artifact_sha256` exactly when their optional protobuf fields are present,
   including present empty strings. No other fields enter the hash.
2. Order object keys by their ASCII bytes. With these four keys the order is
   `artifact_sha256`, `identity_hash`, `name`, `version`, omitting absent optional
   keys. A producer's historical metadata key `hash` must already have been
   mapped to `identity_hash`; it is not an artifact digest.
3. Serialize each object as compact JSON: no whitespace outside strings, no
   escaped `/`, and Unicode scalar values encoded directly as UTF-8. Escape `"`
   and `\` as `\"` and `\\`; escape backspace/form feed/newline/carriage return/tab
   as `\b`, `\f`, `\n`, `\r`, `\t`; escape other U+0000–U+001F characters as
   lowercase `\u00xx`. Do not normalize Unicode (for example NFC/NFD), replace
   invalid Unicode, ASCII-escape non-ASCII text, or HTML-escape `<`, `>`, `&`.
   Invalid UTF-8 or an unpaired surrogate is invalid input, not a new hash value.
4. Sort the encoded object byte strings in ascending unsigned UTF-8 byte order.
   Do not use locale collation or UTF-16 code-unit ordering. Preserve duplicates
   if they exist in the input; hashing itself does not deduplicate components.
5. Concatenate `[` + the sorted object bytes separated by `,` + `]`.
6. Compute SHA-256 over these bytes and encode the 32 bytes as 64 lowercase
   hexadecimal characters with no prefix.

Object field values are strings, so number formatting does not enter this
algorithm. IDs, part metadata, producer/resource/scope, timestamps, process
uptime, and transport settings do not enter the hash.

For the empty list, the bytes are the two ASCII characters `[]`, giving:

```text
4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945
```

Two dependencies, independent of their input order:

```json
[{"name":"a","version":"1.0"},{"name":"b","version":""}]
```

## Presence and cross-language traps

- An absent optional hash and a present empty hash produce different bytes.
- JavaScript must hash the UTF-8 bytes, not use default string sorting for
  supplementary-plane Unicode. Java must likewise compare unsigned UTF-8
  bytes rather than `String.compareTo`.
- JSON serializers that escape Unicode, HTML characters, or `/` must be
  configured or replaced for this canonicalization step.
- Collection partitioning and input dependency order do not change the hash.
  A changed version, optional-field presence, or component multiplicity does.
- This digest is an inventory identity. It is never an artifact SHA-256 and
  never enters fingerprint v1.

The language-neutral inputs, exact canonical UTF-8 JSON, and expected digests
are in [snapshot-hash-v1.json](../../test-vectors/security-wire-v1/snapshot-hash-v1.json).
`canonical_json` is a JSON string inside that fixture document: parse the
document first, then UTF-8 encode the string value. Do not hash the surrounding
fixture text or its JSON string-literal escapes. `invalid_inputs` must be rejected.
Both the dependency-free Node checker and the offline protobuf checker verify
them independently. Components must run these vectors using their own hash
implementation, not copy an expected digest into a transport test.
