# Bundle Wire Format (DRAFT)

> **Status: DRAFT.** This document defines the `ordinality-bundle/v1` and
> `ordinality-bundle/v2` (`.ordb`) binary container wire formats produced and
> verified by `ord bundle`. Like the rest of the
> [file-format specification](README.md), these formats are drafts and are not
> frozen before 1.0.

This specification is written so that an independent verifier can decode and
validate `.ordb` containers from this document, the core encoding rules
([01-encoding.md](01-encoding.md)), the artifact signature specification
([../onramp/format.md](../onramp/format.md)), and the local history object
specification ([../m2/format.md](../m2/format.md)).

Sources, highest first: the CLI bundle codec and verifier
(`crates/pqvcs-cli-mutate/src/commands/bundle/format.rs`,
`crates/pqvcs-cli-mutate/src/commands/bundle/refs.rs`,
`crates/pqvcs-cli-mutate/src/commands/bundle/verify.rs`), Git ref-name
validation (`crates/pqvcs-cli-git/src/git/refs.rs`), and the golden vectors in
`crates/pqvcs-kernel/vectors/bundle/` (verified by
`crates/pqvcs-cli-mutate/src/commands/bundle/format_tests.rs`).

## 1. Conventions

All integers and length prefixes follow the M1 canonical encoding
([01-encoding.md](01-encoding.md)):

- `u32`: 4-byte unsigned big-endian integer.
- `bytes`: a `u32` byte length followed by that many raw bytes.
- `fixed[N]`: exactly `N` raw bytes with no length prefix.
- `list<T>`: a `u32` item count followed by that many items encoded back to back
  with no per-item framing.
- `Object_ID`: two `bytes` fields in sequence — the hash algorithm ASCII name
  (`sha384` or `sha512`) and the raw digest (`48` bytes for `sha384`, `64`
  bytes for `sha512`). Every `Object_ID` inside a `BundlePayload` MUST use the
  same hash algorithm declared in the payload's `hash_alg` field.
- No new kernel `DomainTag` values are introduced for `.ordb` containers; the
  outer container uses its own 21-byte NUL-terminated magic header, and
  embedded objects, operations, public keys, delegations, and the exporter
  signature reuse their existing canonical kernel formats.

**Worked examples.** A block opened with ```` ```hex <vector file> <tcId> <field> ````
references one test case in `crates/pqvcs-kernel/vectors/bundle/<vector file>`.
Each line contains hex bytes or `{key}` / `{key[n]}` substitutions from the
same case, optionally followed by `;` and a comment. Concatenated, the bytes
equal `<field>` byte for byte (or appear as a contiguous slice when the header
ends with `contains`). A block opened with ```` ```text <vector file> <tcId> <field> ````
holds the field's exact ASCII bytes. Section 8 explains how CI verifies every
block.

## 2. Outer Container Framing

An `.ordb` file consists of an explicit 21-byte NUL-terminated version magic
header followed by two length-prefixed byte strings, with no trailing bytes:

| # | Field | Encoding | Notes |
| --- | --- | --- | --- |
| 1 | `magic_version` | `fixed[21]` | Exact 21-byte NUL-terminated version string (see table below) |
| 2 | `payload_bytes` | `bytes` | `u32` big-endian `payload_len` followed by canonical `BundlePayload` bytes |
| 3 | `sig_file_bytes` | `bytes` | `u32` big-endian `sig_file_len` (`<= MAX_SIGNATURE_FILE_LEN`) followed by canonical `SignatureFile` (`pqvcs/artifactsigfile/v1`) bytes |

### Container Versions

| Version string | Magic bytes (`fixed[21]`) | Magic hex | Description |
| --- | --- | --- | --- |
| `ordinality-bundle/v1` | `ordinality-bundle/v1\0` | `6f7264696e616c6974792d62756e646c652f763100` | Legacy v1 container (anonymous tips; no ref tables) |
| `ordinality-bundle/v2` | `ordinality-bundle/v2\0` | `6f7264696e616c6974792d62756e646c652f763200` | Current v2 container with canonical `branches`, `tags`, and `tag_objects` tables |

Any other magic prefix MUST be rejected fail-closed as an unsupported or
unrecognized container version. Any bytes remaining after `sig_file_bytes` (or
after the final field of `BundlePayload` inside `payload_bytes`) MUST be
rejected as unexpected trailing data.

## 3. Bounds and Fail-Closed Decoder Rules

Decoders MUST validate every declared length and list count against both static
constants and the remaining unread input length **before** allocating buffers
or capacities:

| Constant | Value | Applies to |
| --- | --- | --- |
| `MAX_BUNDLE_BYTES` | `268,435,456` (256 MiB) | Total `.ordb` container size in bytes (matching `pqvcs_wire::capsule::MAX_CAPSULE_BYTES`) |
| `MAX_SIGNATURE_FILE_LEN` | `65,536` (64 KiB) | `sig_file_bytes` length (from `pqvcs_kernel::artifact::MAX_SIGNATURE_FILE_LEN`) |
| `MAX_REVSET_LEN` | `4,096` bytes | `revset` UTF-8 expression length in `BundlePayload` |
| `MAX_LIST_ITEMS` | `1,000,000` | Maximum item count in any single `list<T>` field in `BundlePayload` |
| `MAX_REF_NAME_LEN` | `1,024` bytes | Maximum byte length of any branch or tag name in v2 ref tables |

In addition, `BoundedReader` checks each list count `count` against the
remaining input using a per-item minimum byte floor (`count * min_item_bytes <=
remaining_bytes`) before allocating `Vec::with_capacity(count)`:

- `bases`, `tips`, `revisions`: `min_item_bytes = 16`
- `objects`, `operations`, `signers`: `min_item_bytes = 4`
- `delegations`: `min_item_bytes = 20` (16-byte `run_id` + 4-byte length prefix)
- `branches`, `tags`, `tag_objects`: `min_item_bytes = 21` (4-byte name length + 1-byte minimum name + 16-byte minimum `Object_ID`)

Integer overflow during length arithmetic, truncated fields, invalid UTF-8 in
`revset`, unknown `hash_alg`, unknown `profile`, mismatched `Object_ID` hash
algorithm, or trailing bytes in either the outer container or inner payload
MUST each cause decoding to fail closed.

## 4. `BundlePayload` Field Layout

`payload_bytes` encodes the following fields in exact order with no padding.
Fields 1–11 are common to `ordinality-bundle/v1` and `ordinality-bundle/v2`.
Fields 12–14 appear **only** in `ordinality-bundle/v2` (a v1 encoder refuses
non-empty ref tables, and a v1 decoder expects EOF immediately after field 11).

| # | Field | Encoding | Version | Decoder & semantic rules |
| --- | --- | --- | --- | --- |
| 1 | `hash_alg` | `bytes` | v1, v2 | ASCII hash algorithm name: `sha384` or `sha512` |
| 2 | `profile` | `bytes` | v1, v2 | ASCII signature profile ID: `pqvcs-profile-default-v1` or `pqvcs-profile-strict-v1` |
| 3 | `source_repo` | `fixed[16]` | v1, v2 | 16-byte source repository identifier |
| 4 | `revset` | `bytes` | v1, v2 | Valid UTF-8 string, `len <= MAX_REVSET_LEN` (`4096`) |
| 5 | `bases` | `list<Object_ID>` | v1, v2 | Prerequisite base `Change` IDs; strictly sorted and unique by `(alg_name, digest)` |
| 6 | `tips` | `list<Object_ID>` | v1, v2 | Range tip `Change` IDs; strictly sorted and unique; every tip MUST appear in `revisions` |
| 7 | `revisions` | `list<Object_ID>` | v1, v2 | Exported `Change` IDs; strictly sorted and unique; MUST be non-empty during verification; disjoint from `bases` |
| 8 | `objects` | `list<(Object_ID, bytes)>` | v1, v2 | Content-addressed objects (`Object_ID` + canonical encoded object bytes); strictly sorted and unique by `(alg_name, digest)` |
| 9 | `operations` | `list<bytes>` | v1, v2 | Canonical `StoredRecord` (`pqvcs/storedrecord/v1`) bytes wrapping `LocalOperationRecord`s |
| 10 | `signers` | `list<bytes>` | v1, v2 | Canonical `PublicKeyFile` (`pqvcs/publickey/v1`) bytes for device and tag signers |
| 11 | `delegations` | `list<(fixed[16], bytes)>` | v1, v2 | Pairs of 16-byte `run_id` and canonical `StoredRecord` bytes wrapping a `DelegationRecord` |
| 12 | `branches` | `list<(bytes, Object_ID)>` | v2 only | Packaged branches `(name, target_change_id)`; validated by Section 5 |
| 13 | `tags` | `list<(bytes, Object_ID)>` | v2 only | Packaged tags `(name, target_change_id)` (lightweight, annotated, and signed); validated by Section 5 |
| 14 | `tag_objects` | `list<(bytes, Object_ID)>` | v2 only | Annotated/signed `Tag` object IDs `(name, tag_object_id)`; validated by Section 5 |

**Canonical `Object_ID` ordering.** Lists of `Object_ID`s (`bases`, `tips`,
`revisions`, and the keys of `objects`) are ordered lexicographically by the
tuple `(alg.name(), digest)` using unsigned byte comparison. Because all
`Object_ID`s in a payload share `hash_alg`, this reduces to unsigned byte order
on the raw digest.

## 5. Ref-Table Validation Rules (`ordinality-bundle/v2`)

Both the v2 encoder and decoder enforce the following rules on `branches`,
`tags`, and `tag_objects` (implemented in
`crates/pqvcs-cli-mutate/src/commands/bundle/refs.rs` and
`crates/pqvcs-cli-git/src/git/refs.rs`):

1. **Strict sorting and uniqueness.** Within each of `branches`, `tags`, and
   `tag_objects`, entry names MUST be in strictly ascending unsigned byte order
   (`name[i] > name[i - 1]`). Duplicate or out-of-order names are rejected.
2. **Branch name validation (`branches`).** Each branch name MUST:
   - be non-empty and at most `MAX_REF_NAME_LEN` (`1024`) bytes;
   - not begin with `-` (`0x2d`);
   - not equal `HEAD` or `@`; and
   - form a valid Git ref name when prefixed with `refs/heads/` under
     `valid_ref_name`.
3. **Tag name validation (`tags` and `tag_objects`).** Each tag name MUST:
   - be non-empty and at most `MAX_REF_NAME_LEN` (`1024`) bytes;
   - not begin with `-` (`0x2d`); and
   - form a valid Git ref name when prefixed with `refs/tags/` under
     `valid_ref_name`.
4. **Git ref-name rules (`valid_ref_name`).** Applied to `refs/heads/<name>` or
   `refs/tags/<name>`, a ref name is rejected if it:
   - is empty, equals `@`, lacks `/`, begins with `-` or `/`, or ends with `/`
     or `.`;
   - contains `..` or `@{`;
   - contains any control byte `< 0x20`, `0x7f` (DEL), or any of space (`0x20`),
     `~`, `^`, `:`, `?`, `*`, `[`, `\`; or
   - has any `/`-separated path component that is empty, begins with `.`, or
     ends with `.lock`.
5. **Path-prefix collision rejection.** Within `branches`, within `tags`, and
   within `tag_objects`, no two names `a` and `b` may have a directory-prefix
   collision where `a` starts with `b` followed by `/` (`0x2f`) or `b` starts
   with `a` followed by `/` (for example, `feat` and `feat/sub`).
6. **`tag_objects` subset rule.** Every tag name appearing in `tag_objects`
   MUST also exist in `tags`. A tag present in `tags` without an entry in
   `tag_objects` is a lightweight tag; a tag with an entry in `tag_objects` is
   an annotated or signed tag backed by a `pqvcs/tag/v1` object.
7. **Target membership (full verification).** During `ord bundle verify`, every
   target `Object_ID` in `branches` and `tags` MUST appear in `revisions`.

## 6. Exporter Signature and Semantic Verification

Offline verification (`crates/pqvcs-cli-mutate/src/commands/bundle/verify.rs`)
validates the outer signature and the full semantic closure of a decoded
`.ordb` container before reporting success or importing:

### 6.1 Exporter `SignatureFile` and `ArtifactStatement`

1. Decode `sig_file_bytes` as a canonical `SignatureFile`
   (`pqvcs/artifactsigfile/v1`; see [../onramp/format.md](../onramp/format.md))
   and extract its inner `ArtifactStatement` (`pqvcs/artifactsig/v1`).
2. Verify `statement.record.digest.alg() == payload.hash_alg`.
3. Compute `expected_digest = ArtifactDigest(payload.hash_alg, H(payload_bytes))`
   over the **exact** raw `payload_bytes` slice from the container frame (never
   re-encoded bytes).
4. Run `verify_artifact` over `sig_file_bytes` and `payload_bytes` with:
   - `pins = &[exporter_key_id]` (the `Key_ID` of `statement.record.signer`);
   - `profile = Some(payload.profile)`;
   - `digest_pin = Some(&expected_digest)`; and
   - `expected_name = version.as_str().as_bytes()` — `"ordinality-bundle/v1"`
     for v1 containers or `"ordinality-bundle/v2"` for v2 containers.

Binding `expected_name` to the container's exact version string ensures an
exporter signature over a v1 payload cannot be replayed inside a v2 container
or vice versa. When `ord bundle create` signs a v2 bundle, it also sets the
`source_repository` claim to the lowercase hex encoding of `source_repo`.

### 6.2 Semantic Closure and Provenance Verification

After the exporter signature succeeds, a verifier checks:

1. **Range invariants:** `bases`, `tips`, and `revisions` are strictly sorted
   and unique; `revisions` is non-empty; `tips ⊆ revisions`; and
   `bases ∩ revisions = ∅`.
2. **Object integrity and closure:** `objects` is strictly sorted and unique;
   every `(id, raw)` satisfies `ObjectId::of_encoded(hash_alg, raw) == id` and
   decodes cleanly; every revision in `revisions` is present as a `Change`
   object; and every non-base child reference resolves to an object of the
   expected kind and chunk length.
3. **Signers, delegations, and operations:** every entry in `signers` decodes
   as a unique `PublicKeyFile`; every entry in `delegations` decodes as a
   unique `StoredRecord<DelegationRecord>`; every entry in `operations` decodes
   as a `StoredRecord<LocalOperationRecord>` naming `payload.source_repo`;
   device and delegated agent operation chains verify under `payload.profile`
   and `payload.hash_alg`; and every revision in `revisions` is attested by at
   least one verified embedded operation.
4. **Packaged `Tag` objects (v2):** every `(name, tag_obj_id)` in `tag_objects`
   resolves to an embedded `pqvcs/tag/v1` object whose `target` matches the
   corresponding entry in `tags`, and any native PQ tag signature verifies
   against an embedded non-agent signer key in `signers`.

## 7. Worked Examples

Every worked example below is checked byte-for-byte against the golden vector
files in `crates/pqvcs-kernel/vectors/bundle/`.

### 7.1 Minimal `ordinality-bundle/v1` payload and container

Vector `bundle-v1.txt`, case `minimal`: `sha384`, `pqvcs-profile-default-v1`,
`source_repo = 11...11`, `revset = "main"`, zero `bases`, one `tip` and
`revision` pointing to `Blob("hi")`, one `object`, one `operation`
(`"op-bytes"`), one `signer` (`"signer-bytes"`), and zero `delegations`.

Payload (`328` bytes = `0x00000148`):

```hex bundle-v1.txt minimal payload
00000006 736861333834                                         ; 1 hash_alg: "sha384"
00000018 70717663732d70726f66696c652d64656661756c742d7631     ; 2 profile: "pqvcs-profile-default-v1"
11111111111111111111111111111111                              ; 3 source_repo (16 raw bytes)
00000004 6d61696e                                             ; 4 revset: "main"
00000000                                                      ; 5 bases: list of 0
00000001                                                      ; 6 tips: list of 1
00000006 736861333834                                         ;   tip[0].alg: "sha384"
00000030 {tip_digest[0]}                                      ;   tip[0].digest (48 bytes)
00000001                                                      ; 7 revisions: list of 1
00000006 736861333834                                         ;   revision[0].alg: "sha384"
00000030 {revision_digest[0]}                                 ;   revision[0].digest (48 bytes)
00000001                                                      ; 8 objects: list of 1
00000006 736861333834                                         ;   object[0].id.alg: "sha384"
00000030 {object_digest[0]}                                   ;   object[0].id.digest (48 bytes)
00000014 {object_bytes[0]}                                    ;   object[0].bytes (20 bytes)
00000001                                                      ; 9 operations: list of 1
00000008 6f702d6279746573                                     ;   operation[0]: "op-bytes"
00000001                                                      ; 10 signers: list of 1
0000000c 7369676e65722d6279746573                             ;   signer[0]: "signer-bytes"
00000000                                                      ; 11 delegations: list of 0
```

Outer v1 container wrapping `payload` and `signature_file` (`"fake-sig"`):

```hex bundle-v1.txt minimal container
6f7264696e616c6974792d62756e646c652f763100                    ; magic_version: "ordinality-bundle/v1\0" (21 bytes)
00000148 {payload}                                            ; payload_len (328) + payload_bytes
00000008 66616b652d736967                                     ; sig_file_len (8) + "fake-sig"
```

### 7.2 `ordinality-bundle/v2` container with empty ref tables

Vector `bundle-v2.txt`, case `minimal-no-refs`: identical to the v1 minimal
payload except the outer magic is `ordinality-bundle/v2\0` and the payload ends
with three empty list counts (`branches`, `tags`, `tag_objects`, adding 12
bytes for a `340`-byte = `0x00000154` payload):

```hex bundle-v2.txt minimal-no-refs container
6f7264696e616c6974792d62756e646c652f763200                    ; magic_version: "ordinality-bundle/v2\0" (21 bytes)
00000154 {payload}                                            ; payload_len (340) + payload_bytes
00000008 66616b652d736967                                     ; sig_file_len (8) + "fake-sig"
```

### 7.3 `ordinality-bundle/v2` payload with branches, tags, and `tag_objects`

Vector `bundle-v2.txt`, case `with-refs-and-tags`: includes `revset =
"main..feature"`, one delegation (`run_id = 22...22`), two sorted branches
(`feat-a`, `feat-b`), two sorted tags (`v1.0.0`, `v1.0.0-rc1`), and one
`tag_objects` entry (`v1.0.0`).

Payload (`742` bytes = `0x000002e6`):

```hex bundle-v2.txt with-refs-and-tags payload
00000006 736861333834                                         ; 1 hash_alg: "sha384"
00000018 70717663732d70726f66696c652d64656661756c742d7631     ; 2 profile: "pqvcs-profile-default-v1"
11111111111111111111111111111111                              ; 3 source_repo (16 raw bytes)
0000000d 6d61696e2e2e66656174757265                           ; 4 revset: "main..feature"
00000000                                                      ; 5 bases: list of 0
00000001 00000006 736861333834 00000030 {tip_digest[0]}       ; 6 tips: list of 1
00000001 00000006 736861333834 00000030 {revision_digest[0]}  ; 7 revisions: list of 1
00000001 00000006 736861333834 00000030 {object_digest[0]}    ; 8 objects[0].id
00000014 {object_bytes[0]}                                    ;   objects[0].bytes
00000001 00000008 6f702d6279746573                            ; 9 operations: ["op-bytes"]
00000001 0000000c 7369676e65722d6279746573                    ; 10 signers: ["signer-bytes"]
00000001                                                      ; 11 delegations: list of 1
22222222222222222222222222222222                              ;   delegation[0].run_id (16 raw bytes)
00000009 64656c2d6279746573                                   ;   delegation[0].bytes: "del-bytes"
00000002                                                      ; 12 branches: list of 2 (strictly sorted)
00000006 666561742d61                                         ;   branch[0].name: "feat-a"
00000006 736861333834 00000030 {branch_digest[0]}             ;   branch[0].target
00000006 666561742d62                                         ;   branch[1].name: "feat-b"
00000006 736861333834 00000030 {branch_digest[1]}             ;   branch[1].target
00000002                                                      ; 13 tags: list of 2 (strictly sorted)
00000006 76312e302e30                                         ;   tag[0].name: "v1.0.0"
00000006 736861333834 00000030 {tag_digest[0]}                ;   tag[0].target
0000000a 76312e302e302d726331                                 ;   tag[1].name: "v1.0.0-rc1"
00000006 736861333834 00000030 {tag_digest[1]}                ;   tag[1].target
00000001                                                      ; 14 tag_objects: list of 1 (subset of tags)
00000006 76312e302e30                                         ;   tag_object[0].name: "v1.0.0"
00000006 736861333834 00000030 {tag_object_digest[0]}         ;   tag_object[0].id
```

### 7.4 Negative framing examples

Unknown magic (`bundle-v1.txt`, case `unknown-magic`):

```hex bundle-v1.txt unknown-magic container
6f7264696e616c6974792d62756e646c652f76393900  ; unrecognized "ordinality-bundle/v99\0"
00000000                                      ; payload_len = 0
00000000                                      ; sig_file_len = 0
```

Oversized payload length (`bundle-v2.txt`, case `oversized-payload-len`),
rejected before allocation:

```hex bundle-v2.txt oversized-payload-len container
6f7264696e616c6974792d62756e646c652f763200    ; magic_version: "ordinality-bundle/v2\0"
ffffffff                                      ; payload_len = u32::MAX (exceeds remaining 8 bytes)
0000000000000000                              ; 8 trailing bytes
```

## 8. Verification in CI

`crates/pqvcs-cli-mutate/src/commands/bundle/format_tests.rs` runs two sets of
checks on every build:

1. **Golden vector round-trip and negative tests** load
   `crates/pqvcs-kernel/vectors/bundle/bundle-v1.txt` and `bundle-v2.txt`,
   reconstruct each positive `BundlePayload`, verify exact byte-for-byte
   encoding through `BundlePayload::encode_version`,
   `encode_container_version`, and `decode_container`, and confirm that every
   negative case fails closed with the documented error class.
2. **Worked-example verification** parses every ```` ```hex ```` and
   ```` ```text ```` block in this file, resolves `{key}` / `{key[n]}`
   substitutions against `crates/pqvcs-kernel/vectors/bundle/`, and asserts
   that every `.txt` file in `vectors/bundle/` is covered.
