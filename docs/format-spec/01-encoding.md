# 1. Canonical encoding and domain tags (DRAFT)

> **Status: DRAFT.** Not frozen until M8. Source of truth:
> `crates/pqvcs-kernel/src/encoding.rs`.

Everything the kernel hashes or signs uses one binary encoding. Each record
type and version has exactly one encoding for each value, so two
implementations that agree on the value agree on the bytes and the hash.

## 1.1 Record layout

A canonical record is its domain tag followed by its fields:

| Part | Layout |
| --- | --- |
| Domain tag | the ASCII tag bytes, then one `0x00` byte. Not length-prefixed. Always first. |
| Fields | the record type's fields, in the fixed order its table gives, with no padding, separators or field numbers |

Field encodings (Req. 1.1 to 1.4):

| Field kind | Encoding | Size |
| --- | --- | --- |
| byte string (`bytes`) | `u32` length `n`, then `n` bytes | 4 + n |
| integer (`u64`) | 8 bytes, big-endian, unsigned | 8 |
| list (`list<T>`) | `u32` item count `c`, then `c` items, each encoded as `T` | 4 + items |
| absent field | a zero-length byte string: `00 00 00 00` | 4 |
| compound item | its sub-fields in order, with no prefix of its own | sum of parts |

Rules:

- An encoder MUST write fields in the order the record's table gives.
- A byte string or list longer than `2^32 − 1` cannot be encoded; an encoder
  MUST fail rather than truncate.
- An absent optional field and a present empty value have the same bytes.
  Every optional byte-string field in M1 therefore MUST be non-empty when
  present, and a decoder reads an empty value as absent.
- Text fields (IDs, names, paths) are raw bytes. The encoding attaches no
  character set to them; where a field must be UTF-8 or ASCII, its table says
  so.
- There is no version field inside a record. The version is part of the tag.

## 1.2 Decoder rules

A decoder for record type `T` MUST, in order:

1. Find the first `0x00` byte. The bytes before it are the tag. If the tag is
   not exactly `T`'s tag, reject with `UnknownRecord` (Req. 1.9). This covers
   other record types and other versions of the same type: `pqvcs/blob/v2`,
   `pqvcs/blob`, `pqvcs/blob/v1x` and an empty tag are all unknown to a
   `pqvcs/blob/v1` decoder.
   - If the input has no `0x00` byte and is a prefix of `T`'s tag (including
     the empty input), reject with `Truncated` instead.
2. Read each field in order. For each fixed-size read (a `u32` prefix or a
   `u64`), if fewer bytes remain than needed, reject with `Truncated`.
3. For a byte string, compare the declared length with the bytes remaining
   **before** reading or allocating. If it is larger, reject with
   `LengthExceedsInput` (Req. 1.10).
4. For a list, multiply the declared count by the smallest possible encoded
   size of one item, and compare that with the bytes remaining **before**
   allocating. If it is larger (or the product overflows), reject with
   `CountExceedsInput`. Minimum item sizes: 4 for a byte string, 8 for a
   `u64`, the sum of the minimums of its parts for a compound item, and 1 if
   that sum would be 0.
5. Apply the value checks the record's table lists (known codes, exact
   lengths, consistency between fields). A failure is `InvalidValue`.
6. After the last field, if any byte remains, reject with `TrailingBytes`
   (Req. 1.7).

A decoder MUST NOT panic, abort or allocate the declared size of a length or
count it has not checked (Req. 1.10, 14.2). The kernel reports at most 64 tag
bytes in an `UnknownRecord` error.

Some records check values only after every field is read (for example the
Log_Key_Certificate). Where the order of value checks matters for which error
is returned, the record's section says so. For accept/reject, only the result
matters: every listed check MUST pass.

## 1.3 Domain tags

Every hashed or signed record starts with a tag of the form
`pqvcs/<record type>/v<version>` followed by one zero byte (Req. 2.1, 2.2).
Tags are ASCII, contain no `0x00` before the terminator, and are permanent:
a new layout gets a new version number, never a reused tag.

The kernel defines 42 tags in `DomainTag::ALL` (`crates/pqvcs-kernel/src/encoding.rs`):

| Tag (then `0x00`) | Hex of tag bytes, terminator included | Used for |
| --- | --- | --- |
| `pqvcs/blob/v1` | `70717663732f626c6f622f763100` | [Blob](02-objects.md#24-blob-and-chunk) |
| `pqvcs/chunk/v1` | `70717663732f6368756e6b2f763100` | [Chunk](02-objects.md#24-blob-and-chunk) |
| `pqvcs/manifest/v1` | `70717663732f6d616e69666573742f763100` | [File manifest](02-objects.md#25-file-manifest) |
| `pqvcs/action/v1` | `70717663732f616374696f6e2f763100` | [Action record](04-signed-records.md#45-action-record) |
| `pqvcs/envelope/v1` | `70717663732f656e76656c6f70652f763100` | [Server envelope](05-logs.md#51-server-envelope) |
| `pqvcs/identity/v1` | `70717663732f6964656e746974792f763100` | [Identity record](04-signed-records.md#47-identity-record) |
| `pqvcs/approval/v1` | `70717663732f617070726f76616c2f763100` | [Approval record](04-signed-records.md#48-approval-record) |
| `pqvcs/delegation/v1` | `70717663732f64656c65676174696f6e2f763100` | [Delegation record](04-signed-records.md#46-delegation-record) |
| `pqvcs/localop/v1` | `70717663732f6c6f63616c6f702f763100` | [Local operation record](04-signed-records.md#49-local-operation-record) |
| `pqvcs/checkpoint/v1` | `70717663732f636865636b706f696e742f763100` | [Checkpoint](05-logs.md#55-checkpoint) |
| `pqvcs/logkeycert/v1` | `70717663732f6c6f676b6579636572742f763100` | [Log_Key_Certificate](05-logs.md#56-log-key-certificate) |
| `pqvcs/rootdigest/v1` | `70717663732f726f6f746469676573742f763100` | [Root digest](05-logs.md#57-root-digest) |
| `pqvcs/storedentry/v1` | `70717663732f73746f726564656e7472792f763100` | [Stored entry](05-logs.md#52-stored-entry) |
| `pqvcs/artifactsig/v1` | `70717663732f61727469666163747369672f763100` | [Artifact_Statement](../onramp/format.md) (on-ramp signed payload) |
| `pqvcs/artifactsigfile/v1` | `70717663732f617274696661637473696766696c652f763100` | [Signature_File](../onramp/format.md) container |
| `pqvcs/secretkey/v1` | `70717663732f7365637265746b65792f763100` | [Secret_Key](../onramp/format.md) exported private-key container |
| `pqvcs/tree/v1` | `70717663732f747265652f763100` | [Tree](../m2/format.md) (M2) |
| `pqvcs/change/v1` | `70717663732f6368616e67652f763100` | [Change](../m2/format.md) revision object (M2) |
| `pqvcs/view/v1` | `70717663732f766965772f763100` | [View](../m2/format.md) without lightweight tags (M2) |
| `pqvcs/view/v2` | `70717663732f766965772f763200` | View with lightweight tags (`crates/pqvcs-kernel/src/history.rs`) |
| `pqvcs/view/v3` | `70717663732f766965772f763300` | [View](../m2/format.md) with named secondary workspaces (`crates/pqvcs-kernel/src/history.rs`) |
| `pqvcs/view/v4` | `70717663732f766965772f763400` | [View](../m2/format.md#pqvcsviewv4) with annotated/signed Tag object references (`crates/pqvcs-kernel/src/history.rs`) |
| `pqvcs/tag/v1` | `70717663732f7461672f763100` | [Tag](../m2/format.md) native annotated or signed tag object (`crates/pqvcs-kernel/src/tag.rs`) |
| `pqvcs/tag-sig/v1` | `70717663732f7461672d7369672f763100` | [Tag signature payload](../m2/format.md) canonical signing payload for native Tag signatures (`crates/pqvcs-kernel/src/tag.rs`) |
| `pqvcs/conflict/v1` | `70717663732f636f6e666c6963742f763100` | [Conflict](../m2/format.md) (M2) |
| `pqvcs/conflict/v2` | `70717663732f636f6e666c6963742f763200` | Multi-sided conflict (`crates/pqvcs-kernel/src/history.rs`) |
| `pqvcs/storedrecord/v1` | `70717663732f73746f7265647265636f72642f763100` | [Stored_Record](../m2/format.md) container (M2) |
| `pqvcs/publickey/v1` | `70717663732f7075626c69636b65792f763100` | [Public_Key_File](../m2/format.md) signer public key container (M2) |
| `pqvcs/wcstate/v1` | `70717663732f776373746174652f763100` | [WC_State](../m2/format.md) local working-copy cache (`crates/pqvcs-cli-core/src/wc/state.rs`) |
| `pqvcs/gitcommit/v1` | `70717663732f676974636f6d6d69742f763100` | [Git_Commit_Record](../m3/format.md) (M3) |
| `pqvcs/gitsync/v1` | `70717663732f67697473796e632f763100` | [Git_Sync_Record](../m3/format.md) (M3) |
| `pqvcs/gitsync/v2` | `70717663732f67697473796e632f763200` | [Git_Sync_Record](../m3/format.md) with per-workspace secondary `HEAD` states (`crates/pqvcs-kernel/src/git.rs`) |
| `pqvcs/gitlink/v1` | `70717663732f6769746c696e6b2f763100` | [Git_Link](../m3/format.md) (M3) |
| `pqvcs/gitpromisor/v1` | `70717663732f67697470726f6d69736f722f763100` | [Git_Promisor_Ref](../m3/format.md) deferred Git partial-clone promisor blob reference (`crates/pqvcs-kernel/src/git_promisor.rs`) |
| `pqvcs/agent-change-warrant/v1` | `70717663732f6167656e742d6368616e67652d77617272616e742f763100` | [Agent change warrant](04-signed-records.md#410-agent-change-warrant) (M5) |
| `pqvcs/hosted-policy-release/v2` | `70717663732f686f737465642d706f6c6963792d72656c656173652f763200` | [Hosted policy release](04-signed-records.md#411-hosted-policy-release) (M5) |
| `pqvcs/hosted-policy-decision/v1` | `70717663732f686f737465642d706f6c6963792d6465636973696f6e2f763100` | [Hosted policy decision](04-signed-records.md#412-hosted-policy-decision) (M5) |
| `pqvcs/tlog-leaf/v1` | `70717663732f746c6f672d6c6561662f763100` | [Transparency log leaf](../onramp/format.md#71-transparency-log-leaf-payload-pqvcstlog-leafv1) (on-ramp) |
| `pqvcs/tlog-checkpoint/v1` | `70717663732f746c6f672d636865636b706f696e742f763100` | [Transparency log checkpoint](../onramp/format.md#72-transparency-log-checkpoint-payload-pqvcstlog-checkpointv1) (on-ramp signed payload, raw without `SignedHeader`) |
| `pqvcs/oidc-attestation/v1` | `70717663732f6f6964632d6174746573746174696f6e2f763100` | [OIDC ephemeral-key binding](../onramp/format.md#81-oidc-binding-payload-pqvcsoidc-attestationv1) (on-ramp signed payload, raw without `SignedHeader`) |
| `pqvcs/revocation/v1` | `70717663732f7265766f636174696f6e2f763100` | [Revocation/rotation entry](../onramp/format.md#91-revocation-signing-payload-pqvcsrevocationv1) (on-ramp signed payload, raw without `SignedHeader`) |
| `pqvcs/rekor-key-id/v1` | `70717663732f72656b6f722d6b65792d69642f763100` | [Rekor checkpoint key ID derivation](../onramp/format.md#731-rekor-leaf-hash-spki-log_id-and-key_id-derivation-pqvcsrekor-key-idv1) (on-ramp) |

Because every hash input starts with a distinct tag, an encoding of one record
type can never be read as, or collide by construction with, another record
type. Core signed payloads (action, approval, delegation, identity, local
operation, checkpoint, artifact statement, native tag signature
(`pqvcs/tag-sig/v1`), agent change warrant, hosted policy release, and hosted
policy decision) put the
[signed header](04-signed-records.md#41-signed-header) right after the tag.
The three on-ramp sidecar signed payloads (`pqvcs/tlog-checkpoint/v1`,
`pqvcs/oidc-attestation/v1`, and `pqvcs/revocation/v1`) sign their raw tagged
bytes directly without a `SignedHeader`; see
[docs/onramp/format.md](../onramp/format.md).

Companion format specifications for on-ramp, M2, and M3 records live in
[docs/onramp/format.md](../onramp/format.md), [docs/m2/format.md](../m2/format.md),
and [docs/m3/format.md](../m3/format.md).

## 1.4 Worked example: a blob

`vectors/objects/blob.txt`, case `hello`: a Blob whose content is `"hello"`.

```text
offset  bytes                                       meaning
0000    70 71 76 63 73 2f 62 6c 6f 62 2f 76 31 00   tag "pqvcs/blob/v1" + 0x00
000e    00 00 00 05                                 content length 5
0012    68 65 6c 6c 6f                              "hello"
```

23 bytes in total. Its SHA-384 is
`baa4c2349c6376702a406f49c4eeb8c8496fb788b407b60ffb978c0d796405dee97bef8b63b68636ff1c8a7ab0835592`,
so its Object_ID renders as `sha384:baa4c234...0835592`.

The `empty` case is the tag followed by `00 00 00 00`: an empty byte string
still has its 4-byte length.

## 1.5 Golden vector files

The vector files under `crates/pqvcs-kernel/vectors/` share one text format:

- Lines starting with `#` are comments. Blank lines separate nothing and may
  be ignored.
- Every other line is `key = value`, where `value` is lowercase hexadecimal
  (possibly empty). A few keys say in their file's header that they are
  something else.
- `tcId = <name>` starts a new case; the name is plain text.
- A key repeated within a case is a list item, in order. Where items group
  (a manifest chunk's `chunk_alg`, `chunk_digest`, `chunk_length`; a
  delegation `scope` with the `pattern` and `action` keys after it), the file
  header says how.
- Integers are given as their 8-byte big-endian encoding. Text fields are
  their ASCII bytes. Absent fields have an empty value.
- `encoding` is always the complete canonical bytes, tag included. `sha384`
  and `sha512` are the SHA-384 and SHA-512 of `encoding`.

| File | Shows |
| --- | --- |
| `objects/blob.txt`, `objects/chunk.txt` | Blob and Chunk encodings and Object_IDs |
| `objects/manifest.txt` | File manifest encodings and Object_IDs |
| `objects/loose-framing.txt` | Self-describing loose-object `\0ORDLO\x01` framing (raw, Zstd, legacy LZ4, and malformed frames) |
| `chunking/fastcdc-2020-seeded-4mib.txt` | FastCDC chunk boundaries for a fixed 4 MiB input |
| `keys/key-ids.txt` | Component, composite and strict Key_IDs |
| `rfc10073/*.txt` | RFC 10073 Appendix E test vectors, in hex |
| `records/action.txt` | Action record payloads and Entry_IDs |
| `records/approval.txt` | Approval record payloads |
| `records/delegation.txt` | Delegation record payloads |
| `records/identity.txt` | Identity record payloads, one per kind |
| `records/localop.txt` | A two-record local operation chain |
| `records/agent-change-warrant.txt` | Agent_Change_Warrant payloads (`pqvcs/agent-change-warrant/v1`) |
| `records/hosted-policy-release.txt` | HostedPolicyRelease payloads (`pqvcs/hosted-policy-release/v2`) |
| `records/hosted-policy-decision.txt` | HostedPolicyDecision payloads (`pqvcs/hosted-policy-decision/v1`) |
| `log/envelope.txt` | Server envelopes, entry hashes and Merkle leaf hashes |
| `log/stored-entry.txt` | Stored entry encodings and log file frames |
| `log/checkpoint.txt` | Checkpoint payloads, including a two-leaf Merkle root |
| `root/log-key-cert.txt` | Log_Key_Certificates and the root digest |
| `onramp/*.txt` | Artifact_Statements, Signature_Files, Secret_Key containers, and on-ramp tlog/OIDC/revocation payloads |
| `history/tree.txt`, `history/change.txt`, `history/conflict.txt` | M2 Tree, Change and Conflict encodings |
| `history/conflict-v2.txt` | MultiConflict v2 encodings (`pqvcs/conflict/v2`) |
| `history/view.txt`, `history/view-v2.txt`, `history/view-v3.txt`, `history/view-v4.txt` | View v1, tagged View v2, workspace View v3, and tag-object View v4 encodings |
| `history/tag.txt` | Native Tag object (`pqvcs/tag/v1`) and Tag signing payload (`pqvcs/tag-sig/v1`) encodings |
| `history/stored-record.txt`, `history/public-key.txt`, `history/operations.txt` | M2 Stored_Record, Public_Key_File and local operation chains |
| `history/op-checkpoint.txt` | M2 `OpCheckpointState` v1 payloads (`ord/op-checkpoint/v1\0` inside `pqvcs/blob/v1`) for compacted `.ord/oplog` checkpoints |
| `history/wc-state.txt` | WC_State local working-copy cache encodings (`pqvcs/wcstate/v1`) and optional on-disk Zstd framing (`\0ORDWC\x01`) |
| `pack/pack-v1.txt`, `pack/pack-v2.txt`, `pack/pack-v3.txt`, `pack/delta.txt` | Draft M2 packfile v1, packfile v2, Zstd packfile v3 (`ORDPACK\x03`), and LEB128 delta frames |
| `git/*.txt` | M3 Git object IDs, commit/sync records, links, submodule trees and operations |
| `bundle/bundle-v1.txt`, `bundle/bundle-v2.txt` | Portable `.ordb` bundle containers (`ordinality-bundle/v1` and `ordinality-bundle/v2`) and negative bounds/ref-table cases |
| `resolution-cache-bundle/empty.bundle.json`, `resolution-cache-bundle/multi-entry.bundle.json`, `resolution-cache-bundle/manifest.json` | Shareable conflict resolution cache bundles (`pqvcs/resolution-cache-bundle/v1`) and dual-digest vector manifest |

An implementation SHOULD run every vector file as a test: decode `encoding`,
re-encode it, compare bytes, and compare the hashes.
