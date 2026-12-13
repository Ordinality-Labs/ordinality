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

M1 defines 13 tags, all at version 1:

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

Because every hash input starts with a distinct tag, an encoding of one record
type can never be read as, or collide by construction with, another record
type. The signed records (action, approval, delegation, identity, local
operation, checkpoint) put the [signed header](04-signed-records.md#41-signed-header)
right after the tag.

Trees and changes get their tags in M2. They are not defined here.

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
| `chunking/fastcdc-2020-seeded-4mib.txt` | FastCDC chunk boundaries for a fixed 4 MiB input |
| `keys/key-ids.txt` | Component, composite and strict Key_IDs |
| `rfc10073/*.txt` | RFC 10073 Appendix E test vectors, in hex |
| `records/action.txt` | Action record payloads and Entry_IDs |
| `records/approval.txt` | Approval record payloads |
| `records/delegation.txt` | Delegation record payloads |
| `records/identity.txt` | Identity record payloads, one per kind |
| `records/localop.txt` | A two-record local operation chain |
| `log/envelope.txt` | Server envelopes, entry hashes and Merkle leaf hashes |
| `log/stored-entry.txt` | Stored entry encodings and log file frames |
| `log/checkpoint.txt` | Checkpoint payloads, including a two-leaf Merkle root |
| `root/log-key-cert.txt` | Log_Key_Certificates and the root digest |

An implementation SHOULD run every vector file as a test: decode `encoding`,
re-encode it, compare bytes, and compare the hashes.
