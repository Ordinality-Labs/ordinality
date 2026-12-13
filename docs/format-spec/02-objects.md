# 2. Hashing, Object_IDs and stored objects (DRAFT)

> **Status: DRAFT.** Not frozen until M8. Source of truth:
> `crates/pqvcs-kernel/src/hash.rs`, `object.rs`, `chunk.rs`, `store/`.

## 2.1 Hash algorithms

| Name (as written) | Algorithm | Digest length | Notes |
| --- | --- | --- | --- |
| `sha384` | SHA-384 (FIPS 180-4) | 48 bytes | The default (Req. 2.5) |
| `sha512` | SHA-512 (FIPS 180-4) | 64 bytes | Selectable per repository (Req. 2.6) |

No other algorithm is defined. SHA-3 is deliberately absent (decision E8).
Names are exact, lowercase ASCII: `SHA384` and `sha3-384` are not names.

A repository or log uses one algorithm, here written `H`, for Object_IDs,
Entry_IDs, envelope hashes and Merkle trees. Key_IDs and the root digest are
**always SHA-384**, whatever the repository uses.

The "all-zero hash" of an algorithm is `len` zero bytes (48 or 64). It marks
"no previous" in the envelope chain and the local operation chain.

## 2.2 Object_ID

An Object_ID names an object by the hash of its canonical encoding, which
starts with its domain tag (Req. 2.3):

```text
digest = H(canonical encoding of the object)
```

### Text form

`<name>:<hex digest>`, for example `sha384:baa4c234...b0835592` (Req. 2.4).

A parser MUST:

1. Split at the first `:`. No colon is `InvalidValue`.
2. Require the part before it to be exactly `sha384` or `sha512`; otherwise
   `UnsupportedAlgorithm` (Req. 2.7).
3. Require the part after it to be exactly `2 × len` characters, each
   `0-9` or `a-f`. Uppercase hex, short or long digests are `InvalidValue`.
   There is exactly one text form per ID.

### Encoded form

Inside a canonical record an Object_ID is two byte strings:

| # | Field | Encoding |
| --- | --- | --- |
| 1 | algorithm name | `bytes`: `"sha384"` or `"sha512"` |
| 2 | digest | `bytes`: exactly 48 or 64 bytes, matching field 1 |

A decoder MUST reject an unknown name or a digest of the wrong length with
`InvalidValue`. The smallest possible encoding is 8 bytes (two empty strings),
which is the minimum item size for lists of Object_IDs. For the optional
Object_ID form used by action records, see
[4.5](04-signed-records.md#45-action-record).

Example: SHA-384 Object_ID with digest `07 × 48` encodes as
`00000006 736861333834 00000030 0707...07` (62 bytes).

## 2.3 Object kinds

M1 stores three kinds of object (Req. 4.4). A file is either one Blob or one
File_Manifest plus its Chunks. Its file ID is the Object_ID of the Blob or of
the File_Manifest (Req. 4.5).

| Kind | Tag | When |
| --- | --- | --- |
| Blob | `pqvcs/blob/v1` | a file shorter than 1 MiB (1,048,576 bytes) |
| Chunk | `pqvcs/chunk/v1` | one content-defined piece of a file of 1 MiB or more |
| File_Manifest | `pqvcs/manifest/v1` | the ordered list of a large file's chunks |

Trees and changes are M2 objects and are not defined here.

## 2.4 Blob and Chunk

Both have one field:

| # | Field | Encoding |
| --- | --- | --- |
| 1 | content | `bytes`: the file's (or chunk's) raw bytes |

They differ only in the tag, so the same bytes give different Object_IDs as a
Blob and as a Chunk, and neither decoder accepts the other.

Vectors: `vectors/objects/blob.txt`, `vectors/objects/chunk.txt`. See the
worked blob example in [1.4](01-encoding.md#14-worked-example-a-blob).

## 2.5 File manifest

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | chunker ID | `bytes` | MUST be valid UTF-8. M1 writes `"fastcdc-2020"`. |
| 2 | min | `u64` | MUST fit in 32 bits |
| 3 | avg | `u64` | MUST fit in 32 bits |
| 4 | max | `u64` | MUST fit in 32 bits |
| 5 | normalization | `u64` | MUST fit in 8 bits |
| 6 | total length | `u64` | none |
| 7 | chunks | `list` of (Object_ID, `u64` length), in file order | each Object_ID as in 2.2; minimum item size 16 |

What a decoder does **not** check, by design: whether the chunker ID is
known, whether the parameters are valid for it, whether the lengths are
allowed, whether the chunk lengths add up to the total, and whether the
chunks exist. Those are checked when the file is read or a chunk is checked
(section 2.7), so stored objects keep decoding. A manifest with an unknown
chunker ID, out-of-range parameters, an empty chunk or a total under
1,048,576 bytes decodes, but a reader MUST refuse it (Req. 4.9; added after
M1, Dec 6, 2026). A reader does not re-run the chunker, so it does not check
that the boundaries are the ones FastCDC would choose.

Each chunk's Object_ID carries its own algorithm. The kernel writes chunks
with the store's algorithm, but a reader MUST use each entry's own algorithm.

Vector: `vectors/objects/manifest.txt`.

### Worked example: `two-chunks`

The manifest of the 10-byte file `"helloworld"`, if it were split into
`"hello"` and `"world"` (the split is illustrative; a real file this small is
a Blob, and a reader refuses this manifest because its total is under
1,048,576 bytes). Total 218 bytes:

```text
offset  bytes                                   meaning
0000    70 71 76 63 73 2f 6d 61 6e 69 66 65     tag "pqvcs/manifest/v1"
        73 74 2f 76 31 00                         + 0x00 (18 bytes)
0012    00 00 00 0c                             chunker ID length 12
0016    66 61 73 74 63 64 63 2d 32 30 32 30     "fastcdc-2020"
0022    00 00 00 00 00 01 00 00                 min 65,536
002a    00 00 00 00 00 04 00 00                 avg 262,144
0032    00 00 00 00 00 10 00 00                 max 1,048,576
003a    00 00 00 00 00 00 00 01                 normalization 1
0042    00 00 00 00 00 00 00 0a                 total length 10
004a    00 00 00 02                             2 chunks
004e    00 00 00 06 73 68 61 33 38 34           chunk 0 algorithm "sha384"
0058    00 00 00 30 e4 f5 c6 76 ... 7e dc 4b    chunk 0 digest (48 bytes)
008c    00 00 00 00 00 00 00 05                 chunk 0 length 5
0094    00 00 00 06 73 68 61 33 38 34           chunk 1 algorithm "sha384"
009e    00 00 00 30 75 7a 7b ab ... f9 3f 5e    chunk 1 digest (48 bytes)
00d2    00 00 00 00 00 00 00 05                 chunk 1 length 5
00da    (end)
```

Chunk 0's digest `e4f5c676...bd7edc4b` is the SHA-384 of
`pqvcs/chunk/v1\0 00000005 "hello"`, the `hello` case of `chunk.txt`. The
manifest's own SHA-384 is
`23cc53007c7620464b9c84b9ca3b282b692d22894b0eead838b1dac21f41c82e47403bda350997bc362e4d248a92ed16`.

## 2.6 Chunking (writers only)

A verifier never needs to chunk: it checks every chunk by hash. A writer that
wants its file IDs to match other writers' (and to deduplicate with them)
MUST chunk exactly as follows.

- Files of **1,048,576 bytes or more** are chunked; smaller files are one Blob
  (Req. 4.1, 4.2).
- Chunker ID `fastcdc-2020`: the FastCDC 2020 algorithm as implemented by the
  Rust `fastcdc` crate, module `v2020`, version **5.0.0**, with its built-in
  gear table (seed 0).
- Default parameters (Req. 4.1): min 65,536 (64 KiB), avg 262,144 (256 KiB),
  max 1,048,576 (1 MiB), normalization level 1.
- Other parameters MAY be used and are recorded in the manifest (Req. 4.8).
  The kernel accepts them only if: min is 64 to 1,048,576; avg is 256 to
  4,194,304; max is 1,024 to 16,777,216; all three are even;
  `min <= avg <= max`; and normalization is 0 to 3.
- Chunks are listed in file order, each with its exact byte length.

Vector: `vectors/chunking/fastcdc-2020-seeded-4mib.txt` pins the 15 chunk
boundaries of a 4 MiB input under the default parameters. The input is
`SHA-384(seed || u64(0)) || SHA-384(seed || u64(1)) || ...`, cut to 4,194,304
bytes, with `seed = "pqvcs/chunking-golden/v1"`. The first chunk is
`0x87012` (552,978) bytes, and the lengths add up to 4,194,304. A writer MUST reproduce every listed
`chunk_offset` and `chunk_length`, and the resulting manifest's SHA-384
`4307e459...543849c4`.

This draft does not restate the FastCDC 2020 algorithm (gear table, masks,
normalization). Freezing the format needs that restated or cited by a stable
reference, so that the format does not depend on one crate version.

## 2.7 Reading a file

To read file ID `id` from a store:

1. Fetch the bytes for `id` and check that `H(bytes) = id` with `id`'s own
   algorithm. A mismatch is `Integrity`; a missing object is `NotFound`.
2. Dispatch on the tag: `pqvcs/chunk/v1` is a Chunk, `pqvcs/manifest/v1` is a
   File_Manifest, anything else is decoded as a Blob (so an unknown tag fails
   as `UnknownRecord`).
3. A Blob: the file is its content.
4. A Chunk: not a file. Reject.
5. A File_Manifest: first, before fetching any chunk, check the manifest
   (below); a failure is `InvalidParams`. Then for each entry in order, fetch
   and check the chunk as in step 1, decode it as a Chunk, and require its
   content length to equal the entry's length. Concatenate the contents. The
   sum of the lengths MUST equal the total length. Any mismatch is
   `Integrity` for the manifest.

**Checking a manifest** (Req. 4.9; added after M1, Dec 6, 2026). A reader
MUST refuse a manifest unless:

- its chunker ID is `fastcdc-2020`;
- its parameters are ones the kernel accepts (the ranges in 2.6);
- its total length is at least 1,048,576 bytes (a smaller file is a Blob);
- every chunk length is greater than zero.

These rules give one file one readable manifest form for its parameters and
stop a manifest of empty chunks. They do not fix the boundaries: re-chunking
on every read would cost a full pass, and every chunk is hash-checked anyway
(decision of Dec 6, 2026).

A reader SHOULD NOT allocate the manifest's total length up front: the total
is not trusted until every chunk has been checked.

**Checking one chunk without the others** (Req. 4.7): given a decoded
manifest, an index and the chunk's encoded bytes, the chunk is valid if the
manifest passes the manifest check above (`InvalidParams`), `H(bytes)` equals
the entry's Object_ID (with the entry's algorithm), the bytes decode as a
Chunk, and the content length equals the entry's length.

## 2.8 Object store layout (informative)

The filesystem store keeps one file per object:

```text
<root>/objects/<algorithm name>/<first 2 hex digits>/<remaining hex digits>
```

The file holds the object's canonical encoding exactly. A store accepts an
object only if it decodes as a Blob, Chunk or File_Manifest. A write goes to a
temporary file in the same directory (named `.tmp-<pid>-<n>`, never valid
hex), is flushed to disk, then renamed into place; an existing object is never
rewritten. There is no delete or overwrite. Every read re-hashes the bytes.

This layout is how M1 stores objects. It is not a transfer format, and later
milestones may add packed or remote stores.
