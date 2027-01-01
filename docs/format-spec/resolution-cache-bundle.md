# Resolution Cache Bundle Wire Format (DRAFT)

> **Status: DRAFT.** This document defines the `pqvcs/resolution-cache-bundle/v1`
> JSON exchange format produced by `ord resolve --cache-export` and
> `ord rehearse package --resolution-bundle`, and verified/imported by
> `ord resolve --cache-import`. Like the rest of the
> [file-format specification](README.md), this format is a draft and is not
> frozen before 1.0.

This specification is written so that an external tool can independently
generate, schema-validate, and digest-verify `pqvcs/resolution-cache-bundle/v1`
files without reading Rust source code.

Sources, highest first:

1. Bundle codec, exporter, and fail-closed importer:
   `crates/pqvcs-cli-wc/src/wc/resolution_cache/bundle/mod.rs`,
   `crates/pqvcs-cli-wc/src/wc/resolution_cache/bundle/export.rs`,
   `crates/pqvcs-cli-wc/src/wc/resolution_cache/bundle/import.rs`, and
   `crates/pqvcs-cli-wc/src/wc/resolution_cache.rs`.
2. JSON Schema (Draft 2020-12):
   [`docs/m9/schemas/resolution-cache-bundle-v1.schema.json`](../m9/schemas/resolution-cache-bundle-v1.schema.json).
3. Cross-language golden vectors:
   `crates/pqvcs-kernel/vectors/resolution-cache-bundle/`
   (verified in Rust by `crates/pqvcs-cli-wc/src/wc/resolution_cache/bundle/tests.rs`
   and in Python by `docs/m9/test_m9_bundle_schemas.py`).

This format introduces **no** new kernel `DomainTag`, signed record,
`pqvcs/localop/v1` op code, `EntryKind`, `View` version, or `Conflict` version.
Every bundled object is a standard canonical kernel object (`Blob`, `Chunk`,
`FileManifest`, `Tree`, or `GitLink`; see [02-objects.md](02-objects.md),
[../m2/format.md](../m2/format.md), and [../m3/format.md](../m3/format.md)).

## 1. Wire Layout

A `pqvcs/resolution-cache-bundle/v1` file is a UTF-8 encoded, minified JSON
object with **fixed key ordering** and a **single trailing ASCII LF (`\n`, `0x0a`)**.

### 1.1 Top-level object

Unknown top-level properties MUST be rejected.

| Order | Field | JSON type | Required | Rules |
| --- | --- | --- | --- | --- |
| 1 | `schema` | string | Yes | Exact literal `"pqvcs/resolution-cache-bundle/v1"`. |
| 2 | `digest` | string | Yes | Canonical payload SHA-384 digest rendered as `sha384:<96 lowercase hex>` (Section 2). |
| 3 | `entries` | array | Yes | At most `4096` entry objects (Section 1.2), sorted ascending by `key` on export. |
| 4 | `objects` | array | Yes | At most `65536` object records (Section 1.3), sorted ascending by `id` on export. |

### 1.2 Entry objects (`entries[i]`)

Unknown entry properties MUST be rejected. Duplicate `key` values across
`entries` MUST be rejected.

| Order | Field | JSON type | Required | Rules |
| --- | --- | --- | --- | --- |
| 1 | `key` | string | Yes | Exactly 96 lowercase ASCII hex characters (`^[0-9a-f]{96}$`) naming the canonical SHA-384 conflict cache key. |
| 2 | `created_at` | integer | Yes | Unsigned 64-bit integer (`0..=18446744073709551615`), Unix epoch timestamp in **seconds** when the resolution was recorded. |
| 3 | `kind` | string | Yes | One of `"absent"`, `"file"`, `"executable"`, `"symlink"`, `"directory"`, or `"submodule"`. `"conflict"` is **forbidden**. |
| 4 | `target` | string or `null` | Yes | MUST be `null` when `kind` is `"absent"`. MUST be a rendered `ObjectId` (`sha384:<96 lowercase hex>` or `sha512:<128 lowercase hex>`) for all other kinds. |
| 5 | `path_hex` | string or `null` | Yes | Optional repository-relative path hint encoded as lowercase hex. When absent or empty, MUST be encoded as `null` (never `""`). When non-null, MUST be valid even-length lowercase hex of length `2..=8192` characters (`1..=4096` decoded bytes). |

### 1.3 Bundled object records (`objects[i]`)

Unknown object properties MUST be rejected. Duplicate `id` values across
`objects` MUST be rejected.

| Order | Field | JSON type | Required | Rules |
| --- | --- | --- | --- | --- |
| 1 | `id` | string | Yes | Rendered canonical `ObjectId` (`sha384:<96 lowercase hex>` or `sha512:<128 lowercase hex>`). |
| 2 | `bytes_hex` | string | Yes | Canonical encoded object bytes in lowercase hex (`2..=536870912` characters, corresponding to `1..=268,435,456` decoded bytes / `256 MiB`). |

## 2. Canonical Digest vs. Raw File SHA-384 (Dual-Digest Distinction)

`pqvcs/resolution-cache-bundle/v1` has **two distinct SHA-384 digests**, and
different CLI commands emit different ones:

| Digest | Preimage | Where it appears |
| --- | --- | --- |
| **Canonical payload `digest`** | `b"pqvcs/resolution-cache-bundle/v1\0"` (`33` bytes) `\|\|` minified UTF-8 JSON `{"schema":...,"entries":[...],"objects":[...]}` (no `digest` field, no insignificant whitespace, no trailing `\n`) | The bundle's own top-level `"digest"` field; `ord resolve --cache-export --json` (`data.digest`); `ord resolve --cache-import --json` (`data.digest`). |
| **Raw file `file_sha384`** | Exact raw bytes of the serialized bundle file on disk (including `"digest"` and the trailing `\n`) | `ord rehearse package --resolution-bundle <path>` writes `file_sha384` into `digests.resolution_bundle_sha384` of `pqvcs/repair-package/v1`. |

### 2.1 Computing canonical `digest`

1. Serialize the canonical payload object with **no whitespace** and **exact key order**:
   - Top-level keys: `schema`, `entries`, `objects` (omitting `digest`).
   - Each entry object's keys: `key`, `created_at`, `kind`, `target`, `path_hex`.
   - Each bundled object's keys: `id`, `bytes_hex`.
   - No trailing newline (`\n`).
2. Prepend the 33-byte NUL-terminated domain separator:
   ```text
   pqvcs/resolution-cache-bundle/v1\0
   ```
3. Compute `SHA-384(domain || canonical_payload_utf8)` and render as
   `sha384:<96 lowercase hex>`.

### 2.2 Rendering the bundle file and computing `file_sha384`

1. Serialize the full bundle object with **no whitespace** and **exact key order**:
   `schema`, `digest`, `entries`, `objects`.
2. Append a single trailing ASCII LF (`\n`, `0x0a`).
3. Compute `file_sha384 = "sha384:" || hex_lower(SHA-384(file_bytes))`.

External consumers verifying a repair package handoff (`pqvcs/repair-package/v1`
plus companion bundle file) SHOULD check **both**:

1. `SHA-384(raw_file_bytes)` equals `digests.resolution_bundle_sha384` in the
   repair package.
2. The bundle's internal `digest` field equals the recomputed domain-separated
   canonical payload digest (Section 2.1).

## 3. Deterministic Export and Sorting Rules

When exporting from `.ord/resolution-cache/`:

1. Only valid, non-expired cache entries matching any active path or key-prefix
   filter are considered.
2. Entries are sorted in **strictly ascending lexicographical order** by their
   96-character lowercase hex `key`.
3. `EntryKind::Conflict` entries and dangling entries (whose transitive object
   closure is missing from the local `ObjectStore`, or whose nested `Tree`
   contains an `EntryKind::Conflict` child) are skipped cleanly and counted in
   `skipped`.
4. The transitive closure of canonical objects reachable from all exported
   entries is collected (`Blob`; `FileManifest` + every referenced `Chunk` with
   verified byte length; recursive `Tree`s; `GitLink`s), deduplicated, and
   sorted in **strictly ascending lexicographical order** by rendered `ObjectId`
   string (`id`).
5. Empty path hints are normalized to JSON `null`.

## 4. Strict JSON Parser Options and Bounds

Importers MUST parse the bundle with strict, bounded JSON decoding:

| Setting | Value | Rationale |
| --- | --- | --- |
| Encoding | Valid UTF-8 | Non-UTF-8 files are rejected. |
| `max_depth` | `32` | Bounds nesting depth against stack exhaustion. |
| `duplicate_keys` | `Reject` | Prevents parser-differential key shadowing. |
| `surrogates` | `Decode` | Valid UTF-16 surrogate pairs are decoded; lone surrogates fail. |
| `leading_zeros` | `Reject` | Rejects non-canonical integer tokens such as `01`. |
| `numbers` | `U64Only` | Rejects floats, negatives, exponents, and integers `> 2^64 - 1`. |
| Unknown fields | Reject | Rejects unexpected properties at top-level, entry, and object levels. |

Decoder size and count bounds:

| Constant | Bound | Notes |
| --- | --- | --- |
| `MAX_BUNDLE_FILE_BYTES` | `256 MiB` (`268,435,456` bytes) | Equals `MAX_OBJECT_LEN`; enforced via bounded regular-file read before parsing. |
| `MAX_BUNDLE_ENTRIES` | `4096` | Maximum length of `entries`. |
| `MAX_BUNDLE_OBJECTS` | `65536` | Maximum length of `objects`. |
| `MAX_BUNDLE_OBJECT_BYTES` | `256 MiB` (`268,435,456` bytes) | Equals `MAX_OBJECT_LEN`; `bytes_hex` capped at `536,870,912` hex chars. |
| `MAX_PATH_HINT_BYTES` | `4096` bytes | `path_hex` capped at `8192` hex chars. |

## 5. Fail-Closed Verification Sequence

`import_bundle` executes **all** validation steps before writing any object to
the local `ObjectStore` or any `.cache` file to `.ord/resolution-cache/`:

1. **Bounded file read & UTF-8 decode**: Read `<path>` following symlinks,
   rejecting missing files, non-regular files, files exceeding
   `MAX_BUNDLE_FILE_BYTES`, and invalid UTF-8.
2. **Strict JSON & structural validation**: Parse with Section 4 options;
   reject unknown fields at every level; require `schema == "pqvcs/resolution-cache-bundle/v1"`;
   enforce `entries.len() <= 4096` and `objects.len() <= 65536`; validate every
   `key` (96-char lowercase hex, unique), `created_at` (`u64`), `kind` /
   `target` nullability (forbidding `"conflict"`), `path_hex` length and hex
   decoding, and every object's `id` (valid `ObjectId`, unique) and `bytes_hex`
   length and hex decoding.
3. **Canonical digest verification**: Recompute `compute_bundle_digest` over
   `(schema, parsed.entries, parsed.objects)` and reject if it does not equal
   the declared top-level `digest`.
4. **Canonical object validation**: For every bundled object:
   - Verify `obj.id.alg()` matches the local repository's `HashAlgorithm`.
   - Run `PreparedObject::prepare(store_hash_alg, obj.bytes)` and verify the
     computed `ObjectId` equals `obj.id`.
   - Inspect the object with `inspect_object`: permit only `Blob`, `Chunk`,
     `FileManifest`, `GitLink`, and `Tree`. For every `Tree`, reject if any
     child entry has `EntryKind::Conflict`.
5. **Transitive closure completeness**: For every non-`absent` entry, walk all
   reachable objects in `bundle_objects ∪ local store`:
   - `file`, `executable`, `symlink` MUST resolve to a `Blob` or `FileManifest`.
   - Every `(chunk_id, expected_len)` in a `FileManifest` MUST exist in
     `bundle_objects ∪ local store` as a `Chunk` with exact length `expected_len`.
   - `directory` MUST resolve to a `Tree`; recursively verify all children and
     reject any `EntryKind::Conflict` child.
   - `submodule` MUST resolve to a `GitLink`.
6. **Import planning & atomic commit**: Skip entries expired relative to `now`,
   skip existing local cache keys unless `--overwrite` is set, and determine the
   minimal set of verified bundle objects not yet in the local store. Unless
   `--dry-run` is set, stage those objects via `ObjectStore::put` (verifying
   the returned `ObjectId`) and atomically publish each `.cache` file.

## 6. Golden Vectors and Verification

Deterministic golden vectors live in
`crates/pqvcs-kernel/vectors/resolution-cache-bundle/`:

- `empty.bundle.json`: Empty bundle (`0` entries, `0` objects).
- `multi-entry.bundle.json`: Multi-entry bundle covering `absent` (`path_hex: null`),
  `file` (`Blob`, non-null `path_hex`), `directory` (`Tree` + nested `Blob`,
  non-null `path_hex`), and `submodule` (`GitLink`, non-null `path_hex`).
- `manifest.json`: Expected `digest`, `file_sha384`, `entries`, and `objects`
  counts for each vector.

Cross-language verification in CI:

- **Rust**: `cargo test -p pqvcs-cli-wc` (`crates/pqvcs-cli-wc/src/wc/resolution_cache/bundle/tests.rs`)
  reconstructs each vector's cache/store state, asserts `export_bundle`
  reproduces byte-identical JSON, `digest`, and `file_sha384`, and verifies
  `import_bundle` accepts valid vectors and fails closed on tampered/malformed
  inputs.
- **Python**: `python3 -m unittest docs/m9/test_m9_bundle_schemas.py` validates
  `docs/m9/schemas/resolution-cache-bundle-v1.schema.json` against
  `validate_metaschema`, validates all golden vectors and negative schema cases
  offline with `scripts/validate_artifact_schemas.py`, and independently
  recomputes both canonical `digest` and raw `file_sha384`.
