# M2 local daily driver formats (DRAFT)

> **Status: DRAFT (Dec 6, 2026).** The formats the `ord` command-line program writes in a repository's `.ord` directory. Like the rest of the [file-format specification](../format-spec/README.md), they are not frozen until M8, and any byte layout may still change before 1.0. Nothing has been published in these formats yet.

This document defines the M2 history objects, the Operation_Log and the files next to it, so that an independent verifier can be written from it and the M1 format specification alone. M2 changes no M1 tag or encoding (M2 Requirement 2.1).

Sources, highest first: the kernel code (`crates/pqvcs-kernel/src/history.rs`, `tag.rs`, `record/stored.rs`, `record/localop.rs`, `log/frames.rs`, `log/oplog.rs`, `object.rs`, plus packfile storage in `crates/pqvcs-kernel-store/src/pack.rs`, `pack/writer.rs`, `pack/delta.rs`), the golden vectors in `crates/pqvcs-kernel/vectors/history/` (checked by `crates/pqvcs-kernel/tests/integration/backend_golden_history.rs`, `backend_golden_view_v4.rs`, and `backend_golden_tag.rs`), and the draft packfile golden vectors in `crates/pqvcs-kernel/vectors/pack/` (checked by `crates/pqvcs-kernel-store/tests/unit/golden_pack/mod.rs` against both the kernel store and an independent reference decoder). Historical requirement numbers such as "Requirement N.M" and "M1 Req. N.M" are internal milestone labels not shipped in this repository.

## 1. Conventions

Everything uses the M1 canonical encoding ([01-encoding.md](../format-spec/01-encoding.md)) and its notation:

- A record starts with its domain tag's ASCII bytes and one `0x00` byte, then its fields in the order given, with no padding or separators.
- `bytes` is a 4-byte big-endian length, then the bytes. `u64` is 8 bytes, big-endian. `list<T>` is a 4-byte count, then the items. A compound list item is its fields in order, with no prefix of its own.
- An Object_ID inside a record is two `bytes`: the algorithm name (`sha384` or `sha512`) and the raw digest of matching length ([02-objects.md, 2.2](../format-spec/02-objects.md#22-object_id)). An **absent** Object_ID, where a table allows one, is a single empty `bytes` (`00000000`), as in M1's action record intent field. A name is never empty, so a reader that finds an empty first string knows the Object_ID is absent.
- An Object_ID's digest is `H` over the object's whole canonical encoding, domain tag and `0x00` included, where `H` is the repository's hash algorithm.
- The M1 decoder rules apply unchanged: trailing bytes, a truncated record, an unknown domain tag and an oversized length prefix are each an error ([01-encoding.md, 1.2](../format-spec/01-encoding.md#12-decoder-rules)). Errors this document adds are all `InvalidValue`.
- Profiles, algorithm IDs, Typed_Public_Keys, Key_IDs and signatures are those of [03-keys-and-signatures.md](../format-spec/03-keys-and-signatures.md). The signed header (H1 to H4) is that of [04-signed-records.md, 4.1](../format-spec/04-signed-records.md#41-signed-header).

**Worked examples.** A block opened with ```` ```hex <vector file> <tcId> <field> ```` shows one case of a file in `crates/pqvcs-kernel/vectors/history/` (or `crates/pqvcs-kernel/vectors/pack/` when `<vector file>` starts with `pack/`, or `crates/pqvcs-kernel/vectors/keys/` when `<vector file>` starts with `keys/`). Each line is hex bytes, or `{key}` for the value of that key in the same case, followed by `;` and a comment. `{key[n]}` is the `n`th value (counting from 0) of a key the case repeats. The lines, joined, are exactly `<field>` of that case, or its `n`th value when the opening line names `<field>[n]`. A block whose opening line ends with `contains` is a contiguous part of the field. A block opened with ```` ```text ```` holds the field's ASCII bytes. Section 11 says how every block was checked.

## 2. Domain tags

M2 adds thirteen tags to M1's table ([01-encoding.md, 1.3](../format-spec/01-encoding.md#13-domain-tags)), after the on-ramp's three (Requirement 2.1):

| Tag | Kind | Hashed? | Where it lives |
| --- | --- | --- | --- |
| `pqvcs/tree/v1` | Object | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/change/v1` | Object (one Revision of a Change) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/view/v1` | Object | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/view/v2` | Object (View with lightweight tags) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/view/v3` | Object (View with secondary workspaces) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/view/v4` | Object (View with annotated/signed Tag object references) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/tag/v1` | Object (native annotated or signed Tag) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/tag-sig/v1` | Signed payload for native Tag signatures | No (signed) | embedded in `pqvcs/tag/v1` |
| `pqvcs/conflict/v1` | Object | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/conflict/v2` | Object (multi-sided Conflict) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/storedrecord/v1` | Container, like M1's `pqvcs/storedentry/v1` | No | each Operation_Log frame; `.ord/runs/<Run_ID hex>/delegation` |
| `pqvcs/publickey/v1` | Container | No | `.ord/signers/<Key_ID hex>` |
| `pqvcs/wcstate/v1` | Container for a local cache, never exchanged | No | `.ord/wc-state` |

The object store accepts Trees (`pqvcs/tree/v1`), Changes (`pqvcs/change/v1`), Views (`pqvcs/view/v1`, `pqvcs/view/v2`, `pqvcs/view/v3`, `pqvcs/view/v4`), Tags (`pqvcs/tag/v1`), and Conflicts (`pqvcs/conflict/v1`, `pqvcs/conflict/v2`) as M2 object kinds in addition to M1's blobs, chunks and file manifests, and chooses the decoder by tag (Requirement 2.11). Unrecognized tags—including the three M2 containers, the `pqvcs/tag-sig/v1` signing payload, and unsupported future versions such as `pqvcs/tree/v2`—return `UnknownRecord` from the object store. That is how an M2 reader fails cleanly on an unknown object kind (section 4).

Trees, Changes, Views, and Conflicts are unsigned; signed Operations (section 8) name them by Object_ID. Native Tag objects (`pqvcs/tag/v1`) may carry an optional embedded post-quantum device-key signature over `pqvcs/tag-sig/v1` (section 6).

## 3. Tree (`pqvcs/tree/v1`)

One directory listing.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/tree/v1"` then `0x00` | |
| 1 | entries | `list` of (name `bytes`, kind `u64`, target Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats (Requirement 2.7); each name passes the name rules below; kind 1 to 5; target a well-formed Object_ID of either algorithm |

**Entry_Kinds** (Requirement 2.3): what the entry puts on disk.

| Code | Kind | Target the CLI can check out |
| --- | --- | --- |
| 1 | file | a blob or a file manifest |
| 2 | executable file | a blob or a file manifest |
| 3 | symlink | a blob holding the link target |
| 4 | directory | a Tree |
| 5 | conflict | a Conflict |

The kind is not the target's object kind; the target's own tag is (section 4). A Tree with a kind that doesn't fit its target still decodes and hashes. Checkout leaves such a path unmaterialized with the reason "kind mismatch" (Requirement 3.6).

**Name rules** (Requirements 2.8, 2.9). A decoder rejects a Tree with any entry name that:

1. is empty, longer than 255 bytes, `.` or `..`, or contains a `/` (0x2f) or zero byte; or
2. after removing every trailing space (0x20) and period (0x2e), and folding each character to its Unicode simple uppercase, equals `.ORD` or `.GIT`, or equals `ORD~` or `GIT~` followed by one or more ASCII digits. The simple uppercase of a character is its uppercase mapping when that mapping is exactly one character, and the character itself otherwise. A name that isn't valid UTF-8 is folded with ASCII uppercase only.

The second rule keeps a Tree from writing into the repository's own directory, or Git's, on disks that ignore case, drop trailing dots and spaces, or answer to 8.3 short names. Rejected examples: `.ord`, `.Git`, `.git.`, `.ord  `, `GIT~1`, `ord~12`, and `.gıt`, whose `ı` folds to `I`. Accepted examples: `.ordx`, `git~`, `GIT~1a`, `.gitignore`. These are format rules: a reader on any platform refuses such a Tree.

A writer sorts entries by name bytes before encoding. A Tree can be empty.

### Worked example: the empty Tree

```hex tree.txt empty encoding
70717663732f747265652f763100  ; domain tag "pqvcs/tree/v1", then 0x00
00000000                      ; 1 entries: list of 0
```

Its SHA-384 Object_ID digest, which the Change examples below use as their Tree:

```hex tree.txt empty sha384
fd36e28dc44bc1c5e2a2b2704b5b973f10c736142b8f871a0911538cfba6687d6e8a4b6601f8bc8b42b62ee86f9cb619
```

### Worked example: one entry of every kind

Vector `tree.txt`, case `every-kind`. The names sort as `conflicted.txt`, `docs`, `link`, `run.sh`, `secret.bin`, which puts the kinds in the order 5, 4, 3, 2, 1. `conflicted.txt` points at the `all-sides` Conflict of section 6, `docs` at the empty Tree, `link` at a blob holding `../README`, and `run.sh` at a blob holding a two-line shell script. `secret.bin` points at an object of a kind this version doesn't define, an illustrative `pqvcs/sealed/v1` record whose one byte-string field holds `ciphertext`: a Tree accepts any target (section 4).

```hex tree.txt every-kind encoding
70717663732f747265652f763100        ; domain tag "pqvcs/tree/v1", then 0x00
00000005                            ; 1 entries: list of 5
0000000e 636f6e666c69637465642e747874  ;   name enc("conflicted.txt")
0000000000000005                    ;   kind 5 conflict
00000006 736861333834               ;   target: enc("sha384")
00000030 {entry_digest[0]}          ;   target: enc(48-byte digest), the all-sides Conflict
00000004 646f6373                   ;   name enc("docs")
0000000000000004                    ;   kind 4 directory
00000006 736861333834               ;   target: enc("sha384")
00000030 {entry_digest[1]}          ;   target: enc(digest), the empty Tree
00000004 6c696e6b                   ;   name enc("link")
0000000000000003                    ;   kind 3 symlink
00000006 736861333834               ;   target: enc("sha384")
00000030 {entry_digest[2]}          ;   target: enc(digest), a blob
00000006 72756e2e7368               ;   name enc("run.sh")
0000000000000002                    ;   kind 2 executable file
00000006 736861333834               ;   target: enc("sha384")
00000030 {entry_digest[3]}          ;   target: enc(digest), a blob
0000000a 7365637265742e62696e       ;   name enc("secret.bin")
0000000000000001                    ;   kind 1 file
00000006 736861333834               ;   target: enc("sha384")
00000030 {entry_digest[4]}          ;   target: enc(digest), a pqvcs/sealed/v1 object
```

The `docs` target is the empty Tree's digest from the previous example:

```hex tree.txt every-kind entry_digest[1]
fd36e28dc44bc1c5e2a2b2704b5b973f10c736142b8f871a0911538cfba6687d6e8a4b6601f8bc8b42b62ee86f9cb619
```

Its SHA-384 Object_ID digest, the Tree of the `with-parent` Change in section 5:

```hex tree.txt every-kind sha384
e817737724e1d3029234640c3997694f5173f3da69fc9ef8ca62cdfd04e9ee9f44c81d152d896a7e0f603d77acc83122
```

### Worked example: a SHA-512 repository

Vector `tree.txt`, case `sha512`: one file `a` pointing at the SHA-512 Object_ID of the blob `a`.

```hex tree.txt sha512 encoding
70717663732f747265652f763100  ; domain tag "pqvcs/tree/v1", then 0x00
00000001                      ; 1 entries: list of 1
00000001 61                   ;   name enc("a")
0000000000000001              ;   kind 1 file
00000006 736861353132         ;   target: enc("sha512")
00000040 {entry_digest}       ;   target: enc(64-byte digest)
```

## 4. Room for encrypted objects (E11)

The E11 format check asked whether an M2 Tree can later point at a Phase 2 encrypted object without a new Tree version and without changing any existing ID. The answer is yes, because the formats follow these rules (Requirement 3):

1. **A Tree_Entry holds its name, its kind and its target Object_ID, and nothing else** (Requirement 3.1). No plaintext size, plaintext digest, content type or line-ending flag of the target appears in a Tree, so nothing about a restricted target leaks and no field has to be added later.
2. **The kind says what to put on disk, not which object kind the target is.** The target's own domain tag says whether it is a blob, a manifest, a Tree, a Conflict or, later, a sealed object (Requirement 3.3). A Tree accepts an Object_ID of any object kind as the target of any Entry_Kind.
3. **A Tree decodes and hashes from its own bytes, without reading any target** (Requirement 3.2). The kernel's decoder accepts a target of either hash algorithm. The CLI checks that targets use the repository's hash when it writes and when it verifies.
4. **A directory entry may point at any object whose plaintext is a Tree,** so a Phase 2 zone can seal a whole subtree.
5. **Changes and Views reference Trees and Revisions by Object_ID only** (Requirement 3.5), and never embed a plaintext hash of a subtree.

When Checkout reaches a target whose tag isn't an object kind it can read, it leaves that path as an unmaterialized path with the reason "unsupported object kind", never records it as deleted, and goes on with the other paths (Requirement 3.4).

The `every-kind` example in section 3 shows rule 2: `secret.bin` is a kind 1 file whose target is a `pqvcs/sealed/v1` object. The Tree decodes, and its Object_ID is computed, without that object.

## 5. Change (`pqvcs/change/v1`) and the Change_ID

One Revision of a Change. Every Revision of the same Change has the same Change_ID; the Revision is named by the Object_ID of its encoding.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/change/v1"` then `0x00` | |
| 1 | Change_ID | `bytes` | exactly 16 bytes (Requirement 2.10) |
| 2 | parents | `list<Object_ID>` | each well-formed. Revisions; M2 writes zero or one |
| 3 | predecessors | `list<Object_ID>` | each well-formed. Earlier Revisions of this Change; M2 writes zero or one |
| 4 | tree | Object_ID | well-formed |
| 5 | description | `bytes` | none: any bytes. Shown escaped |
| 6 | time | `u64` | none. Client time, milliseconds since the Unix epoch, UTC |

A Change stores no author. Who wrote a Revision comes from the signed Operation that created it (section 8), because an unsigned author field would be an unchecked claim.

**Change_ID.** 16 random bytes, made by the CLI when a Change starts. Its **text form** is 32 lowercase letters, one per hex digit, high nibble first, in the alphabet `zyxwvutsrqponmlk`: digit `0` is `z`, `1` is `y`, and so on down to `f` as `k` (Requirement 11.7; Jujutsu's "reverse hex"). The letters `k` to `z` never appear in hex, so a Change_ID can't be mistaken for a Revision's hex digest. A reader parsing a prefix accepts only `k` to `z` and at most 32 letters.

| Hex digit | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | a | b | c | d | e | f |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Letter | z | y | x | w | v | u | t | s | r | q | p | o | n | m | l | k |

### Worked example: a first Revision

Vector `change.txt`, case `root`: Change_ID `00 01 ... 0f`, no parents, no predecessors, the empty Tree, an empty description, time 1,796,536,800,000 (2026-12-06T06:00:00Z).

```hex change.txt root encoding
70717663732f6368616e67652f763100           ; domain tag "pqvcs/change/v1", then 0x00
00000010 000102030405060708090a0b0c0d0e0f  ; 1 enc(Change_ID), 16 bytes
00000000                                   ; 2 parents: list of 0
00000000                                   ; 3 predecessors: list of 0
00000006 736861333834                      ; 4 tree: enc("sha384")
00000030 {tree_digest}                     ; 4 tree: enc(digest), the empty Tree
00000000                                   ; 5 description: empty
000001a249f01300                           ; 6 time
```

Its Change_ID in text form:

```text change.txt root change_id_text
zzzyzxzwzvzuztzszrzqzpzoznzmzlzk
```

Its SHA-384 Object_ID digest, the parent in the next example:

```hex change.txt root sha384
8330620bf1e6421898173f8fd8b3c097756655e81de8c8b42157f0e817216687773f6721a63804915f7213f8961f74da
```

### Worked example: a parent and a predecessor

Vector `change.txt`, case `with-parent`: Change_ID `f0 f1 ... ff`, parent `root`, one predecessor (an earlier Revision of the same Change, with parent `root`, the empty Tree, no description and time T + 500), the `every-kind` Tree, description `Add docs` and a newline, time T + 1000.

```hex change.txt with-parent encoding
70717663732f6368616e67652f763100           ; domain tag "pqvcs/change/v1", then 0x00
00000010 f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff  ; 1 enc(Change_ID)
00000001                                   ; 2 parents: list of 1
00000006 736861333834                      ;   enc("sha384")
00000030 {parent_digest}                   ;   enc(digest), root
00000001                                   ; 3 predecessors: list of 1
00000006 736861333834                      ;   enc("sha384")
00000030 {predecessor_digest}              ;   enc(digest), the earlier Revision
00000006 736861333834                      ; 4 tree: enc("sha384")
00000030 {tree_digest}                     ; 4 tree: enc(digest), every-kind
00000009 41646420646f63730a                ; 5 enc("Add docs\n")
000001a249f016e8                           ; 6 time
```

```text change.txt with-parent change_id_text
kzkykxkwkvkuktkskrkqkpkoknkmklkk
```

## 6. View (`pqvcs/view/v1`, `pqvcs/view/v2`, `pqvcs/view/v3`, `pqvcs/view/v4`)

The repository's state after an Operation. A View holds the `default` workspace's working-copy Revision, a sorted list of named branches, optionally a sorted list of tags, optionally a sorted list of named secondary workspaces, and optionally a non-empty sorted list of annotated/signed Tag object references.

### `pqvcs/view/v1`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/view/v1"` then `0x00` | |
| 1 | working-copy Revision | Object_ID | well-formed. The Working_Copy_Change's Revision |
| 2 | branches | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats (Requirement 2.7) |

### `pqvcs/view/v2`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/view/v2"` then `0x00` | |
| 1 | working-copy Revision | Object_ID | well-formed. The Working_Copy_Change's Revision |
| 2 | branches | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats (Requirement 2.7) |
| 3 | tags | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats |

### `pqvcs/view/v3`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/view/v3"` then `0x00` | |
| 1 | working-copy Revision | Object_ID | well-formed. The `default` workspace's Working_Copy_Change Revision |
| 2 | branches | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats (Requirement 2.7) |
| 3 | tags | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats |
| 4 | workspaces | `list` of (name `bytes`, Revision Object_ID) | non-empty; names non-empty, not `"default"`, and strictly ascending by unsigned byte comparison, so no repeats |

### `pqvcs/view/v4`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/view/v4"` then `0x00` | |
| 1 | working-copy Revision | Object_ID | well-formed. The `default` workspace's Working_Copy_Change Revision |
| 2 | branches | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats (Requirement 2.7) |
| 3 | tags | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison, so no repeats |
| 4 | workspaces | `list` of (name `bytes`, Revision Object_ID) | may be empty; names non-empty, not `"default"`, and strictly ascending by unsigned byte comparison |
| 5 | tag_objects | `list` of (name `bytes`, Tag Object_ID) | non-empty; names strictly ascending by unsigned byte comparison; every name must also appear in `tags` |

**Minimal `v1`/`v2`/`v3`/`v4` encoding rule.** A writer encodes a View as `pqvcs/view/v4` whenever `tag_objects` is non-empty, as `pqvcs/view/v3` (omitting field 5) when `tag_objects` is empty and `workspaces` is non-empty, as `pqvcs/view/v2` (omitting fields 4 and 5) when `tag_objects` and `workspaces` are empty and `tags` is non-empty, and as `pqvcs/view/v1` (omitting fields 3, 4, and 5) when `tag_objects`, `workspaces`, and `tags` are all empty. A reader (`View::decode`) accepts all four tags.

M2 writes only the branch `main` by default, which `ord save` moves, but a reader accepts any number of branches and tags. Equal states have equal View IDs, which is why undo names the undone Operation by its Op_ID (section 8) rather than by a View.

### Worked examples

Vector `view.txt`, case `without-main`: right after `ord init`, the working copy is the `root` Revision, `main` is unset, and there are no tags, so it encodes as `pqvcs/view/v1`.

```hex view.txt without-main encoding
70717663732f766965772f763100   ; domain tag "pqvcs/view/v1", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), root
00000000                       ; 2 branches: list of 0
```

Case `with-main`: after a save, the working copy is `with-parent`, `main` points at `root`, and there are no tags.

```hex view.txt with-main encoding
70717663732f766965772f763100   ; domain tag "pqvcs/view/v1", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), with-parent
00000001                       ; 2 branches: list of 1
00000004 6d61696e              ;   name enc("main")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {branch_digest}       ;   Revision: enc(digest), root
```

Vector `view-v2.txt`, case `with-main-and-tags`: `main` points at `root`, and two lightweight tags (`v0.1.0` and `v0.2.0`) are present, so the View encodes as `pqvcs/view/v2`.

```hex view-v2.txt with-main-and-tags encoding
70717663732f766965772f763200   ; domain tag "pqvcs/view/v2", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), with-parent
00000001                       ; 2 branches: list of 1
00000004 6d61696e              ;   name enc("main")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {branch_digest}       ;   Revision: enc(digest), root
00000002                       ; 3 tags: list of 2
00000006 76302e312e30          ;   name enc("v0.1.0")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {tag_digest[0]}       ;   Revision: enc(digest), root
00000006 76302e322e30          ;   name enc("v0.2.0")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {tag_digest[1]}       ;   Revision: enc(digest), with-parent
```

Its SHA-384 Object_ID digest:

```hex view-v2.txt with-main-and-tags sha384
557fca53405fecd0ff438a18daeff711c07c889dd5c1011abd1e9e1ae69f699c2d805b26e8bcfb9959ea3219bf9b0c3f
```

Vector `view-v2.txt`, case `no-branches-one-tag`: zero branches and one tag `release-1` pointing at `root`.

```hex view-v2.txt no-branches-one-tag encoding
70717663732f766965772f763200   ; domain tag "pqvcs/view/v2", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), root
00000000                       ; 2 branches: list of 0
00000001                       ; 3 tags: list of 1
00000009 72656c656173652d31    ;   name enc("release-1")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {tag_digest}          ;   Revision: enc(digest), root
```

Its SHA-384 Object_ID digest:

```hex view-v2.txt no-branches-one-tag sha384
73ba89654df8333b76d46d46eaff6308ecdd2731f3083180a1812649533612ea4e2e88fe0f315036526845030e141768
```

Vector `view-v3.txt`, case `with-main-tags-and-workspaces`: `main` and tag `v0.1.0` point at `root`, and two secondary workspaces (`agent-a` at `root` and `agent-b` at `with-parent`) are present, so the View encodes as `pqvcs/view/v3`.

```hex view-v3.txt with-main-tags-and-workspaces encoding
70717663732f766965772f763300   ; domain tag "pqvcs/view/v3", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), with-parent
00000001                       ; 2 branches: list of 1
00000004 6d61696e              ;   name enc("main")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {branch_digest}       ;   Revision: enc(digest), root
00000001                       ; 3 tags: list of 1
00000006 76302e312e30          ;   name enc("v0.1.0")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {tag_digest}          ;   Revision: enc(digest), root
00000002                       ; 4 workspaces: list of 2
00000007 6167656e742d61        ;   name enc("agent-a")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {workspace_digest[0]} ;   Revision: enc(digest), root
00000007 6167656e742d62        ;   name enc("agent-b")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {workspace_digest[1]} ;   Revision: enc(digest), with-parent
```

Its SHA-384 Object_ID digest:

```hex view-v3.txt with-main-tags-and-workspaces sha384
0831319bf3ed2f4ddaf4de23f1818ad4404c01bdc4606b62c8b13c8c7bec0e35163a7a7a56aab817bd1ab12e957a3d85
```

Vector `view-v3.txt`, case `no-branches-or-tags-one-workspace`: zero branches, zero tags, and one secondary workspace `review` pointing at `with-parent`.

```hex view-v3.txt no-branches-or-tags-one-workspace encoding
70717663732f766965772f763300   ; domain tag "pqvcs/view/v3", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), root
00000000                       ; 2 branches: list of 0
00000000                       ; 3 tags: list of 0
00000001                       ; 4 workspaces: list of 1
00000006 726576696577          ;   name enc("review")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {workspace_digest}    ;   Revision: enc(digest), with-parent
```

Its SHA-384 Object_ID digest:

```hex view-v3.txt no-branches-or-tags-one-workspace sha384
eb6403c776a46d5806a9073bcdd4a69b37109ac532fce620013749e54089cf3a11599ab43a8a54f4feeb5084e084c0fe
```

Vector `view-v4.txt`, case `annotated-tag-no-workspaces`: `main` and annotated tag `v1.0.0` point at `root`, with zero secondary workspaces and one `tag_objects` entry for `v1.0.0`, so the View encodes as `pqvcs/view/v4`.

```hex view-v4.txt annotated-tag-no-workspaces encoding
70717663732f766965772f763400   ; domain tag "pqvcs/view/v4", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), with-parent
00000001                       ; 2 branches: list of 1
00000004 6d61696e              ;   name enc("main")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {branch_digest}       ;   Revision: enc(digest), root
00000001                       ; 3 tags: list of 1
00000006 76312e302e30          ;   name enc("v1.0.0")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {tag_digest}          ;   Revision: enc(digest), root
00000000                       ; 4 workspaces: list of 0
00000001                       ; 5 tag_objects: list of 1
00000006 76312e302e30          ;   name enc("v1.0.0")
00000006 736861333834          ;   Tag Object_ID: enc("sha384")
00000030 {tag_object_digest}   ;   Tag Object_ID: enc(digest)
```

Its SHA-384 Object_ID digest:

```hex view-v4.txt annotated-tag-no-workspaces sha384
8460c361177e742c8bf14223a8591ac81b7675c2718d2b505215170163d1a9be72ba4a0b4c6ccb290226b8b4e70caa0c
```

### Native Tag (`pqvcs/tag/v1`) and Tag signing payload (`pqvcs/tag-sig/v1`)

An annotated or natively signed tag object referenced from `pqvcs/view/v4`'s `tag_objects` list (`crates/pqvcs-kernel/src/tag.rs`). A `Tag` points at a `Change` Revision, records tagger metadata, optionally embeds a native post-quantum device-key signature over `pqvcs/tag-sig/v1`, and optionally preserves raw Git tag object bytes for byte-exact colocated Git re-export.

#### `pqvcs/tag/v1`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/tag/v1"` then `0x00` | |
| 1 | `target` | Object_ID | well-formed Object_ID of either algorithm; target Revision (`Change`) |
| 2 | `tagger` | `bytes` | arbitrary bytes (for example `"Name <email>"` or a signer label; may be empty) |
| 3 | `time` | `u64` | client tag creation time in milliseconds since the Unix epoch, UTC |
| 4 | `message` | `bytes` | tag annotation message bytes (may be empty) |
| 5 | `signature` | presence flag `u64` (`0` or `1`); when `1`, followed by `SignedHeader` (H2–H4), `signer` (`bytes`), and `signature` (`bytes`) | flag MUST be `0` or `1` (`InvalidValue` otherwise). When `1`: `SignedHeader` MUST pass H2–H4 checks ([04-signed-records.md, 4.1](../format-spec/04-signed-records.md#41-signed-header)); `signer` MUST be exactly 48 bytes (a `Key_ID`); `signature` bytes MUST be non-empty (both `Tag::encode` and `Tag::decode` reject empty signature bytes) |
| 6 | `git_tag_body` | presence flag `u64` (`0` or `1`); when `1`, followed by `body` (`bytes`) | flag MUST be `0` or `1` (`InvalidValue` otherwise). When `1`: `body` MUST be non-empty (both `Tag::encode` and `Tag::decode` reject an empty `git_tag_body`). Holds the raw Git tag object body (the bytes after `tag <len>\0`) |

#### `pqvcs/tag-sig/v1`

Canonical signing payload bound by an embedded `TagSignature` (`Tag::signing_payload`). It places `SignedHeader` immediately after the domain tag and intentionally excludes `git_tag_body` so colocated Git re-export metadata does not alter the signed tag payload.

| # | Field | Encoding | Decoder / verifier checks |
| --- | --- | --- | --- |
| H1 | domain tag | `"pqvcs/tag-sig/v1"` then `0x00` | |
| H2–H4 | `SignedHeader` | profile ID (`bytes`), algorithm ID (`bytes`), component Key_IDs (`list<bytes>`) | MUST pass H2–H4 checks ([04-signed-records.md, 4.1](../format-spec/04-signed-records.md#41-signed-header)) and equal `SignedHeader::for_key(pk)` |
| 1 | `target` | Object_ID | same `target` Revision Object_ID as in `pqvcs/tag/v1` |
| 2 | `tagger` | `bytes` | same `tagger` bytes as in `pqvcs/tag/v1` |
| 3 | `time` | `u64` | same `time` as in `pqvcs/tag/v1` |
| 4 | `message` | `bytes` | same `message` bytes as in `pqvcs/tag/v1` |

To verify a signed `Tag` offline against a candidate `PublicKey` `pk` (`Tag::verify_signature`):

1. Require `signature` to be present (`InvalidParams` if absent).
2. Require `pk.key_id() == sig.signer` and `SignedHeader::for_key(pk) == sig.header` (`KeyIdMismatch` otherwise).
3. Encode the `pqvcs/tag-sig/v1` signing payload from `(sig.header, target, tagger, time, message)`.
4. Verify `sig.signature` over that payload using `pk` and `sig.header.alg`.

#### Worked examples: `pqvcs/tag/v1` and `pqvcs/tag-sig/v1`

Vector `tag.txt`, case `unsigned-with-git-body`: an unsigned native Tag object (`pqvcs/tag/v1`) referencing `root` with a preserved raw Git tag body.

```hex tag.txt unsigned-with-git-body encoding
70717663732f7461672f763100     ; domain tag "pqvcs/tag/v1", then 0x00
00000006 736861333834          ; 1 target: enc("sha384")
00000030 {target_digest}       ; 1 target: enc(digest), root
00000019 {tagger}              ; 2 tagger: enc("Alice <alice@example.com>")
{time}                         ; 3 time: 1700000000000 ms UTC
0000000f {message}             ; 4 message: enc("Release v1.0.0\n")
0000000000000000               ; 5 signature flag: 0 (absent)
0000000000000001               ; 6 git_tag_body flag: 1 (present)
00000089 {git_tag_body}        ;   raw Git tag body bytes
```

Its SHA-384 Object_ID digest:

```hex tag.txt unsigned-with-git-body sha384
96a7ea5413011b9ac6f3453da67b084a604b6ca685d578de5eb92c51207602885ddc5987b89ab6da40d04e281f332dd6
```

Vector `tag.txt`, case `signed-strict`: a signed native Tag object (`pqvcs/tag/v1`) using `pqvcs-profile-strict-v1` / `ML-DSA-87` and no `git_tag_body`. Its canonical signing payload (`pqvcs/tag-sig/v1`):

```hex tag.txt signed-strict signing_payload
70717663732f7461672d7369672f763100 ; H1 domain tag "pqvcs/tag-sig/v1", then 0x00
00000017 {sig_profile}             ; H2 profile ID: enc("pqvcs-profile-strict-v1")
00000009 {sig_alg}                 ; H3 algorithm ID: enc("ML-DSA-87")
00000001                           ; H4 component Key_IDs: list of 1
00000030 {sig_component_key_id}    ;   component Key_ID (48 bytes)
00000006 736861333834              ; 1 target: enc("sha384")
00000030 {target_digest}           ; 1 target: enc(digest), root
00000015 {tagger}                  ; 2 tagger: enc("Bob <bob@example.com>")
{time}                             ; 3 time: 1700000001000 ms UTC
00000016 {message}                 ; 4 message: enc("Signed release v2.0.0\n")
```

Its canonical `pqvcs/tag/v1` encoding:

```hex tag.txt signed-strict encoding
70717663732f7461672f763100         ; domain tag "pqvcs/tag/v1", then 0x00
00000006 736861333834              ; 1 target: enc("sha384")
00000030 {target_digest}           ; 1 target: enc(digest), root
00000015 {tagger}                  ; 2 tagger: enc("Bob <bob@example.com>")
{time}                             ; 3 time: 1700000001000 ms UTC
00000016 {message}                 ; 4 message: enc("Signed release v2.0.0\n")
0000000000000001                   ; 5 signature flag: 1 (present)
00000017 {sig_profile}             ;   H2 profile ID: enc("pqvcs-profile-strict-v1")
00000009 {sig_alg}                 ;   H3 algorithm ID: enc("ML-DSA-87")
00000001                           ;   H4 component Key_IDs: list of 1
00000030 {sig_component_key_id}    ;     component Key_ID (48 bytes)
00000030 {sig_signer}              ;   signer Key_ID (48 bytes)
00000020 {sig_bytes}               ;   signature bytes (32 bytes synthetic)
0000000000000000                   ; 6 git_tag_body flag: 0 (absent)
```

Its SHA-384 Object_ID digest:

```hex tag.txt signed-strict sha384
254bd761ad9798e978a426aefdfd9937e76c289ddf8e1d50229c9350bc9acf53912e9b822db9b2a8c64be374495ee48f
```

## 7. Conflict (`pqvcs/conflict/v1`, `pqvcs/conflict/v2`)

A per-file conflict, the target of a kind 5 Tree_Entry. Conflicts are recorded by `ord undo --run`, `ord merge`, and `ord rebase` / `ord duplicate`. Standard 3-term conflicts use `pqvcs/conflict/v1`, and multi-sided (N-way) conflicts use `pqvcs/conflict/v2`.

**Conflict_Origin** codes (field 1 in both `v1` and `v2`):

| Code | Origin | Meaning |
| --- | --- | --- |
| 1 | `UndoRun` | `ord undo --run` met later work on a path the run changed |
| 2 | `Merge` | `ord merge` met divergent changes on a path |
| 3 | `Rebase` | `ord rebase` or `ord duplicate` met divergent changes on a path |

Any origin code other than 1, 2 or 3 is rejected (`InvalidValue`).

**Conflict_Side** encoding (used in both `v1` and `v2`): each side is a kind (`u64`) and an Object_ID (or absent). Kind 0 means the path is absent on that side, and then the Object_ID MUST be absent (`00000000`). Kinds 1 to 6 need a present Object_ID. A decoder rejects kind 5 (a side is never itself a conflict), kind 0 with an Object_ID, a non-zero kind without one, and any kind above 6 (Requirements 2.6, 2.10). A Conflict side may carry kind 6, a submodule ([M3, 7](../m3/format.md#7-git_link-pqvcsgitlinkv1-and-entry_kind-6)).

### `pqvcs/conflict/v1`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/conflict/v1"` then `0x00` | |
| 1 | origin | `u64` | 1, 2 or 3 (Conflict_Origin above); anything else is rejected |
| 2 | base | Conflict_Side: kind `u64`, then Object_ID or absent | valid Conflict_Side. The common base |
| 3 | current | Conflict_Side | valid Conflict_Side. The side the working copy had |
| 4 | other | Conflict_Side | valid Conflict_Side. The side the command wanted |

For an undo by agent run, base is what the run left, current is what the person then made of it, and other is what was there before the run.

### `pqvcs/conflict/v2` (`MultiConflict`)

An ordered N-way conflict-algebra expression with `bases` (removed / base terms) and `adds` (added / positive terms).

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/conflict/v2"` then `0x00` | |
| 1 | origin | `u64` | 1, 2 or 3 (Conflict_Origin above); anything else is rejected |
| 2 | bases | `list` of Conflict_Side | `bases.len() >= 1`; every item is a valid Conflict_Side |
| 3 | adds | `list` of Conflict_Side | `adds.len() == bases.len() + 1`; every item is a valid Conflict_Side |

**Minimal `v1`/`v2` encoding and decoding.** A 3-term conflict (`bases.len() == 1` and `adds.len() == 2`, where `adds` is `[current, other]`) encodes minimally (`MultiConflict::encode_minimal`) as `pqvcs/conflict/v1`; any conflict with `adds.len() > 2` encodes as `pqvcs/conflict/v2`. Readers (`MultiConflict::decode_any`) accept both `pqvcs/conflict/v1` (lifting `base`, `current`, `other` into `bases = [base]` and `adds = [current, other]`) and `pqvcs/conflict/v2` (validating `bases.len() >= 1` and `adds.len() == bases.len() + 1`).

### Worked example: all sides present (`pqvcs/conflict/v1`)

Vector `conflict.txt`, case `all-sides`: the run left a file, the person changed it and made it executable, and other is the file before the run. Each side's target is the SHA-384 Object_ID of a blob.

```hex conflict.txt all-sides encoding
70717663732f636f6e666c6963742f763100  ; domain tag "pqvcs/conflict/v1", then 0x00
0000000000000001                      ; 1 origin 1: undo by agent run
0000000000000001                      ; 2 base: kind 1 file
00000006 736861333834                 ; 2 base: enc("sha384")
00000030 {base_digest}                ; 2 base: enc(digest)
0000000000000002                      ; 3 current: kind 2 executable file
00000006 736861333834                 ; 3 current: enc("sha384")
00000030 {current_digest}             ; 3 current: enc(digest)
0000000000000001                      ; 4 other: kind 1 file
00000006 736861333834                 ; 4 other: enc("sha384")
00000030 {other_digest}               ; 4 other: enc(digest)
```

Its SHA-384 Object_ID digest is the target of `conflicted.txt` in the `every-kind` Tree:

```hex conflict.txt all-sides sha384
899c9f7fe03425c88ad825103595049c20586cca499d8c10bcd9fbbec3671a5cd6098cf23eee6e8249529cc5938b25c6
```

### Worked example: an absent side (`pqvcs/conflict/v1`)

Case `absent-side`: the run added a file that the person then edited, so before the run the path didn't exist and other is absent.

```hex conflict.txt absent-side encoding
70717663732f636f6e666c6963742f763100  ; domain tag "pqvcs/conflict/v1", then 0x00
0000000000000001                      ; 1 origin 1
0000000000000001                      ; 2 base: kind 1 file
00000006 736861333834                 ; 2 base: enc("sha384")
00000030 {base_digest}                ; 2 base: enc(digest)
0000000000000001                      ; 3 current: kind 1 file
00000006 736861333834                 ; 3 current: enc("sha384")
00000030 {current_digest}             ; 3 current: enc(digest)
0000000000000000                      ; 4 other: kind 0, absent
00000000                              ; 4 other: absent Object_ID
```

### Worked example: three-way merge (`pqvcs/conflict/v2`)

Vector `conflict-v2.txt`, case `three-way-merge`: a three-parent merge conflict (origin 2) with two base terms and three added terms.

```hex conflict-v2.txt three-way-merge encoding
70717663732f636f6e666c6963742f763200  ; domain tag "pqvcs/conflict/v2", then 0x00
0000000000000002                      ; 1 origin 2: merge
00000002                              ; 2 bases: list of 2
0000000000000001                      ;   base 0: kind 1 file
00000006 736861333834                 ;   base 0: enc("sha384")
00000030 {base_digest[0]}             ;   base 0: enc(digest)
0000000000000001                      ;   base 1: kind 1 file
00000006 736861333834                 ;   base 1: enc("sha384")
00000030 {base_digest[1]}             ;   base 1: enc(digest)
00000003                              ; 3 adds: list of 3
0000000000000001                      ;   add 0: kind 1 file
00000006 736861333834                 ;   add 0: enc("sha384")
00000030 {add_digest[0]}              ;   add 0: enc(digest)
0000000000000002                      ;   add 1: kind 2 executable file
00000006 736861333834                 ;   add 1: enc("sha384")
00000030 {add_digest[1]}              ;   add 1: enc(digest)
0000000000000001                      ;   add 2: kind 1 file
00000006 736861333834                 ;   add 2: enc("sha384")
00000030 {add_digest[2]}              ;   add 2: enc(digest)
```

Its SHA-384 Object_ID digest:

```hex conflict-v2.txt three-way-merge sha384
2745b42cc4695773a70a6c81171338f6fe5d1022745c6399f4b4a62946aa35607801a70d38a0de8f16d437eb97348991
```

### Worked example: multi-sided rebase with absent sides (`pqvcs/conflict/v2`)

Vector `conflict-v2.txt`, case `rebase-with-absent-side`: a multi-sided rebase conflict (origin 3) with an absent second base term and an absent second added term.

```hex conflict-v2.txt rebase-with-absent-side encoding
70717663732f636f6e666c6963742f763200  ; domain tag "pqvcs/conflict/v2", then 0x00
0000000000000003                      ; 1 origin 3: rebase
00000002                              ; 2 bases: list of 2
0000000000000001                      ;   base 0: kind 1 file
00000006 736861333834                 ;   base 0: enc("sha384")
00000030 {base_digest[0]}             ;   base 0: enc(digest)
0000000000000000                      ;   base 1: kind 0, absent
00000000                              ;   base 1: absent Object_ID
00000003                              ; 3 adds: list of 3
0000000000000001                      ;   add 0: kind 1 file
00000006 736861333834                 ;   add 0: enc("sha384")
00000030 {add_digest[0]}              ;   add 0: enc(digest)
0000000000000000                      ;   add 1: kind 0, absent
00000000                              ;   add 1: absent Object_ID
0000000000000001                      ;   add 2: kind 1 file
00000006 736861333834                 ;   add 2: enc("sha384")
00000030 {add_digest[2]}              ;   add 2: enc(digest)
```

Its SHA-384 Object_ID digest:

```hex conflict-v2.txt rebase-with-absent-side sha384
71e94eb96711e5e4f60e0338e0c97a5504ecb3bf0d836352c456eb8dcee440c8bd67da8170d11ec8f3197824d4451f10
```

## 8. Operations

Every change to the repository's View is exactly one Operation (Requirement 5.1). An Operation is an M1 Local_Operation_Record (`pqvcs/localop/v1`, [04-signed-records.md, 4.9](../format-spec/04-signed-records.md#49-local-operation-record)), used unchanged. M2 fixes what its fields hold:

| # | Field | M2 content |
| --- | --- | --- |
| H1 to H4 | signed header | the signer's profile, algorithm ID and component Key_IDs |
| 1 | operation type | a code from the table below (Requirement 5.2) |
| 2 | repository ID | the 16 bytes of `repository` in `.ord/config` (Requirement 5.6) |
| 3 | signer Key_ID | the device key's, or the agent key's for an agent's Operation |
| 4 | delegation Entry_ID | present exactly when the signer is an agent key: the Entry_ID of the run's Delegation |
| 5 | agent run ID | present exactly when the signer is an agent key: the run's Run_ID |
| 6 | previous operation hash | the Op_ID of the same signer's last Operation in this Operation_Log, or the all-zero hash for its first (Requirement 5.5) |
| 7 | inputs | first: the View before the Operation (none for init); second, for types 4, 8, 10, 17, 18, 23 and 24: an Op_ID (Requirements 5.3, 5.4) |
| 8 | outputs | first: the View after the Operation; then the Revisions it created (Requirement 5.3) |
| 9 | client time | milliseconds since the Unix epoch, UTC |

**Op_ID.** `H(payload)`, the repository hash of the signed payload only, never of signature bytes (Requirement 5.7, E1). Where an Op_ID is an input it is written as an Object_ID of the repository's hash algorithm. It equals the M1 previous operation hash of the same record, so a chain link and an undo reference to the same Operation are the same bytes.

**One log, one chain per signer.** The Operation_Log (section 9) holds every signer's Operations in the order they happened. Inside it, each signer's Operations form their own M1 chain: an agent run's Operations chain to each other, starting from the all-zero hash, and the device's chain skips them.

### Operation types

| Type | Name | Signer | Inputs | Outputs |
| --- | --- | --- | --- | --- |
| 1 | init | Device | none | [View, first Revision] |
| 2 | snapshot | Device or Agent | [previous View] | [View, new Revision] |
| 3 | save | Device or Agent | [previous View] | [View, described Revision, new Working_Copy_Change Revision] |
| 4 | undo | Device or Agent | [previous View, undone Op_ID] | [View] |
| 5 | restore | Device or Agent | [previous View] | [View, new Revision] |
| 6 | agent run start | Agent | [previous View] | [View] (unchanged) |
| 7 | agent run end | Agent | [previous View] | [View] (unchanged) |
| 8 | undo by agent run | Device or Agent | [previous View, run start Op_ID] | [View, new Revision] |
| 9 | rescue | Device or Agent | [current View] | [current View (unchanged), Rescue_Revision] |
| 10 | run closed | Device | [previous View, run start Op_ID] | [View, new Revision if files changed] |
| 13 | rebase | Device or Agent | [previous View] | [View, one or more created Revisions] |
| 14 | merge | Device or Agent | [previous View] | [View, one or more created Revisions] |
| 15 | duplicate | Device or Agent | [previous View] | [View, one or more created Revisions] |
| 16 | tag | Device or Agent | [previous View] | [View] |
| 17 | op restore | Device or Agent | [previous View, target Op_ID] | [View] |
| 18 | undo selective | Device or Agent | [previous View, target Op_ID] | [View, new Revision] |
| 19 | workspace | Device or Agent | [previous View] | [View, new Revision if workspace added] |
| 20 | branch | Device or Agent | [previous View] | [View] |
| 21 | switch | Device or Agent | [previous View] | [View, zero or more created Revisions] |
| 22 | stash push | Device or Agent | [previous View] | [View, stashed Revision, new Working_Copy_Change Revision] |
| 23 | stash pop | Device or Agent | [previous View, stash push Op_ID] | [View, new Revision] |
| 24 | stash drop | Device or Agent | [current View, stash push Op_ID] | [current View (unchanged)] |
| 25 | checkpoint | Device only | [] | [surviving View, OpCheckpointState Blob] |

- **undo** records a View equal to the View before the undone Operation. An undo whose second input is itself an undo Operation is a redo: it clears the marks that undo set.
- **rescue** records content found on disk that a Checkout didn't expect, before the Checkout replaces it, so no bytes are lost.
- **run closed** is written by the next device-mode writing command after an `ord agent` wrapper died (for example on Ctrl-C), using its current Device_Key. An agent-mode writer can recover only when its own delegating Device_Key is already available. The dead run's original delegating device is not required. It is Device-signed, and undo by agent run counts it as part of the run it names.
- **rebase**, **merge**, and **duplicate** take `[previous View]` and output `[View, one or more created Revisions]`. Operation types 11 (`git import`) and 12 (`git export`) are documented in [docs/m3/format.md](../m3/format.md#8-operation-types).
- **tag** takes `[previous View]` and outputs `[View]` with zero created Revisions.
- **op restore** restores the repository View recorded by its second input (`target Op_ID`) with zero created Revisions.
- **undo selective** reverts selected paths from its second input (`target Op_ID`) and outputs `[View, new Revision]`.
- **workspace** adds or forgets a named secondary workspace: adding outputs `[View, new Revision]`, while forgetting outputs `[View]` with zero created Revisions.
- **branch** creates, moves, renames, or deletes a branch pointer in the View with zero created Revisions.
- **switch** switches the active head and working-copy Change, outputting `[View, zero or more created Revisions]` (a new Working_Copy_Change Revision when creating one, or zero created Revisions when switching directly to an existing Revision).
- **stash push** saves the current working-copy Change as a stashed Revision and resets the working copy to a new Working_Copy_Change Revision (`[View, stashed Revision, new Working_Copy_Change Revision]`). **stash pop** reapplies an earlier `stash push` named by its second input and outputs `[View, new Revision]`. **stash drop** discards an earlier `stash push` named by its second input while keeping the View unchanged.
- **checkpoint** is Device-only, takes zero inputs (`[]`), and outputs `[surviving View, OpCheckpointState Blob]` when `ord op abandon` compacts `.ord/oplog`. Its wire format and chain-anchor verification rules are specified in [section 9](#opcheckpointstate-ordop-checkpointv1).

### Worked example: a Device-signed snapshot

Vector `operations.txt` holds the payload of one Operation of each type, in type order. The signer is the strict test key of `vectors/keys/key-ids.txt` (the device), except for `run-start` and `run-end`, whose signer is an illustrative agent key with Key_ID `aa...aa`. The payloads aren't signed; Op_IDs don't depend on signatures. View digests (`11...`, `12...`) and Revision digests (`41...`, `42...`) are illustrative, and so is the repository ID `sor-repo-id-0001`. Client time is T + 1000·n for the nth Operation, counting from 0, with T = 2026-12-06T06:00:00Z.

Case `snapshot`, 455 bytes:

```hex operations.txt snapshot encoding
70717663732f6c6f63616c6f702f763100                 ; H1 domain tag "pqvcs/localop/v1", then 0x00
00000017 70717663732d70726f66696c652d7374726963742d7631  ; H2 enc("pqvcs-profile-strict-v1")
00000009 4d4c2d4453412d3837                        ; H3 enc("ML-DSA-87")
00000001 00000030 {header_key_id}                  ; H4 list of 1 component Key_ID
0000000000000002                                   ; 1 operation type 2: snapshot
00000010 736f722d7265706f2d69642d30303031          ; 2 enc(repository ID "sor-repo-id-0001")
00000030 {signer}                                  ; 3 enc(signer Key_ID): the device
00000000                                           ; 4 delegation: absent
00000000                                           ; 5 agent run: absent
00000030 {previous}                                ; 6 enc(previous operation hash): init's Op_ID
00000001                                           ; 7 inputs: list of 1
00000006 736861333834 00000030 {input_digest}      ;   the View before
00000002                                           ; 8 outputs: list of 2
00000006 736861333834 00000030 {output_digest[0]}  ;   the View after
00000006 736861333834 00000030 {output_digest[1]}  ;   the new Revision
000001a249f016e8                                   ; 9 client time
```

Its `previous` is `init`'s Op_ID, the SHA-384 of `init`'s payload:

```hex operations.txt init sha384
66c57f0531874930a3c5b709c0e3d19e6c1403d79f948ce92e738ea4ca161f4c93e87fdb8757b51b35acf410723821e9
```

```hex operations.txt snapshot previous
66c57f0531874930a3c5b709c0e3d19e6c1403d79f948ce92e738ea4ca161f4c93e87fdb8757b51b35acf410723821e9
```

`snapshot`'s own Op_ID, which the Stored_Record example in section 9 reproduces from a stored copy:

```hex operations.txt snapshot sha384
4564cd9ba7d2875e7e05465d5ad9de48493929eb171e3cc76c731ba7d7b3cbc5b8e29e37a4a87c3e0779bffb2667c209
```

### Worked example: an agent-signed run start

Case `run-start`: the agent key's first Operation, so `previous` is the all-zero hash even though the device has signed five Operations before it. The delegation Entry_ID (`5d...5d`) and the Run_ID `run-0123456789ab` are illustrative.

```hex operations.txt run-start encoding contains
0000000000000006                                   ; 1 operation type 6: agent run start
00000010 736f722d7265706f2d69642d30303031          ; 2 enc(repository ID)
00000030 {signer}                                  ; 3 enc(signer Key_ID): the agent key
00000030 {delegation}                              ; 4 enc(delegation Entry_ID)
00000010 72756e2d303132333435363738396162          ; 5 enc(agent run ID "run-0123456789ab")
00000030 {previous}                                ; 6 enc(previous operation hash): all zero
00000001                                           ; 7 inputs: list of 1
00000006 736861333834 00000030 {input_digest}      ;   the View before
00000001                                           ; 8 outputs: list of 1
00000006 736861333834 00000030 {output_digest}     ;   the same View
000001a249f02688                                   ; 9 client time
```

### Worked example: undo names the undone Operation

Case `undo` undoes `save`. Its first input is the View after `save`, its second input is `save`'s Op_ID, and its only output is the View before `save`:

```hex operations.txt undo encoding contains
00000002                                           ; 7 inputs: list of 2
00000006 736861333834 00000030 {input_digest[0]}   ;   the View before the undo
00000006 736861333834 00000030 {input_digest[1]}   ;   save's Op_ID, as an Object_ID
00000001                                           ; 8 outputs: list of 1
00000006 736861333834 00000030 {output_digest}     ;   the View before save
```

`save`'s Op_ID:

```hex operations.txt save sha384
3b5e184c7e5870d5fd454749b102b40df42208268b5c178d13cc0287ef27cfad94149aab7197f4161eb4a3e95d55db70
```

In the same way, the second input of `undo-run` and of `run-closed` is `run-start`'s Op_ID:

```hex operations.txt run-start sha384
ee79da22c134dc1da0fdb0531ba3d3d7efe562d63b659bfeb6523f4552d46cb7d60238c0703229a8aacda9f9f18d35e6
```

```hex operations.txt run-closed encoding contains
000000000000000a                                   ; 1 operation type 10: run closed
```

```hex operations.txt run-closed encoding contains
00000006 736861333834 00000030 ee79da22c134dc1da0fdb0531ba3d3d7efe562d63b659bfeb6523f4552d46cb7d60238c0703229a8aacda9f9f18d35e6  ; second input: run-start's Op_ID
```

The vector file's chains: the device's Operations, in order, are `init`, `snapshot`, `save`, `undo`, `restore`, `undo-run`, `rescue`, `run-closed`, `rebase`, `merge`, `duplicate`, `tag`, `op-restore`, `undo-selective`, `workspace`, `branch`, `switch`, `stash-push`, `stash-pop`, `stash-drop`, and `checkpoint`, each with `previous` equal to the Op_ID of the one before; the agent's are `run-start` and `run-end`.

## 9. The Operation_Log (`.ord/oplog`)

### Stored_Record (`pqvcs/storedrecord/v1`)

A signed payload and its signature, as stored. Each Operation_Log frame and each `.ord/runs/<Run_ID hex>/delegation` file holds one.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/storedrecord/v1"` then `0x00` | |
| 1 | payload | `bytes` | the canonical signed payload. In the Operation_Log it must start with `pqvcs/localop/v1` and decode as a Local_Operation_Record |
| 2 | signature algorithm ID | `bytes` | a known algorithm ID, equal to the payload's H3 |
| 3 | signature | `bytes` | checked by `ord verify`, not by the decoder |

A Stored_Record is neither hashed nor signed. Signature bytes reach no ID (E1).

### Frames

The file is a sequence of frames, the same frame format as M1's file log ([05-logs.md, 5.3](../format-spec/05-logs.md#53-log-file-file-backed-storage)) and the same code (Requirements 4.2, 4.7):

| Part | Encoding |
| --- | --- |
| length | `u32`: the length `n` of the Stored_Record |
| body | `n` bytes: the Stored_Record |
| checksum | `u32`: CRC32C (Castagnoli: reflected polynomial `0x82F63B78`, initial value and final XOR `0xFFFFFFFF`) of the `n` body bytes |

A writer flushes each frame to stable storage before an append returns (Requirement 4.2), and refuses a Stored_Record longer than `MAX_OP_RECORD`, 65,536 bytes, leaving the log unchanged (Requirement 4.10). A composite Operation is about 6 KB. Operations appear in the order they happened.

### Worked example: the snapshot Operation, stored

Vector `stored-record.txt`, case `snapshot-operation`: the payload is the `snapshot` case of `operations.txt`, and the signature bytes are fixed (byte i is i mod 251), not a real signature.

```hex stored-record.txt snapshot-operation encoding
70717663732f73746f7265647265636f72642f763100  ; domain tag "pqvcs/storedrecord/v1", then 0x00
000001c7 {payload}                            ; 1 enc(payload), 455 bytes
00000009 4d4c2d4453412d3837                   ; 2 enc("ML-DSA-87")
00001213 {sig_bytes}                          ; 3 enc(signature), 4,627 bytes
```

The frame that `OpLogFile::append` writes for it, 5,133 bytes, which `stored_record_frames_are_what_the_operation_log_writes` in `backend_golden_history.rs` checks against a real file:

```hex stored-record.txt snapshot-operation frame
00001405    ; length: 5,125 bytes
{encoding}  ; the Stored_Record
343347f5    ; CRC32C of the Stored_Record
```

### Reopening: the tail rule

When the Operation_Log is reopened, a reader reads frames from offset 0 (Requirement 4.3). A frame is **good** when its CRC32C matches and its body decodes as a Stored_Record of a Local_Operation_Record whose header algorithm equals the record's signature algorithm. Reading stops at the first frame that is not good, or when fewer than 4 bytes remain. The bytes after the last good frame are the **tail**.

The reader first classifies what it stopped at using the shared frame-tail classification:

- fewer than 4 bytes left, a length prefix that runs past the end of the file, or a complete last frame whose CRC32C fails: the tail is unacknowledged;
- a frame that is not good, where every byte from the frame's first byte to the end of the file is zero: the tail is unacknowledged (a zero-filled tail);
- any other frame that is not good: **corruption** of that frame (Requirement 4.6).

M1's `FileLogStorage` grows files in pre-zeroed extents and opens with `TailRule::M1Preallocated` ([05-logs.md, 5.3](../format-spec/05-logs.md#53-log-file-file-backed-storage)), leaving trailing all-zero bytes intact without a sidecar or truncation and zeroing any torn final frame's non-zero prefix in place after copying it to a sidecar. In contrast, the M2 `Operation_Log` does not pre-allocate extents and opens with `TailRule::Strict`: because it is the commit point for every command, a damaged length prefix in a middle frame would otherwise discard every later, acknowledged Operation. So the Operation_Log adds a **strict tail rule** before it accepts an unacknowledged tail (Requirement 4.9). The tail is corruption if either:

1. it is longer than `MAX_OP_RECORD` plus the 8 bytes of frame overhead, 65,544 bytes; or
2. some offset inside it starts a frame with a non-empty body, whose length fits inside the tail and whose CRC32C is valid. Empty-body frames don't count, because their CRC32C is 0, so every 8 zero bytes of a zero-filled tail would look like one.

On corruption, from either classification, the reader reports `Corrupt { index }`, where `index` is the number of good frames before the damage (the 0-based position of the first damaged frame), and copies, truncates and creates nothing.

Under `TailRule::Strict`, an accepted tail is copied to a sidecar file next to the log, named `<log file name>.discarded-<unix-ms>-<offset>` (so `oplog.discarded-<unix-ms>-<offset>`), where `<offset>` is the file length after recovery. The sidecar, and on platforms other than Windows its directory, is flushed before the log is truncated to its last good frame (Requirement 4.4). If the sidecar can't be written, the log is left unchanged and the I/O error returned (Requirement 4.5). If the name is taken, the writer tries later millisecond values.

Opening the log checks framing and decoding only. It doesn't verify signatures or chains; `ord verify` does (section 10).

### `OpCheckpointState` (`ord/op-checkpoint/v1`)

When `ord op abandon` compacts a prefix of `.ord/oplog`, it writes a Device-signed `checkpoint` Operation (type `25`) at position `0` whose second output (`outputs[1]`) is the `Object_ID` of a standard M1 `Blob` (`pqvcs/blob/v1`). Storing the checkpoint state inside a `Blob` lets the device key's signature over the `checkpoint` record commit cryptographically to the entire pruned-boundary state without adding a new tag to `DomainTag::ALL`.

Inside `Blob::content`, an `OpCheckpointState` v1 payload begins with the 21-byte ASCII magic prefix `"ord/op-checkpoint/v1"` followed by `0x00` (`6f72642f6f702d636865636b706f696e742f763100`), immediately followed by 8 canonical fields encoded with M1 canonical primitives (no domain tag between the magic prefix and field 1):

| # | Field | Encoding | Canonical encoder and decoder checks |
| --- | --- | --- | --- |
| — | magic prefix | `"ord/op-checkpoint/v1"` then `0x00` (21 bytes) | exact match inside `Blob::content` |
| 1 | `pruned_count` | `u64` | cumulative number of historical operations pruned up to this boundary |
| 2 | `boundary_op_id` | Object_ID | well-formed Object_ID (`sha384` or `sha512`) of the last pruned Operation; its digest MUST equal `checkpoint_op.previous` |
| 3 | `signer_heads` | `list` of (`bytes` `Key_ID`, `bytes` `Op_Log_Head_Hash`) | each `Key_ID` is 48 bytes; entries MUST be strictly ascending by unsigned `Key_ID` byte order (rejecting unsorted or duplicate `Key_ID` entries); each `Op_Log_Head_Hash` length MUST equal `boundary_op_id`'s digest length (`48` bytes for `sha384`, `64` bytes for `sha512`) |
| 4 | `git_sync_point` | `u64` flag (`0` absent; `1` present, then Object_ID) | flag MUST be `0` or `1`; when `1`, well-formed Object_ID of the latest compacted `GitSyncRecord` |
| 5 | `git_commit_records` | `list` of Object_ID | well-formed Object_IDs of active `GitCommitRecord`s in parent-first topological order |
| 6 | `open_agent_runs` | `list` of (`bytes` `run_id`, Object_ID `start_op_id`) | each `run_id` MUST be exactly 16 bytes; each `start_op_id` is a well-formed Object_ID |
| 7 | `active_stashes` | `list` of (Object_ID `push_op_id`, Object_ID `stash_revision`, Object_ID `base_revision`) | each Object_ID is well-formed |
| 8 | `referenced_pruned_ops` | `list` of (Object_ID `op_id`, `u64` `op_type`) | each `op_id` is a well-formed Object_ID |

No trailing bytes may follow field 8 inside `Blob::content`. Both `OpCheckpointState::to_blob` and `OpCheckpointState::from_blob` enforce the canonical `signer_heads` ordering/uniqueness, `Op_Log_Head_Hash` digest length, and 16-byte `run_id` rules, rejecting non-canonical inputs with `InvalidValue`.

#### Worked example: `OpCheckpointState` (`op-checkpoint.txt`)

Vector `op-checkpoint.txt`, case `minimal`: a checkpoint after pruning 3 device operations with one signer head and empty optional/list fields.

```hex op-checkpoint.txt minimal encoding
70717663732f626c6f622f763100  ; domain tag "pqvcs/blob/v1", then 0x00
000000df                      ; Blob::content length: 223 bytes
{content}                     ; OpCheckpointState v1 payload
```

Inside `Blob::content`:

```hex op-checkpoint.txt minimal content
6f72642f6f702d636865636b706f696e742f763100  ; magic "ord/op-checkpoint/v1", then 0x00
0000000000000003                            ; 1 pruned_count = 3
00000006 736861333834                       ; 2 boundary_op_id: enc("sha384")
00000030 {boundary_op_id_digest}            ; 2 boundary_op_id: enc(48-byte digest)
00000001                                    ; 3 signer_heads: list of 1
00000030 {signer_key_id}                    ;   Key_ID (48 bytes)
00000030 {signer_head}                      ;   Op_Log_Head_Hash (48 bytes)
0000000000000000                            ; 4 git_sync_point: flag 0 (absent)
00000000                                    ; 5 git_commit_records: list of 0
00000000                                    ; 6 open_agent_runs: list of 0
00000000                                    ; 7 active_stashes: list of 0
00000000                                    ; 8 referenced_pruned_ops: list of 0
```

Its SHA-384 `Object_ID` digest (the value placed in `checkpoint_op.outputs[1]`):

```hex op-checkpoint.txt minimal sha384
5752f1eda84e6f8b0cc77d067f8dc70802c36ec445e8e51e3f232847d0e20ba3d5b33625d56dcacfd915bd0498ab3e84
```

Case `full` exercises every field (two sorted signers, `git_sync_point`, two `git_commit_records`, one `open_agent_runs`, one `active_stashes`, and one `referenced_pruned_ops`); its SHA-384 `Object_ID` digest is:

```hex op-checkpoint.txt full sha384
4ce232c9e2ddead07d9b14529764bb53bc36424fe9398dcb049e695239d171bf8a9c81bbab4e457392f09379648b68f6
```

### Compacted Operation_Log verification

An independent verifier auditing a compacted `.ord/oplog` applies the standard M1 local operation chain rules ([06-verifier.md, 6.9](../format-spec/06-verifier.md#69-local-operation-chains)) with the following checkpoint extensions:

1. **Position-0 exclusivity.** Position `0` of `.ord/oplog` MUST be either `init` (`1`) or `checkpoint` (`25`), and neither `init` nor `checkpoint` may appear at any position `> 0`.
2. **Checkpoint blob and boundary check.** When position `0` is `checkpoint` (`25`):
   - It MUST be Device-signed (`delegation` and `agent_run` absent), with `0` inputs and `2` outputs `[surviving View, OpCheckpointState Blob]`.
   - `outputs[1]` MUST exist in the object store, hash to its `Object_ID`, decode as a `pqvcs/blob/v1` `Blob`, and decode as a canonical `OpCheckpointState` (including sorted unique `signer_heads`, valid digest lengths, and 16-byte `run_id` values).
   - `checkpoint_op.previous` MUST equal `state.boundary_op_id.digest()`.
3. **Per-signer chain anchoring.** Partition surviving operations by `signer` `Key_ID` in log order, and verify each signer's chain with an anchor derived from `state`:
   - **Signer whose surviving chain starts at log position `0` (the `checkpoint` signer):**
     - Chain position `0` (`checkpoint_op`) MUST have `previous == state.boundary_op_id.digest()` (instead of the all-zero hash).
     - Chain position `1` (if present) MUST have `previous == H(checkpoint_op.payload)` (for an operation recorded after compaction) OR, when `state.signer_head(signer)` is present, `previous == state.signer_head(signer)` (for a pre-compaction surviving operation whose chain link was recorded before compaction).
     - Chain positions `>= 2` MUST have `previous == H(previous record's payload)`.
   - **Signer whose surviving chain does not include log position `0`:**
     - If `signer == checkpoint_op.signer` and the signer's first surviving operation has `previous == H(checkpoint_op.payload)`, its chain position `0` is anchored at `H(checkpoint_op.payload)`.
     - Otherwise, if `state.signer_head(signer)` is present, its chain position `0` MUST have `previous == state.signer_head(signer)`.
     - Otherwise (a signer with no pruned operations), its chain position `0` MUST have `previous == all-zero hash`.
4. **Pruned references and walk roots.**
   - Object reachability walks MUST also treat `state.git_sync_point` (if present), every ID in `state.git_commit_records`, and both `stash_revision` and `base_revision` of every entry in `state.active_stashes` as roots at position `0`.
   - Surviving operations whose second input names an earlier `Op_ID` (types `4`, `8`, `10`, `17`, `18`, `23`, `24`) may resolve that target against `state.referenced_pruned_ops`, `state.open_agent_runs` (`start_op_id` as `run-start`), and `state.active_stashes` (`push_op_id` as `stash-push`).

## 10. Other repository files

### PublicKeyFile (`pqvcs/publickey/v1`)

The content of `.ord/signers/<Key_ID hex>`: one signer's public key (Requirement 4.8). Neither hashed nor signed.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/publickey/v1"` then `0x00` | |
| 1 | public key | Typed_Public_Key: `bytes` algorithm ID, `bytes` key | a known algorithm ID; a key of the right length and form for it ([03-keys-and-signatures.md, 3.4](../format-spec/03-keys-and-signatures.md#34-typed-public-keys)) |

The file name is the lowercase hex of the key's Key_ID ([3.5](../format-spec/03-keys-and-signatures.md#35-key_ids)), and `ord verify` checks that it matches (Requirement 16.2).

Vector `public-key.txt` has one case for each algorithm, using the keys of `vectors/keys/key-ids.txt`.

```hex public-key.txt strict encoding
70717663732f7075626c69636b65792f763100  ; domain tag "pqvcs/publickey/v1", then 0x00
00000009 4d4c2d4453412d3837             ; 1 enc("ML-DSA-87")
00000a20 {public_key}                   ; 1 enc(ML-DSA-87 public key, 2,592 bytes)
```

```hex public-key.txt composite-rfc-bound encoding
70717663732f7075626c69636b65792f763100                    ; domain tag "pqvcs/publickey/v1", then 0x00
0000001c 69642d4d4c44534138372d45434453412d503338342d534841353132  ; 1 enc("id-MLDSA87-ECDSA-P384-SHA512")
00000a81 {public_key}                                     ; 1 enc(ML-DSA-87 key, then 97-byte P-384 point: 2,689 bytes)
```

```hex public-key.txt composite-interim-bound encoding
70717663732f7075626c69636b65792f763100                                       ; domain tag "pqvcs/publickey/v1", then 0x00
00000027 70717663732d696e746572696d2d4d4c44534138372d45434453412d503338342d534841353132  ; 1 enc("pqvcs-interim-MLDSA87-ECDSA-P384-SHA512")
00000a81 {public_key}                                                        ; 1 enc(the same 2,689 key bytes)
```

The two composite cases hold the same key bytes bound to different algorithm IDs, so their Key_IDs differ:

```hex public-key.txt composite-rfc-bound key_id
102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6
```

```hex public-key.txt composite-interim-bound key_id
312f31f4db571bb4e9578e8c34b50901e755f8fe033946cdd882462bb9011f175f66ea22ae5adb51a0b17afbeee08a24
```

### Delegation files

`.ord/runs/<Run_ID hex>/delegation` is a Stored_Record (section 9) whose payload is an M1 Delegation record ([04-signed-records.md, 4.6](../format-spec/04-signed-records.md#46-delegation-record)), signed by a device key. Its repository ID is the config's `repository` (Requirement 5.6). The agent-signed Operations of that run name its Entry_ID in field 4.

### Run metadata files (`ord/run-meta/v1` through `ord/run-meta/v7`)

`.ord/runs/<Run_ID hex>/metadata` stores optional local, unsigned metadata for an agent run—its `-m` / `--message` task label, invoked command arguments, child process exit/timeout status, originating workspace name, local discarded and ephemeral-workspace flags, optional blast-radius budget caps, and OS sandbox metadata—without modifying signed `Local_Operation_Record` payloads. It is never exchanged, never hashed and never signed, and an independent verifier never needs it. Environment variables (including `ORD_AGENT_KEY`) are never written to this file.

The layout implemented in `crates/pqvcs-cli-engine/src/commands/run_meta.rs` (re-exported by `crates/pqvcs-cli-agent/src/commands/agent/metadata.rs`) is a standalone bounded binary format (not an M1/M2 canonical record: presence tags and booleans are 1-byte `u8`, byte lengths and counts are 4-byte big-endian `u32`, `exit_code` is a 4-byte big-endian two's-complement `i32`, and `timeout_ms` / budget cap fields are 8-byte big-endian `u64`):

**Magic headers (16 bytes each):**

| Version | Constant | Magic header (16 bytes) | Fields included |
| --- | --- | --- | --- |
| `v1` | `METADATA_MAGIC_V1` | `"ord/run-meta/v1"` then `0x00` | 1–3 (`description`, `command`, `exit_code`) |
| `v2` | `METADATA_MAGIC_V2` | `"ord/run-meta/v2"` then `0x00` | 1–5 (adds `timed_out`, `timeout_ms`) |
| `v3` | `METADATA_MAGIC_V3` | `"ord/run-meta/v3"` then `0x00` | 1–6 (adds `workspace_name`) |
| `v4` | `METADATA_MAGIC_V4` | `"ord/run-meta/v4"` then `0x00` | 1–7 (adds `discarded`) |
| `v5` | `METADATA_MAGIC_V5` | `"ord/run-meta/v5"` then `0x00` | 1–8 (adds `ephemeral_workspace`) |
| `v6` | `METADATA_MAGIC_V6` | `"ord/run-meta/v6"` then `0x00` | 1–11 (adds `max_files`, `max_lines`, `max_bytes`) |
| `v7` | `METADATA_MAGIC_V7` | `"ord/run-meta/v7"` then `0x00` | 1–14 (adds `sandbox_mode`, `sandbox_backend`, `network_policy`) |

**Field layout:**

| # | Field | Version | Encoding | Decoder checks |
| --- | --- | --- | --- | --- |
| — | magic header | `v1`–`v7` | `"ord/run-meta/v<N>"` then `0x00` (16 bytes) | exact match to `METADATA_MAGIC_V1`–`METADATA_MAGIC_V7` |
| 1 | `description` | `v1`+ | `u8` tag (`0` absent; `1` present, then `u32` byte length, then UTF-8 bytes) | tag `0` or `1`; length `<= 4,096` (`MAX_RUN_MESSAGE_BYTES`); valid UTF-8 |
| 2 | `command` | `v1`+ | `u8` tag (`0` absent; `1` present, then `u32` arg count, then `count` items of (`u32` byte length, UTF-8 bytes)) | tag `0` or `1`; `count <= 1,024` (`MAX_COMMAND_ARGS`); each arg valid UTF-8 |
| 3 | `exit_code` | `v1`+ | `u8` tag (`0` absent; `1` present, then `i32` big-endian) | tag `0` or `1`; EOF immediately after in `v1` |
| 4 | `timed_out` | `v2`+ | `u8` boolean (`0` false; `1` true) | `0` or `1` (defaults to `false` in `v1`) |
| 5 | `timeout_ms` | `v2`+ | `u8` tag (`0` absent; `1` present, then `u64` big-endian milliseconds) | tag `0` or `1`; EOF immediately after in `v2` (defaults to absent in `v1`) |
| 6 | `workspace_name` | `v3`+ | `u8` tag (`0` absent; `1` present, then `u32` byte length, then UTF-8 bytes) | tag `0` or `1`; length `<= 256` (`MAX_WORKSPACE_NAME_BYTES`); valid UTF-8; EOF immediately after in `v3` (defaults to absent in `v1`–`v2`) |
| 7 | `discarded` | `v4`+ | `u8` boolean (`0` false; `1` true) | `0` or `1`; EOF immediately after in `v4` (defaults to `false` in `v1`–`v3`) |
| 8 | `ephemeral_workspace` | `v5`+ | `u8` boolean (`0` false; `1` true) | `0` or `1`; EOF immediately after in `v5` (defaults to `false` in `v1`–`v4`) |
| 9 | `max_files` | `v6`+ | `u8` tag (`0` absent; `1` present, then `u64` big-endian) | tag `0` or `1` (defaults to absent in `v1`–`v5`) |
| 10 | `max_lines` | `v6`+ | `u8` tag (`0` absent; `1` present, then `u64` big-endian) | tag `0` or `1` (defaults to absent in `v1`–`v5`) |
| 11 | `max_bytes` | `v6`+ | `u8` tag (`0` absent; `1` present, then `u64` big-endian) | tag `0` or `1`; EOF immediately after in `v6` (defaults to absent in `v1`–`v5`) |
| 12 | `sandbox_mode` | `v7`+ | `u8` tag (`0` absent; `1` present, then `u32` byte length, then UTF-8 bytes) | tag `0` or `1`; length `<= 64` (`MAX_SANDBOX_TOKEN_BYTES`); valid UTF-8 (defaults to absent in `v1`–`v6`) |
| 13 | `sandbox_backend` | `v7`+ | `u8` tag (`0` absent; `1` present, then `u32` byte length, then UTF-8 bytes) | tag `0` or `1`; length `<= 64` (`MAX_SANDBOX_TOKEN_BYTES`); valid UTF-8 (defaults to absent in `v1`–`v6`) |
| 14 | `network_policy` | `v7`+ | `u8` tag (`0` absent; `1` present, then `u32` byte length, then UTF-8 bytes) | tag `0` or `1`; length `<= 64` (`MAX_SANDBOX_TOKEN_BYTES`); valid UTF-8; EOF immediately after in `v7` (defaults to absent in `v1`–`v6`) |

After decoding the final field for the file's magic version (`exit_code` for `v1`, `timeout_ms` for `v2`, `workspace_name` for `v3`, `discarded` for `v4`, `ephemeral_workspace` for `v5`, `max_bytes` for `v6`, or `network_policy` for `v7`), the decoder enforces exact EOF and rejects any trailing bytes.

**Lowest-version selection (`encode_run_metadata`):** writers emit the lowest format version that can represent the populated fields:

1. `v7` if any of `sandbox_mode`, `sandbox_backend`, or `network_policy` is present;
2. else `v6` if any of `max_files`, `max_lines`, or `max_bytes` is present;
3. else `v5` if `ephemeral_workspace` is `true`;
4. else `v4` if `discarded` is `true`;
5. else `v3` if `workspace_name` is present;
6. else `v2` if `timed_out` is `true` or `timeout_ms` is present;
7. else `v1`.

Size limits, writing, and defensive reading:

- **File size limit (`MAX_METADATA_FILE_BYTES`)**: `65,536` bytes (64 KiB). Readers bound reads to 64 KiB and reject larger files. When encoding `command` arguments, the writer reserves trailing space for all fields after field 2 so the encoded file never exceeds 64 KiB, truncating trailing arguments on UTF-8 character boundaries when needed so launching a command never fails due to metadata size limits. Letting `ws_reserve` be `1 + 4 + ws.len()` bytes when `workspace_name` is present (after truncating to `MAX_WORKSPACE_NAME_BYTES`) or `1` byte when absent, and `v7_reserve` be the sum of `1 + 4 + token.len()` (or `1` when absent) across `sandbox_mode`, `sandbox_backend`, and `network_policy` (each truncated to `MAX_SANDBOX_TOKEN_BYTES`), the versioned trailing reserve is:
  - `v1`: `5` bytes (`exit_code`);
  - `v2`: `15` bytes (`5` + `timed_out` + `timeout_ms`);
  - `v3`: `15 + ws_reserve` bytes;
  - `v4`: `15 + ws_reserve + 1` bytes (adds `discarded`);
  - `v5`: `15 + ws_reserve + 2` bytes (adds `ephemeral_workspace`);
  - `v6`: `15 + ws_reserve + 2 + 27` bytes (adds `max_files`, `max_lines`, `max_bytes`: `3 * (1 + 8)` bytes);
  - `v7`: `15 + ws_reserve + 2 + 27 + v7_reserve` bytes (adds `sandbox_mode`, `sandbox_backend`, `network_policy`).
- **Description limit (`MAX_RUN_MESSAGE_BYTES`)**: `4,096` UTF-8 bytes (truncated on a UTF-8 character boundary on write; rejected on decode if exceeded).
- **Workspace name limit (`MAX_WORKSPACE_NAME_BYTES`)**: `256` UTF-8 bytes (truncated on a UTF-8 character boundary on write; rejected on decode if exceeded).
- **Sandbox metadata token limit (`MAX_SANDBOX_TOKEN_BYTES`)**: `64` UTF-8 bytes (truncated on a UTF-8 character boundary on write; rejected on decode if exceeded).
- **Command argument limit (`MAX_COMMAND_ARGS`)**: `1,024` arguments.
- **Exit code**: preserves the child's signed `i32` exit code when available; on Unix signal termination, records `128 + signal`.
- **Atomic writes**: written to a sibling temporary file (`metadata.tmp-<suffix>`), synced (`sync_all`), renamed into place, and the parent directory flushed.
- **Defensive decode**: `decode_run_metadata` rejects wrong magic, invalid tags, invalid UTF-8, oversized files or fields, truncated input, and trailing bytes after the version's final field. `read_run_metadata` treats missing, unreadable, oversized, or malformed files as empty metadata so historical runs or damaged local files never break `ord agent list`, `ord agent show`, `ord agent watch`, or `ord workspace list --status`.

### Run checkpoint files (`ord/run-checkpoints/v1`)

`.ord/runs/<Run_ID hex>/checkpoints` stores local, unsigned named checkpoints for an agent run—created by `ord agent checkpoint` and read by `ord agent checkpoint list`/`show`/`diff`, `ord agent show`, `ord agent compare`, `ord agent rollback`, and shell completion—without modifying signed `Local_Operation_Record` payloads. Each entry references an existing operation (`SNAPSHOT`, `RUN_START`, or the current run operation) and its output `View`. It is never exchanged, never hashed and never signed, and an independent verifier never needs it. Environment variables (including `ORD_AGENT_KEY`) are never written to this file.

The layout implemented in `crates/pqvcs-cli-agent/src/commands/agent/checkpoint.rs` is a standalone bounded binary format (not an M1/M2 canonical record: the message presence tag `msg_tag` is a 1-byte `u8`, entry counts and byte lengths are 4-byte big-endian `u32`, and `created_at` is an 8-byte big-endian `u64`):

**Magic header (23 bytes):**

| Version | Constant | Magic header (23 bytes) |
| --- | --- | --- |
| `v1` | `CHECKPOINTS_MAGIC` | `"ord/run-checkpoints/v1"` then `0x00` |

**Field layout:**

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | magic header | `"ord/run-checkpoints/v1"` then `0x00` (23 bytes) | exact match to `CHECKPOINTS_MAGIC` |
| 1 | `count` | `u32` big-endian entry count | `count <= 256` (`MAX_CHECKPOINTS_PER_RUN`) |
| 2 | `entries` | `count` consecutive entries of fields 2.1–2.5 | exact EOF immediately after the final entry (any trailing bytes rejected) |
| 2.1 | `name` | `u32` big-endian byte length, then UTF-8 bytes | `1 <= length <= 128` (`MAX_CHECKPOINT_NAME_BYTES`); valid UTF-8; no whitespace (`char::is_whitespace`), control characters (`char::is_control`), or NUL (`\0`); unique within the run (duplicate names rejected) |
| 2.2 | `message` | `u8` `msg_tag` (`0` absent; `1` present, then `u32` big-endian byte length, then UTF-8 bytes) | `msg_tag` is `0` or `1`; when `1`, `length <= 4,096` (`MAX_CHECKPOINT_MESSAGE_BYTES`) and valid UTF-8 (an empty `Some("")` encodes as `msg_tag = 1` with `length = 0`) |
| 2.3 | `created_at` | `u64` big-endian Unix milliseconds | 8 bytes |
| 2.4 | `op_id` | `u32` big-endian byte length, then UTF-8 canonical `ObjectId::render()` string | `1 <= length <= 128` (`MAX_OBJECT_ID_BYTES`); valid UTF-8; valid `ObjectId::parse` value |
| 2.5 | `view_id` | `u32` big-endian byte length, then UTF-8 canonical `ObjectId::render()` string | `1 <= length <= 128` (`MAX_OBJECT_ID_BYTES`); valid UTF-8; valid `ObjectId::parse` value |

Size limits, writing, and defensive reading:

- **File size limit (`MAX_CHECKPOINTS_FILE_BYTES`)**: `65,536` bytes (64 KiB). Both `encode_checkpoints` and `decode_checkpoints` reject payloads larger than `65,536` bytes, and `read_run_checkpoints` bounds disk reads to `65,536` bytes.
- **Per-run checkpoint limit (`MAX_CHECKPOINTS_PER_RUN`)**: `256` checkpoints per agent run.
- **Checkpoint name limit (`MAX_CHECKPOINT_NAME_BYTES`)**: `128` UTF-8 bytes (non-empty; no whitespace, control characters, or NUL; unique within the file; `ord agent checkpoint` creation additionally rejects reserved subcommand names `list`, `show`, and `diff`).
- **Checkpoint message limit (`MAX_CHECKPOINT_MESSAGE_BYTES`)**: `4,096` UTF-8 bytes (rejected on encode and decode if exceeded).
- **Encoded `ObjectId` limit (`MAX_OBJECT_ID_BYTES`)**: `128` UTF-8 bytes per rendered `op_id` or `view_id` field.
- **Atomic writes**: written to a sibling temporary file (`checkpoints.tmp-<suffix>`), synced (`sync_all`), renamed into place, and the parent directory flushed.
- **Defensive decode**: `decode_checkpoints` rejects oversized files, wrong magic, `count > 256`, invalid or duplicate names, invalid `msg_tag` values, oversized messages or `ObjectId` strings, invalid UTF-8, unparseable `ObjectId` values, truncated input, and any trailing bytes after the `count`-th entry (exact EOF check). `read_run_checkpoints` treats missing, unreadable, oversized, or malformed files as an empty list so historical runs or damaged local files never break `ord agent list`, `ord agent show`, `ord agent checkpoint list`, `ord agent compare`, `ord agent rollback`, shell completion, or `ord verify`.

### WC_State (`pqvcs/wcstate/v1`)

`.ord/wc-state` is a local cache of what the CLI last wrote to or saw on disk. It is never exchanged, never hashed and never signed, and the CLI can rebuild it. The table below defines the canonical `pqvcs/wcstate/v1` payload implemented in `crates/pqvcs-cli-core/src/wc/state.rs` (golden vectors: `crates/pqvcs-kernel/vectors/history/wc-state.txt`); on disk, writers wrap compressible payloads in a self-describing Zstd envelope described in [On-disk Zstd framing (`\0ORDWC\x01`)](#on-disk-zstd-framing-0ordwcx01) below:

| # | Field | Encoding |
| --- | --- | --- |
| — | domain tag | `"pqvcs/wcstate/v1"` then `0x00` |
| 1 | written time | `u64`, milliseconds |
| 2 | paths | `list`, sorted strictly ascending by path, of the fields below |
| 2.1 | path | `bytes`, components separated by `/` |
| 2.2 | state | `u64`: 1 normal, 2 unmaterialized, 3 pending, 4 symlink stored as file, 5 conflict written |
| 2.3 | Tree_Entry kind | `u64` (0 with absent target only for a state 3 pending removal) |
| 2.4 | target | Object_ID (absent only when kind is 0) |
| 2.5 | disk content | Object_ID, absent unless it differs from the target: the written content for conflicts, and for a pending path the content on disk when it became pending |
| 2.6 | size | `u64` |
| 2.7 | modification time | `u64`, nanoseconds |
| 2.8 | reason | `bytes` (non-empty for states 2 and 3, empty otherwise) |
| 3 | fingerprints *(optional)* | `list` of Unix file fingerprints, parallel to `paths` (same length and order), omitted when no path has a fingerprint |

**Optional trailing Unix fingerprints (field 3).** Each element of field 3 starts with a `u64` presence tag:

- `0`: absent (no further bytes for this path).
- `1`: present, followed by four `u64` values in order:
  - `dev` (`u64`): device ID (`st_dev`);
  - `ino` (`u64`): inode number (`st_ino`);
  - `ctime_ns` (`u64`): status-change time in nanoseconds since the Unix epoch (`st_ctime` / `st_ctime_nsec`, or `0` when unknown or before the epoch);
  - `mode` (`u64`): raw file mode bits (`st_mode`), which MUST fit in `u32` (`<= 0xffffffff`).

A writer emits field 3 if and only if at least one record has a present fingerprint (`Some(...)`); otherwise the file ends immediately after field 2. A decoder checks whether bytes remain after field 2: if none remain, every path has an absent fingerprint; if bytes remain, it decodes field 3 and requires EOF immediately after, rejecting any tag other than `0` or `1`, any `mode > u32::MAX`, any list whose length differs from `paths.len()`, and any trailing list in which every entry is `0` (all absent).

#### Worked examples: `WC_State` with Unix fingerprints

Vector `wc-state.txt`, case `with-fingerprints`: two normal files (`a.txt` with mode `0o100644` and `run.sh` with mode `0o100755`), both with present Unix fingerprints.

```hex wc-state.txt with-fingerprints encoding
70717663732f776373746174652f763100  ; domain tag "pqvcs/wcstate/v1", then 0x00
0000019af0f57000                    ; 1 written time (ms)
00000002                            ; 2 paths: list of 2
00000005 612e747874                 ;   2.1 path enc("a.txt")
0000000000000001                    ;   2.2 state 1 normal
0000000000000001                    ;   2.3 kind 1 file
00000006 736861333834               ;   2.4 target: enc("sha384")
00000030 {target_digest[0]}         ;   2.4 target: enc(digest)
00000000                            ;   2.5 disk content: absent
000000000000002a                    ;   2.6 size 42
187e773b2bf40000                    ;   2.7 modification time (ns)
00000000                            ;   2.8 reason: empty
00000006 72756e2e7368               ;   2.1 path enc("run.sh")
0000000000000001                    ;   2.2 state 1 normal
0000000000000002                    ;   2.3 kind 2 executable file
00000006 736861333834               ;   2.4 target: enc("sha384")
00000030 {target_digest[1]}         ;   2.4 target: enc(digest)
00000000                            ;   2.5 disk content: absent
0000000000000080                    ;   2.6 size 128
187e773b678eca00                    ;   2.7 modification time (ns)
00000000                            ;   2.8 reason: empty
00000002                            ; 3 fingerprints: list of 2
0000000000000001                    ;   fp[0]: present
0000000000000007                    ;   fp[0].dev = 7
00000000000003e9                    ;   fp[0].ino = 1001
187e773b2bf40000                    ;   fp[0].ctime_ns
00000000000081a4                    ;   fp[0].mode = 0o100644
0000000000000001                    ;   fp[1]: present
0000000000000007                    ;   fp[1].dev = 7
00000000000003ea                    ;   fp[1].ino = 1002
187e773b678eca00                    ;   fp[1].ctime_ns
00000000000081ed                    ;   fp[1].mode = 0o100755
```

Vector `wc-state.txt`, case `mixed-fingerprints`: two paths (`a.txt` with a present Unix fingerprint, and `link` with an absent fingerprint).

```hex wc-state.txt mixed-fingerprints encoding
70717663732f776373746174652f763100  ; domain tag "pqvcs/wcstate/v1", then 0x00
0000019af0f58000                    ; 1 written time (ms)
00000002                            ; 2 paths: list of 2
00000005 612e747874                 ;   2.1 path enc("a.txt")
0000000000000001                    ;   2.2 state 1 normal
0000000000000001                    ;   2.3 kind 1 file
00000006 736861333834               ;   2.4 target: enc("sha384")
00000030 {target_digest[0]}         ;   2.4 target: enc(digest)
00000000                            ;   2.5 disk content: absent
000000000000002a                    ;   2.6 size 42
187e773b2bf40000                    ;   2.7 modification time (ns)
00000000                            ;   2.8 reason: empty
00000004 6c696e6b                   ;   2.1 path enc("link")
0000000000000001                    ;   2.2 state 1 normal
0000000000000003                    ;   2.3 kind 3 symlink
00000006 736861333834               ;   2.4 target: enc("sha384")
00000030 {target_digest[1]}         ;   2.4 target: enc(digest)
00000000                            ;   2.5 disk content: absent
0000000000000009                    ;   2.6 size 9
187e773b678eca00                    ;   2.7 modification time (ns)
00000000                            ;   2.8 reason: empty
00000002                            ; 3 fingerprints: list of 2
0000000000000001                    ;   fp[0]: present
0000000000000007                    ;   fp[0].dev = 7
00000000000007d1                    ;   fp[0].ino = 2001
187e773b2bf40000                    ;   fp[0].ctime_ns
00000000000081a4                    ;   fp[0].mode = 0o100644
0000000000000000                    ;   fp[1]: absent
```

#### On-disk Zstd framing (`\0ORDWC\x01`)

Canonical `pqvcs/wcstate/v1` payloads always begin with the ASCII domain tag `"pqvcs/wcstate/v1\0"` (first byte `0x70`). An on-disk `.ord/wc-state` file therefore uses its leading byte as an unambiguous discriminator between raw canonical bytes and a self-describing Zstd-compressed envelope (implemented in `crates/pqvcs-cli-core/src/wc/state/framing.rs`):

- **Raw canonical file** (first byte is **not** `0x00`, or the file is empty): the file holds the canonical `pqvcs/wcstate/v1` encoding verbatim.
- **Zstd-framed file** (first byte **is** `0x00`): the file begins with a fixed **12-byte header** (`WC_STATE_HEADER_LEN = 12`) followed immediately by the compressed payload:

```text
Offset  Size  Field             Value / encoding
------  ----  ----------------  ------------------------------------------------
0       7     magic             `\0ORDWC\x01` (hex `00 4f 52 44 57 43 01`, `WC_STATE_MAGIC`)
7       1     codec             u8 codec identifier (`1` = `WC_STATE_COMP_ZSTD`, Zstandard RFC 8878)
8       4     uncompressed_len  u32 big-endian canonical byte length
12      var   payload           non-empty Zstandard-compressed canonical bytes
```

**Writer rules:** by default, a writer attempts Zstandard compression (codec `1`, fast level 1) and writes the 12-byte `\0ORDWC\x01` header plus compressed payload only when compression strictly reduces total on-disk byte size (`12 + compressed.len() < canonical.len()`, i.e. `framed_len < canonical.len()`). A writer stores the raw canonical bytes verbatim when:

1. `ORD_WC_STATE_COMPRESSION=0` is set in the environment (mirroring `ORD_LOOSE_COMPRESSION=0`);
2. `canonical.len() <= 12` or `canonical.len() > u32::MAX`; or
3. compression does not strictly reduce total size (`framed_len >= canonical.len()`), such as tiny snapshots like the `empty` vector case.

**Reader rules and bounds:**

1. If the first byte is not `0x00`, treat the file bytes as raw canonical `pqvcs/wcstate/v1` bytes directly.
2. If the first byte is `0x00`, the reader MUST validate all of the following and reject the file as corrupt local metadata on any violation (or return an I/O error on out-of-memory):
   - the file is at least 12 bytes long (`WC_STATE_HEADER_LEN = 12`);
   - bytes `0..7` equal `\0ORDWC\x01` (`00 4f 52 44 57 43 01`, `WC_STATE_MAGIC`);
   - byte `7` equals `1` (`WC_STATE_COMP_ZSTD`);
   - `1 <= uncompressed_len <= MAX_WC_STATE_LEN`, where `MAX_WC_STATE_LEN = 268_435_456` bytes (`256 << 20`, 256 MiB, matching `MAX_OBJECT_LEN`);
   - the compressed payload (bytes `12..`) is non-empty, decompresses cleanly as a single Zstandard frame with no trailing bytes, and produces exactly `uncompressed_len` bytes;
   - the decompressed bytes then decode as canonical `pqvcs/wcstate/v1`.

**Sibling `.ord/wc-state.journal` bindings:** when an append-only `.ord/wc-state.journal` accompanies `.ord/wc-state`, both full (`WcState::load_from_optional`, `crates/pqvcs-cli-core/src/wc/state.rs`) and scoped (`WcState::load_scoped_from_optional`, `crates/pqvcs-cli-core/src/wc/state/scoped.rs`) readers unwrap any `\0ORDWC\x01` frame before decoding canonical `pqvcs/wcstate/v1`, while computing the journal header binding fields `base_len` and `base_crc32c` over the **on-disk bytes** of `.ord/wc-state` (the compressed envelope when framed, or raw canonical bytes when unframed), matching `save_base_to` and `resolve_base_crc32c` (`crates/pqvcs-cli-core/src/wc/state/journal.rs`). Journal compaction (`JournalMeta::should_compact`) uses `base_uncompressed_len.max(base_len)` as its size-ratio basis so on-disk compression does not trigger premature compaction.

An independent verifier never needs this file.

### Local label and trust store (`key-trust`, draft)

Local signer labels, trust decisions, and revocations are stored in a line-based UTF-8 text file implemented in `crates/pqvcs-cli-runtime/src/trust.rs`. This is a draft, non-frozen early-preview format; it is never exchanged, hashed, or signed, and an independent verifier never needs it.

Two store paths are read and merged:

- **User-global**: `<device_key_dir>/key-trust`, beside the device key files (`KeyStore::device_default()`, honoring `PQVCS_KEY_DIR`). On Unix, writes create the parent directory with mode `0700` and the file with mode `0600`.
- **Repo-local**: `<repo_dir>/key-trust` (for example `.ord/key-trust`), inside the repository metadata directory.

Size limits and framing:

- Maximum file size: `1,048,576` bytes (1 MiB, `MAX_TRUST_STORE_LEN`). Larger files are refused unread.
- Maximum label length: `256` UTF-8 bytes (`MAX_LABEL_LEN`, non-empty: 1 to 256 decoded bytes).
- Maximum revocation reason length: `256` UTF-8 bytes (`MAX_REASON_LEN`, non-empty: 1 to 256 decoded bytes).
- First line (required): exact header `format = 1`. Empty files or any other header line are rejected.
- Subsequent lines: empty lines are ignored on read. Each non-empty entry line has two, three, or four single-space-delimited fields:

```text
<Key_ID hex> <trust> [<label hex> | -] [<reason hex>]
```

- `<Key_ID hex>`: 96 ASCII hex digits (lowercase when written; case-insensitive on read). Duplicate `Key_ID` entries in the same file are rejected.
- `<trust>`: one of `trusted`, `untrusted`, `unset`, or `revoked`.
- `<label hex>` / `-`: optional hex-encoded UTF-8 label (1 to 256 decoded bytes). When `<trust>` is `revoked` and a fourth `<reason hex>` field is present without a label, column 3 MUST be the literal `-` placeholder. Using `-` in column 3 when `<trust>` is not `revoked`, or when `<trust>` is `revoked` without a fourth `<reason hex>` field, is rejected.
- `<reason hex>`: optional fourth field, hex-encoded UTF-8 revocation reason (1 to 256 decoded bytes). Allowed **only** when `<trust>` is `revoked`; rejected when `<trust>` is `trusted`, `untrusted`, or `unset`. Lines with more than four space-delimited fields are rejected.

The four valid `revoked` column forms are:

- `<Key_ID hex> revoked` — revoked, no label, no reason
- `<Key_ID hex> revoked <label hex>` — revoked with label, no reason
- `<Key_ID hex> revoked - <reason hex>` — revoked without label, with reason
- `<Key_ID hex> revoked <label hex> <reason hex>` — revoked with both label and reason

Writers serialize entries in deterministic sorted `Key_ID` order, omit entries that have neither a label, a trust flag, nor a revocation (`is_empty()`), and replace the file atomically (sibling temporary file, `sync_all`, rename, and parent directory flush).

Precedence (`TrustStore::merge`): when both files are loaded, repo-local entries override user-global entries for the same `Key_ID` per the following rules:

- `label`: a repo-local `label` overrides the user-global `label`; if omitted in repo-local, the user-global `label` is inherited.
- `revoked`, `trusted`, and `revocation_reason` (evaluated in order):
  1. If the repo-local entry is `revoked`, the merged entry is `revoked = true`, `trusted = false`, and uses the repo-local `revocation_reason` if present or falls back to the user-global `revocation_reason`.
  2. Otherwise, if the repo-local entry sets an explicit trust flag (`trusted` or `untrusted`), it overrides both the user-global trust state **and** any user-global revocation (`revoked = false`, `revocation_reason = None`): repo-local `trusted` explicitly trusts the key for that repository, and repo-local `untrusted` explicitly marks it untrusted without revocation.
  3. Otherwise (the repo-local entry is `unset`, such as a label-only override), it inherits the user-global `trusted`, `revoked`, and `revocation_reason` verbatim (so global revocation and its reason are preserved; if absent in both scopes, the key defaults to untrusted and not revoked).
- Whenever the resolved entry has `revoked = true`, `trusted` is always `false`. Both `revoked` keys and keys explicitly marked `untrusted` in the winning scope are treated as excluded signers (`is_excluded_signer`).

#### Worked example: `key-trust`

Golden vector `crates/pqvcs-cli-runtime/vectors/key-trust.txt` showing `trusted`, `untrusted`, `unset`, and all four `revoked` column forms in canonical sorted `Key_ID` order:

```text
format = 1
111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 trusted 616c6963652d6c6170746f70
222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222 untrusted
333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333 unset 65787465726e616c2d7265766965776572
444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 revoked
555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555 revoked 6f6c642d63692d626f74
666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666666 revoked - 636f6d70726f6d69736564206b6579
777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777 revoked 626f622d6f6c64 6c6f7374206c6170746f70
```

### Team signer manifest (`format = 1`, draft)

Teams exchange signer identities, active/revoked status, and optional `pqvcs/publickey/v1` public keys using a deterministic plain-text manifest implemented by `TrustManifest` in `crates/pqvcs-cli-runtime/src/trust_manifest.rs` (and exposed through `ord key export-manifest` and `ord key import` in `crates/pqvcs-cli-inspect/src/commands/key/manifest.rs`). This is a draft, non-frozen early-preview format; it is not hashed or signed by M2 itself.

File handling, size limits, and secret-key guard:

- Must be a valid UTF-8 regular file; symlinks are rejected unread (`TrustManifest::load`).
- Maximum manifest file size: `4,194,304` bytes (4 MiB, `MAX_MANIFEST_LEN`). Larger files are refused unread.
- Maximum public key size: `16,384` bytes (16 KiB, `MAX_MANIFEST_PUBLIC_KEY_LEN`), enforced both on external `public_key_path` files and on decoded inline `public_key` payloads (at most `32,768` hex characters).
- **Secret-key marker rejection:** any manifest whose UTF-8 text contains `pqvcs-secret-key-v1:` or `pqvcs/secretkey` anywhere (including inside `#` comments) MUST be rejected.

Framing, comments, and sections:

- Line-oriented UTF-8 text. Leading and trailing whitespace on each line is trimmed before inspection.
- Blank lines and `#`-prefixed comment lines are ignored.
- The first non-blank, non-comment line MUST be the exact header `format = 1`. Empty or comment-only files and any other header are rejected.
- After the header, zero or more `[signer]` sections follow. Any `key = value` line appearing before the first `[signer]` header is rejected.
- Inside a `[signer]` section, each non-blank, non-comment line has the form `key = value` (split on the first `=`, with both key and value trimmed). Unknown field names, duplicate fields within a section, and duplicate `key_id` values across sections are rejected.

`[signer]` fields:

| Field | Required? | Encoding and validation |
| --- | --- | --- |
| `key_id` | Yes | 96 ASCII hex digits (lowercase when rendered; case-insensitive on read). Must be unique across the manifest. |
| `label` | Yes | Non-empty UTF-8 string of 1 to `256` bytes (`MAX_LABEL_LEN`). |
| `status` | No (default `active`) | `active` or `revoked`. Any other value is rejected. |
| `reason` | No (`revoked` only) | Non-empty UTF-8 revocation reason of 1 to `256` bytes (`MAX_REASON_LEN`). Rejected whenever `status` is `active` (explicit or defaulted). |
| `public_key` | No (mutually exclusive with `public_key_path`) | Non-empty hex-encoded canonical `pqvcs/publickey/v1` bytes (up to `16,384` decoded bytes / `32,768` hex characters). |
| `public_key_path` | No (mutually exclusive with `public_key`) | Non-empty, NUL-free relative path to a `pqvcs/publickey/v1` file resolved relative to the manifest's parent directory. |

Path traversal, symlink, and `Key_ID` verification rules:

- `public_key` and `public_key_path` are mutually exclusive; specifying both or repeating either in the same `[signer]` section is rejected.
- `public_key_path` MUST be relative and MUST NOT contain `..` parent-directory components, root/prefix components, or NUL bytes. When resolving `public_key_path` on disk (`TrustManifest::resolve_public_key`), every path component and the target file MUST NOT be a symlink, and the target MUST be a regular file of at most `16,384` bytes (`MAX_MANIFEST_PUBLIC_KEY_LEN`).
- Whenever a public key is attached (inline or via `public_key_path`), resolving it decodes the bytes as canonical `pqvcs/publickey/v1` (`PublicKeyFile::decode`) and verifies that the decoded key's `Key_ID` equals the section's `key_id`. Invalid encodings or `Key_ID` mismatches are rejected.

Deterministic rendering and control-character sanitization:

- `TrustManifest::render` emits `format = 1\n`, followed for each entry in ascending `Key_ID` order by a blank line, `[signer]\n`, `key_id = <lowercase hex>\n`, `label = <sanitized>\n`, `status = <active|revoked>\n`, optional `reason = <sanitized>\n` (only when `status` is `revoked`), and optional `public_key = <lowercase hex>\n` or `public_key_path = <rel>\n`.
- Both `label` and `reason` pass through `sanitize_manifest_line` on render: strings whose bytes are all `>= 0x20` and `!= 0x7f` are emitted verbatim, while strings containing ASCII control characters (such as `\n`, `\r`, `\x1b`, or `\x7f`) are escaped via `display::escape` so control characters cannot inject synthetic `[signer]` sections or fields.

#### Worked example: team signer manifest

Golden vector `crates/pqvcs-cli-runtime/vectors/team-manifest.manifest` (with inline `public_key` abbreviated below to its canonical `pqvcs/publickey/v1` prefix `{composite-rfc-bound}`; the full 5,488-hex-character `public_key` lives in the fixture file alongside `crates/pqvcs-cli-runtime/vectors/keys/strict-signer.pub`):

```text
format = 1

[signer]
key_id = 102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6
label = alice-laptop
status = active
public_key = {composite-rfc-bound}

[signer]
key_id = 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394
label = carol-release
status = active
public_key_path = keys/strict-signer.pub

[signer]
key_id = cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
label = bob-old
status = revoked
reason = lost laptop
```

### Encrypted device key backup (`pqvcs/key-backup/v1`)

Passphrase-encrypted offline backups of a device signing key are written by `ord key backup` and restored by `ord key restore` (`crates/pqvcs-keystore/src/file/backup.rs`). A backup file is a self-contained, authenticated UTF-8 text envelope wrapping a canonical `Secret_Key_Text` (`pqvcs-secret-key-v1:<lowercase hex of pqvcs/secretkey/v1>`, [docs/onramp/format.md](../onramp/format.md)). It is not a binary M1/M2 canonical record and is never stored in `.ord/objects/`, hashed, or signed.

**File bounds and atomic storage:**

- **Maximum file size (`MAX_BACKUP_FILE_LEN`):** `4,096` bytes. Larger inputs or non-UTF-8 inputs MUST be rejected unread before parsing or key derivation.
- **Passphrase:** MUST be non-empty (`passphrase.len() >= 1`).
- **Permissions and atomic writes:** writers stage the complete UTF-8 envelope in a sibling temporary file created with mode `0600` on Unix, flush with `sync_all`, atomically rename it to the destination path, and flush the parent directory.
- **Memory hygiene:** writers and readers hold plaintext key material and derived symmetric keys inside `zeroize::Zeroizing` buffers and never log passphrases or plaintext keys.

**Envelope framing and strict parser rules:**

- Line-oriented UTF-8 text. Each line is trimmed of leading and trailing whitespace; blank lines and `#`-prefixed comment lines are ignored.
- Every other line MUST have the form `key = value` (split on the first `=`, with both `key` and `value` trimmed). Lines without `=` are rejected.
- **Closed 7-key vocabulary:** ONLY the seven fields in the table below are permitted. Any unknown header key or duplicate header key MUST be rejected before running PBKDF2-HMAC-SHA256.
- **Canonical lowercase hex:** `salt_hex`, `nonce_hex`, and `ciphertext_hex` MUST consist solely of even-length lowercase ASCII hexadecimal digits (`0`–`9`, `a`–`f`). Uppercase ASCII hex (`A`–`F`), odd lengths, or any non-hex character MUST be rejected before hex decoding and before running PBKDF2-HMAC-SHA256.
- **Fail-fast validation:** decoders MUST validate all seven fields, bounds, and lowercase hex rules before invoking PBKDF2-HMAC-SHA256 so malformed inputs fail immediately without wasting CPU or touching the device key directory.
- **Canonical writer order:** writers emit the seven lines in exact table order (`schema`, `kdf`, `iterations`, `aead`, `salt_hex`, `nonce_hex`, `ciphertext_hex`), each terminated by `\n`, using `DEFAULT_KDF_ITERATIONS` (`600,000`).

| # | Field | Value / encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | `schema` | literal `pqvcs/key-backup/v1` (`KEY_BACKUP_SCHEMA`) | exact match |
| 2 | `kdf` | literal `pbkdf2-hmac-sha256` (`BACKUP_KDF_ID`) | exact match |
| 3 | `iterations` | base-10 unsigned 32-bit integer (`u32`, ASCII digits only) | `100,000` (`MIN_KDF_ITERATIONS`) `<= iterations <=` `5,000,000` (`MAX_KDF_ITERATIONS`); writer default `600,000` (`DEFAULT_KDF_ITERATIONS`) |
| 4 | `aead` | literal `aes-256-gcm` (`BACKUP_AEAD_ID`) | exact match |
| 5 | `salt_hex` | 64 lowercase ASCII hex digits (`32` bytes, `SALT_LEN`) | strictly lowercase hex; decodes to exactly `32` bytes |
| 6 | `nonce_hex` | 24 lowercase ASCII hex digits (`12` bytes, `NONCE_LEN`) | strictly lowercase hex; decodes to exactly `12` bytes |
| 7 | `ciphertext_hex` | lowercase ASCII hex of `AES-256-GCM` ciphertext with 16-byte tag appended | strictly lowercase hex; decoded length `17..=4,160` bytes (`> 16`-byte GCM tag and `<= MAX_KEY_FILE_LEN + 64`) |

**Key derivation, 99-byte binary AAD, and authenticated decryption:**

1. Derive a 32-byte AES-256 key (`DERIVED_KEY_LEN = 32`) via `PBKDF2-HMAC-SHA256(passphrase, salt, iterations, dkLen = 32)`.
2. Construct the exact **99-byte binary AAD** (`build_aad` in `crates/pqvcs-keystore/src/file/backup.rs`) by concatenating the following six parts in order with no padding (note that `iterations` is followed immediately by `aead` with **no** `0x00` separator between them):

| Offset | Size | Field | Bytes |
| --- | --- | --- | --- |
| `0` | `20` | `schema` + NUL | `"pqvcs/key-backup/v1"` (`70717663732f6b65792d6261636b75702f7631`) then `0x00` |
| `20` | `19` | `kdf` + NUL | `"pbkdf2-hmac-sha256"` (`70626b6466322d686d61632d736861323536`) then `0x00` |
| `39` | `4` | `iterations` | 4-byte big-endian unsigned integer (`u32::to_be_bytes`) |
| `43` | `12` | `aead` + NUL | `"aes-256-gcm"` (`6165732d3235362d67636d`) then `0x00` |
| `55` | `32` | `salt` | raw 32-byte salt decoded from `salt_hex` |
| `87` | `12` | `nonce` | raw 12-byte nonce decoded from `nonce_hex` |

3. Decrypt and authenticate `ciphertext_hex` using `AES-256-GCM(key = derived_key, nonce = nonce, aad = aad)`. Any authentication failure MUST reject the backup (`BackupDecrypt`) without modifying the key store directory.
4. Parse the decrypted UTF-8 plaintext as canonical `Secret_Key_Text` (`pqvcs-secret-key-v1:<hex>` -> `pqvcs/secretkey/v1`), verify its algorithm and `Key_ID` integrity, and only then atomically install it into the device key directory (archiving any existing valid or damaged key file without overwriting).

#### Worked examples: `pqvcs/key-backup/v1`

Golden vector `crates/pqvcs-kernel/vectors/keys/key-backup.txt` covers both `Profile::Default` (`default-rfc-composite`, `iterations = 100,000`) and `Profile::Strict` (`strict-mldsa87`, `iterations = 600,000`), plus negative vectors for unknown header keys, duplicate keys, uppercase hex, out-of-range iterations, and tampered AAD or ciphertext.

Case `default-rfc-composite`: 99-byte binary AAD for `iterations = 100,000` (`0x000186a0`):

```hex keys/key-backup.txt default-rfc-composite aad
70717663732f6b65792d6261636b75702f763100  ; "pqvcs/key-backup/v1" + 0x00 (20 bytes)
70626b6466322d686d61632d73686132353600    ; "pbkdf2-hmac-sha256" + 0x00 (19 bytes)
000186a0                                  ; iterations = 100,000 (u32 BE, 4 bytes)
6165732d3235362d67636d00                  ; "aes-256-gcm" + 0x00 (12 bytes)
{salt}                                    ; 32-byte salt
{nonce}                                   ; 12-byte nonce
```

Case `strict-mldsa87`: 99-byte binary AAD for `iterations = 600,000` (`0x000927c0`, CLI default):

```hex keys/key-backup.txt strict-mldsa87 aad
70717663732f6b65792d6261636b75702f763100  ; "pqvcs/key-backup/v1" + 0x00 (20 bytes)
70626b6466322d686d61632d73686132353600    ; "pbkdf2-hmac-sha256" + 0x00 (19 bytes)
000927c0                                  ; iterations = 600,000 (u32 BE, 4 bytes)
6165732d3235362d67636d00                  ; "aes-256-gcm" + 0x00 (12 bytes)
{salt}                                    ; 32-byte salt
{nonce}                                   ; 12-byte nonce
```

### Packfiles and indexes (`.ord/objects/packs/`, DRAFT)

> **Status: DRAFT (not frozen until M8).** This packfile, index, and delta wire format is a draft early-preview storage layout matching `crates/pqvcs-kernel-store/src/pack.rs`, `pack/writer.rs`, and `pack/delta.rs`, with golden vectors in `crates/pqvcs-kernel/vectors/pack/`. It is not a transfer format and may change before 1.0.

After `ord gc` compacts reachable loose objects and unlinks their superseded loose files ([02-objects.md, 2.8](../format-spec/02-objects.md#28-object-store-layout-informative)), an independent verifier MUST read published packs under `.ord/objects/packs/` in addition to any remaining loose objects under `.ord/objects/<alg>/` (which may be stored raw or wrapped in `\0ORDLO\x01` compression framing as specified in [02-objects.md, 2.8](../format-spec/02-objects.md#28-object-store-layout-informative)). Every object read from a loose file or packfile MUST still be re-hashed from its decoded canonical bytes against its `Object_ID`.

#### Discovery, naming, and two-phase atomic publication

Published packs live under `.ord/objects/packs/` as sibling pairs:

- `pack-<32-hex>.pack` — 16-byte header, sequential object entries, and 4-byte file CRC32C trailer.
- `pack-<32-hex>.idx` — 16-byte header, sorted fixed-width object index, and 4-byte file CRC32C trailer.

`<32-hex>` is the lowercase hexadecimal encoding of the first 16 bytes (128 bits) of `H(entire .pack file including its 4-byte file CRC32C trailer)`, where `H` is the pack's hash algorithm (`SHA-384` or `SHA-512`).

**Discovery:** readers discover published packs solely by listing regular `*.idx` files in `.ord/objects/packs/` in deterministic sorted filename order and opening each sibling `<stem>.pack` file. Temporary files (`.tmp*`) and orphaned `.pack` files that have no sibling `.idx` MUST be ignored by readers.

**Two-phase atomic publication:**

1. Stream the complete `.pack` file (header, unique entries in writer or caller locality order, and file CRC32C trailer) to a temporary file in `.ord/objects/packs/`, call `sync_data`, rename to `pack-<32-hex>.pack`, and `sync_dir`.
2. Build the `.idx` file with records sorted strictly ascending by unsigned `digest` bytes, write it to a `.tmp*` staging file in `.ord/objects/packs/`, `sync_data`, rename to `pack-<32-hex>.idx`, and `sync_dir`.

A crash before step 2 completes leaves an orphaned `.pack` file ignored by readers while loose objects and all previously published packs remain intact.

#### Packfile layout (`.pack`)

All multi-byte integers in `.pack` and `.idx` are **big-endian** unsigned integers (except the little-endian COPY offset/length operand bytes inside the LEB128 delta stream). All CRCs are Castagnoli **CRC32C** stored as 4-byte big-endian `u32`.

**16-byte `.pack` header:**

| Bytes | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| `0..8` | magic | `ORDPACK\x01` (`4f52445041434b01`, v1), `ORDPACK\x02` (`4f52445041434b02`, v2), or `ORDPACK\x03` (`4f52445041434b03`, v3) | exact match to v1, v2, or v3 |
| `8` | `alg` | `u8`: `1` = SHA-384, `2` = SHA-512 | must be `1` or `2` and match the sibling `.idx` and requested `Object_ID` |
| `9..12` | reserved | 3 bytes (`000000` written by writers) | reserved |
| `12..16` | `object_count` | `u32` big-endian | number of sequential entries in the pack |

**Sequential entry frames (starting at byte offset 16):**

Each entry consists of a 9-byte header, a `stored_len`-byte payload, and a 4-byte per-entry CRC32C trailer:

| Bytes | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| `0` | `comp` | `u8` compression/delta mode (`0..=5`) | must be `0..=5`; `2` and `3` are rejected in `ORDPACK\x01`; `4` and `5` are valid only in `ORDPACK\x03` (rejected in `ORDPACK\x01` and `ORDPACK\x02`); `0..=3` remain valid in `ORDPACK\x03` |
| `1..5` | `uncompressed_len` | `u32` big-endian | `<= MAX_OBJECT_LEN` (`256 MiB` = `268,435,456`); for indexed entries, must match `.idx` `uncompressed_len` |
| `5..9` | `stored_len` | `u32` big-endian | `<= MAX_OBJECT_LEN` (`256 MiB`); for indexed entries, must match `.idx` `stored_len` |
| `9..9+stored_len` | `payload` | mode-specific bytes (table below) | decoded per `comp` |
| `9+stored_len..13+stored_len` | `entry_crc` | `u32` big-endian CRC32C | must equal `CRC32C(entry_header \|\| payload)` |

**Compression and delta modes (`comp`):**

| Mode | Name | Allowed in | Payload layout and validation |
| --- | --- | --- | --- |
| `0` | `COMP_RAW` | v1, v2, v3 | Raw canonical object bytes. `stored_len` MUST equal `uncompressed_len`. |
| `1` | `COMP_LZ4` | v1, v2, v3 | Raw LZ4 block (`lz4_flex::block`, no prepended size prefix). Decompressing with expected size `uncompressed_len` MUST succeed and yield exactly `uncompressed_len` bytes. |
| `2` | `COMP_OFS_DELTA_RAW` | v2, v3 | `base_rel_offset` (`u64` BE, 8 bytes) followed by a raw LEB128 delta stream (`stored_len - 8` bytes). |
| `3` | `COMP_OFS_DELTA_LZ4` | v2, v3 | `base_rel_offset` (`u64` BE, 8 bytes), `raw_delta_len` (`u32` BE, 4 bytes, `<= MAX_OBJECT_LEN`), followed by a raw LZ4 block (`stored_len - 12` bytes) that decompresses to exactly `raw_delta_len` bytes of LEB128 delta stream. |
| `4` | `COMP_ZSTD` | v3 only | Single non-empty standard Zstandard frame (`stored_len` bytes, no dictionary; writers compress at level 3 without an embedded content checksum). Decompressing into an exact-size buffer bounded by `MAX_OBJECT_LEN` (`256 MiB`) MUST succeed and yield exactly `uncompressed_len` bytes. |
| `5` | `COMP_OFS_DELTA_ZSTD` | v3 only | `base_rel_offset` (`u64` BE, 8 bytes), `raw_delta_len` (`u32` BE, 4 bytes, `<= MAX_OBJECT_LEN` = `256 MiB`), followed by a single non-empty standard Zstandard frame (`stored_len - 12` bytes, no dictionary) that decompresses into an exact-size buffer and yields exactly `raw_delta_len` bytes of LEB128 delta stream. |

**File-level `.pack` trailer:** the last 4 bytes of the `.pack` file are the big-endian CRC32C over every preceding byte of the `.pack` file (the 16-byte header plus all entry frames including their 4-byte per-entry CRC32C trailers). Random-access readers verify each entry's per-entry CRC32C and final `Object_ID` hash; full-file verifiers also check this file-level trailer.

**Intra-pack offset-delta chain rules (v2 and v3):**

- For any delta entry at file offset `offset`, `base_rel_offset` MUST be `> 0`, `offset - base_rel_offset` MUST not underflow, and `base_offset = offset - base_rel_offset` MUST be `>= 16` (`HEADER_LEN`).
- **Chain depth bound (`MAX_DELTA_CHAIN_DEPTH`):** `32` delta hops maximum. Following a chain of up to 32 delta entries to a full (`COMP_RAW`, `COMP_LZ4`, or `COMP_ZSTD`) base entry is valid; encountering a 33rd delta hop MUST be rejected.
- Applying each delta in reverse walk order (base to target) MUST produce `reconstructed.len() == entry.uncompressed_len` at every step, and the final reconstructed bytes MUST hash to the requested `Object_ID`.

#### Sorted index layout (`.idx`)

| Bytes | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| `0..8` | magic | `ORDPIDX\x01` (`4f52445049445801`) | exact match |
| `8` | `alg` | `u8`: `1` = SHA-384, `2` = SHA-512 | must be `1` or `2` |
| `9` | `digest_len` | `u8`: `48` (SHA-384) or `64` (SHA-512) | must equal the digest length of `alg` |
| `10..12` | reserved | 2 bytes (`0000` written by writers) | reserved |
| `12..16` | `object_count` | `u32` big-endian | number of index records |
| `16..16+N*(D+16)` | `records` | `object_count` fixed-width records sorted strictly ascending by unsigned `digest` bytes | each record: `digest` (`D` bytes), `offset` (`u64` BE), `stored_len` (`u32` BE), `uncompressed_len` (`u32` BE); record width is 64 bytes for SHA-384 and 80 bytes for SHA-512 |
| last 4 bytes | `idx_crc` | `u32` big-endian CRC32C | must equal `CRC32C(header \|\| records)` |

**Index size bounds:** readers MUST reject any `.idx` file larger than `MAX_IDX_LEN` (`256 MiB` = `268,435,456` bytes), smaller than `20` bytes (`16 + 4`), or whose exact file length differs from `16 + object_count * (digest_len + 16) + 4`.

#### Custom LEB128 byte-delta wire format

A delta stream transforms a `base` byte slice into a `target` byte slice:

1. `base_len`: unsigned LEB128 `u64` varint (7 payload bits per byte, least-significant group first, bit `0x80` set on all bytes except the last). MUST equal `base.len()`. Truncation or `u64` overflow (`shift >= 64` or shifted bits lost) MUST be rejected.
2. `target_len`: unsigned LEB128 `u64` varint. MUST be `<= max_output_len` (`MAX_OBJECT_LEN` = 256 MiB for pack entries).
3. Zero or more instructions until exact end of stream:
   - **COPY (`cmd & 0x80 != 0`):**
     - Bits `0..=3` (`0x01`, `0x02`, `0x04`, `0x08`) select which of the 4 little-endian bytes of `copy_offset: u32` follow in order (`b0`, `b1`, `b2`, `b3`); omitted bytes are `0`.
     - Bits `4..=6` (`0x10`, `0x20`, `0x40`) select which of the 3 little-endian bytes of `copy_len: u32` follow in order (`l0`, `l1`, `l2`); omitted bytes are `0`.
     - If the decoded `copy_len == 0`, the effective copy length is **`0x10000` (65,536 bytes)**.
     - `copy_offset + effective_len` MUST not overflow and MUST be `<= base.len()`; appending it MUST not cause output length to exceed `target_len`.
   - **INSERT (`1..=127`, i.e., `cmd & 0x80 == 0 && cmd != 0`):**
     - `cmd` literal bytes follow immediately and are appended to output. Truncated literal bytes or output exceeding `target_len` MUST be rejected.
   - **Reserved opcode `0x00`:** MUST be rejected (`InvalidOpcode`).
4. At EOF, total emitted output length MUST equal `target_len` (otherwise `OutputLengthMismatch`).

#### Worked examples: `.pack`, `.idx`, and LEB128 delta

Vector `pack/pack-v1.txt`, case `v1-sha384-raw-and-lz4`: complete `ORDPACK\x01` file with one `COMP_LZ4` blob (48 `'A'` bytes) and one `COMP_RAW` blob (`"hi"`), plus its sorted `ORDPIDX\x01` index:

```hex pack/pack-v1.txt v1-sha384-raw-and-lz4 pack
4f52445041434b01                  ; magic "ORDPACK\x01"
01 000000                         ; alg 1 (SHA-384), 3 reserved zero bytes
00000002                          ; object_count = 2
01 00000042 0000001f              ; entry 0 (offset 0x10): COMP_LZ4 (1), uncompressed=66, stored=31
ff0470717663732f626c6f622f763100000000304101001660414141414141 ; raw LZ4 block
f6cdaa46                          ; entry 0 CRC32C
00 00000014 00000014              ; entry 1 (offset 0x3c): COMP_RAW (0), uncompressed=20, stored=20
{obj_bytes[1]}                    ; raw canonical Blob("hi")
97ed05d1                          ; entry 1 CRC32C
2759bf07                          ; file-level CRC32C trailer
```

```hex pack/pack-v1.txt v1-sha384-raw-and-lz4 idx
4f52445049445801                  ; magic "ORDPIDX\x01"
01 30 0000                        ; alg 1 (SHA-384), digest_len 48 (0x30), 2 reserved zero bytes
00000002                          ; object_count = 2
{obj_digest[0]}                   ; record 0: 48-byte SHA-384 digest (lowest)
0000000000000010 0000001f 00000042 ; offset=0x10, stored_len=31, uncompressed_len=66
{obj_digest[1]}                   ; record 1: 48-byte SHA-384 digest
000000000000003c 00000014 00000014 ; offset=0x3c, stored_len=20, uncompressed_len=20
224c7d49                          ; index CRC32C trailer
```

Vector `pack/pack-v2.txt`, case `v2-sha384-delta-raw`: complete `ORDPACK\x02` file with a `COMP_RAW` base at offset `0x10` and a `COMP_OFS_DELTA_RAW` (`2`) entry at offset `0x85` referencing the base via `base_rel_offset = 0x75`:

```hex pack/pack-v2.txt v2-sha384-delta-raw pack
4f52445041434b02                  ; magic "ORDPACK\x02"
01 000000                         ; alg 1 (SHA-384), 3 reserved zero bytes
00000002                          ; object_count = 2
00 00000068 00000068              ; entry 0 (offset 0x10): COMP_RAW (0), uncompressed=104, stored=104
{obj_bytes[0]}                    ; base canonical Blob
8f15f0cf                          ; entry 0 CRC32C
02 00000068 0000000e              ; entry 1 (offset 0x85): COMP_OFS_DELTA_RAW (2), uncompressed=104, stored=14
0000000000000075                  ; base_rel_offset = 0x75 (0x85 - 0x75 = 0x10)
68 68 90 67 01 61                 ; LEB128 delta: base=104, target=104, COPY(0, 103), INSERT("a")
ccf0b4c4                          ; entry 1 CRC32C
eb83ce35                          ; file-level CRC32C trailer
```

Vector `pack/pack-v2.txt`, case `v2-sha384-delta-lz4`: the `COMP_OFS_DELTA_LZ4` (`3`) entry frame showing `base_rel_offset`, `raw_delta_len` (`0x4c` = 76 bytes), and the LZ4-compressed delta block:

```hex pack/pack-v2.txt v2-sha384-delta-lz4 pack contains
03 000000c9 00000024              ; COMP_OFS_DELTA_LZ4 (3), uncompressed=201, stored=36
0000000000000089                  ; base_rel_offset = 0x89 (0x99 - 0x89 = 0x10)
0000004c                          ; raw_delta_len = 76 bytes
df8901c901901101b7911277405a010026605a5a5a5a5a5a ; raw LZ4 block (24 bytes)
77368dcd                          ; entry CRC32C
```

Vector `pack/pack-v3.txt`, case `v3-sha384-raw-and-zstd`: complete `ORDPACK\x03` file with one `COMP_ZSTD` (`4`) blob (48 `'A'` bytes) and one `COMP_RAW` (`0`) blob (`"hi"`):

```hex pack/pack-v3.txt v3-sha384-raw-and-zstd pack
4f52445041434b03                  ; magic "ORDPACK\x03"
01 000000                         ; alg 1 (SHA-384), 3 reserved zero bytes
00000002                          ; object_count = 2
04 00000042 00000022              ; entry 0 (offset 0x10): COMP_ZSTD (4), uncompressed=66, stored=34
28b52ffd2042cd00009870717663732f626c6f622f76310000000030410100894018 ; Zstd frame (34 bytes)
082a6337                          ; entry 0 CRC32C
00 00000014 00000014              ; entry 1 (offset 0x3f): COMP_RAW (0), uncompressed=20, stored=20
{obj_bytes[1]}                    ; raw canonical Blob("hi")
97ed05d1                          ; entry 1 CRC32C
44d52844                          ; file-level CRC32C trailer
```

Vector `pack/pack-v3.txt`, case `v3-sha384-delta-zstd`: the `COMP_OFS_DELTA_ZSTD` (`5`) entry frame showing `base_rel_offset`, `raw_delta_len` (`0x4c` = 76 bytes), and the Zstandard-compressed delta frame:

```hex pack/pack-v3.txt v3-sha384-delta-zstd pack contains
05 000000c9 00000028              ; COMP_OFS_DELTA_ZSTD (5), uncompressed=201, stored=40
0000000000000094                  ; base_rel_offset = 0x94 (0xa4 - 0x94 = 0x10)
0000004c                          ; raw_delta_len = 76 bytes
28b52ffd204c9d0000688901c901901101b7911277405a010094c017 ; Zstd frame (28 bytes)
8accc15e                          ; entry CRC32C
```

Vector `pack/delta.txt`: standalone LEB128 delta streams illustrating COPY/INSERT, `copy_len == 0` meaning `0x10000` (65,536 bytes), and the rejected reserved opcode `0x00`:

```hex pack/delta.txt copy-and-insert delta
24        ; base_len = 36 (LEB128)
16        ; target_len = 22 (LEB128)
90 10     ; COPY cmd 0x80|0x10: offset=0, copy_len=16
03 58595a ; INSERT 3 bytes ("XYZ")
91 16 03  ; COPY cmd 0x80|0x01|0x10: offset=22, copy_len=3
```

```hex pack/delta.txt copy-zero-len-64k delta
808004    ; base_len = 65536 (0x10000, LEB128)
808004    ; target_len = 65536 (0x10000, LEB128)
80        ; COPY cmd 0x80: offset=0, copy_len=0 -> 0x10000 (65,536 bytes)
```

```hex pack/delta.txt invalid-opcode-zero delta
04        ; base_len = 4
04        ; target_len = 4
00        ; reserved opcode 0x00 -> MUST be rejected (InvalidOpcode)
```

### Checking a repository (informative)

`ord verify` (Requirement 16) checks, offline: each signer's Operations with the M1 local-operation chain check ([06-verifier.md, 6.9](../format-spec/06-verifier.md#69-local-operation-chains)), using `.ord/signers/` for device keys and the named Delegation's agent key for agent keys; that each signer file's name is its Key_ID and each Delegation verifies under a device key there; that each agent-signed Operation names its Delegation's Entry_ID and Run_ID, is signed by that Delegation's agent key, has a client time inside the Delegation's window, and that the Delegation lasts at most 7 days; that each Operation's first input is the previous Operation's first output; that every undo's second input names an earlier Operation; that every object reachable from any Operation's outputs is stored, hashes to its Object_ID, and decodes as its kind when that kind is known; and that every path modified by an agent-signed Operation is covered by the Delegation's repository path scopes (allow and `!`-prefixed deny patterns, enforced via `check_agent_scopes` per [06-verifier.md, 6.6–6.7](../format-spec/06-verifier.md#66-path-patterns)). Success proves the history is consistent and which Key_IDs signed it. It doesn't prove a key belongs to a given person until M4's identity log.

## 11. How the worked examples are checked

Every `hex` and `text` worked example above is verified on every `cargo test` run by `crates/pqvcs-kernel/tests/integration/format_doc_m2.rs` (following the same pattern as `crates/pqvcs-sign/tests/integration/format_doc.rs` for `docs/onramp/format.md`). The integration test:

1. parses each `.txt` vector file in `crates/pqvcs-kernel/vectors/history/`, `crates/pqvcs-kernel/vectors/pack/`, and `crates/pqvcs-kernel/vectors/keys/key-backup.txt` into `tcId` cases of `key = hex` lines, preserving repeated keys in order;
2. for each ```` ```hex <file> <tcId> <field> ```` or ```` ```text <file> <tcId> <field> ```` block, joins its hex items and substitutes each `{key}` or `{key[n]}` with that case's bytes, then requires the result to equal `<field>` (or `<field>[n]`) byte for byte, or, for `contains` blocks, to appear as a contiguous slice inside it (`text` blocks are compared as ASCII);
3. requires every `.txt` file in `crates/pqvcs-kernel/vectors/history/`, `crates/pqvcs-kernel/vectors/pack/`, and `keys/key-backup.txt` to appear in at least one verified worked example block;
4. asserts that every M2 domain tag in `DomainTag::ALL` is documented in section 2's domain tag table, every `ConflictOrigin` code is documented in section 7, every packfile magic version and `comp` mode defined in `crates/pqvcs-kernel-store/src/pack.rs` is documented in section 10, and the `pqvcs/key-backup/v1` parameter bounds in `crates/pqvcs-keystore/src/file/backup.rs` match section 10.

Separately, `crates/pqvcs-kernel/tests/integration/backend_golden_history.rs` verifies the kernel and reference encoders against all history object and operation vectors (`tree.txt`, `change.txt`, `view.txt`, `view-v2.txt`, `view-v3.txt`, `conflict.txt`, `conflict-v2.txt`, `operations.txt`, `stored-record.txt`, `public-key.txt`), `crates/pqvcs-kernel/tests/integration/backend_golden_op_checkpoint.rs` verifies `op-checkpoint.txt` (`OpCheckpointState` v1), `crates/pqvcs-kernel/tests/integration/backend_golden_view_v4.rs` verifies `view-v4.txt`, `crates/pqvcs-kernel/tests/integration/backend_golden_tag.rs` verifies `tag.txt` (including `pqvcs/tag/v1` and `pqvcs/tag-sig/v1`), `crates/pqvcs-kernel-store/tests/unit/golden_pack/` verifies the kernel store and an independent reference decoder against all packfile, index, and LEB128 delta vectors (`pack/pack-v1.txt`, `pack/pack-v2.txt`, `pack/pack-v3.txt`, `pack/delta.txt`), `crates/pqvcs-keystore/src/file/backup_tests.rs` and `docs/m8/test_key_backup_vectors.py` independently verify every positive and negative `pqvcs/key-backup/v1` vector (`keys/key-backup.txt`), `crates/pqvcs-cli/tests/integration/golden_wc_state.rs` verifies `wc-state.txt` (including Unix fingerprints and optional `\0ORDWC\x01` on-disk Zstd framing) against `WcState::decode`, `WcState::encode`, `WcState::load_from_optional`, and `WcState::save_to`, and `crates/pqvcs-cli-runtime/src/format_doc_m2_trust_tests.rs` plus `crates/pqvcs-cli-inspect/src/manifest_conformance_tests.rs` verify the Section 10 `key-trust` and `format = 1` team signer manifest golden vectors (`crates/pqvcs-cli-runtime/vectors/key-trust.txt`, `crates/pqvcs-cli-runtime/vectors/team-manifest.manifest`) and specification conformance against `ScopeStore`, `TrustStore::merge`, `TrustManifest`, and `ord key import` / `export-manifest`.
