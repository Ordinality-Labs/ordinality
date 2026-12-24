# M2 local daily driver formats (DRAFT)

> **Status: DRAFT (Dec 6, 2026).** The formats the `ord` command-line program writes in a repository's `.ord` directory. Like the rest of the [file-format specification](../format-spec/README.md), they are not frozen until M8, and any byte layout may still change before 1.0. Nothing has been published in these formats yet.

This document defines the M2 history objects, the Operation_Log and the files next to it, so that an independent verifier can be written from it and the M1 format specification alone. M2 changes no M1 tag or encoding (M2 Requirement 2.1).

Sources, highest first: the kernel code (`crates/pqvcs-kernel/src/history.rs`, `record/stored.rs`, `record/localop.rs`, `log/frames.rs`, `log/oplog.rs`, `object.rs`), and the golden vectors in `crates/pqvcs-kernel/vectors/history/`, which `crates/pqvcs-kernel/tests/integration/golden_history.rs` checks against both the kernel and an independent reference encoder. Historical requirement numbers such as "Requirement N.M" and "M1 Req. N.M" are internal milestone labels not shipped in this repository.

## 1. Conventions

Everything uses the M1 canonical encoding ([01-encoding.md](../format-spec/01-encoding.md)) and its notation:

- A record starts with its domain tag's ASCII bytes and one `0x00` byte, then its fields in the order given, with no padding or separators.
- `bytes` is a 4-byte big-endian length, then the bytes. `u64` is 8 bytes, big-endian. `list<T>` is a 4-byte count, then the items. A compound list item is its fields in order, with no prefix of its own.
- An Object_ID inside a record is two `bytes`: the algorithm name (`sha384` or `sha512`) and the raw digest of matching length ([02-objects.md, 2.2](../format-spec/02-objects.md#22-object_id)). An **absent** Object_ID, where a table allows one, is a single empty `bytes` (`00000000`), as in M1's action record intent field. A name is never empty, so a reader that finds an empty first string knows the Object_ID is absent.
- An Object_ID's digest is `H` over the object's whole canonical encoding, domain tag and `0x00` included, where `H` is the repository's hash algorithm.
- The M1 decoder rules apply unchanged: trailing bytes, a truncated record, an unknown domain tag and an oversized length prefix are each an error ([01-encoding.md, 1.2](../format-spec/01-encoding.md#12-decoder-rules)). Errors this document adds are all `InvalidValue`.
- Profiles, algorithm IDs, Typed_Public_Keys, Key_IDs and signatures are those of [03-keys-and-signatures.md](../format-spec/03-keys-and-signatures.md). The signed header (H1 to H4) is that of [04-signed-records.md, 4.1](../format-spec/04-signed-records.md#41-signed-header).

**Worked examples.** A block opened with ```` ```hex <vector file> <tcId> <field> ```` shows one case of a file in `crates/pqvcs-kernel/vectors/history/`. Each line is hex bytes, or `{key}` for the value of that key in the same case, followed by `;` and a comment. `{key[n]}` is the `n`th value (counting from 0) of a key the case repeats. The lines, joined, are exactly `<field>` of that case, or its `n`th value when the opening line names `<field>[n]`. A block whose opening line ends with `contains` is a contiguous part of the field. A block opened with ```` ```text ```` holds the field's ASCII bytes. Section 11 says how every block was checked.

## 2. Domain tags

M2 adds nine tags to M1's table ([01-encoding.md, 1.3](../format-spec/01-encoding.md#13-domain-tags)), after the on-ramp's three (Requirement 2.1):

| Tag | Kind | Hashed? | Where it lives |
| --- | --- | --- | --- |
| `pqvcs/tree/v1` | Object | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/change/v1` | Object (one Revision of a Change) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/view/v1` | Object | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/view/v2` | Object (View with lightweight tags) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/conflict/v1` | Object | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/conflict/v2` | Object (multi-sided Conflict) | Yes: Object_ID | `.ord/objects/` |
| `pqvcs/storedrecord/v1` | Container, like M1's `pqvcs/storedentry/v1` | No | each Operation_Log frame; `.ord/runs/<Run_ID hex>/delegation` |
| `pqvcs/publickey/v1` | Container | No | `.ord/signers/<Key_ID hex>` |
| `pqvcs/wcstate/v1` | Container for a local cache, never exchanged | No | `.ord/wc-state` |

The object store (`inspect_object` in `crates/pqvcs-kernel/src/object.rs`) accepts Trees (`pqvcs/tree/v1`), Changes (`pqvcs/change/v1`), Views (`pqvcs/view/v1` and `pqvcs/view/v2`), and Conflicts (`pqvcs/conflict/v1` and `pqvcs/conflict/v2`) as object kinds in addition to M1's blobs, chunks, and file manifests (and the M3/M5 object kinds defined in their own specifications), and chooses the decoder by tag (Requirement 2.11). `inspect_object` returns `UnknownRecord` only for unrecognized tags—including the three M2 containers and any unrecognized version such as `pqvcs/tree/v2`. That is how an M2 reader fails cleanly on an unsupported object kind (section 4).

None of these object kinds is signed. Signed Operations (section 8) name them by Object_ID.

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

The E11 format check (`docs/research/m2-e11-tree-format-check.md`) asked whether an M2 Tree can later point at a Phase 2 encrypted object without a new Tree version and without changing any existing ID. The answer is yes, because the formats follow these rules (Requirement 3):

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

## 6. View (`pqvcs/view/v1` and `pqvcs/view/v2`)

The repository's state after an Operation.

### `pqvcs/view/v1`

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/view/v1"` then `0x00` | |
| 1 | working-copy Revision | Object_ID | well-formed. The Working_Copy_Change's Revision |
| 2 | branches | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison (Requirement 2.7) |

### `pqvcs/view/v2`

Adds lightweight tags as a third list after `branches` (`crates/pqvcs-kernel/src/history.rs`):

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/view/v2"` then `0x00` | |
| 1 | working-copy Revision | Object_ID | well-formed. The Working_Copy_Change's Revision |
| 2 | branches | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison (no repeats) |
| 3 | tags | `list` of (name `bytes`, Revision Object_ID) | names strictly ascending by unsigned byte comparison (no repeats) |

**Minimal-encoding rule.** Writers encode a View under `pqvcs/view/v1` when `tags` is empty and under `pqvcs/view/v2` when `tags` is non-empty, so repositories without tags keep identical v1 bytes and Object_IDs. Decoders accept both `pqvcs/view/v1` (yielding an empty `tags` list) and `pqvcs/view/v2`, enforcing strict ascending unsigned-byte order on both `branches` and `tags`.

M2 writes only the branch `main`, which `ord save` moves, plus any lightweight tags managed by `ord tag`, but a reader accepts any number of branches and tags. Equal states have equal View IDs, which is why undo names the undone Operation by its Op_ID (section 8) rather than by a View.

### Worked examples (`pqvcs/view/v1`)

Vector `view.txt`, case `without-main`: right after `ord init`, the working copy is the `root` Revision and `main` is unset.

```hex view.txt without-main encoding
70717663732f766965772f763100   ; domain tag "pqvcs/view/v1", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), root
00000000                       ; 2 branches: list of 0
```

Case `with-main`: after a save, the working copy is `with-parent` and `main` points at `root`.

```hex view.txt with-main encoding
70717663732f766965772f763100   ; domain tag "pqvcs/view/v1", then 0x00
00000006 736861333834          ; 1 working copy: enc("sha384")
00000030 {working_copy_digest} ; 1 working copy: enc(digest), with-parent
00000001                       ; 2 branches: list of 1
00000004 6d61696e              ;   name enc("main")
00000006 736861333834          ;   Revision: enc("sha384")
00000030 {branch_digest}       ;   Revision: enc(digest), root
```

### Worked examples (`pqvcs/view/v2`)

Vector `view-v2.txt`, case `with-main-and-tags`: the working copy is `with-parent`, `main` points at `root`, and two lightweight tags (`v0.1.0` and `v0.2.0`) are sorted strictly ascending by name bytes.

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

Case `no-branches-one-tag`: no branches and one tag `release-1` pointing at `root`.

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

## 7. Conflict (`pqvcs/conflict/v1` and `pqvcs/conflict/v2`)

A per-file conflict, the target of a kind 5 Tree_Entry. Conflicts are recorded by `ord undo --run`, `ord merge`, `ord rebase`, and `ord duplicate` (`crates/pqvcs-kernel/src/history.rs`).

**ConflictOrigin** codes (shared by `v1` and `v2`):

| Code | Origin | Meaning |
| --- | --- | --- |
| 1 | `UndoRun` | `ord undo --run` met later work on a path the run changed |
| 2 | `Merge` | `ord merge` met divergent changes on a path |
| 3 | `Rebase` | `ord rebase` or `ord duplicate` met divergent changes on a path |

Any other `origin` value is rejected with `InvalidValue`.

### `pqvcs/conflict/v1` (3-term conflict)

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/conflict/v1"` then `0x00` | |
| 1 | origin | `u64` | 1 (`UndoRun`), 2 (`Merge`), or 3 (`Rebase`); anything else is rejected |
| 2 | base | kind `u64`, then Object_ID or absent | see below. The common base |
| 3 | current | as base | The side the working copy had |
| 4 | other | as base | The side the command wanted |

Each side (`ConflictSide`) is a kind and an Object_ID. Kind 0 means the path is absent on that side, and then the Object_ID MUST be absent (`00000000`). Kinds 1 to 6 need a present Object_ID. A decoder rejects kind 5 (a side is never itself a conflict), kind 0 with an Object_ID, a non-zero kind without one, and any kind above 6 (Requirements 2.6, 2.10). A Conflict side may carry kind 6, a submodule ([M3, 7](../m3/format.md#7-git_link-pqvcsgitlinkv1-and-entry_kind-6)).

For an undo by agent run, base is what the run left, current is what the person then made of it, and other is what was there before the run.

### `pqvcs/conflict/v2` (`MultiConflict`, N-way conflict)

Represents an ordered conflict-algebra expression with base (removed) terms and added (positive) terms:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/conflict/v2"` then `0x00` | |
| 1 | origin | `u64` | 1 (`UndoRun`), 2 (`Merge`), or 3 (`Rebase`); anything else is rejected |
| 2 | bases | `list<ConflictSide>` | `bases.len() >= 1`; each side passes the `ConflictSide` rules above (kind 5 forbidden) |
| 3 | adds | `list<ConflictSide>` | `adds.len() == bases.len() + 1`; each side passes the `ConflictSide` rules above (kind 5 forbidden) |

**Minimal `v1`/`v2` selection.** `MultiConflict::encode_minimal` encodes a 3-term conflict (`bases.len() == 1` and `adds.len() == 2`, mapping `base = bases[0]`, `current = adds[0]`, `other = adds[1]`) as `pqvcs/conflict/v1`, and encodes conflicts with more terms (`adds.len() > 2`) as `pqvcs/conflict/v2`. `MultiConflict::decode_any` accepts both `pqvcs/conflict/v1` and `pqvcs/conflict/v2`. A standalone `pqvcs/conflict/v2` decoder still validates any encoding that satisfies `bases.len() >= 1` and `adds.len() == bases.len() + 1`.

### Worked example (`v1`): all sides present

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

### Worked example (`v1`): an absent side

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

### Worked examples (`v2`): multi-sided conflicts

Vector `conflict-v2.txt`, case `three-way-merge`: a three-parent merge conflict (`origin = 2`) with two base terms and three added terms.

```hex conflict-v2.txt three-way-merge encoding
70717663732f636f6e666c6963742f763200  ; domain tag "pqvcs/conflict/v2", then 0x00
0000000000000002                      ; 1 origin 2: merge
00000002                              ; 2 bases: list of 2
0000000000000001                      ;   base[0]: kind 1 file
00000006 736861333834                 ;   base[0]: enc("sha384")
00000030 {base_digest[0]}             ;   base[0]: enc(digest)
0000000000000001                      ;   base[1]: kind 1 file
00000006 736861333834                 ;   base[1]: enc("sha384")
00000030 {base_digest[1]}             ;   base[1]: enc(digest)
00000003                              ; 3 adds: list of 3
0000000000000001                      ;   add[0]: kind 1 file
00000006 736861333834                 ;   add[0]: enc("sha384")
00000030 {add_digest[0]}              ;   add[0]: enc(digest)
0000000000000002                      ;   add[1]: kind 2 executable file
00000006 736861333834                 ;   add[1]: enc("sha384")
00000030 {add_digest[1]}              ;   add[1]: enc(digest)
0000000000000001                      ;   add[2]: kind 1 file
00000006 736861333834                 ;   add[2]: enc("sha384")
00000030 {add_digest[2]}              ;   add[2]: enc(digest)
```

Its SHA-384 Object_ID digest:

```hex conflict-v2.txt three-way-merge sha384
2745b42cc4695773a70a6c81171338f6fe5d1022745c6399f4b4a62946aa35607801a70d38a0de8f16d437eb97348991
```

Case `rebase-with-absent-side`: a multi-sided rebase conflict (`origin = 3`) containing an absent base term and an absent added term.

```hex conflict-v2.txt rebase-with-absent-side encoding
70717663732f636f6e666c6963742f763200  ; domain tag "pqvcs/conflict/v2", then 0x00
0000000000000003                      ; 1 origin 3: rebase
00000002                              ; 2 bases: list of 2
0000000000000001                      ;   base[0]: kind 1 file
00000006 736861333834                 ;   base[0]: enc("sha384")
00000030 {base_digest[0]}             ;   base[0]: enc(digest)
0000000000000000                      ;   base[1]: kind 0, absent
00000000                              ;   base[1]: absent Object_ID
00000003                              ; 3 adds: list of 3
0000000000000001                      ;   add[0]: kind 1 file
00000006 736861333834                 ;   add[0]: enc("sha384")
00000030 {add_digest[0]}              ;   add[0]: enc(digest)
0000000000000000                      ;   add[1]: kind 0, absent
00000000                              ;   add[1]: absent Object_ID
0000000000000001                      ;   add[2]: kind 1 file
00000006 736861333834                 ;   add[2]: enc("sha384")
00000030 {add_digest[2]}              ;   add[2]: enc(digest)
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
| 7 | inputs | first: the View before the Operation (none for init); second, for types 4, 8 and 10: an Op_ID (Requirements 5.3, 5.4) |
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

- **undo** records a View equal to the View before the undone Operation. An undo whose second input is itself an undo Operation is a redo: it clears the marks that undo set.
- **rescue** records content found on disk that a Checkout didn't expect, before the Checkout replaces it, so no bytes are lost.
- **run closed** is written by the next device-mode writing command after an `ord agent` wrapper died (for example on Ctrl-C), using its current Device_Key. An agent-mode writer can recover only when its own delegating Device_Key is already available. The dead run's original delegating device is not required. It is Device-signed, and undo by agent run counts it as part of the run it names.
- **rebase**, **merge**, and **duplicate** take `[previous View]` and output `[View, one or more created Revisions]`. Operation types 11 (`git import`) and 12 (`git export`) are documented in [docs/m3/format.md](../m3/format.md#8-operation-types).
- **tag** takes `[previous View]` and outputs `[View]` with zero created Revisions.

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

The vector file's chains: the device's Operations, in order, are `init`, `snapshot`, `save`, `undo`, `restore`, `undo-run`, `rescue`, `run-closed`, `rebase`, `merge`, `duplicate` and `tag`, each with `previous` equal to the Op_ID of the one before; the agent's are `run-start` and `run-end`.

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

The frame that `OpLogFile::append` writes for it, 5,133 bytes, which `stored_record_frames_are_what_the_operation_log_writes` in `golden_history.rs` checks against a real file:

```hex stored-record.txt snapshot-operation frame
00001405    ; length: 5,125 bytes
{encoding}  ; the Stored_Record
343347f5    ; CRC32C of the Stored_Record
```

### Reopening: the tail rule

When the Operation_Log is reopened, a reader reads frames from offset 0 (Requirement 4.3). A frame is **good** when its CRC32C matches and its body decodes as a Stored_Record of a Local_Operation_Record whose header algorithm equals the record's signature algorithm. Reading stops at the first frame that is not good, or when fewer than 4 bytes remain. The bytes after the last good frame are the **tail**.

The reader first classifies what it stopped at, as M1's file log does:

- fewer than 4 bytes left, a length prefix that runs past the end of the file, or a complete last frame whose CRC32C fails: the tail is unacknowledged;
- a frame that is not good, where every byte from the frame's first byte to the end of the file is zero: the tail is unacknowledged (a zero-filled tail);
- any other frame that is not good: **corruption** of that frame (Requirement 4.6).

M1's rule would then save any unacknowledged tail and cut it. For the Operation_Log, which is the commit point for every command, a damaged length prefix in a middle frame would cut off every later, acknowledged Operation. So the Operation_Log adds a **strict tail rule** before it accepts a tail (Requirement 4.9). The tail is corruption if either:

1. it is longer than `MAX_OP_RECORD` plus the 8 bytes of frame overhead, 65,544 bytes; or
2. some offset inside it starts a frame with a non-empty body, whose length fits inside the tail and whose CRC32C is valid. Empty-body frames don't count, because their CRC32C is 0, so every 8 zero bytes of a zero-filled tail would look like one.

On corruption, from either classification, the reader reports `Corrupt { index }`, where `index` is the number of good frames before the damage (the 0-based position of the first damaged frame), and copies, truncates and creates nothing.

An accepted tail is copied to a sidecar file next to the log, named `<log file name>.discarded-<unix-ms>-<offset>` (so `oplog.discarded-<unix-ms>-<offset>`), where `<offset>` is the file length after recovery. The sidecar, and on platforms other than Windows its directory, is flushed before the log is truncated to its last good frame (Requirement 4.4). If the sidecar can't be written, the log is left unchanged and the I/O error returned (Requirement 4.5). If the name is taken, the writer tries later millisecond values.

Opening the log checks framing and decoding only. It doesn't verify signatures or chains; `ord verify` does (section 10).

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

### Local run metadata (`ord/run-meta/v1`)

`.ord/runs/<Run_ID hex>/metadata` stores local, unsigned metadata for one `ord agent` run (the optional `-m` / `--message` task label, invoked command arguments, and child process exit status), implemented in `crates/pqvcs-cli/src/commands/agent/metadata.rs`. It is never exchanged, never hashed, and never signed, and an independent verifier never needs it. Environment variables (including `ORD_AGENT_KEY`) are never written here.

Unlike M1 canonical records, this local file uses its own compact big-endian binary layout with `u8` presence tags (`0` absent, `1` present):

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | magic header | `"ord/run-meta/v1"` then `0x00` (16 bytes) | exact match |
| 1 | `description` | `u8` tag: `0` absent; `1` followed by `u32` length and UTF-8 bytes | tag `0` or `1`; length `<= 4,096` bytes; valid UTF-8 |
| 2 | `command` | `u8` tag: `0` absent; `1` followed by `u32` count, then `count` items of (`u32` length, UTF-8 bytes) | tag `0` or `1`; count `<= 1,024`; each argument valid UTF-8 |
| 3 | `exit_code` | `u8` tag: `0` absent; `1` followed by big-endian signed `i32` | tag `0` or `1`; on Unix signal termination, writers record `128 + signal` |

Limits, writes, and defensive reads:

- **Maximum file size:** `65,536` bytes (64 KiB). Readers cap reads at `65,536` bytes and reject larger files; writers reserve 5 bytes for the trailing `exit_code` field and cleanly truncate trailing command arguments (on UTF-8 character boundaries) so launching a command never fails due to metadata size limits.
- **Description and argument caps:** `description` is capped at `4,096` UTF-8 bytes (truncated on a UTF-8 character boundary on write); `command` is capped at `1,024` arguments.
- **Decoder strictness and fallback:** `decode_run_metadata` rejects wrong magic, files longer than `65,536` bytes, unknown tag bytes, invalid UTF-8, oversized descriptions or argument counts, truncation, and trailing bytes. `read_run_metadata` returns empty default metadata on missing, unreadable, oversized, or malformed files so damaged local metadata never breaks `ord agent list` or `ord agent show`.
- **Atomic writes:** writers serialize to a sibling temporary file (`metadata.tmp-<suffix>`), call `sync_all`, rename over `metadata`, and flush the parent run directory.

### WC_State (`pqvcs/wcstate/v1`)

`.ord/wc-state` is a local cache of what the CLI last wrote to or saw on disk. It is never exchanged, never hashed and never signed, and the CLI can rebuild it. The layout implemented in `crates/pqvcs-cli-core/src/wc/state.rs` (golden vectors: `crates/pqvcs-kernel/vectors/history/wc-state.txt`):

| # | Field | Encoding |
| --- | --- | --- |
| — | domain tag | `"pqvcs/wcstate/v1"` then `0x00` |
| 1 | written time | `u64`, milliseconds |
| 2 | paths | `list`, sorted strictly ascending by path, of the fields below |
| 2.1 | path | `bytes`, components separated by `/` |
| 2.2 | state | `u64`: 1 normal, 2 unmaterialized, 3 pending, 4 symlink stored as file, 5 conflict written |
| 2.3 | Tree_Entry kind | `u64` (0 if absent, allowed only for pending removals) |
| 2.4 | target | Object_ID (absent only when kind is 0) |
| 2.5 | disk content | Object_ID, absent unless it differs from the target: the written content for conflicts, and for a pending path the content on disk when it became pending |
| 2.6 | size | `u64` |
| 2.7 | modification time | `u64`, nanoseconds |
| 2.8 | reason | `bytes` (non-empty for states 2 and 3; empty for states 1, 4, and 5) |
| 3 | fingerprints *(optional)* | omitted when no path has a Unix fingerprint; otherwise `list` parallel to `paths` of tagged items below |
| 3.1 | tag | `u64`: `0` absent (no following fields), `1` present (followed by 3.2–3.5); any other value is rejected |
| 3.2 | `dev` | `u64`, Unix device ID (`st_dev`) |
| 3.3 | `ino` | `u64`, Unix inode number (`st_ino`) |
| 3.4 | `ctime_ns` | `u64`, status-change time in nanoseconds since the Unix epoch, or `0` when unknown/before epoch |
| 3.5 | `mode` | `u64`, raw Unix file mode bits (`st_mode`); must fit in `u32` (values `> 0xffffffff` are rejected with `InvalidValue`) |

**Trailing fingerprints validation.** When no record carries a Unix fingerprint, writers omit field 3 entirely so non-Unix caches remain unchanged. When bytes remain after field 2, the decoder reads field 3 as a `list`, requires `fingerprints.len() == paths.len()`, requires at least one item to have tag `1` (an all-absent `fingerprints` list is rejected with `InvalidValue`), and rejects any trailing bytes after the list.

#### Worked examples (`pqvcs/wcstate/v1`)

Vector `wc-state.txt`, case `empty`: an empty cache with no paths and no trailing fingerprints list.

```hex wc-state.txt empty encoding
70717663732f776373746174652f763100  ; domain tag "pqvcs/wcstate/v1", then 0x00
0000019af0f55000                    ; 1 written time (ms)
00000000                            ; 2 paths: list of 0 (field 3 omitted)
```

Case `with-unix-fingerprints`: two paths with mixed present and absent Unix fingerprints—`a-normal.txt` has a present Unix fingerprint (`tag = 1`, `dev = 0x801`, `ino = 0x1e240`, `mode = 0o100644 = 0x81a4`), while `b-unmaterialized` has an absent fingerprint (`tag = 0`).

```hex wc-state.txt with-unix-fingerprints encoding
70717663732f776373746174652f763100              ; domain tag "pqvcs/wcstate/v1", then 0x00
{written_ms}                                    ; 1 written time (ms)
00000002                                        ; 2 paths: list of 2
0000000c 612d6e6f726d616c2e747874               ;   path[0]: enc("a-normal.txt")
0000000000000001                                ;   state 1: normal
0000000000000001                                ;   kind 1: file
00000006 736861333834 00000030 {target_digest[0]} ; target Object_ID
00000000                                        ;   disk content: absent
0000000000000005                                ;   size: 5
{mtime_ns[0]}                                   ;   modification time (ns)
00000000                                        ;   reason: empty
00000010 622d756e6d6174657269616c697a6564       ;   path[1]: enc("b-unmaterialized")
0000000000000002                                ;   state 2: unmaterialized
0000000000000001                                ;   kind 1: file
00000006 736861333834 00000030 {target_digest[1]} ; target Object_ID
00000000                                        ;   disk content: absent
0000000000000000                                ;   size: 0
0000000000000000                                ;   modification time: 0
0000000d 6b696e64206d69736d61746368             ;   reason: enc("kind mismatch")
00000002                                        ; 3 fingerprints: list of 2 (parallel to paths)
0000000000000001                                ;   fingerprint[0]: tag 1 (present)
{fp_dev[0]}                                     ;   dev
{fp_ino[0]}                                     ;   ino
{fp_ctime_ns[0]}                                ;   ctime_ns
{fp_mode[0]}                                    ;   mode (u32 in u64)
0000000000000000                                ;   fingerprint[1]: tag 0 (absent)
```

An independent verifier never needs this file.

### Local label and trust store (`key-trust`, draft)

Local signer labels and trust decisions are stored in a line-based UTF-8 text file implemented in `crates/pqvcs-cli/src/trust.rs`. This is a draft, non-frozen early-preview format; it is never exchanged, hashed, or signed, and an independent verifier never needs it.

Two store paths are read and merged:

- **User-global**: `<device_key_dir>/key-trust`, beside the device key files (`KeyStore::device_default()`, honoring `PQVCS_KEY_DIR`). On Unix, writes create the parent directory with mode `0700` and the file with mode `0600`.
- **Repo-local**: `<repo_dir>/key-trust` (for example `.ord/key-trust`), inside the repository metadata directory.

Size limits and framing:

- Maximum file size: `1,048,576` bytes (1 MiB). Larger files are refused unread.
- Maximum label length: `256` UTF-8 bytes (and non-empty).
- First line (required): exact header `format = 1`. Empty files or any other header line are rejected.
- Subsequent lines: empty lines are ignored on read. Each non-empty entry line has two or three single-space-delimited fields:

```text
<Key_ID hex> <trust> [<label hex>]
```

- `<Key_ID hex>`: 96 ASCII hex digits (lowercase when written; case-insensitive on read). Duplicate `Key_ID` entries in the same file are rejected.
- `<trust>`: one of `trusted`, `untrusted`, or `unset`.
- `<label hex>`: optional hex-encoded UTF-8 label (1 to 256 decoded bytes). Lines with more than three space-delimited fields are rejected.

Writers serialize entries in deterministic sorted `Key_ID` order, omit entries that have neither a label nor a trust flag, and replace the file atomically (sibling temporary file, `sync_all`, rename, and parent directory flush).

Precedence: when both files are loaded, repo-local entries override user-global entries per field (`label` and `trusted`) for the same `Key_ID`. A repo-local `untrusted` state explicitly overrides a user-global `trusted` state, whereas `unset` inherits the user-global trust state (defaulting to untrusted if absent in both scopes).

### Checking a repository (informative)

`ord verify` (Requirement 16) checks, offline: each signer's Operations with the M1 local-operation chain check ([06-verifier.md, 6.9](../format-spec/06-verifier.md#69-local-operation-chains)), using `.ord/signers/` for device keys and the named Delegation's agent key for agent keys; that each signer file's name is its Key_ID and each Delegation verifies under a device key there; that each agent-signed Operation names its Delegation's Entry_ID and Run_ID, is signed by that Delegation's agent key, has a client time inside the Delegation's window, and that the Delegation lasts at most 7 days; that each Operation's first input is the previous Operation's first output; that every undo's second input names an earlier Operation; that every object reachable from any Operation's outputs is stored, hashes to its Object_ID, and decodes as its kind when that kind is known; and that every path modified by an agent-signed Operation is covered by the Delegation's repository path scopes (allow and `!`-prefixed deny patterns, enforced via `check_agent_scopes` per [06-verifier.md, 6.6–6.7](../format-spec/06-verifier.md#66-path-patterns)). Success proves the history is consistent and which Key_IDs signed it. It doesn't prove a key belongs to a given person until M4's identity log.

## 11. How the worked examples are checked

Every `hex` and `text` worked example above is verified on every `cargo test` run by `crates/pqvcs-kernel/tests/integration/format_doc_m2.rs` (following the same pattern as `crates/pqvcs-sign/tests/integration/format_doc.rs` for `docs/onramp/format.md`). The integration test:

1. parses each `.txt` vector file in `crates/pqvcs-kernel/vectors/history/` into `tcId` cases of `key = hex` lines, preserving repeated keys in order;
2. for each ```` ```hex <file> <tcId> <field> ```` or ```` ```text <file> <tcId> <field> ```` block, joins its hex items and substitutes each `{key}` or `{key[n]}` with that case's bytes, then requires the result to equal `<field>` (or `<field>[n]`) byte for byte, or, for `contains` blocks, to appear as a contiguous slice inside it (`text` blocks are compared as ASCII);
3. requires every `.txt` file in `crates/pqvcs-kernel/vectors/history/` to appear in at least one verified worked example block;
4. asserts that every M2 domain tag in `DomainTag::ALL` is documented in section 2's domain tag table and that every `ConflictOrigin` code is documented in section 7.

Separately, `crates/pqvcs-kernel/tests/integration/backend_golden_history.rs` verifies the kernel and reference encoders against all history object and operation vectors (`tree.txt`, `change.txt`, `view.txt`, `view-v2.txt`, `conflict.txt`, `conflict-v2.txt`, `operations.txt`, `stored-record.txt`, `public-key.txt`), and `crates/pqvcs-cli/tests/integration/golden_wc_state.rs` verifies `wc-state.txt` (including Unix fingerprints) against `WcState::decode` and `WcState::encode`.
