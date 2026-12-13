# M3 colocated Git bridge formats (DRAFT)

> **Status: DRAFT (Dec 7, 2026).** Like the rest of the [file-format specification](../format-spec/README.md), these formats are not frozen until M8.

This document defines the Git bridge objects and the bytes that tie Git commits to Revisions. An independent verifier needs this document, the [M1 specification](../format-spec/README.md) and the [M2 formats](../m2/format.md). Existing layouts are not repeated here.

Sources, highest first: the kernel ([Git formats](../../crates/pqvcs-kernel/src/git.rs), [object dispatch](../../crates/pqvcs-kernel/src/object.rs), [entry kinds](../../crates/pqvcs-kernel/src/history.rs) and [Operation types](../../crates/pqvcs-kernel/src/record/localop.rs)), the [golden vectors](../../crates/pqvcs-kernel/vectors/git/) and their [reference encoder](../../crates/pqvcs-kernel/tests/reference/git.rs), and the [M3 design](../../.kiro/specs/m3-colocated-git/design.md#data-models). “Requirement N.M” below refers to the [M3 requirements](../../.kiro/specs/m3-colocated-git/requirements.md).

## 1. Conventions

The three objects use the [M1 canonical encoding](../format-spec/01-encoding.md): ASCII tag and one NUL byte, then the fields in table order. `bytes` is a 4-byte big-endian length followed by that many bytes; `u64` is an 8-byte big-endian unsigned integer; `list<T>` is a 4-byte big-endian count followed by the items. A compound list item is its fields in order with no prefix of its own. An embedded [Object_ID](../format-spec/02-objects.md#22-object_id) is the algorithm name and raw digest, each encoded as `bytes`.

Byte sorting is lexicographic on unsigned bytes, with a proper prefix before the longer value. The M1 [decoder rules](../format-spec/01-encoding.md#12-decoder-rules) apply. In particular, a strict prefix of a valid object can fail with `Truncated`, `LengthExceedsInput` or `CountExceedsInput`, depending on where it ends; extra bytes fail with `TrailingBytes`. The list prechecks use minimum item sizes of 16 bytes for a Foreign_Entry and 8 bytes each for a ref pair and an Object_ID. The value errors added here are `InvalidValue`.

**Worked examples.** A block opened with ```` ```hex <vector file> <tcId> <field> ```` names a case and field in `crates/pqvcs-kernel/vectors/git/`. Remove each `;` comment and join the hex across spaces and lines to recover exactly that field. The short Git known answers give the same fields in a table, with `(empty)` for zero bytes.

## 2. Domain tags

These three tags extend the [M1](../format-spec/01-encoding.md#13-domain-tags) and [M2](../m2/format.md#2-domain-tags) tables (Requirements 2.1, 2.9):

| Constant | Tag | Kind | Hashed? |
| --- | --- | --- | --- |
| `GIT_COMMIT` | `pqvcs/gitcommit/v1` | Git_Commit_Record | Yes: Object_ID |
| `GIT_SYNC` | `pqvcs/gitsync/v1` | Git_Sync_Record | Yes: Object_ID |
| `GIT_LINK` | `pqvcs/gitlink/v1` | Git_Link | Yes: Object_ID |

These are unsigned objects in `.sor/objects/`. The object store selects the decoder by tag. The repository's object hash covers the entire canonical encoding, including the tag and its NUL. The Git_ID inside an object is a different kind of ID.

## 3. Git object formats and IDs

| Object_Format (`u64`) | Git name and hash | Raw Git_ID length | Hex length in commit headers |
| --- | --- | --- | --- |
| 1 | `sha1` (SHA-1) | 20 bytes | 40 characters |
| 2 | `sha256` (SHA-256) | 32 bytes | 64 characters |

A bridge record stores its Object_Format once. Its Git_IDs are length-prefixed raw `bytes`, not hex and not Object_IDs. Undefined format numbers and Git_IDs of the wrong length are `InvalidValue` (Requirement 2.7). There is no conversion between Git_ID and Object_ID. SHA-1 is used only for Git_IDs of SHA-1 repositories, never for a `pqvcs` Object_ID, Op_ID or signature (Requirement 1.3).

`git_object_id` hashes the ASCII object type (`blob`, `tree`, `commit` or `tag`), one space, the body length in ASCII decimal with no padding, a NUL byte, and the exact body bytes, in that order. The header is not part of the body. Use the hash selected by Object_Format, not the repository's `pqvcs` object hash (Requirement 2.8).

### Worked examples: Git known answers

[Vector `object-ids.txt`](../../crates/pqvcs-kernel/vectors/git/object-ids.txt) records the `git hash-object` command for each case. `format` and `type` are inputs to the hash calculation; their vector representations are not themselves prepended to the body. The empty blob and empty tree have the same body but different type headers. The other blob ends with LF.

| Case (`tcId`) | `format` | `type` | `body` | `id` |
| --- | --- | --- | --- | --- |
| `sha1-empty-blob` | `0000000000000001` | `626c6f62` | (empty) | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` |
| `sha1-hello-blob` | `0000000000000001` | `626c6f62` | `68656c6c6f0a` | `ce013625030ba8dba906f756967f9e9ca394464a` |
| `sha1-empty-tree` | `0000000000000001` | `74726565` | (empty) | `4b825dc642cb6eb9a060e54bf8d69288fbee4904` |
| `sha256-empty-blob` | `0000000000000002` | `626c6f62` | (empty) | `473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813` |
| `sha256-hello-blob` | `0000000000000002` | `626c6f62` | `68656c6c6f0a` | `2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4` |
| `sha256-empty-tree` | `0000000000000002` | `74726565` | (empty) | `6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321` |

The fixed commit cases have no parents. Each names the empty tree of its own format, has author and committer lines, one `sor-change` line, the empty separator line and an LF-terminated message. The tree text grows from 40 to 64 hex characters in the SHA-256 case. Both bodies are also the inputs to the Git_Commit_Record examples in section 4.

**Case `sha1-fixed-commit` (`object-ids.txt`).**

```hex object-ids.txt sha1-fixed-commit format
0000000000000001 ; object format code
```

```hex object-ids.txt sha1-fixed-commit type
636f6d6d6974 ; Git object type as ASCII
```

```hex object-ids.txt sha1-fixed-commit body
747265652034623832356463363432636236656239613036306535346266386436393238386662656534 ; tree
3930340a
617574686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e203137303030 ; author
3030303030202b303030300a
636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f ; committer
6d3e2031373030303030303030202b303030300a
736f722d6368616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c ; sor-change
6b0a
0a                       ; empty line
4d3320676f6c64656e20636f6d6d69740a ; message
```

```hex object-ids.txt sha1-fixed-commit id
3a7d9a73774c724831623954aa6f7b362e859710 ; expected Git_ID
```

**Case `sha256-fixed-commit` (`object-ids.txt`).**

```hex object-ids.txt sha256-fixed-commit format
0000000000000002 ; object format code
```

```hex object-ids.txt sha256-fixed-commit type
636f6d6d6974 ; Git object type as ASCII
```

```hex object-ids.txt sha256-fixed-commit body
747265652036656631396234313232356335333639663163313034643435643864383565666139623035 ; tree
3762353362313462346239623933396464373464656363353332310a
617574686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e203137303030 ; author
3030303030202b303030300a
636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f ; committer
6d3e2031373030303030303030202b303030300a
736f722d6368616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c ; sor-change
6b0a
0a                       ; empty line
4d3320676f6c64656e20636f6d6d69740a ; message
```

```hex object-ids.txt sha256-fixed-commit id
8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; expected Git_ID
```

## 4. Git_Commit_Record (`pqvcs/gitcommit/v1`)

One Git commit, with its exact body, tied to one Revision (Requirement 2.2).

| # | Field | Encoding | Meaning and decoder checks |
| --- | --- | --- | --- |
| 1 | object format | `u64` | 1 `sha1`, 2 `sha256` |
| 2 | Git_ID | `bytes` | Raw commit ID, length fits the object format |
| 3 | body | `bytes` | Exact Git commit body after `commit <length>\0` |
| 4 | revision | Object_ID | The Revision (a Change) |
| 5 | origin | `u64` | 1 exported (the bridge wrote it), 2 observed (written outside the bridge) |
| 6 | foreign entries | `list<Foreign_Entry>` | Strictly ascending by path bytes, no repeated path |

Each Foreign_Entry records a Git tree entry that the [M2 Tree](../m2/format.md#3-tree-pqvcstreev1) cannot hold:

| # | Field | Encoding | Meaning and decoder checks |
| --- | --- | --- | --- |
| 1 | path | `bytes` | Full `/`-separated path; the decoder checks order, not path syntax |
| 2 | mode | `u64` | Numeric Git mode; must fit in `u32`, with no check for specific Git modes |
| 3 | Git_ID | `bytes` | Raw entry ID, length fits the record's object format |

In addition to an undefined format, wrong Git_ID length or invalid Object_ID, the decoder rejects an undefined origin, a mode above `u32::MAX`, or out-of-order or repeated paths. Path order is checked after the end-of-record check. The writer's constructor sorts by path and refuses duplicate paths and foreign Git_IDs of another format.

Decoding does not parse the body, recompute the Git_ID or resolve the Revision. Those are verification checks: hash the body as a `commit`, parse it as in section 5, resolve the Revision as a Change, and compare its parents in order with the body's parents that were mapped when the record was added. Across the Operation_Log one Git_ID must not map to two Revisions (Requirement 15; [design's Verify rules](../../.kiro/specs/m3-colocated-git/design.md#cli-verify-requirement-15)).

### Worked examples: SHA-1 commit records

[Vector `commit-records.txt`](../../crates/pqvcs-kernel/vectors/git/commit-records.txt) uses the fixed Git commit for both origins and both foreign-list sizes. In the populated cases `.sor/notes` sorts before `vendor/module`. The body and its Git_ID stay the same as the origin and list change; the record's Object_ID does not. Revision digests and the foreign entries are fixtures for encoding, not a complete repository history.

**Case `sha1-exported-empty` (`commit-records.txt`).**

```hex commit-records.txt sha1-exported-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a736f722d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000000                 ; 6 foreign entry count
```

```hex commit-records.txt sha1-exported-empty sha384
878887827888d0efc4f57eb2f6d0329cb64848726d2dc8721eb8e28037328abc16528ca025d140fe1934cc0c898ea9bb ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-exported-empty sha512
81a7a7381a4d1e27747ed4c7abc7f19c1a9afe72f42bf7364034ff0033bf130128a27a54cab50f5a5a8a6552ad1e02026a90d6c03cd9273f0f7e2aac38b468b2 ; SHA-512 Object_ID digest
```

**Case `sha1-exported-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha1-exported-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a736f722d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000002                 ; 6 foreign entry count
0000000a 2e736f722f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000014 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ;   Git_ID
```

```hex commit-records.txt sha1-exported-foreign sha384
fc1fa758d15b06a8093dcb32ffa9e9fa0f25546c5871c22ff5f11f477ecfbc8b44d3da968043d03f8083cf994d038c97 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-exported-foreign sha512
37ef163ef9787da3379270a583f6a6eb2dd5f444115aebd579f9021d3fdbf4196d2992cdc20b868c9eb613342e580f5436500afebdf82e3b1a5a8aa26bb55fef ; SHA-512 Object_ID digest
```

**Case `sha1-observed-empty` (`commit-records.txt`).**

```hex commit-records.txt sha1-observed-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a736f722d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000000                 ; 6 foreign entry count
```

```hex commit-records.txt sha1-observed-empty sha384
7039085e59894e5e8d34e7a1ecd5ff3b39f531c14414ffe09fa8f1de9ed5e25b27f945317db92b97beac8c20122e8118 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-observed-empty sha512
29a54a5ba9bd73818c34216b2d7564d9a9ab07be6b5c9080cd1af650a433a390b228ec7659df806069131103c4e78bfd40b7ea0a522cc6e7469d6253009c5793 ; SHA-512 Object_ID digest
```

**Case `sha1-observed-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha1-observed-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ; 2 Git_ID
000000e0                 ; 3 commit body length (bytes); body follows
7472656520346238323564633634326362366562396130363065353462663864363932383866626565343930340a6175
74686f72204120552054686f72203c617574686f72406578616d706c652e636f6d3e2031373030303030303030202b30
3030300a636f6d6d69747465722043204f204d6974746572203c636f6d6d6974746572406578616d706c652e636f6d3e
2031373030303030303030202b303030300a736f722d6368616e6765207a797877767574737271706f6e6d6c6b7a7978
77767574737271706f6e6d6c6b0a0a4d3320676f6c64656e20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000002                 ; 6 foreign entry count
0000000a 2e736f722f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000014 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ;   Git_ID
```

```hex commit-records.txt sha1-observed-foreign sha384
b7de1c9131c2968821b9f7a958a50d1b3b1d130d118f02d0ff2629eac5c44fd30e314f11b6557501d68b268ce1e5d5c1 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha1-observed-foreign sha512
98bc2a5ea469ac29def2303030ec3ee403870b1bb4bf541775fb2e3b3b3ffff3c90bfc354dd05050aefe0a4222021870d4adaa82a5b2591dcf3786244c9787b0 ; SHA-512 Object_ID digest
```

### Worked examples: SHA-256 commit records

The same coverage in `commit-records.txt`, with the SHA-256 commit body and 32-byte Git_IDs. The vector's Revision Object_ID still uses SHA-384: the two hash choices are independent.

**Case `sha256-exported-empty` (`commit-records.txt`).**

```hex commit-records.txt sha256-exported-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a736f722d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000000                 ; 6 foreign entry count
```

```hex commit-records.txt sha256-exported-empty sha384
b24220c29809a310a7f779eb7e130c5ef12f691308c1ea55e0e31f733a7753d65b687c87cc28398092341f87dbcc7439 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-exported-empty sha512
35520eae9e7d4f60a36bb0c24c1c172e210920fee8b9aec89c6b6ffb3c8aca9fa822da56ac5fe5482ffb1c4ee71e1080b6906c6f0ca902a79d72eb5752093b7c ; SHA-512 Object_ID digest
```

**Case `sha256-exported-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha256-exported-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a736f722d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000001         ; 5 origin: exported
00000002                 ; 6 foreign entry count
0000000a 2e736f722f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000020 473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ;   Git_ID
```

```hex commit-records.txt sha256-exported-foreign sha384
2a4b495439a3395fafc79500517456b98c23251158d58f82af4c8ba8b548990742ec6fb07226fbe1e81021f71b7255a3 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-exported-foreign sha512
d4c1ff2098c6fbf92a7084239625785fb42c5ec89b92ef0271f83f8dc79aa2630fbf302ac00d086eee2d494ed4d086f0d74f71eedbc629b5d8e4e58a7c4928cf ; SHA-512 Object_ID digest
```

**Case `sha256-observed-empty` (`commit-records.txt`).**

```hex commit-records.txt sha256-observed-empty encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a736f722d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000000                 ; 6 foreign entry count
```

```hex commit-records.txt sha256-observed-empty sha384
b262176ad58552f7eb46ede3774841e2a1aee1ca3d239d9d229055d2b58368164b9731a18a6b848b749642a84626cfe1 ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-observed-empty sha512
0b146e83bda01d9295c859e4ea3786f6c8887f49f7718287ddb1b0c0e13d61b2dd13533d839afeb8013822b6ce0871ee88868e5c259eb04b9c626283ffe173b8 ; SHA-512 Object_ID digest
```

**Case `sha256-observed-foreign` (`commit-records.txt`).**

```hex commit-records.txt sha256-observed-foreign encoding
70717663732f676974636f6d6d69742f763100 ; domain tag pqvcs/gitcommit/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; 2 Git_ID
000000f8                 ; 3 commit body length (bytes); body follows
747265652036656631396234313232356335333639663163313034643435643864383565666139623035376235336231
3462346239623933396464373464656363353332310a617574686f72204120552054686f72203c617574686f72406578
616d706c652e636f6d3e2031373030303030303030202b303030300a636f6d6d69747465722043204f204d6974746572
203c636f6d6d6974746572406578616d706c652e636f6d3e2031373030303030303030202b303030300a736f722d6368
616e6765207a797877767574737271706f6e6d6c6b7a797877767574737271706f6e6d6c6b0a0a4d3320676f6c64656e
20636f6d6d69740a
00000006 736861333834    ; 4 Revision Object_ID: hash algorithm
00000030 414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141 ; 4 Revision Object_ID: digest
0000000000000002         ; 5 origin: observed
00000002                 ; 6 foreign entry count
0000000a 2e736f722f6e6f746573 ;   path
00000000000081a4         ;   Git mode
00000020 473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813 ;   Git_ID
0000000d 76656e646f722f6d6f64756c65 ;   path
000000000000e000         ;   Git mode
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ;   Git_ID
```

```hex commit-records.txt sha256-observed-foreign sha384
1fd4b764298269f052e41785be646b4f4e5adc00d1a9f04a3acbe39e33562ffa5e2a6559b2f1dba19395521925dd9a0f ; SHA-384 Object_ID digest
```

```hex commit-records.txt sha256-observed-foreign sha512
3401ef132a645a8b806be39801de103dffc93ec735d5dc88da94050fd12f3081a8aaed6b953ad38714046d024c5a0b57d566dca3eeedcdd5e86167c549e787cd ; SHA-512 Object_ID digest
```

## 5. Parsing a Git commit body

[The kernel parser](../../crates/pqvcs-kernel/src/git.rs#L602) takes the Object_Format and the body, not the loose-object header. It scans bytes up to the first empty LF-terminated line. A line ends at LF and excludes that LF; nothing else is stripped. In particular, CRLF is not normalized, a line containing only spaces or CR is not empty, and bodies need not be UTF-8. The message is all bytes after the empty line, unchanged. It can be empty, can contain header-like text and need not end in LF.

A nonempty line must pass the rule for the current stage in this order:

| Stage | Accepted input | Failure (`InvalidValue` field) |
| --- | --- | --- |
| First line | `tree` followed by one ASCII space and the tree ID | `commit tree` for a missing prefix or bad ID |
| After tree | Zero or more `parent` lines, each with one space and a parent ID; preserve their order and allow repeats. The first non-parent line must start with `author ` | `commit parent` for a bad ID after `parent `; `commit author` if a non-parent line lacks `author ` |
| After author | A line beginning `committer ` | `commit committer` for a missing prefix |
| After committer | Optional lines as described below, then the empty line | See below |

The ID must fill the entire value and be exactly 40 or 64 ASCII hex digits as selected by Object_Format, accepting either case. Extra spaces, CR, a non-hex byte, or a wrong length make that ID invalid. The author and committer values are everything after their respective prefixes, possibly empty, with no identity or timezone validation. A continuation is not recognized during the required-header stages.

If the next header line has no LF, including if the body ends without the empty separator, the parser returns `Truncated`. If it reads an empty line before accepting the committer, it returns `InvalidValue` with field `commit headers` instead of applying the stage's nonempty-line rule.

After the committer:

- A line starting with ASCII space is a continuation. It is rejected with `InvalidValue` (`commit header continuation`) until at least one optional non-continuation line has been seen. Otherwise it is skipped, including additional continuation lines. A tab is not a continuation marker.
- On a non-continuation line a reserved header matches only if the whole line is its name or the name is immediately followed by ASCII space. `tree`, `parent`, `author` and `committer` are then rejected, with fields `commit tree`, `commit parent`, `commit author` and `commit committer`, respectively. Other lines are accepted even without a name/value separator; there is no general header grammar check.
- A matching `sor-change` line replaces any earlier claim. Its value is everything after `sor-change ` or empty for the bare name. It must be exactly 32 ASCII lowercase letters from `k` to `z` in the [M2 Change_ID text form](../m2/format.md#5-change-pqvcschangev1-and-the-change_id). Any malformed value (including non-UTF-8), or any continuation on that header, makes this claim absent, not a decode error. A later `sor-change` can replace it again. With no matching header the claim is absent; even a valid claim is unverified.

The parser derives `committer_time` from the second-to-last nonempty field of the committer value after splitting on Rust ASCII whitespace (space, HT, LF, FF and CR, not VT). It skips the last field without checking it. Fewer than two fields, invalid UTF-8 in the time field, or anything that fails unsigned decimal `u64` parsing gives no time, not a decode error. Decimal digits with an optional leading `+` are accepted if in range; negative values and overflow are not. The raw committer value is returned in either case.

The `sha1-fixed-commit` and `sha256-fixed-commit` examples in section 3 exercise the required headers, the Change_ID claim and the message separator. The parser does not verify Git signatures or the existence of any named object.

## 6. Git_Sync_Record (`pqvcs/gitsync/v1`)

Git-side state read back after a sync, and what its Operation added (Requirement 2.3).

| # | Field | Encoding | Meaning and decoder checks |
| --- | --- | --- | --- |
| 1 | object format | `u64` | 1 `sha1`, 2 `sha256` |
| 2 | head kind | `u64` | 1 attached, 2 detached, 3 unborn |
| 3 | head value | `bytes` | Ref name for 1 (attached) or 3 (unborn); raw commit Git_ID of the proper length for 2 (detached) |
| 4 | refs | `list` of (name `bytes`, Git_ID `bytes`) | Managed refs other than `HEAD`; strictly ascending by name bytes, no repeats |
| 5 | commits | `list<Object_ID>` | Git_Commit_Records added by this Operation, parents first |
| 6 | revisions | `list<Object_ID>` | Revisions created by this Operation, in creation order |

Attached `HEAD` names its ref; unborn `HEAD` names the ref that does not yet exist. A ref in field 4 must be `refs/heads/<name>` with a nonempty suffix, or `refs/sor/parked/<branch>/<n>` with a nonempty branch and a nonempty suffix of ASCII decimal digits. Split the parked suffix at its **last** slash, so the branch can itself contain slashes. The decoder does not parse the digits as an integer or apply Git's general refname rules. It does not apply this check to `HEAD` values of kinds 1 and 3, which are accepted as raw bytes. Nor does it check that `HEAD` agrees with the ref list.

An undefined object format or `HEAD` kind, an incorrect detached or ref Git_ID length, an invalid Object_ID, or a ref name outside the above rule is a decode error. The decoder checks ref order and then ref names after the end-of-record check. The writer's constructor sorts refs by name and refuses duplicates, invalid names and detached or ref Git_IDs of another format. Lists 5 and 6 are not sorted by Object_ID; the decoder preserves their order and checks only the encoding of each ID, not uniqueness, ancestry, object kind or existence. It does not require empty lists for unborn `HEAD`.

### Worked examples: SHA-1 sync records

In [vector `sync-records.txt`](../../crates/pqvcs-kernel/vectors/git/sync-records.txt), attached and detached `HEAD` have the same two refs and point to the same Git commit. The `commits` entry is the SHA-384 Object_ID of `commit-records.txt` case `sha1-exported-foreign`. The unborn case names a ref in `head_value` but all three lists are empty. The Revision digests are illustrative.

**Case `sha1-attached` (`sync-records.txt`).**

```hex sync-records.txt sha1-attached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000001         ; 1 object format: sha1
0000000000000001         ; 2 HEAD kind: attached
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ;   Git_ID
00000016 726566732f736f722f7061726b65642f6d61696e2f31 ;   ref name
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 fc1fa758d15b06a8093dcb32ffa9e9fa0f25546c5871c22ff5f11f477ecfbc8b44d3da968043d03f8083cf994d038c97 ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha1-attached sha384
bc27d97c12162e6c7d1355fae198f06fef5d607ccf2afc881a9ccf2748018500ba4656de69c77fa4a94f925b42ff8c99 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha1-attached sha512
e396bcdf854cea6d5e47418cd3fd257afa16e5954472c3ee1bacc3db4f098896d38eccf9f70884e5b263797767e3cf151fb454ccf8543ff6e442f6c78467f8ef ; SHA-512 Object_ID digest
```

**Case `sha1-detached` (`sync-records.txt`).**

```hex sync-records.txt sha1-detached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000001         ; 1 object format: sha1
0000000000000002         ; 2 HEAD kind: detached
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ; 3 HEAD Git_ID
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ;   Git_ID
00000016 726566732f736f722f7061726b65642f6d61696e2f31 ;   ref name
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 fc1fa758d15b06a8093dcb32ffa9e9fa0f25546c5871c22ff5f11f477ecfbc8b44d3da968043d03f8083cf994d038c97 ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha1-detached sha384
3729f3fbae2c064541f02ff026cbbd978586cc634db5dbb4729dda659f9df157ef909c511c3c773b3f485e867ce8c8e0 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha1-detached sha512
bc7ff781121447e49a82207309597a92f45c64eb696135fdce8e32764886f2396d1d9909cd57b28b2b15f63385965fc739660de17dd11c0efc9b51a7c7d063e2 ; SHA-512 Object_ID digest
```

**Case `sha1-unborn` (`sync-records.txt`).**

```hex sync-records.txt sha1-unborn encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000001         ; 1 object format: sha1
0000000000000003         ; 2 HEAD kind: unborn
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000000                 ; 4 managed ref count
00000000                 ; 5 Git_Commit_Record count
00000000                 ; 6 Revision count
```

```hex sync-records.txt sha1-unborn sha384
177f8ce9c9ebb345c9cf8f96298cf7c154a8facf78f139f0b9961d04e594369ff2963f81ff4979712f8385fd64a96a39 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha1-unborn sha512
da78c9112f351f3f2bdf3cb4dedeb18ea17b3befeede68bad14fa8551ccfa1651e08c52150e7142acc9b03ec3b300e3759ffd9a9ee40dfb636d3238427078b3c ; SHA-512 Object_ID digest
```

### Worked examples: SHA-256 sync records

The corresponding `sync-records.txt` cases use the SHA-256 Git_ID in the ref list and for detached `HEAD`. The `commits` entry when present is the SHA-384 Object_ID of `commit-records.txt` case `sha256-exported-foreign`.

**Case `sha256-attached` (`sync-records.txt`).**

```hex sync-records.txt sha256-attached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000002         ; 1 object format: sha256
0000000000000001         ; 2 HEAD kind: attached
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ;   Git_ID
00000016 726566732f736f722f7061726b65642f6d61696e2f31 ;   ref name
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 2a4b495439a3395fafc79500517456b98c23251158d58f82af4c8ba8b548990742ec6fb07226fbe1e81021f71b7255a3 ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha256-attached sha384
047121c80a46371547b2612ae5857726ea3f4bcf051eead12dbe8c6c872b7a9219103b467130f1bd656ecd76aa15054f ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha256-attached sha512
e17d2808d88484a52d236a1ae2ba3bbd891d36fcdbba02f31d2706d718c7f983030a68ec3e1074d5c2fcdb38968ab0e237085a45e88d844f02dc9e41bcebd9cf ; SHA-512 Object_ID digest
```

**Case `sha256-detached` (`sync-records.txt`).**

```hex sync-records.txt sha256-detached encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000002         ; 1 object format: sha256
0000000000000002         ; 2 HEAD kind: detached
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; 3 HEAD Git_ID
00000002                 ; 4 managed ref count
0000000f 726566732f68656164732f6d61696e ;   ref name
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ;   Git_ID
00000016 726566732f736f722f7061726b65642f6d61696e2f31 ;   ref name
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ;   Git_ID
00000001                 ; 5 Git_Commit_Record count
00000006 736861333834    ;   Git_Commit_Record Object_ID: hash algorithm
00000030 2a4b495439a3395fafc79500517456b98c23251158d58f82af4c8ba8b548990742ec6fb07226fbe1e81021f71b7255a3 ;   Git_Commit_Record Object_ID: digest
00000001                 ; 6 Revision count
00000006 736861333834    ;   Revision Object_ID: hash algorithm
00000030 444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444 ;   Revision Object_ID: digest
```

```hex sync-records.txt sha256-detached sha384
94d039bc460a8e0a56d9083ea654d245094885facba5a8f417dbf1fc52f057b4d9d5cec956c031bc82a232fa455f68de ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha256-detached sha512
102e7d898dcb71ebfc12b05b074f60108c248d9504dfb8f02310602d8c4483cb1dffa9a5dbe7ae34486a73a048b7fb0f991af17a7bf816235b06a6ac58c241e3 ; SHA-512 Object_ID digest
```

**Case `sha256-unborn` (`sync-records.txt`).**

```hex sync-records.txt sha256-unborn encoding
70717663732f67697473796e632f763100 ; domain tag pqvcs/gitsync/v1, then NUL
0000000000000002         ; 1 object format: sha256
0000000000000003         ; 2 HEAD kind: unborn
0000000f 726566732f68656164732f6d61696e ; 3 HEAD ref name
00000000                 ; 4 managed ref count
00000000                 ; 5 Git_Commit_Record count
00000000                 ; 6 Revision count
```

```hex sync-records.txt sha256-unborn sha384
bc0cf692d21fdf45eaf2514b1ae99e657f3dc508450a8cbe0bc923e16ad5d9a84be53abf6244333ab5ad4f18c420e368 ; SHA-384 Object_ID digest
```

```hex sync-records.txt sha256-unborn sha512
9c13e23d87a5d07e6ed32d6f1826cb17379e3deda800cdf60129c4a49731f0b43478d2113b05524732bbbd8d56186d67e017141b2d8f35e8e3dc2c96aa3da671 ; SHA-512 Object_ID digest
```

## 7. Git_Link (`pqvcs/gitlink/v1`) and Entry_Kind 6

A Git_Link holds a submodule's commit ID (Requirement 2.4):

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | object format | `u64` | 1 `sha1`, 2 `sha256` |
| 2 | Git_ID | `bytes` | Raw commit ID of the proper length; the referenced Git object is not read |

M3 adds one kind to the [M2 Tree](../m2/format.md#3-tree-pqvcstreev1) (Requirement 2.5):

| Code | Entry_Kind | Target | Git tree mode |
| --- | --- | --- | --- |
| 6 | submodule | Object_ID of a Git_Link | `160000` (octal) |

The Tree decoder accepts any well-formed target Object_ID for kind 6, without reading the target or requiring its tag to be `pqvcs/gitlink/v1`. A verifier must not reject such a Tree as malformed just because the target has a different kind; checkout treats a non-Git_Link target as a kind mismatch. An M2 reader rejects the new kind. The kernel's shared kind decoder also accepts kind 6 with a present Object_ID on a [Conflict side](../m2/format.md#7-conflict-pqvcsconflictv1).

### Worked examples: submodule IDs and a Tree entry

In [vector `links.txt`](../../crates/pqvcs-kernel/vectors/git/links.txt), each link holds the ID of the `object-ids.txt` fixed commit of its format. In [vector `tree-submodule.txt`](../../crates/pqvcs-kernel/vectors/git/tree-submodule.txt), the `module` entry names the SHA-384 Object_ID from `links.txt` case `sha1`: it stores the link object's ID, not the Git_ID inside it.

**Case `sha1` (`links.txt`).**

```hex links.txt sha1 encoding
70717663732f6769746c696e6b2f763100 ; domain tag pqvcs/gitlink/v1, then NUL
0000000000000001         ; 1 object format: sha1
00000014 3a7d9a73774c724831623954aa6f7b362e859710 ; 2 submodule commit Git_ID
```

```hex links.txt sha1 sha384
3779a75d2f1c1e9282f11b094dd487a17a6e104c3652fe8f36a78c7cf68574287384775fb34b4434a8c42db7a91351d7 ; SHA-384 Object_ID digest
```

```hex links.txt sha1 sha512
d957c62f128868151322d7e0792b92fa08167deba032b996958ab2b39cf5a03fb3547ed8285af6c568118e7f0e7d206d86338a664af6c998f1ef7ea81018e35e ; SHA-512 Object_ID digest
```

**Case `sha256` (`links.txt`).**

```hex links.txt sha256 encoding
70717663732f6769746c696e6b2f763100 ; domain tag pqvcs/gitlink/v1, then NUL
0000000000000002         ; 1 object format: sha256
00000020 8fad349d2214641b893d2ce5cb37d4b3ec3077f9de96de0198c2f9239ea96ca6 ; 2 submodule commit Git_ID
```

```hex links.txt sha256 sha384
953e619f5bc28d2e0a08b43629836591e695af0d73571b754f6017094d7519000642476f8cce0ed38c4c3716ee6a4996 ; SHA-384 Object_ID digest
```

```hex links.txt sha256 sha512
f92508197408f46af300d2bfeca6496cca67dbc8efec35e29ce0cf5f64201b4ee01f8abb1b9f0ff7700dbe9c29441fa0f23fdda507e3e3c442d3258fbe93c918 ; SHA-512 Object_ID digest
```

**Case `submodule` (`tree-submodule.txt`).**

```hex tree-submodule.txt submodule encoding
70717663732f747265652f763100 ; domain tag pqvcs/tree/v1, then NUL
00000001                 ; entry count
00000006 6d6f64756c65    ;   entry name: module
0000000000000006         ;   Entry_Kind 6: submodule
00000006 736861333834    ;   Git_Link target Object_ID: hash algorithm
00000030 3779a75d2f1c1e9282f11b094dd487a17a6e104c3652fe8f36a78c7cf68574287384775fb34b4434a8c42db7a91351d7 ;   Git_Link target Object_ID: digest
```

```hex tree-submodule.txt submodule sha384
2cbf95e10e48d1ca488ab8dbb47601887940fb8f5f4065e964a1900047f863b28c9cd9e9bc6826de9c5f4f47f3cf36e0 ; SHA-384 Object_ID digest
```

```hex tree-submodule.txt submodule sha512
d5e077ac863cb9d3fab17ff2dbaf272a37e093b2c7672c3f63aa588a9817870db262f43140e05769445974879e5eff19e5159fcf8c7d9df3746ce809307f6bb9 ; SHA-512 Object_ID digest
```

## 8. Operation types

These are new values of `operation type` in the unchanged [M1 Local_Operation_Record](../format-spec/04-signed-records.md#49-local-operation-record). They extend the [M2 Operation table](../m2/format.md#operation-types) (Requirements 2.6, 15.3):

| Type | Signer | Inputs | Outputs |
| --- | --- | --- | --- |
| 11 git import (`GIT_IMPORT`) | Device or Agent | [previous View] | [View, Git_Sync_Record] |
| 12 git export (`GIT_EXPORT`) | Device or Agent | [previous View] | [View (unchanged), Git_Sync_Record] |

The second output names the sync object, not a Revision. Use that object's `commits` and `revisions` lists to find what the Operation added. The generic kernel payload decoder reads the type as a `u64`; it does not enforce the bridge's input, output or unchanged-View rules. Index rescue uses the unchanged [M2 rescue Operation](../m2/format.md#operation-types).

### Worked examples: import then export

[Vector `operations.txt`](../../crates/pqvcs-kernel/vectors/git/operations.txt) contains payloads only, with fixed device and View fields. The import changes the View and names `sync-records.txt` case `sha1-attached`. The export takes the import's output View as its input, outputs the same View and names `sha1-detached`. The `previous` field in the export is the import's SHA-384 Op_ID; neither hash includes a signature. The `sha384` and `sha512` blocks give payload digests, not Git_IDs.

**Case `git-import` (`operations.txt`).**

```hex operations.txt git-import encoding
70717663732f6c6f63616c6f702f763100 ; domain tag pqvcs/localop/v1, then NUL
00000017 70717663732d70726f66696c652d7374726963742d7631 ; H2 profile ID
00000009 4d4c2d4453412d3837 ; H3 signature algorithm ID
00000001                 ; H4 component Key_ID count
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ;    device component Key_ID
000000000000000b         ; 1 Operation type: git import
00000010 736f722d7265706f2d69642d30303031 ; 2 repository ID
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ; 3 device signer Key_ID
00000000                 ; 4 delegation: absent
00000000                 ; 5 agent run: absent
00000030 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000 ; 6 previous: first Operation
00000001                 ; 7 input count
00000006 736861333834    ;   previous View Object_ID: hash algorithm
00000030 101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010 ;   previous View Object_ID: digest
00000002                 ; 8 output count
00000006 736861333834    ;   changed View Object_ID: hash algorithm
00000030 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 ;   changed View Object_ID: digest
00000006 736861333834    ;   Git_Sync_Record Object_ID: hash algorithm
00000030 bc27d97c12162e6c7d1355fae198f06fef5d607ccf2afc881a9ccf2748018500ba4656de69c77fa4a94f925b42ff8c99 ;   Git_Sync_Record Object_ID: digest
000001a249f01300         ; 9 client time
```

```hex operations.txt git-import sha384
954068af4b9cf880dbed17c9ed91f86f1415256512f7ff618f21f8c89179d9b99e519542b051d10f7eb767c41dd74e3a ; SHA-384 Op_ID digest
```

```hex operations.txt git-import sha512
04da8e4346e3fc01a2b9eff2932971d4a15e30912526232de67bf74c622bd334cc62faacbd8fe820dd4fb73a94bcf3a734d321978c0fc9f23e687312de5462fb ; SHA-512 Op_ID digest
```

**Case `git-export` (`operations.txt`).**

```hex operations.txt git-export encoding
70717663732f6c6f63616c6f702f763100 ; domain tag pqvcs/localop/v1, then NUL
00000017 70717663732d70726f66696c652d7374726963742d7631 ; H2 profile ID
00000009 4d4c2d4453412d3837 ; H3 signature algorithm ID
00000001                 ; H4 component Key_ID count
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ;    device component Key_ID
000000000000000c         ; 1 Operation type: git export
00000010 736f722d7265706f2d69642d30303031 ; 2 repository ID
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394 ; 3 device signer Key_ID
00000000                 ; 4 delegation: absent
00000000                 ; 5 agent run: absent
00000030 954068af4b9cf880dbed17c9ed91f86f1415256512f7ff618f21f8c89179d9b99e519542b051d10f7eb767c41dd74e3a ; 6 previous: git import Op_ID
00000001                 ; 7 input count
00000006 736861333834    ;   previous View Object_ID: hash algorithm
00000030 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 ;   previous View Object_ID: digest
00000002                 ; 8 output count
00000006 736861333834    ;   unchanged View Object_ID: hash algorithm
00000030 111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111 ;   unchanged View Object_ID: digest
00000006 736861333834    ;   Git_Sync_Record Object_ID: hash algorithm
00000030 3729f3fbae2c064541f02ff026cbbd978586cc634db5dbb4729dda659f9df157ef909c511c3c773b3f485e867ce8c8e0 ;   Git_Sync_Record Object_ID: digest
000001a249f016e8         ; 9 client time
```

```hex operations.txt git-export sha384
4072a87acde24a8dda5a9cb2fe969f3d2b166baf01b376f189dcf60eb5e89af8c633cd7326345ec95bc211257c167450 ; SHA-384 Op_ID digest
```

```hex operations.txt git-export sha512
9f88df9b7e941d00066052fddcf8ba9d3d77c6779019dcebe331cfb9fa15335d75442404ed0cb3d3ca48aea37bc69762ab7618b17e83d7446bde0eae783ac784 ; SHA-512 Op_ID digest
```

## 9. Local bridge files (design)

The [M3 Data Models](../../.kiro/specs/m3-colocated-git/design.md#data-models) also specify these local files. They are not canonical objects or inputs to offline verification. The CLI readers and writers for these layouts are not in this snapshot.

| File | Text layout | Notes |
| --- | --- | --- |
| `.sor/git/config` | `format = 1`, then `object_format = sha1` or `object_format = sha256` | `key = value` lines with LF endings; unknown and repeated keys refused |
| `.sor/git/export-pending` | `sync = <planned Git_Sync_Record Object_ID>`, `from = <previous Git_Sync_Record Object_ID or none>`, `before-head = attached\|unborn <hex ref>` or `detached <hex Git_ID>`, one `before-ref = <hex ref> <hex Git_ID or none>` per ref in the transaction, `rescue = <Object_ID>` with `rescue-tree = <hex Git tree ID>` once a rescue is taken, then optionally `index = pending` | Local export recovery marker; recovery replays a ref or `HEAD` only while it still holds its `before-` value |
| `.sor/git/config-cache` | `key = value` lines of parsed values, plus one `file = <size> <mtime ns> <escaped path>` line per configuration file | Rebuildable; an unparseable cache is ignored and rewritten. The design also calls for the Git version and binary path, size and modification time, but does not define all cache keys or the path escaping |

## 10. How the worked examples were checked

All 27 cases in the six vector files are shown (Requirements 2.10, 19.2). The worked blocks and known-answer table were compared with the named fields byte for byte. The object and payload digests were recomputed over the canonical encodings; the Git_IDs were recomputed over the Git object headers and bodies and checked with `git hash-object`. The cross-references between the vectors were checked separately. The repository's [golden tests](../../crates/pqvcs-kernel/tests/golden_git.rs) check the vectors against both the reference encoder and the kernel; they do not read this document.
