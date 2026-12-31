# 5. Logs, Merkle trees, checkpoints and certificates (DRAFT)

> **Status: DRAFT.** Not frozen until M8. Source of truth:
> `crates/pqvcs-kernel/src/log/`, `merkle.rs`, `root.rs`.

A log is an append-only list of entries numbered from 0. M1 has two kinds:

| Log kind | Accepts | Identity_Position of an entry |
| --- | --- | --- |
| repository log | action and delegation records | the identity log's size when the entry was accepted |
| identity log | identity and approval records | the entry's own index |

Any other record type in a log is rejected with `UnknownRecord` (Req. 9.11).
Every entry of a log MUST declare the log's profile (Req. 9.5), and the log
uses one hash algorithm `H` for Entry_IDs, envelope hashes and its Merkle tree.

Each entry has three layers:

| Layer | Made by | Contents |
| --- | --- | --- |
| signed payload and signature | the client | [chapter 4](04-signed-records.md) |
| server envelope | the log owner, when it accepts the entry | 5.1 |
| proofs and checkpoints | the log owner, after batching | 5.4 to 5.7 |

## 5.1 Server envelope

Tag `pqvcs/envelope/v1`. Not signed by the client (Req. 9.1, 9.2).

| # | Field | Encoding | Value |
| --- | --- | --- | --- |
| 1 | log index | `u64` | the entry's position, from 0 |
| 2 | previous entry hash | `bytes` | `H(encoded envelope of entry index − 1)`; for index 0, `H`'s all-zero hash |
| 3 | Entry_ID | `bytes` | `H(payload)` |
| 4 | signature hash | `bytes` | `H(signature bytes)`, the raw signature bytes only, not the algorithm ID |
| 5 | server time | `u64` | when the log owner accepted the entry; authoritative for time checks |
| 6 | Identity_Position | `u64` | see the table above |
| 7 | merge record | `bytes`, empty = absent | always absent in M1 |

The envelope decoder checks structure only. It does not check hash lengths;
the verifier compares fields 2 to 4 with values it computes
([6.2](06-verifier.md#62-checks-common-to-every-log-entry)). The signature
hash is the only value in the format that commits to signature bytes
([4.3](04-signed-records.md#43-the-signature-bytes-rule-e1)). The encoded
envelope is the entry's Merkle leaf.

The merge record is reserved for M4. An M1 verifier MUST reject an envelope
whose merge record is present.

Vector: `vectors/log/envelope.txt`. Its payloads and signatures are short
ASCII stand-ins (`"payload zero"`, `"signature zero"`), because the envelope
treats them as opaque. Each case also gives `entry_hash = H(encoding)`, the
next entry's previous entry hash, and `leaf_hash = H(0x00 || encoding)`.

### Worked example: `sha384-first`

202 bytes:

```text
offset  bytes                                   field
0000    "pqvcs/envelope/v1" 00                  tag (18 bytes)
0012    00 00 00 00 00 00 00 00                 1 index 0
001a    00 00 00 30 00 00 ... 00                2 previous entry hash: 48 zero bytes
004e    00 00 00 30 08 85 40 cd ... 12 80 f2 8e 3 Entry_ID = SHA-384("payload zero")
0082    00 00 00 30 b3 dc 46 ff ... ae 9b 9f    4 SHA-384("signature zero")
00b6    00 00 01 a3 18 5c 50 00                 5 server time 1,800,000,000,000
00be    00 00 00 00 00 00 00 00                 6 Identity_Position 0
00c6    00 00 00 00                             7 no merge record
00ca    (end)
```

`entry_hash` is `b74b453b...3b0cc1d0`, and `sha384-second` carries exactly
that as its previous entry hash.

## 5.2 Stored entry

Tag `pqvcs/storedentry/v1`. What a log stores for each entry.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | envelope | `bytes`: the canonical envelope (5.1) | none at this layer |
| 2 | payload | `bytes`: the signed payload | none at this layer |
| 3 | signature algorithm ID | `bytes` | a known algorithm ID (3.2), checked after the record is read |
| 4 | signature | `bytes` | none at this layer |

The stored entry is a container. It is not hashed by the log, and the Merkle
leaf is the envelope alone, not the stored entry.

Vector: `vectors/log/stored-entry.txt` (stand-in contents, as for envelopes).

## 5.3 Log file (file-backed storage)

A log file stores one frame per entry, in index order, followed by optional
pre-allocated zero bytes:

| Part | Encoding |
| --- | --- |
| length | `u32`: the length `n` of the stored entry encoding |
| stored entry | `n` bytes: the canonical stored entry (5.2) |
| checksum | `u32`: CRC32C of the `n` stored-entry bytes |

CRC32C is the Castagnoli CRC (reflected polynomial `0x82F63B78`, initial value
and final XOR `0xFFFFFFFF`), stored big-endian. It only detects torn writes;
integrity comes from the hash chain.

`FileLogStorage` grows log files in pre-zeroed extents (by default
progressively from 1 MiB, doubling up to 8 MiB, or in fixed-size extents via
`open_with_extent_size`) so that appends inside an extent do not change file
size on disk.

A reader MUST check each frame's CRC and that its body decodes as a stored
entry, accepting trailing all-zero bytes after the last good frame as valid
pre-allocated space. A writer MUST flush each frame to stable storage before
reporting the entry accepted. On reopening (`TailRule::M1Preallocated`):

- Trailing all-zero bytes after the last good frame are valid pre-allocated
  space: nothing is copied, no sidecar is created, and the file is not
  truncated.
- An incomplete frame or a complete final frame whose CRC fails, followed only
  by zero bytes to EOF, is an **unacknowledged tail**. The kernel copies only
  its non-zero prefix (from the end of the last good frame through the last
  non-zero byte of the torn frame) to a sidecar file named
  `<log file name>.discarded-<unix-ms>-<offset>`, flushes the sidecar (and its
  parent directory on platforms that support directory sync), overwrites that
  torn span in place with zero bytes, and syncs the log file without shrinking
  it.
- Any bad frame followed by non-zero bytes is corruption
  (`KernelError::Corrupt`, reported with its index): no sidecar is created and
  the log file is left unchanged.

### Worked example: frame of the `ascii` stored entry

78 bytes:

```text
offset  bytes                                   field
0000    00 00 00 46                             frame length 70
0004    "pqvcs/storedentry/v1" 00               tag (21 bytes)
0019    00 00 00 08 "envelope"                  1 envelope (stand-in)
0025    00 00 00 07 "payload"                   2 payload (stand-in)
0030    00 00 00 09 "ML-DSA-87"                 3 signature algorithm ID
003d    00 00 00 09 "signature"                 4 signature (stand-in)
004a    4b bb a4 18                             CRC32C of bytes 0004..0049
004e    (end)
```

The `empty` case shows that empty envelope, payload and signature fields are
still four-byte lengths, and that its CRC is `47c9fe40`.

## 5.4 Merkle tree and proofs

The tree follows RFC 9162 section 2.1, with `H` the log's hash (Req. 10.1 to
10.8):

```text
leaf hash  = H(0x00 || encoded envelope)
node hash  = H(0x01 || left || right)
MTH({})    = H("")                         (the empty string)
MTH({d0})  = leaf hash of d0
MTH(D[n])  = H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))  for n > 1,
             k = the largest power of two less than n
```

The leaves are the encoded envelopes in index order. The empty-tree root for
SHA-384 is `38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b`.

**Inclusion proofs** are RFC 9162 audit paths (section 2.1.3): a list of
hashes. To check that `leaf_hash` is at `index` in a tree of `size` with root
`root` (section 2.1.3.2):

```text
reject if index >= size                          (IndexOutOfRange)
reject if leaf_hash, root or any proof hash
       is not H's length                          (HashLength)
fn = index; sn = size - 1; r = leaf_hash
for each p in proof:
    if sn == 0: reject                            (WrongLength)
    if fn is odd or fn == sn:
        r = H(0x01 || p || r)
        while fn is even and fn != 0: fn >>= 1; sn >>= 1
    else:
        r = H(0x01 || r || p)
    fn >>= 1; sn >>= 1
reject unless sn == 0                             (WrongLength)
accept iff r == root                              (RootMismatch)
```

**Consistency proofs** follow section 2.1.4. To check a proof from
`(old_size, old_root)` to `(new_size, new_root)` (section 2.1.4.2):

```text
reject unless 1 <= old_size <= new_size          (InvalidSizes)
reject if a root or proof hash is not H's length (HashLength)
if old_size == new_size:
    accept iff proof is empty and old_root == new_root
path = [old_root] + proof   if old_size is a power of two
       proof                otherwise
fn = old_size - 1; sn = new_size - 1
while fn is odd: fn >>= 1; sn >>= 1
fr = sr = path[0]            (reject if path is empty: WrongLength)
for each c in path[1:]:
    if sn == 0: reject                            (WrongLength)
    if fn is odd or fn == sn:
        fr = H(0x01 || c || fr); sr = H(0x01 || c || sr)
        while fn is even and fn != 0: fn >>= 1; sn >>= 1
    else:
        sr = H(0x01 || sr || c)
    fn >>= 1; sn >>= 1
reject unless sn == 0                             (WrongLength)
accept iff fr == old_root and sr == new_root      (RootMismatch)
```

M1 defines no byte encoding for a proof; a proof is passed as a list of
hashes. A future container will most likely use `list<bytes>`.

### Worked example: a two-leaf root

The leaf hashes of `sha384-first` and `sha384-second` in `envelope.txt` are
`e28bde2e...31454e2d` and `c51edb6f...e104373e`. The root of the two-entry
tree is

```text
SHA-384(0x01 || e28bde2e...31454e2d || c51edb6f...e104373e)
  = 7c064138a5af3fff50acf6f7304d167a2321ead41fbccef38b7f6e9f2db150ab3b4df0607b88a632e6eaf131de6a4cad
```

which is the `root_hash` of the two-entry checkpoints in `checkpoint.txt`.

## 5.5 Checkpoint

Tag `pqvcs/checkpoint/v1`. A signed record: the [signed header](04-signed-records.md#41-signed-header)
of the Log_Key, then:

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| 1 | log ID | `bytes` | none (may be empty) |
| 2 | tree size | `u64` | none |
| 3 | root hash | `bytes` | none at decode |
| 4 | time | `u64` | none |
| 5 | log Key_ID | `bytes` | exactly 48 |

A checkpoint states that the log `log ID` had `tree size` entries with Merkle
root `root hash` at `time`, signed by the Log_Key (Req. 10.9). The Log_Key's
profile MUST be the log's profile; a log refuses to close a batch with a key
of the other profile. An empty log has a checkpoint of size 0 over `H("")`.

Checking a checkpoint is in [6.8](06-verifier.md#68-checkpoints).

Vector: `vectors/log/checkpoint.txt`.

### Worked example: `strict-empty-log`

240 bytes:

```text
offset  bytes                                   field
0000    "pqvcs/checkpoint/v1" 00                H1 (20 bytes)
0014    00 00 00 17 "pqvcs-profile-strict-v1"   H2
002f    00 00 00 09 "ML-DSA-87"                 H3
003c    00 00 00 01 00 00 00 30 4e 58 59 bc ... H4: the strict Key_ID
0074    00 00 00 00                             1 empty log ID
0078    00 00 00 00 00 00 00 00                 2 tree size 0
0080    00 00 00 30 38 b0 60 a7 ... 98 b9 5b    3 SHA-384("")
00b4    00 00 00 00 00 00 00 00                 4 time 0
00bc    00 00 00 30 4e 58 59 bc ... ac 36 33 94 5 log Key_ID
00f0    (end)
```

## 5.6 Log-key certificate

Tag `pqvcs/logkeycert/v1`. Not a signed record: it has no signed header. The
root signs its [digest](#57-root-digest) instead (Req. 10.10, 13.6).

| # | Field | Encoding |
| --- | --- | --- |
| 1 | log Key_ID | `bytes`, exactly 48 |
| 2 | log public key | Typed_Public_Key ([3.4](03-keys-and-signatures.md#34-typed-public-keys)) |
| 3 | profile ID | `bytes`: a known profile ID |
| 4 | not-before | `u64` |
| 5 | not-after | `u64` |
| 6 | root Key_ID | `bytes`, exactly 48 |

A decoder MUST decode the typed key as it reads it, then, after the whole
record, check that fields 1 and 6 are 48 bytes, field 3 is a known profile,
the key's profile equals field 3, and the key's Key_ID equals field 1. Any
failure is `InvalidValue`. Fields 1 and 3 repeat what the key implies, so a
certificate cannot name one key and carry another.

The decoder does not check `not-before <= not-after`; an issuer MUST refuse
to sign a certificate whose period ends before it starts, and a reversed
period simply contains no time.

The certificate names no log (open point E17): a certified key can sign a
checkpoint for any log ID.

Vector: `vectors/root/log-key-cert.txt`. The root Key_ID there is a
placeholder (48 × `0x11`).

### Worked example: `strict`

2,776 bytes:

```text
offset  bytes                                   field
0000    "pqvcs/logkeycert/v1" 00                tag (20 bytes)
0014    00 00 00 30 4e 58 59 bc ... ac 36 33 94 1 log Key_ID
0048    00 00 00 09 "ML-DSA-87"                 2 algorithm ID
0055    00 00 0a 20 98 3e 14 eb ...             2 key (2,592 bytes)
0a79    00 00 00 17 "pqvcs-profile-strict-v1"   3 profile ID
0a94    00 00 01 8b cf e5 68 00                 4 not-before 1,700,000,000,000
0a9c    00 00 01 8b d5 0b c4 00                 5 not-after  1,700,086,400,000
0aa4    00 00 00 30 11 11 ... 11                6 root Key_ID (placeholder)
0ad8    (end)
```

## 5.7 Root digest

The root signs a 48-byte digest of the certificate, never the certificate
itself:

```text
digest = SHA-384( "pqvcs/rootdigest/v1" || 0x00 || enc(certificate encoding) )
```

That is, the `pqvcs/rootdigest/v1` tag followed by the certificate bytes as
one byte string. SHA-384 is fixed, whatever the log's hash.

The digest is the message the root key signs under its own algorithm
([3.7](03-keys-and-signatures.md#37-composite-signatures-rfc-10073),
[3.9](03-keys-and-signatures.md#39-strict-signatures)): for a composite root,
`M' = PREFIX || LABEL || 0x00 || SHA-512(digest)`; for a strict root, ML-DSA-87
over the digest. The root signature has no signed header; the certificate's
root Key_ID, inside the digest, names the root.

M1's root signer interface also returns a one-time key index for stateful
schemes (LMS, XMSS). M1 builds only a composite test root, which returns none,
and defines no encoding for the index. M1 also defines no container that
holds a certificate together with its root signature. Both are M4 work.

For the `strict` certificate above, the digest input starts
`70717663732f726f6f746469676573742f763100 00000ad8` (tag, then the length
2,776), is 2,800 bytes long, and hashes to
`18f0b8c9ad46f51d46ac037e63d7cebe5e5139c980d18fb3cda929e8498f5940f70fd02b2093a6e74a3f45440fe7803d`.
