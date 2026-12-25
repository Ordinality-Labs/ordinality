# Signing on-ramp formats (DRAFT)

> **Status: DRAFT (Dec 6, 2026).** The formats `pqvcs-sign` writes and checks. Like the rest of the [file-format specification](../format-spec/README.md), they are not frozen yet, and any byte layout may still change before 1.0. Nothing has been published in these formats yet.

This document defines three records and the checks a verifier makes, so that an independent verifier can be written from it and the [core file-format specification](../format-spec/README.md) alone:

| Record | Domain tag | Signed? | Where it lives |
| --- | --- | --- | --- |
| Artifact_Statement | `pqvcs/artifactsig/v1` | Yes | Inside a Signature_File |
| Signature_File | `pqvcs/artifactsigfile/v1` | No (a container) | `<file>.pqsig`, next to the signed file |
| Secret_Key | `pqvcs/secretkey/v1` | No (a container) | A CI secret or a key file, as Secret_Key_Text |

Sources, highest first: the kernel code (`crates/pqvcs-kernel/src/artifact.rs`, `crates/pqvcs-kernel/src/crypto/secret.rs`) and the golden vectors in `crates/pqvcs-kernel/vectors/onramp/`. Every worked example below is checked against those vector files byte for byte by `crates/pqvcs-sign/tests/integration/format_doc.rs`.

## 1. Conventions

Everything uses the core canonical encoding ([01-encoding.md](../format-spec/01-encoding.md)) and its notation:

- A record starts with its domain tag's ASCII bytes and one `0x00` byte, then its fields in the order given, with no padding or separators.
- `bytes` is a 4-byte big-endian length, then the bytes. `u64` is 8 bytes, big-endian. `list<T>` is a 4-byte count, then the items. `enc(x)` is `x` written as `bytes`.
- An absent optional field is a zero-length `bytes` (`00000000`).
- The core decoder rules apply unchanged: trailing bytes, a truncated record, an unknown domain tag and an oversized length prefix are each an error ([01-encoding.md, 1.2](../format-spec/01-encoding.md#12-decoder-rules)).
- Profiles, algorithm IDs, public key encodings, Typed_Public_Keys, Key_IDs and the composite and strict signature rules are those of [03-keys-and-signatures.md](../format-spec/03-keys-and-signatures.md). The signed header is that of [04-signed-records.md, 4.1](../format-spec/04-signed-records.md#41-signed-header).

In the worked examples, each line is hex bytes, or `{field}` for the value of that field in the named vector file, followed by `;` and a comment. The lines, joined, are exactly the named field of the vector file. A block marked `contains` is a contiguous part of that field.

## 2. Artifact_Digest

The Artifact_Digest is the plain SHA-384 or SHA-512 of the file's bytes, with no domain tag and no length prefix. It equals the output of `sha384sum` or `sha512sum`.

Its text form is the hash name, a colon and the lowercase hex digest: `sha384:<96 hex digits>` or `sha512:<128 hex digits>`. A reader accepts only that form.

## 3. Artifact_Statement (`pqvcs/artifactsig/v1`)

The record a signer signs. It is a core signed payload: the signed header, then these fields.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| H1 | domain tag | `"pqvcs/artifactsig/v1"` then `0x00` | |
| H2 | profile ID | `bytes` | a known profile |
| H3 | algorithm ID | `bytes` | a known algorithm of the H2 profile |
| H4 | component Key_IDs | `list<bytes>` | as in [04-signed-records.md, 4.1](../format-spec/04-signed-records.md#41-signed-header) |
| 1 | signer public key | Typed_Public_Key: `bytes` algorithm ID, `bytes` key | its profile is H2, its algorithm is H3, and its component Key_IDs equal H4 |
| 2 | artifact digest | `bytes` hash name, `bytes` digest | the name is `sha384` (48-byte digest) or `sha512` (64-byte digest) |
| 3 | artifact length | `u64` | |
| 4 | artifact name | `bytes`, absent allowed | at most 4,096 bytes |
| 5 | source repository | `bytes`, absent allowed | at most 4,096 bytes |
| 6 | source revision | `bytes`, absent allowed | at most 4,096 bytes |
| 7 | release tag | `bytes`, absent allowed | at most 4,096 bytes |
| 8 | CI run | `bytes`, absent allowed | at most 4,096 bytes |
| 9 | signing time | `u64`, milliseconds since the Unix epoch, UTC | |

- The artifact name is the file's name without directories.
- Fields 4 to 9 are the **Claims**. They are statements by the signer, and nothing checks them except the name and optional repository, revision, tag and CI run checks in section 6.
- A present claim is never empty: an encoder MUST refuse a zero-length claim, because it would encode the same as an absent one.
- An encoder MUST refuse, and a decoder MUST reject, a claim longer than 4,096 bytes.

**Statement_ID.** `H(statement bytes)`, where `H` is the field 2 hash algorithm, rendered like an Object_ID: `sha384:<hex>` or `sha512:<hex>`. It is the core Entry_ID of the statement under that algorithm. It never covers signature bytes.

### Worked example: a strict statement with every claim absent

Vector `statement-strict-no-claims.txt`: the strict RFC 10073 Appendix E test key signs a 48-byte artifact with SHA-384, no claims and time 0. The strict key's only component Key_ID is its Key_ID.

```hex statement-strict-no-claims.txt statement
70717663732f61727469666163747369672f763100               ; H1 domain tag "pqvcs/artifactsig/v1", then 0x00
00000017 70717663732d70726f66696c652d7374726963742d7631  ; H2 enc("pqvcs-profile-strict-v1")
00000009 4d4c2d4453412d3837                              ; H3 enc("ML-DSA-87")
00000001 00000030 {key_id}                               ; H4 list of 1 component Key_ID (48 bytes)
00000009 4d4c2d4453412d3837                              ; 1 signer key: enc(algorithm ID)
00000a20 {pk}                                            ; 1 signer key: enc(ML-DSA-87 public key, 2,592 bytes)
00000006 736861333834                                    ; 2 enc("sha384")
00000030 {digest}                                        ; 2 enc(48-byte digest)
{length}                                                 ; 3 u64 length: 48 bytes
00000000                                                 ; 4 name: absent
00000000                                                 ; 5 repository: absent
00000000                                                 ; 6 revision: absent
00000000                                                 ; 7 tag: absent
00000000                                                 ; 8 run: absent
{time}                                                   ; 9 u64 signing time: 0
```

Its Statement_ID, the SHA-384 of those bytes:

```hex statement-strict-no-claims.txt statement_id
9555d8ad8526d93454d5152493d221f5f0968a6e98fcf351a75b783ccc7e3161014b0d9e3bcad5b779a148c5da87bd30
```

### Worked example: claims

Vector `statement-default-all-claims.txt`, fields 3 to 9, with every claim present:

```hex statement-default-all-claims.txt statement contains
{length}                                                                                                                                                               ; 3 u64 length
0000000e 6170702d312e302e7461722e677a                                                                                                                                  ; 4 name: app-1.0.tar.gz
00000034 {repository}                                                                                                                                                     ; 5 repository: the vector's source repository URL
00000028 30313233343536373839616263646566303132333435363738396162636465663031323334353637                                                                              ; 6 revision: 0123456789abcdef0123456789abcdef01234567
00000004 76312e30                                                                                                                                                      ; 7 tag: v1.0
0000004e {run}                                                                                                                                                             ; 8 run: the vector's CI run URL
{time}                                                                                                                                                                 ; 9 u64 signing time
```

### Worked example: a SHA-512 digest

Vector `statement-sha512.txt`, field 2:

```hex statement-sha512.txt statement contains
00000006 736861353132  ; 2 enc("sha512")
00000040 {digest}      ; 2 enc(64-byte digest)
```

## 4. Signature_File (`pqvcs/artifactsigfile/v1`)

The `.pqsig` file: the statement exactly as signed, and one signature over it.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/artifactsigfile/v1"` then `0x00` | |
| 1 | statement | `bytes` | decodes as an Artifact_Statement, with all its checks |
| 2 | signature algorithm ID | `bytes` | a known algorithm, equal to the statement's H3 |
| 3 | signature | `bytes` | composite: the ML-DSA-87 signature (4,627 bytes) then the DER ECDSA P-384 signature; strict: the ML-DSA-87 signature (4,627 bytes) |

- A Signature_File is at most 65,536 bytes. A reader MUST reject a larger one after reading at most 65,537 bytes. A typical composite file is about 7.8 KB.
- The signature is made and checked exactly as a core signed payload's signature ([03-keys-and-signatures.md, 3.7 to 3.10](../format-spec/03-keys-and-signatures.md#37-composite-signatures-rfc-10073)), over the statement bytes, with the statement's tag as the record type.
- **Signature files are not unique.** Anyone can make a different valid Signature_File for the same statement: the ECDSA `(r, n − s)` variant, halves mixed from two signings, or a fresh ML-DSA signature. A Signature_File, its signature bytes and their hashes MUST NOT be used as identifiers. Use the Artifact_Digest, the Key_ID and the Statement_ID.
- A Signature_File holds exactly the last three fields of a core stored entry (payload, signature algorithm ID, signature), so a later log can record the statement without signing again.

### Worked examples

Vector `signature-file-strict.txt` (strict, SHA-512 digest). Its signature was saved from one signing; any other valid signature would do.

```hex signature-file-strict.txt encoding
70717663732f617274696661637473696766696c652f763100  ; domain tag "pqvcs/artifactsigfile/v1", then 0x00
00000b65 {statement}                                ; 1 enc(statement), 2917 bytes
00000009 4d4c2d4453412d3837                         ; 2 enc("ML-DSA-87")
00001213 {signature}                                ; 3 enc(signature), 4627 bytes
```

Its Statement_ID is the SHA-512 of `{statement}`:

```hex signature-file-strict.txt statement_id
8cf56ffeb9734612dd5431ea3b9130706386d8bfe1a666ce73e4d809aa4bfb34cf9c7f88bcd8be34b1cee6e84a5bf86544cf291e553872bcae2d36c470c38fa1
```

Vector `signature-file-rfc-composite.txt` (default profile, RFC 10073 algorithm ID):

```hex signature-file-rfc-composite.txt encoding
70717663732f617274696661637473696766696c652f763100                 ; domain tag "pqvcs/artifactsigfile/v1", then 0x00
00000c11 {statement}                                               ; 1 enc(statement), 3089 bytes
0000001c 69642d4d4c44534138372d45434453412d503338342d534841353132  ; 2 enc("id-MLDSA87-ECDSA-P384-SHA512")
0000127a {signature}                                               ; 3 enc(signature), 4730 bytes
```

Vector `signature-file-interim-composite.txt` (default profile, interim algorithm ID, from a build without ML-DSA context strings):

```hex signature-file-interim-composite.txt encoding
70717663732f617274696661637473696766696c652f763100                                       ; domain tag "pqvcs/artifactsigfile/v1", then 0x00
00000c27 {statement}                                                                     ; 1 enc(statement), 3111 bytes
00000027 70717663732d696e746572696d2d4d4c44534138372d45434453412d503338342d534841353132  ; 2 enc("pqvcs-interim-MLDSA87-ECDSA-P384-SHA512")
0000127a {signature}                                                                     ; 3 enc(signature), 4730 bytes
```

## 5. Secret_Key (`pqvcs/secretkey/v1`) and Secret_Key_Text

A private signing key bound to one algorithm.

| # | Field | Encoding | Decoder checks |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/secretkey/v1"` then `0x00` | |
| 1 | algorithm ID | `bytes` | `id-MLDSA87-ECDSA-P384-SHA512`, `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512` or `ML-DSA-87` |
| 2 | private key | `bytes` | composite: 96 bytes; strict: 32 bytes; see below |
| 3 | Key_ID | `bytes` | 48 bytes; equal to the Key_ID of the key rebuilt from field 2 under field 1 |

**Private key** ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073) section 4.2):

- strict: the 32-byte ML-DSA-87 seed (FIPS 204 key generation input);
- composite: the 32-byte seed, then exactly this 64-byte RFC 5915 `ECPrivateKey`: `30 3e 02 01 01 04 30`, the 48-byte big-endian P-384 scalar, `a0 07 06 05 2b 81 04 00 22`. Any other encoding of the ECDSA key is rejected, so each key has one encoding. The scalar must satisfy `0 < scalar < n`, where `n` is the P-384 group order.

A loader rebuilds the key pair with exactly the algorithm field 1 names, never another binding, and rejects the record if the rebuilt Key_ID differs from field 3. A build without ML-DSA context strings refuses a key bound to the RFC 10073 ID, with an error that says so.

**Secret_Key_Text.** The ASCII prefix `pqvcs-secret-key-v1:`, then the lowercase hex of the Secret_Key encoding, then optionally one `\n` or `\r\n`, and nothing else. A loader rejects any other prefix, uppercase or non-hex characters, an odd number of digits, and anything after the digits other than that one line ending. The fixed prefix lets secret scanners find leaked keys. A composite RFC-bound key's text is 426 characters.

Secret keys never appear in error messages or debug output.

### Worked examples

These are the RFC 10073 Appendix E test keys. They are published: never sign anything real with them.

Vector `secret-key-strict.txt`:

```hex secret-key-strict.txt encoding
70717663732f7365637265746b65792f763100                                                                     ; domain tag "pqvcs/secretkey/v1", then 0x00
00000009 4d4c2d4453412d3837                                                                                ; 1 enc("ML-DSA-87")
00000020 07f8eb29cd421b038adc263bfe4f50fc8b21dfc74f4dfcf35d0dab30b685dce9                                  ; 2 enc(private key): the 32-byte ML-DSA-87 seed
00000030 4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394  ; 3 enc(Key_ID)
```

Its Secret_Key_Text:

```text secret-key-strict.txt text
pqvcs-secret-key-v1:70717663732f7365637265746b65792f763100000000094d4c2d4453412d38370000002007f8eb29cd421b038adc263bfe4f50fc8b21dfc74f4dfcf35d0dab30b685dce9000000304e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394
```

Vector `secret-key-rfc-composite.txt`:

```hex secret-key-rfc-composite.txt encoding
70717663732f7365637265746b65792f763100                                                                     ; domain tag "pqvcs/secretkey/v1", then 0x00
0000001c 69642d4d4c44534138372d45434453412d503338342d534841353132                                          ; 1 enc("id-MLDSA87-ECDSA-P384-SHA512")
00000060 c820546550a403a52225825d612f205ec4501276cf1996efbd541679613d5283                                  ; 2 enc(private key, 96 bytes): ML-DSA-87 seed (32)
303e0201010430                                                                                             ;   RFC 5915 ECPrivateKey: 30 3e 02 01 01 04 30
482985a168faf19aff28218f87f5bdc90c22bf4fd26b41c8a8a858740d12e4db782a0f858dc6468d424d2b7692c6d18f           ;   the P-384 scalar (48 bytes)
a00706052b81040022                                                                                         ;   a0 07 06 05 2b 81 04 00 22 (secp384r1)
00000030 102888b4ce720ccb88dbe1bb63896d0c77504ff27911573a5cebd0482d6ed88faccfa67cbc0bb3cd472c5adaf68022b6  ; 3 enc(Key_ID)
```

Vector `secret-key-interim-composite.txt`: the same key material bound to the interim algorithm ID, so it has another Key_ID.

```hex secret-key-interim-composite.txt encoding
70717663732f7365637265746b65792f763100                                                                     ; domain tag "pqvcs/secretkey/v1", then 0x00
00000027 70717663732d696e746572696d2d4d4c44534138372d45434453412d503338342d534841353132                    ; 1 enc("pqvcs-interim-MLDSA87-ECDSA-P384-SHA512")
00000060 c820546550a403a52225825d612f205ec4501276cf1996efbd541679613d5283                                  ; 2 enc(private key, 96 bytes): ML-DSA-87 seed (32)
303e0201010430                                                                                             ;   RFC 5915 ECPrivateKey: 30 3e 02 01 01 04 30
482985a168faf19aff28218f87f5bdc90c22bf4fd26b41c8a8a858740d12e4db782a0f858dc6468d424d2b7692c6d18f           ;   the P-384 scalar (48 bytes)
a00706052b81040022                                                                                         ;   a0 07 06 05 2b 81 04 00 22 (secp384r1)
00000030 312f31f4db571bb4e9578e8c34b50901e755f8fe033946cdd882462bb9011f175f66ea22ae5adb51a0b17afbeee08a24  ; 3 enc(Key_ID)
```

## 6. Verification

A verifier is given the Signature_File bytes, the artifact, a non-empty set of pinned Key_IDs, and optionally a profile, a digest pin and expected source repository, source revision, release tag and CI run claims. The expected name is the artifact's file name without directories, unless the user gives another. The verifier MUST check, in this order, and stop at the first failure:

1. At least one Key_ID is pinned. (*no pins*)
2. The file is at most 65,536 bytes (*signature too large*) and decodes as a Signature_File, statement and header checks included (*malformed signature file*).
3. The signer key's Key_ID (statement field 1) is pinned. A verifier MUST NOT trust the key inside the file until this check ties it to a pin. (*key not pinned*)
4. The configured profile, or the signer key's profile when none is configured, equals H2. (*profile mismatch*)
5. If the algorithm is `id-MLDSA87-ECDSA-P384-SHA512` and the verifier can't use ML-DSA context strings, it stops here. (*unsupported in this build*, never *bad signature*)
6. The core signed-payload check passes for the statement, the signer key and the signature ([04-signed-records.md, 4.4](../format-spec/04-signed-records.md#44-checking-a-signed-payload)), including strict DER for the ECDSA half. (*bad signature*)
7. The artifact, read once, has the statement's length (*length mismatch*) and the statement's digest (*digest mismatch*). When a digest pin uses the other hash algorithm, the same read also computes that digest.
8. The statement's artifact name equals the expected name; an absent name never matches (*name mismatch*). For each optional expected claim that is given, the statement's corresponding claim equals it; an absent claim never matches: source repository (*repository mismatch*), source revision (*revision mismatch*), release tag (*tag mismatch*) and CI run (*run mismatch*).
9. If a digest pin is given, it equals the artifact's digest under the pin's own algorithm. (*digest not pinned*)

Each failure has exactly one of the reasons in italics. A successful result reports the Key_ID, profile, algorithm, Artifact_Digest, length, Statement_ID and Claims, and a verifier SHOULD show the Claims as the signer's statements. Text taken from a Signature_File is untrusted: `pqvcs-sign` shows printable ASCII other than `\` as is, `\` as `\\`, and every other byte as `\xHH`.

**What a pin means.** Success proves that the holder of a pinned key signed a statement naming exactly this artifact's digest, length and name. It proves nothing about when the statement was signed or what else the key signed, and signatures never expire. Users pin the Key_ID and, for exact bytes, the Artifact_Digest; never a Signature_File.
