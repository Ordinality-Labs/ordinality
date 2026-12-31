# Signing on-ramp formats (DRAFT)

> **Status: DRAFT (Dec 6, 2026).** The formats `pqvcs-sign` writes and checks. Like the rest of the [file-format specification](../format-spec/README.md), they are not frozen yet, and any byte layout may still change before 1.0. Nothing has been published in these formats yet.

This document defines the binary records, signed JSON sidecar formats, and verification checks `pqvcs-sign` uses, so that an independent verifier can be written from it, the published JSON Schemas (`docs/onramp/schemas/`), and the [core file-format specification](../format-spec/README.md) alone:

| Record | Domain tag | Signed? | Uses `SignedHeader`? | Where it lives |
| --- | --- | --- | --- | --- |
| Artifact_Statement | `pqvcs/artifactsig/v1` | Yes | Yes | Inside a Signature_File |
| Signature_File | `pqvcs/artifactsigfile/v1` | No (a container) | No | `<file>.pqsig`, next to the signed file |
| Secret_Key | `pqvcs/secretkey/v1` | No (a container) | No | A CI secret or a key file, as Secret_Key_Text |
| Tlog_Leaf | `pqvcs/tlog-leaf/v1` | No (Merkle leaf input) | No | Hashed per RFC 9162 for `<file>.pqsig.tlog.json` |
| Tlog_Checkpoint | `pqvcs/tlog-checkpoint/v1` | Yes (raw tagged bytes) | No | Signed in `<file>.pqsig.tlog.json` (`checkpoint.checkpoint_signature`) |
| Rekor_Key_ID | `pqvcs/rekor-key-id/v1` | No (SHA-384 `Key_ID` input) | No | Hashed with SHA-384 to derive `--tlog-key` for `ordinality.rekor-proof.v1` |
| OIDC_Binding | `pqvcs/oidc-attestation/v1` | Yes (raw tagged bytes) | No | Signed in `<file>.pqsig.oidc.json` or `oidc-attestation.json` (`binding_signature`) |
| Revocation_Entry | `pqvcs/revocation/v1` | Yes (raw tagged bytes) | No | Signed in a revocation manifest (`entries[].signature`) |
| DSSE_PAE | `DSSEv1` PAE prefix | Yes (raw PAE bytes) | No | Signed in `dsse_envelope.signatures[].sig` inside `<file>.intoto.pqbundle` |

JSON sidecar and bundle documents:

| Schema identifier | Default filename / flag | Size cap | JSON Schema |
| --- | --- | --- | --- |
| `ordinality.tlog-proof.v1` | `<file>.pqsig.tlog.json` (`--tlog-proof`) | 128 KiB (131,072 bytes) | [tlog-proof-v1.schema.json](schemas/tlog-proof-v1.schema.json) |
| `ordinality.rekor-proof.v1` | `<file>.pqsig.tlog.json` (`--tlog-proof`) | 128 KiB (131,072 bytes) | [rekor-proof-v1.schema.json](schemas/rekor-proof-v1.schema.json) |
| `ordinality.oidc-attestation.v1` | `<file>.pqsig.oidc.json` or `oidc-attestation.json` (`--oidc-attestation`) | 128 KiB (131,072 bytes) | [oidc-attestation-v1.schema.json](schemas/oidc-attestation-v1.schema.json) |
| `ordinality.revocation.v1` | `--revocation-file <PATH>` | 256 KiB (262,144 bytes) | [revocation-v1.schema.json](schemas/revocation-v1.schema.json) |
| `ordinality.bundle.v1` | `<file>.pqbundle` (`sign --bundle`, `verify --bundle`) or `<file>.intoto.pqbundle` (`attest`, `verify-attestation --bundle`) | 1 MiB (1,048,576 bytes) | [bundle-v1.schema.json](schemas/bundle-v1.schema.json) |
| `application/vnd.in-toto+json` (DSSE v1 envelope) | Embedded as `dsse_envelope` in `<file>.intoto.pqbundle` (`attest`, `verify-attestation --bundle`) | Bounded by enclosing `.pqbundle` (1 MiB); predicate file cap 512 KiB (524,288 bytes) | [dsse-envelope-v1.schema.json](schemas/dsse-envelope-v1.schema.json) |

Sources, highest first: the kernel code (`crates/pqvcs-kernel/src/artifact.rs`, `crates/pqvcs-kernel/src/crypto/secret.rs`), the `pqvcs-sign` sidecar, bundle, and attestation modules (`crates/pqvcs-sign/src/tlog.rs`, `crates/pqvcs-sign/src/rekor.rs`, `crates/pqvcs-sign/src/oidc.rs`, `crates/pqvcs-sign/src/rfc3161.rs`, `crates/pqvcs-sign/src/revocation.rs`, `crates/pqvcs-sign/src/bundle.rs`, `crates/pqvcs-sign/src/dsse.rs`, `crates/pqvcs-sign/src/verify.rs`), the JSON Schemas under `docs/onramp/schemas/`, and the golden vectors in `crates/pqvcs-kernel/vectors/onramp/`. Every worked example below is checked against those vector files byte for byte, and live sidecar, bundle, and DSSE outputs are validated against the published JSON Schemas, by `crates/pqvcs-sign/tests/integration/format_doc.rs`.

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

A verifier is given the Signature_File bytes, the artifact, and a trust policy consisting of:

- **Pinned-key mode**: one or more pinned `Key_ID` values (`--key` and/or `--key-file`).
- **Keyless OIDC mode**: `--oidc-repo`, `--oidc-issuer` (default issuer: `https://token.actions.githubusercontent.com`), and/or `--oidc-subject` (matching the JWT `sub` or verified `email` claim, where `email` requires `email_verified` to be JSON boolean `true`), which allows zero pinned `Key_ID` values. If `Key_ID` pins are also provided alongside OIDC mode, the attested ephemeral `Key_ID` MUST appear in that pin set as well.
- Optional policy inputs: a profile (`--profile`), an exact digest pin (`--digest`), expected artifact name (`--name`, defaulting to the artifact's basename without directories), expected source repository / source revision / release tag / CI run claims, transparency log trust anchors (`--tlog-key` and/or `--tlog-root`, plus optional `--tlog-proof`), an offline revocation manifest (`--revocation-file` and optional `--revocation-authority` pins), OIDC JWKS / offline / TSA certificate options (`--oidc-jwks`, `--oidc-attestation`, `--offline`, `--ca-bundle`, `--tsa-cert`).

### 6.1 Pre-verification setup checks

Before inspecting any artifact file, the verifier MUST validate its setup inputs and fail fast on error:

1. **Pin requirement.** Unless OIDC mode (`--oidc-repo`, `--oidc-issuer`, or `--oidc-subject`) is enabled, at least one `Key_ID` MUST be pinned. (*no pins*)
2. **Signature directory.** If `--sig-dir` is given, it MUST exist and be a readable directory.
3. **Revocation manifest.** If `--revocation-file` is given, read (regular file, UTF-8, at most 256 KiB) and cryptographically verify every entry (section 9). Any read, parse, schema, authorization, or signature failure stops immediately with `revocation_manifest_error`.
4. **OIDC JWKS and TSA certificate.** If OIDC mode is enabled, initialize the JWKS resolver for the expected issuer (using `--oidc-jwks` / `PQVCS_OIDC_JWKS_FILE`, cached JWKS, or bounded HTTPS discovery unless `--offline`). If `--tsa-cert` (or `PQVCS_TSA_CERT_FILE`) is given, load the trusted TSA certificate bytes. Any failure stops with `oidc_verification_failed`.
5. **Transparency log anchors.** If `--tlog-root` is given, it MUST be non-empty after trimming whitespace. If `--tlog-proof` is given without at least one pinned anchor (`--tlog-key` or `--tlog-root`), fail with `tlog_verification_failed`.

### 6.2 Per-file verification order

For each artifact, the verifier MUST execute the following steps in order and stop at the first failure (`crates/pqvcs-sign/src/verify.rs`, `verify_one`):

1. **Read Signature_File.** Read `<file>.pqsig` (or `--sig` / `--sig-dir`), enforcing the 65,536-byte limit.
2. **Pre-artifact OIDC attestation check (OIDC mode only).** Locate `<sig>.oidc.json` or shared `oidc-attestation.json` (or `--oidc-attestation`) and verify the `ordinality.oidc-attestation.v1` sidecar (section 8), including the ephemeral key's `binding_signature`, the JWT signature via JWKS, ephemeral key binding `"pqvcs-sign:<ephemeral_key_id>"` in `aud` or `nonce` (the `nonce` fallback supports interactive PKCE login), issuer, optional repository (`--oidc-repo`), optional subject (`--oidc-subject`, matching `sub` or verified `email` with JSON boolean `email_verified: true`), `exp >= nbf/iat`, and optional RFC 3161 timestamp bound to `oidc_token.as_bytes()` (required when `--tsa-cert` is given). Any failure returns `oidc_verification_failed`. If explicit `Key_ID` pins were also supplied, require the attested ephemeral `Key_ID` to be in the pin set (*key not pinned*). If a revocation manifest is loaded, require the attested ephemeral `Key_ID` not to be revoked (`key_revoked`).
3. **Pre-artifact transparency log check (when `--tlog-key` or `--tlog-root` is pinned).** Locate `<sig>.tlog.json` (or `--tlog-proof`); if absent, fail with `tlog_verification_failed`. Verify the `ordinality.tlog-proof.v1` or `ordinality.rekor-proof.v1` sidecar (section 7) against the `.pqsig` statement bytes, pinned log key and/or root hash, checkpoint signature, Merkle inclusion proof, and (for Rekor) Signed Entry Timestamp (`tlog_verification_failed`).
4. **Core artifact verification (`verify_artifact`).** Let the effective pin set be `[attested.key_id]` in OIDC mode, or the explicit `Key_ID` pins otherwise. Check in order:
   1. At least one effective `Key_ID` is pinned. (*no pins*)
   2. The Signature_File is at most 65,536 bytes (*signature too large*) and decodes as a Signature_File, statement and header checks included (*malformed signature file*).
   3. The signer key's `Key_ID` (statement field 1) is in the effective pin set. A verifier MUST NOT trust the key inside the file until this check ties it to a pin (or a verified OIDC attestation). (*key not pinned*)
   4. The configured profile, or the signer key's profile when none is configured, equals H2. (*profile mismatch*)
   5. If the algorithm is `id-MLDSA87-ECDSA-P384-SHA512` and the verifier can't use ML-DSA context strings, it stops here. (*unsupported in this build*, never *bad signature*)
   6. The core signed-payload check passes for the statement, the signer key and the signature ([04-signed-records.md, 4.4](../format-spec/04-signed-records.md#44-checking-a-signed-payload)), including strict DER for the ECDSA half. (*bad signature*)
   7. The artifact, read once, has the statement's length (*length mismatch*) and the statement's digest (*digest mismatch*). When a digest pin uses the other hash algorithm, the same read also computes that digest.
   8. The statement's artifact name equals the expected name; an absent name never matches (*name mismatch*). For each optional expected claim that is given, the statement's corresponding claim equals it; an absent claim never matches: source repository (*repository mismatch*), source revision (*revision mismatch*), release tag (*tag mismatch*) and CI run (*run mismatch*).
   9. If a digest pin is given, it equals the artifact's digest under the pin's own algorithm. (*digest not pinned*)
5. **Post-artifact revocation check.** If a revocation manifest was loaded via `--revocation-file`, check the verified signer `Key_ID` against it and reject if revoked (`key_revoked`).
6. **Post-artifact witnessed-time OIDC validity window checks (OIDC mode only).** Let `nbf = jwt.nbf.or(jwt.iat)` (in seconds since Unix epoch), `exp = jwt.exp` (in seconds), and `JWT_TIME_SKEW_SECS = 300`. For each timestamp below, convert milliseconds to whole seconds via integer division (`ms / 1000`) and verify that it falls within `[nbf.saturating_sub(300), exp.saturating_add(300)]` (checking each bound that is present in the JWT), failing with `oidc_verification_failed` if outside:
   - the artifact statement's `signing_time` (`signing_time_ms / 1000`);
   - the transparency log's witnessed `integrated_time_ms` (`integrated_time_ms / 1000`), when a transparency log proof was verified;
   - the verified RFC 3161 `TSTInfo.genTime` (seconds), when an RFC 3161 timestamp was verified against `--tsa-cert`.

### 6.3 Failure kinds and output rules

In addition to the core `verify_artifact` failure reasons in italics above, `pqvcs-sign` emits these stable machine-readable JSON error kinds (`crates/pqvcs-sign/src/error.rs`):

| Machine-readable `kind` | When emitted |
| --- | --- |
| `revocation_manifest_error` | Setup failure loading, parsing, or verifying `--revocation-file` (size cap, UTF-8, schema, unauthorized signer, or invalid signature). |
| `key_revoked` | Signer `Key_ID` (or OIDC-attested ephemeral `Key_ID`) is revoked in the verified `--revocation-file`. |
| `oidc_verification_failed` | OIDC JWKS setup, attestation parsing, binding signature, JWT verification, claim mismatch, RFC 3161 verification, or witnessed-time validity window check failed. |
| `tlog_verification_failed` | Missing `--tlog-key`/`--tlog-root` anchor, missing or oversized `.tlog.json`, schema mismatch, `statement_id` mismatch, checkpoint signature failure, or RFC 9162 Merkle inclusion failure. |
| `bundle_error` | Failure reading, parsing, or validating a `.pqbundle` file (exceeds 1 MiB cap, invalid UTF-8 or JSON, unsupported `schema`, missing or mutually exclusive `signature_b64`/`dsse_envelope`, invalid base64, embedded `.pqsig` over 64 KiB, embedded RFC 3161 token over 64 KiB, or passing a DSSE attestation bundle to `verify --bundle`). |
| `attestation_error` | Failure creating or verifying a DSSE / in-toto attestation (empty `--predicate-type`, missing `--predicate`, missing pins/OIDC flags, passing an artifact signature bundle to `verify-attestation`, malformed DSSE envelope, unsupported `payloadType` or `_type`, unpinned or invalid DSSE signature, `predicateType` mismatch, or subject digest/name mismatch). |

Each failure has exactly one reason. A successful result reports the `Key_ID`, profile, algorithm, `Artifact_Digest`, length, `Statement_ID`, Claims, and any verified OIDC or transparency log metadata; a verifier SHOULD show the Claims as the signer's statements. Text taken from a Signature_File is untrusted: `pqvcs-sign` shows printable ASCII other than `\` as is, `\` as `\\`, and every other byte as `\xHH`.

**What a pin means.** Success in pinned-key mode proves that the holder of a pinned key signed a statement naming exactly this artifact's digest, length and name. Without a verified transparency log proof (`integrated_time_ms`) or verified RFC 3161 timestamp (`TSTInfo.genTime`), a signature proves nothing about when it was signed, and signatures never expire unless revoked via a signed revocation manifest (`--revocation-file`). In keyless OIDC mode, success proves that an ephemeral key attested by the pinned OIDC issuer (and optional repository or subject) signed the artifact, and that the artifact's `signing_time` — plus any witnessed transparency log or RFC 3161 timestamp — fell within the OIDC token's `[nbf - 300s, exp + 300s]` window. Users pin the `Key_ID` (or OIDC issuer/repository/subject) and, for exact bytes, the `Artifact_Digest`; never a Signature_File.

## 7. Transparency log proof (`ordinality.tlog-proof.v1`)

A transparency log proof sidecar (`<file>.pqsig.tlog.json`, or `--tlog-proof <PATH>`) binds a `.pqsig` file's canonical `Artifact_Statement` bytes to an append-only RFC 9162 Merkle tree and a post-quantum signed checkpoint.

- **Size cap:** at most 128 KiB (131,072 bytes). A reader MUST reject a larger file after reading at most 131,073 bytes, and MUST require a regular UTF-8 file.
- **JSON Schema:** [docs/onramp/schemas/tlog-proof-v1.schema.json](schemas/tlog-proof-v1.schema.json).

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `schema` | string | MUST equal `"ordinality.tlog-proof.v1"`. |
| `statement_id` | string | MUST equal the `.pqsig` file's rendered `Statement_ID` (`sha384:<96 hex>` or `sha512:<128 hex>`). |
| `log_index` | u64 | Zero-based leaf index in the transparency log. |
| `integrated_time_ms` | u64 | Witnessed integration time in milliseconds since Unix epoch, UTC. |
| `inclusion_proof` | array of hex strings | RFC 9162 audit-path sibling hashes, bottom-up, decoded from hex. |
| `checkpoint.origin` | string | Log origin identifier. |
| `checkpoint.tree_size` | u64 | Checkpoint tree size (`tree_size > log_index`). |
| `checkpoint.hash_algorithm` | string | `"sha384"` or `"sha512"`. |
| `checkpoint.root_hash` | hex string | Expected Merkle tree root hash under `checkpoint.hash_algorithm` (compared case-insensitively against `--tlog-root` if pinned). |
| `checkpoint.checkpoint_time_ms` | u64 | Checkpoint issuance time in milliseconds since Unix epoch, UTC. |
| `checkpoint.log_key_id` | 96-hex string | Log operator `Key_ID`; MUST equal the `Key_ID` derived from `(log_algorithm, log_public_key)` and equal `--tlog-key` if pinned. |
| `checkpoint.log_algorithm` | string | Known signature algorithm ID (`id-MLDSA87-ECDSA-P384-SHA512`, `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`, or `ML-DSA-87`). |
| `checkpoint.log_public_key` | hex string | Encoded public key bytes for `checkpoint.log_algorithm`. |
| `checkpoint.checkpoint_signature` | hex string | Signature over the raw `Tlog_Checkpoint` payload (section 7.2), verified directly via `verify_signature` without `SignedHeader`. |

### 7.1 Transparency log leaf payload (`pqvcs/tlog-leaf/v1`)

The canonical leaf bytes hashed into the RFC 9162 Merkle tree (`crates/pqvcs-sign/src/tlog.rs`, `tlog_leaf_payload`):

| # | Field | Encoding | Notes |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/tlog-leaf/v1"` then `0x00` | `70717663732f746c6f672d6c6561662f763100` |
| 1 | statement | `bytes` | Exact canonical `Artifact_Statement` bytes from the `.pqsig` file (`sig_file.signed.payload`). |
| 2 | integrated_time_ms | `u64` | Witnessed integration timestamp in milliseconds since Unix epoch, UTC. |

The RFC 9162 Merkle leaf hash is `H(0x00 || tlog_leaf_payload)`, where `H` is `checkpoint.hash_algorithm` (`sha384` or `sha512`), and internal nodes are `H(0x01 || left || right)`. The verifier checks `verify_inclusion(hash_algorithm, leaf_hash, log_index, tree_size, inclusion_proof, root_hash)`.

#### Worked example: transparency log leaf

Vector `tlog-leaf.txt`: the strict statement from `statement-strict-no-claims.txt` integrated at `1735689600000` ms (`2025-01-01T00:00:00Z`):

```hex tlog-leaf.txt encoding
70717663732f746c6f672d6c6561662f763100  ; domain tag "pqvcs/tlog-leaf/v1", then 0x00
00000b08 {statement}                    ; 1 enc(statement), 2824 bytes
000001941f297c00                        ; 2 u64 integrated_time_ms: 1735689600000
```

Its RFC 9162 SHA-384 leaf hash `SHA-384(0x00 || encoding)`:

```hex tlog-leaf.txt leaf_hash_sha384
6552f104db6ba03c024ffd75122627409b70e0ee4b71cec2728b9a24eec006f32e6552757ea635e9343e88191d44e7cc
```

### 7.2 Transparency log checkpoint payload (`pqvcs/tlog-checkpoint/v1`)

The canonical bytes signed by the transparency log operator (`crates/pqvcs-sign/src/tlog.rs`, `tlog_checkpoint_payload`). **No `SignedHeader` is used**: `checkpoint.checkpoint_signature` is created and verified directly over these raw tagged bytes using `(checkpoint.log_algorithm, checkpoint.log_public_key)` via `verify_signature`.

| # | Field | Encoding | Notes |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/tlog-checkpoint/v1"` then `0x00` | `70717663732f746c6f672d636865636b706f696e742f763100` |
| 1 | origin | `bytes` | UTF-8 bytes of `checkpoint.origin`. |
| 2 | tree_size | `u64` | `checkpoint.tree_size`. |
| 3 | hash_algorithm | `bytes` | ASCII bytes of `checkpoint.hash_algorithm` (`"sha384"` or `"sha512"`). |
| 4 | root_hash | `bytes` | Raw decoded bytes of `checkpoint.root_hash` (48 bytes for SHA-384, 64 bytes for SHA-512). |
| 5 | checkpoint_time_ms | `u64` | `checkpoint.checkpoint_time_ms`. |

#### Worked example: transparency log checkpoint

Vector `tlog-checkpoint.txt`: single-leaf tree containing `tlog-leaf.txt`, origin `"ordinality.example/tlog/v1"`, SHA-384, and `checkpoint_time_ms = 1735689601000` (`2025-01-01T00:00:01Z`):

```hex tlog-checkpoint.txt encoding
70717663732f746c6f672d636865636b706f696e742f763100  ; domain tag "pqvcs/tlog-checkpoint/v1", then 0x00
0000001a {origin}                                   ; 1 enc("ordinality.example/tlog/v1"), 26 bytes
0000000000000001                                    ; 2 u64 tree_size: 1
00000006 736861333834                               ; 3 enc("sha384")
00000030 {root_hash}                                ; 4 enc(48-byte root_hash)
000001941f297fe8                                    ; 5 u64 checkpoint_time_ms: 1735689601000
```

### 7.3 Sigstore Rekor v1 transparency log proof (`ordinality.rekor-proof.v1`)

When `pqvcs-sign sign --tlog-url` targets a Sigstore Rekor v1 server (when `PQVCS_TLOG_PROTOCOL=rekor`, or when the URL contains `rekor` or ends with `/api/v1/log/entries`), it submits the `.pqsig` statement's SHA-256 digest as a Rekor `hashedrekord` (v0.0.1) entry (`POST <base>/api/v1/log/entries`), fetches the log's PEM `PUBLIC KEY` from `GET <base>/api/v1/log/publicKey`, verifies the entry immediately, and writes an `ordinality.rekor-proof.v1` sidecar to `<file>.pqsig.tlog.json`.

- **Size cap:** at most 128 KiB (131,072 bytes; read cap 131,073 bytes), regular UTF-8 file.
- **JSON Schema:** [docs/onramp/schemas/rekor-proof-v1.schema.json](schemas/rekor-proof-v1.schema.json).

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `schema` | string | MUST equal `"ordinality.rekor-proof.v1"`. |
| `statement_id` | string | MUST equal the `.pqsig` file's rendered `Statement_ID` (`sha384:<96 hex>` or `sha512:<128 hex>`). |
| `uuid` | string | Rekor entry UUID returned by `/api/v1/log/entries` (non-empty). |
| `log_id` | 64-hex string | Rekor v1 `logID`; MUST equal `hex(SHA-256(DER_SPKI(checkpoint_public_key)))` (compared case-insensitively). |
| `log_index` | u64 | Zero-based leaf index in the Rekor log; MUST equal `inclusion_proof.log_index`. |
| `integrated_time` | u64 | Witnessed integration time in whole seconds since Unix epoch, UTC (authenticated by `signed_entry_timestamp`, converted to `integrated_time * 1000` ms for OIDC validity window checks). |
| `body` | base64 string | Standard base64 of the raw Rekor `hashedrekord` entry JSON bytes. After decoding, `spec.data.hash.value` MUST equal `hex(SHA-256(statement_bytes))` (case-insensitive). |
| `signed_entry_timestamp` | base64 string | Required standard base64 signature over the canonical Rekor SET JSON payload (section 7.3.2), verified with `(checkpoint_key_algorithm, checkpoint_public_key)`. |
| `checkpoint_key_algorithm` | string | Required log public key algorithm: `"ed25519"` or `"ecdsa-p256"`. |
| `checkpoint_public_key` | hex string | Required raw Rekor log public key bytes in hex: 32 bytes (64 hex digits) for `"ed25519"`, or 65-byte uncompressed SEC1 point starting with `0x04` (130 hex digits) for `"ecdsa-p256"`. Proofs omitting this field or `checkpoint_key_algorithm` MUST be rejected even in `--tlog-root` mode. |
| `inclusion_proof.log_index` | u64 | Leaf index; MUST equal top-level `log_index` and be `< tree_size`. |
| `inclusion_proof.tree_size` | u64 | Tree size (`>= 1`); MUST equal the parsed checkpoint note's `tree_size`. |
| `inclusion_proof.root_hash` | 64-hex string | Expected RFC 6962 SHA-256 Merkle root hash; MUST equal the parsed checkpoint note's `root_hash` and match `--tlog-root` (case-insensitively) if pinned. |
| `inclusion_proof.hashes` | array of 64-hex strings | RFC 6962 audit-path sibling SHA-256 hashes, bottom-up. |
| `inclusion_proof.checkpoint` | string | C2SP / Sigstore signed note (`<origin>\n<tree_size>\n<base64(root_hash)>\n\n— <name> <base64(4-byte hint || sig)>\n`). |

#### 7.3.1 Rekor leaf hash, SPKI `log_id`, and `Key_ID` derivation (`pqvcs/rekor-key-id/v1`)

1. **RFC 6962 SHA-256 leaf & node hashes.** Let `body_bytes = base64_decode(body)`. The Merkle leaf hash is `SHA-256(0x00 || body_bytes)` and interior nodes are `SHA-256(0x01 || left || right)`. The verifier runs RFC 6962 inclusion verification for `(leaf_hash, log_index, tree_size, inclusion_proof.hashes, inclusion_proof.root_hash)`.
2. **SPKI `log_id` binding.** Reconstruct the DER SubjectPublicKeyInfo (`DER_SPKI`) by prepending the fixed ASN.1 header to `checkpoint_public_key`:
   - `"ed25519"` (32 bytes): `30 2a 30 05 06 03 2b 65 70 03 21 00 || checkpoint_public_key` (RFC 8410).
   - `"ecdsa-p256"` (65 bytes, `0x04 || X || Y`): `30 59 30 13 06 07 2a 86 48 ce 3d 02 01 06 08 2a 86 48 ce 3d 03 01 07 03 42 00 || checkpoint_public_key` (RFC 5480).
   Verify `SHA-256(DER_SPKI)` equals `log_id`.
3. **Key-bound `--tlog-key` derivation (`pqvcs/rekor-key-id/v1`).** To pin a Rekor log with `--tlog-key <96-hex>`, compute the 48-byte `Key_ID` as `SHA-384` of:

| # | Field | Encoding | Notes |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/rekor-key-id/v1"` then `0x00` | `70717663732f72656b6f722d6b65792d69642f763100` |
| 1 | checkpoint_key_algorithm | `bytes` | ASCII bytes of `checkpoint_key_algorithm` (`"ed25519"` or `"ecdsa-p256"`). |
| 2 | checkpoint_public_key | `bytes` | Raw decoded bytes of `checkpoint_public_key` (32 or 65 bytes). |
| 3 | origin | `bytes` | UTF-8 bytes of the parsed checkpoint note's `origin` line. |

#### 7.3.2 Checkpoint note and Signed Entry Timestamp (SET) verification

1. **C2SP / Sigstore signed note checkpoint.** Normalize `\r\n` to `\n` and split at the first `\n\n` into `body` and `sig_section`. Parse the first three lines of `body` as `origin` (non-empty), `tree_size` (`u64`), and `base64(root_hash)`. Parse every non-empty line of `sig_section` as `— <name> <base64(4-byte hint || sig)>` (accepting U+2014 `—` or `--` prefix, requiring more than 4 decoded bytes). A checkpoint with zero signature lines MUST be rejected. At least one signature (after stripping its 4-byte key hint) MUST verify over `body || "\n"` under `(checkpoint_key_algorithm, checkpoint_public_key)` — raw Ed25519 for `"ed25519"`, or ASN.1 DER ECDSA-P256-SHA256 for `"ecdsa-p256"`.
2. **Signed Entry Timestamp (SET).** Construct the canonical minified JSON object with keys in exact lexicographical order:
   `{"body":"<body_b64>","integratedTime":<integrated_time>,"logID":"<log_id>","logIndex":<log_index>}`
   Decode `signed_entry_timestamp` from standard base64 and verify the signature over those UTF-8 bytes using `(checkpoint_key_algorithm, checkpoint_public_key)`. Only after both the checkpoint signature and SET verify may `integrated_time * 1000` be trusted as the witnessed integration timestamp.

#### Worked examples: Rekor leaf hash, key ID derivation, and SET / checkpoint payloads

Vector `rekor-leaf.txt`: `hashedrekord` entry referencing `statement-strict-no-claims.txt`, and its RFC 6962 SHA-256 leaf hash `SHA-256(0x00 || body)`:

```hex rekor-leaf.txt leaf_hash_sha256
aa947191832a3994fb3a5a4f2495f7328df3e523345a3e35e0d8240fc5e48e59
```

Vector `rekor-key-id.txt`: RFC 8032 test vector 1 Ed25519 key with origin `"rekor.example/tlog/v1"`:

```hex rekor-key-id.txt spki_der
302a300506032b6570032100  ; RFC 8410 Ed25519 DER SPKI prefix (12 bytes)
{checkpoint_public_key}   ; 32-byte Ed25519 public key
```

```hex rekor-key-id.txt encoding
70717663732f72656b6f722d6b65792d69642f763100  ; domain tag "pqvcs/rekor-key-id/v1", then 0x00
00000007 65643235353139                       ; 1 enc("ed25519"), 7 bytes
00000020 {checkpoint_public_key}              ; 2 enc(32-byte Ed25519 public key)
00000015 {origin}                             ; 3 enc("rekor.example/tlog/v1"), 21 bytes
```

Its `log_key_id` (`SHA-384(encoding)`):

```hex rekor-key-id.txt log_key_id
70e32bd999eba67da5c8b4bf9cfa7839913406cc166be644da30ca7ccc293e91f31385082919f17880e2bb8896239c1d
```

Vector `rekor-set-payload.txt`: canonical SET JSON payload for `rekor-leaf.txt` under `rekor-key-id.txt` at `integrated_time = 1735689600`, `log_index = 0`:

```text rekor-set-payload.txt set_payload
{"body":"eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJkYXRhIjp7Imhhc2giOnsiYWxnb3JpdGhtIjoic2hhMjU2IiwidmFsdWUiOiJjZGQ0ZTZhNmE1OGM1NjQ1M2QyNGE0NGFkYWNlMGZlN2M4NWRlNWI5OWMzMmZlNTJlZThjOTlkZmRiNGMzMjRlIn19fX0=","integratedTime":1735689600,"logID":"06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9","logIndex":0}
```

And the signed C2SP checkpoint note body (`<origin>\n1\n<base64(leaf_hash_sha256)>\n`):

```hex rekor-set-payload.txt checkpoint_note_body
72656b6f722e6578616d706c652f746c6f672f7631 0a  ; "rekor.example/tlog/v1\n"
31 0a                                          ; "1\n"
717052786b594d714f5a54374f6c70504a4a58334d6f337a35534d30576a3431344e676b4438586b6a6c6b3d 0a  ; base64(leaf_hash_sha256) + "\n"
```

## 8. OIDC ephemeral-key attestation (`ordinality.oidc-attestation.v1`)

An OIDC attestation sidecar binds an ephemeral post-quantum signing key to an OIDC JWT (for example from GitHub Actions) and an optional DER-encoded RFC 3161 timestamp token.

- **Discovery order:** `--oidc-attestation <PATH>` if explicitly supplied; otherwise `<file>.pqsig.oidc.json` if it is a regular file; otherwise shared `oidc-attestation.json` in the same directory as the `.pqsig` file.
- **Size cap:** at most 128 KiB (131,072 bytes; read cap 131,073 bytes), regular UTF-8 file.
- **JSON Schema:** [docs/onramp/schemas/oidc-attestation-v1.schema.json](schemas/oidc-attestation-v1.schema.json).

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `schema` | string | MUST equal `"ordinality.oidc-attestation.v1"`. |
| `ephemeral_key_id` | 96-hex string | Ephemeral signer `Key_ID`; MUST equal the `Key_ID` derived from `(ephemeral_algorithm, ephemeral_public_key)`. |
| `ephemeral_algorithm` | string | Known signature algorithm ID (`id-MLDSA87-ECDSA-P384-SHA512`, `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`, or `ML-DSA-87`). |
| `ephemeral_public_key` | hex string | Encoded public key bytes of the ephemeral signer. |
| `oidc_token` | string | Compact JWS (`<header>.<payload>.<sig>`). Verified against the issuer's JWKS (RS256, ES256, or ES384). MUST bind the ephemeral key via `"pqvcs-sign:<lowercase ephemeral_key_id>"` in either `aud` or `nonce` (the `nonce` fallback supports interactive PKCE login), match the expected `iss` (trailing `/` trimmed), match `--oidc-repo` against the resolved repository claim when configured (checking `repository`, `project_path`, `pipeline_slug`, then `repository_slug` for multi-CI compatibility), match `--oidc-subject` against `sub` or a verified `email` claim when configured (verifiers MUST ignore `email` unless the JWT sets `email_verified` to strict JSON boolean `true`, rejecting `"true"`, `1`, `false`, and omitted `email_verified`), and satisfy `exp >= nbf` (where `nbf = jwt.nbf.or(jwt.iat)`) if both are present. |
| `claims` | object (informational) | Convenience summary written by `pqvcs-sign key attest-oidc` (`issuer`, `subject`, `email`, `audience`, `repository`, `workflow`, `sha`, `ref`, `iat`, `exp`), using multi-CI claim fallbacks (`repository`: `repository` / `project_path` / `pipeline_slug` / `repository_slug`; `workflow`: `job_workflow_ref` / `workflow` / `ci_config_ref_uri` / `pipeline_slug`; `sha`: `sha` / `commit_sha` / `commit`; `ref`: `ref` / `ref_path` / `branch`). `claims.email` is populated only from a verified JWT `email` claim (JSON boolean `email_verified: true`) and is `null` otherwise. Verifiers MUST parse and verify claims from `oidc_token`, never trusting `claims` alone. |
| `rfc3161_timestamp_token` | base64 string or `null` | Optional standard base64 of a DER-encoded RFC 3161 `TimeStampResp` or CMS `ContentInfo` (`SignedData` containing `TSTInfo`). When present, its ASN.1 DER structure is validated. When `--tsa-cert` is supplied, this field MUST be present, the CMS signature MUST verify against a trusted TSA certificate, and `TSTInfo.messageImprint` MUST equal the digest of `oidc_token.as_bytes()` (`crates/pqvcs-sign/src/oidc.rs`, `crates/pqvcs-sign/src/rfc3161.rs`). |
| `created_at_ms` | u64 | Attestation creation time in milliseconds since Unix epoch, UTC. |
| `binding_signature` | hex string | Signature over the raw `OIDC_Binding` payload (section 8.1), verified directly via `verify_signature` without `SignedHeader`. |

### 8.1 OIDC binding payload (`pqvcs/oidc-attestation/v1`)

The canonical bytes signed by the ephemeral key (`crates/pqvcs-sign/src/oidc.rs`, `binding_payload`). **No `SignedHeader` is used**: `binding_signature` is created and verified directly over these raw tagged bytes using `(ephemeral_algorithm, ephemeral_public_key)` via `verify_signature`.

| # | Field | Encoding | Notes |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/oidc-attestation/v1"` then `0x00` | `70717663732f6f6964632d6174746573746174696f6e2f763100` |
| 1 | ephemeral_key_id | `bytes` | 48 raw bytes of `ephemeral_key_id`. |
| 2 | oidc_token | `bytes` | Exact UTF-8/ASCII bytes of `oidc_token`. |
| 3 | rfc3161_timestamp_token | `bytes` | Exact ASCII bytes of the `rfc3161_timestamp_token` base64 string when present, or empty bytes (`00000000`) when `null`/absent. |
| 4 | created_at_ms | `u64` | `created_at_ms`. |

#### Worked example: OIDC binding payload

Vector `oidc-attestation-binding.txt`: RFC 10073 Appendix E strict test `Key_ID`, a synthetic compact JWT string, absent `rfc3161_timestamp_token`, and `created_at_ms = 1735689600000`:

```hex oidc-attestation-binding.txt encoding
70717663732f6f6964632d6174746573746174696f6e2f763100  ; domain tag "pqvcs/oidc-attestation/v1", then 0x00
00000030 {ephemeral_key_id}                           ; 1 enc(48-byte ephemeral_key_id)
00000069 {oidc_token}                                 ; 2 enc(oidc_token), 105 bytes
00000000                                              ; 3 enc(rfc3161_timestamp_token): absent
000001941f297c00                                      ; 4 u64 created_at_ms: 1735689600000
```

## 9. Signed revocation and rotation manifest (`ordinality.revocation.v1`)

A revocation manifest (`--revocation-file <PATH>`, written by `pqvcs-sign key revoke` and `pqvcs-sign key rotate`) contains an ordered list of offline-verifiable, post-quantum signed key revocation and rotation entries.

- **Size cap:** at most 256 KiB (262,144 bytes; read cap 262,145 bytes), regular UTF-8 file.
- **JSON Schema:** [docs/onramp/schemas/revocation-v1.schema.json](schemas/revocation-v1.schema.json).

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `schema` | string | MUST equal `"ordinality.revocation.v1"`. |
| `entries` | array of objects | Ordered list of signed revocation/rotation entries. Every entry MUST verify before the manifest is accepted. |
| `entries[].kind` | string | `"revoke"` or `"rotate"`. |
| `entries[].revoked_key_id` | 96-hex string | `Key_ID` being revoked or rotated out. |
| `entries[].replacement_key_id` | 96-hex string or `null` | Optional replacement `Key_ID`. |
| `entries[].reason` | string | Human-readable reason (e.g. `"key_compromise"`, `"superseded"`). |
| `entries[].effective_at_ms` | u64 | Effective UTC timestamp in milliseconds since Unix epoch. |
| `entries[].signer_key_id` | 96-hex string | Signer `Key_ID`; MUST equal the `Key_ID` derived from `(signer_algorithm, signer_public_key)`. |
| `entries[].signer_algorithm` | string | Known signature algorithm ID (`id-MLDSA87-ECDSA-P384-SHA512`, `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`, or `ML-DSA-87`). |
| `entries[].signer_public_key` | hex string | Encoded public key bytes of the entry signer. |
| `entries[].signature` | hex string | Signature over the raw `Revocation_Entry` payload (section 9.1), verified directly via `verify_signature` without `SignedHeader`. |

**Authorization rule:** For each entry, `signer_key_id` MUST either equal `revoked_key_id` (self-signed revocation or rotation) or appear in the verifier's pinned `--revocation-authority` list. Any unauthorized entry fails the entire manifest with `revocation_manifest_error`.

### 9.1 Revocation signing payload (`pqvcs/revocation/v1`)

The canonical bytes signed for each entry (`crates/pqvcs-sign/src/revocation.rs`, `signing_payload`). **No `SignedHeader` is used**: `entries[].signature` is created and verified directly over these raw tagged bytes using `(signer_algorithm, signer_public_key)` via `verify_signature`.

| # | Field | Encoding | Notes |
| --- | --- | --- | --- |
| — | domain tag | `"pqvcs/revocation/v1"` then `0x00` | `70717663732f7265766f636174696f6e2f763100` |
| 1 | kind | `bytes` | ASCII bytes of `kind` (`"revoke"` or `"rotate"`). |
| 2 | revoked_key_id | `bytes` | 48 raw bytes of `revoked_key_id`. |
| 3 | replacement_key_id | `bytes` | 48 raw bytes of `replacement_key_id` when present, or empty bytes (`00000000`) when `null`/absent. |
| 4 | reason | `bytes` | UTF-8 bytes of `reason`. |
| 5 | effective_at_ms | `u64` | `effective_at_ms`. |

#### Worked example: revocation signing payload

Vector `revocation-entry.txt`: rotating the RFC 10073 Appendix E strict test key to the composite test key with reason `"superseded"` and `effective_at_ms = 1735689600000`:

```hex revocation-entry.txt encoding
70717663732f7265766f636174696f6e2f763100  ; domain tag "pqvcs/revocation/v1", then 0x00
00000006 726f74617465                     ; 1 enc("rotate")
00000030 {revoked_key_id}                 ; 2 enc(48-byte revoked_key_id)
00000030 {replacement_key_id}             ; 3 enc(48-byte replacement_key_id)
0000000a 73757065727365646564             ; 4 enc("superseded")
000001941f297c00                          ; 5 u64 effective_at_ms: 1735689600000
```

## 10. Single-file offline verification bundle (`ordinality.bundle.v1`)

A `.pqbundle` file (`crates/pqvcs-sign/src/bundle.rs`) consolidates either an artifact `.pqsig` payload (`pqvcs-sign sign --bundle`, default filename `<file>.pqbundle`) or a post-quantum DSSE attestation envelope (`pqvcs-sign attest`, default filename `<file>.intoto.pqbundle`) together with optional offline verification material (OIDC attestation, transparency log proof, RFC 3161 timestamp token, and signed revocation manifest snapshot) into one bounded UTF-8 JSON document.

- **Media type:** `application/vnd.ordinality.bundle.v1+json`.
- **Size caps:**
  - **Bundle file:** at most 1 MiB (1,048,576 bytes; read cap 1,048,577 bytes), regular UTF-8 file.
  - **Embedded `.pqsig` (`signature_b64`):** decoded bytes MUST be non-empty and at most 64 KiB (65,536 bytes).
  - **Embedded RFC 3161 timestamp token (`verification_material.rfc3161_timestamp_b64`):** decoded DER bytes MUST be at most 64 KiB (65,536 bytes; non-empty when loaded from `--timestamp-token`).
  - **Embedded sidecars when creating a bundle:** OIDC attestation up to 128 KiB (131,072 bytes), transparency log proof up to 128 KiB (131,072 bytes), and revocation manifest up to 256 KiB (262,144 bytes).
- **JSON Schema:** [docs/onramp/schemas/bundle-v1.schema.json](schemas/bundle-v1.schema.json).

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `schema` | string | MUST equal `"ordinality.bundle.v1"`. |
| `media_type` | string | `"application/vnd.ordinality.bundle.v1+json"` (always written by `pqvcs-sign`). |
| `kind` | string | `"signature"` when carrying `signature_b64`, or `"dsse_attestation"` when carrying `dsse_envelope`. |
| `signature_b64` | base64 string | Present if and only if `kind` is `"signature"` (mutually exclusive with `dsse_envelope`). Standard base64 of the canonical `.pqsig` bytes (section 4); decoded length MUST be `1..=65,536`. |
| `dsse_envelope` | object | Present if and only if `kind` is `"dsse_attestation"` (mutually exclusive with `signature_b64`). Post-quantum DSSE v1 envelope object (section 11). |
| `verification_material` | object | Optional embedded offline verification materials (always emitted as `{...}` by `pqvcs-sign`, even when empty). Unknown properties are rejected by the schema. |
| `verification_material.oidc_attestation` | object or `null` | Optional embedded `ordinality.oidc-attestation.v1` document (section 8). |
| `verification_material.tlog_proof` | object or `null` | Optional embedded `ordinality.tlog-proof.v1` (section 7) or `ordinality.rekor-proof.v1` (section 7.3) document. |
| `verification_material.rfc3161_timestamp_b64` | base64 string or `null` | Optional standard base64 of a DER-encoded RFC 3161 timestamp token/response; decoded length MUST be at most 64 KiB (65,536 bytes). |
| `verification_material.revocation_manifest` | object or `null` | Optional embedded `ordinality.revocation.v1` manifest (section 9). |

### 10.1 Mutual exclusivity and bundle verification rules

1. **Mutually exclusive payload.** A valid bundle MUST contain either `signature_b64` (`kind: "signature"`) or `dsse_envelope` (`kind: "dsse_attestation"`), never both and never neither. Passing a `dsse_attestation` bundle to `pqvcs-sign verify --bundle` fails with `bundle_error`; passing a `signature` bundle to `pqvcs-sign verify-attestation --bundle` fails with `attestation_error`.
2. **Signature bundle verification (`verify --bundle`, `crates/pqvcs-sign/src/verify/bundle.rs`).**
   - In OIDC mode, use explicit `--oidc-attestation` if given; otherwise require and verify `verification_material.oidc_attestation` (plus `--tsa-cert` if supplied).
   - If `verification_material.tlog_proof` is present, verify it against the decoded `.pqsig` bytes (using `--tlog-key`/`--tlog-root` if pinned, or unpinned cryptographic/Merkle verification otherwise). If `--tlog-key` or `--tlog-root` is set and no embedded proof is present, fail with `tlog_verification_failed`.
   - If `verification_material.revocation_manifest` is present, verify all entries against `--revocation-authority` pins (failing with `revocation_manifest_error` on invalid manifest) and check the verified signer `Key_ID` against both the embedded manifest and any external `--revocation-file` (`key_revoked`).
   - Run core `verify_artifact` on the decoded `.pqsig` bytes and target artifact, then run witnessed-time OIDC validity window checks (section 6.2 step 6).

## 11. Post-quantum DSSE envelope and in-toto Statement v1 (`application/vnd.in-toto+json`)

`pqvcs-sign attest` and `pqvcs-sign verify-attestation` (`crates/pqvcs-sign/src/dsse.rs`) wrap an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) JSON payload inside a [DSSE v1](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md) envelope signed with a `pqvcs-kernel` post-quantum key, packaged inside a `.pqbundle` (`kind: "dsse_attestation"`).

- **Payload type:** `application/vnd.in-toto+json`.
- **Predicate file size cap:** at most 512 KiB (524,288 bytes), regular UTF-8 JSON object file.
- **JSON Schema:** [docs/onramp/schemas/dsse-envelope-v1.schema.json](schemas/dsse-envelope-v1.schema.json).

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `payloadType` | string | MUST equal `"application/vnd.in-toto+json"`. |
| `payload` | base64 string | Standard base64 of the UTF-8 in-toto Statement v1 JSON bytes. |
| `signatures` | non-empty array of objects | One or more post-quantum signature entries (`minItems: 1`). At least one entry MUST verify under a pinned (or OIDC-attested) key. |
| `signatures[].keyid` | 96-hex string | Signer `Key_ID`; MUST equal the `Key_ID` derived from `(algorithm, publicKey)`. |
| `signatures[].algorithm` | string | Known signature algorithm ID (`id-MLDSA87-ECDSA-P384-SHA512`, `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`, or `ML-DSA-87`). |
| `signatures[].publicKey` | hex string | Encoded public key bytes for `signatures[].algorithm`. |
| `signatures[].sig` | base64 string | Standard base64 of the signature over the raw DSSE v1 PAE bytes (section 11.1), verified directly via `verify_signature` without `SignedHeader`. |

### 11.1 DSSE v1 Pre-Authentication Encoding (PAE)

Each signature in `signatures[]` is computed and verified directly over the standard DSSE v1 Pre-Authentication Encoding (`crates/pqvcs-sign/src/dsse.rs`, `dsse_pae`). **No `SignedHeader` is used**:

```text
DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>
```

- `<len(payloadType)>` and `<len(payload)>` are ASCII decimal byte lengths, separated by single ASCII spaces (`0x20`).
- `<payload>` is the raw decoded payload bytes (before base64 encoding), not the base64 string.
- For `application/vnd.in-toto+json` (29 bytes), the prefix is `DSSEv1 29 application/vnd.in-toto+json <len(payload)> ` followed immediately by the raw statement JSON bytes.

### 11.2 in-toto Statement v1 payload and predicate shorthands

After base64-decoding `payload`, the bytes MUST be valid UTF-8 encoding a JSON object with:

| JSON field | Type | Meaning & verifier checks |
| --- | --- | --- |
| `_type` | string | MUST equal `"https://in-toto.io/Statement/v1"`. |
| `subject` | non-empty array of objects | List of attested artifacts. Each entry has `name` (string) and `digest` (object mapping hash name `"sha384"` or `"sha512"` to lowercase hex digest). |
| `predicateType` | string | Predicate type URI; when `--predicate-type` is supplied to `verify-attestation`, MUST equal the resolved expected URI. |
| `predicate` | object | Predicate JSON object (up to 512 KiB when loaded from `--predicate`). |

**Predicate shorthands (`--predicate-type`, `resolve_predicate_type`):**

| Shorthand | Expanded `predicateType` URI | `--predicate <PATH>` required? |
| --- | --- | --- |
| `slsa-provenance` (or `slsa`) | `https://slsa.dev/provenance/v1` | Optional; if omitted, `pqvcs-sign attest` synthesizes a minimal SLSA Provenance v1 predicate with `buildDefinition.buildType = "https://ordinality.dev/buildtypes/pqvcs-sign/v1"`, optional `buildDefinition.externalParameters.{repository,revision}`, and `runDetails.builder.id = "https://ordinality.dev/pqvcs-sign/v1"` with optional `runDetails.metadata.invocationId`. |
| `spdx` | `https://spdx.dev/Document` | Required. |
| `cyclonedx` | `https://cyclonedx.org/bom` | Required. |
| Any other non-empty string | Passed through unchanged as a full URI | Required. |

### 11.3 Attestation verification order (`verify-attestation`)

`pqvcs-sign verify-attestation` MUST execute these checks in order:

1. **Trust policy setup.** Require at least one pinned `Key_ID` (`--key` / `--key-file`) or OIDC mode (`--oidc-issuer`, `--oidc-repo`, or `--oidc-subject`); otherwise fail with `attestation_error`.
2. **Read and unwrap bundle.** Read `--bundle` enforcing the 1 MiB `.pqbundle` cap (`bundle_error`) and require `kind: "dsse_attestation"` (`attestation_error`).
3. **OIDC verification (OIDC mode only).** Verify explicit `--oidc-attestation` or embedded `verification_material.oidc_attestation` via JWKS (and `--tsa-cert` if supplied), checking issuer, optional `--oidc-repo`, and optional `--oidc-subject` (`oidc_verification_failed`).
4. **DSSE signature verification.** Require `payloadType == "application/vnd.in-toto+json"`, decode `payload` from base64, require non-empty `signatures`, compute `dsse_pae(payloadType, payload_bytes)`, and require at least one entry in `signatures` whose `(algorithm, publicKey)` derives `keyid`, satisfies the pin set (and equals the OIDC-attested `Key_ID` in OIDC mode, plus explicit pins if both were supplied), and passes `verify_signature` over the PAE bytes (`attestation_error`).
5. **Revocation checks.** Verify and check any embedded `verification_material.revocation_manifest` and any external `--revocation-file` against the verified signer `Key_ID` (`revocation_manifest_error` / `key_revoked`).
6. **Statement and subject verification.** Parse `payload` as UTF-8 JSON object, check `_type == "https://in-toto.io/Statement/v1"`, check `predicateType` against resolved `--predicate-type` if configured, require non-empty `subject`, and require at least one subject entry matching optional `--name` (exact string equality) and matching the target artifact's `sha384` or `sha512` digest (case-insensitive hex) (`attestation_error`).
