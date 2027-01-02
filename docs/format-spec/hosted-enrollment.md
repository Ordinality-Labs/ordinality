# Hosted Enrollment Wire and Local State Formats (DRAFT)

> **Status: DRAFT.** This document defines the seven versioned hosted
> enrollment wire and local `.ord/` state formats used by `ord hosted` and
> self-hosted appliances: `pqvcs/hosted-enrollment-bundle/v1`,
> `pqvcs/hosted-enrollment-preview/v1`, `pqvcs/hosted-enrollment-preview/v2`,
> `pqvcs/hosted-enrollment-pin/v1`, `pqvcs/hosted-enrollment-pin/v2`,
> `pqvcs/hosted-transport-profile/v1`, and `pqvcs/hosted-client-credentials/v1`.
> Like the rest of the [file-format specification](README.md), these formats are
> drafts and are not frozen before 1.0.

This specification is written so that an independent client, verifier, or
compliance auditor can parse, validate, and digest-verify every hosted
enrollment artifact without reading Rust source code.

Sources, highest first:

1. Sans-I/O bundle, preview, and pin codecs:
   `crates/pqvcs-wire/src/hosted_bundle.rs`,
   `crates/pqvcs-wire/src/hosted_enrollment.rs`, and
   `crates/pqvcs-wire/src/rec_codec.rs`.
2. Transport profile and client credentials codecs and local `.ord/` inspector:
   `crates/pqvcs-hosted-client/src/hosted_transport.rs` and
   `crates/pqvcs-cli-core/src/hosted_state.rs`.
3. Cross-language golden vectors:
   `crates/pqvcs-kernel/vectors/hosted-enrollment/`
   (verified in Rust by `crates/pqvcs-wire/tests/hosted_enrollment_vectors.rs`
   and `crates/pqvcs-cli-core/tests/hosted_enrollment_vectors.rs`, and in Python
   by `docs/m6/test_hosted_enrollment_vectors.py`).

These formats introduce **no** new kernel `DomainTag` values in
`crates/pqvcs-kernel/src/encoding.rs` (the 42-tag kernel registry is unchanged)
and keep `pqvcs-wire` strictly sans-I/O.

## 1. Common Primitives and Grammars

### 1.1 Binary `rec_codec` Primitives

Binary records (`hosted-enrollment-preview/v1`, `hosted-enrollment-preview/v2`,
`hosted-enrollment-pin/v1`, `hosted-enrollment-pin/v2`) and the
`hosted-enrollment-bundle/v1` `canonical_bytes` signing preimage use the
big-endian primitives defined in `crates/pqvcs-wire/src/rec_codec.rs`:

| Notation | Wire encoding | Rules |
| --- | --- | --- |
| `U` | 8-byte unsigned integer (`u64`), big-endian | Truncated input returns `Truncated`. |
| `N` | 4-byte unsigned integer (`u32`), big-endian | Used for byte-slice lengths and list counts. |
| `B(x)` | `N(len(x)) \|\| x` | Length exceeding remaining input or field bound returns `Malformed` at the `N` prefix. |
| `D` | `B(x)` where `len(x) == 16` | 16-byte opaque identifier (team, repository, journal, target log). Wrong width returns `Malformed` at the `N` prefix. |
| `K` | `B(x)` where `len(x) == 48` | 48-byte key identifier or SHA-384 digest. Wrong width returns `Malformed` at the `N` prefix. |

Global binary record bounds:

- `MAX_RECORD_BYTES = 262,144` (`256 KiB`): checked before parsing any preview
  or pin record; oversized inputs return `Malformed` at offset `0`.
- `MAX_LIST_ITEMS = 65,536` (further tightened to `MAX_HOSTED_CHOICES = 32` for
  grants and evidence lists).
- Trailing bytes after the last field MUST be rejected (`TrailingBytes`).

### 1.2 Line-Oriented Text Key-Value Grammar

The three text formats (`pqvcs/hosted-enrollment-bundle/v1`,
`pqvcs/hosted-transport-profile/v1`, `pqvcs/hosted-client-credentials/v1`) share
a strict UTF-8 line-oriented `key = value` grammar:

1. Input MUST be valid UTF-8 and MUST NOT exceed `262,144` bytes (`256 KiB`).
2. Lines are split on ASCII LF (`\n`) or CRLF (`\r\n`). Canonical encoders
   ALWAYS emit ASCII LF (`\n`) with a single trailing `\n`.
3. Each line is trimmed of leading and trailing Unicode whitespace. Empty lines
   and lines beginning with `#` after trimming are ignored.
4. Every remaining line MUST contain at least one `=`. It is split on the first
   `=` into `(key, value)`, each trimmed of leading and trailing whitespace.
   Lines missing `=` MUST be rejected.
5. **Duplicate keys MUST be rejected.**
6. **Unknown keys outside the schema's closed key set MUST be rejected.** This
   prevents unauthenticated or unexpected key-value lines from being silently
   ignored.
7. Hexadecimal fields are emitted as lowercase ASCII hex (`[0-9a-f]`) by
   canonical encoders. Decoders accept both lowercase and uppercase ASCII hex
   (`[0-9a-fA-F]`), and MUST reject odd-length or non-hex strings.

### 1.3 Closed Enumerations

#### `HostedGrant` (9 values)

| Code (`u64`) | Text name | Meaning |
| --- | --- | --- |
| `1` | `enrolled-reader` | Read enrolled policy and scoped hosted metadata |
| `2` | `policy-publisher` | Publish signed policy releases |
| `3` | `witness-submitter` | Submit scoped witness-operation requests |
| `4` | `evidence-writer` | Write explicitly selected evidence |
| `5` | `evidence-reader` | Read retained evidence |
| `6` | `exporter` | Create, retry, and download exports |
| `7` | `reviewer` | Claim and update review subjects |
| `8` | `retention-administrator` | Administer retention and revoke hosted roles |
| `9` | `audit-reader` | Read scoped audit metadata |

#### `TransferKind` (4 independent booleans)

| Bit / slot order | Text name | Meaning |
| --- | --- | --- |
| `0` | `policy-distribution` | Signed policy distribution |
| `1` | `witness-operations` | Witness-operation requests and receipt collection |
| `2` | `evidence-retention` | Selected evidence retention |
| `3` | `review-sharing` | Review-projection sharing |

#### `EvidenceClass` (10 values)

| Code (`u64`) | Text name | Meaning |
| --- | --- | --- |
| `1` | `enrollment-metadata` | Team and repository enrollment metadata |
| `2` | `policy-releases` | Canonical signed policy release bytes and distribution evidence |
| `3` | `accepted-proof-bytes` | Accepted `.ocp` proof bytes |
| `4` | `acw-evidence` | Public ACW evidence in the proof closure |
| `5` | `witness-evidence` | Witness evidence in the proof closure |
| `6` | `dependency-objects` | Read-only dependency objects in the proof closure |
| `7` | `refusal-reports` | Labeled refusal reports |
| `8` | `git-mapping-observations` | Observed Git mapping facts |
| `9` | `review-events` | Derived review events |
| `10` | `service-audit-metadata` | Scoped service audit metadata without raw payloads or credentials |

#### `SyncHealth` (3 values)

| Code (`u64`) | Diagnostic name | Meaning |
| --- | --- | --- |
| `1` | `never-synced` | No synchronization has completed or failed since enrollment |
| `2` | `synced` | Last synchronization completed |
| `3` | `unavailable` | Last synchronization was unavailable or incomplete |

---

## 2. `pqvcs/hosted-enrollment-bundle/v1`

A signed enrollment bundle is exported by an appliance bootstrap and consumed by
`ord hosted preview --from-bundle` and `ord hosted enroll --from-bundle`.

### 2.1 Text Wire Layout (20 Known Keys)

Maximum text length: `MAX_BUNDLE_TEXT_BYTES = 262,144` bytes. Any key not listed
in the table below MUST be rejected with `HostedBundleError::Malformed("unknown bundle key")`.

| Order | Key | Required | Format & bounds |
| --- | --- | --- | --- |
| 1 | `schema` | Yes | Exact literal `pqvcs/hosted-enrollment-bundle/v1`. |
| 2 | `team` | Yes | 16-byte team ID as 32 ASCII hex chars. |
| 3 | `repository` | No | Optional 16-byte repository ID as 32 ASCII hex chars. Omitted on encode when `None`; empty value on decode treated as `None`. |
| 4 | `authority_journal` | Yes | 16-byte authority journal ID as 32 ASCII hex chars. |
| 5 | `target_log` | Yes | 16-byte target log ID as 32 ASCII hex chars. |
| 6 | `target` | Yes | UTF-8 target/branch name, `1..=4,096` bytes. |
| 7 | `trusted_policy_publisher` | Yes | 48-byte publisher `Key_ID` as 96 ASCII hex chars. |
| 8 | `publisher_public_key_hex` | Yes | Encoded `pqvcs/publickey/v1` bytes in ASCII hex, `1..=16,384` decoded bytes (`MAX_BUNDLE_PUBKEY_BYTES`). |
| 9 | `witness_roster_digest` | Yes | 48-byte witness roster digest as 96 ASCII hex chars. |
| 10 | `grants` | Yes | Comma-separated `HostedGrant` names (at least 1). Emitted in ascending enum code order (`1..=9`). Empty comma segments are ignored on decode; unknown names are rejected. |
| 11 | `transfers` | Yes | Comma-separated `TransferKind` names (at least 1). Emitted in fixed slot order (`policy-distribution`, `witness-operations`, `evidence-retention`, `review-sharing`). Unknown names are rejected. |
| 12 | `evidence` | Yes | Comma-separated `EvidenceClass` names (at least 1). Emitted in ascending enum code order (`1..=10`). Unknown names are rejected. |
| 13 | `retention_ms` | Yes | Base-10 unsigned 64-bit integer (`u64`). |
| 14 | `cancellation_export_ms` | Yes | Base-10 unsigned 64-bit integer (`u64`). |
| 15 | `endpoint` | Yes | Appliance TLS endpoint (`host:port` or `ip:port`), `1..=256` bytes, MUST NOT contain any Unicode whitespace. |
| 16 | `service_identity` | Yes | Expected TLS 1.3 SNI / service identity, `1..=253` bytes, MUST NOT contain any Unicode whitespace. |
| 17 | `ca_cert_der_hex` | Yes | Root CA DER certificate in ASCII hex, `1..=32,768` decoded bytes (`MAX_BUNDLE_CERT_BYTES`). |
| 18 | `service_leaf_digest` | Yes | 48-byte SHA-384 digest of appliance leaf TLS cert as 96 ASCII hex chars. |
| 19 | `signature_algorithm` | Yes | Non-empty signature algorithm identifier (UTF-8 on encode, e.g. `id-MLDSA87-ECDSA-P384-SHA512` or `ML-DSA-87`). |
| 20 | `signature_hex` | Yes | Raw signature bytes over `canonical_bytes` in ASCII hex, `1..=32,768` decoded bytes (`MAX_BUNDLE_SIGNATURE_BYTES`). |

### 2.2 Domain-Separated `canonical_bytes` Signing Preimage

The policy publisher signs the exact binary concatenation below (note that
`signature_algorithm` and `signature_hex` are NOT included):

| Order | Field | Encoding |
| --- | --- | --- |
| 1 | Domain prefix | `b"pqvcs/hosted-enrollment-bundle/v1\0"` (34 bytes, no length prefix) |
| 2 | `team_id` | `B(team_id)` (`N(16) \|\| 16 bytes`) |
| 3 | `repository_id` | If `Some(repo)`: `U(1) \|\| B(repo)` (`8 + 4 + 16 = 28` bytes). If `None`: `U(0)` (`8` bytes). |
| 4 | `authority_journal_id` | `B(authority_journal_id)` |
| 5 | `target_log_id` | `B(target_log_id)` |
| 6 | `target` | `B(target)` |
| 7 | `trusted_policy_publisher` | `B(trusted_policy_publisher)` (`N(48) \|\| 48 bytes`) |
| 8 | `publisher_public_key` | `B(publisher_public_key)` |
| 9 | `witness_roster_digest` | `B(witness_roster_digest)` (`N(48) \|\| 48 bytes`) |
| 10 | `requested_grants` | `N(count)` followed by `B(grant.name().as_bytes())` for each grant in ascending `HostedGrant` code order (`1..=9`). |
| 11 | `transfer_choices` | Four `U` values (`0` or `1`) in fixed order: `policy_distribution`, `witness_operations`, `evidence_retention`, `review_sharing`. |
| 12 | `selected_evidence` | `N(count)` followed by `B(class.name().as_bytes())` for each class in ascending `EvidenceClass` code order (`1..=10`). |
| 13 | `retention_ms` | `U(retention_ms)` |
| 14 | `cancellation_export_ms` | `U(cancellation_export_ms)` |
| 15 | `endpoint` | `B(endpoint.as_bytes())` |
| 16 | `service_identity` | `B(service_identity.as_bytes())` |
| 17 | `ca_cert_der` | `B(ca_cert_der)` |
| 18 | `service_leaf_digest` | `B(service_leaf_digest)` (`N(48) \|\| 48 bytes`) |

### 2.3 Bundle Refusal Conditions

Decoders MUST reject with `HostedBundleError::Malformed`:
- Input exceeding `262,144` bytes.
- Any line missing `=`, any duplicate key, or any key outside the 20 known keys.
- `schema != "pqvcs/hosted-enrollment-bundle/v1"`.
- Missing required field, invalid/odd/wrong-length hex, or unparseable `u64`.
- Unknown grant, transfer, or evidence class name, or empty grant/transfer/evidence set.
- `target` empty or `> 4,096` bytes; `publisher_public_key` empty or `> 16,384` bytes; `ca_cert_der` empty or `> 32,768` bytes; `signature_algorithm` empty; `signature` empty or `> 32,768` bytes.
- `endpoint` empty, `> 256` bytes, or containing whitespace; `service_identity` empty, `> 253` bytes, or containing whitespace.
- When binding a bundle to a repository via `to_preview`, a non-`None` `repository_id` that does not equal `repository.repository_id`.

---

## 3. `pqvcs/hosted-enrollment-preview/v2` and Legacy `v1`

An `EnrollmentPreview` is the canonical binary record whose SHA-384 digest a
user explicitly approves during `ord hosted enroll`.

### 3.1 Version Tags

- **v2 (canonical)**: `b"pqvcs/hosted-enrollment-preview/v2\0"` (35 bytes).
  Includes `scope.target` (`1..=4,096` bytes).
- **v1 (legacy, decode-only for pre-target enrollments)**:
  `b"pqvcs/hosted-enrollment-preview/v1\0"` (35 bytes). Omits `scope.target`
  (decoded as empty `Vec::new()`). `EnrollmentPreview::encode` preserves v1 only
  when `scope.target` is empty; all new enrollments constructed via
  `HostedScope::new` require a non-empty `target` and therefore emit v2.

### 3.2 Binary Wire Layout

Maximum record length: `MAX_RECORD_BYTES = 262,144` bytes.

| Order | Field | Encoding | Version | Bounds & validation |
| --- | --- | --- | --- | --- |
| 1 | Tag | Raw 35-byte NUL-terminated tag | v1 & v2 | Must match `PREVIEW_TAG` or `PREVIEW_TAG_V1`, else `UnknownRecord`. |
| 2 | `scope.team_id` | `D` | v1 & v2 | Exactly 16 bytes. |
| 3 | `scope.repository.repository_id` | `D` | v1 & v2 | Exactly 16 bytes. |
| 4 | `scope.repository.format` | `U` | v1 & v2 | MUST be non-zero (`!= 0`), else `InvalidValue`. |
| 5 | `scope.repository.hash_algorithm` | `B` | v1 & v2 | `1..=128` bytes (`MAX_HOSTED_NAME_BYTES`). Empty -> `InvalidValue`; `> 128` -> `Malformed`. |
| 6 | `scope.repository.signature_profile` | `B` | v1 & v2 | `1..=128` bytes (`MAX_HOSTED_NAME_BYTES`). Empty -> `InvalidValue`; `> 128` -> `Malformed`. |
| 7 | `scope.authority_journal_id` | `D` | v1 & v2 | Exactly 16 bytes. |
| 8 | `scope.target_log_id` | `D` | v1 & v2 | Exactly 16 bytes. |
| 9 | `scope.target` | `B` | **v2 only** | `1..=4,096` bytes. Empty -> `InvalidValue`; `> 4,096` -> `Malformed`. Absent in v1. |
| 10 | `trusted_policy_publisher` | `K` | v1 & v2 | Exactly 48 bytes. |
| 11 | `requested_grants` | `N(count)` + `count` x `U(code)` | v1 & v2 | `1 <= count <= 32` (`MAX_HOSTED_CHOICES`). Codes MUST be in `1..=9` and **strictly increasing** (`code[i] > code[i-1]`), else `InvalidValue`. |
| 12 | `transfer_choices` | 4 x `U` | v1 & v2 | Each MUST be `0` or `1` (else `InvalidValue`), in order `policy_distribution`, `witness_operations`, `evidence_retention`, `review_sharing`. At least one MUST be `1` (else `InvalidValue`). |
| 13 | `selected_evidence` | `N(count)` + `count` x `U(code)` | v1 & v2 | `1 <= count <= 32` (`MAX_HOSTED_CHOICES`). Codes MUST be in `1..=10` and **strictly increasing** (`code[i] > code[i-1]`), else `InvalidValue`. |
| 14 | `retention_terms.retention_ms` | `U` | v1 & v2 | Any `u64`. |
| 15 | `retention_terms.cancellation_export_ms` | `U` | v1 & v2 | Any `u64`. |
| 16 | `witness_roster_digest` | `K` | v1 & v2 | Exactly 48 bytes. |

Any unread trailing byte after field 16 MUST be rejected with `TrailingBytes`.

### 3.3 Preview Digest Rule

The canonical preview digest (`EnrollmentPreview::digest`) is:

```text
preview_digest = SHA-384(canonical_preview_bytes)
```

Because `canonical_preview_bytes` begins with the NUL-terminated version tag
(`pqvcs/hosted-enrollment-preview/v2\0` or `pqvcs/hosted-enrollment-preview/v1\0`),
the digest is inherently domain- and version-separated.

---

## 4. `pqvcs/hosted-enrollment-pin/v2` and Legacy `v1`

A `LocalEnrollmentPin` persists the approved preview, its verified SHA-384
digest, the independent sync enable/disable gate, the optional active policy
pin, and the last sync health status.

Local storage paths inside a repository's `.ord/` directory:
- Canonical path: `.ord/hosted-enrollment`
- Legacy fallback inspected read-only by diagnostics: `.ord/hosted-pin`

### 4.1 Version Tags

- **v2 (canonical)**: `b"pqvcs/hosted-enrollment-pin/v2\0"` (31 bytes).
  Embeds a v2 preview and includes `active_policy.policy_id` when a policy is active.
- **v1 (legacy)**: `b"pqvcs/hosted-enrollment-pin/v1\0"` (31 bytes).
  Embeds a v1 preview and omits `active_policy.policy_id` (decoded as `[0; 48]`;
  re-encoding a v1 pin with a non-zero `policy_id` is rejected with `InvalidValue`).

### 4.2 Binary Wire Layout

Maximum record length: `MAX_RECORD_BYTES = 262,144` bytes.

| Order | Field | Encoding | Version | Bounds & validation |
| --- | --- | --- | --- | --- |
| 1 | Tag | Raw 31-byte NUL-terminated tag | v1 & v2 | Must match `PIN_TAG` or `PIN_TAG_V1`, else `UnknownRecord`. |
| 2 | `preview_bytes` | `B(preview)` | v1 & v2 | MUST decode strictly as `PREVIEW_TAG` (for pin v2) or `PREVIEW_TAG_V1` (for pin v1). Cross-version nesting is rejected (`UnknownRecord`). |
| 3 | `preview_digest` | `K` | v1 & v2 | Exactly 48 bytes. MUST equal `SHA-384(preview_bytes)` (recomputed from decoded canonical preview for v2, raw `preview_bytes` for v1). Mismatch MUST be rejected with `ScopeMismatch`. |
| 4 | `sync_enabled` | `U` | v1 & v2 | `0` (false) or `1` (true); any other value -> `InvalidValue`. |
| 5 | `has_active_policy` | `U` | v1 & v2 | `0` (absent) or `1` (present); any other value -> `InvalidValue`. |
| 6a | `active_policy.epoch` | `U` | If `has_active_policy == 1` | Any `u64`. |
| 6b | `active_policy.policy_id` | `K` | **v2 only**, if `has_active_policy == 1` | Exactly 48 bytes. Absent in v1 (decoded as `[0u8; 48]`). |
| 6c | `active_policy.digest` | `K` | If `has_active_policy == 1` | Exactly 48 bytes. |
| 7 | `last_sync` | `U` | v1 & v2 | `SyncHealth` code in `{1, 2, 3}`, else `InvalidValue`. |

Any unread trailing byte after field 7 MUST be rejected with `TrailingBytes`.

---

## 5. `pqvcs/hosted-transport-profile/v1`

Stored at `.ord/hosted-transport` when enrolling from a signed bundle. Uses the
line-oriented text key-value grammar (Section 1.2).

### 5.1 Text Wire Layout (6 Known Keys)

Maximum file size enforced by local inspection: `MAX_LOCAL_HOSTED_FILE_BYTES = 262,144` bytes.
**Unknown keys outside the 6 keys below MUST be rejected** by both
`ClientTransportProfile::decode_text` and `hosted_state::inspect_transport`.

| Order | Key | Required | Format & bounds |
| --- | --- | --- | --- |
| 1 | `schema` | Yes | Exact literal `pqvcs/hosted-transport-profile/v1`. |
| 2 | `endpoint` | Yes | Non-empty appliance TLS endpoint (`host:port` or `ip:port`). |
| 3 | `service_identity` | Yes | Non-empty expected TLS 1.3 service identity (SNI and pin key). |
| 4 | `ca_cert_der_hex` | Yes | Non-empty even-length ASCII hex encoding of root CA DER certificate. |
| 5 | `service_leaf_digest` | Yes | 48-byte SHA-384 digest of appliance leaf TLS cert as 96 ASCII hex chars. |
| 6 | `credentials_path` | No | Optional UTF-8 path to client credentials file. Omitted on encode when `None`; empty value on decode treated as `None`. Relative paths are resolved against `.ord/` by local diagnostics. |

### 5.2 Refusal Conditions

- Any line missing `=`, duplicate key, or unknown key outside the 6 known keys.
- `schema != "pqvcs/hosted-transport-profile/v1"`.
- Missing or empty `endpoint`, `service_identity`, or `ca_cert_der_hex`.
- Odd-length or non-hex `ca_cert_der_hex`, or `service_leaf_digest` not decoding to exactly 48 bytes (96 hex chars).

---

## 6. `pqvcs/hosted-client-credentials/v1`

Stored at `.ord/hosted-credentials.conf` (default) or the path referenced by
`credentials_path` in `.ord/hosted-transport`. Uses the line-oriented text
key-value grammar (Section 1.2).

### 6.1 Text Wire Layout (6 Known Keys)

Maximum file size enforced by local inspection: `MAX_LOCAL_HOSTED_FILE_BYTES = 262,144` bytes.
**Unknown keys outside the 6 keys below MUST be rejected** by both
`ClientCredentials::decode_text` and `hosted_state::inspect_credentials_with_transport`.

| Order | Key | Required | Secret | Format & bounds |
| --- | --- | --- | --- | --- |
| 1 | `schema` | Yes | No | Exact literal `pqvcs/hosted-client-credentials/v1`. |
| 2 | `identity` | Yes | No | Non-empty authenticated peer identity (e.g. `developer-client` or `developer@ordinality.dev`). |
| 3 | `peer_secret_hex` | Yes | **YES** | Even-length ASCII hex, at least `32` decoded bytes (`>= 64` hex chars). |
| 4 | `cert_chain_der_hex` | Yes (transport codec) / Optional (lightweight diagnostics) | No | Comma-separated list of DER-encoded X.509 certificates in even-length ASCII hex, leaf certificate first. `ClientCredentials::decode_text` requires at least 1 valid certificate; `hosted_state.rs` uses the leaf certificate's `Validity.notAfter` as an expiry fallback when `expires_at_ms` is absent or `0`. |
| 5 | `private_key_pkcs8_der_hex` | Yes | **YES** | Non-empty even-length ASCII hex encoding of client PKCS#8 DER private key. |
| 6 | `expires_at_ms` | No | No | Optional base-10 unsigned 64-bit integer (`u64`), Unix epoch milliseconds. Appended by `ord hosted login` via `append_expires_at_ms`. When present and non-empty, MUST parse as `u64`. When `> 0`, takes precedence over leaf X.509 `notAfter` during local expiry inspection. |

### 6.2 Security, Permissions, and Redaction Requirements

1. **Secret redaction**: `peer_secret_hex` and `private_key_pkcs8_der_hex` MUST
   NEVER be logged, printed, formatted into `Debug` output, included in error
   messages, or retained in diagnostic summaries (`HostedCredentialsSummary`).
2. **File permissions and symlink refusal**: On Unix systems, credentials files
   MUST have owner-only permissions (`mode & 0o077 == 0`, e.g. `0600`) and MUST
   NOT be symlinks. Local inspection reports non-compliant permissions or
   symlinks via `permissions_ok = false` and a safe `permissions_warning`.
3. **Refusal conditions**:
   - Any line missing `=`, duplicate key, or unknown key outside the 6 known keys.
   - `schema != "pqvcs/hosted-client-credentials/v1"`.
   - Missing or empty `identity` or `private_key_pkcs8_der_hex`.
   - `peer_secret_hex` decoding to `< 32` bytes (`TransportError::AuthenticationFailed` in `ClientCredentials::decode_text`).
   - Empty or invalid hex in `cert_chain_der_hex` (in `ClientCredentials::decode_text`).
   - Non-`u64` value for `expires_at_ms` when present and non-empty.

---

## 7. Golden Vectors and Cross-Language Verification

Synthetic positive and negative golden vectors live in
`crates/pqvcs-kernel/vectors/hosted-enrollment/` with an index at
`crates/pqvcs-kernel/vectors/hosted-enrollment/manifest.json`. All keys,
certificates, and secrets in these fixtures are strictly synthetic test bytes
and MUST NEVER contain real credentials or tenant data.

Positive vectors cover all seven schemas:
- `bundle-v1-with-repo.txt` and `bundle-v1-without-repo.txt`
- `preview-v2.bin` and `preview-v1-legacy.bin`
- `pin-v2-with-policy.bin`, `pin-v2-no-policy.bin`, and `pin-v1-legacy.bin`
- `transport-profile-v1.conf` and `transport-profile-v1-minimal.conf`
- `client-credentials-v1.conf`

Negative vectors cover fail-closed refusals across text and binary schemas:
- Unknown keys (`neg-bundle-v1-unknown-key.txt`, `neg-transport-v1-unknown-key.conf`, `neg-credentials-v1-unknown-key.conf`)
- Duplicate keys (`neg-bundle-v1-duplicate-key.txt`, `neg-transport-v1-duplicate-key.conf`, `neg-credentials-v1-duplicate-key.conf`)
- Wrong schema / tag (`neg-bundle-v1-wrong-schema.txt`, `neg-preview-v2-wrong-tag.bin`)
- Trailing bytes (`neg-preview-v2-trailing-bytes.bin`, `neg-pin-v2-trailing-bytes.bin`)
- Digest mismatch (`neg-pin-v2-digest-mismatch.bin`)
- Oversize fields (`neg-bundle-v1-oversize-endpoint.txt`, `neg-preview-v2-oversize-target.bin`)

Cross-language verification in CI:

- **Rust (`pqvcs-wire`)**:
  `cargo test -p pqvcs-wire --test hosted_enrollment_vectors` verifies every
  bundle, preview v1/v2, and pin v1/v2 positive and negative vector, round-trip
  encoding, `canonical_bytes` SHA-384, and `EnrollmentPreview::digest()`.
- **Rust (`pqvcs-cli-core`)**:
  `cargo test -p pqvcs-cli-core --test hosted_enrollment_vectors` verifies local
  `.ord/` inspection of transport profiles, client credentials, and pins
  (including secret redaction assertions).
- **Python (independent reader)**:
  `python3 -m unittest docs/m6/test_hosted_enrollment_vectors.py` independently
  parses all seven formats, recomputes `canonical_bytes` SHA-384 for
  `hosted-enrollment-bundle/v1` and SHA-384 preview digests for
  `hosted-enrollment-preview/v2` and legacy `v1`, and asserts 100% pass rate on
  both positive and negative vectors.
