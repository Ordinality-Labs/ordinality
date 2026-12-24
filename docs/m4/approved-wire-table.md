# M4 approved wire table (EXT-APPROVED-WIRE-TABLE)

**Status:** approved by delegation for M4 core codec work. Dan Whitaker gave blanket authority on 2026-12-14 to decide anything needed to move M4; choices are in section 6 and logged as D-13. This file is generated: edit `docs/m4/wire_table_data.py`, run `python docs/m4/gen_wire_table.py`, and CI-check with `--check`. The machine-readable twin is `docs/m4/approved-wire-table.json`.

**Source spec:** `.kiro/specs/m4-server-core/` at labs/master `f54ac66424d770302dee747409e1f2048fa5d5e9`. Citations: `D:` design.md heading, `R:` requirement number, `FD15:` file in `docs/research/pre-m4/fd15-vectors/`.

**Closing evidence for the gate:** the SHA-256 of this file as merged, recorded in `docs/decisions-log.md`. Any later edit invalidates it (R: 17.3). This table selects bytes only. It is not signed-vector evidence, not DF-10 closure, and not an implementation authorization.

## 1. Scope

Every format named by tasks 1.10-1.41 has one row in section 4, in task order. Section 5 adds the three supporting records those rows embed. Tasks 1.42-1.47 (reserved names) are listed in section 5 as refused. Format status is `core` (enabled in M4), `companion-gated` (codec encodes and decodes; admission refuses until the signed capability manifest enables it) or reserved.

## 2. Primitives

| Name | Definition | Source |
|---|---|---|
| U | uint64, big-endian, 8 bytes | D: Wire, event, proof, and public contracts |
| N | uint32, big-endian, 4 bytes (counts, lengths, CRC) | same |
| B(x) | N(len(x)) \|\| x | same |
| L(T) | N(count) \|\| items of T. Default: sorted by encoded bytes, unique. A format that says "execution order" (every L(B(opID))) keeps the actual order and allows duplicates | same; D: Core dictionary |
| D | B(exactly 16 bytes): 20 bytes on the wire | same |
| K | B(exactly 48 bytes): 52 bytes on the wire; K(0) is 48 zero bytes | same |
| ID | B(ASCII "sha384" or "sha512") \|\| B(digest of that width) | same |
| H(x), h(x), id(x) | H = raw native hash of the pinned log; h(x) = B(H(x)); id(x) = B(alg) \|\| h(x). A fixed-context digest field never holds an encoded ID. | D: Core dictionary |
| SH | H2 \|\| H3 \|\| H4 of the signed header: B(profile) \|\| B(algorithm) \|\| L(B(48-byte component Key_ID)); 1 ID for strict ML-DSA-87, exactly 2 for composite (ML-DSA-87 first) | docs/format-spec/04-signed-records.md 4.1; D: Wire contracts |
| S(p) | B(p) \|\| B(signature algorithm) \|\| B(signature), outside the signed payload | D: Wire contracts |
| tag(t) | ASCII "pqvcs/" + t + NUL, with t = <type>/v<version> | R: 2.1; D: Admission registry |
| CTX | D(domain) \|\| D(journal) \|\| B(repo) \|\| D(targetLog) \|\| U(policyEpoch); B(repo) is empty only for a domain operation, otherwise B of the 16 raw repo bytes | D: Event bodies and endorsements |
| e(f) | offset of the first byte after field f; fields follow each other with no padding and no alignment | D: Wire contracts |

## 3. Rules every format inherits

| Rule | Statement | Source |
|---|---|---|
| G1 | Tag grammar: exact bytes `pqvcs/<type>/v<version>` + NUL; type is `[a-z][a-z0-9]*` or one of the enumerated hyphenated names; version is `[1-9][0-9]*`. Exact lookup only: no case folding, no punctuation stripping, no unknown version inference. | R: 2.1 |
| G2 | Every field is read in the stated order from the stated offset. No trailing bytes, no alternate encodings, encode(decode(b)) == b for every accepted input. | R: 2.1, 2.2 |
| G3 | Allocation bound: every N count and B length is checked against the remaining input with checked arithmetic BEFORE allocating. Heap allocation never exceeds 8 x input length. A count whose minimum item size times the count exceeds the remaining input is `Malformed`. | R: 2.2; D: Wire contracts |
| G4 | Signatures never enter an identifier. Entry_ID and every object ID is the hash of the canonical signed payload only. Only envelope/v2 commits to signature bytes (signature hash) and J events commit to the detached package list (authDigest). | R: 2.3; rust-kernel E1/E2 |
| G5 | A registered tag that is not enabled for the (era, tag, carrier, log kind, purpose, profile, signer-at-prestate) tuple is refused before any state change, on append and on verify. | R: 2.1; D: Admission registry |
| G6 | Reserved names (R: 2.5) and unallocated names (review-comments, artifact-provenance-ref, namespace-event) are never executable formats. A reserved or unallocated name is refused with `UnknownRecord` at offset 0. | R: 2.1, 2.5 |
| G7 | v1 verification stays unchanged forever. A v1 tag, or v1-shaped bytes under a v2 tag, is never admitted as new authority. | R: 2.4 |

### 3.1 Refusal errors and positions

Position is a zero-based byte offset from the start of the record being decoded.

| Error label | When | Position | DomainError (design.md Public contract) |
|---|---|---|---|
| UnknownRecord | tag is not registered or is unallocated, or a v1 tag is offered as v2 authority; a reserved name uses ActivationRefusal::ReservedValue | offset 0 | DomainError::Refused(RefusalReason::MalformedInput) (ActivationRefusal::UnallocatedName); reserved name: DomainError::Refused(RefusalReason::CapabilityUnavailable) (ActivationRefusal::ReservedValue); legacy v1 authority: DomainError::Refused(RefusalReason::LegacyAuthorityWrite) (ActivationRefusal::LegacyAuthorityWrite) |
| NotEnabled | tag is registered but its capability, era, carrier, purpose or profile is not enabled (G5) | offset 0 (tag) or the decisive byte of the offending discriminant | DomainError::Refused(RefusalReason::CapabilityUnavailable) (ActivationRefusal::DisabledCapability or ActivationRefusal::InactiveBranch); era/profile mismatch: DomainError::Refused(RefusalReason::AuthorityEraMismatch) or DomainError::Refused(RefusalReason::ProfileSetMismatch) |
| Truncated | input ends inside a field | offset = length of the input | DomainError::Refused(RefusalReason::MalformedInput) |
| TrailingBytes | bytes remain after the last field | offset of the first unconsumed byte | DomainError::Refused(RefusalReason::MalformedInput) |
| Malformed | an N count or B length exceeds the remaining input or a stated bound (G3) | offset of the first byte of the N prefix | DomainError::Refused(RefusalReason::MalformedInput); a stated size bound: DomainError::Refused(RefusalReason::BoundExceeded) |
| InvalidValue | a field value is outside its closed set, range or canonical form (unknown discriminant, unsorted or duplicate list item, nonzero reserved field, non-canonical text) | see 3.1a | DomainError::Refused(RefusalReason::MalformedInput) |
| ScopeMismatch | a bound identifier (domain, log, repo, purpose, epoch) differs from the expected pin | first content byte of the mismatching D/K/B field (after its N prefix), or the decisive byte of a U field | DomainError::Refused(RefusalReason::AuthorityDomainMismatch \| RefusalReason::RepoLogMismatch \| RefusalReason::LogIdMismatch \| RefusalReason::LogKindMismatch \| RefusalReason::GenesisPinMismatch \| RefusalReason::AuthorityEraMismatch \| RefusalReason::ProfileSetMismatch) |
| MonotonicityViolation | a counter, serial, epoch, size or cut moves backward or repeats | decisive byte of the offending field | DomainError::Refused(RefusalReason::SchedulerTimeRegression) or DomainError::Refused(RefusalReason::MalformedInput) |
| BaseOrdering | a base or predecessor reference is empty with nonzero index, or does not precede in the same log | decisive byte of the index field | DomainError::Refused(RefusalReason::MalformedInput) |
| NonAdjacentSeal | IssuanceSealed is not at landSeq + 1 | decisive byte of landSeq | DomainError::Refused(RefusalReason::MalformedInput) |
| StaleNonce | http-request nonce or token already consumed or expired | decisive byte of the nonce / expiresMs field | DomainError::Refused(RefusalReason::ConflictingRequestId) or DomainError::Refused(RefusalReason::DuplicateCompletion) |
| StaleResolution | merge-resolution does not match the recomputed conflict | first content byte of the conflict ID | DomainError::Conflict(ConflictKind::StaleMergeResolution) |
| RunAlreadyConsumed | a closed-run consumption key already exists with a different action (HTTP 409) | none (state error) | DomainError::Conflict(ConflictKind::TokenPayloadMismatch) |
| Incomplete | a required preimage, sidecar or section is missing | none (proof state) | DomainError::Refused(RefusalReason::IncompleteEvidence) |
| EcdsaFailed / MlDsaFailed / StrictFailed | cryptographic verification failed (spelling follows `crates/pqvcs-kernel/src/error.rs` `SigError`) | offset 0 of the signature slot | DomainError::Refused(RefusalReason::InvalidSignaturePackage) (SigError::EcdsaFailed \| SigError::MlDsaFailed \| SigError::StrictFailed) |

3.1a Position rule for InvalidValue and ScopeMismatch. This is the FD-15 checker convention (`check_vectors.py`): for a U field the position is the LAST (least significant) byte of the 8; for a B, D or K field it is the first content byte after the N prefix; for an N count it is its first byte. Examples: rootdigest purpose field at 20..27 -> 27; capsule kind at 17..24 -> 24; foreign-domain action -> the first domain content byte. Corpus rows that predate this rule and disagree are listed in section 7.

### 3.2 Bounds the spec leaves open

| Id | Applies to | Bound | Source |
|---|---|---|---|
| W1 | authority-event payload (one journal event, without frame) and rootdigest/v2 payload | <= 1,048,568 bytes (the 1 MiB frame cap of R: 2.7 minus N(len) and N(CRC)); rootdigest/v2 carries authority-event genesis payloads up to 1,048,568 bytes | R: 2.7; decision DW-02; crates/pqvcs-server-identity/src/rootdigest_v2.rs |
| W2 | any other single record payload (excluding authority-event/v1 and rootdigest/v2) | <= 262,144 bytes (rootdigest/v2 payload exception: <= 1,048,568 bytes) | decision DW-02 |
| W3 | path / path-pattern | <= 4,096 bytes, segment `[A-Za-z0-9._-]{1,255}` (pattern segment `**` or `[A-Za-z0-9._*?-]{1,255}`) | D: Privacy and locator |
| W4 | list count | <= remaining input / 4 and <= 65,536 items unless a format states less | decision DW-02 |
| W5 | opaque text (intent, note, reason) | UTF-8, no NUL, <= 4,096 bytes | decision DW-02 |
| W6 | role-package list per event | <= 64 packages | decision DW-02 |
| W7 | capsule/v1 kind 2 cold bundle | <= 268,435,456 bytes (256 MiB), <= 65,536 events, nesting <= 32, inclusion proof paths <= 64 nodes, RFC 9162 consistency proofs <= 65 nodes (including seed); same limits for a warm boundary; stream over a local spool; resource refusal is not success | D: Capsule roles / Cold cap per bundle; R: 2.7; crates/pqvcs-server-proofs/src/note_time.rs |

## 4. Formats (tasks 1.10-1.41)

### 1.10 `authority-event/v1`

- **Status:** core
- **Carrier:** journal event payload (frame = N(len) || payload || N(CRC32C(payload)); the leaf is the payload only)
- **Signed by:** No ordinary signature. Genesis: root via rootdigest/v2 purpose 2. All other authority is detached role packages bound by authDigest or by projection evidence.
- **Domain separation:** tag `pqvcs/authority-event/v1\0` (25 bytes); detached role signatures use input `ASCII("ord/auth/1\0") || SH(signer) || CTX || U(eventType) || B(exactTagIncludingNUL) || U(role) || K(signer) || B(subjectPayload) || B(priorPolicyDigest)`

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/authority-event/v1\0 | offset 0, 25 bytes |
| type | U | offset 25; closed set 0..12 (see discriminants) |
| domain | D | offset 33 |
| seq | U | offset 53; genesis = 0 |
| prevHeaderHash | B | offset 61; genesis: B(empty); otherwise the actual prior header digest |
| body | typed per `type` | see table below; offset 65 at genesis |

**type 0 AuthorityGenesis (seq 0 only)**

| Field | Encoding | Rule |
|---|---|---|
| journalLog | D |  |
| identityLog | D | distinct from journalLog |
| logProfile | B(ASCII) | registered profile |
| nativeHash | B(ASCII) | sha384 or sha512 |
| rootProfile | B(ASCII) |  |
| rootAlgorithm | B |  |
| rootKeyBytes | B |  |
| rootKeyID | K | recomputed; profile pin enforced |
| regionTag | B | `[a-z0-9-]{2,32}`, no hostnames or PII |
| recoveryPolicy | B | recovery bytes below |
| initialRepoPolicy | B | canonical policy/v1 epoch 0 |
| bootstrapCerts | L(K) | sorted distinct cert payload IDs incl. journal and identity keys at epoch 0 |
| publicationOrigin | B | opaque |
| witnessPolicyDigest | K | SHA-384 of the pinned canonical roster |
| minAuthWriteVersion | U | = 2 |
| legacyCuts | L(cut) | sorted by (kind, log); cut = U(kind) \|\| D(log) \|\| U(size) \|\| ID(root) \|\| K(policyDigest) \|\| K(SHA384(checkpointPayload)) \|\| K(certPayloadID) |
| closedAtMs | U | bootstrap extension, immediately after legacyCuts |
| initialOwner | D | must equal proposerAccount |
| proposerKey | K | = Key_ID(proposerTypedPK) = policy.proposerKey |
| proposerTypedPK | B(B(alg) \|\| B(public)) |  |
| rosterEpoch | U | = 0 |
| roster | B | roster below |
| storageRole | U | 1 native-A, 2 native-B |

**recovery bytes (inside B(recoveryPolicy))**

| Field | Encoding | Rule |
|---|---|---|
| mode | U | 1 personal, 2 managed |
| threshold | U | managed 2 <= t <= count; personal 0 only with empty admin list |
| adminRequiredAtEnroll | U | 0 or 1; managed = 1 |
| admins | L(D(account) \|\| B(typedPK)) | sorted by account; no duplicate accounts, keys or components |
| personalRecoveryTypedPK | B | empty for managed |
| noticeTypedPK | B | empty only if wait disabled |

**roster (inside B(roster))**

| Field | Encoding | Rule |
|---|---|---|
| publicationLog | D |  |
| origin | B |  |
| epoch | U |  |
| f | U |  |
| q | U |  |
| operators | L(D(operatorID) \|\| L(B(noteVerifierKey)) \|\| B(strictTypedPK) \|\| B(monitorTypedPK)) | sorted by operator; strict key empty only if inactive |

**type 1 IdentityCommitted, 2 RepoAccepted, 3 ArtifactAccepted, 5 RedactionCommitted, 6 LegalHoldCommitted (projection body PB)**

| Field | Encoding | Rule |
|---|---|---|
| journalLog | D |  |
| request | D |  |
| actor | K | primary signer key; K(0) for generated output |
| candidate | B | H(exact subject payload) |
| repo | D | owning repo for repo/artifact targets, zero D for domain/identity |
| expectedHead | B | main entry digest; zero outside type 2 |
| newHead | B | equal to expectedHead for no-head-change events |
| repoIndex | U | next projected-log position, not J seq |
| envelopeDigest | B | pins the exact accepted envelope |
| identitySize | U |  |
| identityRoot | B |  |
| policy | B | H(prior policy) |
| decision | B | H(decision tuple) |
| evidenceSet | B | H(L(ID(evidence)) \|\| L(package)) |
| objectClosure | B | H(L(ID(object))) |
| witnessPolicy | K |  |
| stamp | U |  |

**type 4 PolicyCommitted**

| Field | Encoding | Rule |
|---|---|---|
| scope | U | 1 repo -> PB follows; 0 domain -> D(J) \|\| B(policyPayload) \|\| K(authDigest) |

**type 7 LogKeyLifecycle**

| Field | Encoding | Rule |
|---|---|---|
| J | D |  |
| op | U | 1 activate exact log, 2 revoke exact log, 3 activate cohort, 4 revoke cohort |
| log | D | zero D sentinel for ops 3/4 |
| kind | U | 1 Repo, 2 Identity, 3 AuthorityJournal, 4 Artifact |
| cert | K |  |
| epoch | U |  |
| prevCert | B | empty at epoch 0 |
| authDigest | K | last 52 bytes of the payload |

**type 8 RepoBound**

| Field | Encoding | Rule |
|---|---|---|
| J | D |  |
| bindingPayload | B(repo-binding/v1) |  |
| authDigest | K | last 52 bytes |

**type 10 IssuanceSealed**

| Field | Encoding | Rule |
|---|---|---|
| landSeq | U | must be seq-1 (adjacent) |
| receiptEnvelope | B(envelope/v2) |  |

**type 11 RootActivated**

| Field | Encoding | Rule |
|---|---|---|
| J | D |  |
| R | B | D(domain) \|\| K(oldRoot) \|\| B(newAlg) \|\| B(newKey) \|\| K(newRoot) \|\| U(nextEpoch) \|\| ID(lastWitnessedJ) \|\| B(region) |
| oldRootPackage | B | B(alg) \|\| B(index) \|\| B(sig) |
| newRootPackage | B | B(alg) \|\| B(index) \|\| B(sig) |
| authDigest | K | last 52 bytes |

**type 12 StopDisposition**

| Field | Encoding | Rule |
|---|---|---|
| J | D |  |
| account | D |  |
| lineage | D |  |
| stopPayload | ID |  |
| issueJHead | ID |  |
| issueCut | U |  |
| expected | U |  |
| outcome | U | 1 installed, 2 superseded, 3 issuer disqualified |
| causeSeq | U |  |
| causeHeader | ID |  |
| policy | ID | no signatures, no sidecar |

- **Discriminants:** type: 0 AuthorityGenesis, 1 IdentityCommitted, 2 RepoAccepted, 3 ArtifactAccepted, 4 PolicyCommitted, 5 RedactionCommitted, 6 LegalHoldCommitted, 7 LogKeyLifecycle, 8 RepoBound, 9 MultiRepoBatchAccepted (RESERVED, rejected), 10 IssuanceSealed, 11 RootActivated, 12 StopDisposition.
- **Canonical rules:** Detached package list: `package = U(role) || K(signer) || B(sigAlg) || B(sig)`; sorted by (role, keyID); roles 1 original subject, 2 proposer, 3 admin approve, 4 subject PoP, 5 current recovery, 6 new recovery PoP, 7 independent notice/release, 8 predecessor log, 9 scoped artifact promotion, 10 reserved (reject), 11 new notice PoP. authDigest = B(SHA384(L(package))) over the exact sidecar. Genesis carries no signature inside its leaf.
- **Refusals:** seq 0 with nonempty prevHeaderHash, nonzero type at seq 0, or genesis fields at seq > 0 -> InvalidValue; type 9 or any value > 12 -> NotEnabled at offset 25; nonzero seq with prevHeaderHash != actual prior header digest -> ScopeMismatch at offset 61; missing/extra/duplicate packages -> InvalidValue; wrong role, log, epoch, purpose, scope or prior grants even with a valid signature -> ScopeMismatch; missing sidecar -> replay Incomplete.
- **Source:** D: Genesis and pinned trust · RC-05; D: Event bodies and endorsements; D: Bootstrap package; D: Non-circular commitments; D: Root activation; R: 2.1, 2.3, 4.1

### 1.11 `envelope/v2`

- **Status:** core
- **Carrier:** envelope field stored with R/I/Flog frames, anchored in J
- **Signed by:** None. Not client-signed; commits the signature hash.
- **Domain separation:** tag `pqvcs/envelope/v2\0` (18 bytes)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/envelope/v2\0 | offset 0 |
| index | U | log position from 0 |
| prevEntryHash | B | H(encoded envelope of index-1); index 0: zero bytes of the hash width |
| entryID | B | H(payload) |
| signatureHash | B | H(raw signature bytes); empty only for generated policy output |
| serverTimeMs | U | stamp |
| identityPosition | U |  |
| m1Reserved | B | MUST be empty (legacy merge slot) |
| domain | D |  |
| journal | D |  |
| seq | U | J sequence |
| repo | D |  |
| mergeRecord | B | canonical merge-record/v1 on a successful merge, otherwise B(empty); never a reference AND bytes |
| evidenceRef | B | raw native hash |
| policyRef | B | raw native hash |
| timeRef | B | raw native hash of the time blob |
| identitySize | U |  |
| identityRoot | B |  |

- **Discriminants:** none (fixed sequence).
- **Canonical rules:** Hash widths follow the log's native hash; never assume 48 bytes. The encoded envelope is the Merkle leaf. A projected record stores `B(envelope/v2) || B(subjectPayload) || L(package)`. Receipt envelope: index = a+1, prev = hash(J[a]), seq = a+1, same domain/J/repo, empty merge slot, same evidence/policy/time refs.
- **Refusals:** nonempty m1Reserved -> InvalidValue; mergeRecord present with a reference form -> InvalidValue; trailing byte -> TrailingBytes.
- **Source:** D: Checkpoint, merge and E5 evidence; D: Sealed groups; docs/format-spec/05-logs.md 5.1; FD15: structural-land.txt; decision DW-05

### 1.12 `logkeycert/v2`

- **Status:** core
- **Carrier:** certificate object plus detached package
- **Signed by:** Root, over rootdigest/v2 purpose 1
- **Domain separation:** tag `pqvcs/logkeycert/v2\0` (20 bytes); certificate_id = SHA-384(C) of the unsigned payload; the package is never hashed to name it

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/logkeycert/v2\0 | offset 0 |
| domain | D | offset 20; same as genesis |
| scope | U | offset 40; 1 exact log, 2 domain |
| log | B | exact-log: 16-byte log ID; domain: empty |
| kindMask | U | bit 0 Repo, 1 Identity, 2 AuthorityJournal, 3 Artifact; exact-log has one bit |
| logProfile | B(ASCII) |  |
| root | K |  |
| rootProfile | B(ASCII) |  |
| usage | U | bit 0 checkpoint, 1 land receipt (Repo only), 2 redacted marker (Repo only); zero/unknown invalid |
| hashAlg | B | sha384 or sha512 |
| logKeyID | K | recomputed from the typed key |
| logKey | B(alg) \|\| B(key) | typed public key |
| notBeforeMs | U |  |
| notAfterMs | U | nb < na, full containment |
| epoch | U | first 0, then contiguous |
| previousCertificateID | B | empty at epoch 0, otherwise 48 bytes |
| rotationMode | U | 0 first, 1 normal, 2 emergency |

- **Package:** B(C) || B(rootAlgorithm) || B(index) || B(rootSignature); strict root: index is exactly 4 BE bytes equal to the HSS q; composite root: index empty
- **Discriminants:** scope 1|2; rotationMode 0|1|2; kindMask and usage closed bitsets.
- **Canonical rules:** HSS root signature: nspk=0, q < 32768, LM-OTS type 4, LMS type 7; root public key XDR N(1) N(7) N(4) I[16] T1[32] (60 bytes); root Key_ID = SHA-384(B(rootAlg ASCII) || B(public XDR)). Root verifies the 48 digest bytes as the message.
- **Refusals:** unknown or zero mask/usage bits, nb >= na, epoch gap, wrong previous id, q mismatch, extra HSS bytes -> InvalidValue; unconsumed bytes -> TrailingBytes; wrong root purpose -> ScopeMismatch.
- **Source:** D: Strict root, certificates and scope · B-03 / RC-02; D: Root lifecycle; R: 6.1-6.5

### 1.13 `rootdigest/v2`

- **Status:** core
- **Carrier:** signature-input field (never stored as an entry)
- **Signed by:** Root signs SHA-384 of these whole bytes
- **Domain separation:** tag `pqvcs/rootdigest/v2\0` (20 bytes) and the purpose number

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/rootdigest/v2\0 | offset 0 |
| purpose | U | offset 20 |
| payload | B | offset 28; end = 32 + len(payload) |

- **Discriminants:** purpose: 1 log certificate, 2 authority genesis, 3 successor-root transition, 4 release manifest.
- **Canonical rules:** Digest = SHA-384 of the entire record. The purpose must match the payload type; never cross-sign.
- **Refusals:** unknown purpose -> InvalidValue at offset 20; purpose/payload type mismatch -> ScopeMismatch.
- **Source:** D: Strict root, certificates and scope; R: 6.1, 12.3

### 1.14 `checkpoint/v2`

- **Status:** core
- **Carrier:** checkpoint object; payload is the publication leaf
- **Signed by:** Log key with usage bit 0 (S(payload))
- **Domain separation:** tag `pqvcs/checkpoint/v2\0` (20 bytes) then SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/checkpoint/v2\0 | offset 0 |
| SH | SH | e(tag) |
| domain | D |  |
| log | D |  |
| kind | U | 1 Repo, 2 Identity, 3 AuthorityJournal, 4 Artifact; allowed cert kind bit = 1 << (kind-1) |
| profile | B |  |
| nativeHash | B |  |
| cert | K |  |
| epoch | U |  |
| size | U |  |
| nativeRoot | ID |  |
| cutSize | U |  |
| cutRoot | ID |  |
| identitySize | U |  |
| identityRoot | ID |  |
| heartbeatSerial | U |  |
| publicationPosition | U |  |
| origin | B |  |
| anchorIndex | U | Identity variant: 0 sentinel |
| anchorPayloadHash | B | Identity variant: empty |
| checkpointMs | U |  |
| coveredThroughMs | U | qualifies only the named durable J prefix [0, cutSize) |

- **Discriminants:** kind 1..4.
- **Canonical rules:** Pin log kind and ID externally. Differing roots at the same size, or a lower cut or serial, are refused. Time comes from a pre-commit immutable blob U(prev_ms) || U(close_ms) || U(policy_epoch) plus the typed policy payload ID; never hash a future checkpoint into its event.
- **Refusals:** kind outside 1..4 -> InvalidValue; kind not in the cert mask -> ScopeMismatch; cut/serial regression -> MonotonicityViolation; same size different root -> ScopeMismatch (fork evidence).
- **Source:** D: Checkpoint, merge and E5 evidence; D: Cut-qualified watermark; R: 7.x

### 1.15 `strict-witness/v1`

- **Status:** core
- **Carrier:** detached statement object
- **Signed by:** Independent strict witness, ML-DSA-87 purpose key only
- **Domain separation:** tag `pqvcs/strict-witness/v1\0` (24 bytes) then SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/strict-witness/v1\0 | offset 0 |
| SH | SH | strict profile, one component Key_ID |
| operator | D |  |
| rosterEpoch | U |  |
| domain | D |  |
| log | D |  |
| kind | U |  |
| size | U |  |
| nativeRoot | ID |  |
| cutSize | U |  |
| cutRoot | ID |  |
| nativeHeadPayload | ID |  |
| origin | B |  |
| publicationPosition | U |  |
| noteBodyDigest | B |  |

- **Discriminants:** kind as checkpoint/v2.
- **Canonical rules:** Carried in capsule section 11; the default list is empty. A strict requirement is never downgraded to an ordinary note signature.
- **Refusals:** non-strict SH -> ScopeMismatch; operator not in the pinned roster -> ScopeMismatch.
- **Source:** D: Proof transport · kind 2 (Type 11 strict payload); R: 7.x

### 1.16 `identity/v2`

- **Status:** core
- **Carrier:** entry (IdentityCommitted -> I)
- **Signed by:** H (active or stop-only), Rec, Adm as authorized; detached PoP for every new key
- **Domain separation:** tag `pqvcs/identity/v2\0` (18 bytes) then SH; PoP is detached over the complete unsigned transition payload

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/identity/v2\0 | offset 0 |
| SH | SH | e(tag) |
| domain | D |  |
| identityLog | D |  |
| account | D |  |
| lineage | D |  |
| epoch | U |  |
| kind | U | 1 enroll, 2 add, 3 rotate, 4 suspend, 5 restore, 6 revoke, 7 expire, 8 recover |
| phase | U | 1 propose, 2 apply, 3 withdraw |
| generation | U |  |
| targetKeyID | B | 48 bytes, must match the lineage at the request prefix |
| newTypedPK | B | B(alg) \|\| B(public) or empty |
| principalKind | U | 1 Human, 2 Service, 3 ArtifactSigner (R: 5.1; delegated agents are never identity principals); absent new key: 0 |
| purposes | U | closed bitset, ascending bit order: land 1, identity 2, review 4, hold 8, policy 16, artifact 32, recovery 64 (bit n = 1<<n); same numbering as policy k=1 `purpose`; any other bit invalid; absent new key: 0 |
| notAfterMs | U | zero lifetime invalid for activation; absent new key: 0 |
| requestID | B | empty for proposal or standalone apply, otherwise proposal payload ID |
| recoveryNewPK | B |  |
| suffix | kind 8: U(counter) \|\| K(currentRecoveryPolicy) \|\| D(credentialOwner) \|\| L(row) \|\| B(replacement) \|\| L(clear) \|\| B(nextNoticePK); other kinds: L() = four zero bytes | row = D(lineage) \|\| K(currentKey) \|\| U(expectedStopGen) \|\| U(disposition 1 revoke \| 2 restore); replacement = empty or D(freshLineage) \|\| B(typedPK) \|\| U(principal) \|\| U(purposeMask) \|\| U(nb) \|\| U(na); clear = D(issuer) \|\| D(target) \|\| U(exactGeneration); lists sorted and unique |
| owningOrgID | 00 \| 01 \|\| 16 bytes | optional Org_ID, at cursor B = end of the preceding fields; `02`, truncated Some, or `00` followed by junk is invalid |

- **Discriminants:** kind 1..8, phase 1..3. Propose+apply only for guarded power grants and permanent removals; stop, rotate, expire, enroll and recover are atomic apply.
- **Canonical rules:** Strict suspend fixture: SH = 96 bytes, owningOrgID starts at offset 318 and ends at 319 (absent) or 335 (present). Other variants compute the cursor, never use a constant. Self-rotation keeps lineage = Device_ID.
- **Refusals:** kind or phase outside range, unexpected purpose bits, stale generation -> InvalidValue; wrong Key_ID domain binding -> ScopeMismatch; bad org discriminant -> InvalidValue at the discriminant byte.
- **Source:** D: Identity bytes and ownership; D: Recovery transaction; FD15: identity-org-suffix.txt; R: 5.x

### 1.17 `approval/v2`

- **Status:** core
- **Carrier:** entry before its target (IdentityCommitted -> I only)
- **Signed by:** H, Adm or Rec per exact identity role
- **Domain separation:** tag `pqvcs/approval/v2\0` (18 bytes) then SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/approval/v2\0 | offset 0 |
| SH | SH |  |
| domain | D |  |
| identityLog | D |  |
| account | D |  |
| approver | K |  |
| epoch | U |  |
| proposal | ID |  |
| generation | U |  |
| role | U | 1 OrgAdmin, 2 AccountDevice, 3 Recovery, 4 Notice |
| decision | U | 1 approve, 2 cancel, 3 delivered, 4 owner-release |

- **Discriminants:** role 1..4, decision 1..4.
- **Canonical rules:** Only prior logged approvals count. A Notice receipt never counts as an admin or device vote; owner-release needs the independently enrolled owner notice credential.
- **Refusals:** role/decision outside range -> InvalidValue; stale generation -> InvalidValue; approval/v2 offered as a repo review -> NotEnabled.
- **Source:** D: Identity bytes and ownership; R: 5.x, 10.x

### 1.18 `delegation/v2`

- **Status:** core
- **Carrier:** entry before the first agent action (RepoAccepted -> R)
- **Signed by:** H delegator, never A
- **Domain separation:** tag `pqvcs/delegation/v2\0` (20 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/delegation/v2\0 | offset 0 |
| SH | SH |  |
| CTX | CTX | exactly the CTX for the grant's repo |
| delegator | B | 48-byte Key_ID (v1 field 1) |
| agentKey | B(alg) \|\| B(public) | profile must equal SH profile (v1 field 2) |
| workloadID | B | opaque; `local:agent` or `attempt:` + 32 lowercase hex |
| runID | B | opaque |
| scopes | L(scope) | exactly one scope; scope = B(repoID 16 bytes equal to CTX repo) \|\| L(B(pathPattern)) \|\| L(U(actionType 1..10)) |
| notBeforeMs | U |  |
| expiryMs | U | 0 < expiry - notBefore <= 604,800,000, no unsigned wrap |
| maxFiles | U |  |
| maxDeletes | U |  |
| maxBytes | U |  |
| maxOperations | U | zero = no additional allowance specified |
| denyPatterns | L(B(pattern)) | sorted unique; moves deny rules out of v1 field 5b's leading-`!` convention |

- **Discriminants:** action types 1..10 decode. Approval (3), PermissionChange (4), QuarantineDecision (8) and KeyChange (10) are refused at admission and grant issue (NonCanonical at the actionType item); the allowed set is {1,2,5,6,7,9}.
- **Canonical rules:** Core refuses a nonzero budget or a nonempty deny list it cannot enforce. Bounds are checked at issue, admission and replay.
- **Refusals:** scopes count != 1 or repo mismatch -> ScopeMismatch; window out of range -> InvalidValue at notBeforeMs; forbidden verb -> InvalidValue.
- **Source:** D: Event bodies and endorsements (scoped native delegation/v2); docs/format-spec/04-signed-records.md 4.6; R: 11.1; decision DW-06

### 1.19 `delegation-revocation/v1`

- **Status:** core
- **Carrier:** entry (RepoAccepted -> R, invalidates only the named grant)
- **Signed by:** role 2 delegator primary (reason 1) or old-policy proposer + exact threshold (reason 2); no SH
- **Domain separation:** tag `pqvcs/delegation-revocation/v1\0` (31 bytes), CTX, no SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/delegation-revocation/v1\0 | offset 0 |
| CTX | CTX |  |
| grant | ID | payload ID of the grant |
| reason | U | 1 withdraw, 2 admin revoke |

- **Discriminants:** reason 1|2.
- **Canonical rules:** The old grant must be in the same R; no head move.
- **Refusals:** reason outside {1,2} -> InvalidValue; grant not in R -> ScopeMismatch.
- **Source:** D: Core dictionary (table row 2); R: 11.1

### 1.20 `repo-binding/v1`

- **Status:** core
- **Carrier:** inline payload of RepoBound (authority-event type 8)
- **Signed by:** H owner + eligible domain Adm, detached packages bound by authDigest
- **Domain separation:** tag `pqvcs/repo-binding/v1\0` (22 bytes); CTX uses the bound repo log

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/repo-binding/v1\0 | offset 0 |
| CTX | CTX |  |
| home | D |  |
| owner | D |  |
| template | ID | genesis template payload ID |
| region | B | must equal the genesis RegionTag |
| cert | K |  |

- **Discriminants:** none.
- **Canonical rules:** Bind once; a foreign home is unsupported. The first RepoBound names the exact genesis template hash and a repo not bound before.
- **Refusals:** region differs from genesis -> ScopeMismatch; second binding for the same repo or log -> InvalidValue.
- **Source:** D: Event bodies (type 8 row); R: 3.2, 3.3

### 1.21 `http-request/v1`

- **Status:** core
- **Carrier:** API request authentication only; never a log record
- **Signed by:** exactly one S(payload) by H, scoped A, S or F with an allowed API purpose; recovery-specific intake requires Rec
- **Domain separation:** tag `pqvcs/http-request/v1\0` (22 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/http-request/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| method | U | 1 POST, 2 PUT, 3 DELETE |
| route | B | canonical ASCII API path: no query, percent, fragment, dot segments or alternate forms |
| body | ID | hash of the actual entity, including the empty body |
| token | D | server one-use fresh random challenge |
| nonce | D |  |
| expiresMs | U |  |

- **Discriminants:** method 1..3.
- **Canonical rules:** Challenge is bound to the TLS session, principal, method, route, body and epoch; consumed atomically before dispatch; redeemed nonce kept until expiry; 0-RTT forbidden. Gives no log rights.
- **Refusals:** method outside 1..3 -> InvalidValue; non-canonical route -> InvalidValue at the route length; reused nonce -> StaleNonce; altered payload on a resent token -> 422.
- **Source:** D: Core dictionary (http-request row); D: Admission registry

### 1.22 `merge-record/v1`

- **Status:** core
- **Carrier:** inline envelope/v2 mergeRecord field, successful merge only
- **Signed by:** none (covered by the signed land)
- **Domain separation:** tag `pqvcs/merge-record/v1\0` (22 bytes)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/merge-record/v1\0 | offset 0 |
| engineID | B |  |
| engineVersion | N |  |
| repo | 16 raw bytes | NOT B-prefixed |
| actualHead | B | Entry_ID |
| source | B | Entry_ID |
| bases | L(B(Entry_ID)) | sorted maximal bases, recomputed |
| policyID | B |  |
| resolutions | L(ID(merge-resolution)) |  |
| resultTree | ID |  |

- **Discriminants:** none.
- **Canonical rules:** Compare the actual prior head and independently recomputed sorted maximal bases; never accept a caller-supplied base. An empty-list policy must define the genesis merge. A dedicated content-reference alternative (FD-08) is a different version, not a second encoding.
- **Refusals:** base list differs from recomputation -> BaseOrdering; both reference and bytes -> InvalidValue.
- **Source:** D: Checkpoint, merge and E5 evidence (Merge carrier and event); R: 8.x

### 1.23 `merge-conflict/v1`

- **Status:** core
- **Carrier:** object in a rejected API result; never a log entry
- **Signed by:** none
- **Domain separation:** tag `pqvcs/merge-conflict/v1\0` (24 bytes) and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/merge-conflict/v1\0 | offset 0 |
| CTX | CTX |  |
| main | ID |  |
| source | ID |  |
| bases | L(ID) | each sorted maximal base |
| path | B | W3 path |
| terms | L(term) | term layout below; byte-sorted |
| policy | ID |  |

- **Term:** term = U(side) || U(baseOrdinal) || U(mode) || B(objectDigest); side 1 base, 2 main, 3 source; bases use side 1 with ordinals 1..n in sorted base order; main and source use ordinal 0; mode 0 absent/empty, 1 blob, 2 executable, 3 symlink, 4 gitlink, 5 directory; digest nonempty unless mode 0
- **Discriminants:** side 1..3, mode 0..5.
- **Canonical rules:** Path conforms to W3; one path per conflict; result list byte-sorted. Fingerprint = id(entire conflict).
- **Refusals:** path outside W3 or mode outside 0..5 -> InvalidValue.
- **Source:** D: Core dictionary (table row 3); R: 8.x

### 1.24 `merge-resolution/v1`

- **Status:** core
- **Carrier:** signed object referenced by change/evidence (form 3)
- **Signed by:** role 1: exactly one eligible H or scoped A at this pre-state
- **Domain separation:** tag `pqvcs/merge-resolution/v1\0` (26 bytes), SH, CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/merge-resolution/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| conflict | ID |  |
| path | B | W3 path |
| mode | U | 0..5 as merge-conflict |
| objectDigest | B |  |

- **Discriminants:** mode 0..5.
- **Canonical rules:** Path conforms to W3. The verifier recomputes the conflict, path, chosen object and authorized changed paths. Evidence only, never an approval.
- **Refusals:** stale conflict -> StaleResolution; path outside W3 or mode outside range -> InvalidValue.
- **Source:** D: Core dictionary (table row 4)

### 1.25 `monitor-state/v1`

- **Status:** core
- **Carrier:** local derived index object; never exported authority
- **Signed by:** none
- **Domain separation:** tag `pqvcs/monitor-state/v1\0` (23 bytes)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/monitor-state/v1\0 | offset 0 |
| domain | D |  |
| account | D |  |
| rosterHash | K |  |
| note | B |  |
| cursors | L(cursor) | cursor = D(operator) \|\| U(size) \|\| ID(root) |
| unresolvedTickets | L(ID) |  |
| alerts | L(ID) |  |

- **Discriminants:** none.
- **Canonical rules:** On reopen, check against external pins and the ticket/alert preimages, or stay closed.
- **Refusals:** cursor size regression -> MonotonicityViolation.
- **Source:** D: Core dictionary (monitor-state row)

### 1.26 `fork-evidence/v1`

- **Status:** core
- **Carrier:** signed export/API object
- **Signed by:** S(payload) by an enrolled human reporter or monitor service
- **Domain separation:** tag `pqvcs/fork-evidence/v1\0` (23 bytes) then SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/fork-evidence/v1\0 | offset 0 |
| SH | SH |  |
| domain | D |  |
| origin | B |  |
| kind | U | 1 two signed native heads, same log and size, incompatible root; 2 two witnessed notes, same origin and size, incompatible root |
| left | B |  |
| right | B | lexicographic left < right |

- **Discriminants:** kind 1|2.
- **Canonical rules:** Each nested head or note is validated at its own lifecycle, independent of the reporter. Missing consistency alone is not this proof.
- **Refusals:** left >= right -> InvalidValue at left; nested item invalid -> ScopeMismatch.
- **Source:** D: Core dictionary (fork-evidence row)

### 1.27 `policy/v1`

- **Status:** core
- **Carrier:** governance payload (genesis template, PolicyCommitted)
- **Signed by:** role 2 proposer + role 3 old-policy threshold, or role 5 personal recovery; genesis covered by the root
- **Domain separation:** tag `pqvcs/policy/v1\0` (16 bytes); NO SH; CTX is not repeated (domain and repo are in the body)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/policy/v1\0 | offset 0 |
| domain | D |  |
| repo | B | empty = domain scope (genesis template only) |
| epoch | U | 0 at genesis, then +1 |
| previous | B | empty at epoch 0 else H(exact prior payload) |
| proposerAccount | D |  |
| proposerKey | K |  |
| updateThreshold | U |  |
| voters | L(voter) | voter = D(account) \|\| B(typedPK) \|\| U(role 1 governance \| 2 offline recovery); sorted by account then key |
| e5Human | U | 1 collapsed, 4 full |
| e5Agent | U | 2 signed records, 3 reduced, 4 full |
| waitEnabled | U | 0\|1 |
| maxRequests | U | 1..64 |
| requestLifetimeMs | U | 1..604,800,000 |
| rules | L(rule) | sorted distinct encoded rows; deny wins; absence denies |

- **Rule bodies:** rule = U(k) || body from offset 8. k=1 grant: U(purpose, one bit of the identity/v2 `purposes` set) || D(account) || B(pattern) || U(effect 1 allow | 2 hard deny). k=2 merge: B(pattern) || U(mode 1 TextUtf8 | 2 BinaryOpaque | 3 ConflictAlways), at least one catchall, equal-specificity ambiguity rejected. k=3 hold/review: U(trigger 1..6) || B(pattern) || U(parameter) || U(threshold) || L(D(eligibleAccount)) || U(assurance 1 cooperative | 2 independent account | 3 isolated human) || U(ttlMs > 0) || U(reviewRequired 0|1). k=4 service trust: U(usage 1 copy ack | 2 status | 3 detector) || D(serviceAccount) || K(enrolledKey) || B(region) || D(copyID, zero except copy ack). k=5 detector binding: K(engineDigest) || K(ruleSetDigest) || U(required = 1). k=6 publication custody: D(operator) || B(floorTypedPK). Pattern is exactly `**`, a canonical literal path, or literal directory + `/**`.
- **Discriminants:** rule k 1..6; effect 1|2; mode 1..3; trigger 1..6; assurance 1..3; e5Human 1|4; e5Agent 2|3|4.
- **Canonical rules:** Personal: one independent recovery signer, threshold 1, not the proposer device. Managed: threshold >= 2 distinct accounts other than the proposer. Pattern comparison is bytewise, never a glob engine default. No arbitrary regex, no mutable config, no unspecified review/runner body.
- **Refusals:** unknown rule k, ambiguous merge rows, unsatisfiable threshold, proposer in voters, duplicate keys or components -> InvalidValue; epoch not previous+1 -> MonotonicityViolation; unevaluable rule -> refuse install (NotEnabled).
- **Source:** D: Bootstrap package (governance template); D: Core dictionary (policy row and rule variants); R: 10.1

### 1.28 `policyreceipt/v1`

- **Status:** core
- **Carrier:** generated projected PB subject only; never client-supplied
- **Signed by:** none; no SH, package list empty, actor K(0), signature_hash = B(empty)
- **Domain separation:** tag `pqvcs/policyreceipt/v1\0` (23 bytes) and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/policyreceipt/v1\0 | offset 0 |
| CTX | CTX |  |
| request | D |  |
| candidate | ID |  |
| policy | ID |  |
| decisionTuple | U(result) \|\| U(reason) \|\| U(generation) \|\| B(holdSubjectDigest) \|\| L(ID(usedVote)) |  |

- **Discriminants:** result: 1 allow, 2 held, 3 eligible for full recheck, 4 deny, 5 expired, 6 superseded, 7 canceled. reason: 0 normal, 1 mass delete, 2 protected, 3 CI path, 4 rewrite, 5 secret, 6 assurance, 7 missing required evidence, 8 stale, 9 veto, 10 cancellation, 11 expiry.
- **Canonical rules:** Several reasons: lowest matching number wins; a hard deny is never released. Unused generation 0, subject empty, vote list empty. PB.decision = H(decision tuple); recompute, never trust.
- **Refusals:** any client-supplied receipt -> NotEnabled; result or reason outside range -> InvalidValue; nonempty package list -> InvalidValue.
- **Source:** D: Core dictionary; R: 10.1

### 1.29 `holdsubject/v1`

- **Status:** core
- **Carrier:** object or event field; no direct entry
- **Signed by:** none (authenticated server subject), no SH
- **Domain separation:** tag `pqvcs/holdsubject/v1\0` (21 bytes) and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/holdsubject/v1\0 | offset 0 |
| CTX | CTX |  |
| request | D |  |
| candidate | ID | signed candidate preimage required even for held |
| main | ID |  |
| resultTree | ID |  |
| policy | ID |  |
| generation | U |  |
| reason | U | as policyreceipt reason |
| deadlineMs | U |  |
| evidence | L(ID) |  |

- **Discriminants:** reason 1..11.
- **Canonical rules:** Form 3 object with zero packages. If the candidate changes, use a new request; votes are not reused.
- **Refusals:** reason 0 -> InvalidValue; client-supplied -> NotEnabled.
- **Source:** D: Core dictionary; D: Attempt and gate states · B-04; R: 10.3

### 1.30 `holdapproval/v1`

- **Status:** core
- **Carrier:** entry (RepoAccepted -> R, no main change)
- **Signed by:** role 1 eligible current human key; never the proposer, subject or relevant delegator
- **Domain separation:** tag `pqvcs/holdapproval/v1\0` (22 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/holdapproval/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| subject | ID | holdsubject payload ID |
| generation | U |  |
| account | D |  |
| vote | U | 1 approve, 2 veto, 3 withdraw own existing vote |

- **Discriminants:** vote 1..3.
- **Canonical rules:** One current vote per account per generation; only the latest applies; veto or expiry cancels. Never a legal-hold release.
- **Refusals:** agent, Service or ArtifactSigner signer -> NotEnabled; vote outside range -> InvalidValue; stale generation -> InvalidValue.
- **Source:** D: Core dictionary; D: Event bodies (action-code rule); R: 10.3

### 1.31 `release-manifest/v1`

- **Status:** companion-gated
- **Carrier:** signed object inside an ArtifactAccepted event
- **Signed by:** enrolled F with release purpose (role 1) + separate detached release-root signature over rootdigest/v2 purpose 4 + required independent release approvals
- **Domain separation:** tag `pqvcs/release-manifest/v1\0` (26 bytes) then SH and CTX; rootdigest purpose 4

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/release-manifest/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| channel | B | ASCII `[a-z0-9._-]{1,64}` |
| channelSeq | U | >= 1, exactly previous + 1 |
| previousManifest | B | empty iff channelSeq = 1, otherwise ID bytes of the previous manifest payload |
| sourceRepo | D |  |
| sourceRevision | ID |  |
| tagEntry | B | empty or ID |
| evidence | L(ID) |  |
| artifacts | L(B(name) \|\| ID(artifactDigest)) | sorted by name, unique |

- **Discriminants:** none.
- **Canonical rules:** No channel promotion without both the F endorsement and the root signature. The release root is not the log-issuance root.
- **Refusals:** channelSeq gap or repeat -> MonotonicityViolation; missing either signature -> NotEnabled.
- **Source:** R: 12.3; D: Release and channel authentication; decision DW-04

### 1.32 `review-verdict/v1`

- **Status:** companion-gated
- **Carrier:** entry (RepoAccepted -> R, no main change)
- **Signed by:** role 1 eligible human only
- **Domain separation:** tag `pqvcs/review-verdict/v1\0` (24 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/review-verdict/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| candidate | ID | exact subject payload ID |
| generation | U |  |
| account | D |  |
| verdict | U | 1 approve, 2 veto, 3 withdraw |
| carry | U | 1 EXACT, 2 NO_CODE_CHANGE, 3 TRIVIAL_REBASE (off by default) |
| involvement | U | 0 none, 1 touched the content, 2 is the delegator |
| expiresMs | U | <= signing time + 1,209,600,000 (14 days, D-04) |

- **Discriminants:** verdict 1..3; carry 1..3; involvement 0..2.
- **Canonical rules:** Teams exclude author and delegator; solo cannot lower assurance. Exact-subject re-evaluation required.
- **Refusals:** involvement != 0 under a team policy -> NotEnabled; expiresMs beyond 14 days -> InvalidValue.
- **Source:** R: 10.5; D-04 (14-day TTL); decision DW-04

### 1.33 `checkstmt/v1`

- **Status:** companion-gated
- **Carrier:** signed evidence object, referenced by the R evidence set
- **Signed by:** S with signed runner purpose; never counts as an approval
- **Domain separation:** tag `pqvcs/checkstmt/v1\0` (19 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/checkstmt/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| candidate | ID |  |
| sourceTree | ID |  |
| baseTree | ID |  |
| resultTree | ID |  |
| policy | ID |  |
| toolchain | ID |  |
| dependencies | ID |  |
| testPlan | ID |  |
| runner | D | service account |
| outcome | U | 1 pass, 2 fail, 3 error, 4 skipped |
| startedMs | U |  |
| endedMs | U | >= startedMs |

- **Discriminants:** outcome 1..4.
- **Canonical rules:** Missing applicable evidence keeps a required check pending or refused, never passed.
- **Refusals:** endedMs < startedMs -> InvalidValue; runner not enrolled -> NotEnabled.
- **Source:** R: 11.4; decision DW-04

### 1.34 `evidencemanifest/v1`

- **Status:** companion-gated
- **Carrier:** signed object, referenced by the R evidence set
- **Signed by:** S evidence coordinator
- **Domain separation:** tag `pqvcs/evidencemanifest/v1\0` (26 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/evidencemanifest/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| candidate | ID |  |
| policy | ID |  |
| requiredCount | U | = count of statements |
| statements | L(ID(checkstmt)) | sorted unique |

- **Discriminants:** none.
- **Canonical rules:** Every ID must name a checkstmt bound to the same candidate and policy.
- **Refusals:** requiredCount != list count -> InvalidValue; statement for another candidate -> ScopeMismatch.
- **Source:** R: 11.4; decision DW-04

### 1.35 `rulemanifest/v1`

- **Status:** companion-gated
- **Carrier:** object; exact hash authorized by a signed policy rule (k=5)
- **Signed by:** none
- **Domain separation:** tag `pqvcs/rulemanifest/v1\0` (22 bytes)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/rulemanifest/v1\0 | offset 0 |
| engineID | B | ASCII |
| engineDigest | K | SHA-384 of the exact executable |
| overlapBytes | U | <= 4,096 |
| rules | L(B(ruleID) \|\| U(tier 1 quarantine \| 2 advisory) \|\| K(ruleDigest)) | sorted by ruleID, unique |

- **Discriminants:** tier 1|2.
- **Canonical rules:** SHA-384 over the exact approved rule bytes. Missing enabled implementation or qualified manifest refuses; never vacuous clean.
- **Refusals:** overlapBytes > 4,096 -> InvalidValue.
- **Source:** R: 10.4, 10.6; D: Core dictionary (rule k=5); decision DW-04

### 1.36 `scanevidence/v1`

- **Status:** companion-gated
- **Carrier:** object, deterministic scanner output bound by policyreceipt
- **Signed by:** none
- **Domain separation:** tag `pqvcs/scanevidence/v1\0` (22 bytes) and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/scanevidence/v1\0 | offset 0 |
| CTX | CTX |  |
| candidate | ID |  |
| ruleManifest | ID |  |
| verdict | U | 1 clean, 2 hit tier 1, 3 hit tier 2 only, 4 unknown |
| scannedBytes | U |  |
| skippedBytes | U |  |
| findings | L(B(ruleID) \|\| U(tier) \|\| B(path) \|\| U(startOffset) \|\| U(endOffset)) | sorted; no raw secret bytes |

- **Discriminants:** verdict 1..4.
- **Canonical rules:** verdict 1 only when skippedBytes = 0 and the findings list is empty. A timeout or unsupported data is verdict 4, never clean.
- **Refusals:** verdict 1 with skipped > 0 -> InvalidValue.
- **Source:** R: 10.4, 10.6; decision DW-04

### 1.37 `redaction/v1`

- **Status:** core (execution refused, D-03)
- **Carrier:** entry (RedactionCommitted -> R)
- **Signed by:** phase 1: role 1 human + distinct role 3 old-policy threshold; later phases: regional status service in role 1
- **Domain separation:** tag `pqvcs/redaction/v1\0` (19 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/redaction/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| original | ID |  |
| originalSeq | U |  |
| generation | U |  |
| phase | U | 1 authorize, 2 intent, 3 partial, 4 held, 5 complete, 6 canceled, 7 superseded |
| reason | U | 0 normal, 1 policy request, 2 hold, 3 storage uncertainty, 4 superseded, 5 canceled |
| region | B |  |
| prevStatusDigest | B | empty only on the first authorization |
| authDigestRef | B | empty on phase 1, else h(phase-1 payload) |
| observedCut | U |  |
| copyRows | L(D(copyID) \|\| K(ackKey) \|\| U(outcome) \|\| B(ack)) | sorted unique; outcome 0 registered, 1 intent, 2 removed, 3 retained under hold, 4 missing, 5 error; 0/1 carry empty ack |

- **Discriminants:** phase 1..7; reason 0..5; outcome 0..5.
- **Canonical rules:** Ack = S("ord/copy/1\0" || SH || CTX || ID(original) || U(gen) || D(copyID) || ID(intentHeader) || U(observedCut) || U(outcome) || B(region)). Terminal phases 5, 6, 7 are immutable.
- **Refusals:** destructive or status variants are refused by core (D-03) -> NotEnabled; phase transition not in the allowed graph -> InvalidValue. Allowed graph: Live->1; 1/3->2; 2->3; 1/2/3->4; 4->3 (after authorized release and recheck); 2/3->5; 1/3/4->6; 1/3/4->7. Phases 2-5 need the regional status service in role 1; phases 6 and 7 add role 2 original human proposer and role 3 exactly the current old-policy threshold excluding the proposer; terminal 5/6/7 immutable.
- **Source:** D: Regional deletion; R: 13.2-13.4; D-03

### 1.38 `redacted/v1`

- **Status:** core (execution refused, D-03)
- **Carrier:** signed object or API field in place of bytes
- **Signed by:** Log key with usage bit 2 (redacted marker)
- **Domain separation:** tag `pqvcs/redacted/v1\0` (18 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/redacted/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| original | ID |  |
| originalJSeq | U |  |
| originalHeader | ID |  |
| redactionAuthorization | ID |  |
| tombstoneGeneration | U |  |
| status | U | 1 logically tombstoned, 2 unlink-fenced, 3 regional copies purged, 4 partial/unknown, 5 held |
| reasonCode | U |  |
| region | B |  |

- **Capsule item:** capsule item: ID(original) || U(variant 1 canonical CAS bytes | 2 marker package) || B(content); variant 2 content = B(S(redacted/v1)) || U(originalJSeq) || U(authJSeq) || U(lastStatusJSeq)
- **Discriminants:** status 1..5.
- **Canonical rules:** Never a new leaf replacing the old one. Verifies commitment, never content or global erasure.
- **Refusals:** status outside 1..5 -> InvalidValue; marker signer without usage bit 2 -> ScopeMismatch.
- **Source:** D: Regional deletion; R: 13.2-13.4

### 1.39 `legalhold/v1`

- **Status:** core
- **Carrier:** entry (LegalHoldCommitted -> R)
- **Signed by:** role 1 authorized human + role 3 old-policy threshold excluding the proposer
- **Domain separation:** tag `pqvcs/legalhold/v1\0` (19 bytes) then SH and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/legalhold/v1\0 | offset 0 |
| SH | SH |  |
| CTX | CTX |  |
| op | U | 1 acquire, 2 release |
| holdID | D |  |
| region | B |  |
| targetCut | U |  |
| targets | L(ID(original) \|\| U(originalSeq)) | exact nonempty sorted object set at targetCut |
| acquireDigest | B | acquire: empty; release: exact prior acquire digest |

- **Discriminants:** op 1|2.
- **Canonical rules:** Monotone union of open holds, never last-writer-wins. A release covers the same targets and scope as its acquire.
- **Refusals:** release with empty or unknown acquireDigest -> InvalidValue; empty target list -> InvalidValue.
- **Source:** D: Regional deletion (type 6)

### 1.40 `intent/v1`

- **Status:** companion-gated
- **Carrier:** object referenced by the action's intent field (field 10)
- **Signed by:** none; the author's action signature binds its ID
- **Domain separation:** tag `pqvcs/intent/v1\0` (16 bytes)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/intent/v1\0 | offset 0 |
| text | B | UTF-8, no NUL, <= 4,096 bytes |

- **Discriminants:** none.
- **Canonical rules:** Never authorization. Absent intent in the action is one empty byte string `00000000`; present is a full Object_ID.
- **Refusals:** invalid UTF-8, NUL, or over 4,096 bytes -> InvalidValue.
- **Source:** D: Admission registry (intent row); docs/format-spec/04-signed-records.md 4.5 field 10; decision DW-04

### 1.41 `agentrun/v1`

- **Status:** core kind 3; extended kinds companion-gated
- **Carrier:** kind 3: signed summary attachment (never an entry); extended: companion-only entries
- **Signed by:** kind 3: enrolled observer device only (role 1)
- **Domain separation:** tag `pqvcs/agentrun/v1\0` (18 bytes) then SH(device) and CTX

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/agentrun/v1\0 | offset 0 |
| SH | SH | device |
| CTX | CTX |  |
| kind | U | 3 only in M4 core |
| run | D |  |
| grantID | B |  |
| startOp | B |  |
| terminalOp | B |  |
| terminalType | U | 7 RUN_END or 10 RUN_CLOSED |
| observedCount | U |  |
| orderDigest | B | H(L(B(opID))) in exact execution order including start and terminal |
| finalView | ID |  |

- **E5 summary blobs:** E5 summary blobs (the second Land input): U(1) human = D(domain) || D(repo) || B(opHead) || ID(finalView); U(2) agent = D(domain) || D(repo) || D(run) || B(grantID) || B(startOp) || B(terminalOp) || ID(finalView) || L(B(opID)) in execution order (not sorted, duplicates allowed) || ID(boundaryPayload); U(3) reduced agent = U(2) layout with an empty list; U(4) full upload replaces (does not prefix) U(1) and adds L(B(opID)) in execution order (not sorted, duplicates allowed).
- **Discriminants:** kind 3; terminalType 7|10; E5 summary kind 1..4.
- **Canonical rules:** Consumption key D(domain) || D(repo) || D(run) || ID(grant) || ID(terminalOp) is unique per (domain, repo, run, grant). Result names are MatchesDeviceBoundary or IndependentlyObserved (never emitted without a qualified recorder).
- **Refusals:** kind other than 3 -> NotEnabled; terminalType outside {7,10} -> InvalidValue; second consumption -> 409 RunAlreadyConsumed.
- **Source:** D: Checkpoint, merge and E5 evidence; D: Closed-run consumption; R: 11.2, 11.3, 11.6

## 5. Supporting and reserved formats

### `action/v2`

- **Status:** core
- **Domain separation:** tag `pqvcs/action/v2\0` (16 bytes) then SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/action/v2\0 | offset 0 |
| SH | SH | offset 16 (after the 16-byte tag) |
| domain | D | e(SH) |
| repoLog | D | pins the segment |
| body | v1 action fields 1..11 in order | actionType U, actorKeyID B(48), deviceOrWorkloadID B, delegationID B (empty = absent), runID B (present iff delegation), scope (repoID B(16 bytes, equal to the expected repo), L(B(path))), baseIndex U, baseEntryID B (empty iff baseIndex = 0), inputs L(ObjectID), outputs L(ObjectID), intent optional ObjectID, clientTime U |
| decoder checks (from 04-signed-records.md 4.5) | rules | delegationID and runID are both empty or both present (else InvalidValue); baseEntryID empty iff baseIndex = 0 (a base at index 0 with nonempty ID is a real base); intent is one empty byte string `00000000` when absent, otherwise a full ObjectID whose first byte string is a known algorithm name |

- **Refusals:** foreign domain or log with the same key -> ScopeMismatch at the domain byte; truncated -> Truncated; v1 tag -> UnknownRecord.
- **Source:** D: Admission registry; docs/format-spec/04-signed-records.md 4.5; FD15: envelope-action.txt; R: 3.1

### `land-receipt/v1`

- **Status:** core
- **Domain separation:** tag `pqvcs/land-receipt/v1\0` (22 bytes) then SH

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/land-receipt/v1\0 | offset 0 |
| SH | SH | 168 bytes for composite RFC |
| domain | D |  |
| repo | D |  |
| journalLog | D |  |
| repoLog | D |  |
| seq | U |  |
| index | U |  |
| entry | ID |  |
| tree | ID |  |
| env | ID |  |
| size | U |  |
| root | ID |  |
| cert | K |  |
| epoch | U |  |
| commitMs | U |  |
| M | U | the exact policy max delay in ms (max_delay_ms), checked add, no overflow |
| tier | U | 1 OperatorBoundedTime; 2 reserved and rejected |
| state | U | 1 DurableCommitted only (D: Receipt); any other value InvalidValue |

- **Refusals:** tier 2 -> NotEnabled; non-adjacent seal -> NonAdjacentSeal.
- **Source:** D: Receipt · B-04 / RC-01 (Worked offsets); FD15: land-receipt-seal.txt

### `capsule/v1 (kind 2 only)`

- **Status:** core (kind 2 only)
- **Domain separation:** tag `pqvcs/capsule/v1\0` (17 bytes)

| Field | Encoding | Rule |
|---|---|---|
| tag | pqvcs/capsule/v1\0 | offset 0 |
| kind | U | 2 only |
| manifest | B(U(subject_kind) \|\| D(domain) \|\| D(repo) \|\| ID(subject) \|\| ID(result) \|\| U(seq) \|\| U(index) \|\| L(ID(object)) \|\| L(ID(statement))) | kind 1 land, kind 2 artifact |
| manifestHash | K | SHA-384(manifest) |
| sections | L(U(type) \|\| B(L(B(item)))) | exactly one of each type 1..12, ascending |

- **Refusals:** kind != 2, unknown type, duplicate, unused element, trailing data -> InvalidValue / TrailingBytes.
- **Source:** D: Proof transport · kind 2; D: Capsule roles and verifier order

### Reserved, refused, never executable (tasks 1.42-1.47)

| Task | Names |
|---|---|
| 1.42 | tag/v1, coauthorattestation/v1 |
| 1.43 | deppointer/v1 and inactive capsule kinds |
| 1.44 | logfreeze/v1, segmentgenesis/v1 |
| 1.45 | hashtranslation/v1, hashmigration/v1 |
| 1.46 | workspace/v1, workattempt/v1 |
| 1.47 | workcheckpoint/v1, localop/v2 |

Each reserved name is refused with `UnknownRecord` at offset 0 (G6). Also refused: three unallocated names (`review-comments`, `artifact-provenance-ref`, `namespace-event`), a locator resolver in M4 (D-02), and `capsule/v1` kinds other than 2.

Operational signing contexts (`ord/auth/1`, `ord/copy/1`, `ord/ticket/1`, `ord/intake/1`, `ord/f3-ack/1`) are not registered object tags; they keep the same-length `ord/` spelling chosen by Ballot 1A and are specified where used (D: Event bodies and endorsements; D: Regional deletion; D: Approval assurance).

## 6. Decisions

Each choice the spec left open, chosen by Dan's tie-breakers (free first; most convenient for users; commercial success; most compliance; least legal risk).

| Id | Question | Choice | Why | How to reverse |
|---|---|---|---|---|
| DW-01 | Scope of this table | One table covers every format named in tasks 1.10-1.41 plus the supporting records they embed (action/v2, land-receipt/v1, capsule/v1, delegation/v2 scopes, E5 summaries) and lists 1.42-1.47 as reserved/refused only. | Free, least work for the codec lane, least legal/compliance surface: nothing unreviewed becomes active. | Delete rows from the JSON `formats` array; tasks that need them stay gated. |
| DW-02 | Size bounds the spec leaves open (W1, W2, W4-W7) | Chose conservative caps: 1,048,568-byte authority-event payload, 256 KiB per other record, 64 role packages, 4 KiB opaque text. The capsule cap is the spec's own 256 MiB (W7). | Compliance and denial-of-service safety first; all caps sit far above any size the design's worked examples produce (the largest, a land receipt with an ML-DSA signature, is about 5.4 KB). | Raise a cap by editing `BOUNDS` in `docs/m4/wire_table_data.py` and regenerating; a cap change is a wire change and needs a new contract PR. |
| DW-03 | Error names and positions | Table error names are test labels, each mapped to the design's single `DomainError` enum (design.md Public contract): the test asserts the mapped variant, field and offset, and no parallel enum is added. The corpus error names are reused; `NotEnabled` is added for registered-but-disabled tags. Positions follow the FD-15 checker (section 3.1a), not a new convention. | The corpus checker and the codec then agree on names and positions; `NotEnabled` separates 'unknown format' from 'known but off', which the tasks require ('no authoritative admission of inactive profiles'). | Rename in `ERRORS`; the corpus expectedError fields would need the same rename. |
| DW-04 | Companion record grammars with no text in the spec (review-verdict, checkstmt, evidencemanifest, rulemanifest, scanevidence, release-manifest, intent) | Defined here, in the spec's own primitives and field style, from the requirement text (R: 10.5, 11.4, 12.3, 10.4/10.6, 3.x). All stay `companion-gated`: the codec encodes and decodes them, admission refuses them until the signed capability manifest promotes them (D-05). | Free and compliant: the tasks can start and be tested with positive and negative vectors, while D: Admission registry still says unspecified variants 'remain refused even if a tag exists'. | Replace the grammar rows; no stored data exists because admission is off. |
| DW-05 | envelope/v2 trailing slots | Layout is the FD-15 R32b structural form: the v1 prefix through the empty M1 field, then D(domain), D(journal), U(seq), D(repo), B(merge), three raw-hash refs (evidence, policy, time), U(identitySize), B(identityRoot). | It is the only form that matches the design text ('stamp and identity tuple from land ... same evidence/policy/time refs'). `fd15_complete.py` envelope_v2() has one extra B(hash) slot and a U(2) placeholder tier; regenerate that fixture to this layout. | Insert the extra slot back in `envelope/v2`; both are one-field changes before any signed vector depends on the bytes. |
| DW-06 | delegation/v2 terminal fields | After the v1 fields 1..7 (exactly one scope for the CTX repo): U(maxFiles), U(maxDeletes), U(maxBytes), U(maxOperations), L(B(denyPattern)). Zero budget means 'no additional allowance specified'; core refuses nonzero budget or deny fields it cannot enforce. `delegation/v1` keeps its wire layout unchanged and encodes deny rules with a leading `!` (`0x21`) in field 5b, whereas `delegation/v2` moves them to `denyPatterns`. | Matches D: Event bodies verbatim and the FD-15 R32b input (four U fields and a list); closes FD-15 ambiguity 9. | Edit the delegation/v2 row; v1 wire layout is unchanged (`!` deny prefix stays in v1 field 5b). |
| DW-07 | Companion capabilities stay OFF in M4 core | review, CI evidence (checkstmt/evidencemanifest), scan evidence, release-manifest, extended agentrun and intent are `companion-gated`; policyreceipt, holdsubject, holdapproval remain core. | Follows D-05 (core/companion split) and D: Admission registry; least legal and compliance risk. | Flip `activation` for a format once its capability manifest entry exists. Per D-05 a policy rule that needs a companion capability (k=3 with reviewRequired=1, or a required-check rule) is refused at install (Refused{DisabledCapability}) while that capability is off, as R: 12 requires. |
| DW-08 | Approval mechanism | This file is the founder-approved wire table by delegation: Dan's blanket authority of 2026-12-14. Closing evidence for EXT-APPROVED-WIRE-TABLE is the SHA-256 of `docs/m4/approved-wire-table.md` as merged, recorded in `docs/decisions-log.md` by the integrator. Any later edit invalidates it. | Matches R: 17.3 ('silent edits ... invalidate the approval'); free and quick. | Revert the PR; the external prerequisite returns to unproduced. |

## 7. Not settled here

- Signed positive vectors and independent hashes for every row remain DF-10/EV-FD15-CORPUS work. This table only fixes the grammar they test.

- `fd15_complete.py` envelope_v2() must be regenerated to the DW-05 layout before it is used as a golden for task 1.11.

- The three FD-15 ambiguities 4-7 and 11 (concrete key bytes, roots and proof nodes) need fixture inputs, not grammar; they stay with the vector task (1.49, 1.100).

- Grammar written by this table, not covered by any spec hash: review-verdict, checkstmt, evidencemanifest, rulemanifest, scanevidence, release-manifest, intent (DW-04). They need K06 independent review before any capability manifest enables them.

- FD-15 corpus rows that disagree with section 3.1a must be regenerated or re-expected before they are goldens: none known after the checker convention was adopted; re-verify when the generator is rerun.

- D-13 and DW-01..DW-08 are not yet in `docs/decisions-log.md` (that file is not in this repo yet); the integrator records them with the SHA-256 when this PR merges.
