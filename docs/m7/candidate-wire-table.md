# M7 candidate wire table

**Schema:** `m7-candidate-wire-table/v1`

**Status:** engineering candidate for M7 implementation review; not an M4 amendment and not an approval freeze.

This table is separate from the M4 approved wire table. It fixes candidate bytes for M7 specification vectors only; it does not mutate any M4/M5/M6 wire contract.

## 1. Primitive encodings

| Primitive | Definition |
| --- | --- |
| `U` | unsigned u64, big endian, exactly 8 bytes |
| `N` | unsigned u32, big endian, exactly 4 bytes |
| `B(x)` | N(len(x)) || x |
| `L(T)` | N(count) || items in the order stated by the format; byte-list items use B(item) |
| `D` | B(x), exactly 16 bytes |
| `K` | B(x), exactly 48 bytes |
| `ID` | B(algorithm) || B(digest); algorithm is ASCII sha384 or sha512 and digest width must match |
| `tag(x)` | ASCII pqvcs/x followed by one NUL byte; the tag is not length-prefixed |
| `SH` | B(profile) || B(signatureAlgorithm) || L(B(48-byte component Key_ID)); strict has one component, composite has ML-DSA-87 first then ECDSA P-384 |
| `S(p)` | B(p) || B(signatureAlgorithm) || B(signature); identifiers and digest preimages use p, never signature bytes |
| `CTX` | D(domain) || D(authorityJournal) || B(repository) || D(targetLog) || U(policyEpoch) |

## 2. Bounds

| Bound | Value |
| --- | ---: |
| `canonicalRosterBytes` | 262144 |
| `changeProofBytes` | 16777216 |
| `gossipItemsPerHead` | 128 |
| `noteVerifierKeyBytes` | 512 |
| `operatorsPerRoster` | 64 |
| `originBytes` | 1024 |
| `signedTransitionPackageBytes` | 262144 |
| `signedTransitionPayloadBytes` | 262144 |
| `targetBytes` | 4096 |
| `trackedHeads` | 32 |
| `transitionsPerVerificationPath` | 64 |
| `witnessEvidenceEntries` | 1024 |
| `witnessRequestIdBytes` | 128 |
| `witnessStrictHeads` | 32 |

## 3. Candidate formats

### `witness-roster-bootstrap/v1`

canonical roster bytes pinned by digest in transitions, policy releases, witness pins and descriptors.

| Field | Encoding | Rule |
| --- | --- | --- |
| `publicationLog` | `D` | publication log identifier |
| `origin` | `B` | nonempty isolated C2SP origin, at most 1024 bytes |
| `epoch` | `U` | roster epoch; legacy admission still requires zero |
| `f` | `U` | maximum Byzantine operators for intersection reasoning |
| `q` | `U` | distinct-operator quorum |
| `operators` | `L(operator)` | operator = D(operatorID) || L(B(noteVerifierKey)) || B(strictTypedPK) || B(monitorTypedPK) |

Rules:

- operators sort strictly by operatorID; note keys sort strictly inside each operator
- every note key and every typed-key component occurs once in the whole roster
- strictTypedPK is empty only when strict is inactive; monitorTypedPK is mandatory
- 1 <= q <= n, f < q and 2q > n + f

### `hosted-witness/request/v1`

inherited canonical M6 witness request whose digest descriptors recompute.

| Field | Encoding | Rule |
| --- | --- | --- |
| `tag` | `pqvcs/hosted-witness/request/v1\0` | exact tag |
| `version` | `U` | exactly 1 |
| `requestID` | `B` | nonempty idempotency identifier, at most 128 bytes |
| `policy` | `pin` | K(policyID) || K(policyDigest) || U(epoch) || U(version) |
| `roster` | `pin` | K(rosterDigest) || U(epoch) || U(q) || U(f) || N(count) || D(operator)* |
| `publication` | `pin` | B(origin) || U(treeSize) || B(32-byte treeRoot) || N(strictHeadCount) || ID(strictHead)* |

### `hosted-witness/receipt/v1`

inherited canonical M6 replayable receipt; SHA-384 of these exact bytes seals a transition cut.

| Field | Encoding | Rule |
| --- | --- | --- |
| `tag` | `pqvcs/hosted-witness/receipt/v1\0` | exact tag |
| `version` | `U` | exactly 1 |
| `requestDigest` | `K` | SHA-384 of the exact canonical request bytes |
| `policy` | `pin` | same pin shape as the request |
| `roster` | `pin` | same pin shape as the request |
| `publication` | `pin` | same pin shape as the request |
| `operators` | `L(D)` | ascending unique counted operator IDs |
| `signedNote` | `B` | exact signed publication note bytes |
| `strictItems` | `N(count) || B(item)*` | exact strict native-head evidence items |
| `chainLinks` | `N(count) || B(item)*` | exact prior receipt bytes linking the quorum chain |

### `hosted-policy-release/v2`

signed policy-chain release whose exact original bytes are evidence for roster authorization.

| Field | Encoding | Rule |
| --- | --- | --- |
| `tag` | `pqvcs/hosted-policy-release/v2\0` | exact tag |
| `SH` | `SH` | publisher signature declaration |
| `CTX` | `CTX` | private domain, authority journal, repository, target log and policy epoch |
| `team` | `D` | team scope |
| `target` | `B` | branch/ref name or protected target; at most 4096 bytes |
| `policyID` | `K` | stable policy identifier |
| `policyDigest` | `K` | SHA-384(pqvcs/change-proof/policy-digest/v1\0 || policyBytes) |
| `policyEpoch` | `U` | release epoch; equal to CTX policyEpoch |
| `policyVersion` | `U` | release version inside that epoch |
| `predecessorPolicyDigest` | `K` | 48 zero bytes only for epoch zero, otherwise exact predecessor digest |
| `policyBytes` | `B` | exact canonical policy bytes; release metadata stays outside them |
| `transitionID` | `K` | SHA-384 of the authorized transition payload T, or zero for a policy-only release |
| `toRosterDigest` | `K` | SHA-384 of the roster activated by the release, or zero when no roster is activated |
| `effectiveCut` | `U` | last old-tree size authorized by the release, or zero when not applicable |

**Package:** S(payload); signatures verify over the complete payload including tag, SH and CTX.


### `rostertransition/v1`

signed epoch transition T binding prior policy, roster digests, successor roster bytes and the final old receipt cut.

| Field | Encoding | Rule |
| --- | --- | --- |
| `tag` | `pqvcs/rostertransition/v1\0` | exact tag |
| `SH` | `SH` | rotation authority signature declaration |
| `CTX` | `CTX` | authority scope; CTX policyEpoch is the successor policy epoch and equals toEpoch in this corpus |
| `team` | `D` | team scope |
| `target` | `B` | protected target; at most 4096 bytes |
| `publicationLog` | `D` | witness publication log |
| `origin` | `B` | exact isolated publication origin |
| `priorPolicyDigest` | `K` | policy digest immediately before the cut |
| `fromEpoch` | `U` | source epoch |
| `fromRoster` | `K` | SHA-384 of the exact canonical source roster bytes |
| `previousTransition` | `K` | zero only from genesis; otherwise SHA-384(previous T) |
| `toEpoch` | `U` | exactly fromEpoch + 1 without overflow; violation is reported at the first byte of toEpoch |
| `toRoster` | `K` | SHA-384(nextRosterBytes) |
| `nextRosterBytes` | `B` | exact canonical successor roster bytes |
| `lastOldSize` | `U` | final witnessed size in the old epoch |
| `lastOldRoot` | `ID` | typed native root of the final old cut |
| `lastOldReceipt` | `K` | SHA-384 of the exact final old receipt bytes |

**Package:** S(T) || B(authorityEvidence) || B(policyCommitEvidence); transitionID = SHA-384(T), never a signature digest.


Rules:

- T and each canonical roster are at most 262144 bytes
- a skipped epoch, epoch decrease or overflow refuses closed before roster replacement
- retirement requires explicit authority evidence; losing a key alone never revokes historical signatures
- the old roster is resolved by digest from the authenticated predecessor/closure rather than duplicated inside T

### `witnessstate/v2`

epoch-aware hosted witness state carrying the transition and counted-operator pins.

| Field | Encoding | Rule |
| --- | --- | --- |
| `tag` | `pqvcs/witnessstate/v2\0` | exact tag |
| `scope` | `B` | private witness scope |
| `publicationLog` | `D` | publication log identifier |
| `origin` | `B` | exact isolated C2SP origin |
| `epoch` | `U` | active roster epoch |
| `rosterDigest` | `K` | SHA-384 of active canonical roster bytes |
| `transitionID` | `K` | zero at epoch zero, otherwise SHA-384(T) that activated this epoch |
| `size` | `U` | witnessed tree size |
| `root` | `ID` | typed native root Object_ID |
| `receiptDigest` | `K` | SHA-384 of exact canonical receipt bytes |
| `countedOperator` | `L(D)` | ascending unique operator IDs counted toward quorum |
| `fence` | `U` | monotonic publication fence |

### `witnessevidence/v1`

canonical ordered dependency descriptor carried as PCC v2 publication field 13.

| Field | Encoding | Rule |
| --- | --- | --- |
| `tag` | `pqvcs/witnessevidence/v1\0` | exact tag |
| `epoch` | `U` | epoch of the counted quorum |
| `rosterDigest` | `K` | active canonical roster digest |
| `transitionID` | `K` | zero at genesis, otherwise activating transition payload digest |
| `policyDigest` | `K` | policy digest under which evidence was counted |
| `requestDigest` | `K` | recomputed canonical M6 request digest |
| `receiptDigest` | `K` | recomputed canonical M6 receipt digest |
| `entries` | `L(entry)` | entry = U(kind) || U(index) || K(contentID) || B(inline); sorted by kind then index |

| Evidence kind | Meaning |
| ---: | --- |
| 1 | `anchor` |
| 2 | `policy-chain` |
| 3 | `transition` |
| 4 | `roster` |
| 5 | `request` |
| 6 | `receipt` |
| 7 | `checkpoint` |
| 8 | `strict-item` |
| 9 | `chain-link` |
| 10 | `git-mapping` |
| 11 | `live-check` |

Rules:

- indices are unique and contiguous from zero within each kind
- contentID is SHA-384 of exact nonempty external object bytes when inline is empty
- when inline is nonempty it must hash to contentID and is itself the dependency bytes
- unknown/unreferenced entries, duplicate aliases and conflicting inline/external bytes fail closed
- requestDigest and receiptDigest are recomputed canonical digests, not caller-supplied transport claims

### `change-proof/v2`

M7 protected proof envelope retaining the eleven-record order and twelve-section capsule.

| Field | Encoding | Rule |
| --- | --- | --- |
| `outer` | `tag || N(11) || B(record[1]) || ... || B(record[11]) || B(transportChecksum)` | same record count, order and framing as v1 |
| `header.schema` | `bytes` | exactly pqvcs/change-proof/v2 |
| `publication.requiredWitnessEvidence` | `bool field 11` | derived from authenticated policy; strict implies required |
| `publication.strictNativeHeads` | `bool field 12` | strict native-head requirement derived from authenticated policy |
| `publication.evidenceDescriptor` | `bytes field 13` | exactly one canonical witnessevidence/v1 descriptor; not a list or unordered bag |
| `publication.publicationDigest` | `bytes field 14` | SHA-384(pqvcs/change-proof/publication-digest/v2\0 || canonical publication record with field 14 excluded) |
| `publication.reconciliation` | `bytes field 15` | exact canonical witness-intake reconciliation evidence |

Rules:

- result.changeProofEnvelopeDigest is SHA-384(pqvcs/change-proof/envelope-digest/v2\0 || framed prefix through the Capsule record)
- the trailing transport checksum remains SHA-384(framed prefix through the Capsule record, including the actual version tag) and excludes Result and itself
- all other v1 evidence digest domains and their self-digest exclusion rules are retained unchanged
- the twelve-section capsule is unchanged; no thirteenth section is added

## 4. Legacy pins

- `docs/m4/approved-wire-table.md`
- `crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp`
- `docs/m5/test_demo_contract.py`
- `docs/m5/proof-fixtures/manifest.json`
- `docs/m6/hosted-fixture-contract.md`

## 5. Required refusal coverage

- epoch gap, decrease or u64 overflow
- nonzero previousTransition at genesis or zero previousTransition after genesis
- same-epoch fork, mixed-epoch evidence, missing or circular chain dependency
- cut mismatch: wrong lastOldSize, lastOldRoot or lastOldReceipt
- old-roster signature replayed in a new epoch without authority evidence
- retired-key use after the authorized cut
- strict quorum missing on an affected native head
- protected write refusal when required witness evidence is absent
- v1 bytes sent to a v2 reader or v2 bytes sent to the unchanged v1 reader
- publication field 13 encoded as the obsolete v1 BytesList shape
- digest computed with publication-digest/v1 or envelope-digest/v1 in a v2 proof
