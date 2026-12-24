# M8 wire dossier — M7 final candidate

**Status:** engineering freeze candidate for founder/M8 review only. This is
not a 1.0 freeze, M4 amendment, public release, external enablement or founder
decision.
**Machine-readable dossier:** `docs/m7/m8-wire-dossier.json`
**Implementation merge revision:** `62ab439af3f376fdf954e4cf4a105336a2997fed`
**Audited implementation revision:** `9894f76174b896f2dd15d4516977321c344c114c`
**Windows native host commit:** `3b58dea350e905a243ebcd1e2792227bfa9eb605`

## 1. Candidate and self-reference boundary

Wave 4B merged these inputs into `m7/final-candidate`:

- `m7/wave4-win-native-verify` at `3b58dea350e905a243ebcd1e2792227bfa9eb605`
- `m7/scrum-282-m7-4.1` at `c382c495ff36518f0cef81e83491ce81a8d321ec`
- `m7/scrum-283-m7-4.2` at `b6b02102957806112684228222f7a787ebbff719`

The M7-4.1 and M7-4.2 audits examined `9894f76174b896f2dd15d4516977321c344c114c`. The merge delta into
`62ab439af3f376fdf954e4cf4a105336a2997fed` added audit ledgers/evidence, case registrations, qualification tests
and evidence plumbing; it did not change the production implementation surface
outside those audit/qualification artifacts. Wave 4B reconciliation also fixed
one affected legacy drill: `offline_bundle.rs` changed under SCRUM-274 without
republishing the generated M4 standalone-format manifest, so the deterministic
publication was regenerated with `python3 docs/m4/standalone_format.py --write`
and the 67-test legacy corpus passed. This dossier is itself an artifact
overlay. A committed file cannot contain the hash of the commit that contains
it, so the final post-commit HEAD and final command log are intentionally
recorded in the external run report rather than forged here.

## 2. Audit delta reconciliation

| Finding/blocker | Status | Disposition |
| --- | --- | --- |
| M7A-F-01 | BLOCKED-EXTERNAL | implemented hosted transport/service is not the TLS 1.3 production reference transport or production encrypted endpoint |
| M7A-F-02 | BLOCKED-EXTERNAL | no production-adapter runner and no operator-supplied ORD_M7_TEST_PROFILE are available; real lanes fail closed |
| M7A-F-03 | BLOCKED-EXTERNAL | external G1 admission reducer is not wired into production service intake/dispatch; external admission remains closed |
| M7A-F-04 | BLOCKED-EXTERNAL | no live PostgreSQL, independent custody, two-writer/crash/capacity or timed production restore qualification |
| M7A-F-05 | BLOCKED-EXTERNAL | post-merge final-commit Windows AppContainer confirmation has not executed on this Linux host |
| FULL-LINUX-CHECK | BLOCKED-EXTERNAL | prior full Linux scripts/check.sh run in the M7-4.2 audit exited 1 in existing no-default-backend exact-selector tests; final post-commit result must be recorded exactly |


The M6 audit completed all eleven rows, closed the SCRUM-253/SCRUM-254 prior
findings, performed the skipped SCRUM-255/256 reviews, and found no confirmed
High/Critical M6 implementation defect. The M7 audit completed the 117-file
implementation-delta review and explicitly left the production transport,
real-mode adapter/profile, PostgreSQL/custody, Windows-final-confirmation and
audit-chain gaps open. None of those gaps is waived by this dossier.

Native lanes are strictly separated. The Windows evidence is a read-only report
from Daniel's Windows laptop at host commit `3b58dea350e905a243ebcd1e2792227bfa9eb605`, backend
`windows-appcontainer`, cases `M7Q-NATIVE-WINDOWS-001..005`, status
`passed`. Its summary digest is `sha384:8a2ad8b7fc60d8ae0cff6764768614ade52bdcf7cae0a6143d61ad09c2e2dca6362d011eb851f46b940e1d9580247abc`
and its report digest is `sha384:55058904f41f55cf331a2932b4b2f265bbf3bf4dc28efa32f0be307d0832fb1d4700bbee876e4a13ed84ef290b46cd14`. A final post-merge
Windows confirmation run remains pending on the final candidate commit. Linux
evidence never substitutes for Windows evidence.

## 3. Hashed golden inputs and preimages

| Artifact/input | SHA-384 |
| --- | --- |
| `docs/m7/wire-vectors/manifest.json` | `sha384:bb8916bd0269ffbd47b674fead11b5d60dcd1d8da1673c88a83f2580ebc2d7d4de6e736fac6c420d1c3c3868d5ecca78` |
| `docs/m7/roster-transition-vectors/manifest.json` | `sha384:5f7236aed5ec2e41ac75877bb6f024961e625d22781e858176a62ffaae2b7e3bcace21d4e652a09874ffa8f4309cf9f9` |
| `docs/m7/candidate-wire-table.json` | `sha384:90597cd97ae94049d01870586685dc9f113f2f00f5b49084de6469d233744615f9d1bc63ef50cac181569d3f9cbc1fbc` |
| `docs/m7/candidate-wire-table.md` | `sha384:829a824dbe7de4249ca3681b597f6b838239475cd23d8e8594280c81aaa204d7acc8cae60b31a9e04f85ccd5975d5b8b` |
| `docs/m7/roster-transition-wire-table.json` | `sha384:34208622bbf4be81e0dcd58e57129b0e6778bfdc2502869a4d2ef47668ace4bd070317d93452b342cbb0442a1415c718` |

The wire corpus has 76 objects and
47 cases (21 positive,
26 negative). The roster-transition corpus has
28 cases (3 accept,
25 reject). Exact preimages are retained as
`objects[*].bytesHex`; every object pins byte length, SHA-384 and SHA-256. The
genesis roster is `docs/m7/roster-transition-vectors/genesis-roster.bin` with
SHA-384 `sha384:1b9490e0490f18ec9e1bdaab9f2855cae65a2142da789e1f13d21d0ec2d829819a1c13baa421c6ef379384e6124e99df`.

### Legacy pins

| Pin | Path | SHA-384 |
| --- | --- | --- |
| `legacy/m4-approved-wire-table` | `docs/m4/approved-wire-table.md` | `sha384:d56cf93b0664f8ac4c90d608b0095442290d8e0955c54ff3b03ba66f347eb49a8e9dfb8cc69aad7c3abee717845304b0` |
| `legacy/m5-positive-agent-change-ocp` | `crates/pqvcs-cli/tests/fixtures/positive-agent-change.ocp` | `sha384:b8de236ecd07a082f72ff07e1e39d8274a37375596b398bcf8212796cc672b9b4680f95d035904b7d1ea3c1402b3bab3` |
| `legacy/m5-proof-fixture-manifest` | `docs/m5/proof-fixtures/manifest.json` | `sha384:1dd5851767d33ae39772af18ea731c1c7c43960ae39773574348ab209a112a1355a0f5836510251776e9a33f907e1a64` |
| `legacy/m6-hosted-fixture-contract` | `docs/m6/hosted-fixture-contract.md` | `sha384:2180baa7d3a63c53828869fed0aed316f706b3d4eb8f387801fdeca15edd80c3b766a0da4a285fd3314334e3b62298f0` |


## 4. Rust/Python agreement

The authoritative cross-implementation pin is Rust test
`m7_roster_transition_frozen_vectors_agree_with_python_reader`; independent
Python checks live in `test_wire_vectors.py`, `test_wire_independent_reader.py`,
`test_roster_transition_vectors.py` and `test_wire_table.py`. Agreement means
identical accepted bytes, transition IDs, roster digests, decode/re-encode
results, refusal codes, fields and offsets—not merely matching success counts.

## 5. Exact refused offsets

### Protected/transition/descriptor corpus

| Case | Code | Offset |
| --- | --- | ---: |
| `negative/transition/epoch-gap` | `ERR_TRANSITION_EPOCH_GAP` | `468` |
| `negative/transition/previous-nonzero-at-genesis` | `ERR_TRANSITION_PREVIOUS` | `420` |
| `negative/transition/successor-roster-digest` | `ERR_TRANSITION_DIGEST` | `480` |
| `negative/transition/cut-receipt` | `ERR_TRANSITION_CUT` | `21801` |
| `negative/transition/cut-root-target` | `ERR_TRANSITION_CUT` | `21749` |
| `negative/transition/epoch-overflow` | `ERR_TRANSITION_EPOCH_OVERFLOW` | `468` |
| `negative/transition/bad-signature` | `ERR_SIGNATURE_INVALID` | `26496` |
| `negative/descriptor/duplicate-kind-index` | `ERR_WITNESS_EVIDENCE_DUPLICATE` | `1336` |
| `negative/descriptor/unknown-kind` | `ERR_WITNESS_EVIDENCE_KIND` | `297` |
| `negative/descriptor/inline-content-conflict` | `ERR_WITNESS_EVIDENCE_CONTENT` | `999` |
| `negative/mixed-version/v1-read-as-v2` | `ERR_PCC_SCHEMA_VERSION` | `0` |
| `negative/mixed-version/v2-read-as-v1` | `ERR_PCC_SCHEMA_VERSION` | `0` |
| `negative/chain/65-transitions-over-bound` | `ERR_TRANSITION_CHAIN_BOUND` | `64` |


### Roster-transition corpus

| Case | Kind | Field | Offset |
| --- | --- | --- | ---: |
| `reject-gap` | `MonotonicityViolation` | `fromEpoch` | `351` |
| `reject-overflow` | `MonotonicityViolation` | `toEpoch` | `463` |
| `reject-fork` | `ScopeMismatch` | `previousTransition` | `408` |
| `reject-digest` | `ScopeMismatch` | `toRoster` | `468` |
| `reject-origin-scope` | `ScopeMismatch` | `origin` | `274` |
| `reject-zero-cut` | `InvalidValue` | `lastOldSize` | `21652` |
| `reject-operator-id` | `ScopeMismatch` | `nextRosterBytes.roster.operator.id` | `16388` |
| `reject-quorum-weakening` | `ScopeMismatch` | `nextRosterBytes.roster.f` | `577` |
| `reject-retired-key` | `InvalidValue` | `nextRosterBytes.roster.retiredKey` | `16423` |
| `reject-duplicate-key` | `InvalidValue` | `nextRosterBytes.roster` | `16423` |
| `reject-cut-regression` | `MonotonicityViolation` | `lastOldSize` | `21652` |
| `reject-target-log-scope` | `ScopeMismatch` | `CTX.targetLog` | `190` |
| `reject-signer-key` | `ScopeMismatch` | `SH.keyIds` | `78` |
| `reject-publisher-as-operator` | `ScopeMismatch` | `nextRosterBytes.roster.publisher` | `618` |
| `reject-key-reassignment` | `ScopeMismatch` | `nextRosterBytes.roster.keyBinding` | `11162` |
| `reject-cut-root-mismatch` | `ScopeMismatch` | `lastOldRoot` | `21667` |
| `reject-signature` | `NotEnabled` | `S.signature` | `21784` |
| `reject-missing-authority` | `NotEnabled` | `authorityEvidence` | `21803` |
| `reject-policy-roster-mismatch` | `ScopeMismatch` | `toRoster` | `468` |
| `reject-policy-rollback` | `MonotonicityViolation` | `priorPolicyDigest` | `296` |
| `reject-profile-change` | `ScopeMismatch` | `profile` | `34` |
| `reject-chain-bound` | `Malformed` | `chain` | `0` |
| `reject-unknown-transition-tag` | `UnknownRecord` | `tag` | `4` |
| `reject-truncated-package` | `Malformed` | `policyCommitEvidence` | `21812` |
| `reject-trailing-package` | `TrailingBytes` | `transitionPackage` | `21822` |


## 6. Reader/writer compatibility matrix

| Writer | Reader | Result | Evidence |
| --- | --- | --- | --- |
| M4/M5 change-proof/v1 | unchanged v1 verifier | accepted/replayed byte-exact when otherwise valid | `legacy/m5-positive-agent-change-ocp pin and LEGACY suites` |
| M4/M5 change-proof/v1 | M7 v2 dispatcher | refused as wrong schema, ERR_PCC_SCHEMA_VERSION at offset 0; no silent upgrade | `negative/mixed-version/v1-read-as-v2` |
| M7 change-proof/v2 | unchanged v1 verifier | refused as wrong schema, ERR_PCC_SCHEMA_VERSION at offset 0; no downgrade | `negative/mixed-version/v2-read-as-v1` |
| M7 change-proof/v2 strict epochs 0/1/2 | M7 v2 reader/writer | decode/re-encode byte exact | `positive/strict/protected-proof-epoch0..2` |
| M7 change-proof/v2 composite epochs 0/1/2 | M7 v2 reader/writer | decode/re-encode byte exact | `positive/composite/protected-proof-epoch0..2` |
| rostertransition/v1 strict/default | Rust and independent Python readers | accept exact transition IDs/roster digests for the three positive vectors | `m7_roster_transition_frozen_vectors_agree_with_python_reader plus Python vector tests` |
| legacy writer after roster cutover | post-cutover service/witness reader | prohibited/fenced; forward-only recovery with a new authorized pin | `rollout drill and recovery constraints` |


## 7. Upgrade floor and recovery constraints

- legacyVerificationFloor: M4/M5 v1 verification and historical replay remain supported without re-signing, renumbering, replacing or reinterpreting bytes.
- admissionFloor: epoch-zero genesis remains the only legacy admission point; every successor transition is exactly one epoch forward with checked arithmetic.
- wireFloor: v2 is an M8 candidate only. New protected publication behavior is policy-derived; no v1 proof is mutated into v2.
- pathBound: at most 64 transitions per verification path; 65 refuses with ERR_TRANSITION_CHAIN_BOUND at transition index 64.
- digestFloor: SHA-384 is the corpus digest of record; typed object IDs retain their algorithm binding and mixed digest domains fail closed.

Recovery constraints:

- Historical roster bytes, keys, receipts, policy releases, transitions and dependency closure objects must remain available by digest for replay.
- Losing a key alone does not revoke its historical signatures; retirement requires explicit authority evidence and an authorized cut.
- An exact old witness request may recover its original durable receipt but must never mint a new receipt or count a retry as another operator.
- Restored service state remains quarantined until continuity, fences, grants, revocations, cancellation, tombstones and pending intents reconcile.
- Rollback of acknowledged history is prohibited. After rotation or successor commit, legacy writers are fenced and recovery is forward-only.
- Missing keys, sequence gaps, corrupt manifests, uncertain freshness or expired terms cannot make restored bytes live.


## 8. Unresolved freeze decisions for Daniel/M8

| ID | Exact decision required |
| --- | --- |
| M8-Q1 | Should the 1.0 floor require strict-native-head evidence for every protected publication, or remain policy-derived as in the candidate corpus? |
| M8-Q2 | Is 64 transitions per verification path the final compatibility bound, and what operational migration is required before a long-lived deployment approaches it? |
| M8-Q3 | Are the v2 publication-digest and envelope-digest domains final, including exact self-digest exclusion rules? |
| M8-Q4 | Is publication field 13 exactly one canonical witnessevidence/v1 descriptor the final shape, and is field 15 reconciliation evidence mandatory in every v2 proof or only under policy? |
| M8-Q5 | Which witness-evidence kinds must be inline versus external in the frozen format, and are 1024 entries and the current object-size ceilings final? |
| M8-Q6 | What minimum historical key, roster, receipt and chain-link retention floor should 1.0 require for independent recovery and replay? |
| M8-Q7 | Should hosted-policy-release/v2 and rostertransition/v1 be frozen together with change-proof/v2 as one compatibility unit, or versioned independently with a negotiated capability matrix? |
| M8-Q8 | How long may mixed v1/v2 readers exist during upgrade, and what exact writer cutover rule prevents accidental downgrade? |
| M8-Q9 | Are strict and composite/default signature profiles both in scope for 1.0, and what is the migration rule between them? |
| M8-Q10 | What evidence bar does Daniel require before labeling any of these candidate bytes 1.0, given that M7 explicitly cannot freeze them? |


## 9. Boundary statement

This dossier uses synthetic local fixtures only. It uses no G1 external tenant
data, claims no G2 approval, performs no tenant action, opens no public release
and freezes no format. The candidate is ready for founder evidence review as an
M8 input; it is not production-qualified while the blockers in section 2 remain
open.
