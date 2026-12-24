# M5 PCC/ACW schema test plan

**Status:** Wave 0 test-plan specification for task M5-0.3
**Scope:** `pqvcs/change-proof/v1` Proof-Carrying Change (PCC) bundles and
`pqvcs/agent-change-warrant/v1` Agent Change Warrants (ACW). This document is a
test oracle for the schema, evidence bindings, diagnostics, resource limits,
and failure behavior described in `requirements.md` and `design.md`. It does
not change the M4 wire table, the twelve-section capsule, storage contracts,
witness semantics, or any Rust/M4 source.

## 1. Test oracle

### 1.1 Eight evidence categories

The eight PCC evidence categories are the eight semantic records below. The
kind-2 capsule is the M4 proof transport and supporting evidence input, not a
ninth category; envelope, capsule, resource, and diagnostic checks are
cross-cutting obligations.

| Evidence ID | Category | Primary requirements | Required affirmative meaning |
| --- | --- | --- | --- |
| EV-01 | Repository and previous-state binding | R6 | The bundle is for the pinned repository, format, hash algorithm, signature profile, authority journal, target log, exact previous revision/view/tree/log position, and observed Git state when colocated. |
| EV-02 | Proposed-change binding | R7 | The exact change ID, parents, canonical path set, input/output object IDs, intent digest, and agent references bind to the supplied or explicitly readable object bytes. |
| EV-03 | Policy evidence | R8 | The exact policy identity, epoch/version, bytes or verifiable evidence object, digest, and rule decisions are present and replay to the recorded decision. |
| EV-04 | Warrant evidence | R17, R18, R19, R20, R21, R22 | For an agent change, the device-signed ACW exactly authorizes this change and is unused for any different payload. For a human/device change, the warrant is explicitly `absent` and policy permits that absence. |
| EV-05 | Authorization evidence | R9, R19 | The canonical signed `ActionRecord`, signer identity, delegation, decision, and machine-readable reason set verify and agree with policy and warrant evidence. |
| EV-06 | Integrated-result evidence | R10 | The merge engine/version, maximal bases, input trees, conflict status, and deterministic integrated result replay exactly; conflicts and ambiguous bases refuse. |
| EV-07 | Durable-acceptance evidence | R11, R20 | The operation/log position, written objects, compare-and-publish generation/fence receipts, data sync, directory sync, and reread facts prove durability before acceptance. |
| EV-08 | Publication assurance evidence | R12, R24, R25 | The selected local Ordinality head or Git publication target, exact before/after IDs, mapping record, publication receipt, reread evidence, and required witness evidence are present and bound to the durable result. |

A bundle is affirmative only when every required predicate in all eight
categories passes, required capsule evidence is complete, and no required
dependency is missing. `Incomplete`, `Unknown`, output-only time tiers, or an
absent optional assurance must keep their M4 meanings and must never be
promoted to `Authorized`, `Durable`, or `Published` (R3, R13, R14).

### 1.2 First-failure order

Tests assert the first hard contradiction in the order fixed by
`design.md` section 2.2:

1. outer tag, schema, bounds, canonical ordering, and transport digest;
2. repository and previous-state pins;
3. policy bytes and digest;
4. ACW and signed action, including delegation coverage;
5. proposal inputs and deterministic integration;
6. replayed authorization decision;
7. durable operation/object receipts and generation/fence comparisons;
8. local publication and Git mapping evidence;
9. inner capsule sections and orthogonal `VerifierStatus` composition; and
10. final accepted/refused result.

A structural error always precedes semantic evidence errors. A test that
mutates two dimensions must expect the earlier dimension in this order.

### 1.3 Diagnostic shape

Every refusal must be machine-readable and expose exactly one primary stable
code from section 3, plus:

- `field`: the first failed dotted schema field or positional byte field;
- `path`: the first repository-relative path when the failure is path-specific;
- `next_action`: one machine token from section 3.4;
- `cause`: optional nested M4 wire, storage, witness, delegation, or crypto
  classification; and
- enough evidence-category statuses to reconstruct which categories were not
  evaluated because evaluation stopped.

Human prose is explanatory only. JSON is a diagnostic projection and is never
accepted as the signed or hashed canonical input (R5, R15). Refusal output must
not print a success-shaped proof path, claim `accepted: true`, or omit the
first uncovered path in an ACW scope failure.

### 1.4 Zero-mutation oracle

Unless a row explicitly creates an accepted change, the negative-case mutation
vector must remain unchanged:

- operation journal length and tip digest;
- object-store object count and object generations/fences;
- proof staging and published proof entries;
- Ordinality head and land receipt;
- Git branch/ref object ID and `GitSyncRecord` mapping; and
- witness intake/check state outside the test-controlled input fixture.

Temporary scratch files used by the harness are not repository mutations.
Exact-retry rows may reread existing state but must not increase write counts
or create duplicate objects, operations, proofs, Git commits, or mappings.

## 2. Harness levels and fixture rules

| Level | Harness | Purpose |
| --- | --- | --- |
| L0 | Canonical byte decoder | Structural acceptance/refusal before semantic evaluation, allocation behavior, exact offsets, byte-preserving re-encode. |
| L1 | Sans-I/O PCC/ACW evaluator | Typed first-failure binding, evidence composition, one-use and policy logic without filesystem, network, clock, or process-global state. |
| L2 | Storage fault/recovery harness | Exact retry, stale writer, generation/fence, sync, no-replace publication, crash and indeterminate-publication behavior through the owning M4 storage seams. |
| L3 | Fresh-process offline verifier | Copied-bundle verification with network disabled, read-only object roots, no repository writes, and producer process absent. |
| L4 | End-to-end demo/CLI | Positive and negative five-minute demo behavior on Linux and PowerShell, including standalone and Git-colocated repositories. |

### 2.1 Fixture naming

The M5-0.2 corpus manifest must use the test IDs in this plan as logical case
IDs. Published byte fixture names encode the expected primary result using

```text
<test-id-lowercase>__<expected-code-lowercase>.ocp
<test-id-lowercase>__<expected-code-lowercase>.acw
<test-id-lowercase>__accepted.ocp
```

Examples: `tp-ev1-001__err_pcc_repository_mismatch.ocp` and
`tp-pos-001__accepted.ocp`. Scenario-only rows may omit a stored `.ocp` file,
but the manifest still carries the test ID, expected code or `accepted`, and
mutation vector assertions.

### 2.2 Mutation construction

Each mutation fixture starts from the canonical positive bundle and changes one
field, one byte, one length prefix, or one semantic fact unless the row says
otherwise. The manifest records:

- base fixture digest;
- mutated field and byte offset when byte-level;
- old and new value digests, not private key material;
- whether the mutation is inside the PCC envelope, ACW body, signed action,
  capsule, or externally supplied object bytes;
- expected primary code, expected `field`, expected `path` when applicable,
  and expected `next_action`; and
- the zero-mutation vector for producer-side negative tests.

No fixture may contain private keys, tokens, or host-specific absolute paths.
Git and repository object IDs are canonical bytes, not display strings. Path
ordering is byte-wise and independent of host path separators.

## 3. Stable refusal-code inventory

This plan fixes the spelling of the primary codes used by Wave 1 tests. M4
wire, storage, witness, and delegation errors remain visible as nested causes;
they are not rewritten or hidden. A more specific evidence code wins over a
generic digest or mismatch code when both describe the same first failure.

### 3.1 PCC structural, resource, and capsule codes

| Code | First failing condition | Primary requirements | `next_action` |
| --- | --- | --- | --- |
| `ERR_PCC_SCHEMA_UNSUPPORTED` | Outer schema/tag/version is not the enabled PCC schema, a legacy/non-PCC record or JSON projection is offered as canonical bytes, or a required record schema is unsupported. | R4, R5, R14 | `use-canonical-schema` |
| `ERR_PCC_UNKNOWN_FIELD` | A strict PCC envelope, top-level record, or diagnostic adapter input contains an unknown or unexpected field. | R5, R14 | `remove-unknown-field` |
| `ERR_PCC_NONCANONICAL` | Field order, integer/length form, list ordering, uniqueness, path byte ordering, or another canonical-form rule is violated. | R5, R7, R14 | `reencode-canonical` |
| `ERR_PCC_TRUNCATED` | Input ends inside a PCC field or length-delimited record; nested cause carries the M4 `Truncated` offset. | R5, R14 | `supply-complete-bytes` |
| `ERR_PCC_TRAILING_BYTES` | Bytes remain after the exact PCC envelope or nested framed record; nested cause carries the M4 `TrailingBytes` offset. | R5, R14 | `remove-trailing-bytes` |
| `ERR_PCC_RESOURCE_LIMIT` | Bundle bytes, framed items, path/object counts, nesting, proof-path length, or verification work exceed the enforced budget before allocation. | R16 | `reduce-input-or-budget` |
| `ERR_PCC_DIGEST_MISMATCH` | The envelope transport digest or a digest-domain value fails and no more specific evidence code owns the failure. | R4, R5, R14 | `supply-matching-bytes` |
| `ERR_PCC_MISSING_OBJECT` | A required content-addressed object or evidence reference is named but not supplied through the read-only object inputs. | R7, R8, R13 | `supply-evidence-object` |
| `ERR_PCC_CAPSULE_MALFORMED` | The inner kind-2 capsule or one of its sections fails canonical decode. | R3, R14 | `supply-valid-capsule` |
| `ERR_PCC_CAPSULE_INCOMPLETE` | A required capsule section, preimage, dependency, or profile-specific evidence item is missing. | R3, R12, R14 | `supply-complete-capsule` |
| `ERR_PCC_CAPSULE_MISMATCH` | Capsule manifest hash, transport digest, section digest, subject pin, or requested profile contradicts the envelope or capsule bytes. | R3, R14 | `rebind-capsule` |

### 3.2 PCC evidence codes

| Code | First failing condition | Primary requirements | `next_action` |
| --- | --- | --- | --- |
| `ERR_PCC_REPOSITORY_MISMATCH` | Repository ID, format, object hash algorithm, signature profile, authority journal, or target log belongs to another scope. | R6, R14 | `verify-correct-repository` |
| `ERR_PCC_STALE_PREVIOUS` | Previous revision/view/tree/log position or pre-publication Git observation is not the exact prepared state, or the state advanced before acceptance. | R6, R14, R20 | `refresh-previous-state` |
| `ERR_PCC_PROPOSAL_MISMATCH` | Change ID, parents, input/output object IDs, intent digest, or output bytes do not match the canonical proposal. | R7, R14 | `rebuild-proposal` |
| `ERR_PCC_POLICY_MISSING` | Required policy bytes, verifiable policy evidence object, or exact rule decisions are absent. | R8, R14 | `supply-policy-evidence` |
| `ERR_PCC_POLICY_MISMATCH` | Policy ID, epoch/version, digest, bytes, or rule decisions contradict the canonical policy or replay. | R8, R14 | `rebind-policy` |
| `ERR_PCC_POLICY_DENIED` | Correctly replayed policy denies the proposed change. | R8, R9, R14 | `change-policy-or-proposal` |
| `ERR_PCC_AUTHORIZATION_INCOMPLETE` | Signed action, signer identity, delegation bytes/ID, decision, or machine-readable reason set required for evaluation is absent. | R9, R14 | `supply-authorization-evidence` |
| `ERR_PCC_ACTION_SIGNATURE_INVALID` | The canonical signed `ActionRecord` signature or profile verification fails. | R9, R14 | `resign-action` |
| `ERR_PCC_AUTHORIZATION_MISMATCH` | Signer, delegation reference, run, action, or recorded authorization decision contradicts the verified evidence or replay. | R9, R14, R19 | `rebind-authorization` |
| `ERR_PCC_AUTHORIZATION_DENIED` | Correct delegation/policy semantics do not authorize the action even though the evidence is complete and internally consistent. | R9, R14, R19 | `obtain-authorization` |
| `ERR_PCC_MERGE_ENGINE_MISMATCH` | Merge engine ID or version differs from the engine required to reproduce the result. | R10, R14 | `use-recorded-engine` |
| `ERR_PCC_MERGE_BASE_AMBIGUOUS` | Maximal bases are missing, non-maximal, or ambiguous for the stated inputs. | R10, R14 | `recompute-merge-bases` |
| `ERR_PCC_MERGE_CONFLICT` | Deterministic integration reports a conflict; a conflict can never be an accepted proof. | R10, R14 | `resolve-conflict` |
| `ERR_PCC_INTEGRATION_MISMATCH` | Before/after tree IDs, inputs, conflict set, or integrated result do not reproduce under the recorded engine. | R10, R14 | `rebind-integration` |
| `ERR_PCC_DURABILITY_INCOMPLETE` | Required operation/object receipt, generation/fence receipt, data sync, directory sync, or reread fact is absent. | R11, R14 | `complete-durability-evidence` |
| `ERR_PCC_DURABILITY_MISMATCH` | Durable operation ID/log position, object IDs, receipts, sync facts, or reread bytes contradict the evidence. | R11, R14 | `rebind-durability` |
| `ERR_PCC_STALE_WRITER` | A writer loses the compare-and-publish generation/fence comparison; it must not overwrite the winner. | R11, R14, R20 | `retry-from-current-state` |
| `ERR_PCC_PUBLICATION_MISSING` | Required publication kind, target, receipt, reread, local-head evidence, or Git mapping evidence is absent. | R12, R14 | `complete-publication-evidence` |
| `ERR_PCC_PUBLICATION_MISMATCH` | Publication kind, target, before/after IDs, land receipt, Git commit/tree/ref, or mapping contradicts the durable result. | R12, R14, R24, R25 | `rebind-publication` |
| `ERR_PCC_PUBLICATION_RACE` | No-replace publication finds an existing or changed target, or the observed pre-publication head changed. | R12, R14, R20, R24 | `refresh-and-retry` |
| `ERR_PCC_PUBLICATION_INDETERMINATE` | Publication may have completed but parent sync or final reread failed; acceptance is indeterminate until explicit reconciliation. | R11, R12, R14 | `reconcile-publication` |
| `ERR_PCC_WITNESS_REQUIRED` | Policy requires witness/quorum or strict-witness evidence and the required evidence is absent. | R12, R14 | `supply-required-witness` |
| `ERR_PCC_WITNESS_QUORUM_INSUFFICIENT` | Witness evidence does not establish the required distinct-operator quorum. | R12, R14 | `obtain-witness-quorum` |
| `ERR_PCC_WITNESS_STALE` | Required witness intake or check-clock evidence is stale under the policy freshness bound. | R12, R14 | `refresh-witness-evidence` |
| `ERR_PCC_WITNESS_MISMATCH` | Witness/quorum bytes, signatures, roster operators, head, tree/cut roots, or publication position contradict the bound publication. | R12, R14 | `rebind-witness-evidence` |
| `ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT` | Protected-write reconciliation finds an insufficient witness quorum intersection under the policy threshold. | R12, R14 | `reconcile-witness-quorum-intersection` |

### 3.3 ACW codes

| Code | First failing condition | Primary requirements | `next_action` |
| --- | --- | --- | --- |
| `ERR_ACW_SCHEMA_UNSUPPORTED` | Warrant schema/tag/version is not `pqvcs/agent-change-warrant/v1` or is not enabled for the profile. | R17, R18, R19 | `use-supported-warrant` |
| `ERR_ACW_UNKNOWN_FIELD` | The strict canonical warrant body contains an unknown or unexpected field. | R18, R19 | `remove-unknown-field` |
| `ERR_ACW_NONCANONICAL` | Warrant field ordering, path ordering/uniqueness, nonce length, integer width, or another canonical rule is invalid. | R18, R19 | `reencode-canonical` |
| `ERR_ACW_MALFORMED` | The framed warrant bytes cannot be decoded as a complete canonical signed record; nested cause preserves truncation/trailing-byte position. | R18, R19 | `supply-complete-warrant` |
| `ERR_ACW_SIGNATURE_INVALID` | Device signature verification over the exact warrant body fails. | R18, R19 | `reissue-warrant` |
| `ERR_ACW_PROFILE_MISMATCH` | Signature profile or algorithm is not the enabled device profile for the warrant. | R18, R19 | `use-device-profile` |
| `ERR_ACW_REPOSITORY_MISMATCH` | Warrant repository does not equal the PCC repository. | R18, R19 | `issue-for-repository` |
| `ERR_ACW_BRANCH_MISMATCH` | Warrant branch/target log does not equal the target branch/log. | R18, R19 | `issue-for-target` |
| `ERR_ACW_RUN_MISMATCH` | Warrant run ID does not equal the agent run in the proposal/action. | R18, R19 | `issue-for-run` |
| `ERR_ACW_DELEGATION_MISMATCH` | Warrant delegation entry ID or referenced delegation bytes do not match the action/proposal. | R18, R19 | `rebind-delegation` |
| `ERR_ACW_DELEGATION_REJECTED` | `verify_delegation` or `delegation_covers` rejects the exact run, workload, action, repository, or path coverage; nested cause preserves the M4 reason. | R19 | `repair-delegation` |
| `ERR_ACW_KEY_MISMATCH` | Agent key or delegator/device key differs from the run/delegation/action evidence. | R18, R19 | `use-bound-keys` |
| `ERR_ACW_ACTION_MISMATCH` | Warrant action is not the exact allowed action; M5 initially requires `Land`. | R18, R19 | `issue-land-warrant` |
| `ERR_ACW_SCOPE` | A proposed path is not covered by the exact warrant/delegation scope; diagnostic names the first uncovered path in byte-wise order and the expected rule/pattern. | R15, R19, AC-02 | `narrow-change-or-reissue` |
| `ERR_ACW_PATH_SET_MISMATCH` | The warrant path set is canonical and in scope but is not exactly the proposed path set, including extra warrant-only paths. | R18, R19 | `reissue-exact-warrant` |
| `ERR_ACW_PREVIOUS_MISMATCH` | Warrant previous revision/tree binding differs from the proposal's previous-state binding. | R18, R19 | `reissue-for-previous` |
| `ERR_ACW_POLICY_MISMATCH` | Warrant policy digest or epoch differs from the policy evidence. | R18, R19 | `reissue-for-policy` |
| `ERR_ACW_RESULT_MISMATCH` | Warrant proposed result/change digest differs from the proposal or integrated result. | R18, R19 | `reissue-for-result` |
| `ERR_ACW_USE_KEY_MISMATCH` | `useKey` is not the exact hash of repository, warrant ID, and proposal required for one-use acceptance. | R18, R20 | `reissue-warrant` |
| `ERR_ACW_WINDOW_INVALID` | `notBefore` is after `expiry`, the window exceeds the delegation window, or the maximum one-use window is invalid. | R18, R19 | `reissue-valid-window` |
| `ERR_ACW_NOT_YET_VALID` | Evaluation time is before the inclusive `notBefore` bound. | R18, R19 | `wait-or-reissue` |
| `ERR_ACW_EXPIRED` | Evaluation time is after the inclusive expiry or outside the permitted one-use window. | R18, R19 | `reissue-warrant` |
| `ERR_ACW_ALREADY_USED` | The durable acceptance key was already consumed by a different result, branch, policy, or path set. | R20 | `issue-new-warrant` |
| `ERR_ACW_REQUIRED` | Policy requires an ACW for this actor/change and the warrant is absent or only implicitly absent. | R19, R21, R22 | `issue-warrant` |

### 3.4 Machine next-action tokens

The allowed tokens in this plan are:

```text
use-canonical-schema
remove-unknown-field
reencode-canonical
supply-complete-bytes
remove-trailing-bytes
reduce-input-or-budget
supply-matching-bytes
supply-evidence-object
supply-valid-capsule
supply-complete-capsule
rebind-capsule
verify-correct-repository
refresh-previous-state
rebuild-proposal
supply-policy-evidence
rebind-policy
change-policy-or-proposal
supply-authorization-evidence
resign-action
rebind-authorization
obtain-authorization
use-recorded-engine
recompute-merge-bases
resolve-conflict
rebind-integration
complete-durability-evidence
rebind-durability
retry-from-current-state
complete-publication-evidence
rebind-publication
refresh-and-retry
reconcile-publication
supply-required-witness
obtain-witness-quorum
refresh-witness-evidence
rebind-witness-evidence
reconcile-witness-quorum-intersection
use-supported-warrant
supply-complete-warrant
reissue-warrant
use-device-profile
issue-for-repository
issue-for-target
issue-for-run
rebind-delegation
repair-delegation
use-bound-keys
issue-land-warrant
narrow-change-or-reissue
reissue-exact-warrant
reissue-for-previous
reissue-for-policy
reissue-for-result
reissue-valid-window
wait-or-reissue
issue-new-warrant
issue-warrant
```

Implementations may add prose, but not replace these tokens. Tests compare the
token exactly.

## 4. Positive and independence matrix

| Test ID | Level | Scenario and oracle | Requirements | Expected result |
| --- | --- | --- | --- | --- |
| TP-POS-001 | L1-L4 | Canonical in-scope agent change in a Git-colocated repository. Recompute every digest domain and all eight evidence statuses; the ACW is created through the local device-key path, its object ID equals the action intent attachment, and exactly one `.ord/proofs/<proof-id>.ocp` bundle is emitted. | R4, R6-R13, R17-R20, R22-R25, AC-01 | `accepted: true` |
| TP-POS-002 | L1, L3, L4 | Canonical human/device-signed change in a standalone repository with warrant explicitly `absent`; the policy requires ACWs for automated actors while permitting the human path. All eight categories are still evaluated. | R4, R6-R13, R21, AC-06 | `accepted: true` |
| TP-POS-003 | L3 | Copy the accepted self-contained bundle to a verifier-only directory, remove network access, run a fresh process with no producer state, and compare the JSON projection and digest with the producer result. | R13, AC-03, AC-07 | `accepted: true`, byte-identical verdict |
| TP-POS-004 | L2-L4 | Standalone local-head publication includes accepted head, land receipt, parent sync, and final reread evidence. | R11, R12, R25, AC-06 | `accepted: true` |
| TP-POS-005 | L2-L4 | Git-colocated publication includes observed pre-head, commit/tree/ref, final Git head, and `GitSyncRecord`; the mapping projection agrees with the bundle. | R11, R12, R23-R25, AC-06 | `accepted: true` |
| TP-POS-006 | L1, L3 | Policy does not require witness coverage and no witness evidence is included. The witness dimension is reported as not required/unknown according to the M4 status contract, never fabricated as present. | R12, R13, AC-07 | `accepted: true` when all required dimensions pass |
| TP-POS-007 | L0, L3 | Every accepted canonical input re-encodes byte-identically (`encode(decode(bytes)) == bytes`); no alternate representation is accepted. | R5, R14 | byte-exact round trip |
| TP-POS-008 | L3 | A bundle using content-addressed evidence references verifies when every named object is supplied read-only and each object digest matches. | R7, R8, R13 | `accepted: true` |
| TP-POS-009 | L3 | The same bundle with one referenced object withheld refuses as incomplete, never as accepted. | R7, R8, R13, R14 | `ERR_PCC_MISSING_OBJECT` |
| TP-POS-010 | L3, L4 | Inspect the emitted proof and warrant objects for secret material. They contain no private keys, tokens, or key-file bytes; only signatures, public key identifiers, and content-addressed public evidence are present. | R22, R25 | `accepted: true` with clean secret scan |

## 5. Evidence-category matrix

### 5.1 EV-01 repository and previous-state binding

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV1-001 | L0-L3 | Mutate `repository.repositoryId`. | R6, R14, AC-04 | `ERR_PCC_REPOSITORY_MISMATCH`, `repository.repositoryId` |
| TP-EV1-002 | L0-L3 | Three subcases mutate repository format, object hash algorithm, or signature profile. | R6, R14, AC-04 | `ERR_PCC_REPOSITORY_MISMATCH`, exact mutated field |
| TP-EV1-003 | L0-L3 | Two subcases mutate authority journal ID or target log ID. | R6, R14, AC-04 | `ERR_PCC_REPOSITORY_MISMATCH`, exact mutated field |
| TP-EV1-004 | L1-L3 | Mutate previous authoritative revision, view, or tree pin. | R6, R14, AC-04 | `ERR_PCC_STALE_PREVIOUS`, exact previous-state field |
| TP-EV1-005 | L1-L3 | Mutate previous authoritative log position by plus/minus one. | R6, R14, AC-04 | `ERR_PCC_STALE_PREVIOUS`, `repository.previousLogPosition` |
| TP-EV1-006 | L1-L4 | In the colocated fixture, mutate observed pre-publication Git head, branch, or repository-record mapping observation. | R6, R14, R23, AC-04 | `ERR_PCC_STALE_PREVIOUS`, exact `repository.gitObservation` field |
| TP-EV1-007 | L3 | Verify the valid bundle against an explicitly supplied pin for another repository. | R6, R13, R14 | `ERR_PCC_REPOSITORY_MISMATCH`, first scope field |
| TP-EV1-008 | L1-L4 | Advance the authoritative state after warrant issuance but before durable acceptance. | R6, R14, R20, AC-05 | `ERR_PCC_STALE_PREVIOUS`; zero mutation vector changes |

### 5.2 EV-02 proposed-change binding

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV2-001 | L1-L3 | Mutate canonical change ID while leaving proposal bytes unchanged. | R7, R14, AC-04 | `ERR_PCC_PROPOSAL_MISMATCH`, `proposal.changeId` |
| TP-EV2-002 | L1-L3 | Remove, add, or substitute one parent ID. | R7, R14, AC-04 | `ERR_PCC_PROPOSAL_MISMATCH`, `proposal.parentIds` |
| TP-EV2-003 | L0-L3 | Reorder the canonical path list out of byte-wise order. | R5, R7, R14 | `ERR_PCC_NONCANONICAL`, `proposal.paths` |
| TP-EV2-004 | L0-L3 | Duplicate one path in the path list. | R5, R7, R14 | `ERR_PCC_NONCANONICAL`, `proposal.paths` |
| TP-EV2-005 | L0-L3 | Use a host-specific separator, `.`/`..` segment, empty segment, or non-canonical repository-relative path. | R5, R7, R14 | `ERR_PCC_NONCANONICAL`, `proposal.paths` |
| TP-EV2-006 | L1-L3 | Mutate one input object ID. | R7, R14, AC-04 | `ERR_PCC_PROPOSAL_MISMATCH`, exact input object field |
| TP-EV2-007 | L1-L3 | Mutate one output tree/object ID. | R7, R14, AC-04 | `ERR_PCC_PROPOSAL_MISMATCH`, exact output object field |
| TP-EV2-008 | L3 | Supply object bytes whose contents do not hash to their object ID. | R7, R13, R14 | `ERR_PCC_PROPOSAL_MISMATCH`, exact object field |
| TP-EV2-009 | L3 | Withhold one required input/output object from the read-only object root. | R7, R13, R14 | `ERR_PCC_MISSING_OBJECT`, exact object field |
| TP-EV2-010 | L1-L3 | Mutate the description/intent digest. | R7, R14, AC-04 | `ERR_PCC_PROPOSAL_MISMATCH`, `proposal.intentDigest` |

### 5.3 EV-03 policy evidence

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV3-001 | L1-L3 | Remove inline policy bytes and provide no verifiable evidence object. | R8, R14 | `ERR_PCC_POLICY_MISSING`, `policy.bytes` |
| TP-EV3-002 | L3 | Use a content-addressed policy reference but withhold the referenced object. | R8, R13, R14 | `ERR_PCC_MISSING_OBJECT`, `policy.evidenceObject` |
| TP-EV3-003 | L1-L3 | Mutate one byte in policy bytes without updating the digest. | R8, R14, AC-04 | `ERR_PCC_POLICY_MISMATCH`, `policy.bytes` |
| TP-EV3-004 | L1-L3 | Mutate policy ID or epoch/version. | R8, R14, AC-04 | `ERR_PCC_POLICY_MISMATCH`, exact policy field |
| TP-EV3-005 | L1-L3 | Omit one exact rule decision. | R8, R14 | `ERR_PCC_POLICY_MISSING`, `policy.ruleDecisions` |
| TP-EV3-006 | L1-L3 | Mutate one rule decision so the recorded decision disagrees with replay. | R8, R14, AC-04 | `ERR_PCC_POLICY_MISMATCH`, exact decision field |
| TP-EV3-007 | L1 | Use policy bytes whose correct replay denies the proposal, regardless of the recorded claim. | R8, R9, R14 | `ERR_PCC_POLICY_DENIED`, exact denying rule field |
| TP-EV3-008 | L1-L3 | Mutate policy digest after otherwise valid canonical encoding. | R8, R14, AC-04 | `ERR_PCC_POLICY_MISMATCH`, `policy.digest` |

### 5.4 EV-04 warrant evidence

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV4-001 | L0-L3 | Mutate the warrant schema tag or version. | R17, R18, R19 | `ERR_ACW_SCHEMA_UNSUPPORTED`, `warrant.schema` |
| TP-EV4-002 | L0-L3 | Add an unknown field to the strict warrant body. | R18, R19 | `ERR_ACW_UNKNOWN_FIELD`, exact unknown field |
| TP-EV4-003 | L0-L3 | Reorder warrant fields or paths, duplicate a warrant path, or use a nonce outside 16..64 bytes. | R18, R19 | `ERR_ACW_NONCANONICAL`, exact warrant field |
| TP-EV4-004 | L0-L3 | Truncate framed ACW bytes inside the signed body. | R18, R19 | `ERR_ACW_MALFORMED`, nested `Truncated` cause and exact offset |
| TP-EV4-005 | L0-L3 | Add one trailing byte inside the ACW frame after the complete signed record. | R18, R19 | `ERR_ACW_MALFORMED`, nested `TrailingBytes` cause and exact offset |
| TP-EV4-006 | L1-L3 | Flip one byte in the device signature. | R18, R19, AC-04 | `ERR_ACW_SIGNATURE_INVALID`, `warrant.signature` |
| TP-EV4-007 | L1-L3 | Use a valid signature under the wrong algorithm/profile for the device key. | R18, R19 | `ERR_ACW_PROFILE_MISMATCH`, `warrant.profile` |
| TP-EV4-008 | L1-L3 | Mutate warrant repository ID. | R18, R19 | `ERR_ACW_REPOSITORY_MISMATCH`, `warrant.repository` |
| TP-EV4-009 | L1-L3 | Mutate warrant branch or target log. | R18, R19 | `ERR_ACW_BRANCH_MISMATCH`, `warrant.branchOrTarget` |
| TP-EV4-010 | L1-L3 | Mutate warrant run ID. | R18, R19 | `ERR_ACW_RUN_MISMATCH`, `warrant.run` |
| TP-EV4-011 | L1-L3 | Mutate warrant delegation entry ID or substitute another delegation byte object. | R18, R19 | `ERR_ACW_DELEGATION_MISMATCH`, `warrant.delegation` |
| TP-EV4-012 | L1 | Make the named delegation expired, wrong-run, wrong-workload, wrong-repository, or action-incompatible while keeping IDs syntactically correct. | R19 | `ERR_ACW_DELEGATION_REJECTED`, exact delegation field, nested M4 cause |
| TP-EV4-013 | L1-L3 | Mutate agent key or delegator/device key. | R18, R19 | `ERR_ACW_KEY_MISMATCH`, exact key field |
| TP-EV4-014 | L1-L3 | Change warrant action to a value other than `Land`. | R18, R19 | `ERR_ACW_ACTION_MISMATCH`, `warrant.action` |
| TP-EV4-015 | L1-L4 | Add one valid repository-relative path to the proposal that is outside the warrant/delegation scope. The first uncovered path is the byte-wise first uncovered path. | R15, R19, AC-02 | `ERR_ACW_SCOPE`, `path` is that uncovered path; zero publication mutations |
| TP-EV4-016 | L1-L3 | Remove one proposed path from the warrant while preserving canonical order. | R18, R19 | `ERR_ACW_SCOPE`, with the removed proposed path as the first uncovered path |
| TP-EV4-017 | L1-L3 | Mutate warrant previous-state binding while leaving the proposal unchanged. | R18, R19 | `ERR_ACW_PREVIOUS_MISMATCH`, `warrant.previous` |
| TP-EV4-018 | L1-L3 | Mutate warrant policy digest or epoch. | R18, R19 | `ERR_ACW_POLICY_MISMATCH`, `warrant.policy` |
| TP-EV4-019 | L1-L3 | Mutate warrant proposed result/change digest. | R18, R19 | `ERR_ACW_RESULT_MISMATCH`, `warrant.proposal` |
| TP-EV4-020 | L1-L3 | Mutate `useKey` away from the specified hash of repository, warrant ID, and proposal. | R18, R20 | `ERR_ACW_USE_KEY_MISMATCH`, `warrant.useKey` |
| TP-EV4-021 | L1-L3 | Set `notBefore` after `expiry`, or expiry outside the delegation/maximum one-use window. | R18, R19 | `ERR_ACW_WINDOW_INVALID`, exact window field |
| TP-EV4-022 | L1 | Evaluate before inclusive `notBefore`. | R18, R19 | `ERR_ACW_NOT_YET_VALID`, `warrant.notBefore` |
| TP-EV4-023 | L1 | Evaluate after inclusive expiry or outside the permitted one-use window. | R18, R19 | `ERR_ACW_EXPIRED`, `warrant.expiry` |
| TP-EV4-024 | L1-L4 | Agent change under a policy requiring warrants has no warrant or only an implicit absent marker. | R19, R21, R22 | `ERR_ACW_REQUIRED`, `warrant` |
| TP-EV4-025 | L1-L3 | Human change carries explicit warrant absence under a policy that requires warrants for automated actors. | R19, R21 | `accepted: true` when all other evidence passes; the human path is not converted into `ERR_ACW_REQUIRED` |
| TP-EV4-026 | L1-L3 | Add one extra warrant-only path while preserving canonical order and keeping every proposed path covered. | R18, R19 | `ERR_ACW_PATH_SET_MISMATCH`, `warrant.paths` |
| TP-EV4-027 | L1 | Evaluate exactly at inclusive `notBefore` and exactly at inclusive `expiry` in two positive-boundary subcases. | R18, R19 | both boundary evaluations remain admissible when all other warrant predicates pass |

### 5.5 EV-05 authorization evidence

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV5-001 | L1-L3 | Remove the canonical signed `ActionRecord`. | R9, R14 | `ERR_PCC_AUTHORIZATION_INCOMPLETE`, `authorization.action` |
| TP-EV5-002 | L1-L3 | Flip one byte in the action signature. | R9, R14, AC-04 | `ERR_PCC_ACTION_SIGNATURE_INVALID`, `authorization.action.signature` |
| TP-EV5-003 | L1-L3 | Mutate signer key ID or substitute a signer not bound to the action. | R9, R14, AC-04 | `ERR_PCC_AUTHORIZATION_MISMATCH`, `authorization.signerKey` |
| TP-EV5-004 | L1-L3 | Remove referenced delegation bytes/ID or machine-readable reason set. | R9, R14 | `ERR_PCC_AUTHORIZATION_INCOMPLETE`, exact missing field |
| TP-EV5-005 | L1-L3 | Mutate delegation entry ID so it differs from proposal/warrant evidence. | R9, R14, R19 | `ERR_PCC_AUTHORIZATION_MISMATCH`, `authorization.delegation` |
| TP-EV5-006 | L1 | Delegation semantics reject run, workload, repository, action, or path coverage even though the action is signed. | R9, R14, R19 | `ERR_PCC_AUTHORIZATION_DENIED`, exact failing delegation dimension, nested M4 cause |
| TP-EV5-007 | L1-L3 | Record an allow decision while correct policy/delegation replay denies, or record a deny/reason set inconsistent with replay. | R9, R14 | `ERR_PCC_AUTHORIZATION_MISMATCH`, `authorization.decision` |
| TP-EV5-008 | L1-L3 | Replace the machine-readable reason set with human prose only. | R9, R15 | `ERR_PCC_AUTHORIZATION_INCOMPLETE`, `authorization.reasonSet` |
| TP-EV5-009 | L1-L3 | Mutate action type away from the warranted/allowed action. | R9, R14, R19 | `ERR_PCC_AUTHORIZATION_MISMATCH`, `authorization.action.type` |

### 5.6 EV-06 integrated-result evidence

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV6-001 | L1-L3 | Mutate merge engine ID or engine version. | R10, R14, AC-04 | `ERR_PCC_MERGE_ENGINE_MISMATCH`, exact engine field |
| TP-EV6-002 | L1-L3 | Remove a maximal base or add a non-maximal/ambiguous base. | R10, R14 | `ERR_PCC_MERGE_BASE_AMBIGUOUS`, `integration.maximalBases` |
| TP-EV6-003 | L1-L4 | Use inputs whose deterministic merge truly conflicts. | R10, R14 | `ERR_PCC_MERGE_CONFLICT`, first conflict field; no accepted proof |
| TP-EV6-004 | L1-L3 | Conceal or mutate the conflict set while keeping conflicting inputs. | R10, R14 | `ERR_PCC_INTEGRATION_MISMATCH`, `integration.conflictSet` |
| TP-EV6-005 | L1-L3 | Mutate base/main/source tree IDs. | R10, R14, AC-04 | `ERR_PCC_INTEGRATION_MISMATCH`, exact tree field |
| TP-EV6-006 | L1-L3 | Mutate integrated tree/result ID. | R10, R14, AC-04 | `ERR_PCC_INTEGRATION_MISMATCH`, exact result field |
| TP-EV6-007 | L1 | Re-run deterministic merge with the recorded inputs and compare every output ID; any difference refuses. | R10, R14 | `ERR_PCC_INTEGRATION_MISMATCH`, first divergent field |

### 5.7 EV-07 durable-acceptance evidence

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV7-001 | L1-L3 | Mutate operation ID or log position. | R11, R14, AC-04 | `ERR_PCC_DURABILITY_MISMATCH`, exact operation field |
| TP-EV7-002 | L1-L3 | Omit one written object ID from the durability record. | R11, R14 | `ERR_PCC_DURABILITY_INCOMPLETE`, `durability.objectIds` |
| TP-EV7-003 | L1-L3 | Mutate one written object ID. | R11, R14, AC-04 | `ERR_PCC_DURABILITY_MISMATCH`, exact object field |
| TP-EV7-004 | L1-L3 | Remove append receipt, generation/fence receipt, data sync, directory sync, or reread fact; one subcase each. | R11, R14 | `ERR_PCC_DURABILITY_INCOMPLETE`, exact missing field |
| TP-EV7-005 | L1-L3 | Mutate generation, fence, receipt digest, sync digest, or reread bytes; one subcase each. | R11, R14, AC-04 | `ERR_PCC_DURABILITY_MISMATCH`, exact mutated field |
| TP-EV7-006 | L2 | Inject data-sync or directory-sync failure before durable return. | R11, R14, AC-05 | No accepted proof; primary refusal is `ERR_PCC_DURABILITY_INCOMPLETE` with the owning storage failure as nested cause and zero publication mutation |
| TP-EV7-007 | L2 | Reader observes bytes that differ from the claimed durable reread. | R11, R14 | `ERR_PCC_DURABILITY_MISMATCH`, `durability.reread` |
| TP-EV7-008 | L2 | Force a stale writer to lose compare-and-publish after a winner publishes generation/fence. | R11, R14, R20, AC-05 | `ERR_PCC_STALE_WRITER`; winner bytes and mutation vector unchanged |

### 5.8 EV-08 publication assurance evidence

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-EV8-001 | L1-L3 | Remove publication kind, target, receipt, or reread evidence; one subcase each. | R12, R14 | `ERR_PCC_PUBLICATION_MISSING`, exact missing field |
| TP-EV8-002 | L1-L3 | Mutate publication kind or target path/ref. | R12, R14, AC-04 | `ERR_PCC_PUBLICATION_MISMATCH`, exact field |
| TP-EV8-003 | L1-L3 | Standalone case: mutate accepted local head or land receipt. | R12, R14, AC-04 | `ERR_PCC_PUBLICATION_MISMATCH`, exact local-head field |
| TP-EV8-004 | L1-L3 | Git case: mutate commit ID, tree ID, ref name, or final head. | R12, R14, R24, R25, AC-04 | `ERR_PCC_PUBLICATION_MISMATCH`, exact Git field |
| TP-EV8-005 | L1-L3 | Remove or mutate the `GitSyncRecord` mapping. | R12, R14, R24, R25 | Removal: `ERR_PCC_PUBLICATION_MISSING`, `publication.mappingRecord`; mutation: `ERR_PCC_PUBLICATION_MISMATCH`, exact mapping field |
| TP-EV8-006 | L1-L3 | Mutate observed pre-publication Git head inside the publication evidence. | R12, R14, R20, R24 | `ERR_PCC_PUBLICATION_MISMATCH`, `publication.before.gitHead` |
| TP-EV8-007 | L2 | Race the no-replace publication target with another commit/object before publication. | R12, R14, R20, R24, AC-05 | `ERR_PCC_PUBLICATION_RACE`; existing winner bytes/ref unchanged |
| TP-EV8-008 | L2 | Fail parent sync or final reread after publication may have completed. | R11, R12, R14, AC-05 | `ERR_PCC_PUBLICATION_INDETERMINATE`; no accepted proof and explicit reconciliation required |
| TP-EV8-009 | L2-L4 | Inject durable-step failure and instrument the Git bridge to detect any publication attempt before durability completes. | R11, R12, R14, R24 | `ERR_PCC_DURABILITY_INCOMPLETE`; no accepted proof, no Git publication attempt, and Git ref remains unchanged |

## 6. Schema and canonical-encoding matrix

| Test ID | Level | Mutation or scenario | Requirements | Expected primary code and field |
| --- | --- | --- | --- | --- |
| TP-SCH-001 | L0, L3 | Mutate outer tag, schema identifier, or schema version. | R4, R5, R14 | `ERR_PCC_SCHEMA_UNSUPPORTED`, `header.schema` or byte offset 0 |
| TP-SCH-002 | L0, L3 | Offer the diagnostic JSON projection as the input bytes to canonical verify. | R5, R14 | `ERR_PCC_SCHEMA_UNSUPPORTED`, byte offset 0 |
| TP-SCH-003 | L0-L3 | Add an unknown top-level field. | R5, R14 | `ERR_PCC_UNKNOWN_FIELD`, exact field name |
| TP-SCH-004 | L0-L3 | Add an unknown nested field once in each strict record: `header`, `repository`, `proposal`, `policy`, `warrant`, `authorization`, `integration`, `durability`, `publication`, `capsule`, and `result`. | R5, R14 | PCC records: `ERR_PCC_UNKNOWN_FIELD`; warrant body: `ERR_ACW_UNKNOWN_FIELD`; exact dotted field |
| TP-SCH-005 | L0-L3 | Swap two canonical fields in the envelope and once in each strict nested record class. | R5, R14 | `ERR_PCC_NONCANONICAL` or `ERR_ACW_NONCANONICAL`, first out-of-order field |
| TP-SCH-006 | L0-L3 | Use a non-canonical integer width or length form ruled invalid by the M5 wire appendix. | R5, R14 | `ERR_PCC_NONCANONICAL`, exact integer/length field |
| TP-SCH-007 | L0-L3 | Reorder or duplicate byte-wise sorted lists in at least parent IDs, paths, input objects, output objects, capsule item lists, and warrant paths. | R5, R7, R14, R18 | owning schema code `ERR_PCC_NONCANONICAL` or `ERR_ACW_NONCANONICAL`, exact list field |
| TP-SCH-008 | L0, L3 | Truncate at zero bytes, inside the tag, inside a length prefix, inside a fixed-width integer, inside a byte string, and at final-byte-minus-one. | R5, R14 | `ERR_PCC_TRUNCATED`; nested M4 offset equals input length |
| TP-SCH-009 | L0, L3 | Append one byte, one zero-length-looking fragment, and one random tail after the otherwise valid envelope; one subcase each. | R5, R14 | `ERR_PCC_TRAILING_BYTES`; nested M4 offset is first unconsumed byte |
| TP-SCH-010 | L0, L3 | Truncate and append trailing bytes within the inner capsule stream. | R3, R5, R14 | `ERR_PCC_CAPSULE_MALFORMED`; nested `Truncated`/`TrailingBytes` cause and exact capsule-relative offset |
| TP-SCH-011 | L0-L3 | Mutate envelope SHA-384 transport digest without changing body bytes. | R4, R5, R14 | `ERR_PCC_DIGEST_MISMATCH`, `header.transportDigest` |
| TP-SCH-012 | L0-L3 | Mutate semantically valid canonical body bytes without updating the envelope digest. | R4, R5, R14 | `ERR_PCC_DIGEST_MISMATCH`, `header.transportDigest` |
| TP-SCH-013 | L0-L3 | Mutate capsule manifest hash, capsule digest, one section digest, or requested profile; one subcase each. | R3, R14 | `ERR_PCC_CAPSULE_MISMATCH`, exact capsule field |
| TP-SCH-014 | L0-L3 | Remove one of the twelve capsule sections; repeat for every section 1..12. | R3, R14 | `ERR_PCC_CAPSULE_INCOMPLETE`, exact missing section |
| TP-SCH-015 | L0-L3 | Include a capsule section or dependency not named by the manifest. | R3, R14 | `ERR_PCC_CAPSULE_MISMATCH`, exact orphan field, nested M4 unused-input cause |
| TP-SCH-016 | L1, L3 | Mutate the result record to claim `accepted: true` while any earlier evidence refuses. | R14, R15 | The first earlier refusal, never acceptance from presentation data |
| TP-SCH-017 | L0-L3 | Omit the bundle ID, use an empty bundle ID, or exceed the appendix-defined bounded identifier length; one subcase each. | R4, R5, R14, R16 | Missing or empty ID is `ERR_PCC_NONCANONICAL`, `header.bundleId`; over-limit ID is `ERR_PCC_RESOURCE_LIMIT`, `header.bundleId` |
| TP-SCH-018 | L1, L3 | Produce an otherwise valid fixture whose created-at claim is far in the past or future. The verifier may display it but must not use it as wall-clock evidence or a substitute for warrant/policy time evaluation. | R4, R5, R13, R14 | verdict is unchanged; no acceptance or refusal is based on the untrusted created-at claim |
| TP-SCH-019 | L1, L3 | Add an unknown field to the strict verifier-input or evidence-adapter JSON projection. | R5, R14, R15 | `ERR_PCC_UNKNOWN_FIELD`, exact JSON field; projection is rejected before semantic evaluation and never treated as canonical bytes |

## 7. Resource-bound matrix

The inherited hard capsule ceiling is 268,435,456 bytes (256 MiB) and 65,536
framed items (R16; M4 W7). Existing `StoragePath` rules bound a path to 4,096
bytes and a normal segment to 255 bytes (M4 W3). The M5 wire appendix must name
`PCC_MAX_PATHS`, `PCC_MAX_OBJECTS`, and its proof-work accounting rule; each
may be smaller than, but not larger than, the inherited list ceiling of 65,536.
A schema that omits those constants fails this plan before implementation
tests begin. For exact-limit rows the oracle is the absence of a resource
refusal for that dimension, not end-to-end semantic acceptance; a later
semantic refusal in a decode-only harness is acceptable.

| Test ID | Level | Boundary scenario | Requirements | Expected result |
| --- | --- | --- | --- | --- |
| TP-BND-001 | L0, L3 | Generated sparse/streamed bundle input of exactly 268,435,456 bytes must not fail solely because of the inherited byte ceiling; 268,435,457 bytes must fail before allocation. | R16 | At ceiling: no `ERR_PCC_RESOURCE_LIMIT` for size alone; above ceiling: `ERR_PCC_RESOURCE_LIMIT`, `bundle.bytes` |
| TP-BND-002 | L0, L3 | Caller selects a smaller byte budget `B`; valid bundle of exactly `B` bytes is size-admissible and bundle of `B+1` bytes refuses before allocation. | R16 | exact budget admitted to decode; `B+1`: `ERR_PCC_RESOURCE_LIMIT` |
| TP-BND-003 | L0 | Exactly 65,536 framed items and 65,537 framed items. | R16 | exact count has no item-count resource refusal; count+1 is `ERR_PCC_RESOURCE_LIMIT`, `capsule.items` |
| TP-BND-004 | L0-L3 | `PCC_MAX_PATHS` and `PCC_MAX_PATHS + 1` proposal paths. | R7, R16 | exact count has no path-count resource refusal; count+1 is `ERR_PCC_RESOURCE_LIMIT`, `proposal.paths` |
| TP-BND-005 | L0-L3 | `PCC_MAX_OBJECTS` and `PCC_MAX_OBJECTS + 1` input/output object references. | R7, R16 | exact count has no object-count resource refusal; count+1 is `ERR_PCC_RESOURCE_LIMIT`, exact object list |
| TP-BND-006 | L0 | Path length exactly 4,096 bytes versus 4,097 bytes; segment length exactly 255 versus 256 bytes. | R5, R7, R16 | exact M4 path bound is size-admissible; over-bound path is `ERR_PCC_RESOURCE_LIMIT`, exact path field; invalid characters or empty segments remain `ERR_PCC_NONCANONICAL` |
| TP-BND-007 | L0 | Capsule nesting depth at the M4 limit 32 and at 33. | R3, R16 | depth 32 has no nesting resource refusal; depth 33 is `ERR_PCC_RESOURCE_LIMIT` with the nested M4 resource refusal preserved as cause |
| TP-BND-008 | L0 | Proof paths at 64 nodes and 65 nodes. | R3, R16 | 64 nodes has no path-node resource refusal; 65 nodes is `ERR_PCC_RESOURCE_LIMIT` with the nested M4 resource refusal preserved as cause |
| TP-BND-009 | L0 | Length/count multiplication overflows `u64` or exceeds remaining input while claiming a huge allocation. | R5, R16 | refusal before allocation: `ERR_PCC_NONCANONICAL` when the length arithmetic is malformed, otherwise `ERR_PCC_RESOURCE_LIMIT` when a stated bound is exceeded; harness asserts no large allocation occurs |
| TP-BND-010 | L0-L3 | Verification-work counter exceeds the appendix-defined proof-work budget through many small bounded items rather than one large byte string. | R16 | `ERR_PCC_RESOURCE_LIMIT`, exact work resource; no unbounded loop or recursion |
| TP-BND-011 | L0, L3 | Run all boundary inputs in a fresh process with a memory/time watchdog. | R13, R16 | No panic, host memory exhaustion, network use, or success after resource refusal |

## 8. Exact-retry, stale-writer, and recovery matrix

| Test ID | Level | Scenario | Requirements | Expected result |
| --- | --- | --- | --- | --- |
| TP-RET-001 | L2, L4 | Crash after durable acceptance but before the client receives the response; retry the exact same operation bytes/key in a fresh process. | R11, R20, AC-05 | Original receipt and proof digest returned; zero additional storage/Git mutations |
| TP-RET-002 | L2 | Retry the exact same accepted warrant, proposal, policy, branch, path set, and result after restart. | R20 | Exact retry is safe and returns the original receipt where the owner contract permits |
| TP-RET-003 | L2 | Reuse the same warrant ID/nonce/use key with a different proposed result digest. | R20 | `ERR_ACW_ALREADY_USED`; no second durable acceptance |
| TP-RET-004 | L2 | Reuse the same warrant ID/nonce/use key with a different branch, policy, or path set; one subcase each. | R20 | `ERR_ACW_ALREADY_USED`; no publication mutation |
| TP-RET-005 | L1-L2 | Advance authoritative previous state before admission. | R6, R14, R20 | `ERR_PCC_STALE_PREVIOUS` before any write; zero mutation vector changes |
| TP-RET-006 | L2 | Two writers race compare-and-publish generation/fence; loser uses stale generation. | R11, R14, R20, AC-05 | loser: `ERR_PCC_STALE_WRITER`; winner bytes unchanged; loser never overwrites |
| TP-RET-007 | L2 | Crash before data sync. | R11, R14, AC-05 | No accepted proof; exact retry or owner recovery converges without duplicate durable claims |
| TP-RET-008 | L2 | Crash after data sync but before directory sync. | R11, R14, AC-05 | No accepted proof until directory sync and reread complete; retry does not duplicate objects/operations |
| TP-RET-009 | L2 | Crash after staged proof write but before no-replace publish. | R11, R12, R14 | Staged object is discarded or ignored; publication target untouched; no accepted proof |
| TP-RET-010 | L2 | Crash after publication write but before parent sync/final reread. | R11, R12, R14, AC-05 | `ERR_PCC_PUBLICATION_INDETERMINATE`; no accepted proof; explicit reconciliation path only |
| TP-RET-011 | L2 | Retry publication after a no-replace race while target winner differs. | R12, R14, R20 | `ERR_PCC_PUBLICATION_RACE`; winner unchanged |
| TP-RET-012 | L2, L4 | Inject failure after Ordinality durable acceptance but before Git publication; then perform exact retry. | R11, R12, R20, R24, AC-05 | Exact retry resumes only through the owning operation contract and never creates a second Ordinality operation or Git commit |

## 9. Required-witness matrix

| Test ID | Level | Scenario | Requirements | Expected result |
| --- | --- | --- | --- | --- |
| TP-WIT-001 | L1-L3 | Policy requires witness/quorum evidence and `publication.witness` is absent. | R12, R14 | `ERR_PCC_WITNESS_REQUIRED`, `publication.witness`; no accepted proof |
| TP-WIT-002 | L1-L3 | Policy requires strict-witness evidence and the strict-witness item is absent while ordinary quorum evidence exists. | R12, R14 | `ERR_PCC_WITNESS_REQUIRED`, exact strict-witness field |
| TP-WIT-003 | L3 | Witness evidence is present only as a content reference and the object is not supplied. | R12, R13, R14 | `ERR_PCC_MISSING_OBJECT`, exact witness object field |
| TP-WIT-004 | L1-L3 | Supply one fewer distinct roster operator than the required quorum. | R12, R14 | `ERR_PCC_WITNESS_QUORUM_INSUFFICIENT`, `publication.witness.quorum` |
| TP-WIT-005 | L1-L3 | Duplicate one operator while claiming distinct-operator quorum. | R12, R14 | `ERR_PCC_WITNESS_QUORUM_INSUFFICIENT`, duplicate operator field |
| TP-WIT-006 | L1-L3 | Required witness/check intersection is below the policy threshold. | R12, R14 | `ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT`, exact intersection field |
| TP-WIT-007 | L1-L3 | Pair/intake clock exceeds the policy freshness bound. | R12, R14 | `ERR_PCC_WITNESS_STALE`, exact intake/pair clock field |
| TP-WIT-008 | L1-L3 | Check clock exceeds the policy freshness bound. | R12, R14 | `ERR_PCC_WITNESS_STALE`, exact check-clock field |
| TP-WIT-009 | L1-L3 | Mutate strict-witness signature, native head payload, tree/cut root, origin, roster operator, or publication position; one subcase each. | R12, R14 | `ERR_PCC_WITNESS_MISMATCH`, exact witness field, nested M4 witness/crypto cause |
| TP-WIT-010 | L1, L3 | Policy does not require witness evidence and none is supplied. | R12, R13 | Acceptance remains possible; no witness evidence is fabricated and status is explicit |

## 10. Diagnostics, ordering, and projection matrix

| Test ID | Level | Scenario | Requirements | Expected result |
| --- | --- | --- | --- | --- |
| TP-DIA-001 | L1-L4 | For every negative row, inspect the stable JSON projection. | R15 | `accepted:false`, exact primary code, non-empty `field`, exact `next_action`, and schema identifier are present |
| TP-DIA-002 | L1-L4 | Out-of-scope case with two uncovered paths. | R15, R19, AC-02 | `ERR_ACW_SCOPE`; `path` is byte-wise first uncovered path; expected warrant/delegation rule or pattern is machine-readable; zero publication mutations |
| TP-DIA-003 | L0-L3 | Mutate the outer schema tag and repository ID in one fixture. | R5, R6, R14, R15 | `ERR_PCC_SCHEMA_UNSUPPORTED` wins and evaluation stops before semantic claims |
| TP-DIA-004 | L1-L3 | Mutate repository ID and policy bytes in one fixture. | R6, R8, R14, R15 | `ERR_PCC_REPOSITORY_MISMATCH` wins because repository binding is evaluated before policy; policy error is not primary |
| TP-DIA-005 | L1-L3 | Mutate policy digest and warrant signature in one fixture. | R8, R14, R15, R18 | `ERR_PCC_POLICY_MISMATCH` wins because policy is evaluated before ACW/action |
| TP-DIA-006 | L1-L3 | Mutate integrated tree and durability receipt in one fixture. | R10, R11, R14, R15 | `ERR_PCC_INTEGRATION_MISMATCH` wins before durability |
| TP-DIA-007 | L3 | Run verifier against a read-only directory and snapshot the directory before/after. | R13, R14 | verifier creates no files, modifies no repository state, and uses no network |
| TP-DIA-008 | L1-L4 | Refusal output includes a proof-shaped path or success transcript. | R14, R15 | test fails; refusal output must not claim success or a final proof artifact |
| TP-DIA-009 | L1-L3 | Compare `ord proof show` projection with verifier result for the same bytes. | R13, R15 | projection never independently upgrades incomplete/refused evidence to accepted |
| TP-DIA-010 | L1-L4 | Every negative fixture mutation vector is checked after the refusal. | R14, AC-02, AC-05 | zero durable or publication mutations unless the row explicitly tests exact-retry convergence |

## 11. Requirement and acceptance traceability

| Requirement or acceptance ID | Covering test IDs |
| --- | --- |
| R3 | TP-POS-007, TP-SCH-010, TP-SCH-013, TP-SCH-014, TP-SCH-015, TP-BND-007, TP-BND-008 |
| R4 | TP-POS-001, TP-POS-002, TP-SCH-001, TP-SCH-011, TP-SCH-012, TP-SCH-017, TP-SCH-018 |
| R5 | TP-POS-007, TP-SCH-001 through TP-SCH-012, TP-SCH-017, TP-SCH-018, TP-BND-009 |
| R6 | TP-POS-001, TP-EV1-001 through TP-EV1-008, TP-DIA-004, TP-RET-005 |
| R7 | TP-POS-008, TP-POS-009, TP-EV2-001 through TP-EV2-010, TP-BND-004, TP-BND-005, TP-BND-006 |
| R8 | TP-POS-008, TP-POS-009, TP-EV3-001 through TP-EV3-008, TP-DIA-005 |
| R9 | TP-EV5-001 through TP-EV5-009 |
| R10 | TP-EV6-001 through TP-EV6-007, TP-DIA-006 |
| R11 | TP-EV7-001 through TP-EV7-008, TP-RET-001, TP-RET-007 through TP-RET-012 |
| R12 | TP-POS-004 through TP-POS-006, TP-EV8-001 through TP-EV8-009, TP-WIT-001 through TP-WIT-010 |
| R13 | TP-POS-003, TP-POS-008, TP-POS-009, TP-DIA-007, TP-BND-011 |
| R14 | all negative rows; especially TP-SCH-001 through TP-SCH-019, TP-DIA-001 through TP-DIA-010 |
| R15 | TP-EV4-015, TP-SCH-019, TP-DIA-001 through TP-DIA-010 |
| R16 | TP-BND-001 through TP-BND-011 |
| R17 | TP-POS-001, TP-EV4-001 through TP-EV4-025 |
| R18 | TP-EV4-001 through TP-EV4-023, TP-EV4-026, TP-EV4-027 |
| R19 | TP-EV4-006 through TP-EV4-027, TP-EV5-005 through TP-EV5-009 |
| R20 | TP-EV1-008, TP-RET-001 through TP-RET-006, TP-EV7-008 |
| R21 | TP-POS-002, TP-EV4-024, TP-EV4-025 |
| R22 | TP-POS-001, TP-POS-010, TP-EV4-024 |
| R23 | TP-POS-001, TP-POS-005, TP-EV1-006 |
| R24 | TP-POS-005, TP-EV8-004 through TP-EV8-009, TP-RET-012 |
| R25 | TP-POS-003 through TP-POS-005, TP-POS-010, TP-EV8-003 through TP-EV8-005 |
| AC-01 | TP-POS-001 |
| AC-02 | TP-EV4-015, TP-DIA-002, TP-DIA-010 |
| AC-03 | TP-POS-003, TP-POS-008, TP-POS-009 |
| AC-04 | one-field mutation rows TP-EV1-001 through TP-EV8-006 and TP-SCH-011 through TP-SCH-013 |
| AC-05 | TP-EV7-006, TP-EV7-008, TP-EV8-007, TP-EV8-008, TP-RET-001 through TP-RET-012 |
| AC-06 | TP-POS-002, TP-POS-004, TP-POS-005 |
| AC-07 | TP-POS-003, TP-POS-006, TP-DIA-007 |
| AC-08 | this document-only change; required commands are listed in section 12 |

## 12. Wave 0 review checklist

A reviewer of M5-0.3 or an implementer using this plan must be able to check
the following without reading implementation code:

1. every negative matrix row has at least one requirement ID, a primary stable
   `ERR_PCC_*` or `ERR_ACW_*` code or an explicit positive/no-proof outcome,
   and a first-field oracle;
2. all eight evidence categories have positive coverage and mutation coverage;
3. unknown fields, canonical ordering, truncation, trailing bytes, digest
   mismatch, resource bounds, exact retry, stale writer, publication race, and
   required witness absence are present;
4. no row depends on producer in-memory state, a network service, wall-clock
   trust, or a mutable repository write by the verifier;
5. refusal rows assert zero publication/durable mutations unless exact-retry
   convergence is the behavior under test; and
6. this specification change touches only `docs/m5/` and contains no `.m5*`
   scratch files or secrets.

For this documentation-only task the required local verification commands are:

```text
python3 -m unittest docs/m4/test_standalone_format.py
git diff --check
```
