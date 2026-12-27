# M6 hosted fixture and limits contract

**Status:** Wave 0 fixture oracle for task M6-0.2
**Schema pin:** `pqvcs/hosted-fixture-contract/v1`
**Scope:** synthetic hosted-operation fixtures for AC-03 through AC-08. This is
not a service implementation, pricing decision, availability promise, G0/G1
evidence, or approval to enroll real tenant data.

This contract freezes the hosted test scenario required by
[tasks.md](tasks.md) M6-0.2 and the behavior matrix in
[design.md](design.md) sections 2 through 6. Future `TEAM` tests are required
to implement the rows below without weakening the M4/M5 proof, warrant,
witness, storage, verifier, or refusal contracts. The local verifier remains
free, offline, and independent of every hosted fixture.

M5-5.3 is the owning product/security boundary for hosted witness operations
and retention. This document supplies the engineering fixture matrix for M6;
it does not close M5-5.3, G0, or G1.

## 1. Fixture oracle rules

1. Every identifier, key, digest, proof, roster, and policy byte string in a
   test run is freshly generated or canonically derived by that run. The
   aliases in this contract are stable logical names; the run manifest pins
   the exact generated values. Tests compare equality, inequality, ordering,
   digests, exit codes, mutation counters, and outcome tokens rather than
   host-specific literals.
2. No fixture contains private keys, tokens, customer data, host-specific
   absolute paths, or credentials. Public verifier keys may be recorded only
   as generated fixture values or digests.
3. A row passes only when every listed positive and negative outcome occurs,
   including the required zero-mutation or no-duplicate evidence. Missing
   evidence is never an affirmative hosted or verifier result.
4. Hosted outcome tokens in section 1.1 are test-oracle vocabulary. They are
   not a new canonical proof grammar and do not replace existing M5
   `ERR_PCC_*` or `ERR_ACW_*` codes. M6-1.2 maps them to versioned adapter
   messages; if the adapter cannot carry a required fact exactly, the row
   stops as specified by [design.md](design.md) section 1.
5. A fixture may use synthetic service time for retention, freshness, and
   scheduling. It must not use service time as proof evidence, verifier input,
   or a substitute for a required witness clock.
6. Until G1, all repository content is synthetic and explicitly listed in
   section 9. Real pilot data requires the G1 terms decision.

### 1.1 Hosted outcome tokens

| Token | Exact meaning |
| --- | --- |
| `host-accepted` | The authenticated, scoped operation completed and its durable outcome is readable after the required sync/reread. |
| `host-inert-retry` | An exact retry with the same request ID and same bytes recovered the original outcome without a second mutation. |
| `host-conflict` | The same request ID or subject was presented with different bytes, or an expected generation/revision comparison lost; the prior winner is unchanged. |
| `host-deny-scope` | The caller, team, repository, role, or grant is outside scope. The response reveals neither object existence nor metadata beyond the scoped denial, and no state changes. |
| `host-incomplete` | Required evidence or dependency input is absent; the service must not manufacture success. |
| `host-indeterminate` | A mutation may have become durable but the required final acknowledgement or reread did not complete; the caller must reconcile before retrying. |
| `host-unavailable` | The controlled fault makes the service or dependency unavailable; callers retain their last verified local pins and no predicate is relaxed. |
| `host-retention-expired` | The requested hosted evidence is outside its disclosed retention or cancellation availability window. The response does not claim that the proof itself is invalid and cannot resurrect expired rows. |
| `local-accepted` | The local or disconnected verifier exits 0 with `ordinality.cli.v1` (`ok: true`) on stdout (or legacy `pqvcs/proof-verify-result/v1` on stdout when `ORD_LEGACY_PROOF_JSON=1` is set). |
| `local-refused` | The local or disconnected verifier exits 1 with `ordinality.cli.v1` (`ok: false`, `error.kind: "proof_refused"`) on stderr (or legacy `pqvcs/proof-refusal/v1` on stdout when `ORD_LEGACY_PROOF_JSON=1` is set) and the row's exact code. |
| `local-incomplete` | The local or disconnected verifier exits 3 with `ordinality.cli.v1` (`ok: false`, `error.kind: "proof_incomplete"`) on stderr (or legacy `pqvcs/proof-incomplete/v1` on stdout when `ORD_LEGACY_PROOF_JSON=1` is set) and the row's exact missing dependency. |

When a row names an existing M5 verifier exit or refusal code, that existing
contract is normative. Hosted diagnostic strings are never accepted as proof.

## 2. Fixture topology

### 2.1 Teams, clients, and principals

| Alias | Fixture meaning | Required grants at enrollment |
| --- | --- | --- |
| `TEAM-ALPHA` | Primary synthetic team. | Administer retention, publish policy, submit evidence, review, and export are separate grants. |
| `TEAM-BETA` | Second isolated synthetic team with no access to `TEAM-ALPHA`. | The equivalent grants inside `TEAM-BETA` only. |
| `CLIENT-A1` | First `TEAM-ALPHA` client, Linux in the platform matrix. | Policy publisher, enrolled reader, scoped witness submitter, evidence writer, reviewer `REVIEWER-A1`, exporter. |
| `CLIENT-A2` | Second `TEAM-ALPHA` client, Windows in the platform matrix. | Enrolled reader, scoped witness submitter, evidence writer, reviewer `REVIEWER-A2`, exporter. It is not a policy publisher. |
| `CLIENT-B1` | Sole required `TEAM-BETA` client. | Publisher, writer, reviewer, exporter, and administrator inside `TEAM-BETA` only. |
| `ADMIN-A` | `TEAM-ALPHA` administrator principal. | Change retention settings, revoke roles, read alpha audit metadata. Administration does not make it a trusted policy signer, device signer, or agent. |
| `ADMIN-B` | `TEAM-BETA` administrator principal. | Same administrative rights inside beta only. |
| `REVIEWER-A1` | First alpha reviewer, acted through `CLIENT-A1`. | Claim, request follow-up, mark reviewed, hand off inside alpha. |
| `REVIEWER-A2` | Second alpha reviewer, acted through `CLIENT-A2`. | Same review grant inside alpha. |
| `UNENROLLED` | Local verifier process with no hosted credential. | No hosted operation; it may only verify exported local bytes. |

The two alpha clients are the required two clients in one team. `TEAM-BETA`
is the required isolated team. Credentials and device keys are generated per
run; no administrator credential is ever a device key or policy signing key.

### 2.2 Repository and targets

| Alias | Fixture meaning |
| --- | --- |
| `REPO-ALPHA` | One synthetic Ordinality repository enrolled in `TEAM-ALPHA`, colocated with one synthetic Git repository. |
| `TARGET-ALPHA` | The single enrolled target/log and its observed Git mapping for the scenario. |
| `REPO-BETA` | A second synthetic repository enrolled only in `TEAM-BETA`. It intentionally reuses the same human-readable fixture paths and proof labels as alpha to test scoped identical IDs. |
| `TARGET-BETA` | Beta's independent target/log. |
| `PROOF-A-1` | Accepted in-scope agent proof produced on `CLIENT-A1` in alpha. |
| `PROOF-A-1-COPY` | Byte-for-byte copy of `PROOF-A-1` submitted again or represented under beta identifiers when a row requires it. |
| `REPORT-A-SCOPE` | Refusal report for the synthetic out-of-scope agent attempt. It is not a proof and has no success-shaped proof path. |
| `HEAD-A-1`, `HEAD-A-2` | Successive alpha publication heads. `HEAD-A-2` replaces the review subject of `HEAD-A-1` when the review scenario requires it. |

The generated repository IDs are different even when display labels or path
contents match. Cross-team lookups use exact scoped generated IDs from the
other team when the test row says so; the response must still be
`host-deny-scope` without confirming existence.

## 3. Pinned policy versions

The policy-release chain is immutable and scoped to `(team, repository,
target)`. Canonical policy bytes are generated by the fixture implementation
using the portable policy adapter selected in M6-1.2. The manifest records
for every release: schema, team, repository, target, policy ID, epoch,
version, exact byte length, SHA-384 canonical domain-separated policy digest,
predecessor digest, signer key ID, release signature digest, and activation
state. Those recorded values are the pins for the rest of the run.

The signed release preimage includes the exact 16-byte team identifier before
the repository and target fields. Each client compares that signed team value
with its locally approved enrollment before staging or activating the release.
Team-bound releases use the versioned `pqvcs/hosted-policy-release/v2` domain
tag so older unscoped release bytes cannot be interpreted as the new format.
The fixture must import an alpha release under beta enrollment with the same
publisher, repository, and target and observe a release-binding refusal with
the beta pin unchanged.

| Alias | Epoch | Predecessor | Fixture semantics | Required use |
| --- | ---: | --- | --- | --- |
| `POL-A-000` | 0 | empty | Baseline alpha policy. Automated actor requires an exact ACW; the explicitly permitted human/device path may omit one. No hosted witness requirement. | Initial enrollment and the free/local baseline comparison. |
| `POL-A-001` | 1 | digest of `POL-A-000` | Same local authorization semantics plus the pinned `ROSTER-A-000` witness requirement for protected publication of `TARGET-ALPHA`. | Positive witness row, quorum negatives, archive, export, and review scenarios. |
| `POL-A-002` | 2 | digest of `POL-A-001` | Same local authorization and witness semantics, with the authorized roster transition from `ROSTER-A-000` to `ROSTER-A-001`. | Key-rotation row. |
| `POL-A-003` | 3 | digest of `POL-A-002` | Authorized higher-epoch successor that returns to the `POL-A-000` witness selection while preserving every other rule. | Demonstrates that restoring older rules is a new epoch, not rollback. |
| `POL-B-000` | 0 | empty | Beta baseline policy with the same human-readable fixture description as alpha but different scoped repository/policy identity. | Isolation control. |
| `POL-A-FORK-001` | 1 | digest of `POL-A-000` | Same epoch as `POL-A-001` but different canonical bytes/digest. | Must be rejected as same-epoch divergence. |
| `POL-A-REPLAY-000` | 0 | empty | Byte-for-byte replay or re-publication attempt of `POL-A-000` after epoch 1 is active. | Must be inert as immutable evidence but must not move the active pointer backward. |
| `POL-A-STALE-001` | 1 | digest of `POL-A-000` | Correct bytes of `POL-A-001` presented with an already-lost release generation or stale expected predecessor pointer. | Must lose compare-and-publish without overwriting the winner. |

A policy digest is always the canonical domain-separated digest of the exact
policy bytes. A release signature or transport digest is additional
distribution evidence and never substitutes for the policy digest. The active
policy pin and the last sync outcome are separate observable fields in every client state capture.

The fixture generator must encode the semantic deltas above without changing
the M5 proof grammar. If the portable adapter cannot represent one exactly,
implementation stops for a compatibility decision; the test may not silently
drop the semantic difference.

## 4. Witness roster and evidence pins

`ROSTER-A-000` is the pinned alpha witness roster for `POL-A-001`:

| Property | Required value |
| --- | --- |
| operators | exactly four distinct operator IDs, sorted ascending: `WIT-A-01`, `WIT-A-02`, `WIT-A-03`, `WIT-A-04` as aliases for generated 16-byte IDs |
| quorum shape | `n = 4`, `q = 3`, `f = 1`; any two well-formed quorums intersect in at least `f + 1 = 2` distinct operators |
| note keys | two sorted unique note verifier keys per operator; every component key occurs once in the whole roster |
| strict evidence | one strict verifier key per operator while the strict profile is active |
| monitor evidence | one monitor verifier key per operator |
| roster epoch | 0 |
| digest | SHA-384 of the exact encoded roster bytes, recorded in the manifest |
| publisher | a distinct pinned publisher note key; never one of the operator keys |

`ROSTER-A-001` is the authorized rotation fixture for the key-rotation row:
same publication log, origin, operator IDs, and quorum shape, roster epoch 1,
and exactly one replaced note key for `WIT-A-04` with all other operator/key
pins unchanged. `ROSTER-A-001` does not make `WIT-A-04`
a second operator. Historical receipts remain bound to the
roster pin under which their evidence was produced. If the M4/M5 portable
format cannot yet carry an authorized non-zero roster epoch, the row exposes
that compatibility gap instead of weakening the roster rules.

`ROSTER-B-000` is generated independently for beta. Even if beta uses the
same operator aliases and quorum shape, its generated operator IDs, keys,
origin, and digest differ from alpha.

The required witness evidence bundle for `PROOF-A-1` contains the exact
signed publication note, the pinned roster digest/epoch, each counted
operator's exact note evidence, strict per-head evidence for every affected
native head, and the chain links needed to replay the quorum. A count of
signatures, keys, retries, or service replicas is not a count of distinct
operators.

## 5. Controlled service time

All hosted retention and freshness rows use the logical service clock below.
The clock is scalar test input controlled by the harness; it is never read
from the host wall clock and never used by the disconnected verifier except
where an explicit M5 evaluation-time input is already required.

| Clock alias | Logical milliseconds since Unix epoch | Use |
| --- | ---: | --- |
| `SVC-T0` | 1,800,000,000,000 | Enrollment preview and initial pins shown. |
| `SVC-T1` | `SVC-T0 + 5,000` | `POL-A-000` activated on both alpha clients. |
| `SVC-T2` | `SVC-T0 + 10,000` | Positive local preparation under `POL-A-000`. |
| `SVC-T3` | `SVC-T0 + 15,000` | `POL-A-001` release published and activated by `CLIENT-A1`. |
| `SVC-T4` | `SVC-T0 + 20,000` | `CLIENT-A2` activates `POL-A-001`. |
| `SVC-T5` | `SVC-T0 + 30,000` | `PROOF-A-1` accepted and publication note produced. |
| `SVC-T6` | `SVC-T0 + 35,000` | Archive acknowledgement for the selected proof set. |
| `SVC-T7` | `SVC-T0 + 40,000` | Controlled outage/fault window opens. |
| `SVC-T8` | `SVC-T0 + 45,000` | Controlled outage/fault window closes. |
| `SVC-T9` | `SVC-T0 + 50,000` | Mid-run policy race is evaluated. |
| `SVC-T10` | `SVC-T0 + 60,000` | Review claim/handoff race is evaluated. |
| `SVC-T11` | `SVC-T0 + 70,000` | `POL-A-002` roster-transition release is active. |
| `SVC-T12` | `SVC-T0 + 80,000` | `POL-A-003` higher-epoch restoration release is evaluated. |
| `SVC-CANCEL` | `SVC-T0 + 86,400,000` | Alpha cancellation becomes effective in cancellation lane `CXL-A`. |
| `EXPORT-CUTOFF` | `SVC-CANCEL + 604,800,000` | End of the disclosed seven-day post-cancellation export window. |
| `RETENTION-EXPIRY` | `SVC-T5 + 1,209,600,000` | End of the disclosed fourteen-day evidence-retention term for `PROOF-A-1`. |
| `DELETE-JOB` | `RETENTION-EXPIRY + 3,600,000` | Controlled deletion job runs one hour after expiry. |

The seven-day export window, fourteen-day retention term, and one-hour deletion
lag are fixture terms chosen to make boundaries exact. They are not pricing,
production retention, or availability commitments. G1 may approve different
pilot terms in writing; the boundary test method remains the same.

Rows are independent clock lanes unless a row explicitly chains to another
row. `SVC-CANCEL` and `EXPORT-CUTOFF` are instantiated in cancellation lane
`CXL-A`; `HF-RET-*` rows run in retention lane `RET-A`, where cancellation
does not occur. The lanes use the same aliases and topology but independent
repository/service state, so cancellation cannot make the expiry rows
unreachable. Manifests record the lane with each clock value.

Time ordering is inclusive at the exact deadline: an export requested at
exactly `EXPORT-CUTOFF` is the last allowed export, and the first denied read
is at `EXPORT-CUTOFF + 1`. Expiry behaves the same way for retained reads.
The harness advances time by jumps; it does not wait for real days or hours.

## 6. Limits and budgets

The hosted fixture uses the M5 hard verifier ceilings plus tighter fixture
tenant limits. Exact-boundary inputs are legal unless another predicate
refuses them. One item over a limit is rejected before length-guided
allocation, partial mutation, or partial success. These limits exist to make
resource behavior testable; they are not a product tier definition.

### 6.1 Inherited hard ceilings

| Limit | Value | Source and meaning |
| --- | ---: | --- |
| `max_bytes` | 268,435,456 | M4/M5 hard byte ceiling for proof input. |
| `max_framed_items` | 65,536 | M4/M5 framed-item ceiling. |
| `max_paths` | 4,096 | M5 PCC proposal/warrant/action path ceiling. |
| `max_objects` | 4,096 | M5 PCC object-reference list ceiling. |
| `max_path_bytes` | 4,096 | Maximum encoded repository-relative path bytes. |
| `max_path_segment_bytes` | 255 | Maximum normal path segment bytes. |
| `max_nesting` | 32 | Maximum envelope/capsule or diagnostic adapter nesting. |
| `max_proof_path_nodes` | 64 | Maximum RFC 9162 proof-path nodes. |
| `max_proof_work` | 65,536 | Maximum counted decode/evaluation work units. |

### 6.2 Fixture tenant limits

| Limit | Value | Enforced behavior |
| --- | ---: | --- |
| `max_control_message_bytes` | 1,048,576 | Any hosted adapter control message over this size is rejected before semantic evaluation. Proof bytes are not embedded in control JSON. |
| `max_archive_request_bytes` | 16,777,216 | One archive upload request larger than 16 MiB is rejected before staging. |
| `max_archive_objects_per_proof` | 512 | A selected proof dependency closure with 513 objects is rejected before staging. |
| `max_selected_proofs_per_export` | 32 | An export selection of 33 proofs is rejected before an inventory is frozen. |
| `max_export_aggregate_bytes` | 67,108,864 | Aggregate export bytes over 64 MiB are rejected before download preparation. |
| `max_export_objects` | 2,048 | Aggregate export object count over 2,048 is rejected before download preparation. |
| `max_inventory_entries` | 4,096 | A frozen inventory with more entries is impossible in this fixture. |
| `max_inventory_page` | 50 | Inventory and queue reads return at most 50 entries per page. |
| `max_outstanding_witness_requests` | 8 per repository/target | The ninth incomplete scoped request is refused with the missing-condition/next-action outcome, without evicting earlier evidence. |
| `max_outstanding_archive_jobs` | 4 per team/repository | The fifth incomplete archive job is refused before staging. |
| `max_outstanding_export_jobs` | 2 per team/repository | The third incomplete export job is refused before freezing an inventory. |
| `max_review_events_per_subject` | 256 | Event 257 for one review subject is rejected rather than compacting or deleting history. |
| `max_request_id_bytes` | 128 | Longer request IDs are malformed input. |
| `max_roster_operators` | 64 | Inherited witness reconciliation ceiling. |
| `max_tracked_witness_heads` | 32 | Inherited witness reconciliation ceiling. |
| `max_gossip_evidence_per_head` | 128 | Inherited witness reconciliation ceiling. |

When these and the inherited M5 budgets differ, the smaller applicable budget
wins. A service-side resource refusal never converts an already accepted
local proof into a refusal; it only means the evidence was not retained or
exported by the host.

## 7. Access matrix

`allow` means the operation may proceed to its own semantic checks. It is not
a proof verdict. `host-deny-scope` means the scoped denial exact outcome in
section 1.1. Every denial is rechecked on retries, queued work, and downloads.

| Operation | `CLIENT-A1` | `CLIENT-A2` | `ADMIN-A` | `CLIENT-B1` / `ADMIN-B` | `UNENROLLED` |
| --- | --- | --- | --- | --- | --- |
| Read active alpha policy/release bytes | allow | allow | `host-deny-scope` unless separately an enrolled reader | `host-deny-scope` | `host-deny-scope` |
| Publish alpha policy release | allow | `host-deny-scope` | `host-deny-scope` unless separately a publisher | `host-deny-scope` | `host-deny-scope` |
| Import already obtained alpha policy bytes locally | allow | allow | allow | not applicable; cross-team transfer is denied | free local verification does not require enrollment |
| Request alpha witness operation | allow | allow | `host-deny-scope` | `host-deny-scope` | `host-deny-scope` |
| Write selected alpha evidence | allow | allow | `host-deny-scope` | `host-deny-scope` | `host-deny-scope` |
| Read retained alpha evidence | allow | allow | allow only audit/settings metadata, not evidence by administration alone | `host-deny-scope` | `host-deny-scope` |
| Export alpha evidence | allow | allow | `host-deny-scope` unless separately an exporter | `host-deny-scope` | `host-deny-scope` |
| Review alpha queue item | allow as `REVIEWER-A1` | allow as `REVIEWER-A2` | `host-deny-scope` unless separately a reviewer | `host-deny-scope` | `host-deny-scope` |
| Change alpha retention settings | `host-deny-scope` | `host-deny-scope` | allow | `host-deny-scope` | `host-deny-scope` |
| Read alpha audit metadata | allow only own scoped audit facts | allow only own scoped audit facts | allow | `host-deny-scope` | `host-deny-scope` |
| Operate inside beta using beta scope | `host-deny-scope` | `host-deny-scope` | `host-deny-scope` | allow according to beta grants | `host-deny-scope` |
| Verify exported bytes locally | not required | not required | not required | not required | allow with no hosted credential |

### 7.1 Required access negative rows

| Case | Action | Exact expected outcome |
| --- | --- | --- |
| `HF-ACC-01` | `CLIENT-B1` requests alpha active policy using the real generated `REPO-ALPHA` ID. | `host-deny-scope`; no policy digest, byte length, existence metadata, or alpha audit row is disclosed; beta state unchanged. |
| `HF-ACC-02` | `CLIENT-B1` submits `PROOF-A-1-COPY` to beta while preserving alpha team/repository scope in the evidence. | `host-deny-scope` before storage; zero staged objects, zero beta inventory entries, zero audit payload bytes. |
| `HF-ACC-03` | `CLIENT-B1` requests export of alpha using the same proof label `PROOF-A-1` that exists in beta's synthetic fixture. | `host-deny-scope`; the beta item with the same label is not used as a confused-deputy substitute. |
| `HF-ACC-04` | `ADMIN-A` publishes `POL-A-001` without the separate publisher grant. | `host-deny-scope`; active pin remains `POL-A-000`, release count unchanged. |
| `HF-ACC-05` | `CLIENT-A2` publishes a policy release. | `host-deny-scope`; active pin and release count unchanged. |
| `HF-ACC-06` | `ADMIN-A` revokes `CLIENT-A2` exporter at `SVC-T6`, then `CLIENT-A2` retries an already queued export. | `host-deny-scope` on retry and download; no partial export is served. |
| `HF-ACC-07` | `REVIEWER-A1` reads a beta review subject by replaying beta's generated subject ID. | `host-deny-scope`; no beta title, proof digest, review state, or existence metadata is returned. |
| `HF-ACC-08` | `UNENROLLED` verifies a fully exported proof locally. | `local-accepted`; no hosted lookup, account check, or network access occurs. |

## 8. Failure schedule and exact expected outcomes

The rows below are the fixture matrix. A future implementation may split a
row into several tests, but it must preserve every ordered fault and outcome.
`zero mutation` means the zero-mutation vector inherited from the M5 schema
plan: no new accepted operation, object, proof, publication, Git ref/mapping,
warrant consumption, witness advancement, archive object, inventory revision,
or review revision beyond the row's explicitly permitted durable result.

### 8.1 Scope and enrollment controls

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-ENROLL-01` | Preview alpha enrollment at `SVC-T0`. | The preview shows team, generated repository identity including format/hash/signature profile, authority journal, target, trusted policy publisher, requested operations, selected evidence classes, retention/export terms, and witness roster digest before enrollment. No transfer occurs before explicit approval. | AC-03 |
| `HF-ENROLL-02` | Disable sync on `CLIENT-A2` after activation. | Further hosted reads/writes stop; local verification of existing proofs still works; a new operation not requiring hosted evidence may use the last verified pin when its local rules permit; an operation requiring missing witness evidence blocks instead of relaxing policy. No local proof or policy is deleted. | AC-03, AC-04 |
| `HF-ENROLL-03` | Replay enrollment preview approval with altered scope bytes. | `host-conflict`; no grant is created or widened. | AC-03 |

### 8.2 Policy distribution

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-POL-01` | At `SVC-T3`, `CLIENT-A1` publishes `POL-A-001`; `CLIENT-A2` fetches it at `SVC-T4`. | Immutable release is stored once; alpha active pointer advances from `POL-A-000` to `POL-A-001`; `CLIENT-A2` verifies signer, scope, epoch, predecessor, continuity, and digest, previews the rule delta, then atomically activates the same policy digest. Both clients report identical active pins and independent sync outcomes. | AC-04 |
| `HF-POL-02` | Retry `HF-POL-01` publish and fetch exactly. | `host-inert-retry`; release count, active transition count, and local activation count do not increase. | AC-04 |
| `HF-POL-03` | Publish `POL-A-FORK-001` after `POL-A-001` is active. | Same-epoch divergence is refused; active pin remains digest of `POL-A-001`; the conflicting release is not activated or served as current. | AC-04 |
| `HF-POL-04` | Replay `POL-A-REPLAY-000` after epoch 1 is active. | Replayed immutable bytes may be recognized as already known, but the active pointer does not roll back; activation remains epoch 1. | AC-04 |
| `HF-POL-05` | Race `POL-A-STALE-001` against the winning epoch-1 release. | `host-conflict` at compare-and-publish; winner bytes and active pin unchanged; stale writer receives current-pin/next-action information and does not overwrite. | AC-04 |
| `HF-POL-06` | Corrupt the publisher signature or signer scope of `POL-A-001`. | Release is rejected before storage; clients retain `POL-A-000`; zero mutation. | AC-04 |
| `HF-POL-07` | Interrupt `CLIENT-A2` after staging verified `POL-A-001` bytes but before local activation. | Restart rereads either the old active pin or the fully verified new pin, never a partial release; interrupted refresh does not activate by default. | AC-04 |
| `HF-POL-08` | During the controlled service outage at `SVC-T7` through `SVC-T8`, import the already obtained `POL-A-001` release bytes on `CLIENT-A2`. | Offline import verifies the same chain and activates the same digest; `last sync outcome` remains unavailable/stale rather than falsely current. | AC-04 |
| `HF-POL-09` | Start an otherwise valid agent proposal pinned to `POL-A-000`, activate `POL-A-001` before acceptance, then attempt acceptance at `SVC-T9`. | Refusal before publication with existing stable code `ERR_ACW_POLICY_MISMATCH`; zero mutation; no warrant is transferred to epoch 1. | AC-04 |
| `HF-POL-10` | Publish and activate `POL-A-003` at `SVC-T12`, then replay the epoch-1 or epoch-2 active-pointer update. | Epoch 3 activates once as the authorized higher-epoch restoration; replayed lower-epoch pointer updates are inert or refused without moving the active pin backward. | AC-04 |

### 8.3 Witness operation and receipt failures

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-WIT-01` | Collect exact note evidence from `WIT-A-01`, `WIT-A-02`, and `WIT-A-03` plus all required strict per-head evidence for `PROOF-A-1` under `ROSTER-A-000`. | `host-accepted`; exactly three distinct operators count; evidence is durable before receipt; exported receipt replays offline as part of the accepted proof. | AC-05 |
| `HF-WIT-02` | Duplicate `WIT-A-01` evidence, including a retry and a second note key for the same operator, but omit `WIT-A-03`. | Distinct-operator count is two, below `q = 3`; no affirmative receipt; live protected write is blocked with missing operator coverage; zero duplicate publication. | AC-05 |
| `HF-WIT-03` | Split evidence across `HEAD-A-1` and `HEAD-A-2` so three operators sign different heads. | No pooling across heads; evidence presented for the exact publication head is refused with `ERR_PCC_WITNESS_MISMATCH`; no receipt. | AC-05 |
| `HF-WIT-04` | Omit strict evidence for one affected native head while otherwise collecting three operators. | Strict policy is not satisfied; outcome is missing strict-head evidence, never success; no receipt. | AC-05 |
| `HF-WIT-05` | Make the complete-pair clock fresh but the live intake-check clock stale at a protected write. | New protected write is blocked with `ERR_PCC_WITNESS_STALE`; historical `PROOF-A-1` still replays as `local-accepted` because historical verification does not require current freshness. | AC-05 |
| `HF-WIT-06` | Construct successive witness quorums whose intersection has fewer than two distinct operators. | New protected write is blocked as insufficient intersection; no threshold is lowered and no affirmative receipt is issued. | AC-05 |
| `HF-WIT-07` | Activate `POL-A-002` at `SVC-T11`, rotate exactly one `WIT-A-04` note key under `ROSTER-A-001`, and count both old and new key evidence for one publication. | The key rotation does not count as another operator; historical `ROSTER-A-000` evidence for `PROOF-A-1` remains replayable, and new evidence must use the authorized current roster pin. | AC-05 |
| `HF-WIT-08` | Persist exact evidence, advance durable state, then restart before returning the receipt; retry the same request ID and bytes. | `host-inert-retry`; the same receipt bytes and proof-binding pins are returned, with exactly one durable publication and no duplicate receipt object. | AC-05 |
| `HF-WIT-09` | Lose the response before durable state advancement is known. | First response is `host-indeterminate`; scoped reconciliation reads durable evidence before any retry; no second publication occurs. | AC-05 |
| `HF-WIT-10` | Open nine outstanding witness requests for `TARGET-ALPHA`. | The first eight are bounded pending work; the ninth is refused before allocation with the missing-condition/next-action outcome; no earlier evidence is evicted. | AC-05 |

### 8.4 Retention, exact retry, and archive failure

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-ARC-01` | Select only `PROOF-A-1` and its required dependency closure at `SVC-T6`. | Client previews every path and embedded content exposure before upload; objects are length/count checked, verified against canonical IDs, staged, synced, reread, published no-replace, parent-synced, and inventory-reread before `host-accepted`. | AC-06 |
| `HF-ARC-02` | Include one unselected working-copy file or object outside the declared closure. | Entire item is withheld/rejected before staging with an explanation naming the out-of-scope class; zero stored acknowledgement and zero partial inventory. | AC-06 |
| `HF-ARC-03` | Submit an otherwise valid archive request at exactly 16 MiB, then one byte over. | Exact boundary proceeds to semantic verification; 16 MiB plus one is rejected before allocation/staging with no partial success. | AC-06 |
| `HF-ARC-04` | Submit otherwise valid dependency closures with 512 and 513 objects. | 512 proceeds to semantic verification; 513 is rejected before staging. | AC-06 |
| `HF-ARC-05` | Lose the acknowledgement after durable parent sync but before the client receives it; retry same request ID and same bytes. | `host-inert-retry`; the same inventory revision and object generation are returned; object count and write count do not increase. | AC-06 |
| `HF-ARC-06` | Retry the same request ID with one byte different in the proof or object closure. | `host-conflict`; original stored bytes and inventory revision unchanged; new bytes are not staged under that request ID. | AC-06 |
| `HF-ARC-07` | Race two writers publishing the same proof subject with different payload bytes. | Exactly one compare-and-publish wins; loser receives `host-conflict`; no overwrite, merged payload, or duplicate proof-store item. | AC-06 |
| `HF-ARC-08` | Crash after no-replace publication but before parent sync/reread. | Result is `host-indeterminate` until explicit reconciliation; never reported stored before the required reread. | AC-06 |
| `HF-ARC-09` | Mark a refusal report `REPORT-A-SCOPE` for sharing. | It is stored outside the proof store under a separate attempt ID, with provenance and no success-shaped proof path; it does not count as an accepted artifact. | AC-06, AC-08 |

### 8.5 Portable export and disconnected replay

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-EXP-01` | Export `PROOF-A-1` at a time before `EXPORT-CUTOFF`. | Frozen inventory revision names the original proof ID, SHA-384 transport digest, repository, target, explicit verification inputs, and sorted relative names/types/lengths/digests for the `.ocp`, canonical policy bytes/evidence, witness evidence, and every required object. Downloaded bytes match the inventory exactly. | AC-07 |
| `HF-EXP-02` | Verify the `HF-EXP-01` download in a fresh read-only directory with no producer, checkout, private keys, host, network, or service access. | `ord proof verify change.ocp --trust-anchors signers [--evaluation-time <ms>] --json` for the self-contained case, or the same command with `--object-root objects` when external objects are required, exits 0; parsed verifier JSON exactly equals the original verifier JSON as required by the M5 copied-proof contract. | AC-07 |
| `HF-EXP-03` | Remove one required external object before verification. | Export verification does not silently skip it: inventory comparison identifies the missing entry, and `ord proof verify` exits 3 with `ERR_PCC_MISSING_OBJECT` naming the missing object/category. | AC-07 |
| `HF-EXP-04` | Run two independent mutations after export: first mutate one byte of retained witness evidence, then mutate one byte of policy bytes. | The witness mutation exits 1 with `ERR_PCC_WITNESS_MISMATCH`; the policy mutation exits 1 with `ERR_PCC_POLICY_MISMATCH`; neither exits 0 or 3. | AC-07 |
| `HF-EXP-05` | Present inventory names including `../x`, an absolute host path, duplicate relative names, or conflicting types for one name. | Export is rejected before writing or serving bytes; no filesystem escape or overwrite occurs. | AC-07 |
| `HF-EXP-06` | Request export of 33 selected proofs, an aggregate over 64 MiB, or more than 2,048 objects. | Request is rejected before inventory freeze or download preparation; no partial export is produced. | AC-06, AC-07 |
| `HF-EXP-07` | Export at exactly `EXPORT-CUTOFF`. | This is the last allowed export and completes if otherwise valid. | AC-06, AC-07 |
| `HF-EXP-08` | Read or export at `EXPORT-CUTOFF + 1` after cancellation. | `host-deny-scope`; previously downloaded copies remain locally verifiable, but no hosted bytes or existence metadata are served. | AC-06, AC-07 |

### 8.6 Expiry, deletion, and restore controls

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-CXL-01` | Make cancellation effective at `SVC-CANCEL` in lane `CXL-A`. | New paid archive, witness, policy-distribution, and review writes stop; authorized export and reads of unexpired retained evidence remain available until `EXPORT-CUTOFF`; local proofs and verification are unaffected. | AC-06 |
| `HF-RET-01` | Read retained `PROOF-A-1` at exactly `RETENTION-EXPIRY` in lane `RET-A`. | Read is allowed for a caller with evidence-read scope. | AC-06 |
| `HF-RET-02` | Read at `RETENTION-EXPIRY + 1`. | `host-retention-expired`; the response distinguishes expired archive from a refused proof and does not claim the proof is invalid. | AC-06 |
| `HF-RET-03` | Run deletion at `DELETE-JOB`. | Expired blobs, review projections, and queued copies are purged under the approved schedule; only permitted deletion records and retry markers remain. | AC-06 |
| `HF-RET-04` | Retry the original archive upload after deletion using the original request ID and bytes. | `host-retention-expired`; expired rows are not resurrected and the original inventory is not restored. A separately authorized new intake is outside this row. | AC-06 |
| `HF-RET-05` | Restore service state from a backup taken before expiry, without reapplying expiry. | Restore validation re-applies expiry before serving; expired data remains unavailable. If the implementation cannot enforce that ordering, restore fails closed. | AC-06 |

### 8.7 Review projection and handoff

| Case | Controlled action | Exact expected outcome | AC |
| --- | --- | --- | --- |
| `HF-REV-01` | Submit `PROOF-A-1` twice, share `REPORT-A-SCOPE`, and create one incomplete witness row. | Queue groups the duplicate exact proof into one accepted item, keeps the refusal report separate with no accepted artifact, and labels the witness row incomplete rather than verified. Filters by run, target, policy digest/epoch, and outcome return exactly the expected rows. | AC-08 |
| `HF-REV-02` | Display the accepted item. | Reviewer sees who delegated what, allowed versus changed paths, policy decision, integration result, durable receipt, exact Git mapping/commit/ref, witness coverage, and first exception/next action when present; no log inspection is required. | AC-08 |
| `HF-REV-03` | `REVIEWER-A1` claims the accepted item at revision `r`, hands it to `REVIEWER-A2` at revision `r+1`, while `REVIEWER-A1` submits a stale update still expecting `r`. | Handoff succeeds once; stale update receives `host-conflict`, reloads, and does not overwrite; audit records actor, subject, revision, operation, and result for both events. | AC-08 |
| `HF-REV-04` | Replace `HEAD-A-1` with `HEAD-A-2` after review. | The old subject is marked superseded; the new head is a fresh review subject and does not inherit reviewed state. Original proof bytes and Git refs are unchanged. | AC-08 |
| `HF-REV-05` | Attempt to download an accepted proof artifact for `REPORT-A-SCOPE`. | No accepted artifact exists; response exposes only the refusal-report export path authorized by scope. The report does not consume a warrant, change verifier status, merge a PR, or move a Git ref. | AC-08 |
| `HF-REV-06` | Compare a reported failure with the independently reproduced local verdict. | UI/projection labels them separately; service cannot upgrade a report to verified proof or downgrade verified proof because review state changed. | AC-08 |

## 9. Pilot data inventory

Until G1, the inventory below is populated only with synthetic fixture data.
The client-side preview and the hosted inventory must enumerate the same
items. If a selected `.ocp` embeds source or other content, that embedded
content is disclosed as part of the item; signed bytes are never redacted in
place.

| Inventory ID | Data class | Synthetic fixture content | Retention/export treatment | Excluded data |
| --- | --- | --- | --- | --- |
| `PI-01` | Team/repository enrollment metadata | Aliases mapped to generated IDs; repository format, hash algorithm, signature profile, authority journal, target, trusted publisher key ID. | Retained while enrollment is active; included in export inventory as scope metadata; deletion leaves only the permitted tombstone/audit metadata. | Invitations or URLs as trust roots; credentials. |
| `PI-02` | Policy releases | Exact canonical bytes for `POL-A-000` through `POL-A-003`, predecessor/digest/signature evidence. | Immutable release bytes retained through the selected evidence term because they are proof dependencies; included in export. | Draft policies not explicitly selected; admin sessions. |
| `PI-03` | Accepted proof bytes | `PROOF-A-1` `.ocp`; synthetic changed path `demo/allowed.txt` with exact content `accepted Ordinality Proof demo change\n`; proof ID and transport digest. | Explicitly selected for fourteen-day fixture retention; included in export; expiry/deletion does not alter local copies. | Unselected working-copy files, full Git packs, unrelated repository scans. |
| `PI-04` | ACW evidence | Signed warrant object referenced by the proof and its public evidence fields. | Included when part of the proof closure. | Device private keys, agent private keys, key directories. |
| `PI-05` | Witness evidence | Exact signed publication note, roster digest/epoch, counted operator evidence, strict head evidence, and chain links for `PROOF-A-1`. | Included as a required proof dependency when policy requires it. | Operator private keys; unrelated witness gossip. |
| `PI-06` | Read-only dependency objects | Canonical objects named by the proof closure, with relative names, types, lengths, and SHA-384 digests in the export inventory. | Explicitly selected only; included in export; over-limit closure rejected before staging. | Objects outside the closure, caches, temp files, transcripts. |
| `PI-07` | Refusal reports | `REPORT-A-SCOPE`: stable code `ERR_ACW_SCOPE`, first uncovered path `demo/out-of-scope.txt`, expected scope `demo/allowed.txt`, provenance, and next action. | Stored outside proof store if explicitly shared; exportable as a labeled report, not as proof bytes. | A success-shaped proof path or fabricated proof for the refusal. |
| `PI-08` | Git mapping observations | Observed branch/ref, commit/tree IDs, mapping record digest, before/after IDs. | Included as proof/publication dependency and review display metadata. | Git author strings treated as authority; mutable branch name alone. |
| `PI-09` | Review events | Claim, follow-up, handoff, reviewed, superseded events with actor alias, subject, revision, and logical service time. | Retained as derived review data subject to the same expiry/deletion schedule; included in audit trace. | Prose comments containing secrets; review state as proof authority. |
| `PI-10` | Service audit metadata | Scoped operation, actor alias, team/repository/target, request ID digest, revision, outcome token, logical service time. | Retained according to approved audit/deletion terms; raw payloads are not stored. | Credentials, private keys, raw proof payloads duplicated into logs. |
| `PI-11` | Deletion and retry markers | Subject digest, expiry/deletion outcome, deletion job time, retry marker needed to prevent resurrection. | Minimum necessary record after deletion. | Deleted blob contents or derived review copies. |
| `PI-12` | Operational diagnostics | Counts, durations, queue state, error codes, bounded digest references. | Used for rehearsal evaluation; not proof evidence. | Agent transcripts, source content outside explicitly selected proof bytes. |

The pilot intake preview must show this inventory before enrollment and again
whenever scope expands. For a real pilot, G1 must approve the actual data
classes, operator independence and custody, retention/deletion windows,
cancellation export window, incident owner, and permitted claims. Any real
tenant path or embedded content not represented by an approved inventory row
is out of scope and must be withheld.

## 10. Run manifest and review evidence

Every implementation of this contract writes a redacted run manifest for
review. The manifest is diagnostic JSON, not canonical proof input. It must
contain:

- `schema`: `pqvcs/hosted-fixture-run/v1`;
- `contract`: `pqvcs/hosted-fixture-contract/v1`;
- alias-to-generated-ID maps for teams, clients, principals, repositories,
  targets, operators, policies, rosters, proofs, reports, and review subjects;
- for each policy and roster: exact byte length, SHA-384 digest, epoch,
  predecessor where applicable, signer/key identifier, and active/historical
  status;
- controlled clock values and every time jump;
- for each case: request ID digest, input digest, outcome token, stable local
  verifier code/exit when applicable, before/after mutation counters, durable
  write counts, object counts, active policy pin, review revision, and audit
  revision;
- export inventory revisions and the compared verifier JSON digest; and
- redaction notes identifying omitted random padding or nonsemantic test
  noise.

The manifest must not contain private keys, bearer tokens, cookies, raw
credentials, unredacted customer data, or success-shaped entries for refused
or incomplete evidence.

## 11. Acceptance mapping

| Acceptance criterion | Required fixture rows |
| --- | --- |
| AC-03 team isolation and scoped access | `HF-ENROLL-01` through `HF-ENROLL-03`, `HF-ACC-01` through `HF-ACC-08` |
| AC-04 signed policy convergence and race safety | `HF-POL-01` through `HF-POL-10` |
| AC-05 witness receipt replay and negative quorum matrix | `HF-WIT-01` through `HF-WIT-10` |
| AC-06 durable retention, cancellation, expiry, controlled clock | `HF-ARC-01` through `HF-ARC-09`, `HF-EXP-06` through `HF-EXP-08`, `HF-CXL-01`, `HF-RET-01` through `HF-RET-05` |
| AC-07 portable export and disconnected verification | `HF-EXP-01` through `HF-EXP-08` |
| AC-08 exception queue, handoff, superseded review | `HF-ARC-09`, `HF-REV-01` through `HF-REV-06` |

AC-02 is intentionally outside this document except as a comparator: the same
local proof path must pass before, during, and after hosted operation without
enrollment. AC-09 is the pilot observation gate and cannot be satisfied by
these synthetic fixtures.
