# M7 requirements: Production hardening for hosted proof review

**Status:** founder-approved engineering scope; normative M7 acceptance contract.
Not a pilot sign-off, external custody agreement, launch or 1.0 freeze.
**Repository:** `Ordinality-Labs/ordinality`
**Scope:** opt-in operations for one existing repository and target at a time.
See the [design](design.md) and [task DAG](tasks.md).

M6 asked whether a team could take its evidence away. M7 asks whether the
team can still explain exactly what happened after a key rotation, a lost
acknowledgement, a restore and cancellation. The answer must survive the
loss of the service. Hosting pays for operations, never for the right to
verify a change.

## 1. Entry gate and product boundary

**R1. Separate engineering from admission.** The [M6 G1 decision](../m6/g1-pilot-terms.md)
permits the internal/synthetic pilot only. [G2](../m6/g2-pilot-evidence.md)
records a recommendation, not founder approval. M7 engineering uses generated
fixtures in disposable, authorized environments. No customer data, real
operator claim, production rollout or spend follows from this specification.
Record the founder's G2 disposition separately. External use requires a
continue decision, formal external G1, passing engineering gates and explicit
rollout authorization for the named cohort. Missing, revoked, revise or stop
decisions cannot be interpreted as approval.

**R2. Preserve independent local use.** Keep standalone and Git-colocated
human and agent flows, sync, policy evaluation, warrant issuance, proof
creation, inspection, storage and disconnected verification free and open.
No account, host, new approval prompt, payment, network library at runtime
or service credential is necessary for local work. Disabling transfer or
cancelling cannot weaken policy. Missing required live evidence blocks the
protected action, not historical verification or unrelated local work.

**R3. Preserve authority and history.** Keep signed actions, delegation,
one-use Agent Change Warrants (ACWs), eight Proof-Carrying Change (PCC)
evidence categories, refusal precedence and M4 kind-2 twelve-section capsule.
A host, transport, reviewer, Git identity, telemetry stream or restored index
cannot authorize publication, issue a device warrant, move a Git ref, write a
local log or supply a new root. No migration may re-sign, renumber, replace
or silently reinterpret old proofs, notes, receipts, policies or genesis.

## 2. Real hosted operations and isolation

**R4. Require a real service boundary.** Ship a separately runnable service,
an explicit network client, remote witness exchange and a durable network
storage implementation. Exercise actual authenticated encrypted connections,
independent processes, restart and concurrent writers against the selected
backend. In-memory reducers, local files, mock transports and success flags
are useful controls, not production-adapter evidence. Refuse unqualified
configurations instead of falling back to simulation.

**R5. Bind access to content.** Preview and pin team, repository identity
(ID, format, hash and signature profile), authority journal, target log/ref,
publisher, roster, endpoint identity, grants, classes and terms. Expanding
disclosure requires renewed consent. Authenticate and authorize every
request, retry, queued job, page, restore and download. Compare decoded
evidence to the authorized scope before persistence or deduplication. Deny
foreign or revoked access uniformly without revealing existence, length,
digest or quota. Isolate storage, caches, cursors, audit and backups too.

**R6. Make durability observable.** Bound frames, total bytes, fanout, time,
concurrency, queues and retries before work. Use immutable subjects, scoped
idempotency, generation and writer fences. Acknowledge only durable, reread
state. Exact retries recover one result; different bytes conflict. A lost
response with uncertain commit is indeterminate until reconciled. No second
publication, archive item, warrant use, cancellation or review transition.
Limit or adapter failure never changes an existing local verdict.

**R7. Keep distribution and review downstream.** Two clients verify the same
signed release chain locally, preview deltas and atomically activate the same
pin. Recheck under lock before acceptance; changed policy requires reevaluation
and a matching new agent warrant. Separate sync health from the active pin.
Persist distinct proof, service and review states. Preserve exception filters,
first failed binding, remedy, provenance, actor, handoff, revision conflict and
supersession. A reported refusal has no accepted artifact; a replacement
head inherits no approval.

## 3. Witness continuity and portable proof

**R8. Authorize a non-zero epoch, not just an integer.** Preserve epoch-zero
genesis and legacy admission. Pin every successor to the preceding authorized
roster, repository authority, policy, publication log, origin and cut. Advance
by exactly one with checked arithmetic. Policy epochs may advance without
roster change. A return to prior rules or keys needs fresh authorization and
a higher applicable epoch. Reject gaps, forks, resets, rollback, substituted
keys, mixed epochs and unsupported capabilities before new publication.

**R9. Keep protection continuous.** Bind a publication to exactly one active
roster at its cut. Verify every component of each counted operator on the
same note and the required strict quorum separately on every affected native
head. Require the M4 quorum, successive and live intersections, independent
obligation, complete-pair and intake-check clocks across rotation and restart.
Never count another key, replica or retry as another operator. Unknown time,
lag, insufficient overlap or equivocation cannot create readiness. An exact
old request can recover its original durable receipt, not mint a new one.

**R10. Close both G2 binding gaps.** For a real protected colocated change
bind the reread pre/post Git observations, tree, mapping, ordinal result,
policy, ACW where applicable, signed note, roster lineage, strict evidence
and reconciliation inputs into the verified publication. Cover first and
subsequent changes. Neither an adjacent receipt nor a zero placeholder proves
the claim. Show actual witness status. A stale previous state must still fail;
missing required evidence is incomplete and contradictory evidence is refused.

**R11. Supply a freeze candidate, not a freeze.** Specify canonical version
dispatch, signing and digest inputs, limits, cutover, downgrade refusal,
historical key retention, crash recovery and mixed-reader behavior. Produce
independently decoded positive and negative vectors including unchanged M4/M5
and M6 inputs. Give M8 a compatibility matrix, byte corpus, implementation
revisions and explicit unresolved decisions. M7 cannot label the format 1.0.

## 4. External custody, retention and exit

**R12. Enforce formal G1.** Require a versioned, signed, tenant-specific
decision by founder, operations and legal covering every item in the
[external admission checklist](../m6/g1-pilot-terms.md#9-external-admission-checklist).
Bind tenant acceptance, data location and classes, exclusions, access and
backup custodians, actual operator independence, key lifecycle, service and
abuse limits, retention, deletion, export rights, incident owner, contact,
escalation, claims, legal review and success/revise/stop criteria. Validate
evidence, effective interval, revision and revocation at runtime. No empty
fields, implicit defaults, internal terms or administrative override.

**R13. Minimize custody.** Select and preview the entire dependency closure,
including paths and embedded source. Withhold a disallowed item whole; never
redact a signed record. No private keys, credentials, prompts, transcripts,
unselected working files or repository mirror in the service, logs, backups
or exports. Encrypt retained data and backups under separately controlled,
scope-bound keys. Test revocation and access separation. A reviewer or
storage administrator is not a witness, exporter or signer by implication.

**R14. Make time limits enforceable.** Pin disclosed terms per intake and
use checked, trusted service time only for service decisions. Cancellation
stops new paid work immediately. Preserve authorized export without renewal
through the inclusive disclosed cutoff for each unexpired item. Disclose
any earlier retention expiry before intake. Deny the first late byte even
for queued, resumed or cached work. Purge originals, derivatives, staging,
replicas and backup copies by their approved deadlines. Persist minimal
deletion evidence and prevent resurrection on retry or restore. Never
confuse expiry with proof refusal.

**R15. Prove exit.** Freeze the exact requested inventory revision. Export
original `.ocp` bytes, canonical dependencies, historical trust evidence and
explicit evaluation inputs, not URLs. A fresh disconnected verifier with
the same independent pins must reproduce the original full JSON and exit
code without writes, producer, service, private keys or checkout. Previously
downloaded copies have no service expiry. Detect omissions, extra or unsafe
names, altered bytes, and substitutions even under a rebuilt inventory.

## 5. Operations, rollout and validation

**R16. Observe without disclosing.** Define bounded metrics, redacted traces,
append-only scoped audit, readiness, service indicators, measurement windows,
targets and alerts. Distinguish local, transport, storage, witness and total
latency. Test both detection and recovery. Missing samples are unknown, not
healthy. No authorization or proof decision may rely on an observability sink.

**R17. Recover without rollback.** Define and measure recovery point and
recovery time against a declared workload. Restore encrypted consistent
backups into quarantine; reconcile independent high-water marks, fences,
pins, grants, revocations, cancellation, deletion and in-flight work before
serving. Missing keys, gaps, divergent roots, expired terms or uncertain
freshness cannot make restored data live. Never lose an acknowledged change
silently or reactivate a retired signer.

**R18. Rehearse incident response and rollout.** Assign severity, accountable
roles, escalation and notification clocks, containment, evidence handling,
recovery authority and post-incident review. Drill outages, suspected
misdelivery, key compromise, conflicting witnesses and failed restore.
Exercise canary, halt, compatible rollback, forward recovery after rotation,
tenant cancellation and service exit on synthetic data before any named
external cohort. No automatic promotion or destructive rollback.

**R19. Close the M6 follow-ups on both platforms.** Resolve the foreign-proof
intake case, Windows `proposal.paths` refusal and Windows journey isolation.
Run the actual [M5 demo](../m5/demo-contract.md) and M6 journey, not a
self-test or environment-only substitute. Close skipped independent reviews
and audit the final integrated implementation, including the real adapter
paths and reachable witness-mismatch diagnostic. Record each finding, fix,
retest and independent disposition against the exact candidate.

## 6. Acceptance criteria

| ID | Acceptance criterion | Evidence |
| --- | --- | --- |
| AC-01 | R1, R12: default-deny external admission is independent of engineering status. | Decision matrix including pending G2, synthetic G1, absent signer, wrong tenant, expired, revoked, fully authorized synthetic control and stop. No external payload admitted by tests. |
| AC-02 | R2-R3, R19: free baseline survives outage, disablement and cancellation. | Linux and Windows implementation runs within 300 seconds; four standalone/colocated human/agent cases, same-run `ERR_ACW_SCOPE` with zero mutations, unchanged prompts and copied-proof JSON. |
| AC-03 | R4-R5: authenticated remote service isolates two teams, even with colliding labels. | Real connections, denied wrong identity, replay, revoked job and `HF-ACC-02`; no stage, inventory, quota change or payload disclosure. |
| AC-04 | R4, R6: durable outcomes survive contention, crash and capacity limits. | Two writers and fresh reader, before/after commit faults, lost response, exact/conflicting retry, at-limit and one-over traces, one durable effect. |
| AC-05 | R7: policy convergence and review survive restart. | Two pins, stale ACW refusal, duplicate groups, report-only refusal, handoff, losing revision and replacement head; unchanged Git and proof bytes. |
| AC-06 | R8-R9: real epoch 0 -> 1 -> 2 publication with no reset. | Signed transitions, `HF-WIT-07`, exact earlier receipt, strict head and intersection matrix, restart at cut, stale-writer and mixed-epoch denials. |
| AC-07 | R3, R10: protected CLI proofs bind the actual Git publication and witness evidence. | First and next mapping rereads, positive offline quorum, missing evidence exit 2, rebound well-framed mismatch exit 1 with `ERR_PCC_WITNESS_MISMATCH`, stale previous refusal. |
| AC-08 | R8, R11: compatibility evidence is sufficient for M8 review. | Independent reader agreement on bytes, digests, offsets and outcomes; historical golden replays; legacy refusal of unsupported records; bounded chain and downgrade tests. |
| AC-09 | R12-R14: terms govern every retained copy and access path. | Class preview, custody/access records, controlled expiry and cancellation boundaries, interrupted purge, backup retirement evidence and no resurrection. |
| AC-10 | R2, R15, R19: exit works after cancellation and service shutdown. | Both platforms, read-only isolated second process, self-contained and object-root cases, original JSON/exit comparison, denied late download and negative inventory corpus. |
| AC-11 | R16: service health and data handling are measurable. | Dashboard inputs and denominators, workload manifest, injected alerts and clear events, telemetry-loss behavior and secret-canary scan across every sink. |
| AC-12 | R17: a new deployment recovers trustworthy state within its stated objectives. | Timed restore, acknowledged-set comparison, independent fence and deletion replay, stale/corrupt backup quarantines and one recovered pending operation. |
| AC-13 | R18: incident and rollout drills enforce stop conditions. | Timestamped detection, containment, escalation, recovery, canary abort, rollback or forward-only recovery, exit and owner review. |
| AC-14 | R1, R11, R19: no unreviewed implementation or implied launch. | Deferred-item ledger, complete independent post-fix coverage, two native full checks, candidate manifest and separate engineering, external-admission and M8 dispositions. |

## 7. Non-goals

No forge, agent runtime, hosted signing of user changes, new cryptographic
primitive, public witness network, cross-repository transaction, mandatory
online mode, pricing decision, compliance certification, contractual service
level or automatic tenant migration. M8 owns the 1.0 freeze. A successful
synthetic drill neither supplies a customer's consent nor proves independent
production custody.
