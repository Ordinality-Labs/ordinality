# M8 requirements: 1.0 wire stability and hosted proof qualification

**Status:** draft acceptance contract for `Ordinality-Labs/ordinality`.
**Scope:** one explicitly enrolled repository and target per operation.
See the [decisions](wire-compatibility.md), [design](design.md) and [task DAG](tasks.md).

M7 demonstrated a local protected journey. M8 must show which bytes another
implementation can rely on, how a deployment crosses the version boundary
without losing history, and what the real service can recover after failure.
An artifact that decodes is not necessarily an authorized publication.

## 1. Entry gate and product boundary

**R1. Separate decisions.** Daniel Whitaker's 2026-12-18 G2 Continue
authorizes the direction, not external use. Keep G1 closed and G3 ineligible.
Require the [external checklist](../m7/external-admission-checklist.md),
independent founder, operations and legal signatures and tenant acknowledgement
on the exact revision before any external admission. Require a separate
named build/cohort authorization as well. Engineering runs remain synthetic,
local-only and disposable. A service flag, test signer or report cannot
grant approval.

**R2. Keep local work independent.** Preserve free standalone and colocated
Git workflows for human and agent, including warrants, policy, proof
creation, inspection and offline verification. No new prompt, host, account,
network dependency, clock or paid entitlement on that path. Outage, opt-out
and cancellation cannot waive protection or invalidate earlier proofs.

**R3. Bound the freeze.** Inventory every supported reader, writer, tag,
version, signature profile, digest domain, limit and refusal location. Pin
the legacy corpus and the new unit separately. Keep old signed bytes,
identities, receipt history, M4 capsule, M5 evidence categories, verdicts
and diagnostic order. No relabeling a historical proof or promoting an
unqualified draft by inclusion in the repository.

## 2. The 1.0 compatibility contract

**R4. Specify reproducible bytes.** Apply M8-Q1 through M8-Q5. Verify
canonical field types, lengths, order, bounds, preimages and self-exclusions
before trusting any derived result. Require production Rust and an
independently implemented reader to agree on the actual encoded bytes,
not just pass totals. Distinguish structural vectors from complete signed,
replayable publications.

**R5. Preserve rotation authority.** Replay from independently trusted
genesis or an authorized checkpoint. Bind predecessor, cut, successor,
policy, scope, quorum and every required head. Reject forks, skipped or
wrapped epochs, mixed histories, retired-key reuse and an untrusted suffix.
An exact old retry may retrieve only its original durable receipt.

**R6. Make upgrade one-way at activation.** Apply M8-Q6 through M8-Q9.
Require an authenticated capability floor and readers first. No negotiation
down to a weaker profile or schema. Fence stale writers durably across
restart and restore. Preserve the ability to read pre-cut evidence; reject
new protected writes rather than silently producing v1.

**R7. Prove the actual change.** Reread the before/after Git ref, tree,
mapping, ordinal result and receipt. Bind the exact signed action, one-use
Agent Change Warrant (ACW) when required, publication, policy, witness note,
lineage and reconciliation in the Proof-Carrying Change (PCC). Rerun the
decision offline. No producer status, adjacent receipt, Git identity or
reviewer statement is authority.

## 3. Production paths under local qualification

**R8. Require real adapters.** Register every non-native real suite against
the production code paths. Require an operator-supplied `ORD_M7_TEST_PROFILE`
with pinned local topology and independent service, database, witness and
backup processes. Validate before connecting. Missing prerequisites,
synthetic substitutes or unproven operator separation block qualification.
Do not provision a replacement or relax the profile.

**R9. Encrypt and authenticate.** Use the production HTTPS/TLS 1.3
listener and authenticated clients, including operator traffic. Bind
identities, request, session and scope, reject replay and fail closed on
invalid identity, version or time. Encrypt and authenticate storage and
custody channels. Do not expose a plaintext alternate path.

**R10. Mediate every operation.** Evaluate grants, terms, approval, clocks,
revocations and scope before payload access and again at each consequential
boundary, including background work. Verify decoded repository and target
before lookup or deduplication. A denied caller learns no existence, length,
digest or quota. Isolate colliding names and all secondary state.

**R11. Acknowledge once.** On live PostgreSQL persist scoped immutable
bytes, idempotency, revision, generation, writer fence, audit and outbox.
Require fresh authoritative reread and independent recovery coverage before
acknowledgement. Resolve uncertain commits without repeating a publication,
signature, warrant use, review or cancellation. Bound every queue and retry.

**R12. Preserve local authority during collaboration.** Two clients
independently verify and activate identical policy pins. A changed pin
requires fresh evaluation and a matching new warrant. Review and policy
distribution never move a ref, sign a user action or authorize a change.
Preserve conflict, handoff, first refusal and replacement history.

## 4. Custody, recovery and exit

**R13. Minimize and separate custody.** Preview all selected bytes and
dependencies. Withhold a disallowed object whole. Never collect private
signing keys, credentials, prompts, transcripts, unselected files or a
repository mirror. Encrypt scoped records and backups under separate
control. Prove denied access across roles, including key recovery.

**R14. Honor time and deletion.** Disclose and enforce the earlier of
retention expiry and the cancellation export cutoff. Stop new work on
cancellation. Honor independently valid exit rights, not revoked grants.
Purge all copies on schedule, including backups, with minimal authorized
suppression evidence. Neither a retry nor restoration can revive access.

**R15. Make replay portable.** Export the exact selected revision,
unaltered PCCs, complete public verification history and evaluation inputs.
With independent pins on a clean, disconnected machine reproduce original
JSON and exit code without writes, a checkout or the host. Downloaded
evidence is not leased; service deletion never rewrites it.

**R16. Restore forward.** Recover a failed deployment in quarantine
against independent safety floors. Reconcile pending work, compare all
acknowledged effects and reapply current prohibitions before service.
Missing coverage, keys, freshness or approvals keep traffic disabled.

## 5. Operations and decision evidence

**R17. Measure the complete path.** Meet the [design targets](design.md#6-operations-and-qualification)
under the pinned workload. Measure phase and total latency, saturation,
timeouts, alerts, missing samples and recovery. Exercise containment, halt,
dual approval, compatible rollback and forward recovery with simulated
recipients. Mandatory audit loss blocks mutation.

**R18. Qualify both systems.** Run native Linux and Windows on one
identified candidate with the same lockfile, fixtures and policy. Include
actual isolation controls, full suites and separate redacted manifests.
Keep dependency, secret, privacy and review gates intact. A previous host
run, a filtered run or emulation cannot substitute.

**R19. Require an explicit freeze.** Apply M8-Q10. Trace every requirement,
finding and changed surface to independent post-fix review and reproducible
evidence. Ask Daniel for a decision on the exact candidate digest; absent
approval it remains a candidate. Record engineering, format, G1, G2 and
G3 outcomes separately.

## 6. Acceptance criteria

IDs are local to M8. Each row is required for an engineering pass. Evidence
means a recorded observation on the candidate, not a planned command.

| ID | Acceptance criterion | Evidence |
| --- | --- | --- |
| AC-01 | R1, R10: external admission defaults closed at dispatch. | Synthetic authorized control and absent, stale, wrong-scope, placeholder, expired, revoked, missing-signer, non-Continue and missing-G3 denials; zero external payload reads or releases. |
| AC-02 | R2, R18: free local use survives disablement, outage and cancellation. | Both native six-step demos within 300 seconds each, four human/agent and standalone/Git controls, unchanged prompts, same-run `ERR_ACW_SCOPE` with no mutation or outbound connection. |
| AC-03 | R8-R10: authenticated encrypted service isolates both teams. | Negotiated TLS 1.3 on actual connections, wrong peer, nonce reuse, changed body, revoked worker and `HF-ACC-02` denied; no leak, staging, inventory or quota delta. |
| AC-04 | R8, R11: one durable effect per authorized subject. | Live two-writer race, fresh third reader, process loss before/after commit and acknowledgement, conflicting and exact retry, capacity and one-over, stale fence and missing audit/custody traces. |
| AC-05 | R12: policy and exception review converge after restart. | Two matching pins, fork and stale ACW refused, dedup, report-only refusal, handoff, losing revision and supersession with no inherited approval or Git change. |
| AC-06 | R5, R8: independent operators sustain epochs 0, 1 and 2. | `HF-WIT-07`, two authorized cuts, exact old receipt, per-head strict and intersection checks, stale clocks, mixed epoch, fork and cut crash; independent custody and process evidence. |
| AC-07 | R4, R7: the protected CLI produces a verifiable publication. | First and subsequent Git rereads; complete exit 0, missing dependency exit 2, well-framed substituted witness exit 1 with `ERR_PCC_WITNESS_MISMATCH`, stale previous and malformed-first cases. |
| AC-08 | R3-R6: the compatibility unit is reproducible and downgrade-safe. | All ten decisions, legacy pins, two readers, raw preimages, exact failure locations, both profiles, all matrix cells, 64/65 paths, checkpoint migration and pre/post-cut restart results. |
| AC-09 | R10, R13-R14: custody and expiry govern every copy. | Preview and role denials, key separation, both cutoff orderings, equality and +1 ms, revoked resume, late job, interrupted purge, backup retirement and no resurrection. |
| AC-10 | R2, R15, R18: offline exit survives shutdown. | Both systems verify self-contained and object-root exports in isolation; identical per-proof JSON/exit, unchanged files, tampered, missing, extra and unsafe inventory cases. |
| AC-11 | R13, R17: service operation is measurable without disclosure. | Real workload denominators, phase and total percentiles, detection and clear timelines, lost telemetry, independent audit checkpoint and zero secret-canary matches across sinks. |
| AC-12 | R11, R16: independent recovery meets the declared objectives. | Timed fresh restore, zero missing acknowledged effects, one pending result, compared floors, corrupt/gapped/stale or inaccessible backup remains quarantined. |
| AC-13 | R6, R17: unsafe rollout stops. | Readers-first shadow, canary and control, abort before and after activation, incident timelines, dual approval, fenced old writer and repeated exit on recovered state. |
| AC-14 | R1, R3, R8, R18-R19: review covers the exact candidate. | All real lanes, both native full checks, security statuses, finding ledger, independent rechecks, hashed freeze packet and separate decision fields; pending authority never becomes a pass. |

## 7. Non-goals

No new cryptography, public witness network, automatic profile conversion,
forge, hosted device signer, cross-repository transaction, production
deployment, tenant migration, pricing, certification, public 1.0 release
or contractual SLA. A local drill cannot establish independence of a
future external operator or confer legal approval.
