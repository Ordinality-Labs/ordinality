# M8 design: 1.0 wire stability and hosted proof qualification

**Status:** proposed implementation design for the [requirements](requirements.md).
Use the [wire contract](wire-compatibility.md) for canonical bytes and
the [task DAG](tasks.md) for evidence ownership. Production paths below
are targets to qualify locally, not services known to be ready.

Consider a publisher losing the last epoch-zero acknowledgement. A witness
rotates, the team upgrades, then a restore brings back an old writer. The
retry must find the original receipt, the writer must fail at storage, and
both the old and new changes must still verify after cancellation. This
scenario ties the format, service and recovery checks to one observable
result.

## 1. Architecture and ownership

```text
independent pins + local keys + Git
             |
             v
 ord (local authority) ---- explicit hosted client ---- TLS 1.3
             |                                           |
             |                                  admission + dispatcher
             |                                    |        |        |
             |                              operators   workers   PostgreSQL
             |                                    |        |        |
             |                                    +--- receipts   journal
             |                                                      |
             |                              independent custody + safety floors
             |                                                      |
             v                                                      v
 offline verifier <---- original PCC + selected closure        quarantine
```

| Owner | Boundary and responsibility |
| --- | --- |
| `pqvcs-kernel`, `pqvcs-sign`, `pqvcs-keystore` | Existing canonical bytes, enabled profiles and local signing. No service driver, account or network on the trust path. |
| `pqvcs-wire`, `pqvcs-wire-proofs`, `pqvcs-server-proofs`, `pqvcs-server-ops` | Bounded pure codecs, `change_proof`, `protected_proof`, `roster_transition`, quorum, reconciliation, scope, terms and incident decisions. Accept typed verified inputs; no ambient time or I/O. |
| `pqvcs-cli` | Preview, ACW, Git rereads, explicit opt-in `hosted-client`, proof composition and read-only verification. Default and no-default builds stay independently usable within their enabled profiles. |
| `pqvcs-hosted-net` | Authenticated bounded transport for client, service and operator. No grant, proof verdict or fallback trust. |
| `pqvcs-hosted-service` | Production listener, admission, orchestration, scoped workers and operations. Keep development harnesses out of the qualified entry point. |
| `pqvcs-hosted-store` | Encrypted live PostgreSQL adapter, immutable content, compare-and-swap (CAS), journal, backup and isolated recovery ports. No policy override. |
| Qualification harness and independent reader | Observe real processes and authoritative state; test-only simulators supply deterministic controls, never a real result. Diagnostic JSON is not signed input. |

Treat the host, Git labels, networks, queues, archive and restored indexes
as untrusted sources of claims. A compromised projection must not supply
new authority. Bind team, repository ID/format/hash/profile, journal, log,
target, origin, publisher, roster, terms and endpoint to the local preview.
Reconfirm expansion, not routine local use. Disablement stops sync before
resolution, including queued retries. No hosted callback may access a
working tree, issue an ACW, sign a user action or mutate a Git ref.

## 2. Transport, admission and durable state

### 2.1 Encrypted reference path

Replace the development path for qualification; preserve the
[M7 route, framing and grant contract](../m7/design.md#21-explicit-capabilities-and-network-boundary).
Use mutually authenticated HTTPS with TLS 1.3, distinct pinned service,
client and operator identities, verified name, trust chain, validity,
revocation and rotation overlap. Refuse missing pins, uncertain time,
wrong peer, expired or revoked identity, older TLS, early data, compression,
redirects and cleartext. Do not send application bytes on failure. Require
authenticated encryption and pinned peers for database, telemetry and
custody traffic too. Capture negotiated protocol, role, pin match and
failure phase from both endpoints without secrets or payload capture.

1. Accept only canonical allowlisted `POST /m7/<operation>` routes. Bound
   headers before reading content. Issue a short-lived session-bound
   challenge with no data or grant. Verify the M4 `http-request/v1` signed
   method, route, body ID, context, challenge, nonce and expiry. Persist
   one-use redemption atomically through expiry across replicas. Each
   retry signs a fresh challenge over the same logical request.
2. Authenticate the principal and small scope declarations before payload
   access. The production path must invoke `hosted_terms`, not simply
   report a reducer test. Verify the exact signed terms revision, scope,
   effective interval, independent human approvals, tenant acceptance,
   revocation state, G2 Continue and build-specific G3. External intake
   stays disabled. A synthetic control uses a separate fixture trust
   domain, never production credentials or a switch that bypasses checks.
3. Check grant and budget, then accept authenticated indexed frames of at
   most 1 MiB. Check total length, ordering, digest and complete canonical
   body against the signed ID before dispatch. Reject duplicate, ambiguous,
   oversize, incomplete or trailing data. Bind page and resume handles to
   principal, scope, snapshot, offset, terms and expiry. Recheck at dispatch,
   commit, retry, worker dequeue and before each released page or chunk.
4. Before subject lookup, deduplication, staging or charge, compare decoded
   Repository 2/3/4, Header 4/5/6 and Publication 2 with the authorized pin.
   Derive team from enrollment, not a fictitious legacy field. Return
   uniform `host-deny-scope` for foreign access, including `CLIENT-B1`
   presenting `PROOF-A-1-COPY` to beta. No length, digest, existence,
   cursor, quota or audit payload disclosure.

Use the [service fixture limits](../m7/service-fixture-contract.md#4-capacity-edges-and-finite-budgets):
5 s connection, 15 s idle, 30 s operation and at most two retries at
100/200 ms within the deadline. Check smaller terms and caller limits
first. Bound tenant queues and memory before allocation; one saturated
tenant must not block the other.

### 2.2 Transaction and acknowledgement

Exercise the [storage ports](../m7/design.md#22-adapter-contracts) against
a real, separate local PostgreSQL process. Partition all keys, indexes,
jobs, cursors, caches, staging and backup namespaces by the complete scope
and record type. Persist schema and writer floors outside rebuildable views.
Live writes use one fenced generation per target.

| State | Required transition | Loss or contention |
| --- | --- | --- |
| Authorized | Resolve `(scope, operation, requestID)` under current rights; bind actor, subject, canonical logical bytes and digest, excluding transport nonce. | Same bytes recover the existing outcome before new-write quota checks; different bytes conflict. A new ID cannot duplicate a subject. |
| Pending | Check revision, fence and quota in storage. Reserve unique subject and bounded intent before fanout. | A competing writer loses CAS. A stale worker cannot complete or delete the winner's state. |
| Staged | Commit encrypted immutable chunks, sync, reread independently and publish no-replace. Compare existing bytes exactly. | Staging is never downloadable. Reconcile orphaned work with the same intent, not a second signing operation. |
| Committed | Recheck current rights, clocks, generation and fence. Atomically persist effect, result, revision, quota, audit, journal and outbox. | Roll back the transaction on mandatory audit failure. After uncertain dispatch use `host-indeterminate`, not absence or success. |
| Covered | Reread through a fresh authoritative connection. Require independently durable ordered journal, required bytes and safety-floor coverage for that sequence. | Missing coverage withholds acknowledgement and successful retry responses; reconcile the same committed effect after recovery. |
| Acknowledged | Return `host-accepted`; identical authorized retries return `host-inert-retry` and the original result. | Lost response never advances a second ref, warrant, witness, cancellation, archive or review revision. |

Use `host-conflict` for changed intent, `host-unavailable` for known
pre-dispatch failure and `host-incomplete` for missing required inputs.
Never turn transport status into a PCC verdict. At each boundary interrupt
the worker, restart, race two writers and compare one fresh reader's exact
bytes, counters, journal and outbox with the independent acknowledged set.

## 3. Policy and witness continuity

Two clients verify the signed policy chain, preview the delta and atomically
activate the same reread pin. A CAS loser reevaluates under the winner.
Keep sync health separate from the active policy. Reject rollback, fork,
wrong signer, stale previous state and stale warrant. Distribution cannot
authorize a rotation. Review operates on verified proof identity and
revision; preserve actor, first failure, remedy, grouping and handoff.
Check claim 0 to 1, handoff 1 to 2, stale 1 conflict and review 2 to 3.
A reported refusal creates no accepted artifact. A replacement starts fresh.

1. Pin `POL-A-001` and epoch-zero `ROSTER-A-000`. Use four independent
   operator processes with distinct key custody, `n=4`, `q=3`, `f=1`.
   Run `HF-WIT-07`: replace one `WIT-A-04` note key at epoch 1, then
   authorize another replacement at epoch 2. Exercise both lost response
   and restart at each cut. Separate fixed corpus replay from per-run keys.
2. Drain pending publications, verify the old receipt and checkpoint, then
   validate the [transition and release](wire-compatibility.md#3-canonical-preimages-and-dispatch)
   against the prior authority including delegation, revocation and
   threshold. Enforce sorted unique operators and key components, publisher
   separation, `1 <= q <= n`, `f < q` and `2q > n + f`. Reject reassignment
   or retired keys. Commit policy, roster, cut and writer floor by CAS.
3. Initialize `witnessstate/v2` from the sealed predecessor, not zero.
   Maintain one monotonic log floor across epoch namespaces. Require
   complete components on one exact note per counted operator and strict
   quorum per required native head. Successive sets, including across a
   cut, and newest versus live sets each intersect in at least `f + 1`
   distinct IDs. Never pool heads, epochs, keys, retries or replicas.
4. Persist original observations, links, native positions, strict items
   and reconciliation floors with the result. Keep obligation, complete-pair
   and live-check clocks independent. Carry obligations and conflicts, not
   freshness. Require fresh checks after activation or recovery. Unknown
   time, same-size divergent root, gap or ambiguous cut stops advancement.
   Recover original old receipts read-only under their own pins.

## 4. Publication and portable verification

Keep local signers and ACW checks ahead of publication. Bind the exact
authorized actor, proposal, paths, action, policy and operation ID. Compare
unborn or existing previous Git state and mapping under lock. Reread the
actual published ref, commit, tree, ordinal head, mapping and receipt.
A race refuses; if completion is uncertain reconcile by operation ID.
Do not manufacture success from empty placeholders or a receipt for an
adjacent change. Never fabricate Git fields for standalone claims.

Compose a protected PCC only from verified publication facts. Replay
descriptor dependencies from independent pins through the historical cut,
rerun policy, quorum and reconciliation, then compare Result. Use the same
composition for CLI, archive and review. Preserve [M5 first-failure order](../m5/verifier-contract.md#5-first-failure-ordering):
structural failure precedes binding errors. A missing referenced object
is incomplete (2, exact ID); supplied malformed or contradictory bytes
are refused (1). Substitute another valid publication's witness bytes with
consistent outer framing to reach `ERR_PCC_WITNESS_MISMATCH`. Preserve
accepted 0, usage 64 and unreadable input 74. No network repair.

Freeze the requested inventory revision and compare the entire selected
set, not just a supplied manifest. Export original PCCs, sorted relative
names, lengths, typed IDs, SHA-384, exact dependencies and evaluation
inputs. Reject omitted, additional, absolute, traversing, link-following,
duplicate or case-colliding names. With the service stopped replay on a
clean isolated second machine with independent pins. Check exact stdout,
exit and before/after file snapshots for each proof and evaluation time.
Historical verification says nothing about present service readiness.

## 5. Custody and disaster recovery

Separate signer, operator, backup custodian, database administrator,
exporter and restore approver capabilities. Scope encryption and wrapping
keys separately, record versions, rewrap under controlled rotation and
exercise wrong-scope denial. Require evidence of distinct administration,
access and failure domains, not just process IDs. Reject profiles where
the claimed independence cannot be established within the local boundary.

Use checked service time `[lo,hi]`, never wall time for proof decisions:

```text
expiry = intake + pinned retention
last export = min(expiry, first cancellation + pinned export window)
              or expiry if not cancelled
purge due = expiry + pinned deletion lag
```

The synthetic terms are 14 days, 7 days and 1 hour respectively. Pin rights
before intake. Cancellation is idempotent and stops new paid work; an
independent surviving exit grant is limited to its original scope. Require
the entire interval authorized and `hi <= last export` before each byte
release. Deny late cancellation access as `host-deny-scope`; otherwise
expired authorized items are `host-retention-expired`. Require `lo > expiry`
for expiry deletion. Straddling, missing, regressing or overflowing time
blocks the affected operation and alerts. Exercise equality and +1 ms for
both cutoff orderings, queued work, resumed download and revoked grants.

Fence reads and jobs even if purge fails. Track staging, projections,
indexes, logs subject to deletion, exports, caches, replicas, originals
and backup retirement separately. Verify any allowed key erasure covers
backed-up keys. Keep minimal scoped suppression markers only as authorized;
reject terms if suppression cannot outlast replayable requests and copies.

Seal daily consistent snapshots of encrypted content, state, policy,
transitions, grants, intents, outcomes, jobs, inventories, audit and journal
head. Bind schema, scope, key versions, counts, digests and sequence.
Continuously cover committed journal and bytes in independent custody.
On declared loss:

1. Isolate a new generation. Verify keys, manifest, continuity and current
   independent policy, roster, publication, writer, denial and audit floors.
2. Replay in order. Reapply revocations, terms, cancellation, expiry and
   tombstones before lookup. Rebuild indexes and reconcile pending intents.
3. Compare all acknowledged subjects, test a stale writer, reverify exports
   offline and require a fresh live witness check before protected writes.
4. Require independent security and recovery approvals for a manual switch
   in the disposable drill. Missing key, gap, stale floor, wrong scope or
   corruption leaves traffic disabled. Never restore an earlier write floor.

## 6. Operations and qualification

Use [M7 workload and hardware](../m7/service-fixture-contract.md#5-workload-and-backend-identity),
[operation mix](../m7/rollout-qualification.md), [telemetry](../m7/operations-telemetry.md)
and [incident rules](../m7/incident-response-runbook.md). These are
qualification targets, not observations or customer service commitments.

| Gate | Observable threshold and response |
| --- | --- |
| Workload | Two synthetic teams with two clients each; 30 minutes, at least 1,000 eligible operations across all nine families. At least 99% within deadline. Count unexpected denials and timeouts as failures; separate the 36 planned negatives and fault windows. |
| Accounting | Record hardware, clocks, versions, counts, exclusions and p50/p95/p99 for local work, transport, storage, witness and total elapsed time. Do not substitute a sum of phase percentiles for end-to-end measurements. |
| Health | Sample every 15 s. Warn at 80% capacity. Alert immediately on integrity, disclosure, fork, late purge or floor violation. After two missed samples, two failed readiness probes or two consecutive minutes above 1% unexpected failure, alert by next sample. Empty is unknown. |
| Containment | Halt promotion on missing evidence, alert or missed target. Fence unsafe reads/writes on SEV1, preserve safe exit on SEV2, record owner and deadline on SEV3. Drill acknowledgement within 5/15 minutes for SEV1/2; simulated recipients only. |
| Recovery | RPO zero missing acknowledged effects. RTO at most 60 minutes from declared loss to independently verified readiness at the pinned load. Record elapsed time and sequence gap. Two healthy windows to clear; integrity needs owner review. |
| Canary | Follow the [cutover matrix](wire-compatibility.md#6-readerwriter-and-cutover-matrix), then hold one synthetic target against a control through a full workload window. Abort on either side of activation and repeat exit after recovery. No automatic promotion. |

Use fixed metric labels, opaque bounded correlation and an independently
checkpointed scoped audit chain. Record actor alias, operation, subject
and request digests, result, revision, time and prior digest. Exclude raw
content, credentials, paths, personal identifiers and free-form exceptions.
Scan synthetic canaries across output, logs, crash reports, traces, alerts,
backup metadata and review packets. Missing mandatory audit blocks mutation;
optional telemetry loss alerts without changing proof validity.

## 7. Evidence boundary

Keep the [M7 manifest](../m7/qualification-case-manifest.json) immutable.
Several declared real suites lack registered cases, and non-native real
dispatch currently stops after profile validation. Add a versioned M8
overlay and runner paths, not edits that turn old evidence green. Require
an exact case/assertion set per lane and reject duplicate IDs, wrong owner,
zero selection, stale binary, mock endpoint, unobserved action, missing
reread and any secret. Preserve the original M7 suite IDs and modes.

Validate the [operator profile](../m7/service-fixture-contract.md#7-operator-test-profile-validation)
before any connection: exact disposable environment, non-production,
no external route, authorization reference, scoped credential references
only, pinned endpoints and allowed runner paths. Further restrict to the
explicitly authorized local lab, including resolved addresses and actual
peers. A private address alone proves nothing. A profile is not permission
for destructive work. No profile is required for the native isolation lane.

For each real case correlate harness request, independently observed process
and connection, database or custody sequence, state before/after and actual
effect count. Bind clean source, lockfile, toolchain, binary, configuration,
fixture and case digests, OS, backend, exact command, timings, selected IDs,
assertions, exits, redaction and reviewer to an immutable run ID. Distinguish
`PASS`, `FAIL`, `BLOCKED-EXTERNAL` and `PENDING-FOUNDER`. Contract results
cannot replace real runs. Store redacted final revision and evidence hashes
outside the commit they describe; an evidence index never signs itself.
