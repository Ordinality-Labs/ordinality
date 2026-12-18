# M7 design: Production hardening for hosted proof review

**Status:** normative implementation design for [M7](requirements.md).
New crate, trait, record and test names below are deliverables, not claims
about shipped code. The [task DAG](tasks.md) separates engineering evidence
from external authority. No cloud provider or commercial terms are selected.

Consider a team whose last epoch-zero response was lost. One witness changes
a key. The next change is published, the service is restored, then the team
leaves. Retrying the first request must return the first receipt, not three
signatures gathered today. The second proof must explain why a different
key counted. Neither explanation can depend on the restored service.

## 1. Architecture and ownership

```text
Local trust pins + Git -> ord: prepare, authorize, publish, reread, prove
                             | explicit transfer only        |
                             v                               v
                     hosted client -> authenticated service -> remote store
                                         |         |              |
                              witness operators   jobs     encrypted backup
                                         |         |              |
                                original evidence  +-- audit   quarantine
                                         v
Free verifier <- original PCC and closure <- scoped export <- archive/review
```

The service supplies evidence at the existing protection checks. Archiving
and review occur after the local decision. No service callback into a working
tree, device key directory, ACW issuer, Git ref or operation log is allowed.

| Owner | Responsibility | Never delegated |
| --- | --- | --- |
| `pqvcs-kernel`, `pqvcs-sign`, `pqvcs-keystore` | Canonical signed records, existing profiles, signature checks and local custody. | No hosted transport, database driver, service clock or account check. |
| `pqvcs-server-core` | `hosted_enrollment`, `hosted_scope`, `hosted_policy`, `hosted_witness`, `hosted_archive`, `hosted_review`, `witness_quorum`, `witness_intake_reconciliation`, `change_proof`, `proof_composition` and new `roster_transition` and `hosted_terms` reducers. Typed facts, bounded codecs, decisions and storage ports. | No network, runtime, ambient clock, service JSON, key lookup or implicit dependency fetch. |
| `pqvcs-evidence-gate-adapter` | Strict versioned import/diagnostic parsing, duplicate/unknown-field rejection and conversion to typed inputs. | JSON is not a signed preimage or verifier authority. |
| `pqvcs-hosted-store` (new) | Network database implementation of storage, transactions, journal, encrypted chunks, backup and restore. | No signer, policy interpreter or fallback to local files. |
| `pqvcs-hosted-net` (new) | Bounded transport, authenticated client and server codecs, principal and operator connections. | No trust on first use or hosted credentials in proof bytes. |
| `pqvcs-hosted-service` (new) | Binary, scoped dispatch, transaction orchestration, workers, lifecycle, health and telemetry. | No mutation bypassing the core checks or administrative proof override. |
| `pqvcs-cli` | `commands/hosted.rs` keeps local preview, enrollment, import and sync controls; explicit remote commands use an optional client feature. `agent.rs`, `git.rs`, `proof_create.rs`, `proof_verify.rs` own local actions and display. | No host required by default, no network path from verification, no simulated positive receipt. |
| `pqvcs-server-sim`, `pqvcs-server-qualification` | Deterministic fault schedules and reusable contract oracles; service integration tests drive real processes. | No simulator linked as a production implementation. |

Keep dependencies directed inward. Pin and qualify new dependencies, lockfile,
features, crypto provider, licenses and build firewall. Build and replay with
the hosted client omitted. The default verifier must understand portable
rotations without either network or store crate.

## 2. Scope, transport and durable publication

### 2.1 Explicit capabilities and network boundary

Extend the local preview digest with service identity, transfer choices,
external terms digest/revision and supported proof/roster profiles. Reconfirm
only expanded scope or changed terms/trust. Keep existing `ord hosted`
local commands offline. Add explicit `policy-sync`, `witness-submit`,
`witness-status`, `archive`, `review`, `export` and `cancel` operations
behind the non-default `hosted-client` feature. The client submits only
explicitly selected bytes. The `pqvcs-hosted-service` binary refuses to
start in real mode with simulator endpoints or synthetic trust roots;
qualification runs its production adapters under a distinct test profile
with no external route or production credentials.
Use local signing and an independently pinned endpoint. Neither a URL nor
an invitation authorizes bootstrap. Disable-sync blocks outbound work before
resolution or connection, including background retries.

The reference transport is HTTPS with TLS 1.3, authenticated peers, separate
service, client and operator identities, pinned trust configuration, expiry
and revocation checks, no early data, redirects or cleartext fallback.
Use canonical POST routes `/m7/<operation>` (fixed allowlist, including
status and download), no query or alternate spellings. For authenticated
operations use M4 [`http-request/v1`](../m4/approved-wire-table.md) with
its permitted API signer, exact method, route, body ID, CTX, session-bound
one-use challenge, nonce and expiry. The challenge endpoint issues no data
or grants. Atomically consume challenge and nonce before dispatch; retain
redemption through expiry. A retry signs a fresh challenge around the same
application bytes and request ID. Authentication is not log authority.

Frame bodies as `tag(hostedrequest/v1) || B(scope) || B(operation) ||
B(requestID) || U(expectedRevision) || B(payload)`, where scope uses the
canonical enrollment fields in `HostedScope` order, operation matches the
route, and zero revision denotes creation or an unversioned read. Return
`tag(hostedresponse/v1) || B(requestID) || B(outcome) || B(result)`.
Use the M4 primitives in section 3. Results are bounded operation-specific
records, never executable paths. Bind page/resume handles to principal,
scope, snapshot, offset, terms revision and expiry; check again per chunk.
Reject ambiguous lengths, duplicate fields, unknown versions, trailing bytes
and excess decoded size before allocation. Disable compression for this
profile. Cap transport frames at 1 MiB; chunk larger canonical payloads with
index, total length and whole-object SHA-384. Authenticate each frame and
verify the complete request before publishing. No public blob URL.

| Operation | Minimum grant and checks | Durable subject |
| --- | --- | --- |
| Enroll, amend, revoke, cancel | Scoped administrator plus approved local preview, G1 and expected settings revision; bootstrap grants from trusted configuration only. | Enrollment, grants, terms, revocation and cancellation revisions. |
| Publish / fetch policy | Publisher / enrolled reader; verify signed release separately from access. | Immutable release and compared active pointer. |
| Witness submit / poll | Submitter / scoped reader; verify publisher, operator keys and exact publication. | Pending request, operator observations, completed receipt. |
| Archive / export / download | Evidence writer / exporter; class selection, item lifetime, snapshot and grant. | Verified inventory and fixed export selection. |
| Review / audit | Reviewer / scoped auditor; expected revision and viewer disclosure. | Attributed event or bounded filtered read. |
| Purge / restore | Dedicated job identity, approved lifecycle or recovery authorization, fresh fence. | Deletion marker or quarantined recovery generation. |

Derive permitted scope from authenticated identity. Compare team and full
`HostedScope` before lookup. For proof ingestion compare decoded Repository
fields 2/3/4 (repository, authority journal, target log), Header 4/5/6
(format, hash, profile) and Publication 2 (target) to the pin and input.
Do not invent a team field in legacy PCCs. Bind team through enrollment and
team-bound releases. Share the `hosted_review::validate_proof_scope` checks
with `hosted_archive::prepare_proof_set`; validate before any success-shaped
retry, subject lookup, reservation or stage. `CLIENT-B1` submitting
`PROOF-A-1-COPY` to beta returns `HostOutcome::DenyScope`, not a parse
oracle. No audit payload, object metadata, tenant mutation or quota charge.

### 2.2 Adapter contracts

The reference store is a separately operated PostgreSQL service reached over
authenticated encrypted connections, with immutable content chunks and
transactional metadata in the same database. Backups go to a separate
encrypted custody domain. Qualify one actual configuration; a driver mock,
local directory, embedded database or process-local map does not qualify.

| Port | Required behavior |
| --- | --- |
| `StorageFs` + `FloorStorageFs` | Scoped relative paths only. Bounded `read_at`, `stat`, `list_prefix`, `create_exclusive`, `publish`, `sync_dir`, `object_metadata`. Enforce no-replace, generation and fence in the store, not by a client-side check then write. |
| `HostedArchiveStore` | `stage_package`, `sync_staged_package`, `read_staged_package`, `publish_package_no_replace`, `sync_package_parent`, `read_published_package`, `delete_package`. Map sync to verified durable transaction barriers, never empty success. |
| `HostedStateStore` (new) | `load(scope, subject) -> snapshot + revision + fence`; `commit(expected, mutation, audit, outbox) -> durable revision or conflict`; `resolve(scope, operation, requestID) -> absent, pending or exact result`. |
| `HostedTransport` / `OperatorTransport` (new) | `exchange(peerPin, authenticatedFrame, deadline, budget) -> bounded response or classified failure`; operator variant returns exact note components, strict items and links, not a vote. |
| `ServiceClock` / `TermsSource` (new) | Supply checked UTC millisecond interval, last trusted floor and signed effective terms/revocations. Pass immutable facts to core; unknown is not zero. |
| `RecoveryStore` / `OperationsSink` (new) | Seal and reread snapshot manifests, replay a bounded journal, compare independent safety floors; emit allowlisted observations separately from the mandatory transactional audit. |

Partition **every** key, index, cache, staging area, outbox and job by
tenant and repository, then by journal, target log/ref and object type.
Use least-privilege service roles and per-scope encryption keys held outside
the data store. No cross-tenant deduplication. Persist reducer state for
`HostedScopeService`, `HostedArchiveService` and `SharedExceptionQueue`;
reload by revision, never reconstruct authority from an index. Store schema
version, migration floor and writer generation outside mutable projections.

1. Check authorization, terms, scope and lengths. Resolve a known request
   under current access and expiry rules **before** enforcing a new-write
   revision or capacity limit. For new work check expected state and quotas.
   Reserve `(scope, operation, requestID)` with canonical logical request
   digest, actor and subject uniqueness. Compare exact bytes on collision.
   Exclude transport nonces from the logical digest. Keep a bounded pending
   record before fanout. A new request ID cannot duplicate a subject.
2. Stage selected immutable bytes, durably commit, reread independently and
   compare lengths, digests and bytes. Publish no-replace; compare an existing
   winner exactly. Commit the namespace barrier and reread via a fresh
   authoritative connection. Staged content is never downloadable.
3. Recheck permissions, terms and writer fence at the visibility boundary.
   Compare-and-publish result, quota, subject revision, mandatory audit and
   outbox atomically. Require durable independent recovery coverage and
   reread before acknowledgement. A stale worker cannot complete or delete
   another generation. Reconcile orphaned staging under lifecycle rules.
4. A timeout before dispatch is unavailable; uncertainty after dispatch is
   indeterminate. Resolve on authoritative storage before retrying. Resume
   only missing steps of the same intent. Never reissue a Git publication,
   ACW or signing action to recover an acknowledgement.

Use the [M6 outcome vocabulary and limits](../m6/hosted-fixture-contract.md):
`host-accepted`, `host-inert-retry`, `host-conflict`, `host-deny-scope`,
`host-incomplete`, `host-indeterminate`, `host-unavailable` and
`host-retention-expired`. Preserve typed limit errors and underlying
refusals separately. A successful HTTP exchange is not `host-accepted`.
Use the smallest of caller, approved terms and hard ceilings: 256 MiB and
65,536 framed proof items; qualification profile 16 MiB/512 dependencies
per intake, 32 proofs/64 MiB/2,048 objects/4,096 entries per export, 50 rows
per page, 128-byte request IDs, 256 events per subject, 8 witness requests
per target and 4 archive/2 export jobs per team/repository. Charge aggregate
work across chunks. Require finite configured connection, idle, operation
and retry budgets per peer and tenant; stop on deadline, exhaustion or
revocation. No unbounded worker queue or retry storm.

## 3. Policy and non-zero roster epochs

### 3.1 The compatibility boundary

The [M4 table](../m4/approved-wire-table.md) pins genesis `rosterEpoch = 0`.
`signer_roster::Roster` can encode a later `epoch`; `check_genesis` cannot
admit one. `WitnessQuorumPins::validate` separately rejects non-zero epochs,
and `pqvcs/witness-quorum/state/v1` binds the roster digest. M6
`WitnessRosterPin` and `HostedWitnessReceipt` carry an epoch; recovering
that number is not authorization to publish. Keep all those legacy rules.
Introduce a distinct verified successor path, not removal of the zero check.

Verify `pqvcs/hosted-policy-release/v2` signatures over the exact original
bytes before `evaluate_policy_activation`. Check team, repo, target,
publisher, policy ID, digest, epoch and predecessor from the existing pin.
Evaluate rules locally. Reject forks, gaps, rollback and stale CAS. Stage
and reread policy and roster together before advancing a single active
pointer. A policy-only change preserves the roster pin. Distribution alone
never selects the roster: an authorized repository policy decision must
commit the transition identity below and the successor roster digest.

### 3.2 Candidate transition record

Use M4 `U` (big-endian u64), `N` (big-endian u32), `B` (N-length bytes),
`D` (B of 16 bytes), `K` (B of 48 bytes), typed native `ID`, list `L`,
signed header `SH`, context `CTX` and signature wrapper `S`. `tag(x)` means
ASCII `pqvcs/` + x + NUL. Register new tags in a separate M7 candidate
table, not by editing the approved M4 table. No padding, alternative
encodings, unknown versions or trailing bytes. Re-encoding must be identical.

```text
T = tag(rostertransition/v1) || SH || CTX || D(team) || B(target)
  || D(publicationLog) || B(origin) || K(priorPolicyDigest)
  || U(fromEpoch) || K(fromRoster) || K(previousTransition)
  || U(toEpoch) || K(toRoster) || B(nextRosterBytes)
  || U(lastOldSize) || ID(lastOldRoot) || K(lastOldReceipt)
transitionID = SHA-384(T)
transition package = S(T) || B(authorityEvidence) || B(policyCommitEvidence)
```

- `CTX` carries the existing authority domain, journal, nonempty repository,
  target log and **successor policy epoch**. Use the existing signature
  profile and authorized policy-change signer under the prior policy. Verify
  all required endorsements, delegation, revocation and journal inclusion;
  one signature or a hosting grant cannot waive an existing threshold.
  `authorityEvidence` is the canonical prior-authority proof; the policy
  commit proves the successor policy binds `transitionID`, `toRoster` and
  the effective cut. The signed release distributes that policy. Do not hash
  the resulting policy or a future receipt back into `T`.
- `fromRoster` and `toRoster` are SHA-384 of exact M4 roster encodings.
  `previousTransition` is zero only from genesis; thereafter the exact prior
  `transitionID`. `lastOldReceipt` is SHA-384 of the exact final old receipt;
  require a verified old checkpoint and receipt before rotation. Match its
  size, typed root, log, origin, policy history, chain and scope. All sizes
  through that inclusive cut belong to the old history; the first larger
  publication uses the successor. It must prove append-only continuity.
- Check `toEpoch = fromEpoch + 1` without overflow, old active digest,
  successor bytes and embedded epoch, stable log, origin, profile and
  publisher separation. Enforce M4 sorted unique operators and components,
  strict and monitor admission, `1 <= q <= n`, `f < q`, `2q > n + f`.
  Require unchanged `f`, `q` and operator IDs for M7 key rotation; replacing
  an operator identity or weakening quorum needs a later protocol. A retired
  or compromised key cannot be reintroduced by rolling policy back.
- Limit `T` and each canonical roster to 262,144 bytes, target to 4,096
  bytes, operators to 64, tracked heads to 32 and gossip items per head to
  128. Enforce inherited nested limits too. At most 64 transitions per
  verification path from an independently trusted anchor; at the bound
  require a separately authenticated checkpoint before further advance.
  Never truncate a chain, trust a host-supplied suffix root or discard the
  prefix needed by earlier proofs. Reject an unrepresentable transition
  before policy activation.

### 3.3 Publisher, live checks and recovery

`VerifiedRosterEpoch` is constructed only by replay from genesis or a
previously trusted checkpoint. It contains the scope, policy, canonical
roster, transition ID, cut, prior quorum and continuity floor. A new
`WitnessQuorumPublisherV2` consumes that capability and verified publication
pins. Use the equivalent of `HostedWitnessCoordinator::new_verified`, never
an unchecked report or caller-supplied epoch. Preserve M4 note, checkpoint,
strict-head, pair and monotonic checks. The note alone does not select an
epoch; select by authenticated cut, then check keys and every epoch-bearing
item against that single pin.

1. Fence the target, drain or reconcile outstanding publications and seal
   the last old receipt. Reject a cut behind any committed or unresolved
   publication. Persist the transition package and predecessor snapshot
   immutably. Recheck the exact cut and policy under CAS. Competing equal
   successors are inert; unequal ones conflict and halt advancement.
2. Use an epoch-indexed namespace plus one global per-log monotonic floor.
   New `tag(witnessstate/v2)` encodes `B(scope) || D(publicationLog) ||
   B(origin) || U(epoch) || K(rosterDigest) || K(transitionID) || U(size) ||
   ID(root) || K(receiptDigest) || L(D(countedOperator)) || U(fence)` after
   the tag. Initialize from the sealed predecessor floor, never size zero;
   distinguish the predecessor receipt by its verified cut. Keep all native
   positions, heartbeat and reconciliation floors in the same committed
   snapshot. Preserve v1 state read-only. Fence v1 writers at storage, not
   merely by service negotiation.
3. Count a stable operator ID once after **all** required components verify
   on the exact note. Require strict quorum per head. Across the cut the
   last old and first new counted sets must intersect in at least `f + 1`
   IDs. Apply that same minimum to successive quorums and newest quorum
   versus live intake checks. Never pool signatures across epochs or heads.
   Keep obligation, complete-pair and live-check clocks independent. Require
   fresh successor checks before live use; carry forward unresolved
   obligations and conflicts, not predecessor freshness. Unknown blocks.
4. Persist exact note, native checkpoints, strict items and chain links
   before moving the floor and issuing the receipt. On restart read the
   active pointer and reconcile the durable intent: before CAS the old pin
   remains authoritative; after CAS only the new writer may advance. A
   completed old request recovers byte-identically under its old pins.
   Same-size different root, missing predecessor or ambiguous cut freezes
   writes and preserves evidence. Recovery never selects the larger epoch
   merely because it exists on disk.

Retain `m6_witness_nonzero_roster_epoch_exposes_m4_compatibility_gap_without_rewriting_history`
as the v1 negative control. Add a positive v2 publication test, not just an
opened request. `HF-WIT-07` is mandatory: `POL-A-001` pins epoch 0, `POL-A-002` rotates
one `WIT-A-04` note key at epoch 1, with n=4, q=3, f=1. Demonstrate epoch
2 with another authorized replacement. Restoring older rule choices via
`POL-A-003` cannot reactivate an epoch-zero pointer. Reproduce the two-ID
intersection and replay the epoch-zero proof after both transitions.

## 4. Publication, review and offline compatibility

### 4.1 From proposal to a verifiable publication

At the OS boundary derive repository-relative canonical path components
before sorting, comparison, warrant binding, hashing or signing. Preserve
Git byte semantics; reject rooted, escaping, ambiguous or colliding names.
Do not replace backslashes inside already signed bytes or treat a literal
POSIX filename as a Windows separator. Trace the first divergence in
`proposal.paths` from the native M5 demo before selecting the fix.

Under the repository lock reread the previous revision, policy and roster.
Check delegation, action, warrant, decision and live protection before
mutation. Reject stale proposals, including `ERR_ACW_POLICY_MISMATCH` or
`ERR_PCC_STALE_PREVIOUS` where applicable. Keep the one-use durable
operation identity. Record the actual before-head (explicit unborn case),
integrated ordinal result, Git object format, target, post-export commit,
tree and mapping record from the existing local Git bridge. Verify the
commit-to-tree and mapping-to-ordinal bindings and reread the published ref
and receipt. The prior mapping belongs to the previous snapshot, not the new
publication. A race loses; a possible publication requires reconciliation
by operation ID, not a second append. No proof of completed publication
until reread and required witness evidence succeed.

The M6 [pilot](../m6/g2-pilot-evidence.md) saw an empty post-export binding
and an adjacent receipt. `proof_create.rs` currently builds a publication
with unwitnessed defaults and `proof_verify.rs` renders accepted quorum as
`not_required`. M7 derives both from verified facts. Bind the exact Git
observation and operation to the authenticated publication/checkpoint
evidence; verify inclusion, not just a matching digest supplied by the
producer. Do not introduce a cycle by signing a final proof digest into
its own receipt.

### 4.2 Wire dispatch and portable replay

Use an explicit candidate `pqvcs/change-proof/v2` for new M7 protected
proofs, including the epoch-zero control. Keep v1 for unchanged local flows.
Use the v2 NUL-terminated outer tag and matching Header schema, v1 field
order and framing, and separate `pqvcs/change-proof/publication-digest/v2`
and `pqvcs/change-proof/envelope-digest/v2` NUL-terminated domains with
the existing preimage and self-digest exclusion rules. Keep the transport
checksum separate: SHA-384 of the framed prefix through Capsule, including
the actual version tag, excluding Result and the checksum. Retain the remaining
v1 subrecord domains, existing ACW and twelve-section capsule. Bind required
profile and minimum proof version in the authorized policy. Reject downgrade
even if a caller removes the evidence and recomputes transport digests.

| Publication field | Required interpretation for v2 |
| --- | --- |
| 1-10 | Actual kind, target, before/after, tree, ordinal head, mapping, receipt, reread and status. Require the full matching Git tuple for a Git claim; never fabricate one for standalone. |
| 11, 12 | Required and strict-required bits derived from authenticated policy, not producer preference. Strict implies required. |
| 13 | Exactly one canonical evidence descriptor for a required witness; no success boolean or unordered bag of votes. |
| 14 | Recomputed publication digest covering the descriptor, flags, Git facts, receipt and reconciliation bytes. |
| 15 | Exact canonical witness-intake reconciliation evidence; replay against authenticated observations and the recorded decision inputs, not service time. |

```text
descriptor = tag(witnessevidence/v1) || U(epoch) || K(rosterDigest)
           || K(transitionID) || K(policyDigest) || K(requestDigest)
           || K(receiptDigest) || L(U(kind) || U(index) || K(contentID) || B(inline))
```

`transitionID` is zero only at genesis. `requestDigest` and `receiptDigest`
are the recomputed canonical M6 request and receipt digests, distinct from
the full-object hashes used for transport and `lastOldReceipt`.
`contentID` is SHA-384 of the exact
nonempty object bytes; an empty inline field requires that object from the
explicit read-only closure. Sort by `(kind,index)`, unique and contiguous
from zero per kind. Kinds: 1 genesis/anchor evidence, 2 authenticated policy
chain, 3 transition packages in epoch order, 4 roster bytes, 5 exact request,
6 exact hosted receipt, 7 native checkpoint and inclusion evidence, 8 strict
items, 9 chain links, 10 Git mapping and publication evidence, 11 live-check
inputs. Require one anchor, request and receipt, all intervening policies,
rosters and transitions and every applicable dependency. Reject unknown or
unreferenced entries, duplicate aliases and conflicting inline/external bytes.
Budget the whole closure before allocation. The descriptor is inside the
PCC, not a file placed beside it.

Resolve against independent trust pins, verify signatures and policy at
the historical cut, recompute the request and receipt digests, compare
publication pins, exact note, strict items and links, and rerun quorum and
reconciliation. Feed verified facts to `change_proof` and `proof_composition`
for CLI, retention and review alike. Never trust stored counts or producer
result fields. No current readiness claim follows from historical replay.

| Input | Legacy reader/writer | M7 reader/writer |
| --- | --- | --- |
| Genesis, v1 proofs and old receipts | Unchanged supported paths. | Same original bytes, verdict, JSON and exit. Do not upgrade an adjacent receipt into a verified claim. |
| V2 protected proof or successor state | Unsupported, no acceptance or mutation; fence older writers before cutover. | Exact version dispatch; verify complete lineage and profile. |
| Unknown tag, mismatched header, stripped requirement, mixed epoch or fork | No fallback. | Refuse; preserve first failed binding and nested cause. |
| Valid descriptor with missing required object | Never substitute live fetch. | Incomplete with exact missing ID; a supplied corrupt object is not missing. |

Preserve the [M5 verifier contract](../m5/verifier-contract.md): exit 0
accepted, 1 refused, 2 incomplete, 64 usage, 74 unreadable input. Keep the
same explicit evaluation time when required. A well-framed witness binding
contradiction reaching the witness predicate yields
`ERR_PCC_WITNESS_MISMATCH`; a broken outer digest may fail earlier. Test
both rather than altering refusal order to reach a code. Publish independent
Rust and Python reader vectors, signed preimages, bytes, digests, offsets,
versions, refusal codes and migration limits for M8 review.

### 4.3 Shared review

Index scoped exact proof and publication identity, not branch name. Keep
reported attempts separate from reproduced verdicts. Render proof categories,
service health and review state independently. Filter by run, target, policy
and outcome; expose only permitted paths, first failed binding and one next
action. Preserve actor, subject, expected revision and outcome for claim,
handoff, follow-up and review. A stale update records a conflict, not a new
revision. A new head supersedes the old subject. Never convert a report into
a proof, merge, spend an ACW or change the signed bytes.

## 5. Custody, lifecycle and recovery

### 5.1 External admission and service time

`ExternalTermsV1` is a separately signed control record, not a PCC trust
root. Use canonical ordered fields: environment and cohort, scope, revision,
predecessor digest, effective interval, class allowlist and exclusions,
locations and custodians, key and backup policy, operator independence
evidence, limits and abuse rules, retention, cancellation, purge and backup
deadlines, permitted residual markers, recovery targets, incident owner,
contact, notification and escalation deadlines, legal review, permitted
claims and continue/revise/stop criteria. Require founder, operations and
legal signatures over the same digest and tenant acknowledgement of that
revision. Pin authorized approvers independently. Validate role separation,
actual failure-domain/key custody evidence, time, revocation and completeness.
Reject placeholders, synthetic issuers in external mode and unsupported
classes. Store approval references, not credentials. G2 and cohort release
authorization are separate required inputs. Validate before accepting
payload bytes, at commit and at dispatch; no administrator bypass.

Use the [M6 inventory](../m6/hosted-fixture-contract.md) as a ceiling on
class selection. Approval is per purpose, including projections, diagnostics
and backup. Do not admit secrets or unselected dependencies. Isolate signer,
backup, restore, tenant and operator access. Encrypt payloads with scoped
data keys and separately managed wrapping keys; record key version, rotate
by controlled rewrap and test denial under wrong scope. Never archive private
signing keys. Key retirement cannot destroy an unexpired export obligation.

```text
expiry = checked_add(intake_ms, pinned_retention_ms)
cancel_end = checked_add(first_cancel_ms, pinned_export_ms)
last_export = min(expiry, cancel_end) if cancelled else expiry
purge_due = checked_add(expiry, pinned_deletion_lag_ms)
```

Show the effective item deadline and remaining availability before selection
and cancellation. Reject terms promising more availability than retention
can supply. Amendments cannot silently shorten existing rights or extend
custody. Stop new paid work at cancellation, preserve only authorized
unexpired reads and export under the pinned exit grant. A retry cannot move
`first_cancel_ms`. Approval expiry stops new intake; an independently valid
surviving exit grant may serve only its original scope and window. Revoked
callers never get a bypass. Escalate conflicting obligations; do not infer
consent. Purge authority is separate from read access.

For trusted time interval `[lo,hi]`, allow only if the entire interval is
authorized and `hi <= last_export`; require `lo > expiry` before expiry
deletion. Unknown, regressing, overflowing or boundary-straddling time
blocks the affected operation and alerts. Recheck each page, chunk and
retry before releasing bytes. Deny after cancellation cutoff with
`host-deny-scope`; otherwise expired authorized items return
`host-retention-expired`. These clocks never determine proof validity.
Internal fixtures alone use 14 logical days, 7 days and 1 hour respectively
for retention, export and deletion lag. Test equality and +1 ms separately
for each possible ordering.

### 5.2 Export, deletion and recovery

Freeze a scoped revision and exact selected IDs. Verify the full closure,
then materialize sorted relative names, types, lengths, canonical IDs,
transport SHA-384, evaluation inputs and original proof bytes. Reject
escaping, absolute, duplicate, case-colliding and link-traversing names.
Compare with the customer's requested set, not just the supplied manifest.
Missing items block complete export. Verify locally after disconnection.

At expiry fence jobs and reads even if purge is late. Delete staging,
indexes, reports, projections, queued copies, caches, exports, replicas
and retained blobs; record per-class outcomes. Retire backup copies by the
approved backup deadline, using per-item key erasure only where explicitly
permitted and verifiable across key backups. Keep only authorized scoped
tombstones and retry/deletion markers for their approved term. Replay these
before any restored lookup. If suppression cannot outlive a restorable copy
or replayable request, reject the terms. A failed purge pages the owner;
it never reopens access or records false deletion.

Snapshot a consistent committed revision, encrypted immutable chunks,
policy and transition chains, inventories, grants, request outcomes,
review events, jobs and audit head. Seal a manifest of scope, schema,
sequence, key versions, counts and digests. Continuously replicate the
ordered committed journal and required bytes to independent custody before
acknowledging. Keep independently authenticated safety floors for policy,
roster, publication, writer fence, deletion, revocation and cancellation.

Restore with a new generation and no client traffic. Verify manifest,
keys, continuity and coverage to those floors. Replay the journal, reapply
current terms, grants, expiry and tombstones, rebuild derived indexes,
reconcile pending intents, compare acknowledged subjects and reverify
sample exports offline. Require a fresh live witness check before protected
writes. Only then may a recovery owner atomically switch routing. Never
serve a partially restored snapshot or permit the old writer to resume.

## 6. Operations and failure behavior

The following are **engineering qualification targets**, not measured
results, customer terms or SLAs. Freeze workload, hardware, versions, clocks,
timeouts and tighter approved thresholds before running. Record actuals.

| Signal or event | Test contract and response |
| --- | --- |
| Liveness and readiness | Liveness reports process progress only. Readiness checks configuration, identity, clock, schema, storage, audit, recovery coverage and required witness readiness per operation. Fail closed on an unknown prerequisite; isolate affected scope. |
| Availability and latency | Run two tenants with two clients each for 30 minutes, at least 1,000 eligible operations including each operation family. At least 99% complete within their declared deadline; count timeouts and unexpected denials as failures. Report p50/p95/p99 by phase and overall, counts and exclusions. Separate deliberate fault windows and expected negative cases. |
| Detection | Sample every 15 seconds. Page on any integrity, cross-scope, fork, purge-deadline or safety-floor violation immediately; after two missing samples, two failed readiness probes or two consecutive minutes above 1% unexpected failure, alert within the next sample. Empty windows are unknown. Clear only after two healthy windows and owner review for integrity events. |
| Saturation | Bound request, retry, queue, oldest-job age, witness lag, export time remaining and backup lag. Warn at 80% of approved capacity, refuse excess before allocation and preserve fair progress for the other tenant. |
| Recovery | Daily sealed snapshot plus continuous journal. Qualification RPO: zero missing acknowledged effects. RTO: at most 60 minutes from declared loss to independently checked readiness at the frozen load. Record last covered sequence, actual gap and elapsed time; missing evidence fails the drill. |

Metrics labels are fixed operation, phase, result, deployment and severity
enums. Use opaque correlation IDs in restricted traces, never tenant, path,
key, token, payload or arbitrary exception labels. Audit scoped actor alias,
request digest, action, subject digest, revision, outcome, time and prior
event digest; checkpoint the chain independently. Bound access and retention.
Loss of mandatory audit durability blocks mutation. Optional telemetry loss
raises a separate alarm; never manufacture a proof refusal or a healthy
sample. Test redaction in normal, failure, crash, backup and alert paths.

| Severity | Contain and escalate | Resume only when |
| --- | --- | --- |
| SEV1: possible disclosure, compromised signing identity, equivocation, rollback or missing acknowledged state | Immediately fence affected writes and unsafe reads, preserve permitted evidence, page incident commander and security/custody owner. Revoke affected access; no threshold reduction. | Integrity reconciled, independent recovery and security approval, new authorized pins where needed. |
| SEV2: outage, sustained errors, witness backlog, backup or export deadline at risk | Stop promotion, bound retries, preserve safe exit, page operations and escalate missed deadlines to SEV1. | Backlog drained, readiness and recovery objectives checked. |
| SEV3: isolated degradation without integrity impact | Record owner, impact, mitigation and review deadline. | Owner verifies corrective action and monitoring. |

Exercise acknowledgement within 5 minutes for SEV1 and 15 for SEV2 in the
drill. Use the stricter signed deadlines externally. Record detection,
impact, containment, evidence access, escalation, notification decision and
recovery timestamps. Use simulated recipients only. Review root cause,
corrective owner and retest before closing.

Roll out readers first, check negotiated capabilities and schema floors,
take a verified backup, shadow reads without side effects, then enable one
synthetic canary target. Hold through the qualification window, compare
against the control and exercise exit. Halt on integrity failure, alert,
missing evidence or missed target. Before activation roll back compatible
binaries while retaining data and fences. After a successor commit, fence
legacy writers and recover forward with a compatible reader/writer; never
roll back history. Rehearse cancellation, download, shutdown, isolated
replay and deletion before submitting the [release evidence](tasks.md).
