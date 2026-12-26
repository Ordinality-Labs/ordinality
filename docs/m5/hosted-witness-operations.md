# M5-5.3 proposal: hosted witness operations and evidence retention

**Status:** paid-tier API and retention proposal for product/security review.
This document is not an F-02 approval, a pricing decision, a service-level
commitment, or authorization to implement a hosted control plane.

**Scope:** hosted witness operations and hosted evidence retention for the M5
local proof flow. Hosted policy distribution is the adjacent M5-5.2 boundary;
shared review queues are downstream M6 work. This proposal does not change the
local proof grammar.

## 1. Decision requested

M5 keeps proof creation and verification useful without an account. The paid
question is narrow: whether a team will pay for independent operation and
custody of evidence around changes that remain locally verifiable.

| Boundary | Proposal | Explicitly not proposed |
| --- | --- | --- |
| Free and open | Local `ord` CLI, Git colocation and sync, PCC creation, ACW issuance and enforcement, local policy evaluation, local evidence storage, proof inspection, and offline verification. | No account, subscription check, hosted key custody, upload, daemon, or network dependency for local verification. |
| Paid candidate: witness operations | Coordinate a policy-pinned witness roster, collect original signed witness evidence, preserve strict per-head evidence, and return portable receipts for an enrolled repository target. | A hosted success flag, a new trust root, a public witness network, hosted issuance of ACWs, or a service signature replacing device/agent signatures. |
| Paid candidate: evidence retention | Retain explicitly selected proof bytes and dependency objects, enforce scoped expiry, and provide complete portable export through cancellation. | An implicit repository mirror, collection of private keys or agent transcripts, redaction of signed bytes in place, or retention being required to verify a proof. |
| Paid packaging | Recommended pilot hypothesis: one paid **Hosted Operations** tier with separable witness-operations and evidence-retention entitlements. Retention can archive proofs that did not use hosted witnessing, and witnessing can return portable evidence without archive custody. Hosted policy distribution and shared review remain outside this tier for M5-5.2/M6 decisions. | Do not infer a final price, meter, or tier name from this document. The demand-test price anchors remain founder inputs. |

The founder/design-partner decisions still needed before implementation are:

1. whether to accept the recommended pilot bundle or sell witness operations
   and retention as separate add-ons;
2. the approved retention terms, cancellation export window, purge deadline,
   service limits, incident owner, and permitted claims;
3. witness operator independence, custody, substitution, and rotation rules;
4. which data classes may leave a customer machine in a pilot; and
5. whether shared review is in the first paid pilot or remains a later M6
   decision.

Until those decisions are recorded, this document is an engineering and review
input only.

## 2. Non-negotiable local invariants

Adopting this proposal must preserve all of the following:

- `pqvcs/change-proof/v1`, `pqvcs/agent-change-warrant/v1`, the M4
  `pqvcs/capsule/v1` kind-2 capsule, and the twelve capsule sections are
  unchanged. No hosted field is added to any of them.
- The M5 verification order, refusal ordering, bounded decoding rules, exit
  codes, and read-only behavior in `verifier-contract.md` are unchanged.
- `witness_quorum`, `witness_intake_reconciliation`, and strict-witness
  semantics remain owned by the existing M4/M5 code. Hosting coordinates and
  transports evidence; it does not redefine distinct operators, quorum
  intersection, freshness, or strict coverage.
- A hosted response is never the signed or hashed representation of proof
  evidence. Original signed bytes, chain links, policy bytes, proof bytes, and
  content-addressed objects are the portable evidence.
- A service timestamp, transport digest, team role, review state, API success,
  or archive acknowledgement cannot authorize a change or upgrade missing
  evidence to acceptance.
- The independent verifier never contacts the hosted service. Lack of payment,
  cancellation, expiry, or an outage cannot invalidate a properly exported or
  locally retained historical proof.
- If a required fact cannot be carried through the existing portable evidence
  and adapter metadata, implementation stops for a separate compatibility
  specification. It must not be smuggled into a thirteenth capsule section or
  a local proof-field change.

## 3. Proposed hosted API shape

The initial API is a versioned, bounded adapter surface, logically
`hosted/v1`. These operation names are product/API proposals, not a provider
selection or a commitment to a particular REST framework. Every message is
strictly parsed, versioned, length/count bounded, and rejected on duplicate or
unknown fields. Diagnostic JSON is transport and presentation only; it is not
canonical proof input.

### 3.1 Scope model

Every operation is scoped by all of the following:

- opaque hosted tenant identifier;
- exact Ordinality repository identity, including repository ID, format,
  object hash algorithm, and signature profile;
- authority journal ID and target log/ref when applicable; and
- operation-specific target or subject digest.

A host URL, Git remote, repository display name, team invitation, or Git
author string is not a scope proof. Enrollment installs scope only from an
already trusted local configuration and shows the exact repository binding,
requested operations, witness roster pin, retention term, and data exposure
before any transfer.

### 3.2 Operations

| Operation | Required grant | Request subject | Durable result and rule |
| --- | --- | --- | --- |
| `CreateEnrollment`, `GetEnrollment`, `DisableEnrollment` | tenant administrator | Repository binding, enabled operations, witness roster pin, retention selection, and data exposure acknowledgement. | Enrollment revision. Disable stops new transfers and paid work without deleting local proofs or silently relaxing repository policy. |
| `CreateWitnessRequest` | witness submitter | Exact publication pins, signed publication note, roster digest, strict-head set when required, client request ID, and bounded evidence references. | Recoverable request persisted before operator fanout. Same request ID and bytes recover it; different bytes conflict. |
| `GetWitnessRequest`, `ListWitnessRequests` | scoped witness reader | Scoped request or bounded filter. | Pending, lagging, conflicting, refused, or complete state plus the missing condition. A state label is never a substitute for evidence. |
| `GetWitnessReceipt` | scoped witness reader or exporter | Completed scoped request. | Original signed notes, strict evidence, chain links, roster context, and exact pins needed by the M5 evidence path. |
| `StageArchiveItem`, `CommitArchiveItem`, `GetArchiveItem` | evidence writer / scoped reader | Original `.ocp` bytes, dependency inventory, selected retention class, digests, lengths, and client request ID. | Stored inventory only after verification, staging, sync, reread, no-replace publication, parent sync, and published reread. A failed upload does not undo local acceptance. |
| `ListArchiveItems` | scoped reader | Bounded page and filters for repository, target, proof digest, policy, run, or outcome. | Metadata projection only; listing does not assert verifier acceptance. |
| `CreateExport`, `GetExport`, `DownloadExportObject` | exporter | Frozen inventory revision or selected proof IDs. | Complete bounded export inventory and byte download by digest. Missing dependencies prevent a complete export rather than being silently omitted. |
| `GetRetentionSettings`, `UpdateRetentionSettings` | retention administrator | Expected settings revision and disclosed term. | New audited settings revision. Defaults apply only to future submissions unless an explicit reviewed migration is approved. |
| `CreateDeletionRequest`, `GetDeletionRequest` | retention administrator | Scoped item or inventory revision plus expected generation. | Early deletion marker and outcome. The request cannot delete local copies or alter proof bytes. |
| `ListAuditEvents` | auditor | Bounded scoped audit query. | Actor, scoped IDs, revision, operation, result, and digests. Audit records exclude credentials, private keys, raw prompts, and unrelated payloads. |

Hosted policy publish/fetch operations belong to M5-5.2. Review/assignment
operations belong to M6. They are intentionally absent here except where a
retained proof or receipt is later displayed.

### 3.3 Grants

Grants are independent and checked on every read, write, queued job, retry,
and download:

- **tenant administrator** manages enrollment and grants;
- **witness submitter** requests witness operations;
- **evidence writer** stages and commits selected evidence;
- **scoped reader** reads evidence metadata or bytes explicitly shared with
  that role;
- **exporter** creates and downloads exports;
- **retention administrator** changes retention settings or requests early
  deletion; and
- **auditor** reads audit metadata.

No hosted grant makes the holder a device signer, delegator, agent signer,
policy authority, or trusted witness operator. A tenant administrator is not a
cryptographic authority merely by virtue of administration.

### 3.4 API failure and retry semantics

Mutation requests carry `(scope, operation, request ID)` and an exact request
digest. Replaying the same request ID with the same bytes returns the original
recorded outcome when the operation is durable. Replaying it with different
bytes is a typed conflict. Subject uniqueness also prevents a second request
ID from duplicating the same acceptance, receipt, archive item, or export.

A lost acknowledgement requires a scoped lookup before retry. If durable state
is uncertain, the API reports an indeterminate state and reconciliation
instructions rather than encouraging a blind second write. Compare expected
generation/fence data at publication; a stale writer loses without overwriting
the winner.

Proposed adapter error classes are `unauthenticated`, `forbidden_scope`,
`unknown_scope`, `conflicting_request`, `stale_generation`, `over_budget`,
`incomplete_dependencies`, `not_ready`, `expired`, `indeterminate`, and
`unavailable`. These are service/adapter errors only. They do not join or
replace the stable `ERR_PCC_*`, `ERR_ACW_*`, M4 witness, storage, or wire
refusal namespaces.

## 4. Hosted witness operations

### 4.1 Operational flow

For an enrolled target whose policy requires witness evidence:

1. Pin the repository, target, policy epoch, witness roster, hash/signature
   profile, and exact publication subject before accepting work.
2. Persist the scoped witness request and exact request digest before any
   operator fanout.
3. Match the exact origin, publication head, tree size, root, profile, and
   roster. Do not pool different heads or count retries, service replicas,
   keys, or signatures as operators.
4. Collect the original signed publication note observations, chain links, and
   strict per-head evidence required by the pinned policy.
5. Evaluate distinct eligible operators and quorum intersection only through
   the existing M4 witness predicates. A rotated key is not another operator.
6. Persist immutable evidence before advancing monotonic service state or
   returning completion.
7. Return the portable evidence bytes and pins. The M5 producer binds them in
   the ordinary `witness_quorum` and strict-witness evidence path; the service
   does not emit a bare success boolean as proof.
8. On restart, lost response, or exact retry, recover the same durable request
   and receipt. Never perform a second publication because an acknowledgement
   was lost.

A conflicting root at the same tree size, reset monotonic state, split head,
or contradictory operator evidence stops advancement. Preserve the conflicting
observations for authorized operator review; do not discard them to make the
request look clean.

### 4.2 Live protection versus historical evidence

The service must keep these two uses separate:

- **Live protected write:** `witness_intake_reconciliation` requires current
  freshness, quorum, and intersection checks, including the existing
  `fault_f + 1` distinct-operator intersections for successive witness quorums
  and for the newest witness/live intake-check pair. Stale, missing, unknown,
  or insufficient inputs block the new write and expose the missing condition.
  A timeout never lowers the threshold. A retry does not refresh an unrelated
  obligation, complete-pair, or live-check clock.
- **Historical proof verification:** a completed PCC carries the witness
  evidence that was valid for its publication. Replaying that proof does not
  contact operators and does not assert present freshness. A witness being
  down now does not invalidate the historical proof, and yesterday's receipt
  cannot establish readiness for a new write.

### 4.3 Operator and roster rules

The witness roster is pinned by repository policy. Roster rotation requires an
authorized transition and historical roster pins must remain available for
verifying old evidence. The service may schedule and collect work, but the
independence of operators is a product/security requirement, not something the
API can prove by itself.

Before a paid pilot, F-05 must record:

- which entities operate witness nodes and how they are administratively and
  failure-domain independent;
- key custody, rotation, revocation, and replacement procedures;
- whether customer-run witnesses can be mixed with hosted witnesses;
- operator conflict review, incident notification, and evidence preservation
  duties; and
- maximum outstanding requests, collection timeouts, backlog bounds, and
  degraded-mode behavior.

A host-operated witness is evidence infrastructure, not a new root of trust.
Its signed evidence remains verifiable under the roster and rules already
pinned in the proof.

## 5. Evidence retention and expiry

### 5.1 Selection and minimization

Retention is explicit and selective. Before upload, the client enumerates the
proof's dependency closure and displays what can be disclosed, including paths
and any source content embedded in proof bytes. If the selection would expose
data the team did not approve, the client withholds the whole item and
explains why. Signed bytes are never redacted in place.

The service must not collect or scan:

- private keys, device keys, agent keys, or key directories;
- agent prompts, transcripts, model context, or unrelated working files;
- implicit Git packs, repository mirrors, or unselected object closures; or
- credentials, cookies, or local configuration secrets.

A refusal report, when shared later, is outside the accepted-proof store and
must be labeled as a report rather than as a verified proof.

### 5.2 Storage lifecycle

The proposed lifecycle is:

```text
Selected -> Staged -> Verified and durably stored -> Exportable -> Expired
               |                                                    |
               +-> Rejected (no stored acknowledgement)             v
                                                         Deletion recorded
```

Decode lengths and counts before allocation. Retain the M5 hard budgets of at
most 256 MiB and 65,536 framed items unless a smaller caller or service budget
applies. Bound aggregate export bytes, object counts, page sizes, concurrent
jobs, and outstanding witness requests separately. Reject over-limit requests
before partial success.

For each archive item, verify supplied objects against their canonical IDs,
read the proof under the M5 reader rules, then stage, sync, reread, publish
no-replace, sync the parent, and reread the published inventory. Only then
acknowledge storage. An interrupted or refused upload has no stored
acknowledgement and does not affect the already local acceptance decision.

### 5.3 Expiry policy

The retention term and cancellation terms are pinned and disclosed at intake.
The expiry clock is a service retention clock only; it is not evidence time,
warrant time, freshness evidence, or verifier input.

Proposed pilot defaults for F-02/F-05 review are a 90-day evidence-retention
term and a 30-day post-cancellation export window. These values are commercial
inputs, not approved terms. Enrollment must still require an explicit
selection because demand testing is explicitly comparing 30 days, 90 days, one
year, longer, and export-only preferences.

Regardless of the selected term:

- stored blobs, derived indexes, review projections, queued copies, and
  downloadable export artifacts expire under the same scoped policy;
- read and export access are denied at the expiry or cancellation cutoff even
  if physical cleanup is still pending;
- cleanup follows the approved purge schedule and records deletion outcomes;
- only the permitted deletion record and retry marker may remain, without
  proof bytes or payload content;
- retries, backup restores, replicas, and exports cannot resurrect an expired
  row;
- a restore must reapply expiry before serving data;
- an expired archive is distinct from a refused proof and from missing local
  evidence; and
- downloaded or locally retained copies remain usable indefinitely without
  service access.

Changing the default retention setting affects new submissions. Early deletion
is an explicit audited action. Extending retention requires an authorized new
retention revision before expiry and must be disclosed; it is never a silent
side effect of a retry, restore, or export.

### 5.4 Cancellation and exit

Cancellation stops new paid work and new transfers. It does not delete local
proofs, change repository policy, consume warrants, move Git refs, or alter
historical verifier results. Authorized export remains available through the
disclosed post-cancellation window without requiring renewal.

Creating an export does not extend the cutoff. The service must size and
disclose export limits so a customer acting inside the window can complete the
export; after the cutoff, access is denied even if cleanup or an incomplete
job remains. The exact purge deadline, support responsibilities, and incident
communications are F-05/G1 operational terms and must not be implied by this
proposal.

## 6. Export format and replay semantics

### 6.1 Export contents

An export freezes a selected inventory revision. For each entry it includes:

- original `.ocp` proof bytes, proof ID, and SHA-384 transport digest;
- repository identity, authority/target binding, and publication target;
- every required read-only dependency object, including referenced policy and
  witness evidence when not embedded in the proof;
- a sorted inventory of relative names, types, lengths, and digests; and
- the explicit verification inputs needed to reproduce the recorded decision,
  including evaluation time when the original verification required one.

The inventory is bounded and rejects duplicate, escaping, or conflicting
names. It is not itself authority evidence and does not prove that the host
disclosed every change. Missing or mismatched entries prevent a complete
export. URLs are not substitutes for required bytes.

### 6.2 Disconnected replay

After downloading and checking the inventory, replay is a local operation in a
fresh, read-only, disconnected directory. Examples remain the M5 verifier
forms:

```text
ord proof verify change.ocp --trust-anchors signers --json
ord proof verify change.ocp --trust-anchors signers --object-root objects --json
```

Replay preserves the M5 outcomes and exit codes: `0` only for complete
affirmative verification, `1` for malformed or refused evidence, `2` for
incomplete evidence, `64` for usage errors, and `74` for unreadable input. A
missing exported object is incomplete; altered evidence is not accepted. The
export service, host clock, archive acknowledgement, and inventory projection
cannot substitute for missing evidence.

### 6.3 Replay matrix

| Replay case | Permitted interpretation |
| --- | --- |
| Exact API retry, same request ID and bytes | Recover the original durable outcome when the owner contract permits exact retry. |
| Same request ID, different bytes | Typed conflict; no overwrite or second acceptance. |
| Historical exported proof | Re-verify offline from original bytes and explicit read-only objects. |
| Historical witness receipt | Replay quorum/strict evidence for the original publication only; no claim of current freshness. |
| New protected write after downtime | Requires fresh live witness/intake reconciliation. Old receipts do not count. |
| Retention expiry or cancellation cutoff | Access denied; no retry, restore, export, or replica may resurrect data. |
| Downloaded proof after subscription ends | Still locally verifiable; no hosted permission is required. |

## 7. Tenant isolation and security requirements

Tenant isolation is a hard product requirement even when proof IDs or object
IDs are identical across teams. Scoped rows, blobs, indexes, jobs, quotas,
export artifacts, and audit reads are partitioned by tenant and repository
binding, with target restrictions enforced inside that scope. Content-addressed
deduplication may occur only inside an authorized scope; there is no global
object lookup that lets one tenant infer another tenant's data.

The service should use encryption in transit and at rest as a confidentiality
control. That control is separate from proof authenticity: proof trust still
comes only from the signed bytes and verifier predicates. Customer-managed
keys, compliance claims, and certified deletion are outside this proposal.

Security review must cover at least:

- authorization before object lookup, including retries, queued jobs,
  downloads, and backup restore paths;
- indistinguishable external denial behavior where feasible, so cross-scope
  existence is not disclosed;
- per-scope quotas, rate limits, bounded pagination, and backpressure;
- isolation of witness operator credentials from tenant evidence-writer
  credentials;
- no secrets or raw customer payloads in audit events, metrics, logs, or error
  strings;
- deletion coverage for primary blobs, replicas, derived projections, queued
  copies, exports, and backups within the approved purge terms;
- incident handling for split heads, conflicting witness evidence, mistaken
  enrollment, credential revocation, and accidental data exposure; and
- explicit customer preview of data classes before any pilot transfer.

## 8. Product/security review checklist

This proposal is ready for review when reviewers can answer these without
reading code:

1. Is the free local boundary acceptable and complete?
2. Should witness operations and retention be separate paid capabilities, one
   bundle, or separate capabilities with a pilot bundle?
3. Are the proposed pilot defaults of 90-day retention and a 30-day
   cancellation export window appropriate, or should F-02 choose different
   terms?
4. What data classes are permitted in the pilot, and what must never leave a
   developer machine?
5. Who operates each witness, what independence is required, and how are key
   rotation and conflicts handled?
6. What are the service limits, purge deadline, incident owner, and permitted
   customer-facing claims?
7. Does the API return portable evidence rather than a hosted verdict in every
   path?
8. Does replay remain disconnected, read-only, fail-closed, and byte-for-byte
   compatible with the M5 verifier contract?
9. Does expiry apply consistently to blobs, derived data, jobs, exports,
   replicas, and restores without affecting local copies?
10. Is any missing fact impossible to represent without changing the local
    proof grammar? If yes, implementation must stop for a separate spec rather
    than changing that grammar here.

## 9. Acceptance statement for M5-5.3

This document satisfies the M5-5.3 deliverable as a proposal only: it defines
the paid-tier API shape, hosted witness operations, retention and expiry
policy, export policy, tenant isolation requirements, and replay semantics. It
does not implement the service, record F-02 approval, establish prices, or
change the local proof grammar. Product/security review and the founder-paid
boundary decision remain required before hosted implementation.
