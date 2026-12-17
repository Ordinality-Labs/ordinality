# M6 design: Hosted operations for proof review

**Status:** proposed composition of the [M5 design](../m5/design.md) and M5
Wave 5 extension points. The [entry gate](requirements.md#1-entry-gate-and-product-boundary)
precedes implementation. No provider, price or service commitment is selected.

Consider two changes from the same agent run. One has a verified proof; the
other attempted a path outside its warrant. A reviewer should see the first
change's authority and publication, and the second attempt's uncovered path.
There is only one accepted proof to archive. The second row, if shared, is a
refusal report, not a second proof. Neither row is an instruction to Git.

## 1. Architecture and ownership

```text
Team publisher -> signed policy distribution -> explicit sync or file import
                                                        |
                                                        v
Local repo + Git -> M5 preparation, ACW, policy and acceptance -> original PCC
                          |                         ^                |
                 if protection requires it          |                | opt in
                          v                         |                v
                 witness operators -> exact evidence           evidence archive
                                                                    |     |
                                          team review projection <--+     |
                                                                          v
Free, disconnected verifier <- original PCC + read-only objects <- export
```

The arrows describe data flow, not a new acceptance order. A protected
operation obtains live evidence at the existing M4 checks. Evidence of the
resulting publication must be present before M5 can claim the proof complete.
Archive and review are downstream of that decision.

| Owner | Responsibility | Not authority for |
| --- | --- | --- |
| `pqvcs-kernel`, `pqvcs-sign`, `pqvcs-keystore` | Canonical records, device and agent signatures, delegation and ACW checks, local key custody. | Hosted access or billing. |
| `pqvcs-server-core` | Sans-I/O composition in `change_proof`, `proof_composition`, witness and storage contracts. Consume explicit pins, facts, budgets and time evidence. | Fetching a missing dependency, reading a wall clock or performing network I/O. |
| `pqvcs-cli` | Local enrollment configuration, explicit import/export orchestration, repository locking, Git bridge and read-only verification. | Trusting a service's verdict or inventing receipts. |
| Hosted adapters and service | Authenticate callers, isolate tenants, transport signed bytes, operate witnesses, retain and index evidence. Follow the strict parsing boundary of `pqvcs-evidence-gate-adapter`. | Signing as the device, broadening an ACW or changing the M5 verdict. |

Keep hosted dependencies outside the trust crates and verifier path. Preserve
the build firewall, existing crypto provider and release checks. New service
messages use versioned, bounded adapters; reject duplicate or unknown fields.
Diagnostic JSON is neither canonical signed input nor a substitute for `.ocp`.
If an M5 Wave 5 contract cannot carry a required fact, stop that integration
and propose a separate compatibility change. Do not add a thirteenth section.

## 2. Scope, access and retry

Enrollment pins the team, Ordinality repository identity (including format,
hash and signature profile), authority journal, target log/ref and trusted
policy authority through an already trusted local configuration. A URL or
team invitation alone cannot install a trust root. Pin the witness roster
through the owning policy. Allow independent opt-in to distribution, witness
operations, archiving and sharing. Preview fields and dependencies once for
the selected scope; ask again only when that scope expands.

| Operation | Required grant | Input and durable result |
| --- | --- | --- |
| Publish / read policy | Publisher / enrolled reader | Signed version and expected predecessor -> immutable version and active pointer, or verified bytes for download. |
| Request witnessing | Scoped submitter | Exact publication pins and note -> recoverable request and, when complete, original quorum evidence. |
| Retain / export | Evidence writer / exporter | Exact proof and dependency set -> stored inventory; selected snapshot -> downloadable bytes. |
| Review / assign | Reviewer | Proof subject or labeled report plus expected review revision -> attributed event and new revision. |
| Change retention | Team administrator | Expected settings revision and disclosed term -> new settings revision and audit event. |

Derive permitted scope from the authenticated caller and compare it to the
requested scope and decoded evidence before lookup or mutation. Recheck grants
on retries, queued work and downloads. A team administrator does not implicitly
become a trusted signer. Partition indexes, blobs, quotas, jobs and audit reads
by team and repository; do not reveal object existence across scopes.

For mutations, persist `(scope, operation, request ID)` with the exact request
digest and outcome. Same ID and same bytes recover the outcome; different
bytes conflict. Use subject uniqueness as well, so a second request ID cannot
duplicate an acceptance, receipt or queue item. Compare the expected generation
and fence at publication. A lost response calls for a scoped lookup, not a
second write. If durable state is uncertain, report indeterminate and reconcile
before retry. Record actor, scoped IDs, revision, operation and result, not
raw payloads or credentials.

## 3. Policy distribution

1. The publisher signs a scoped release binding the repository and target,
   policy ID, epoch, canonical policy digest and predecessor. Supply the exact
   policy bytes and any signed decisions required by the M5 adapter. Keep
   release metadata outside the M5 policy bytes.
2. Verify publisher authority and byte bindings, store the immutable release,
   then advance the active pointer by compare-and-publish. A failed comparison
   cannot replace a winner. Reverting rules means signing a higher epoch.
3. A client fetches or imports a release chain from its trusted pin. Check
   bounds, signatures, scope, continuity and recomputed digests before showing
   the rule delta. Reject gaps, lower epochs and equal epochs with different
   digests. An identical pin is a no-op. Stage, sync and reread before atomically
   advancing the local pin. Interrupted refresh leaves the last verified pin.
4. Under the repository lock, bind the proposal and applicable ACW to that
   policy. Evaluate locally; compare any supplied decisions with the result.
   Recheck the pin and previous state at acceptance. If either changed, refuse
   the stale attempt before publication and prepare again. Never transfer a
   one-use authorization to a new policy.

Report `active version` and `last sync outcome` separately. A disconnected
client knows its last verified pin, not that no newer release exists. Where
the pinned policy requires a live check, lack of that check blocks the new
protected operation. Historical verification uses the proof's original policy
bytes and evidence, never today's active pointer.

## 4. Witness operations and receipts

Use `witness_quorum` for publication evidence and
`witness_intake_reconciliation` for live protection. The hosted coordinator
collects evidence; the existing predicates decide what counts.

- **Live check.** Keep obligation, complete-pair and live-check clocks
  independent. Check successive witness quorum intersection and the newest
  witness/live intake-check intersection against the M4 `fault_f + 1` rule.
  Stale, missing or unknown required inputs block a protected write. A retry
  does not refresh another clock.
- **Collection.** Match the exact origin, publication head, tree size, root,
  profile and pinned roster. Count an operator once only after all its pinned
  component checks pass on the same note. Strict policy also requires its
  distinct-operator quorum on every affected native head. Never pool different
  heads or count a rotated key as another operator.
- **Durability.** Persist the immutable signed note and strict evidence before
  advancing monotonic state and returning a receipt. Reconcile a lost response
  from durable bytes. A reset or conflicting root at the same size stops
  advancement; preserve the conflicting observations for operator review.
- **Portability.** Return original evidence and chain links with the relevant
  pins, not merely a threshold count. Bind them through M5-5.1 to the exact
  PCC publication. Historical verification replays the required quorum and
  links without contacting operators or asserting live freshness.

An operator view distinguishes pending, lagging, conflicting and complete
requests. Bound outstanding work per scope; retry only missing observations
within that budget. On exhaustion, return the missing condition and next
action. Roster rotation requires an authorized transition and keeps historical
pins available. If a publication may already have occurred, reconcile through
its owner before claiming success or reissuing it; a pending receipt is not
an accepted proof.

## 5. Retention and portable export

The client enumerates the selected proof's dependency closure before upload.
List paths and content exposure, including any source embedded in proof bytes.
If sharing would violate the selection, withhold the whole item and explain
why. Never redact signed bytes in place. No implicit Git pack, repository
scan, agent transcript or key directory is an upload source.

```text
Selected -> Staged -> Verified and durably stored -> Exportable -> Expired
               |                                                    |
               +-> Rejected (no stored acknowledgement)             v
                                                         Deletion recorded
```

Check lengths and counts before allocation. Retain the M5 verifier budgets,
including the 256 MiB and 65,536-item ceilings, or tighter caller limits.
Bound aggregate export bytes, object count, page size and outstanding jobs
separately. Reject over-limit requests before a partial success. For each
proof, verify supplied objects against their canonical IDs, run the M5 reader,
then stage, sync, reread, publish no-replace, sync the parent and reread the
published inventory. Only then acknowledge storage. A refusal report lives
outside the proof store.

An export freezes a selected inventory revision. For each entry, include the
original proof ID and SHA-384 transport digest, repository and target, and a
sorted list of relative names, types, lengths and digests for the `.ocp` and
all required evidence objects. Include the explicit verification inputs needed
to reproduce the recorded decision. Reject duplicate, escaping or conflicting
names. An inventory proves neither authority nor that the host disclosed every
change: compare the selection with the requested IDs, then independently
verify each proof. Missing or mismatched entries prevent a complete export.

After downloading and checking the inventory, disconnect. In a fresh,
read-only directory run the [M5 verifier](../m5/verifier-contract.md), for
example for a self-contained proof:

```text
ord proof verify change.ocp --json
```

For external dependencies supply the exported read-only `--object-root` and
the same explicit evaluation input when applicable. Compare the full JSON and
exit code to the original run. Preserve M5 exits: `0` complete, `1` refused,
`2` incomplete, `64` usage, `74` unreadable input. Never substitute a download
or wall clock for missing evidence.

The service clock governs retention only. Pin the disclosed expiry and
cancellation terms at intake. On cancellation stop new paid work, preserve
authorized export until the disclosed cutoff, then deny access even if cleanup
is delayed. Do not promise a window longer than retained availability. Purge
expired blobs, projections and queued copies under the approved schedule;
retain only the permitted deletion record and retry marker. Restores must
reapply expiry before serving data. Local copies are unaffected.

## 6. Review projection and failure behavior

Index an accepted item by scoped repository, target, exact publication and
proof digest. Attach the observed Git mapping, not just a movable branch name.
Store refusal reports under a separate attempt ID with provenance and no
success-shaped proof path. Label a reported failure separately from an
independently reproduced verdict. Only display facts available to the viewer.

Show three independent columns: **proof** (eight M5 categories and witness
status), **service** (sync, collection and archive state), and **review**
(unassigned, claimed, follow-up or reviewed). Filter by run, target, policy
and outcome. Put the first exception and next action before the full evidence.
Link to the existing forge and authorized export. A replacement head creates
a new review subject and marks the old one superseded. Concurrent review
updates compare revisions; the losing reviewer reloads rather than overwrites.

| Observation | Reviewer sees | Permitted next action |
| --- | --- | --- |
| Valid local proof; archive unavailable | Verified locally, not retained | Retry the same upload; do not rerun the agent. |
| Shared `ERR_ACW_SCOPE` report | Reported refusal, first uncovered path, expected scope | Narrow the change or request appropriate authority; no accepted proof to download. |
| Required witness missing | Incomplete evidence, missing head or operator coverage | Reconcile the specific request; do not mark verified. |
| Old proof valid; live check stale | Historical proof verified, new protected write blocked | Refresh the required live check. |
| Head replaced after review | Prior review superseded | Inspect the new mapping and proof. |

Use the [task DAG](tasks.md) to verify these transitions with two clients,
two isolated teams, controlled service faults and a disconnected verifier.
Measure additional prompts and the time to identify an exception separately
from service latency. The founder pilot decision evaluates those observations;
it never changes the verifier's answer.
