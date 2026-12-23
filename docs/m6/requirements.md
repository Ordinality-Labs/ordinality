# M6 requirements: Hosted operations for proof review

**Status:** initial draft; implementation gated on M5 demand, not a launch decision.
**Repository:** `Ordinality-Labs/ordinality`
**Scope:** one team reviewing agent changes in one existing Git repository at a
time. See the [design](design.md) and [task DAG](tasks.md).

M5 answers **why was this exact change accepted?** M6 lets a reviewer answer
that question across a queue of agent changes, spot the exceptions, and take
the evidence away. A team pays to distribute policy, operate witnesses, keep
evidence and coordinate reviews. Nobody pays to check the answer.

## 1. Entry gate and product boundary

**R1. Founder gate: no hosted implementation on a demo alone.** Drafting this
specification is not a GO. Before Wave 0, record all three inputs from the
[M5 founder tasks](../m5/tasks.md) and [demand-test kit](../m5/demand-test-kit.md):

1. **F-01:** written founder approval of the script, audience and success
   signal after a passing M5-4.4 implementation run of the five-minute
   Ordinality Proof demo. A harness self-test is not product evidence.
2. **F-03 evidence:** a portfolio GO under the kit's section 5. At least three
   qualified teams complete the demo and interview. At least 60% (round up,
   minimum two) pass with at least 10/12 and full comprehension and commitment
   scores. At least two make concrete pilot commitments and at least two
   explicitly accept the boundary and prioritize a paid hosted capability.
3. **F-02:** written founder/design-partner packaging decision naming the paid
   operations and pilot priorities, including where shared review fits.
   Review interest alone cannot replace the kit's hosted-value signal.

Missing evidence, a NO-GO or an unresolved paid boundary stops M6 engineering.
Return to M5 testing or revise the proposed scope; do not infer approval from
this PR, a passing test suite or a prospective customer's interest.

**R2. Free and open means independently useful.** The local `ord` CLI, Git
colocation and sync, Proof-Carrying Change (PCC) creation, Agent Change
Warrant (ACW) issuance and enforcement, policy evaluation, local evidence
storage, proof inspection and offline verification stay free and open.
No account, subscription check, hosted key, daemon, upload or new per-change
confirmation is required for the M5 local flow. A repository may explicitly
require witness evidence; lack of payment never changes the predicate or
prevents use of compatible evidence obtained elsewhere.

**R3. Preserve the M5 contracts.** Keep the [six-step demo](../m5/demo-contract.md),
[read-only verifier](../m5/verifier-contract.md), eight evidence categories,
one-use ACW, signed action and delegation, and M4 kind-2 capsule with twelve
sections. A team role, review, Git author string, transport digest or hosted
response cannot authorize a change. No hosted service may issue an agent's
warrant, hold its device key, move a Git ref or write the local operation log.

## 2. Enrollment and hosted policy distribution

**R4. Opt in once per repository.** Show the team, repository identity,
target, trusted publisher, requested operations and data to be shared before
enrollment. Separate permission to publish policy, submit evidence, review,
export and administer retention. Check team and repository scope on every
operation, including retries and downloads. Revocation stops further access;
disabling sync stops transfers without deleting local proofs or silently
relaxing repository policy.

**R5. Distribute, do not decide remotely.** An authorized publisher distributes
signed, immutable policy versions. A second client can fetch or import the
same bytes, verify the configured authority, scope, epoch and digest, preview
the rule changes and activate the version atomically. An identical retry is
inert. Reject unauthorized changes, rollback, same-epoch divergence and stale
writers without changing the active policy. Restoring older rules requires a
new authorized epoch.

**R6. Pin the decision.** Bind each proposal, ACW and PCC to the exact policy
used. A changed pin before acceptance requires reevaluation and, for an agent,
a matching new warrant. Show the last verified version separately from sync
health. An outage cannot replace a policy with defaults. A cached policy may
serve a new operation only when its local rules permit it; absent required
current evidence blocks that operation, not verification of an earlier proof.

## 3. Hosted witness operations and quorum receipts

**R7. Deliver evidence, not a success flag.** For an enrolled target, collect
and return the exact signed publication note, pinned roster context, operator
evidence, chain links and any required strict per-head evidence. Count distinct
eligible operators under the existing M4 rules, not signatures, keys, retries
or service replicas. Bind the receipt to the exact publication and retain its
verifiable bytes in the M5 evidence path. No new trust root comes from hosting.

**R8. Separate historical proof from live protection.** Require the existing
freshness, quorum and intersection checks before a protected write. A timeout,
unknown clock, insufficient coverage or conflict never lowers the threshold or
produces an affirmative receipt. Expose the missing condition and recovery
action. Exact retries recover the durable result without a second publication.
A historical proof does not become invalid just because a witness is now down,
nor can yesterday's receipt establish readiness for a new write.

## 4. Evidence retention and export

**R9. Keep only selected evidence.** Show what a proof and its dependencies
can disclose, including paths and embedded content. Require explicit selection
of the retention scope and term, not an implicit repository mirror. Reject
out-of-scope or over-budget submissions. Never collect private keys, agent
transcripts or unrelated working files. Report stored only after durable
reread. A failed archive upload does not undo local acceptance.

**R10. Make exit practical.** Before enrollment show retention, deletion and
post-cancellation export deadlines. Allow authorized export through the stated
window without renewal. Enforce expiry on stored copies and derived review
data, record deletion outcomes and prevent retries from resurrecting expired
rows. Distinguish an expired archive from a refused proof. Keep downloaded
copies usable indefinitely without service access.

**R11. Export a complete, portable set.** Deliver original `.ocp` bytes,
required read-only objects (including referenced policy and witness evidence)
and a bounded inventory with identities, sizes and digests. A fresh,
disconnected process must reproduce the same M5 result with the same explicit
inputs. Missing dependencies must be identified, never silently skipped or
replaced by URLs. Verification of the export format remains free and open.

## 5. Team review for agent-heavy repositories

**R12. Review exceptions first.** In a shared queue, group repeated deliveries
by exact proof and filter by target, run, policy version and outcome. Show
who delegated what, allowed versus changed paths, policy decisions, integration
result, durable receipt, Git mapping and witness coverage. Distinguish a human
change without an ACW from an agent missing one. Display the first failed
binding, stable code and one next action without requiring log inspection.

**R13. Keep review separate from proof.** A reviewer can claim an item,
request follow-up or mark it reviewed and hand it to a teammate. Record actor,
subject and revision; preserve earlier history. A changed head or proof needs
fresh review. Neither a review nor a successful upload changes verifier
status, consumes a warrant or merges a PR. Routine in-scope agent work adds
no mandatory human approval. Link back to the team's existing forge.

## 6. Acceptance criteria

| ID | Acceptance criterion | Evidence |
| --- | --- | --- |
| AC-01 | R1: founder records F-01, the portfolio GO and F-02 before implementation. | Dated decisions and redacted scorecard totals linked to the implementation-mode transcript. |
| AC-02 | R2-R3: standalone and colocated local paths work without enrollment, during outage and after cancellation. | Linux and Windows M5-4.4 runs within 300 seconds; same-run `ERR_ACW_SCOPE` with zero mutations; identical copied-proof JSON. Separate standalone human and agent runs. |
| AC-03 | R4: two teams cannot read, write, replay or export each other's evidence, even with identical proof IDs. | Denied cross-team, wrong-repository and revoked-role operations; no data disclosed or state changed. |
| AC-04 | R5-R6: two clients converge on one signed policy; a race cannot land a stale proposal. | Active pins before and after replay, rollback, fork, invalid signature, offline import, outage and mid-run update. |
| AC-05 | R7-R8: a quorum receipt replays offline; a duplicated operator, missing strict head or stale live check cannot satisfy protection. | Positive receipt bytes, negative decision matrix and retry trace with one durable publication. |
| AC-06 | R9-R10: archive acknowledgement survives restart; expiry and cancellation follow the disclosed terms. | Quota, interrupted write, retry, last allowed export, first denied read and deletion records using a controlled service clock. |
| AC-07 | R11: a second machine verifies an export without the producer, checkout or host. | Original and exported verifier JSON and exit codes; missing object is incomplete, altered evidence is not accepted. |
| AC-08 | R12-R13: two reviewers distinguish accepted, incomplete, refused and superseded work and hand off an exception. | Queue and audit trace for duplicate submissions, conflicting updates and a replacement head; unchanged proof bytes and Git refs. |
| AC-09 | R2-R13: a pilot team can explain one change and its exception, then leave with independently verifiable evidence. | Rehearsal and founder-reviewed pilot record, including prompt count, unresolved friction and a paid continuation decision. |

## 7. Non-goals

M6 is not a Git forge replacement, source host, merge queue, agent runtime,
public witness network or new identity system. Cross-repository transactions,
multi-repository warrants and atomic multi-repository policy rollout require
separate later demand and design. No new proof grammar, mandatory always-online
mode, pricing schedule, compliance certification or availability promise is
implied by this draft.
