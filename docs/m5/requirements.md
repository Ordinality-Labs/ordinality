# M5 requirements: Proof-Carrying Changes and Agent Change Warrants

**Status:** formal product specification
**Repository:** `Ordinality-Labs/ordinality`
**Scope:** the local, Git-first M5 slice. M5 keeps the existing Ordinality
repository, signed operation log, agent runs, Git bridge, and M4 evidence
contracts. It adds a proof artifact for one accepted change and a narrow
warrant that makes an agent's authority explicit.

M5 is successful when an agent-heavy team can answer one question without
calling a service: **why was this exact change accepted, under which authority
and policy, and what durable state was published?** The answer is a portable
proof bundle that a second process can verify from bytes alone.

## 1. Product boundary and terms

**R1. M5 scope is locked.** M5 shall deliver Proof-Carrying Changes (PCC) and
Agent Change Warrants (ACW). A full GitHub or forge replacement, a public
witness network, cross-repository transactions, and hosted multi-tenant control
planes are deferred.

**R2. Local-first commercial boundary.** The local `ord` CLI, Git colocation,
proof creation, and offline verification remain free and open. Hosted policy
management, hosted witness operations, and hosted evidence retention are paid
capabilities and are represented in M5 only by portable evidence and explicit
extension points.

**R3. Existing M4 contracts remain authoritative.** M5 shall use the canonical
wire and error rules in `docs/m4/`, the kind-2 capsule and twelve proof sections
implemented by `capsule.rs`/`offline_bundle.rs`, the orthogonal verifier status
in `verify.rs`, and the M4 handoff report. M5 shall not reinterpret a transport
digest as a trust anchor or turn incomplete evidence into success.

The following terms are normative:

- **Repository identity** is the Ordinality repository ID plus format, object
  hash algorithm, signature profile, and the authority/target log identifiers
  needed by the supplied proof.
- **Previous authoritative state** is the exact Ordinality revision/view/tree
  and authoritative log position from which the proposal was evaluated. In a
  colocated repository it also includes the observed Git head and mapping
  record, when Git was part of the operation.
- **Proposed change** is the canonical change, path set, input object IDs,
  output tree/object IDs, and user or agent intent that the signer approved.
- **Integrated result** is the deterministic merge/check result and resulting
  tree, including the merge engine/version and conflict outcome.
- **Durable acceptance** is the successful append/publication receipt after
  the operation log, object store, and required directories have been
  synchronized according to their owners' contracts.
- **Publication assurance** is evidence that the accepted result was exposed at
  the requested local publication target, such as a Git commit/ref mapping or
  a local Ordinality head. It may include witness/quorum evidence when policy
  requires it.

## 2. Proof-Carrying Change requirements

**R4. One proof per accepted change.** Every M5 change acceptance shall produce
one self-contained proof bundle with a stable schema identifier, a bundle ID,
and a SHA-384 transport digest. The bundle shall identify the exact change and
shall be independently readable after the command returns.

**R5. Canonical envelope.** The M5 envelope shall use a deterministic,
length-delimited canonical encoding. Field order, integer widths, byte-string
handling, identifier algorithm, and list ordering shall be specified in the
M5 wire appendix before implementation. JSON is a diagnostic projection only;
it is never the signed or hashed representation.

**R6. Repository binding.** The bundle shall carry and bind:

1. repository ID and repository format;
2. object hash algorithm and signature profile;
3. authority journal ID and target log ID when applicable;
4. the exact previous authoritative revision/view/tree and log position; and
5. the Git head, branch, and Ordinality-to-Git mapping when a Git bridge was
   active.

A verifier shall refuse a bundle whose facts belong to another repository or
whose previous state is not the state named by the proposal.

**R7. Proposed-change binding.** The bundle shall include the canonical change
ID, parent IDs, path set in byte-wise canonical order, input and output object
IDs, description/intent digest, and the agent run/delegation references when
an agent acted. The output tree/object IDs shall hash to the bytes supplied in
the bundle or to the independently available local objects named by the
bundle.

**R8. Policy evidence.** The bundle shall include the policy ID, policy epoch or
version, policy bytes or a content-addressed evidence reference, and the exact
rule decisions used for this change. A policy reference without the bytes or a
verifiable retained evidence object is incomplete and cannot produce an
affirmative result.

**R9. Authorization evidence.** The bundle shall include the signed action,
its signer identity, any delegation entry it names, the authorization decision,
and the machine-readable reason set. Human-readable text may accompany the
reason set but cannot replace it.

**R10. Integrated-result evidence.** The bundle shall include the merge engine
ID/version, all maximal bases used, the before/after tree IDs, conflict status,
and the exact integrated result. A conflict, ambiguous base, or engine/version
mismatch is a refusal and never an accepted proof.

**R11. Durable-acceptance evidence.** The bundle shall include the operation
ID/log position, object IDs written, compare-and-publish generation/fence
receipts where the M4 storage seam exposes them, and the directory/data sync
facts required by the owning adapter. A command that returns before these
facts are durable shall not emit an accepted PCC bundle.

**R12. Publication assurance.** The bundle shall include the local publication
kind and its exact evidence. For a local Ordinality head this is the accepted
head and land receipt. For Git colocation this is the Git commit/tree/ref and
Ordinality mapping record, with the observed pre-publication head. If a policy
requires witness coverage, the bundle shall include the witness-quorum and
strict-witness evidence; missing required evidence is incomplete.

**R13. Offline independence.** `ord proof verify` shall verify a bundle with no
network, server, hosted account, wall clock, or mutable repository write. It
shall reconstruct repository identity, previous state, proposed change, policy,
integration, authorization, durability, and publication assurance from the
bundle and explicitly supplied read-only local objects.

**R14. Fail-closed acceptance.** Any malformed bytes, unknown required field,
wrong scope, stale previous state, missing policy, invalid signature, warrant
mismatch, merge conflict, stale writer, failed durability step, publication
race, missing required witness evidence, or resource limit shall return a
refusal. A refusal shall not publish a change or claim an accepted proof.

**R15. Low-friction diagnostics.** Every refusal shall expose a stable code,
field or path, and one next action. The out-of-scope path case shall name the
first uncovered path and the matching warrant/delegation rule that was
expected. Diagnostics shall be suitable for an agent retry without scraping
prose.

**R16. Bounded verification.** Bundle bytes, section items, path counts, object
counts, and proof work shall be bounded before allocation. M5 shall inherit the
M4 capsule limit of 256 MiB and 65,536 framed items unless a smaller caller
budget is selected.

## 3. Agent Change Warrant requirements

**R17. Warrant purpose.** An ACW is a device-authorized, one-use authorization
for one exact proposed agent change. It narrows the existing run Delegation;
it does not replace the Delegation, the signed `ActionRecord`, or the M4
policy checks.

**R18. Warrant contents.** `pqvcs/agent-change-warrant/v1` shall bind, in a
canonical signed record:

- warrant ID and nonce;
- repository ID and target branch/log;
- delegation entry ID, agent run ID, agent Key_ID, and delegator Key_ID;
- action type (M5 initially requires `Land`);
- canonical repository-relative path list;
- previous authoritative revision/tree and proposed result/tree digests;
- policy ID and policy epoch;
- issuance time, expiry, and maximum one-use window; and
- the device signature over the complete warrant body.

The resulting agent `ActionRecord` shall retain its existing delegation and run
fields and reference the warrant as its intent attachment. The agent signature
on that action remains the proof that the agent fulfilled the warrant.

**R19. Warrant enforcement.** A change may enter integration only after the
local verifier checks the device signature, profile, repository, branch/log,
run, agent Key_ID, action type, path coverage, previous-state digest, policy
digest, result digest, time window, and one-use nonce. Enforcement shall reuse
`verify_delegation`/`delegation_covers` semantics: exact run and workload, an
allowed action, and a pattern covering every path.

**R20. One-use and stale-writer rules.** The durable acceptance key shall include
the repository, warrant ID, and proposed result digest. Replaying the exact
accepted warrant returns the original receipt where the owner contract permits
exact retry; reusing it for a different result, branch, policy, or path set is
a typed conflict. A stale previous state is refused before publication.

**R21. Human changes.** Human/device-signed changes may omit an ACW, but they
must still produce a PCC bundle with the same eight evidence categories. A
policy may require warrants for all automated actors without changing the
human path.

**R22. Agent ergonomics.** `ord agent` shall continue to create the existing
run-scoped Delegation and environment. Outside the active agent run, the
delegating device issues an exact path/result warrant through the local
Device_Key via `ord proof warrant` without allowing the agent to mint or
broaden a warrant; inside the run, `ord proof create --warrant <PATH>`
verifies the device-signed warrant, stores it as an ordinary content-addressed
object, and attaches it to the proof. An agent should not need to manage a
private key file or copy a signature by hand.

## 4. Git-first workflow requirements

**R23. Colocation remains additive.** `ord git colocate`, `ord git sync`,
`ord status`, `ord save`, and `ord verify` shall keep their current meanings.
PCC adds evidence and diagnostics; it does not require a daemon or replace Git.

**R24. No hidden Git mutation.** Proof construction may inspect Git, but a Git
ref/commit publication is allowed only after the Ordinality acceptance and its
durability facts are complete. An interrupted operation leaves the existing
checkout and bridge recovery markers for the current M4/M3 recovery path.

**R25. Portable proof location.** The default local location is
`.ord/proofs/<proof-id>.ocp`. A proof may be copied beside a Git commit or
attached to a review without copying private keys. The bundle must remain
verifiable after the repository is moved or the working tree is absent.

## 5. Acceptance criteria

| ID | Acceptance criterion | Evidence |
| --- | --- | --- |
| AC-01 | A clean, in-scope agent change is accepted and emits one PCC bundle plus a valid ACW. | End-to-end demo transcript, bundle digest, `ord proof verify --json` success. |
| AC-02 | A path outside the ACW is refused before durable acceptance or Git publication. | Negative transcript with stable code, path, and zero publication mutations. |
| AC-03 | A second verifier reconstructs all eight evidence categories using only the bundle and read-only inputs. | Offline verifier run with network disabled and a fresh process. |
| AC-04 | Mutating repository identity, previous head, policy, warrant, integrated tree, receipt, or publication bytes produces a refusal naming the first failed binding. | One-field mutation corpus and exact diagnostics. |
| AC-05 | A crash or publication race cannot leave an accepted proof claiming a non-durable or unpublished result. | Storage fault and no-replace publication tests using the M4 storage seams. |
| AC-06 | Colocated Git and standalone repositories both produce and verify PCC bundles. | Linux and Windows CLI walkthroughs; `ord git mapping --json` is consistent with the bundle. |
| AC-07 | The local path remains usable without hosted services; hosted policy/witness/retention are separable paid extensions. | Offline run with network unavailable and a product boundary review. |
| AC-08 | Existing M4 standalone-format tests and document hygiene remain green, with no Rust or M4 source changes in the specification PR. | Required commands in `tasks.md` and clean diff. |

## 6. Five-minute Ordinality Proof demo definition of done

The demo starts from a fresh temporary repository and disposable local key
store. It is scripted for Linux and PowerShell with the same logical steps and
uses no network service.

1. Initialize a Git-colocated Ordinality repository and record the repository
   ID, current authoritative revision/tree, and policy digest.
2. Run `ord agent --name demo -- <agent command>` where the command changes one
   allowed file and exits successfully.
3. Run the proof-producing save/sync flow. The command reports the warrant ID,
   proof path, proof digest, durable receipt, and Git mapping.
4. In a fresh process, run `ord proof verify <proof path> --trust-anchors .ord/signers --evaluation-time <ms> --json`. The output
   reports `accepted: true` and the eight reconstructed decisions.
5. Run a second agent attempt that changes one path outside the warrant. It
   exits nonzero before acceptance and prints a stable out-of-scope code with
   the path and suggested warrant scope. No new Ordinality head, Git commit,
   or publication receipt is created.
6. Copy the accepted proof to a verifier-only directory, remove network access,
   and verify it again using only the proof and explicitly named read-only
   objects. The result is identical.

The demo is done only when all six steps complete in five minutes on a clean
checkout, the positive and negative cases are both present, the independent
verification succeeds, and the negative case has zero durable/publication
mutations. A timing miss is a product signal for the ergonomics work; it does
not justify weakening the proof or authorization predicates.

## 7. Non-goals and deferrals

The following are outside M5 and must not appear as hidden prerequisites:

- replacing GitHub, GitLab, or another forge;
- a public witness or transparency network, gossip protocol, or hosted quorum
  service;
- cross-repository atomic transactions or multi-repository warrants;
- server-side policy execution as a requirement for local acceptance;
- hosted evidence retention as a requirement for offline verification;
- broad workspace sandboxing, hardware-backed keys, or a new identity model;
- changing the M4 wire table, twelve capsule sections, storage contract,
  witness semantics, or build-firewall trust boundary in this documentation
  change;
- marketing, compliance, cryptographic certification, or a release claim.

These deferrals may be revisited after demand-testing the five-minute demo.
