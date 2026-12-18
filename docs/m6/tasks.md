# M6 task DAG: Hosted operations for proof review

**Status:** initial draft. No founder gate is marked passed. This plan starts
after M5 demand testing, not alongside it. See the [requirements](requirements.md)
for AC-01 through AC-09 and the [design](design.md) for ownership and failure
semantics.

## 1. Working rules

- The first engineering task depends on **G0**. Within a wave, run rows in
  parallel only when their prerequisites hold. Each wave gate joins all rows
  in that wave. A failed gate stops its dependents.
- M5 task IDs refer to [M5's DAG](../m5/tasks.md). Check the actual M5-5.1
  through M5-5.3 deliverables at the named dependencies. This draft does not
  assert that those interfaces or the demo have shipped.
- Keep proof and warrant formats, refusal order, module ownership and trust
  boundaries intact. A missing dependency is not success. No service code,
  pilot enrollment, pricing change or infrastructure spend in this spec PR.
- A task needs its artifact, positive and negative evidence and the indicated
  checks. Command labels refer to section 4. Archive redacted transcripts,
  input pins, exit codes and before/after state, not customer data or keys.

## 2. Founder and external gates

| Gate | Owner and prerequisites | Required decision and stop rule |
| --- | --- | --- |
| **G0: demand GO** | Founder/product and design partners; M5-4.4, F-01, F-03 results and F-02 | Record the passing implementation demo, written F-01 approval, [portfolio scorecard](../m5/demand-test-kit.md) totals meeting R1 and written F-02 paid scope. Missing or NO-GO: return to M5, no M6 implementation. AC-01. |
| **G1: pilot terms** | Founder/operations and legal; Wave 0, M5 F-04/F-05 inputs | Approve pilot data classes, operator independence and custody, retention/deletion and cancellation export windows, service limits, incident owner and permitted claims. If unresolved, no real tenant data or hosted pilot. |
| **G2: pilot decision** | Founder/product with pilot reviewers; M6-4.2 | Record continue, revise or stop with evidence of comprehension, friction, paid priority and export success. No automatic general release or expansion into a forge. AC-09. |

These are decisions, not test results. A founder may narrow scope by revising
the draft and its acceptance criteria, not by silently dropping a failed check.

## 3. DAG and waves

### Wave 0 - freeze the two-client scenario

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M6-0.1 | Freeze the local baseline | G0 | M6-0.2 | Record clean standalone and colocated human/agent proofs, the same-run scope refusal and copied-proof JSON. No hosted configuration. AC-02. | `DEMO`, `LOCAL`; compare mutation counters and digests. |
| M6-0.2 | Specify hosted fixtures and limits | G0, M5-5.3 | M6-0.1 | [Hosted fixture and limits contract](hosted-fixture-contract.md): two clients in one team, a second isolated team, pinned policy versions, a witness roster, controlled service time, access matrix and failure schedule. Include exact expected outcomes and a pilot data inventory. AC-03 through AC-08. | `SPEC`; review the fixture matrix against design sections 2-6 and M5-5.3. |

**W0:** both artifacts reviewed. Use synthetic data until G1. A self-test can
exercise a fixture but cannot satisfy G0, M6-0.1 or the final rehearsal.

### Wave 1 - establish shared contracts

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M6-1.1 | Enroll and isolate a repository | W0 | M6-1.2 | Preview and pin scope, grants and transfer choices. Verify access on reads, writes, jobs and retries. Deny cross-team IDs and revoked roles without revealing existence. Disable sync without changing local policy. AC-02, AC-03. | `TEAM scope`, `LOCAL`; inspect the no-transfer trace. |
| M6-1.2 | Define portable adapter contracts | W0, M5-5.1, M5-5.2 | M6-1.1 | Version and bound policy, witness, inventory and review messages. Reject unknown/duplicate fields, over-limit input, wrong pins and JSON presented as proof bytes. No M4/M5 format changes. AC-04, AC-05, AC-07. | `TEAM contracts`, `CORE`, `SPEC`; compare M5 fixture verdicts. |

**W1:** both rows pass with no hosted dependency in the local verifier.
Resolve any missing M5 extension point before proceeding.

### Wave 2 - deliver independent hosted operations

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M6-2.1 | Distribute signed policy | W1 | M6-2.2, M6-2.3 | Publish, sync, import and activate a verified policy on both clients. Preserve the prior pin on interruption, rollback, fork or wrong signer. Refuse a stale proposal after an epoch race. AC-04. | `TEAM policy`, `LOCAL`; compare both pins and the earlier proof offline. |
| M6-2.2 | Operate witnesses and issue receipts | W1 | M6-2.1, M6-2.3 | Collect exact notes, strict heads and links for the pinned roster. Test duplicate operators, split heads, lag, intersection failure, key rotation and restart after durable write. Recover the same receipt; no duplicate publication. AC-05. | `TEAM witness`, `CORE`; replay historical evidence with live checks unavailable. |
| M6-2.3 | Retain selected proof sets | W1 | M6-2.1, M6-2.2 | Stage, verify, persist and reread only selected objects. Exercise quota, stale writer, lost acknowledgement, exact retry and conflicting payload. Enforce scoped expiry and restore without resurrection. AC-03, AC-06. | `TEAM archive`, `CORE`; compare stored inventory, audit and local state. |

**W2:** all three operations pass independently, including outage and recovery.
Use the same publication and policy pins for the integrated scenario.

### Wave 3 - let reviewers inspect and leave

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M6-3.1 | Export and replay a retained change | W2 | M6-3.2 | Export the original PCC, policy, receipt and object closure through cancellation cutoff. Refuse an incomplete inventory. Replay in a new disconnected process; test missing and mutated objects, unsafe names and denied late export. AC-06, AC-07. | `TEAM export`, `REPLAY`; compare JSON, exit codes and zero writes. |
| M6-3.2 | Build the shared exception queue | W2 | M6-3.1 | Group duplicates, filter by run and policy, distinguish reports from verified proofs, show scope and next action. Two reviewers claim, hand off and resolve a stale update. A new head supersedes rather than inherits review. AC-08. | `TEAM review`; compare audit revisions, original proof digest, warrant use and Git refs. |

**W3:** both rows pass. Trace one review to the exact exported proof and
verify that a refusal report has no accepted artifact.

### Wave 4 - rehearse, then evaluate the pilot

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M6-4.1 | Rehearse the complete exit path | W3 | none | On Linux and Windows run the free baseline, enroll synthetic clients, update policy, witness, retain, review, cancel, disconnect and verify. Repeat the local path without service access. No extra local prompts or changed M5 decisions. AC-02 through AC-08. | `TEAM journey`, `DEMO`, `REPLAY`, `FULL`; compare outage and unenrolled traces. |
| M6-4.2 | Run the founder-approved pilot | M6-4.1, G1 | none | An authorized team explains an accepted change, identifies a refused path, hands off review and verifies an export without the host. Record extra prompts, time to identify the exception, setup burden and willingness to continue paying for operations. AC-09. | Observe the walkthrough, check `REPLAY` results and submit redacted evidence to G2. |

## 4. Verification commands

**SPEC - run now from the repository root.** These are regression and
document checks, not M6 feature tests or demand evidence.

```text
python -m unittest docs/m4/test_standalone_format.py
python -m unittest docs/m5/test_demo_contract.py
cargo run -q --locked -p pqvcs-build-firewall -- .
git diff --check
git diff --cached --check
git status --short
git diff --cached --name-only
```

The specification commit contains only `docs/m6/requirements.md`,
`docs/m6/design.md` and `docs/m6/tasks.md`. Do not stage `.m6spec*` scratch
files. Review the staged paths and the branch diff before pushing.

**LOCAL and CORE - implementation regressions.** Run the Python verifier
contract and the relevant package worker loop. For each changed Rust package
also select its new tests; existing regressions alone are not feature coverage.

```sh
python -m unittest docs/m5/test_verifier_contract.py
bash scripts/check.sh --worker -p pqvcs-cli -E 'test(proof) | test(agent) | test(git)'
bash scripts/check.sh --worker -p pqvcs-server-core -E 'test(change_proof) | test(witness_quorum) | test(witness_intake_reconciliation) | test(offline_bundle)'
```

**TEAM - proposed implementation tests, not present in this draft.** Each
row adds its scenario to the `pqvcs-server-sim` integration suite using the
fixture contract from M6-0.2. Substitute the row's scenario for `NAME`. Require
nonzero selected test counts. Use real adapter, CLI and storage integration
checks alongside simulation for I/O and crash claims.

```sh
bash scripts/check.sh --worker -p pqvcs-server-sim -E 'test(m6_NAME)'
```

**DEMO - implementation mode only.** Build the candidate and run the native
wrapper for each platform. Require the six-step oracle and actual network
isolation, not `--mode self-test`.

```text
cargo build --locked -p pqvcs-cli
bash scripts/m5-demo-contract.sh --ord target/debug/ord
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe
```

**REPLAY - implementation acceptance.** After export, run in an isolated,
read-only directory with the candidate `ord` on PATH. Use the first form for
a self-contained proof and the second for the external-object case. Supply
the same explicit evaluation time if the original verification required it.

```text
ord proof verify change.ocp --json
ord proof verify change.ocp --object-root objects --json
```

**FULL - repository validation.** Run `scripts/check.sh` on POSIX or
`pwsh scripts/check.ps1` on Windows before merging implementation changes.
Keep the worker and simulation results separate from the platform runs.

## 5. Completion criteria

M6 is complete when G0 and G1 are documented, all engineering rows have
passing evidence, AC-01 through AC-09 are accounted for, and G2 records a
decision to continue. A revise or stop decision is a valid pilot outcome,
not release approval. No completion claim changes the free local boundary.
