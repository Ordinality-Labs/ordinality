# M5 task DAG: Proof-Carrying Changes and Agent Change Warrants

This DAG is ordered around the five-minute proof demo. The first engineering
wave is autonomous and starts with the demo fixture; hosted operations wait
until local demand is demonstrated. A task is complete only when its listed
artifacts, refusal cases, and verification commands pass.

## 1. Working rules

- Rust and dependency changes follow the repository's existing module
  ownership and M4 import rules. New APIs use module-qualified imports unless a
  root re-export is required.
- No task may weaken an existing M4 refusal, change the twelve-section capsule,
  or treat an estimate, transport digest, or missing witness as an affirmative
  result.
- Every task that changes Rust runs the targeted worker loop first and then the
  full local validation suite before merge.
- The specification PR itself changes only `docs/m5/`; it must not modify Rust,
  `docs/m4/`, lockfiles, or dependency policy files.
- Scratch files named `.m5*` and secrets are local-only and never staged.

## 2. DAG and waves

### Wave 0 — autonomous demo foundation (start here)

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M5-0.1 | Freeze the five-minute demo contract | none | M5-0.2, M5-0.3 | A deterministic Linux/PowerShell scenario with fresh repo/key store, positive agent change, negative out-of-scope change, copied-bundle offline verification, and explicit zero-mutation assertions for the negative case. | `ord init`, `ord agent`, proof create/verify transcript; run once with network unavailable. |
| M5-0.2 | Create the proof fixture corpus | none | M5-0.1, M5-0.3 | Canonical positive bundle plus one-field mutants for repository, previous state, policy, warrant, action, integration, durability, publication, and capsule bytes. Fixture names map to stable refusal codes. | `python3 -m unittest docs/m4/test_standalone_format.py`; fixture reader smoke test. |
| M5-0.3 | Write the PCC/ACW schema test plan | none | M5-0.1, M5-0.2 | Test matrix covering all eight evidence categories, resource bounds, unknown fields, truncation/trailing bytes, exact retry, stale writers, and required witness absence. | Review matrix against `docs/m5/requirements.md` and `design.md`. |

**Wave gate:** M5-0.1 must run end to end before hosted witness work or
performance tuning begins. The positive and negative outputs become the review
oracle for every later wave.

### Wave 1 — canonical records and core predicates

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M5-1.1 | Add `AgentChangeWarrant` signable record | M5-0.2 | M5-1.2, M5-1.3 | Implement `pqvcs/agent-change-warrant/v1` with bounded fields, canonical path ordering, profile-aware device signature, decode errors, and object-ID support. Reuse `Signable`/`SignedRecord`; do not add a second crypto provider. | `cargo fmt --all -- --check`; `bash scripts/check.sh --worker -p pqvcs-kernel -E 'test(agent_change_warrant)'`. |
| M5-1.2 | Define PCC envelope and refusal types | M5-0.2 | M5-1.1, M5-1.3 | Add a sans-I/O envelope model, digest domains, typed accepted/refused result, missing-dependency state, and stable `ERR_PCC_*`/`ERR_ACW_*` mappings. Unknown fields and malformed canonical order refuse before semantic evaluation. | `bash scripts/check.sh --worker -p pqvcs-server-core -E 'test(change_proof)'`. |
| M5-1.3 | Implement pure warrant enforcement | M5-0.2 | M5-1.1, M5-1.2 | Bind repository, run, workload, agent key, delegation, action, path, previous state, policy, result, window, and one-use key. Reuse `verify_delegation` and `delegation_covers`; cover exact retry and different-payload conflict. | `bash scripts/check.sh --worker -p pqvcs-kernel -E 'test(delegation) | test(agent_change_warrant)'`. |
| M5-1.4 | Compose the eight PCC decisions | M5-1.2, M5-1.3 | M5-1.5 | M5 core evaluator consumes typed M4 proof sections, policy result, integration result, warrant decision, durability, and publication facts. It returns first hard mismatch plus orthogonal `VerifierStatus`; missing evidence is incomplete. | `cargo clippy --locked --workspace --all-targets -- -D warnings`; focused `pqvcs-server-core` tests. |
| M5-1.5 | Define the read-only verifier contract | M5-1.2 | M5-1.4 | Verifier input/output JSON projection, exit codes, no-network/no-write behavior, resource budgets, and first-failure ordering. The contract is executable against M5-0.2 fixtures even before the CLI exists. | Fresh-process fixture runs with network disabled; `git diff --check`. |

### Wave 2 — proof construction and durability

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M5-2.1 | Build the proposal and previous-state snapshot | M5-1.2 | M5-2.2, M5-2.3 | Capture exact Ordinality view/change/tree/log position, path/object sets, intent digest, and Git observation from existing `Repo`, `OpIndex`, `wc::scan`, and Git mapping code. | `bash scripts/check.sh --worker -p pqvcs-cli -E 'test(proof) | test(git)'`. |
| M5-2.2 | Integrate policy and authorization evidence | M5-1.3, M5-1.4 | M5-2.1, M5-2.3 | Record policy bytes/digest, rule decisions, signed action, delegation, warrant, signer status, and exact refusal causes before mutation. | `cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings`; authorization mutant tests. |
| M5-2.3 | Capture deterministic integration evidence | M5-1.4 | M5-2.1, M5-2.2 | Bind merge engine/version, bases, conflict set, before/after trees, and integrated result. A conflict or stale base leaves no accepted result. | `bash scripts/check.sh --worker -p pqvcs-server-core -E 'test(merge) | test(change_proof)'`. |
| M5-2.4 | Add durable acceptance receipts | M5-1.4 | M5-2.5 | Capture operation/object writes, generation/fence receipts, data sync, directory sync, exact retry, stale-writer, and no-partial-publication outcomes using existing `StorageFs` semantics. | `bash scripts/check.sh --worker -p pqvcs-server-core -E 'test(storage) | test(offline_bundle)'`. |
| M5-2.5 | Wrap the existing offline bundle lifecycle | M5-1.4, M5-2.4 | M5-2.6 | Encode the outer envelope plus the M4 kind-2 capsule; stage, sync, reread, publish no-replace, sync parent, reread published bytes, and bind all receipts into the PCC result. | `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .`; offline bundle fault tests. |
| M5-2.6 | Emit the local proof artifact | M5-2.1, M5-2.2, M5-2.3, M5-2.5 | M5-2.7 | Add default `.ord/proofs/<proof-id>.ocp` placement, atomic temporary naming, digest output, and cleanup on refusal. No secrets are copied into the bundle. | Positive/negative M5-0.1 demo; `git diff --check`. |
| M5-2.7 | Integrate M4 handoff capability check | M5-1.4 | M5-2.5, M5-2.6 | Consume `evaluate_m5_handoff`/`verify_m5_handoff_packet` as build/evidence capability input. Keep performance qualification separate from per-change authorization. | `cargo test --locked -p pqvcs-evidence-gate-adapter m5_handoff`; `cargo run -q --locked -p pqvcs-build-firewall -- .`. |

### Wave 3 — independent verifier and CLI

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M5-3.1 | Implement offline bundle reader for PCC | M5-2.5 | M5-3.2 | Read outer envelope and inner capsule with bounded allocation, canonical-order checks, exact digest checks, and no network/store fallback. | Malformed/truncated/trailing/oversized corpus; `cargo fmt --all -- --check`. |
| M5-3.2 | Implement `ord proof verify` | M5-1.5, M5-3.1 | M5-3.3 | Fresh-process verifier command with human and stable JSON output, optional read-only object roots, exit status 0 only for affirmative complete proof. | `bash scripts/check.sh --worker -p pqvcs-cli -E 'test(proof_verify)'`; network-disabled run. |
| M5-3.3 | Implement `ord proof show` | M5-2.6 | M5-3.2 | Diagnostic projection that displays IDs, evidence statuses, warrant scope, publication, and first refusal without asserting acceptance from presentation data. | CLI snapshot tests and JSON shape tests. |
| M5-3.4 | Add independent verifier process test | M5-3.1, M5-3.2 | M5-3.5 | Producer exits; verifier runs in a separate process and directory; accepted result matches the producer's recorded result. | Positive copied-bundle verification from M5-0.1; no repository write check. |
| M5-3.5 | Add mutation and refusal corpus to CI | M5-0.2, M5-3.1 | M5-3.4 | Every one-field mutation reports the expected first code/field and never creates a publication. | `pwsh scripts/check.ps1 -CiStatic` or `scripts/check.sh`; targeted nextest filter. |

### Wave 4 — Git-first agent workflow

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M5-4.1 | Wire proof creation into `ord agent` and save flow | M5-1.3, M5-2.6 | M5-4.2, M5-4.3 | Existing run Delegation remains automatic; first proof-producing save creates an exact ACW, stores it as an object, references it from `ActionRecord.intent`, and reports the proof path. | `bash scripts/check.sh --worker -p pqvcs-cli -E 'test(agent) | test(save) | test(undo_run)'`. |
| M5-4.2 | Enforce out-of-scope refusal before mutation | M5-1.3, M5-4.1 | M5-4.3 | First uncovered path gets `ERR_ACW_SCOPE`, with no log/object/Git publication mutation and an agent-friendly next action. | Negative M5-0.1 demo; fault-injection and mutation-count assertions. |
| M5-4.3 | Bind Git colocation publication assurance | M5-2.1, M5-2.4, M5-4.1 | M5-4.2 | Record `GitSyncRecord`, observed branch/head, commit/tree IDs, ref, and mapping after durable acceptance; preserve existing drift and recovery behavior. | `bash scripts/check.sh --worker -p pqvcs-cli -E 'test(git) | test(proof)'`; Linux/Windows CLI walkthroughs. |
| M5-4.4 | Finish the five-minute demand-test harness | M5-3.4, M5-4.2, M5-4.3 | M5-4.5 | One command runs the positive, negative, copied-bundle, and timing checks; output is suitable for a founder/customer session. | Clean checkout run under five minutes; archive transcript and digests. |
| M5-4.5 | Add human-change path | M5-2.6, M5-3.2 | M5-4.4 | Device-signed changes produce PCC without ACW; policy can require ACW for automated actors only. | Human positive fixture plus agent-required-policy refusal. |

**Wave gate:** M5-4.4 is the product checkpoint. Do not start hosted witness
operations until the demo is repeatable with agent-heavy development teams.

### Wave 5 — witness and hosted extension points

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M5-5.1 | Map witness/quorum evidence into PCC | M5-2.5, M5-3.1 | M5-5.2 | Include exact `witness_quorum` and `witness_intake_reconciliation` evidence when policy requires it; preserve stale-clock and insufficient-intersection refusals. | Existing witness/quorum suites plus missing/stale evidence mutants. |
| M5-5.2 | Define hosted policy adapter boundary | M5-4.4 | M5-5.1 | Hosted policy returns signed portable policy bytes and decisions; local verifier remains complete without a network call. No retention service is required for local acceptance. | Adapter contract tests with network disabled. |
| M5-5.3 | Define hosted witness operations and retention | M5-4.4, founder F-02 | M5-5.2 | Paid-tier API/retention proposal, evidence expiry and export policy, tenant isolation, and replay semantics. This task cannot change the local proof grammar without a new spec. | Product/security review; no local implementation gate. |

## 3. External and founder tasks

These tasks are deliberately separate from autonomous engineering. They may shape
priorities, but they are not prerequisites for building or demand-testing the
local demo unless marked as a wave gate.

| ID | Owner | Task | Needed decision/output |
| --- | --- | --- | --- |
| F-01 | Founder/product | Approve the five-minute demo script, target agent-heavy teams, and success signal. | Written approval after M5-4.4; decide whether teams can explain a proof in a review. |
| F-02 | Founder/product + design partners | Decide which hosted policy, witness operations, and evidence retention features are paid. | Pricing/packaging boundary; no local feature may depend on it. |
| F-03 | Founder/sales | Run demand tests with at least three agent-heavy development teams. | Qualitative evidence about setup time, diagnostic quality, and willingness to pay for hosted operations. |
| F-04 | Founder/legal | Confirm product naming and claims around “proof,” “warrant,” and offline verification. | Copy/claims review; does not alter cryptographic predicates. |
| F-05 | Founder/operations | Supply any hosted witness/policy service constraints after local demand is established. | API, retention, tenancy, and incident requirements for Wave 5 only. |

## 4. Cross-wave verification gates

The following commands are the minimum repository gates for implementation waves:

```text
cargo fmt --all -- --check
cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings
cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --all-targets --no-default-features -- -D warnings
cargo deny --locked --all-features check
python3 scripts/check-action-pins.py
```

The final M5 implementation wave also runs `scripts/check.sh` on POSIX or
`pwsh scripts/check.ps1` on Windows. For this specification PR, the required
checks are exactly:

```text
python3 -m unittest docs/m4/test_standalone_format.py
git diff --check
```

Before staging or pushing, inspect `git status --short` and `jj diff --name-only`:
only `docs/m5/requirements.md`, `docs/m5/design.md`, and `docs/m5/tasks.md`
may be part of this specification change. `.m5*` files and secrets must not be
tracked.

## 5. Completion criteria

M5 engineering is complete when:

1. M5-4.4 passes repeatedly on Linux and Windows from a clean checkout;
2. AC-01 through AC-08 in `docs/m5/requirements.md` have recorded evidence;
3. the independent verifier accepts the positive bundle and refuses every
   required mutation with a stable first failure;
4. an out-of-scope agent change creates zero durable or Git publication
   mutations;
5. the local path works without hosted services and the paid boundary is
   documented; and
6. the full repository checks and document hygiene pass with no Rust/M4 changes
   in the M5 specification commit.
