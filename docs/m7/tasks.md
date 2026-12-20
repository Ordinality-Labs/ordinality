# M7 task DAG: Production hardening for hosted proof review

**Status:** implementation backlog for the [requirements](requirements.md)
and [design](design.md). One SCRUM epic, 26 tasks in five waves. No task,
approval, audit, platform run or external deployment is marked complete here.

## 1. Working rules

- Work on generated data in authorized disposable environments only. Protect
  the [M6 fixture contract](../m6/hosted-fixture-contract.md), [M5 verifier](../m5/verifier-contract.md)
  and M4 legacy vectors. Do not treat synthetic operator IDs as production
  independence, or a test issuer as external consent.
- `Wn` joins **all** tasks of wave n. A row starts only after its listed
  prerequisites. `None` means no task dependency. The Jira plan expands
  each join to task IDs; decisions are gates, not extra Jira tasks.
  Parallel entries are scheduling hints, not permission to edit the same
  registry, manifest or fixture concurrently. One integrator owns shared
  registration; keep independent module and test files per row.
- Deliver the named artifact, positive and negative cases and section 4
  checks. Record revision, dirty-input digest if applicable, platform,
  configuration, selected counts, exit codes, before/after state and redacted
  evidence references. Zero tests, skips, environment-only isolation,
  successful transport alone or a harness self-test cannot pass a feature.
- A failed check blocks its join. Fix under the owning row, repeat affected
  tests and independently recheck changed audit coverage. Changing the
  candidate invalidates affected evidence; never silently transfer a sign-off.

## 2. Founder and external gates

| Gate | Owner and prerequisites | Required decision and stop rule |
| --- | --- | --- |
| **G0: engineering scope** | Founder; this M7 scope and [M6 evidence](../m6/g2-pilot-evidence.md) | Engineering on synthetic data is in scope. G2 is pending, not a historical continue decision. No external data, spending or launch authority. |
| **G1: external terms** | Founder, operations, legal and named tenant; M7-1.3 and M7-3.2 evidence | Require every [external checklist](../m6/g1-pilot-terms.md#9-external-admission-checklist) item, signed terms and tenant acceptance for the exact revision. Missing approval keeps external admission closed, not synthetic tests blocked. |
| **G2: pilot disposition** | Founder; M6 pilot record plus verified M7 gap closures | Record continue, revise or stop separately from the engineering verdict. No recommendation, Jira state or test result substitutes for a decision. Pending, revise or stop blocks external rollout. |
| **G3: named rollout** | Release owner, operations and security; W4 engineering pass, G1, G2 continue | Require explicit cohort, build, term digest, operator evidence, monitoring window, abort authority and exit plan. No automatic promotion. M8 separately decides the 1.0 freeze. |

### Deferred evidence ledger

Source: `m6-deferred-notes.md` in the owner's `ord-agent-runs` state directory,
cross-checked with [G2](../m6/g2-pilot-evidence.md). These are **reported
M6 results**, not M7 passes. The two SCRUM-256 entries describe one work item.

| Source | Remaining obligation | M7 owners |
| --- | --- | --- |
| SCRUM-252, M6-2.1 | Prior independent policy review reported clean. Retain its reference; check integrated policy/rotation changes, not a fictitious open bug. | M7-2.1, M7-4.1 |
| SCRUM-253, M6-2.2 | Third independent read-only review after the three Medium fixes was skipped. Verify the fixes on the integrated receipt path. | M7-2.3, M7-4.1 |
| SCRUM-254, M6-2.3 | Durability fixes reported passing; decoded repository check still open. Cover `HF-ACC-02` and rerun durability faults. | M7-0.1, M7-2.2, M7-4.1 |
| SCRUM-255, M6-3.1 | Skipped independent export review; exact witness mismatch not reachable from the old local producer. Require a real new protected proof and a targeted contradictory variant. | M7-2.4, M7-3.1, M7-4.1 |
| SCRUM-256, M6-3.2 | Skipped independent queue review and incomplete full-CI evidence. Recheck concurrency, subject isolation and audit after integration. | M7-2.1, M7-4.1, M7-4.3 |
| SCRUM-257, M6-4.1 | Windows `ERR_PCC_NONCANONICAL at proposal.paths` and `ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE`; Linux success does not qualify Windows. | M7-0.2, M7-0.3, M7-3.5, M7-4.3 |
| SCRUM-258, M6-4.2 | Synthetic walkthrough only. Close missing Git and witness binding, require real isolation, preserve pending G2 and distinguish external G1. | M7-1.3, M7-1.5, M7-3.1, M7-3.5, M7-4.4 |

## 3. DAG and waves

### Wave 0 - close baseline gaps and freeze fixtures

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M7-0.1 | Reject foreign proof sets before archive intake | None | M7-0.2 to M7-0.5 | In `hosted_archive::prepare_proof_set` compare the decoded repository ID with `input.scope.repository.repository_id` and enforce design 2.1 across intake and retry. `CLIENT-B1` submitting `PROOF-A-1-COPY` to beta gets `host-deny-scope`; zero staged objects, inventory entries, quota changes or audit payload bytes. Mutate each pin independently; matching intake and inert retry still work. AC-03, AC-04, AC-14. | `ARCHIVE`, `CORE` |
| M7-0.2 | Fix Windows proposal path canonicalization | None | M7-0.1, M7-0.3 to M7-0.5 | Reproduce `ERR_PCC_NONCANONICAL at proposal.paths` via `m5-demo-contract.ps1`; capture the first differing unsigned path and fix its producer, not verifier strictness. Match canonical bytes for nested and spaced paths on both platforms; reject traversal, rooted paths and normalization collisions. Preserve literal POSIX names, warrants, signatures and same-run refusal. AC-02, AC-14. | `PATHS`, `LOCAL`; `DEMO` at W0 |
| M7-0.3 | Provide real Windows offline isolation for the M6 journey | None | M7-0.1, M7-0.2, M7-0.4, M7-0.5 | Deliver a documented Windows runner and probe; propagate the runner through `local_baseline.py`, the demo, `m6_journey`, `m6_export::verify_in` and `m6_pilot`. Prove child network denial and read-only replay; missing, ineffective or failing runner must fail closed, never skip. Preserve Linux namespace isolation. AC-02, AC-10, AC-14. | `ISOLATION`; `JOURNEY` at W0 |
| M7-0.4 | Freeze service fixtures, limits and qualification harness | None | M7-0.1 to M7-0.3, M7-0.5 | Deliver `scripts/m7-qualify.py`, case manifest and common evidence schema. Pin two tenants, two clients each, roles, clocks, revocations, capacity edges, workload, backend identity, fault points and expected outcomes. Validate disposable endpoints and reject production targets, missing services, simulated real-mode results, zero cases and secrets in output. AC-01, AC-03, AC-04, AC-11. | `FIXTURES`, `SPEC` |
| M7-0.5 | Specify the epoch and protected-proof vector corpus | None | M7-0.1 to M7-0.4 | Deliver a separate M7 wire table, byte generator and expected corpus for design 3-4. Pin unmodified legacy bytes and outcomes, signed 0/1/2 transitions, both profiles, cuts, flags, chain bounds, invalid offsets and mixed-version refusals. Review preimages for circular dependencies; no edit to approved M4 bytes. AC-06, AC-07, AC-08. | `VECTORS`, `LEGACY` |

**W0:** all five rows, plus native `DEMO` and `JOURNEY` after the two
Windows fixes converge. Capture the four local cases and exact refusal
trace. Record the versioned fixtures before concurrent adapter work.

### Wave 1 - establish independent production contracts

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M7-1.1 | Implement the remote transactional storage adapter | W0 | M7-1.2 to M7-1.6 | Deliver `pqvcs-hosted-store` implementing `StorageFs`, `FloorStorageFs`, `HostedArchiveStore` and `HostedStateStore` over the network database. Qualify immutable chunks, sync barriers, fresh-connection reread, revision and fence CAS, atomic audit/outbox and durable pending recovery. Two real writers, lost response, process kill and quota edge yield one winner, no false acknowledgement or cross-scope reads. AC-03, AC-04. | `STORE`, `FIREWALL` |
| M7-1.2 | Implement authenticated client, service and operator transport | W0 | M7-1.1, M7-1.3 to M7-1.6 | Deliver `pqvcs-hosted-net`, service listener and opt-in CLI feature with design 2 frames, authenticated peers, fresh challenge, bounded chunks, cancellation and deadlines. Exercise actual sockets and operator process. Deny wrong identity, expired/reused nonce, changed body, scope, redirect, oversized or unknown frame. Disable-sync and default offline build make no connection. AC-02, AC-03, AC-04. | `BUILD`, `NETWORK`, `FIREWALL` |
| M7-1.3 | Encode and enforce the external G1 admission decision | W0 | M7-1.1, M7-1.2, M7-1.4 to M7-1.6 | Deliver `hosted_terms`, approval schema, admission matrix and external checklist template. Require every design 5.1 field, separate signatures, independent operator/custody evidence, tenant consent, G2 and rollout authority. Exercise synthetic valid, missing, placeholder, altered, expired, revoked, stale and wrong-scope records. No payload before admission; no production approval generated. AC-01, AC-09. | `TERMS`, `CORE` |
| M7-1.4 | Verify authorized roster transitions and independent decoding | W0 | M7-1.1 to M7-1.3, M7-1.5, M7-1.6 | Implement `roster_transition`, `VerifiedRosterEpoch` and independent Python reader for transition vectors. Validate prior authority, policy commit, signature profile, stable scope, cut, digest, key uniqueness, checked +1 and chain bound. Reject naked non-zero pins, non-zero genesis, fork, overflow, gap and retired key. Two readers agree on bytes and failure locations. AC-06, AC-08. | `ROTATION`, `VECTORS`, `LEGACY` |
| M7-1.5 | Bind first and subsequent Git publications to actual rereads | W0 | M7-1.1 to M7-1.4, M7-1.6 | Update the local Git bridge and `proof_create` publication facts. Compare first/unborn and next commit, tree, mapping, target, ordinal result and receipt with independent Git and Ordinality rereads. Reject partial mapping, stale previous and raced ref. Lost acknowledgement reconciles by operation ID without consuming a second ACW. Standalone stays valid. AC-02, AC-07. | `GIT`, `LOCAL` |
| M7-1.6 | Instrument service health, audit and redacted telemetry | W0 | M7-1.1 to M7-1.5 | Deliver `OperationsSink`, audit chain contract, readiness probes, dashboards, alarm rules and synthetic canaries for design 6. Demonstrate sample loss, alert/clear timing, bounded cardinality, separate phase and end-to-end measurements, no raw content in any sink and no mutation on audit failure. AC-11, AC-13. | `SIGNALS`, `FIREWALL` |

**W1:** qualify each port and its negative cases. Verify the default CLI
dependency boundary, legacy replay and synthetic-only admission separately.
No simulator or unchecked quorum result may be selected in service mode.

### Wave 2 - integrate hosted operations and recovery

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M7-2.1 | Persist scoped enrollment, policy and exception review | W1 | M7-2.2 to M7-2.6 | Connect `HostedScopeService`, signed policy sync/import and `SharedExceptionQueue` to real transport and storage. Two clients converge; wrong signer, fork, rollback and stale ACW lose. Restart preserves deduplication, report-only refusal, filters and actor history. Claim 0->1, handoff 1->2, stale 1 conflict, reviewed 2->3; replacement head starts fresh. AC-03, AC-05. | `POLICY`, `REVIEW`, `LOCAL` |
| M7-2.2 | Persist selected archives, exports and purge markers | W1 | M7-2.1, M7-2.3 to M7-2.6 | Wire real archive, export and retention workers to scoped transactions. Preview whole closure, verify and reread before acknowledgement, compare exact requested inventory. Exercise foreign copy, quota race, interrupted stage, lost acknowledgement, unsafe name, omitted/extra object, revoked job, repeated cancellation and delayed deletion. No stale or expired retry resurrects data. AC-03, AC-04, AC-09, AC-10. | `LIFECYCLE`, `ARCHIVE`, `EXPORT` |
| M7-2.3 | Publish and recover non-zero witness quorums | W1 | M7-2.1, M7-2.2, M7-2.4 to M7-2.6 | Implement verified v2 publisher, coordinator and cutover fence with real operator exchange. Publish through epochs 0, 1 and 2, rotate `WIT-A-04`, preserve old receipt bytes and global floors. Test duplicate components, separated heads, mixed epochs, missing strict item, stale clocks, insufficient intersections, same-size fork and crashes on both sides of CAS. AC-04, AC-06. | `WITNESS`, `ROTATION`, `CORE` |
| M7-2.4 | Compose and verify portable protected PCCs | W1 | M7-2.1 to M7-2.3, M7-2.5, M7-2.6 | Implement v2 dispatch and descriptor, authenticated policy minimum, exact Git and witness facts, object resolution and derived CLI status. Consume frozen vectors without depending on a live publisher. Prove inline and external replay, missing exit 2, well-framed mismatch exit 1, earlier malformed refusal and v1 byte stability. Extend independent reader to the full corpus. AC-07, AC-08, AC-10. | `PROOFS`, `VECTORS`, `LEGACY`, `LOCAL` |
| M7-2.5 | Seal backups and gate restores on independent safety floors | W1 | M7-2.1 to M7-2.4, M7-2.6 | Deliver `RecoveryStore`, encrypted snapshot and continuous journal, scoped key rotation, separate custody and quarantine restore commands. Reread manifests, replay committed state, fence stale writers, reconcile pending work and compare safety floors. Missing key, sequence gap, revoked access, wrong tenant or corrupt manifest never enables traffic. AC-04, AC-09, AC-12. | `BACKUP`, `STORE` |
| M7-2.6 | Implement incident controls and rollout runbooks | W1 | M7-2.1 to M7-2.5 | Deliver severity matrix, on-call role and escalation schedule, containment and promotion controls, notification templates, evidence access rules and recovery checklist. Simulate SEV1/2/3 routing, lost telemetry, halt, scoped write freeze and dual recovery approval. No real notifications; missing owner or approval blocks release. AC-01, AC-11, AC-13. | `INCIDENT`, `SIGNALS` |

**W2:** run all six rows against one compatible schema and pinned fixture
set. Reconcile the durable outcomes with the independent reader, not just
service status. The common candidate must start without simulator fallback.

### Wave 3 - exercise integrated failure and exit paths

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M7-3.1 | Prove the protected agent journey across two rotations | W2 | M7-3.2, M7-3.3 | Drive real `ord agent`, colocated Git, policy, remote witnesses, archive and review. Verify before/after Git and protected PCC from first and subsequent changes across both cuts. Remove required receipt for incomplete; substitute another valid publication's evidence with consistent outer framing for `ERR_PCC_WITNESS_MISMATCH`. Keep same-run `ERR_ACW_SCOPE` report artifact-free. AC-05, AC-06, AC-07, AC-08. | `PROTECTED`, `PROOFS`, `REPLAY` |
| M7-3.2 | Drill G1 custody, cancellation, deletion and portable exit | W2 | M7-3.1, M7-3.3 | Run synthetic signed terms with distinct custodians. Exercise both expiry/cutoff orderings, equality, +1 ms, revoked exporter, resumed chunk, queued job, unknown time and backup retirement. Freeze and download exactly the permitted selection, cancel, shut down and verify. Show purge of every copy class and retained marker only; late access never serves bytes. AC-01, AC-09, AC-10. | `EXIT`, `TERMS`, `REPLAY` |
| M7-3.3 | Recover a failed deployment and rehearse incident response | W2 | M7-3.1, M7-3.2 | Lose a deployment after acknowledged and pending work. Restore into fresh infrastructure, compare all acknowledged subjects and one reconciled pending result, reapply revocations, cancellation and tombstones, prove no old writer. Inject corrupt backup, disclosure alarm, operator compromise and fork; verify containment, escalation, preserved audit, notification decision and approved recovery. Meet design 6 RPO/RTO. AC-09, AC-11, AC-12, AC-13. | `RESTORE`, `INCIDENT`, `REPLAY` |
| M7-3.4 | Qualify load, canary abort and forward recovery | M7-3.1, M7-3.2, M7-3.3 | M7-3.5 | Exercise readers-first upgrade, shadow reads, synthetic canary and design 6 workload. Report denominator, exclusions, p50/p95/p99, resource ceilings and alert times. Force a failed canary before and after rotation; prove compatible rollback before, forward-only recovery after, no data rollback or legacy writer. Repeat exit on recovered state. AC-04, AC-08, AC-11, AC-13. | `ROLLOUT`, `EXIT` |
| M7-3.5 | Rehearse native Linux and Windows offline journeys | M7-3.1, M7-3.2 | M7-3.3 when ready, M7-3.4 | On each native platform repeat M5 implementation demo, M6 baseline, `m6_journey`, `m6_pilot` and M7 service journey. Compare unenrolled, disabled, outage and cancelled runs. Verify self-contained and object-root exports on a clean isolated second machine with the host stopped. Require zero writes, identical JSON/exit, unchanged prompts and rejected tampering. AC-02, AC-07, AC-10, AC-14. | `ISOLATION`, `DEMO`, `JOURNEY`, `NATIVE`, `REPLAY` |

**W3:** preserve the exact integrated candidate, both platform manifests,
independent reader results, drill timelines, actual recovery measurements
and exception ledger. A Linux result cannot stand in for Windows or vice versa.

### Wave 4 - audit the implementation and submit the decision

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M7-4.1 | Complete independent M6 post-fix re-audits | W3 | M7-4.2 | A reviewer independent of each author traces all eleven M6 tasks on the integrated candidate. Record SCRUM-252 prior evidence and deltas, third post-fix review for 253, scope and durability recheck for 254, skipped export and review audits for 255/256 and real native evidence for 257/258. Each ledger item needs file/revision, case, finding disposition and independent post-fix verification. AC-03, AC-05, AC-06, AC-07, AC-10, AC-14. | `AUDIT6`, `M6`, `CORE` |
| M7-4.2 | Independently audit the complete M7 candidate | W3 | M7-4.1 | Map every R1-R19 and AC-01 through AC-14 to source, tests, negative cases and evidence. Review every implementation delta including adapters, storage, transport, policy, wire, CLI, custody, workers, platform runners, dependencies, restore and rollout. Record reviewer independence, exact scope, findings, fixes and independent rechecks. No sampling-only or pre-fix sign-off. AC-01, AC-08, AC-11, AC-12, AC-13, AC-14. | `AUDIT7`, `VECTORS`, `FIREWALL` |
| M7-4.3 | Qualify the final candidate and assemble the M8 wire dossier | M7-4.1, M7-4.2 | None | Run both full native suites on the same final source and locked dependency set. Reconcile every audit delta and affected drill. Assemble hashed golden inputs, preimages, Rust/Python agreement, refused offsets, reader/writer matrix, upgrade floor, recovery constraints and unresolved freeze decisions. Missing lane, unexplained divergence or open acceptance finding blocks engineering pass. AC-02, AC-08, AC-14. | `FULL`, `LEGACY`, `VECTORS`, `DOSSIER` |
| M7-4.4 | Record engineering readiness and separate release decisions | M7-4.3 | None | Publish an internal redacted evidence index and decision record for founder review. Account for all 14 criteria, G2 disposition, external G1 checklist, named-cohort G3 eligibility, abort owner and M8 candidate status. Show pending or denied gates explicitly and prove no external enablement. No invented approval, tenant action, public release or format freeze. AC-01, AC-13, AC-14. | `DECISION`, `SPEC`; human evidence review required |

**W4:** both independent reviews and all post-fix rechecks cover the final
candidate. The engineering outcome, G1, G2, G3 and M8 decision are separate.

## 4. Verification commands

Run from the repository root. The commands below define **future task
acceptance**, not results of drafting these documents. Existing M4-M6
checks remain regressions. New test modules, runner, vectors, qualification
cases and evidence validators are deliverables of the rows that first name
them. Require exit 0 and nonzero expected case counts for suites; assert
specified negative exits inside the suite. Use fresh synthetic test scopes.

### Specification and local regressions

| Label | Exact command |
| --- | --- |
| `SPEC` | `git diff --check` then `git diff --cached --check` then `git status --short` plus readback of new files and link/ID checks. |
| `BUILD` | `cargo build --locked -p pqvcs-hosted-service` then `cargo build --locked -p pqvcs-cli --features hosted-client --target-dir target/m7-client` |
| `FIREWALL` | `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .` then `cargo deny --locked --all-features check` then `cargo build --locked -p pqvcs-cli --no-default-features` |
| `LEGACY` | `python docs/m4/gen_wire_table.py --check` then `python -m unittest docs/m4/test_standalone_format.py docs/m5/test_demo_contract.py docs/m5/test_verifier_contract.py` |
| `CORE` | `bash scripts/check.sh --worker -p pqvcs-server-core -E 'test(change_proof) or test(witness_quorum) or test(witness_intake_reconciliation) or test(offline_bundle)'` |
| `LOCAL` | `bash scripts/check.sh --worker -p pqvcs-cli -E 'test(proof) or test(agent) or test(git) or test(hosted)'` |
| `PATHS` | `cargo test --locked -p pqvcs-cli m7_proposal_paths` |
| `GIT` | `cargo test --locked -p pqvcs-cli m7_git_publication` |
| `ARCHIVE` | `cargo test --locked -p pqvcs-server-sim --test integration m6_archive -- --test-threads=1` |
| `EXPORT` | `cargo test --locked -p pqvcs-server-sim --test integration m6_export -- --test-threads=1` |
| `M6` | `cargo test --locked -p pqvcs-server-sim --test integration m6_ -- --test-threads=1` |
| `ROTATION` | `cargo test --locked -p pqvcs-server-core m7_roster_transition` |
| `PROOFS` | `cargo test --locked -p pqvcs-server-core m7_protected_proof` then `cargo test --locked -p pqvcs-cli m7_protected_proof` |
| `PROTECTED-JOURNEY` | `cargo test --locked -p pqvcs-cli --test backend_integration m7_protected_journey -- --test-threads=1` |
| `VECTORS` | `python -m unittest discover -s docs/m7 -p 'test_wire_*.py'` |

For each changed Rust package also run `bash scripts/check.sh --worker -p PACKAGE -E 'test(m7_CASE)'`
with its actual package and case filter. Register each new case under a
unique prefix, record its selected names and require the expected set.
Do not use worker output as full CI or backend evidence.

### Native baseline and isolation

`ISOLATION` is a disposable child-process control: a harness-owned test
endpoint must be reachable outside and unreachable inside the runner.
Prove network removal for the child and descendants, read-only inputs,
argument fidelity and exit/stdout propagation. A missing runner on Windows
must reproduce `ERR_M6_OFFLINE_ISOLATION_UNAVAILABLE`; a pass-through
runner must fail the probe. No global firewall changes, proxy-only tests
or fallback to a bare process. M7-0.3 delivers `scripts/m7-offline.py`
with `probe` and `run` modes backed by an isolated Windows guest with no
network adapter and read-only inputs, or Linux network namespaces.

**Windows PowerShell 7** - use the same session for later native checks.
The runner prefix must resolve from the verifier's fresh working directory.

```powershell
cargo build --locked -p pqvcs-cli
$runner = (Resolve-Path scripts/m7-offline.py).Path
$env:ORD_M6_OFFLINE_RUNNER = 'python "' + $runner + '" run'
$env:ORD_M5_OFFLINE_RUNNER = $env:ORD_M6_OFFLINE_RUNNER
python scripts/m7-offline.py probe
pwsh scripts/m5-demo-contract.ps1 --ord target\debug\ord.exe --offline-runner $env:ORD_M5_OFFLINE_RUNNER
python docs/m6/local_baseline.py --ord target\debug\ord.exe --offline-runner $env:ORD_M6_OFFLINE_RUNNER --json
```

**Linux** - verify the namespace probe; do not treat lack of isolation as a pass.

```sh
cargo build --locked -p pqvcs-cli
python3 scripts/m7-offline.py probe
bash scripts/m5-demo-contract.sh --ord target/debug/ord
python3 docs/m6/local_baseline.py --ord target/debug/ord --json
```

`DEMO` means the native build, implementation wrapper and baseline above.
Require the six-step oracle within 300 seconds and zero mutation on the
same-run refusal. `JOURNEY` follows the native build and isolation setup:

```text
cargo test --locked -p pqvcs-server-sim --test integration m6_journey_complete_exit_path_rehearsal -- --test-threads=1
cargo test --locked -p pqvcs-server-sim --test integration m6_pilot_internal_synthetic_walkthrough_records_g2_evidence -- --test-threads=1
```

`REPLAY` uses the candidate on PATH in a fresh read-only isolated directory
with the correct independent pins. Run the first command on a self-contained
sample and the second on an external-object sample. Repeat with the same
`--evaluation-time N` when originally supplied. Compare each to its own
original stdout and exit, snapshot before/after, then run the missing and
altered variants (2 and 1 respectively). Never compare different PCCs as
though they had the same digest.

```text
ord proof verify change.ocp --json
ord proof verify change.ocp --object-root objects --json
```

### Qualification and decision evidence

M7-0.4 supplies the runner and manifest validation. Each owning row adds
its case and expected assertions. `ORD_M7_TEST_PROFILE` points to an
operator-supplied, nonsecret disposable test profile with endpoint pins,
fixture IDs, runner paths and scoped credential **references**, never raw
keys. Run `BUILD` before network qualification and use the separately
built client for hosted operations, not the default `DEMO` binary.
Refuse missing prerequisites; do not provision infrastructure. `real`
requires independent service processes, actual network/database events and
authoritative rereads for the applicable ports, not in-process simulation.
`evidence` checks an immutable candidate manifest and signed review records;
it cannot perform the human review or create approvals.

| Label | Exact command |
| --- | --- |
| `FIXTURES` | `python scripts/m7-qualify.py fixtures --mode contract` |
| `STORE` | `python scripts/m7-qualify.py store --mode real` |
| `NETWORK` | `python scripts/m7-qualify.py network --mode real` |
| `TERMS` | `python scripts/m7-qualify.py terms --mode contract` |
| `SIGNALS` | `python scripts/m7-qualify.py signals --mode contract` |
| `POLICY` | `python scripts/m7-qualify.py policy --mode real` |
| `REVIEW` | `python scripts/m7-qualify.py review --mode real` |
| `LIFECYCLE` | `python scripts/m7-qualify.py lifecycle --mode real` |
| `WITNESS` | `python scripts/m7-qualify.py witness --mode real` |
| `BACKUP` | `python scripts/m7-qualify.py backup --mode real` |
| `INCIDENT` | `python scripts/m7-qualify.py incident --mode real` |
| `PROTECTED` | `python scripts/m7-qualify.py protected --mode real` |
| `EXIT` | `python scripts/m7-qualify.py exit --mode real` |
| `RESTORE` | `python scripts/m7-qualify.py restore --mode real` |
| `ROLLOUT` | `python scripts/m7-qualify.py rollout --mode real` |
| `NATIVE` | `python scripts/m7-qualify.py native --mode real` |
| `AUDIT6` | `python scripts/m7-qualify.py audit-m6 --mode evidence` |
| `AUDIT7` | `python scripts/m7-qualify.py audit-m7 --mode evidence` |
| `DOSSIER` | `python scripts/m7-qualify.py dossier --mode evidence` |
| `DECISION` | `python scripts/m7-qualify.py decision --mode evidence` |

`FULL` requires `bash scripts/check.sh` on Linux **and**
`pwsh scripts/check.ps1` on Windows with native isolation configured.
No `-Quick`, filtered worker, prior M6 count or single-platform substitute.
Archive separate redacted logs, failures and approved reruns.

## 5. Completion criteria

Engineering passes only when W0-W4 join on the final candidate, all
AC-01 through AC-14 have evidence, the deferred ledger is reconciled,
independent post-fix review covers all changes and the M8 dossier is
reproducible. Record unresolved acceptance failures as blocked, not waived.
An engineering pass with external admission closed is a valid result.
Only G3 authorizes its named cohort; nothing here freezes 1.0.
