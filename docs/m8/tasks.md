# M8 task DAG: 1.0 wire stability and hosted proof qualification

**Status:** implementation backlog and integration progress record for the
[requirements](requirements.md), [wire contract](wire-compatibility.md) and
[design](design.md). One SCRUM epic, 32 tasks in six waves. Through
`3872576c7e3d987f222432bfdd20c5d5cb5ebd5e` (`3872576c`), Waves 0-2
completed integration and passed on
`22d4a6ab68b7bb0af17c7397348b936cfb358847` (`22d4a6ab`); the M8-3.1
compatibility matrix passed on that wave-2 candidate with 15/15 rows, and
Wave 3 source integration, including five standalone
`pqvcs-hosted-service` binaries, landed at `3872576c`. M8-3.2 through
M8-3.6 `--mode real` and Wave 4 (`M8-4.1` through `M8-4.4`) remain in
progress. No W3 real-mode lane or Wave 4 result is marked complete, and
this plan neither freezes 1.0 nor authorizes external operation.

## 1. Working rules

- One row is one task. `Wn` joins **all** rows of wave n. Expand a join
  into its task IDs for scheduling; `None` means no task dependency.
  The prerequisite column controls start. Parallel hints assume disjoint
  files, build directories, datasets and authorized local lab capacity.
  Decisions and unavailable resources are gates, not extra tickets.
- Linux means native Linux, including Omarchy; Windows means native Windows
  with PowerShell 7. Assign portable rows to either. Use one integrator for
  shared manifests, lockfile, registry, command dispatch and module exports.
  Workers own independent modules, test files and case fragments. Queue
  shared edits through the integrator, never concurrently regenerate pins.
- Use only generated fixtures in authorized disposable local environments.
  No external tenant bytes, remote provisioning, spend, real notification or
  deployment. Do not bypass hooks, `deny.toml`, `pqvcs-build-firewall`,
  Gitleaks, Entire Gates, privacy guards or required human review.
- Deliver the named artifact, positive and negative checks, and redacted
  [evidence](design.md#7-evidence-boundary). A failed or blocked check
  blocks its join, not unrelated runnable rows. Preserve failure evidence,
  repair under the owner and repeat affected checks and independent review.
  Report missing infrastructure as blocked, never replace a real case with
  a simulation. No silent transfer of results to a changed candidate.
- `origin/main` synchronization decision, 2026-12-19: the five merged CI
  performance/cache pull requests `#447`, `#448`, `#449`, `#453` and `#454`
  (present in `origin/main` at `6562732ddb0b8dd389b7bc5f1fad169698efa715`)
  remain unmerged into the M8 integration line at `3872576c`. Defer that
  merge until the final pre-`M8-5.1` integration. The merge changes the
  candidate source, so re-run the Wave 4 checks on the post-merge commit
  under this document before using any W4 result.

## 2. Founder and external gates

| Gate | Owner and prerequisites | Required decision and stop rule |
| --- | --- | --- |
| G0: engineering | Daniel; M7 #446 and current scope | Synthetic/local-only engineering. No provisioning, launch or release authority. |
| G1: external terms | Independent founder, operations, legal and exact tenant | **Closed / prohibited.** Require the entire [checklist](../m7/external-admission-checklist.md), verified signatures, tenant acceptance and current scope. Missing custody, retention, export, limits or incident owner stops admission. |
| G2: pilot disposition | Daniel Whitaker, 2026-12-18 | **Continue** on hosted proof because offline replay works without the host. Supersedes historical pending status only. Revise, Stop or revoked authority blocks promotion. |
| G3: named rollout | Founder, release, operations and security; G1, G2 Continue and engineering pass | **Ineligible.** Require exact build, cohort, terms digest, independent operator evidence, monitoring window, named accountable abort owner and exit plan. No such authorization here. |
| 1.0 freeze | Daniel; M8-Q10 packet and independent review | Separate explicit decision on exact bytes. Defaults approved as proposal only. Pending or rejected means no label; approval is not a rollout or publication. |

### Deferred evidence ledger

Sources: [founder record](../m7/founder-decision-record.md),
[M7 audit](../m7/independent-audit-m7.md) and
[wire dossier](../m7/m8-wire-dossier.md). These are inherited gaps,
not fresh failures or evidence of closure.

| Source | Remaining obligation | M8 owners |
| --- | --- | --- |
| M7A-F-01 | Replace development transport with encrypted production endpoint and verify actual negotiated sessions. | M8-1.3, M8-2.3, M8-3.2 |
| M7A-F-02 | Supply missing cases and adapter runner; independently operated `ORD_M7_TEST_PROFILE` still required. | M8-0.2, M8-1.6, M8-3.2 to M8-3.6 |
| M7A-F-03 | Enforce G1 at intake, dispatch and delayed work, not only in the reducer. | M8-1.5, M8-2.3, M8-3.4 |
| M7A-F-04 | Live PostgreSQL, contention, capacity, independent custody and timed fresh restore. | M8-1.4, M8-1.7, M8-3.2, M8-3.5 |
| M7A-F-05 | Prior AppContainer evidence was at `3b58dea3`, not this final candidate. | M8-0.5, M8-4.4 |
| FULL-LINUX-CHECK | Resolve the reported no-default-backend selector failures; preserve exact failing names and final full result. | M8-0.4, M8-4.3 |
| M7A-F-06, M7A-F-07 | Reconcile later M6/M7 audit registrations and the current G2 decision without inventing any other approval. | M8-4.1, M8-4.2, M8-5.2 |
| M8-Q1 through M8-Q10 | Prove and review the proposed compatibility unit; M7 codec agreement is not a freeze. | M8-0.1, M8-3.1, M8-5.1, M8-5.2 |

## 3. DAG and waves

| Wave | Entry dependencies | Parallel lanes | Join |
| --- | --- | --- | --- |
| Wave 0 | None | Wire inventory, cases, shared build, Linux, Windows | W0: five baseline contracts |
| Wave 1 | W0 | Two readers, transport, database, terms, runner, custody, operations | W1: eight independently tested boundaries |
| Wave 2 | W1 | Activation, CLI, ingress, collaboration, witnesses, lifecycle, recovery | W2: seven integrated slices on one candidate |
| Wave 3 | W2 | Compatibility plus five isolated real qualification lanes | W3: six complete evidence sets |
| Wave 4 | W3 | Two independent audits and two native full runs | W4: four results for the same source |
| Wave 5 | W4, then M8-5.1 | Packet before decision record | W5: two reviewed artifacts, no automatic freeze |

### Wave 0 - pin the baseline and work boundaries

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M8-0.1 | Pin the 1.0 inventory and legacy replay oracles | None | M8-0.2 to M8-0.5 | Deliver `docs/m8/compatibility-manifest.json` and inventory checks. Hash all dossier and legacy inputs, map enabled and disabled tags and kernel open points, classify codec versus semantic cases, record the two package limits. Refuse missing or changed pins. AC-08, AC-14. | `PINS`, `LEGACY`, `VECTORS` |
| M8-0.2 | Define the real-lane case and evidence overlays | None | M8-0.1, M8-0.3 to M8-0.5 | Deliver M8 case registry, evidence schema, fragment checker and disposable topology contract. Enumerate all twelve non-native real suites, both native sets, failed prerequisites and exact expected effects. Reject empty suites, duplicate IDs, secrets and simulated real results. AC-01, AC-03, AC-14. | `CASES`, `FIXTURES` |
| M8-0.3 | Qualify dependencies and reserve shared integration ports | None | M8-0.1, M8-0.2, M8-0.4, M8-0.5 | Integrator owns approved graph, manifests, lockfile and registration map. Pin transport, storage and provider features with licenses and review. Prove no hosted driver in default verifier and no simulator in production path; reject unapproved graph changes. AC-02, AC-03, AC-14. | `BUILD`, `FIREWALL`, `GUARDS` |
| M8-0.4 | Reconcile Linux no-default backend selectors | None | M8-0.1 to M8-0.3, M8-0.5 | On Linux reproduce the historical keystore/sign failure or document exact clean non-reproduction. Compare selected binaries, features and backend strings; repair confirmed cause only. Preserve both default and interim assertions, no exclusions. AC-02, AC-14. | `LINUX-SELECT`, `NATIVE` |
| M8-0.5 | Establish the Windows AppContainer control | None | M8-0.1 to M8-0.4 | Run native Windows controls. Verify child and descendant network denial, read-only inputs, spaced paths, exit propagation and failed pass-through probe. Record the actual source, not inherited host evidence. AC-02, AC-10, AC-14. | `PROBE`, `NATIVE` |

**W0:** record the pinned case, source, dependency and ownership manifests.
Baseline platform results identify regressions; they do not qualify W4.

### Wave 1 - implement independent boundaries

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M8-1.1 | Enforce canonical protected wire preimages and bounds | W0 | M8-1.2 to M8-1.8 | Core codec and Rust vectors for M8-Q1 through M8-Q5. Compare reduced field 14 preimage, actual prefix, three hashes, field 13 type and field 15 semantics. Exercise each exact/over limit, both package layers and malformed-first refusal without changing v1. AC-07, AC-08. | `CODEC`, `VECTORS`, `LEGACY` |
| M8-1.2 | Build the independent compatibility reader and vectors | W0 | M8-1.1, M8-1.3 to M8-1.8 | Independent Python parser and new corpus beside immutable M7 vectors. Construct preimages independently, check both profiles, all kinds, 0/1/2, 64/65, raw bytes, fields and offsets. Distinguish round-trip from authority. AC-06, AC-08. | `READER`, `PINS`, `VECTORS` |
| M8-1.3 | Implement authenticated TLS 1.3 transport | W0 | M8-1.1, M8-1.2, M8-1.4 to M8-1.8 | Own `pqvcs-hosted-net` client, listener and operator channel. Check negotiated protocol, peer pins, validity, challenge, nonce, framing and deadlines. Reject downgrade, redirect, replay and changed body before dispatch. AC-03, AC-04. | `TLS`, `FIREWALL` |
| M8-1.4 | Complete fenced PostgreSQL transactions and rereads | W0 | M8-1.1 to M8-1.3, M8-1.5 to M8-1.8 | Own hosted-store transaction module. Persist design 2.2 reservations, no-replace bytes, revisions, fences, result, audit and outbox. Test collision, contention, stale delete, crash, missing coverage and quota edges. Live proof follows in W3. AC-04, AC-12. | `TX`, `FIREWALL` |
| M8-1.5 | Bind external admission to scoped service decisions | W0 | M8-1.1 to M8-1.4, M8-1.6 to M8-1.8 | Own service admission layer and signed revision inputs. Deny before payload access for each missing checklist item, synthetic credential on external path, wrong build, revoked grant and unknown time. Permit only isolated fixture controls. AC-01, AC-03, AC-09. | `ADMISSION`, `TERMS` |
| M8-1.6 | Register the fail-closed production adapter runner | W0 | M8-1.1 to M8-1.5, M8-1.7, M8-1.8 | Own `scripts/m7-qualify.py` integration and M8 case loaders. Validate profile, routes, independent identities and executable pins before connecting. Collect process, request and durable state observations. Refuse absent profile, mocks, stale binaries, redaction loss or no assertions. Keep native mode separate. AC-03, AC-06, AC-14. | `RUNNER`, `CASES`, `FIXTURES` |
| M8-1.7 | Seal independent custody and recovery floors | W0 | M8-1.1 to M8-1.6, M8-1.8 | Own hosted-store custody module. Seal snapshots, ordered journal, independent floors and receipt of coverage. Exercise operator separation, key rewrap, cross-scope denial, gaps and missing keys. No acknowledgement on incomplete coverage. AC-04, AC-09, AC-12. | `CUSTODY`, `FIREWALL` |
| M8-1.8 | Connect audit, telemetry and incident controls | W0 | M8-1.1 to M8-1.7 | Own operations sink and incident adapters. Check independent audit head, bounded labels, redaction, readiness, alert and clear clocks. Mandatory audit loss stops writes; missing telemetry is unknown. AC-11, AC-13. | `OPS`, `SIGNALS` |

**W1:** integrate shared registrations once. Review the locked graph,
independent reader boundary and fixture-only trust domain. Local adapter
tests here are not evidence of live PostgreSQL or independent operators.

### Wave 2 - integrate protected and recovery paths

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M8-2.1 | Enforce readers-first activation and writer floors | W1 | M8-2.2 to M8-2.7 | Own core capability and migration state machine. Implement M8-Q2 and M8-Q6 through M8-Q9; verify checkpoint overlap, all-or-none unit, finite window, old history, failed partial peer and atomic irreversible writer cut. AC-06, AC-08, AC-13. | `CUT`, `CODEC` |
| M8-2.2 | Compose and replay signed protected CLI proofs | W1 | M8-2.1, M8-2.3 to M8-2.7 | Own CLI proof and Git integration. Supply complete signed fixtures with reconciliation, first/next reads and both closure encodings. Reach exact mismatch, missing, stale previous and same-run ACW refusal. Keep local defaults offline. AC-02, AC-07, AC-10. | `CLI`, `JOURNEY`, `LEGACY` |
| M8-2.3 | Wire encrypted intake through production dispatch | W1 | M8-2.1, M8-2.2, M8-2.4 to M8-2.7 | Own listener and route dispatch. Enforce admission before body and before effect, identity-bound nonce redemption, decoded scope before storage, retries and job rechecks. Register network/store cases; foreign copy has zero state delta. AC-01, AC-03, AC-04. | `INGRESS`, `BUILD`, `ADMISSION` |
| M8-2.4 | Persist two-client policy and exception review | W1 | M8-2.1 to M8-2.3, M8-2.5 to M8-2.7 | Own collaboration handlers and policy/review cases. Reread matching pins after restart, refuse fork and stale warrant, preserve grouped refusal and losing revision. Replacement gets no prior approval. AC-03, AC-05. | `COLLAB`, `CASES` |
| M8-2.5 | Integrate independently operated witness rotation | W1 | M8-2.1 to M8-2.4, M8-2.6, M8-2.7 | Own operator exchange and witness/protected cases. Persist actual note components, strict heads, obligations, cuts and links. Verify 0 to 1 to 2, intersection, mixed epoch, stale time, exact retry and refusal of a naked successor. AC-06, AC-07. | `OPERATORS`, `ROTATION` |
| M8-2.6 | Enforce retained-copy lifecycle and portable exit | W1 | M8-2.1 to M8-2.5, M8-2.7 | Own archive/export workers and lifecycle/exit cases. Freeze selected closure, recheck all delivery paths, test earlier cutoff, cancellation, interrupted purge and unsafe names. Detect a rebuilt false inventory. AC-01, AC-09, AC-10. | `LIFETIME`, `TERMS` |
| M8-2.7 | Integrate quarantine, restore and canary controls | W1 | M8-2.1 to M8-2.6 | Own recovery coordinator and backup/restore/incident/rollout cases. Compare independent floors, reconcile one pending intent, halt on missing evidence and require two approvals. Test both sides of activation and stale routing. AC-11, AC-12, AC-13. | `RECOVERY`, `OPS` |

**W2:** integrate the seven slices and their case fragments. Run `CASES`,
`BUILD` and `FIREWALL` on one clean revision. Freeze the candidate and
workload before measurement. Do not run a real suite on a guessed profile.

### Wave 3 - qualify the integrated candidate

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M8-3.1 | Execute the upgrade and downgrade compatibility matrix | W2 | M8-3.2 to M8-3.6 | Compare unchanged historical and candidate binaries with the independent reader. Record every wire section 6 cell, both profiles, 64/65 and new pin, empty field 15, partial capability, failed shadow deadline and restart before/after CAS. AC-06, AC-07, AC-08, AC-13. | `MATRIX`, `READER`, `PINS`, `LEGACY` |
| M8-3.2 | Qualify encrypted two-team operations on live PostgreSQL | W2 | M8-3.1, M8-3.3 to M8-3.6 | Correlate real sessions, authorization, two writers, fresh reader, barriers, capacity, killed worker, lost response and inert retry. Prove zero disclosure on `HF-ACC-02`, revoked job, two-client pin convergence and review restart. AC-01, AC-03, AC-04, AC-05. | `NETWORK`, `STORE`, `POLICY`, `REVIEW` |
| M8-3.3 | Prove protected publication across two live rotations | W2 | M8-3.1, M8-3.2, M8-3.4 to M8-3.6 | Demonstrate distinct operator control and failure domains, `HF-WIT-07`, strict and live intersections and old retry after cut. Compare signed Git publications and portable verdicts with missing and contradictory evidence. AC-06, AC-07, AC-08. | `WITNESS`, `PROTECTED`, `REPLAY` |
| M8-3.4 | Drill cancellation, purge and disconnected exit | W2 | M8-3.1 to M8-3.3, M8-3.5, M8-3.6 | Trace every copy and grant, equality and +1 ms, revocation during resume, late worker, purge and backup retirement. Stop host, replay both export forms and verify earlier copies after purge. AC-01, AC-09, AC-10. | `LIFECYCLE`, `EXIT`, `REPLAY` |
| M8-3.5 | Time independent restore and incident containment | W2 | M8-3.1 to M8-3.4, M8-3.6 | Recover at pinned load in a fresh generation. Verify zero acknowledged loss, RTO at most 60 minutes, one reconciled pending result, blocked corrupt restore, enforced tombstones, disclosure and fork containment, and simulated escalation. AC-04, AC-09, AC-11, AC-12, AC-13. | `BACKUP`, `RESTORE`, `INCIDENT` |
| M8-3.6 | Measure canary load, abort and forward recovery | W2 | M8-3.1 to M8-3.5 | Run design 6 with isolated resources. Record real 30-minute denominator, phase/total timings, alert transitions and canary comparison. Halt before cut, then after cut, fence prior generation and repeat exit after forward recovery. AC-04, AC-10, AC-11, AC-13. | `ROLLOUT`, `EXIT`, `SIGNALS` |

**W3:** preserve actual case IDs, immutable logs, measurement windows,
denominators, matrices and recovery timelines. Never share a mutable lab,
clock, fault schedule or workload resource across parallel lanes. Serialize
on capacity constraints. If a real lane is blocked, retain the result and
continue independent rows; do not claim a W3 pass.

### Wave 4 - audit and verify the final source

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M8-4.1 | Independently audit wire and offline compatibility | W3 | M8-4.2 to M8-4.4 | Non-author traces every wire, CLI, corpus, profile and migration delta. Reconcile M6/M7 history, both ceiling interpretations, diagnostic locations, mutation outcomes and checkpoint trust. Record independent post-fix checks. AC-02, AC-06, AC-07, AC-08, AC-10, AC-14. | `AUDIT-WIRE`, `MATRIX`, `VECTORS` |
| M8-4.2 | Independently audit service and custody boundaries | W3 | M8-4.1, M8-4.3, M8-4.4 | Non-author traces all remaining implementation and harness deltas, gates, actual backend paths and every inherited finding. Verify evidence authenticity, operator separation, privacy and recovery; no sampling-only approval. AC-01, AC-03, AC-04, AC-05, AC-09, AC-11, AC-12, AC-13, AC-14. | `AUDIT-SERVICE`, `FIREWALL`, `GUARDS` |
| M8-4.3 | Verify the final candidate on native Linux | W3 | M8-4.1, M8-4.2, M8-4.4 | Linux/Omarchy full suite including no-default selectors. Require namespace probe, real M5/M6 journeys, current protected journey and both disconnected exports. Bind clean revision, backend, binaries, counts and logs. AC-02, AC-07, AC-10, AC-14. | `FULL-LINUX`, `NATIVE`, `JOURNEY`, `REPLAY` |
| M8-4.4 | Verify the final candidate on native Windows | W3 | M8-4.1 to M8-4.3 | Windows PowerShell 7 full suite, actual AppContainer probe and all five Windows native cases. Check spaced paths, both disconnected exports and equality with corresponding Linux fixtures on identical source. AC-02, AC-07, AC-10, AC-14. | `FULL-WINDOWS`, `NATIVE`, `JOURNEY`, `REPLAY` |

**W4:** reconcile both reviews and native records. A source fix reopens
affected rows and requires both native confirmations on the replacement
candidate. Keep review evidence outside measured source until reconciliation.

### Wave 5 - prepare and record the freeze decision

| ID | Task | Prerequisites | Parallel with | Deliverables and acceptance | Verification |
| --- | --- | --- | --- | --- | --- |
| M8-5.1 | Assemble the digest-bound 1.0 freeze packet | W4 | None | Deliver a redacted immutable manifest and standalone format publication candidate covering inventory, questions, preimages, all matrix results, drills, reviews and gates. Reject unsigned reviews, missing cases, dirty builds, changed or circular digests. AC-08, AC-14. | `PACKET`, `SPEC`, `GUARDS` |
| M8-5.2 | Record engineering and founder gate dispositions | M8-5.1 | None | Deliver the internal criterion-by-criterion decision record. Keep G2 Continue, closed G1, ineligible G3, absent abort owner and pending freeze explicit unless separately superseded. Validate the decision against the exact packet; never manufacture a signature or release. AC-01, AC-13, AC-14. | `DECISION`, `SPEC`; human review for freeze |

**W5:** a truthful pending decision record is possible without a freeze.
Record blockers even if an earlier join prevents packet completion.

## 4. Verification commands

Run from the repository root. These are acceptance commands, not results
of drafting or integration. `python` denotes Python 3 (use `python3` on Linux
where needed). Each row owns the new test target or runner functionality it
first names. The `m8_*` tests and `scripts/m8-check.py` were M8 deliverables
absent from the M7 baseline; they are present in the integrated tree through
`3872576c`, but their presence is not completion evidence. M8-0.2 supplies
the latter's subcommand registry, audit, packet and decision validators with
negative controls. M8-1.2 supplies `matrix` with historical binary pins from
M8-0.1; M8-2.2 supplies `replay`. They were integrated in the W2
candidate at `22d4a6ab`. Validate later evidence from the immutable local run
directory selected by `ORD_M8_EVIDENCE_DIR`, never from a network lookup.
Require exit 0, expected nonzero test selection and every registered assertion;
assert deliberate negative exits within the suite. Stop on first failed
command in a sequence. No skipped, filtered-away or self-test substitute.

### Specification, policy and regressions

| Label | Exact command |
| --- | --- |
| `SPEC` | `git diff --check` then `git diff --cached --check` then `git status --short`; read back changed files and check links, tables, dependencies, labels and IDs. |
| `PINS` | `python -m unittest docs/m8/test_compatibility_manifest.py` |
| `CASES` | `python -m unittest docs/m8/test_qualification_cases.py` |
| `FIXTURES` | `python scripts/m7-qualify.py fixtures --mode contract` |
| `LEGACY` | `python docs/m4/gen_wire_table.py --check` then `python -m unittest docs/m4/test_standalone_format.py docs/m5/test_proof_fixtures.py docs/m5/test_demo_contract.py docs/m5/test_verifier_contract.py docs/m6/test_local_baseline.py` |
| `VECTORS` | `python -m unittest discover -s docs/m7 -p 'test_wire_*.py'` then `python -m unittest docs/m7/test_roster_transition_vectors.py` |
| `BUILD` | `cargo build --locked -p pqvcs-hosted-service -p pqvcs-m8-production` then `cargo build --locked -p pqvcs-cli --features hosted-client --target-dir target/m8-client` then `cargo build --locked -p pqvcs-cli` |
| `FIREWALL` | `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .` then `cargo deny --locked --all-features check` then `cargo build --locked -p pqvcs-cli --no-default-features --target-dir target/m8-interim` |
| `GUARDS` | `python scripts/check-action-pins.py` then `python -m unittest discover -s scripts/automation` then `git log -1 --format="%H %ae"` plus the required status checks below. |
| `LINUX-SELECT` | `bash scripts/check.sh --ci-lane NoDefaultBackend --evidence-dir target/m8-linux-selector` |

Keep `deny.toml`, locked graph qualification, action SHA pins, tracked
hooks, [Gitleaks](../../.github/workflows/gitleaks.yml), Entire Gates and
[Privacy Guard](../../.github/workflows/privacy-guard.yml) mandatory.
Check tracked paths, personal data and author email as well as secrets.
Record required check identities, conclusions and matching revision from
authorized evidence. Missing remote statuses stay pending, not locally
certified; these commands do not request a push or PR.

### Focused implementation checks

| Label | Exact command |
| --- | --- |
| `CODEC` | `cargo test --locked -p pqvcs-server-core m8_wire` |
| `READER` | `python -m unittest docs/m8/test_independent_reader.py` |
| `TLS` | `cargo test --locked -p pqvcs-hosted-net m8_tls` |
| `TX` | `cargo test --locked -p pqvcs-hosted-store m8_transaction` |
| `ADMISSION` | `cargo test --locked -p pqvcs-hosted-service m8_admission` |
| `TERMS` | `python scripts/m7-qualify.py terms --mode contract` |
| `RUNNER` | `python -m unittest docs/m7/test_m7_qualify.py docs/m8/test_adapter_runner.py` |
| `CUSTODY` | `cargo test --locked -p pqvcs-hosted-store m8_custody` |
| `OPS` | `cargo test --locked -p pqvcs-hosted-service m8_operations` |
| `SIGNALS` | `python scripts/m7-qualify.py signals --mode contract` |
| `CUT` | `cargo test --locked -p pqvcs-server-core m8_cutover` |
| `CLI` | `cargo test --locked -p pqvcs-cli --features hosted-client m8_protected` |
| `INGRESS` | `cargo test --locked -p pqvcs-hosted-service m8_ingress` |
| `COLLAB` | `cargo test --locked -p pqvcs-hosted-service m8_collaboration` |
| `OPERATORS` | `cargo test --locked -p pqvcs-hosted-service m8_operators` |
| `ROTATION` | `cargo test --locked -p pqvcs-server-core m7_roster_transition` |
| `LIFETIME` | `cargo test --locked -p pqvcs-hosted-service m8_lifecycle` |
| `RECOVERY` | `cargo test --locked -p pqvcs-hosted-service m8_recovery` |
| `JOURNEY` | `cargo test --locked -p pqvcs-cli --test backend_integration m7_protected_journey -- --test-threads=1` |
| `MATRIX` | `python scripts/m8-check.py matrix` |

For Rust iteration also run the repository worker lane using the actual
package and registered test prefix, e.g.
`bash scripts/check.sh --worker -p pqvcs-server-core -E 'test(m8_wire)'`.
It is not full validation. `MATRIX` must run the pinned historical and
current binaries plus independent reader, not just validate a table.

### Native baseline and replay

For Windows use PowerShell 7 in the same session before the native commands:

```powershell
$runner = (Resolve-Path scripts/m7-offline.py).Path
$env:ORD_M6_OFFLINE_RUNNER = 'python "' + $runner + '" run'
$env:ORD_M5_OFFLINE_RUNNER = $env:ORD_M6_OFFLINE_RUNNER
```

| Label | Exact command |
| --- | --- |
| `PROBE` | `python scripts/m7-offline.py probe` then `python -m unittest docs/m7/test_m7_offline.py` |
| `NATIVE` | `python scripts/m7-qualify.py native --mode real` |
| `REPLAY` | `python scripts/m8-check.py replay` |
| `FULL-LINUX` | `bash scripts/check.sh` |
| `FULL-WINDOWS` | `pwsh scripts/check.ps1` |

`NATIVE` must run the actual [isolation probe](../m7/offline-isolation.md),
M5 demo, M6 baseline and journeys on `linux-unshare-user-net` or
`windows-appcontainer`, as applicable. Require the four Linux or five
Windows registered cases on their own hosts. No `-Quick`, compile-only,
substituted OS, proxy-only isolation or disabled probe in final evidence.

`REPLAY` stages the pinned default `ord` and each selected export in a
fresh isolated verifier with the host stopped. It runs these commands on
different corresponding samples, repeating the original explicit evaluation
time where supplied, then the missing and altered variants:

```text
ord proof verify change.ocp --json
ord proof verify change.ocp --object-root objects --json
```

### Real qualification and decision evidence

Run `BUILD` first. Use the separate hosted client, not the default verifier,
and the operator's pre-authorized local `ORD_M7_TEST_PROFILE` for every
non-native real lane. The unchanged M7 harness cannot pass these lanes.
Missing profile, authorization, resolution isolation, distinct custody,
live services or case registration blocks that result before execution.
Do not print the profile, inject raw credentials or substitute a contract run.

| Label | Exact command |
| --- | --- |
| `NETWORK` | `python scripts/m7-qualify.py network --mode real` |
| `STORE` | `python scripts/m7-qualify.py store --mode real` |
| `POLICY` | `python scripts/m7-qualify.py policy --mode real` |
| `REVIEW` | `python scripts/m7-qualify.py review --mode real` |
| `WITNESS` | `python scripts/m7-qualify.py witness --mode real` |
| `PROTECTED` | `python scripts/m7-qualify.py protected --mode real` |
| `LIFECYCLE` | `python scripts/m7-qualify.py lifecycle --mode real` |
| `EXIT` | `python scripts/m7-qualify.py exit --mode real` |
| `BACKUP` | `python scripts/m7-qualify.py backup --mode real` |
| `RESTORE` | `python scripts/m7-qualify.py restore --mode real` |
| `INCIDENT` | `python scripts/m7-qualify.py incident --mode real` |
| `ROLLOUT` | `python scripts/m7-qualify.py rollout --mode real` |
| `AUDIT-WIRE` | `python scripts/m8-check.py audit-wire` |
| `AUDIT-SERVICE` | `python scripts/m8-check.py audit-service` |
| `PACKET` | `python scripts/m8-check.py packet` |
| `DECISION` | `python scripts/m8-check.py decision` |

The last four commands validate submitted evidence, identity, coverage
and completeness only. They cannot conduct independent review, sign
terms or authorize a freeze. A decision validator can accept a truthful
pending record; it must reject an unsupported approval.

## 5. Completion criteria

Engineering passes only when W0 through W5 reconcile on one candidate,
R1 through R19 and AC-01 through AC-14 have positive and negative evidence,
all deferred findings are dispositioned with independent rechecks, and
the final source, build, native and real-lane records match. Record a
blocked result if any required observation is unavailable. Never invent
a final commit hash inside its own evidence.

The freeze packet must identify every founder-overridable proposal and
any accepted changes. Only Daniel's separate dated approval of the exact
packet can freeze 1.0. Pending, revise or reject keeps candidate status.
Neither engineering nor freeze opens G1, grants G3 or publishes a release.
