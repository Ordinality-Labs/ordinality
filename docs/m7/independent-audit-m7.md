# M7-4.2 independent audit of candidate `9894f76`

**Audit artifact status:** complete audit record; **not** an engineering pass,
external-admission decision, founder decision, rollout approval, or format freeze.
**Audited candidate:** `9894f76174b896f2dd15d4516977321c344c114c` (`9894f76`).
**Audited delta:** `2e211afb2597bed7be01506a45f5795f6ca7d705..9894f76174b896f2dd15d4516977321c344c114c`.
**Audit branch:** `m7/scrum-283-m7-4.2`.
**Reviewer:** Devin CLI (SWE-2.1 Max), acting as an independent machine reviewer in this session.

## 1. Independence, scope, and method

The M7 implementation commits in the audited range are authored by Daniel
Whitaker. This reviewer did not author or commit any part of the candidate
being audited. This is independent process review by an agent, not a second
human/founder review and not a substitute for any required human approval.
Entire live-session collision checks were attempted before editing but could
not run because the local Entire installation is not authenticated; no
authentication/setup action was taken.

The audit covered the complete 117-file M7 implementation delta, not a sample.
`audit-m7-input-manifest.json` records every changed path, its status, byte
length, and SHA-384 at the audited candidate. The review covered adapters,
storage, transport, policy, wire, CLI, custody, workers, platform runners,
dependencies, restore, and rollout. The method was:

1. read `requirements.md`, `design.md`, `tasks.md`, the M6 gate documents, and
   the qualification contracts;
2. inventory every changed file and inspect the owning implementation and test
   modules, with deepest attention to fail-closed, scope, durability, wire,
   custody, recovery, and operational boundaries;
3. trace positive and negative tests named in the implementation;
4. run independent vector, firewall, formatting, and focused Rust rechecks;
5. record implementation evidence separately from missing real-mode or
   platform evidence. No external tenant data, production credential, external
   host, or G1/G2/G3 approval was used or inferred.

Digest convention: unless a row names an executable command, “evidence” means
source and tests present at candidate `9894f76`; it does not mean this audit
accepts a simulation as production-adapter evidence. Digests of the complete
input inventory, this report, and command logs are referenced by the machine
evidence envelope `audit-m7-evidence.json`.

## 2. Implementation-delta review summary

| Area | Exact candidate source reviewed | Audit result |
| --- | --- | --- |
| Dependency and firewall changes | `Cargo.toml`, `Cargo.lock`, `deny.toml`, `supply-chain/approved-graph.toml`, `crates/pqvcs-build-firewall/src/{firewall.rs,qualification.rs}` | PostgreSQL/native-TLS graph is explicitly pinned and firewall-qualified. No weakening of `deny.toml` or the build firewall was found. Independent `FIREWALL` passed. |
| PostgreSQL storage adapter | `crates/pqvcs-hosted-store/src/lib.rs` | Implements scoped keys, TLS configuration, fresh connections, transactions, immutable chunks, CAS revision/fence state, audit/outbox, pending resolution, barriers, and bounded inputs. Unit coverage is schema/bounds/recovery oriented; no live PostgreSQL qualification run or operator profile evidence exists in the candidate. |
| Recovery adapter | `crates/pqvcs-hosted-store/src/recovery/mod.rs` | Implements sealed encrypted snapshots/journals, scoped key rotation, independent custody/floors, quarantine, fencing, tombstone/grant/cancellation reconciliation, and negative restore tests. Evidence is strong reducer/unit evidence but not real independent-custody service evidence. |
| Transport | `crates/pqvcs-hosted-net/src/lib.rs`, `crates/pqvcs-hosted-client/src/hosted_transport.rs` | Canonical bounded frames, allowlisted operations, challenge/nonce, scoped identities, deadlines, cancellation, chunking, tamper/replay/scope negatives. The crate itself states it is not the TLS 1.3 HTTPS reference transport and not a production encrypted endpoint. This is a critical acceptance blocker for R4/R5-hosted service claims. |
| Hosted service binary and control plane | `crates/pqvcs-hosted-service/src/{main.rs,lib.rs}` | Control-plane journaling, retry resolution, policy and review reducers, lifecycle workers. The binary is explicitly a development/transport qualification listener, not a production adapter. Service integration tests use loopback custom transport plus file or in-memory state adapters, not production PostgreSQL/TLS service deployment. |
| Policy and review | `crates/pqvcs-server-hosted-runtime/src/hosted_scope.rs`, `hosted_policy.rs`, `hosted_review.rs`, `crates/pqvcs-hosted-service/tests/integration/m7_control_plane.rs` | Two-client convergence, wrong signer/fork/rollback/stale ACW negatives, restart dedup/filter/actor/handoff/revision behavior are implemented and independently rechecked. Real-mode production distribution evidence remains absent. |
| Roster transition and witness v2 | `crates/pqvcs-wire/src/roster_transition.rs`, `roster_transition/tests.rs`, `witness_quorum_v2.rs`, `crates/pqvcs-server-sim/tests/integration/m7_witness_rotation.rs` | Authorized epoch 0→1→2 chain, exact continuity/cut/receipt binding, strict components/intersections, stale/mixed/fork/crash negatives, Python/Rust vector agreement. Strong synthetic/sans-I/O evidence. Real independent operator-process network qualification remains absent. |
| Protected proof wire and CLI | `crates/pqvcs-wire-proofs/src/protected_proof/mod.rs`, `change_proof.rs`, `crates/pqvcs-cli-proof/src/proof.rs`, `commands/proof_create.rs`, `commands/proof_verify.rs`, CLI integration tests | v2 descriptor/dispatch/replay, missing/incomplete/mismatch behavior, v1 byte stability, first/subsequent Git rereads, stale/partial/raced publication negatives, protected journey across rotations. Strong local/synthetic evidence. |
| Custody, terms, exit | `hosted_terms.rs`, `hosted_exit.rs`, `hosted_archive.rs`, hosted-service lifecycle/exit tests | External terms schema/admission matrix, custody/retention/cancellation/purge/exit logic and many boundary negatives. Admission is not integrated as a production service enforcement path; evidence remains reducer and drill evidence only. |
| Operations and incident | `hosted_operations.rs`, `hosted_incident.rs`, operations/incident contracts and runbooks | Append-only audit chain, bounded redacted telemetry, alert/clear/missing sample behavior, incident routing/containment/approval/release gates. Strong reducer and contract evidence; not production telemetry or notification evidence. |
| Lifecycle workers, restore, rollout | `crates/pqvcs-hosted-service/tests/integration/{lifecycle.rs,exit_drill.rs,rollout_drill.rs}`, `docs/m7/{recovery-incident-drill.md,rollout-qualification.md}` | Local drills exercise inventory, retry, foreign/unsafe input, cancellation, deletion, restore, canary abort, rotation, forward recovery, and exit. Documents correctly state these are local/in-memory or synthetic and not production-adapter evidence. |
| Platform runners | `scripts/m7-offline.py`, `scripts/m7-native-rehearsal.py`, `docs/m7/offline-isolation.md`, `docs/m7/test_m7_offline.py`, `test_m7_native_rehearsal.py` | Linux namespace and Windows AppContainer lanes are implemented with explicit fail-closed probes. This Linux audit could not execute Windows-native evidence. Linux rehearsal remains synthetic/local-only. |
| Qualification harness | `scripts/m7-qualify.py`, `docs/m7/qualification-case-manifest.json`, `qualification-evidence-schema.json`, `service-fixture-contract.md` | Harness is strict about profile shape, secrets, real/evidence modes, exact assertions, zero cases, and non-disposable endpoints. Before this audit it had zero `audit-m7` cases and no production-adapter runner registrations for real lanes. |

## 3. Requirement matrix R1-R19

Dispositions use: **met-local** (credible local/synthetic engineering evidence),
**partial** (implementation exists but a required integration or negative path is
missing), **blocked** (acceptance evidence absent or expressly disqualified),
and **boundary-held** (the correct result is refusal/pending rather than approval).

| Req. | Exact source, tests, negative cases, evidence | Disposition |
| --- | --- | --- |
| R1 | `docs/m6/g1-pilot-terms.md`, `docs/m6/g2-pilot-evidence.md`, `docs/m7/external-admission-checklist.md`; `hosted_terms.rs` tests `pending_g2_denies_before_payload`, signer/scope/expiry/revocation matrix; incident release tests `m7inc_release_gate_*`. No external payload or approval artifact found. | **Boundary-held** for engineering separation; founder G2/external G1/G3 remain pending. |
| R2 | CLI local proof tests `human_proof_create_and_verify_work_in_a_standalone_repository`, `human_proof_create_and_verify_work_in_a_colocated_repository`; `proof_verify.rs`; no-default build in `FIREWALL`; `scripts/m7-native-rehearsal.py` unenrolled/disabled/outage/cancelled comparisons. | **Met-local** for local independence on Linux; Windows native confirmation is absent in this audit environment. |
| R3 | `change_proof.rs`, `protected_proof.rs`, `roster_transition.rs`; tests `v1_byte_stability_and_mixed_version_refusal`, roster signature/scope/digest and retired-key refusals; legacy `VECTORS` pass. | **Met-local** for preservation/no re-signing in reviewed code. |
| R4 | `pqvcs-hosted-net` says it is not TLS 1.3 HTTPS/production; `pqvcs-hosted-service` main says development harness; `pqvcs-hosted-store` is a real PostgreSQL adapter but no live profile/runner evidence. Negatives exist for custom socket authentication. | **Blocked** as a real production service boundary. |
| R5 | Scope checks in `hosted_archive.rs`, `hosted_scope.rs`, service control plane; tests `foreign_copy_unsafe_name_and_inventory_mismatch_have_no_effects`, `m7_foreign_archive_scope.rs`, wrong identity/scope transport tests. | **Partial** locally; production encrypted isolation and real two-team qualification blocked. |
| R6 | `pqvcs-hosted-store` CAS/pending implementation; lifecycle test `closure_inventory_reread_and_lost_acknowledgement_retry`; capacity bounds in manifest; retry/conflict paths. | **Partial**; no live PostgreSQL contention/crash/capacity qualification evidence. |
| R7 | `m7_policy_two_clients_converge_and_wrong_signer_fork_rollback_stale_acw_lose`; `m7_review_restart_preserves_dedup_report_filter_actor_history_and_lifecycle`; protected journey review assertions. | **Met-local** for reducer/control-plane behavior over custom loopback/file test adapters; production distribution evidence is not claimed. |
| R8 | `roster_transition.rs` and tests for positive chain, nonzero genesis/naked pin, gap/overflow/fork, digest/scope/signature, key reuse, evidence mismatch, 64-chain bound; Python independent vectors. | **Met-local** for candidate transition verification. |
| R9 | `witness_quorum_v2.rs`; `m7_publish_recover_and_rotate_through_epochs_zero_one_two`; duplicate/separated/missing strict, stale writer/mixed epoch/stale clock/fork, crash-before/after CAS/storage negatives. | **Met-local/synthetic**; real independent operator exchange remains unqualified. |
| R10 | CLI/proof implementation and `m7_git_publication_first_and_next_proofs_bind_actual_git_rereads`, protected journey across two cuts, stale previous/partial mapping/race negatives, witness mismatch tests. | **Met-local** for protected CLI proof binding in synthetic journey. |
| R11 | `docs/m7/candidate-wire-table.*`, `roster-transition-wire-table.json`, wire/vector generators/readers; v1 stability, mixed-version refusal, bounded chain tests; `VECTORS` 22/22 pass. | **Met-local** as an M8 freeze candidate corpus; no 1.0 freeze claimed. |
| R12 | `hosted_terms.rs` canonical terms/approval and admission matrix, payload-loader negative, wrong tenant/revision/signer/time/revocation cases. | **Partial**; reducer exists but no production service intake enforcement or signed real external G1 exists. External admission remains closed. |
| R13 | `hosted_archive.rs`, `hosted_exit.rs`, lifecycle/exit tests for class preview, foreign copy, unsafe names, inventory mismatch, copy purge, backup deadline/key-erasure refusal. | **Met-local** for synthetic custody minimization logic; production custody separation evidence blocked with R4/R6. |
| R14 | `hosted_exit.rs` tests both expiry/cutoff orderings, equality/+1 ms, unknown time; lifecycle repeated cancellation/deletion/no-resurrection; exit drill boundary tests. | **Met-local** for reducer/worker time-limit behavior. |
| R15 | Export/exit implementation and `m7exit_*`, lifecycle and native replay tests; negative unsafe/altered/missing inventory corpus. | **Met-local** on Linux synthetic path; Windows clean-machine evidence absent. |
| R16 | `hosted_operations.rs` tests audit chain/durability, cardinality, latency separation, alert/clear, unknown windows, saturation, redaction/canary; operations contract oracle. | **Met-local** for reducer/contract; no production observability deployment evidence. |
| R17 | `recovery.rs` tests sealed encrypted backup, key rotation, sequence gap, wrong tenant, corrupt/substituted manifest, revoked access, stale writer, floor gap; lifecycle `m7restore_deployment_loss...`. | **Partial**; strong local/unit recovery logic but no real independent backup custody/timed production restore qualification. |
| R18 | `hosted_incident` tests severity routing, acknowledgement clocks, evidence access, freeze, dual approval, closure, release gates, rollback/forward; `rollout_drill.rs`; incident/runbook docs. | **Met-local** for synthetic drills and stop controls; explicitly not production incident/notification evidence. |
| R19 | Foreign-proof scope tests, Windows proposal path tests in `proof.rs`, offline runners, native rehearsal, M6 journey/pilot references. `audit-m6` still has zero registered cases in candidate. | **Partial/blocked**; Windows native evidence and complete M6 post-fix re-audit are absent from the audited candidate. |

## 4. Acceptance matrix AC-01 through AC-14

| AC | Evidence and negative coverage located | Audit disposition |
| --- | --- | --- |
| AC-01 | `hosted_terms` pending G2, absent/placeholder signer, wrong tenant/scope, expired/revoked, fully authorized synthetic control; incident release-gate matrix. No external payload admitted. | **Met at reducer/contract level**; production admission remains closed. Not a founder/external decision. |
| AC-02 | Local standalone/colocated tests, no-default build, native Linux rehearsal controls, path canonicalization tests. | **Partial**; Windows native implementation run within 300 seconds was not available/executed here. |
| AC-03 | Wrong identity/scope/challenge/body transport negatives and foreign archive no-effect tests exist. | **Blocked**; no real encrypted production service connections/two-team qualification. |
| AC-04 | Store/lifecycle retry, fence, CAS, lost acknowledgement and capacity designs/tests exist. | **Blocked** for production durability; no live PostgreSQL two-writer/crash/capacity evidence. |
| AC-05 | Control-plane two-pin/stale ACW/review restart tests independently passed 2/2. | **Met-local** for integrated reducer/custom transport evidence; production-service claim not made. |
| AC-06 | Epoch 0→1→2 roster/witness tests, strict/intersection/stale/mixed/crash negatives, vector agreement independently passed. | **Met-local/synthetic**; real operator-process network evidence absent. |
| AC-07 | Git reread and protected journey evidence exists; v2 missing/mismatch/stale/earlier malformed negatives. | **Met-local** for CLI/synthetic protected proof path. |
| AC-08 | Rust/Python reader agreement, unchanged legacy vectors, refusal offsets, 64-transition bound; independent `VECTORS` 22/22 passed. | **Met-local** for M8 compatibility evidence. |
| AC-09 | Terms/custody/exit purge, boundary ordering, backup retirement and resurrection negatives exist. | **Met-local/synthetic**; real custody/service enforcement blocked as above. |
| AC-10 | Exit/replay logic and negative inventory evidence exist locally; native Linux rehearsal is synthetic/local-only. | **Partial**; both-platform clean isolated second-process evidence is incomplete in this audit. |
| AC-11 | Operations reducer tests independently passed 21/21; contract covers denominators, alerts, telemetry loss, redaction. | **Met-local/contract**; no deployed production observability evidence. |
| AC-12 | Recovery unit tests independently passed within hosted-store 20/20 and lifecycle drill exists. | **Partial**; timed new-deployment real restore with independent custody is not evidenced. |
| AC-13 | Incident tests independently passed 18/18; rollout drill documents stop/abort/forward-only controls. | **Met-local/synthetic**; no real notifications or external rollout. |
| AC-14 | This audit supplies complete M7 review coverage and machine evidence, but candidate lacks `audit-m6` cases, both native full checks, final M8 dossier/decision records. | **Blocked/incomplete** for final acceptance. |

## 5. Findings and dispositions

No small, locally patchable High/Critical implementation defect was confirmed in
the exercised local/synthetic code paths, so this audit does not make a
production-code fix or claim a post-fix sign-off. The following are exact open
acceptance findings, not waivers:

| ID | Severity / class | Finding | Disposition |
| --- | --- | --- | --- |
| M7A-F-01 | Critical acceptance gap | The implemented hosted service transport is explicitly not the TLS 1.3 HTTPS reference transport and not a production encrypted endpoint (`pqvcs-hosted-net/src/lib.rs` header); the binary is explicitly a development/transport qualification harness (`pqvcs-hosted-service/src/main.rs` header). | Open. Blocks R4/R5, AC-03, and production use. Not patched in this audit because replacement belongs to the transport/service owning rows and requires a distinct qualified design/dependency/profile. |
| M7A-F-02 | Critical evidence gap | Real qualification lanes have no registered production-adapter runner; `scripts/m7-qualify.py` fails closed with “no production-adapter runner is registered yet”. `ORD_M7_TEST_PROFILE` was not present in this environment. | Open. Blocks STORE/NETWORK/POLICY/REVIEW/LIFECYCLE/WITNESS/BACKUP/INCIDENT/PROTECTED/EXIT/RESTORE/ROLLOUT real-mode evidence and AC-03/AC-04. |
| M7A-F-03 | High integration gap | External G1 admission is a reducer and test matrix; it is not wired into a production service intake/dispatch path. | Open but safe-by-default because external admission remains closed. Blocks any external-custody readiness claim. |
| M7A-F-04 | High evidence gap | PostgreSQL/recovery implementation tests are unit/adjacent; no live database, independent custody, two-writer, crash, or capacity qualification evidence is present. | Open. Blocks AC-04 and full AC-12. |
| M7A-F-05 | Medium platform gap | This Linux audit cannot execute or certify Windows AppContainer/native Windows evidence. | Open pending actual Windows native run. Blocks AC-02/AC-10/AC-14 completion. |
| M7A-F-06 | Medium audit-chain gap | Candidate had zero `audit-m7` cases (`ERR_M7_ZERO_CASES`) and still has zero `audit-m6` cases. | `audit-m7` artifact/case registration is supplied by this task; M6 re-audit remains open under M7-4.1 and blocks AC-14. |
| M7A-F-07 | Boundary confirmation | G1 external tenant data, G2 continue approval, G3 named rollout, production launch, and 1.0 freeze are all absent. | Correctly pending/closed. No action needed for synthetic engineering; no approval inferred. |

## 6. Independent rechecks already executed on the unmodified candidate

- `python scripts/m7-qualify.py audit-m7 --mode evidence` before adding audit cases: exit 1, `ERR_M7_ZERO_CASES` (expected pre-artifact failure; no pre-fix sign-off).
- `python -m unittest discover -s docs/m7 -p 'test_wire_*.py'`: 22/22 passed, exit 0.
- `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .`: exit 0.
- `cargo deny --locked --all-features check`: exit 0.
- `cargo build --locked -p pqvcs-cli --no-default-features`: exit 0.
- `cargo fmt --all -- --check`: exit 0.
- `git diff --check`: exit 0.
- `cargo test --locked -p pqvcs-server-core m7_roster_transition -- --test-threads=1`: 10/10 passed.
- `cargo test --locked -p pqvcs-server-core v2_ -- --test-threads=1`: 8/8 passed.
- `cargo test --locked -p pqvcs-server-core hosted_terms -- --test-threads=1`: 17/17 passed.
- `cargo test --locked -p pqvcs-server-core m7sig_ -- --test-threads=1`: 21/21 passed.
- `cargo test --locked -p pqvcs-server-core m7inc_ -- --test-threads=1`: 18/18 passed.
- `cargo test --locked -p pqvcs-hosted-store -- --test-threads=1`: 20/20 passed.
- `cargo test --locked -p pqvcs-hosted-service --test m7_control_plane -- --test-threads=1`: 2/2 passed.
- `cargo test --locked -p pqvcs-hosted-service --test lifecycle closure_inventory_reread_and_lost_acknowledgement_retry -- --test-threads=1`: 1/1 passed.
- A first CLI test invocation used the nonexistent target name `integration` and failed with Cargo exit 101 before running tests; this was an audit command mistake, not product evidence. The corrected target is rechecked in the post-artifact verification section.

Final post-artifact command results are appended in section 7 after the audit
manifest/evidence registration is completed.

## 7. Post-artifact verification log

The following commands were run after registering the audit cases and evidence.
`ORD_M7_EVIDENCE` was set only to satisfy the harness's documented evidence-input
prerequisite; the executable verification command itself remained exactly
`python scripts/m7-qualify.py audit-m7 --mode evidence`.

- `python scripts/m7-qualify.py audit-m7 --mode evidence`: **exit 0**; 7/7 audit cases and 26/26 assertions passed; evidence digest `sha384:8e85e23f1373cd99f04a6d8acd00ad41407140a3f467aa8fbb88aadd62f9391c66d7c116c29336e1ad8745d0f3b69cea`.
- `python -m unittest discover -s docs/m7 -p 'test_wire_*.py'`: **exit 0**; 22/22 passed.
- `python -m unittest docs/m7/test_m7_qualify.py`: **exit 0**; 52/52 passed.
- `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .`: **exit 0**.
- `cargo deny --locked --all-features check`: **exit 0**.
- `cargo build --locked -p pqvcs-cli --no-default-features`: **exit 0**.
- `cargo fmt --all -- --check`: **exit 0**.
- `git diff --check`: **exit 0**.
- Corrected protected-journey recheck `cargo test --locked -p pqvcs-cli --test backend_integration protected_agent_journey_across_two_roster_rotation_cuts -- --test-threads=1`: **exit 0**, 1/1 passed.
- Corrected Git-publication recheck `cargo test --locked -p pqvcs-cli --test cli_integration m7_git_publication_first_and_next_proofs_bind_actual_git_rereads -- --test-threads=1`: **exit 0**, 1/1 passed.
- `cargo test --locked -p pqvcs-hosted-net -- --test-threads=1`: **exit 0**, 19/19 passed.

Post-artifact log SHA-384s, without `sha384:` prefix: AUDIT7 `f6a08b65a207fbd962ffbabb5f67a1995482a14f4b119242c668d748c76efe3270f20880be28c8abe3faafe1bd85f4af`; Python final `8c7428be1eddebe2a643bbab499085f33d36185b0ca48dc97ff0e2644691c68b2d25a39a4f9fe567a9dcf59682e36c57`; FIREWALL final `5d6927d383d7d5aafb1ae202f64da5aa8fddeb0f3010bdcc3a574544f2e3dfc01d8b4cf899936fdbc0fbda4e9094502f`; format/diff final `f8c0777855198282a52426d1b0ce44f662048c8b609dd0790171f9a786aa6ec3f8b2bb8f53a10cfb16c3b7ddc87c63a0`.

`bash scripts/check.sh` was also run for repository-local validation parity. It completed with **exit 1**: eight existing `no-default-backend`/interim-build exact-selector outcomes failed in `pqvcs-keystore` and `pqvcs-sign` (for example an expected interim algorithm/build string was observed as the default build). Those tests are outside the M7 documentation/audit-artifact delta and were not diagnosed or fixed as part of this task; the failure is recorded rather than hidden. It is not part of the frozen `AUDIT7` evidence envelope and does not alter the audited candidate.
