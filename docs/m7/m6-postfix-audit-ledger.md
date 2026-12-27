# M7-4.1 independent M6 post-fix audit ledger

**Audit target:** integrated Wave 3 candidate
`9894f76174b896f2dd15d4516977321c344c114c` (`9894f76`), reviewed in a clean
worktree before this audit artifact was added.
**Reviewer role:** independent post-fix reviewer for the M6 surface. This file
is not the M7-4.2 audit and does not certify external admission, a named
rollout, or an M8 freeze.
**Machine evidence:** `docs/m7/audit-m6-evidence.json`; frozen case pins are
`M7Q-AUDIT-M6-001` through `M7Q-AUDIT-M6-011` in
`docs/m7/qualification-case-manifest.json`.

## Scope, method, and boundary

I traced all eleven M6 rows (M6-0.1 through M6-4.2, corresponding to
SCRUM-248 through SCRUM-258) against the integrated candidate. For each row I
record the reviewed files and revision, fixture/test case, finding disposition,
and independent post-fix verification. "Passed" in the machine evidence means
that the audit item was completely traced and its exact disposition was
recorded; it does not erase limitations explicitly stated below.

The review remained synthetic and local-only. No G1 external tenant data was
used, no G2 approval is claimed, and no security or compliance gate was
weakened. Linux evidence is labeled Linux evidence only. Windows evidence is
never inferred from Linux. I did not find a genuine High or Critical defect in
the M6 implementation surface on `9894f76`; consequently there is no M6
implementation fix commit in this audit. The only code/harness delta here is
the audit registration and evidence plumbing required to run `AUDIT6`.

Independent executable evidence collected in this review before writing this
ledger:

| Check | Result |
| --- | --- |
| `cargo test --locked -p pqvcs-server-sim --test integration m6_ -- --test-threads=1` | exit 0; **75 passed, 0 failed** |
| `cargo test --locked -p pqvcs-server-sim --test integration m7_foreign_archive -- --test-threads=1` | exit 0; **4 passed, 0 failed** |
| `python3 scripts/m7-qualify.py native --mode real` | exit 0; native **Linux** lane, 4 cases / 12 assertions, backend `linux-unshare-user-net`, native summary digest `sha384:3a6befb2117136c0ffd258f1b225ba3b860017424dba36add07c1c58f6f2aa6f93e3dcaa868c01ac7c7b85fb404b438f` |
| `python scripts/m7-qualify.py audit-m6 --mode evidence` before this task | exit 1, `ERR_M7_ZERO_CASES`; this was an audit-harness/ledger gap, not an M6 product defect |

The Windows-native limitation is explicit: this Linux host cannot execute the
Windows AppContainer lane. The integrated candidate contains the Windows lane
implementation and frozen Windows cases from `0d926ba75c2795302ddd7710141bbabf69927d9b`,
but no Windows execution transcript artifact is present in the repository or in
the visible `ord-agent-runs` state for this reviewer. I therefore record prior
Windows native evidence as reported/integrated but **not independently
reproduced in this audit**. That is an evidence limitation, not a claim of a
Windows failure and not a Linux-derived Windows pass.

## Ledger items

### M7Q-AUDIT-M6-001 — SCRUM-248 / M6-0.1: freeze the local baseline

- **File/revision:** `docs/m6/local-baseline-contract.md`,
  `docs/m6/local_baseline.py`, `docs/m6/test_local_baseline.py`, and the M5 demo
  wrappers at audited source revision `9894f76174b896f2dd15d4516977321c344c114c`.
- **Case:** clean standalone/colocated human and agent proofs, same-run scope
  refusal, copied-proof JSON equivalence, mutation counters and no hosted
  configuration.
- **Finding disposition:** no prior open High/Critical finding was identified.
  The baseline remains free/local evidence rather than hosted-service evidence.
- **Independent post-fix verification:** the native Linux rehearsal executed
  the M5 implementation demo and M6 local baseline successfully under
  `linux-unshare-user-net`; the exact M6 integration selection also passed.
  Windows baseline evidence is not inferred from that Linux run.
- **Criteria traced:** AC-10, AC-14.

### M7Q-AUDIT-M6-002 — SCRUM-249 / M6-0.2: specify hosted fixtures and limits

- **File/revision:** `docs/m6/hosted-fixture-contract.md` at `9894f76`.
- **Case:** two clients in one team, second isolated team, generated colliding
  labels, policy chain, witness roster, logical clocks, limits, access matrix,
  failure schedule, pilot inventory, and expected outcome tokens.
- **Finding disposition:** fixture oracle present and internally specific; no
  open High/Critical implementation finding because this row is a contract
  artifact. The fixture correctly prohibits treating synthetic IDs as external
  admission or customer consent.
- **Independent post-fix verification:** compared the contract rows with the
  integration suites named below; the exact M6 selection exercised 75 tests
  covering scope, contracts, policy, witness, archive, export, review, journey,
  and pilot behavior.
- **Criteria traced:** AC-03, AC-14.

### M7Q-AUDIT-M6-003 — SCRUM-250 / M6-1.1: enroll and isolate a repository

- **File/revision:** `crates/pqvcs-server-hosted-runtime/src/hosted_scope.rs`,
  `crates/pqvcs-wire/src/hosted_enrollment.rs`,
  `crates/pqvcs-server-sim/tests/integration/m6_scope.rs`, and relevant CLI
  hosted enrollment code at `9894f76`.
- **Case:** `HF-ENROLL-01..03`, the access matrix, `HF-ACC-01` and
  `HF-ACC-03..08`, role boundaries, revocation rechecks, identical labels,
  wrong-repository IDs, unselected transfer choices, retries and sync-disable.
- **Finding disposition:** no prior deferred finding and no new High/Critical
  defect found. Denials are scoped and re-evaluated on retry/download;
  disabling sync stops transfers without deleting local policy/proof state.
- **Independent post-fix verification:** all nine `m6_scope_*` integration
  tests passed within the exact M6 command. Source inspection confirmed scope
  authorization is checked before hosted operations and that cross-team reads
  do not resolve objects through colliding labels.
- **Criteria traced:** AC-03, AC-14.

### M7Q-AUDIT-M6-004 — SCRUM-251 / M6-1.2: define portable adapter contracts

- **File/revision:** `crates/pqvcs-evidence-gate-adapter/src/hosted_policy.rs`,
  adjacent portable adapter modules, and
  `crates/pqvcs-server-sim/tests/integration/m6_contracts.rs` at `9894f76`.
- **Case:** versioned policy, witness, inventory and review messages; strict
  unknown/duplicate field handling; wrong pins; oversized input; JSON not being
  accepted as proof bytes; unchanged M5 offline verdicts.
- **Finding disposition:** no deferred audit exception and no new High/Critical
  defect found in the scoped review.
- **Independent post-fix verification:** both `m6_contracts_*` tests passed in
  the exact M6 run, including cross-message pin mutation and preserved local
  verifier verdict coverage.
- **Criteria traced:** AC-03, AC-07, AC-14.

### M7Q-AUDIT-M6-005 — SCRUM-252 / M6-2.1: distribute signed policy

- **File/revision:** `crates/pqvcs-wire/src/hosted_policy.rs`,
  `crates/pqvcs-server-sim/tests/integration/m6_policy.rs`, kernel/evidence
  adapter policy-release encoding, plus the prior evidence record
  `ord-agent-runs/m6-deferred-notes.md`; audited tree revision `9894f76`.
- **Case:** `HF-POL-01..10`: publication, two-client convergence, exact retry,
  fork, replay, stale writer, bad signature, interrupted activation, offline
  import, mid-run policy change, and higher-epoch restoration.
- **Finding disposition:** the prior independent policy review was reported
  clean with zero open findings. This audit retains that reference rather than
  inventing a fictitious open bug. Integrated deltas since that report are the
  team-bound `pqvcs/hosted-policy-release/v2` shape and later M7 durable
  control-plane storage; they strengthen scope binding and do not relax the
  original policy predicates.
- **Independent post-fix verification:** all seven `m6_policy_*` tests passed
  within the exact M6 run. Source/test inspection confirmed rollback,
  same-epoch divergence, stale generation, wrong signer and stale warrant cases
  remain refusals rather than active-pin movement.
- **Criteria traced:** AC-05, AC-14.

### M7Q-AUDIT-M6-006 — SCRUM-253 / M6-2.2: operate witnesses and issue receipts

- **File/revision:** `crates/pqvcs-server-proofs-witness/src/hosted_witness.rs`,
  `crates/pqvcs-server-proofs-witness/src/witness_quorum.rs`,
  `crates/pqvcs-server-sim/tests/integration/m6_witness.rs`, prior
  `reaudit-SCRUM-253-omarchy-report.md`, and
  `fix2-SCRUM-253-omarchy-report.md`; audited tree revision `9894f76`.
- **Case:** `HF-WIT-01..10`, plus the three prior Medium findings: caller-chosen
  publication origin, strippable dependent strict-head coverage, and weak test
  signature fixtures.
- **Finding disposition:** this is the missing **third post-fix read-only
  review**. The origin binding, exact two-head strict coverage requirement, and
  keyed exact-message/payload test fixtures are present with named regression
  tests. The three prior Medium findings are dispositioned fixed. No new High
  or Critical defect was found in the integrated receipt path.
- **Independent post-fix verification:** all 27 `m6_witness_*` tests passed
  within the exact M6 run, including attacker origin, stripped dependent strict
  coverage, tampered note text, tampered strict payload, exact retry after
  durable write, reconciliation, rotation, stale writer and budget tests.
- **Criteria traced:** AC-06, AC-14.

### M7Q-AUDIT-M6-007 — SCRUM-254 / M6-2.3: retain selected proof sets

- **File/revision:** `crates/pqvcs-server-hosted-runtime/src/hosted_archive.rs`,
  `crates/pqvcs-server-hosted-runtime/src/hosted_scope.rs`,
  `crates/pqvcs-server-sim/tests/integration/m6_archive.rs`,
  `crates/pqvcs-server-sim/tests/integration/m7_foreign_archive_scope.rs`, and
  prior `reaudit2-SCRUM-254-omarchy-report.md`; revision `9894f76`.
- **Case:** `HF-ACC-02` and `HF-ARC-01..09`: foreign-proof denial before
  staging, explicit closure, exact and one-over budgets, digest binding,
  conflicting retry, writer race, post-publish crash reconciliation, parent
  sync, refusal-report separation, expiry and tombstones.
- **Finding disposition:** the two durability findings (pending retry treated
  as inert, and reconciliation without parent sync) were previously fixed and
  remain fixed. The separately open decoded-repository scope defect is fixed on
  the integrated candidate: `validate_proof_scope` compares repository ID,
  format, hash algorithm, signature profile, authority journal, target log and
  target before archival. No new High/Critical defect found.
- **Independent post-fix verification:** the exact M6 run passed all archive
  tests, and the targeted foreign-scope selection passed 4/4: beta-copy denial
  before intake effects, repeated denial rather than inert success, independent
  pin mutation denial, and matching positive/inert retry. Store counts, mutation
  count and audit effects remain zero on denial.
- **Criteria traced:** AC-03, AC-10, AC-14.

### M7Q-AUDIT-M6-008 — SCRUM-255 / M6-3.1: export and replay a retained change

- **File/revision:** `crates/pqvcs-server-hosted-runtime/src/hosted_archive.rs`,
  `crates/pqvcs-server-proofs-change/src/change_proof.rs`,
  `crates/pqvcs-cli-proof/src/commands/proof_verify.rs`,
  `crates/pqvcs-server-sim/tests/integration/m6_export.rs`,
  `crates/pqvcs-hosted-service/tests/integration/m7_protected_journey.rs`, and prior
  `wave3-SCRUM-255-omarchy-report.md`; revision `9894f76`.
- **Case:** `HF-EXP-01..08`: frozen inventory, original proof bytes, closure,
  disconnected read-only replay, missing/mutated object incompleteness, policy
  or witness evidence mutation, unsafe names, aggregate/count bounds, inclusive
  cutoff and first denied cutoff+1 access.
- **Finding disposition:** the skipped independent export audit is now performed.
  The old exact-`ERR_PCC_WITNESS_MISMATCH` limitation is closed on the
  integrated candidate by the M7 protected-proof path: the substituted but
  well-framed witness evidence variant is verified to exit 1 with
  `ERR_PCC_WITNESS_MISMATCH`; missing receipt/object evidence remains exit 2.
  No High/Critical export defect found.
- **Independent post-fix verification:** all six `m6_export_*` tests passed in
  the exact M6 run. The fresh native Linux rehearsal also passed the frozen
  export replay matrix with read-only isolated verification, byte-identical
  JSON/exit behavior and zero writes. Windows export replay is not claimed from
  Linux evidence.
- **Criteria traced:** AC-07, AC-10, AC-14.

### M7Q-AUDIT-M6-009 — SCRUM-256 / M6-3.2: build the shared exception queue

- **File/revision:** `crates/pqvcs-server-hosted-runtime/src/hosted_review.rs`,
  `crates/pqvcs-server-sim/tests/integration/m6_review.rs`, and prior
  `wave3-SCRUM-256-omarchy-report.md`; revision `9894f76`.
- **Case:** `HF-REV-01..06`: duplicate grouping, filtering, accepted versus
  incomplete versus report-only rows, scope/next action, two-reviewer claim and
  handoff, stale revision loss, replacement-head supersession, reproduced
  refusal separation, inventory paging and audit capacity.
- **Finding disposition:** the skipped independent queue review is now performed
  after integration. No new High/Critical defect found. Review state remains
  non-authoritative: it cannot consume a warrant, convert a report into proof,
  alter proof bytes, or move Git refs.
- **Independent post-fix verification:** all six `m6_review_*` tests passed in
  the exact M6 run, including concurrency/stale update, cross-team subject
  isolation, report-only behavior and replacement-head freshness. The original
  missing full-CI caveat is not converted into a claim here; this ledger records
  only the commands actually run.
- **Criteria traced:** AC-05, AC-14.

### M7Q-AUDIT-M6-010 — SCRUM-257 / M6-4.1: rehearse the complete exit path

- **File/revision:** `crates/pqvcs-server-sim/tests/integration/m6_journey.rs`,
  `scripts/m7-native-rehearsal.py`, `scripts/m7-offline.py`,
  `docs/m7/offline-isolation.md`, `scripts/m5-demo-contract.sh`,
  `scripts/m5-demo-contract.ps1`, prior `wave4-SCRUM-257-omarchy-report.md`, and
  the integrated Windows lane commit `0d926ba75c2795302ddd7710141bbabf69927d9b`;
  audited tree revision `9894f76`.
- **Case:** unenrolled baseline, enrollment isolation, policy, witness, archive,
  review, export, cancellation, post-cutoff denial, outage/disable comparison,
  read-only disconnected replay, and native Linux/Windows offline journeys.
- **Finding disposition:** the prior Linux implementation evidence was strong;
  the two Windows-specific defects (`ERR_PCC_NONCANONICAL at proposal.paths`
  and missing real Windows offline isolation) are addressed in the integrated
  candidate by the Windows path canonicalization and AppContainer/Sandbox lane.
  However, this reviewer can independently execute only the native Linux lane
  on this host. The Windows lane is therefore recorded as integrated/reported
  native evidence, not independently reproduced here; no Linux result is used
  as a Windows substitute.
- **Independent post-fix verification:** `m6_journey_complete_exit_path_rehearsal`
  passed in the exact M6 run. The fresh native Linux qualification passed all
  four `M7Q-NATIVE-LINUX-*` cases using `linux-unshare-user-net`.
- **Criteria traced:** AC-03, AC-05, AC-06, AC-07, AC-10, AC-14.

### M7Q-AUDIT-M6-011 — SCRUM-258 / M6-4.2: run the synthetic pilot and preserve G2 boundary

- **File/revision:** `crates/pqvcs-server-sim/tests/integration/m6_pilot.rs`,
  `docs/m6/g1-pilot-terms.md`, `docs/m6/g2-pilot-evidence.md`,
  `scripts/m7-native-rehearsal.py`, prior `wave4-SCRUM-258-omarchy-report.md`,
  and integrated Windows lane commit `0d926ba75c2795302ddd7710141bbabf69927d9b`;
  audited tree revision `9894f76`.
- **Case:** real `ord agent` synthetic walkthrough, accepted in-scope proof,
  report-only `ERR_ACW_SCOPE`, hosted policy/witness/archive/review/export
  flow, review handoff, cancellation/cutoff behavior, disconnected replay,
  prompt count, setup friction, Git mapping and witness-binding evidence.
- **Finding disposition:** the original pilot record remains pending founder
  G2 and is not an approval. The original missing Git commit/tree/mapping
  binding is closed in the integrated pilot assertions: the colocated proof now
  must carry post-export commit, tree and mapping-record bindings. The durable
  synthetic hosted witness receipt is retained beside the proof in the export;
  the ledger does not overstate it as the same thing as the later protected-v2
  embedded witness descriptor, although the M7 protected journey separately
  proves that embedded path. No G1 external tenant data was used.
- **Independent post-fix verification:** `m6_pilot_internal_synthetic_walkthrough_records_g2_evidence`
  passed in the exact M6 run. Native Linux rehearsal repeated the pilot path
  successfully. As with M6-4.1, Windows native evidence is lane-separated and
  not independently reproduced on this Linux host.
- **Criteria traced:** AC-03, AC-05, AC-06, AC-07, AC-10, AC-14.

## Aggregate disposition

No genuine High or Critical M6-surface implementation defect was confirmed on
`9894f76`, so no M6 implementation repair was made by this audit. The previous
Medium findings for SCRUM-253 and SCRUM-254 are closed on the integrated
candidate. The skipped SCRUM-255 and SCRUM-256 reviews are completed by this
ledger. SCRUM-252's prior clean evidence is retained and its integrated deltas
were rechecked. SCRUM-257 and SCRUM-258 have fresh real native Linux evidence
plus lane-separated integrated Windows support; independent Windows execution
remains explicitly outside what this Linux review can reproduce.

Engineering attention still required outside this audit artifact: obtain and
archive an actual Windows-native transcript/artifact for the integrated final
candidate before any two-platform final qualification claim, and keep G2/G1/G3
as separate human decisions. This audit does not waive either requirement.
