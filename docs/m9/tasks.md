# M9 tasks: integration rehearsal, native workspaces and everyday switching

**Status:** draft task list for the [requirements](requirements.md) and
[design](design.md), for Daniel Whitaker's review. Three Jira epics
(SCRUM-319 M9a, SCRUM-320 M9b, SCRUM-348 M9c) and 17 tasks, one section
per Jira key, in start order. No task has started. Every box is open.

Count progress from the repository root:

```sh
grep -c '^- \[x\]' docs/m9/tasks.md   # done boxes
grep -c '^- \[.\]' docs/m9/tasks.md   # all boxes
grep -c '^- \[x\] \*\*Done' docs/m9/tasks.md   # finished tasks, of 17
```

## 1. Working rules

- One section is one Jira task. Its **Done** box is ticked only when every
  acceptance box in it is ticked and its tests pass on native Linux and
  native Windows. Tick boxes in the PR that delivers the evidence.
- "Depends on" controls start. A decision (D1 to D8) or a prerequisite PR
  is a gate, not a task. A blocked check blocks its task, not unrelated
  tasks. Report missing infrastructure as blocked; never replace a real
  case with a simulation.
- Use SpannerCG first for every code question (`spannercg explore "<q>"
  --repo Ordinality-Labs/ordinality`), then confirm on disk; the index can
  lag `origin/main`. Use Codex CLI workers where feasible, one worktree per
  task under the conductor's `crew/` branch prefix.
- One integrator owns shared files: `crates/pqvcs-cli/src/main.rs`,
  `crates/pqvcs-cli/src/commands/mod.rs`, `Cargo.toml`, `Cargo.lock`,
  `deny.toml` and the factored import conversion in
  `crates/pqvcs-cli-git/src/git/import.rs`. Workers own new modules, test files
  and `docs/m9/` fragments. New test files are registered by `mod` lines in
  `cli_integration.rs`, `backend_integration.rs` or `fault_integration.rs`,
  which the integrator also owns. The M9b and M9c streams both touch
  `crates/pqvcs-cli-git/src/git/colocate.rs` and `crates/pqvcs-cli-core/src/wc/state.rs`:
  serialize those PRs.
- Every task keeps the frozen wire (`FROZEN` below) green. No new domain
  tag, signed record, op code, Tree kind, View or Conflict version. A task
  that seems to need one stops and reports `question`.
- Add no legacy-named path or identifier; use `.ord`. New formats wait for D5.
- Do not run full suites by hand before pushing. Iterate with targeted
  checks (`cargo test -p <pkg> <filter>`,
  `bash scripts/check.sh --worker -p <pkg> -E '<filter>'`,
  `pwsh scripts/check.ps1 -Quick`); let `.githooks/pre-push` and CI run
  the rest. Never `--no-verify`. On Windows put
  `C:\Program Files\Git\bin` ahead of WSL `bash.exe` on `PATH`.
- Generated fixtures only, in disposable local directories. The dogfood
  run reads the live Ordinality PR stream and writes nothing to it.

## 2. Gates

| Gate | Needed by | State on 2026-12-22 |
| --- | --- | --- |
| D1 scope cuts | SCRUM-353, SCRUM-354 | Open. |
| D2 repair-time protocol | SCRUM-331 | Open. |
| D3 close SCRUM-349 | SCRUM-349 | Open; evidence on main (PR #716). |
| D4 no Tree change for submodules | SCRUM-350 | Open. |
| D5 naming and `.ord` rename | Every task that adds a format or command name | Open. Design and tests may start; format strings and command names land after D5. |
| D6 workspace placement | SCRUM-332 to SCRUM-334 | Open. |
| D7 PR #690 | None in M9 (no task depends on it) | Open. |
| D8 post-freeze local versions | SCRUM-330 frozen-wire test baseline | Open. |
| P1 colocation PRs #591, #723, #585, #598 | SCRUM-351 | All open; #723 mergeable, the others conflicting. Rebase and merge first. |
| P2 undo PRs #626, #635 | SCRUM-352 | Both open and conflicting. |
| P3 JSON and graph PRs #637, #639 | SCRUM-354 | Both open and conflicting. |
| P4 PR #664 reworked under D6 | SCRUM-332 | Open and conflicting; cannot land as written (design section 9). |

## 3. Order

| Wave | Tasks | Joins on |
| --- | --- | --- |
| 1 | SCRUM-324, SCRUM-329, SCRUM-349 | None; start now. |
| 2 | SCRUM-325, SCRUM-332, SCRUM-351, SCRUM-352 | Wave 1 task each depends on, plus D6, P1, P2. |
| 3 | SCRUM-326, SCRUM-333, SCRUM-350, SCRUM-353 | SCRUM-325, SCRUM-332, SCRUM-351. |
| 4 | SCRUM-327, SCRUM-334 | SCRUM-326, SCRUM-333. |
| 5 | SCRUM-328, SCRUM-354 | SCRUM-327, P3. |
| 6 | SCRUM-330 | SCRUM-324 to SCRUM-328. |
| 7 | SCRUM-331 | SCRUM-324 to SCRUM-330. |

M9a, M9b and M9c are separate code areas and run as three streams. M9b does
not block M9a.

## 4. Tasks

### 1. SCRUM-324 - M9a-1: read-only candidate inventory and availability diagnostics

- **Requirements:** R3, R4. **AC:** AC-02, AC-03.
- **Depends on:** none. **Parallel with:** SCRUM-329, SCRUM-349.
- **Deliverables:** rehearsal module skeleton with the inventory stage
  (design 2.1), `ord rehearse inventory` (name pending D5) with text and
  `--json`, the `pqvcs/rehearsal-inventory/v1` schema under
  `docs/m9/schemas/`, and the opt-in GitHub listing without fetch.
- **Tests:** `crates/pqvcs-cli/tests/integration/cli_rehearse.rs`
  (`m9_rehearse_inventory_*`); before/after digest helper shared with
  later tasks; schema case in `docs/m9/test_m9_schemas.py`.

- [x] Each of the seven availability states is reached by a fixture, with
      its reason and next step.
- [x] Missing objects, shallow bases and format mismatch never appear as
      `available`.
- [ ] Output order is identical across two runs and both systems.
- [x] 1,024 candidates list fully; 1,025 report `truncated`.
- [x] Working tree, ord repository directory, `.git` and refs have equal
      digests before and after (`READONLY`).
- [x] `--github` without `gh` or network marks candidates `unknown`;
      without `--github` no network call is made.
- [ ] `RUST-WORKER`, `SCHEMAS` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 2. SCRUM-329 - M9a-6: benchmark and replay corpus

- **Requirements:** R9. **AC:** AC-08.
- **Depends on:** none. **Parallel with:** SCRUM-324, SCRUM-349.
- **Deliverables:** `docs/m9/corpus/manifest.json`
  (`pqvcs/m9-corpus-manifest/v1`) and its schema; a corpus script under
  `docs/m9/` that recovers the Trail snapshot heads from PR timelines,
  pins the current open-PR snapshot and generates the synthetic cases
  (design 8); the thin bundle if at most 8 MiB.
- **Tests:** `docs/m9/test_corpus_manifest.py` (pins, digests, refusal of
  changed or missing inputs); synthetic generator determinism test.

- [x] Trail snapshot: each of the 40 heads recovered or listed as
      unrecoverable with the reason.
- [x] Recovered heads checked with `git merge-tree` against the published
      totals (40, 780, 72, 29, 43); any difference recorded.
- [x] Current open-PR snapshot pinned with base, heads and SHA-384.
- [x] Synthetic cases cover renames, deletions, modes, binary, symlinks,
      submodules, criss-cross, order effects, divergent trees and missing
      objects.
- [x] Generator output is byte-identical across two runs and both systems.
      (`docs/m9/test_byte_identical.py` runs in the Linux and Windows static lanes.)
- [x] Bundle size, Gitleaks and privacy guard results recorded; above
      8 MiB the task stops with `question`.
- [x] `CORPUS` and `SPEC` pass. (`docs/m9/test_corpus_manifest.py` and `test_m9_schemas.py` run in the Linux and Windows static lanes.)
- [ ] **Done** on native Linux and native Windows.

### 3. SCRUM-349 - M9c-1: hooks and pre-commit parity

- **Requirements:** R15. **AC:** AC-14.
- **Depends on:** none; closing depends on D3. **Parallel with:**
  SCRUM-324, SCRUM-329.
- **Deliverables:** `docs/m9/hooks-gap.md`: each jj hook gap, the main
  feature that closes it (`crates/pqvcs-cli-git/src/git/binary/hooks.rs`) and the test
  that proves it; tests for any unproven row.
- **Tests:** `crates/pqvcs-cli/tests/integration/cli_hooks.rs`.

- [x] Gap list compares jj's documented "Hooks: No" with each hook feature
      on main.
- [ ] Every row names a passing test or gets a new one.
- [ ] Windows `.cmd`, `.bat`, `.exe` and shebang-via-`sh` hooks proven on
      native Windows.
- [x] Extras (`post-save`, `commit-msg`, timeout) listed as follow-up, not
      built, unless D3 says so.
- [ ] `HOOKS` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 4. SCRUM-325 - M9a-2: deterministic pairwise integration rehearsal

- **Requirements:** R3, R5. **AC:** AC-02, AC-04.
- **Depends on:** SCRUM-324; synthetic part of SCRUM-329. **Parallel
  with:** SCRUM-332, SCRUM-351, SCRUM-352.
- **Deliverables:** overlay-store rehearsal (design 2.2) using
  `ScanOverlayStore` and `merge_trees`; the import tree conversion
  factored to take `&dyn ObjectStore` (integrator); pair stage of
  `pqvcs/rehearsal/v1`; corpus oracle comparison with `git merge-tree`.
- **Tests:** `cli_rehearse.rs` (`m9_rehearse_pairs_*`),
  `prop_rehearse.rs` (determinism and
  symmetry properties), corpus replay test.

- [ ] Every synthetic pair matches its pinned class.
- [x] Two runs give byte-identical JSON; pair `(a, b)` equals `(b, a)`.
- [x] A candidate that conflicts with the base joins no pair.
- [x] Overlay cap reached gives `incomplete` with completed pairs kept.
- [x] Nothing persisted: object store, oplog and `.git` digests unchanged
      after success, error and a killed process.
- [x] Oracle disagreements listed with path and reason.
- [x] Existing import tests still pass after the conversion refactor.
- [ ] `RUST-WORKER`, `READONLY`, `CORPUS` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 5. SCRUM-332 - M9b-1: native workspace identity and isolation

- **Requirements:** R2, R12. **AC:** AC-01, AC-11.
- **Depends on:** D6, D5, P4. **Parallel with:** SCRUM-325, SCRUM-351,
  SCRUM-352.
- **Deliverables:** the design 3.2 spike result first; then workspace
  identity, `workspace-link` and `workspace-state` files, per-workspace
  `wc-state`, marker and lock, `ord workspace add|list|forget` (names
  pending D5), path diagnostics.
- **Tests:** `crates/pqvcs-cli/tests/integration/cli_workspace.rs`,
  `crates/pqvcs-cli/tests/integration/wc_windows.rs` additions,
  `prop_checkout_safety.rs` (`fault_integration`) extension for two workspaces.

- [ ] Spike: a linked workspace snapshot recorded with an existing op type
      is accepted by `ord verify`, the M8 independent reader and an older
      `ord`; otherwise stop with `question` for D6.
- [ ] Two workspaces edit, snapshot and check out concurrently with no
      write outside their own root and state.
- [ ] Workspace ID survives a move; moved, missing, chained, symlinked and
      WSL-style paths are diagnosed with the exact reason.
- [ ] An older `ord` refuses to open a linked workspace and never
      initializes over it.
- [ ] Lock order is workspace then repository; a deadlock test passes.
- [ ] Damaged or unknown-version state files are refused, not read empty.
- [ ] `RUST-WORKER`, `SCHEMAS` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 6. SCRUM-351 - M9c-3: conflict-free `.git` colocation under interleaved git commands

- **Requirements:** R17. **AC:** AC-16.
- **Depends on:** P1. **Parallel with:** SCRUM-325, SCRUM-332, SCRUM-352.
- **Deliverables:** the interleaving corpus of design section 4 and fixes
  in `crates/pqvcs-cli-git/src/git/sync.rs`, `drift.rs` and `colocate.rs` for
  any case that loses or silently diverges state.
- **Tests:** `cli_git_interleave.rs`,
  `prop_git_drift.rs` and `backend_prop_git_crash.rs` extensions.

- [ ] Each interleaving (commit, amend, checkout, rebase, reset, stash,
      branch delete, tag, gc, index-only edit) runs before, during and
      after `ord` commands.
- [ ] Every case ends imported, parked or refused with a recovery command.
- [ ] No case loses a commit, a working-tree file or an index-only change.
- [ ] Git for Windows with `core.autocrlf` and `core.fsmonitor` covered.
- [ ] `RUST-WORKER` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 7. SCRUM-352 - M9c-4: selective undo (pulled forward from M12)

- **Requirements:** R18. **AC:** AC-17.
- **Depends on:** P2. **Parallel with:** SCRUM-325, SCRUM-332, SCRUM-351.
- **Deliverables:** single-revision undo and path-scoped run undo on top
  of `crates/pqvcs-cli-agent/src/commands/undo.rs` and `undo_run.rs`, with dry
  run, recorded as `UNDO` (4) or `UNDO_RUN` (8).
- **Tests:** `cli_undo.rs`, `undo_run.rs`, `prop_undo.rs`,
  `prop_undo_run.rs` and the reference models in
  `crates/pqvcs-cli-test-support/src/reference/`.

- [x] Undo of one revision keeps every later independent edit in the
      supported corpus. (`undo_revision.rs`
      `undo_revision_reverses_earlier_commit_and_keeps_later_independent_and_same_file_edits`,
      `prop_undo_revision.rs` shards 0 to 3.)
- [x] Undo of one run keeps interleaved device-signed operations.
      (`undo_run.rs` `undo_run_reverts_removes_conflicts_and_keeps_device_work`,
      `undo_run_path_scoped_and_exclude_preserve_unselected_changes_and_three_way_merge`,
      `prop_undo_run.rs` shards.)
- [x] Overlap becomes a `pqvcs/conflict/v1` conflict, never a lost edit.
      (`undo_revision.rs`
      `undo_revision_records_first_class_conflicts_for_text_binary_and_shape_collisions`;
      `undo_run.rs` `overlapping_multiline_edit_writes_hunk_markers_and_status_detects_untouched_conflict`
      and the collision tests.)
- [x] Dry run output equals the applied effect. (`undo_revision.rs`
      basic and colocated dry-run tests assert `applied.starts_with(dry)`;
      `undo_run.rs` `undo_run_dry_run_*`; `prop_undo_revision.rs`.)
- [x] No new op code (`FROZEN`). Revision undo records the existing
      `RESTORE` (5), run undo `UNDO_RUN` (8), selective `UNDO_SELECTIVE`
      (18); `cli_reshape.rs` `assert_all_ops_frozen` bounds the codes.
- [ ] `RUST-WORKER` passes.
- [ ] **Done** on native Linux and native Windows.

### 8. SCRUM-326 - M9a-3: aggregate integration simulation and ordering

- **Requirements:** R6. **AC:** AC-05.
- **Depends on:** SCRUM-325. **Parallel with:** SCRUM-333, SCRUM-350,
  SCRUM-353.
- **Deliverables:** group and order stage (design 2.3) and its part of
  `pqvcs/rehearsal/v1`.
- **Tests:** `cli_rehearse.rs` (`m9_rehearse_groups_*`),
  `prop_rehearse.rs` order properties, corpus replay of the 66 Trail
  groups where heads were recovered.

- [ ] A fixture with an order-dependent conflict is reported with its
      orders.
- [ ] A fixture with divergent clean trees is reported with both tree IDs.
- [ ] Budget stop gives `incomplete` and lists skipped groups.
- [ ] Corpus groups reproduce the Trail's "no new conflict" result or the
      difference is recorded.
- [ ] `RUST-WORKER`, `READONLY` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 9. SCRUM-333 - M9b-2: orphaned work discovery and crash-safe recovery

- **Requirements:** R13. **AC:** AC-12.
- **Depends on:** SCRUM-332. **Parallel with:** SCRUM-326, SCRUM-350,
  SCRUM-353.
- **Deliverables:** `ord workspace doctor` and `pqvcs/orphan-report/v1`
  (design 3.3); recovery commands that call existing paths; the B1 to B3
  write helper and `pqvcs/recovery-journal/v1`.
- **Tests:** `cli_workspace.rs` (`m9_doctor_*`), `backend_agent.rs` dead-run
  cases, journal resume tests.

- [ ] Every orphan class in design 3.3 is reached and reported with
      reachability.
- [ ] Doctor is read-only (`READONLY`).
- [ ] Cleanup is refused while work is reachable only in that workspace;
      `--force` is refused for agents and writes a rescue first.
- [ ] Recovery uses only `RESCUE`, `RUN_CLOSED`, `UNDO` and `UNDO_RUN`.
- [ ] A recovery killed after each journal step resumes without recording
      an operation twice.
- [ ] `RUST-WORKER`, `SCHEMAS` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 10. SCRUM-350 - M9c-2: submodule and Git LFS/large-file parity

- **Requirements:** R16. **AC:** AC-15.
- **Depends on:** D4; after SCRUM-351 for shared Git adapter files.
  **Parallel with:** SCRUM-326, SCRUM-333, SCRUM-353.
- **Deliverables:** submodule round-trip tests and a read-only submodule
  state report; LFS missing-object detection in status and doctor
  (design section 4). No Tree change.
- **Tests:** `crates/pqvcs-cli/tests/integration/cli_submodule.rs`,
  `crates/pqvcs-cli-inspect/src/commands/log/git_tests.rs` additions, LFS fixtures
  with and without git-lfs installed.

- [x] Gitlink pointers round-trip through import, export and checkout,
      with `.gitmodules` unchanged.
- [ ] Nested and moved submodules round-trip; object-format mismatch is
      refused.
- [x] Submodule working trees are never written by ord.
- [x] An LFS pointer with a missing object is reported, never shown as
      content, never dropped.
- [x] `FROZEN` shows no Tree or tag change.
- [ ] `RUST-WORKER` passes.
- [ ] **Done** on native Linux and native Windows.

### 11. SCRUM-353 - M9c-5: everyday speed and DX benchmarks vs git and jj

- **Requirements:** R19. **AC:** AC-18.
- **Depends on:** SCRUM-325 (rehearsal workload); D1. Speed PRs (#590,
  #603, #609, #650, #683) are not gates; rerun after they land.
  **Parallel with:** SCRUM-326, SCRUM-333, SCRUM-350.
- **Deliverables:** comparison workloads in `crates/pqvcs-bench`,
  `pqvcs/m9-bench-result/v1` results under `docs/m9/evidence/`, the
  first-five-minutes script.
- **Tests:** `crates/pqvcs-bench/tests/integration/workload_determinism.rs`
  extension; result schema check.

- [ ] Status, log, diff, snapshot and rehearsal measured for `ord`, `git`
      and `jj` with pinned versions, hardware and cache state.
- [ ] Ordinality, a 100,000-file synthetic tree and the M9a corpus used.
- [ ] First-five-minutes run timed and its steps recorded.
- [ ] Results state they are measurements, not targets met.
- [ ] `BENCH` and `SCHEMAS` pass.
- [ ] **Done** on native Linux and native Windows.

### 12. SCRUM-327 - M9a-4: conflict graph and repair-wave recommendations

- **Requirements:** R7. **AC:** AC-06.
- **Depends on:** SCRUM-326. **Parallel with:** SCRUM-334.
- **Deliverables:** pure graph and wave functions (design 2.4), the wave
  group check, explanations, and their part of `pqvcs/rehearsal/v1`.
- **Tests:** unit tests beside the module, `prop_rehearse.rs` wave
  properties, corpus replay.

- [ ] Edges come only from conflicts, group conflicts and order effects.
- [ ] Waves follow the declared rule; real-conflict and file-overlap
      counts both reported (corpus: 4 versus 8 where recovered).
- [ ] Every placement has one explanation line.
- [ ] Unavailable and base-conflicting candidates are outside every wave.
- [ ] A wave that fails as a group is split and the split explained.
- [ ] `RUST-WORKER`, `READONLY` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 13. SCRUM-334 - M9b-3: cross-platform recovery corpus and CLI ergonomics gate

- **Requirements:** R14, R11 grammar. **AC:** AC-13.
- **Depends on:** SCRUM-333. **Parallel with:** SCRUM-327.
- **Deliverables:** a failure corpus killing the process at B1, B2, B3
  and B4 of every workspace and recovery write; the message review.
- **Tests:** `fault_workspace_crash.rs`,
  registered in `fault_integration.rs` (`--features fault-injection`).

- [ ] Every named boundary is killed on native Linux and native Windows.
- [ ] After restart every promised state is present or reported with the
      exact recovery command.
- [ ] The Windows power-loss promise is reported as written in design 3.4.
- [ ] Every recovery message says what happened, what was kept and what
      to do next.
- [ ] `CRASH` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 14. SCRUM-328 - M9a-5: structured repair packages for humans and agents

- **Requirements:** R8. **AC:** AC-07.
- **Depends on:** SCRUM-327. **Parallel with:** SCRUM-354.
- **Deliverables:** `ord rehearse package` (name pending D5),
  `pqvcs/repair-package/v1` schema, text output.
- **Tests:** `cli_rehearse.rs` (`m9_rehearse_package_*`), schema cases.

- [ ] Packages validate against the schema.
- [ ] Base, heads, paths and wave match the rehearsal they came from.
- [ ] Every input is bound by digest; a changed input is refused.
- [ ] Checks appear only when passed with `--check`.
- [ ] Packages write to stdout or a named file and nowhere else.
- [ ] `RUST-WORKER`, `SCHEMAS`, `READONLY` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 15. SCRUM-354 - M9c-6: built-in TUI and editor/IDE integration bridge

- **Requirements:** R20. **AC:** AC-19.
- **Depends on:** P3, SCRUM-328, D1. **Parallel with:** SCRUM-328 once its
  schema is stable.
- **Deliverables:** TUI binary or non-default feature; JSON bridge
  documentation; reference VS Code integration; JetBrains and Neovim per
  D1. Dependency review for any new crate.
- **Tests:** TUI rendering tests on fixed fixtures; bridge contract tests
  that drive status, log, diff, blame, conflicts and waves from JSON.

- [ ] TUI shows status, log graph, diff, blame, conflicts and waves.
- [ ] Integrations use only documented JSON; no private parsing.
- [ ] Default and `--no-default-features` build graphs unchanged
      (`FIREWALL`).
- [ ] New dependencies pass `cargo deny` and firewall review.
- [ ] `RUST-WORKER` and `FROZEN` pass.
- [ ] **Done** on native Linux and native Windows.

### 16. SCRUM-330 - M9a-7: CLI, JSON and Git adapter qualification

- **Requirements:** R2, R10, R21. **AC:** AC-01, AC-09.
- **Depends on:** SCRUM-324 to SCRUM-328; D8 for the frozen-wire baseline.
- **Deliverables:** qualification record under `docs/m9/evidence/` for
  every M9a command on both systems; the frozen-tag test.
- **Tests:** `crates/pqvcs-kernel` test `m9_frozen_tags` (pins
  `DomainTag::ALL` and the op-code list at `8a1c4b5d`); Git adapter cases
  for SHA-1, SHA-256, packed refs, shallow, partial clone, missing objects
  and refused layouts.

- [ ] Every M9a command's `--json` validates and rides `ordinality.cli.v1`.
- [ ] Error codes and exit codes match design section 6.
- [ ] Git adapter cases pass on native Linux and native Windows.
- [ ] `FROZEN` passes, including M8 `PINS`, `VECTORS`, `READER` and
      `LEGACY`.
- [ ] Results bound to one source revision for both systems.
- [ ] **Done** on native Linux and native Windows.

### 17. SCRUM-331 - M9a-8: dogfood acceptance and UX/ergonomics gate

- **Requirements:** R11, R22. **AC:** AC-10.
- **Depends on:** SCRUM-324 to SCRUM-330; D2.
- **Deliverables:** dogfood record of M9a on the live Ordinality PR
  stream; repair-time baseline and treatment windows (design 8); error
  grammar review; M9 decision record with engineering results and
  hypothesis outcomes kept separate.
- **Tests:** `DOGFOOD` run; message review checklist.

- [ ] Rehearsal of the open Ordinality PRs recorded with inventory,
      pairs, waves and packages.
- [ ] Baseline window measured under the approved protocol before
      packages are used.
- [ ] Treatment window measured; median, p90, counts and open-PR volume
      reported.
- [ ] Every new message passes the error-grammar review.
- [ ] Decision record lists AC-01 to AC-19 and both hypotheses
      separately; acceptance left to Daniel.
- [ ] **Done** on native Linux and native Windows.

## 5. Verification commands

Run from the repository root. `python` is Python 3. New test names are
the targets each task creates; until then a command selects nothing and
does not count as evidence.

| Label | Command |
| --- | --- |
| `SPEC` | `git diff --check`, then read back changed docs for links, anchors and IDs. |
| `RUST-WORKER` | `bash scripts/check.sh --worker -p pqvcs-cli -E 'test(m9_)'` (Linux) or `pwsh scripts/check.ps1 -Quick` (Windows), plus the task's named tests with `cargo test --locked -p pqvcs-cli <filter>`. |
| `READONLY` | `cargo test --locked -p pqvcs-cli --test cli_integration m9_readonly` |
| `SCHEMAS` | `python -m unittest docs/m9/test_m9_schemas.py docs/m9/test_log_schema.py scripts/test_artifact_schemas.py` |
| `CORPUS` | `python -m unittest docs/m9/test_corpus_manifest.py` then `cargo test --locked -p pqvcs-cli --test cli_integration m9_corpus` |
| `HOOKS` | `cargo test --locked -p pqvcs-cli --test cli_integration cli_hooks` |
| `CRASH` | `cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration m9_workspace_crash -- --test-threads=1` |
| `BENCH` | `cargo test --locked -p pqvcs-bench` then `cargo run --locked -p pqvcs-bench -- m9-compare` (new subcommand) |
| `FIREWALL` | `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- .` then `cargo deny --locked --all-features check` |
| `DOGFOOD` | `ord rehearse --github Ordinality-Labs/ordinality --json` (name pending D5) against a pinned snapshot, output saved under `docs/m9/evidence/`. |
| `FROZEN` | `git diff --exit-code 8a1c4b5d -- docs/format-spec docs/m7/wire-vectors docs/m7/roster-transition-vectors docs/m8/compatibility-vectors crates/pqvcs-kernel/vectors`, then `cargo test --locked -p pqvcs-kernel m9_frozen_tags`, then the M8 `PINS`, `VECTORS`, `READER` and `LEGACY` commands from [M8 section 4](../m8/tasks.md#4-verification-commands). |

Before any push run `git merge-tree --write-tree origin/main HEAD`; rebase
only on a reported conflict. CI and `.githooks/pre-push` run the full
suites. Required checks, Gitleaks and the privacy guard stay mandatory.

## 6. Completion criteria

M9 engineering passes when all 17 **Done** boxes are ticked on one source
revision, AC-01 to AC-19 have positive and negative evidence on native
Linux and native Windows, `FROZEN` is green on that revision, and every
open decision D1 to D8 is recorded as decided or explicitly deferred.
The 30% repair-time and zero-loss hypotheses are reported as measured,
apart from the engineering result. Only Daniel accepts M9. Nothing here
opens G1, grants G3, changes the M8 freeze or publishes a release.
