# M9 requirements: integration rehearsal, native workspaces and everyday switching

**Status:** draft acceptance contract for `Ordinality-Labs/ordinality`, for
Daniel Whitaker's review. Nothing here is approved scope.
**Scope:** one local ord repository, its locally available candidates and,
only when the user asks for it, an explicit Git or GitHub adapter.
See the [design](design.md) and the [task list](tasks.md).

M8 froze which bytes another implementation can rely on. M9 asks a
different question: can a team that runs many agents at once see how its
concurrent work will integrate, keep every workspace's work safe, and switch
from Git without losing everyday tools? M9 answers it with read-only
analysis and local-only state. It adds no signed or logged record.

Sources: Entire Trail #572 ("Ordinality Beyond M8", read from the
`entire trail show 572` export), Jira epics SCRUM-319 (M9a), SCRUM-320
(M9b) and SCRUM-348 (M9c) with tasks SCRUM-324 to SCRUM-334 and SCRUM-349
to SCRUM-354, and the 2026-12-22 M9 task map and kickoff notes. Gaps in
those sources are listed in [section 8](#8-source-gaps).

## 1. Entry gate and product boundary

**R1. Start from the approved M8 freeze.** The founder approved the M8
freeze on 2026-12-20 for candidate `1fe32f44` and packet
`sha384:06472c76...` ([approval record](../m8/founder-approval-record-1fe32f44.json),
[gate decision](../m8/gate-decision.json)). G1 stays closed and G3 stays
ineligible. M9 is synthetic, local-only engineering. No external tenant,
hosted pilot, release, spend or real notification. A dogfood run on
Ordinality's own repository is internal use, not external admission.

**R2. Keep the M8 1.0 unit byte-for-byte.** Follow the
[change-control rule](../m8/wire-compatibility.md#7-freeze-evidence-and-change-control).
M9 adds no domain tag, signed record, `pqvcs/localop/v1` op code, Tree
Entry_Kind, View version or Conflict version. It activates no reserved tag:
`workspace/v1` and `workattempt/v1`
(`crates/pqvcs-server-ops-workflows/src/reserved_work.rs`) and `workcheckpoint/v1`
and `localop/v2` (`crates/pqvcs-server-ops-workflows/src/reserved_checkpoint.rs`)
stay refused. Every new M9 format is either a versioned JSON output or a
local-only state file under the ord repository directory. Diagnostic JSON
is never wire input. A task that needs a signed record stops and goes to
the M10/M11 qualification path. Open PR #664 (renames the View tag to
`pqvcs/view/v2` and adds op codes 16 and 17) and open PR #690 (adds
`pqvcs/conflict/v2`) change frozen formats; no M9 task may depend on them
as written ([decision D6, D7](#9-open-decisions-for-dan)).

**R3. Stay local-first and read-only by default.** Every M9a command and
every diagnostic (`doctor`, inventory, report) runs offline against the
local repository. It writes nothing to the working tree, the View, the
operation log, the object store, the Git directory, any ref or any remote.
A GitHub adapter is an explicit opt-in that only reads; ordinary use needs
no account, network, host or paid entitlement. Missing input is a reported
state, never a guess and never "clean". A derived cache, if one is added,
is keyed by input digests, lives outside the object store and can be
deleted without changing any output.

## 2. M9a: integration rehearsal and conflict scheduling

**R4. Inventory candidates and their availability (SCRUM-324).** List
each candidate with its source (ord branch or revision, Git ref, explicit
commit, or opt-in GitHub pull request), pinned head, declared base and an
availability state: `available`, `missing-objects`, `shallow`,
`format-mismatch`, `unsupported`, `unreadable` or `unknown`. Say why each
unavailable candidate is unavailable and what would make it available.
Order the output deterministically. Bound the candidate count and report
truncation.

**R5. Rehearse pairs deterministically (SCRUM-325).** In a disposable
store, integrate each available candidate alone onto one pinned base tree,
then each unordered pair. Classify each pair as `clean-disjoint`,
`clean-overlap` (shared paths, clean merge), `conflict` (with conflicted
paths and kinds), `unavailable` or `error`. Use ord's own merge
(`merge_trees` in `crates/pqvcs-cli-wc/src/wc/tree_merge.rs`, base selection in
`crates/pqvcs-cli-engine/src/commands/integrate.rs`). `git merge-tree` is a
comparison oracle in the corpus only; report any disagreement. The same
inputs give byte-identical JSON. Remove the disposable store on every exit.

**R6. Simulate aggregate integration and order (SCRUM-326).** For
bounded groups of pairwise-clean candidates, integrate each group in
several orders. Report order-dependent conflicts and different clean
result trees, with the orders that produced them. Declare the group size,
order count and budget; report every skipped group. A budget stop is
`incomplete`, never `clean`.

**R7. Build a conflict graph and repair waves (SCRUM-327).** Nodes are
rehearsed candidates; edges are real conflicts from R5 and R6, not file
overlap. Assign repair waves with a declared deterministic rule and explain
each placement. Report the wave count that file overlap alone would give,
next to the real-conflict count. Unavailable candidates are listed apart
and never placed in a wave.

**R8. Emit structured repair packages (SCRUM-328).** For each conflicted
candidate, emit one package with the exact base (commit, tree and hash
algorithm), the conflicting candidates' heads, conflicted paths, the
suggested order and the checks the caller named. Bind every input by
digest. Offer JSON (`pqvcs/repair-package/v1`, see [design](design.md#5-data-formats-and-placement))
and plain text. Write to standard output or a file the user names. The
package is not stored in the object store, not signed and grants nothing.

**R9. Pin a replay and benchmark corpus (SCRUM-329).** Pin a corpus
modeled on the Trail #572 40-PR snapshot (PRs #472, #474 and #486 to #523
on base `eb40fc0f`). Reproduce its published totals where the inputs can be
recovered: 40 clean alone, 780 pairs, 72 sharing a path, 29 conflicting,
43 clean overlaps, and 4 versus 8 greedy groups. Add synthetic cases for
renames, deletions, mode changes, binary files, symlinks, submodules,
criss-cross bases and missing objects. Every input is pinned by object ID
and digest. Unrecoverable inputs are recorded as such, never substituted.

**R10. Qualify the CLI, JSON and Git adapter (SCRUM-330).** Every new
command has human output and `--json` output inside the existing
`ordinality.cli.v1` envelope (`SCHEMA` in `crates/pqvcs-cli-runtime/src/json.rs`),
with a payload `schema` string. Error output keeps stable codes. Qualify
Git object formats SHA-1 and SHA-256, packed refs, shallow and partial
clones, missing objects and the refused layouts in `UnsupportedLayout`
(`crates/pqvcs-cli-git/src/git/colocate.rs`) on native Linux and native
Windows. Prove the M8 vectors and manifests are unchanged.

**R11. Dogfood and gate the experience (SCRUM-331).** Run M9a on
Ordinality's own open pull-request stream. Measure developer repair time
with a declared protocol before and after M9a. The Trail's 30% reduction
is a hypothesis; record the result either way ([decision D2](#9-open-decisions-for-dan)).
Check every new message against the CLI error grammar (PR #722): what
happened, what was kept, what to do next.

## 3. M9b: workspace identity, isolation and recovery

**R12. Give workspaces a durable identity (SCRUM-332).** A workspace has
a random identifier that does not depend on its path, a name, an owner, a
root and an integration target. All workspaces share one object store and
one operation log. Each has its own working-copy state, checkout marker
and write lock, so one workspace's command never rewrites another's files.
A moved, renamed, missing or WSL-style (`/mnt/c/...`) path is diagnosed
with the exact reason. Record workspace state only in local-only files
([design](design.md#3-m9b-workspace-identity-isolation-and-recovery));
any need to change the View or op codes stops for
[decision D6](#9-open-decisions-for-dan).

**R13. Find orphaned work and recover it safely (SCRUM-333).** A
read-only doctor lists, per workspace: dead agent wrappers, unsaved files,
unpublished revisions, interrupted checkouts, interrupted Git exports,
parked Git commits, stale locks and missing roots. It names whether each
item is reachable elsewhere. Cleanup is refused while any promised work is
reachable only there. Recovery reuses existing forward operations:
`RESCUE` (9), `RUN_CLOSED` (10), `UNDO` (4) and `UNDO_RUN` (8) in
`crates/pqvcs-kernel/src/record/localop.rs`. Every local state write names
its durability boundary per operating system.

**R14. Prove zero loss over a failure corpus (SCRUM-334).** Kill the
process at every named durability boundary of R12 and R13, on native Linux
and native Windows. After restart, every promised state is present or
reported recoverable with the exact command. Unsupported or ambiguous
state is reported before any destructive step. Recovery prompts follow the
R11 grammar.

## 4. M9c: everyday switching surface

**R15. Close the hook gap with jj (SCRUM-349).** Keep the native
`pre-save` hook, the configured hook and the opt-in colocated Git
`pre-commit` bridge (`crates/pqvcs-cli-git/src/git/binary/hooks.rs`, PR #716, tests in
`crates/pqvcs-cli/tests/integration/cli_hooks.rs`). Write the gap list
against jj's documented "Hooks: No" and verify each row. Closing the Jira
task is [decision D3](#9-open-decisions-for-dan).

**R16. Round-trip submodules and interoperate with Git LFS (SCRUM-350).**
Keep submodule pointers lossless through import, export and checkout using
the existing `pqvcs/gitlink/v1` record and Entry_Kind 6
([M3 format](../m3/format.md#7-git_link-pqvcsgitlinkv1-and-entry_kind-6)).
Report submodule working-tree state; never touch a submodule's files.
Files under a Git `filter` attribute, including `filter=lfs`, keep using
Git's own conversion (`asks_git` in `crates/pqvcs-cli-git/src/git/convert.rs`).
Detect a pointer whose large object is missing and refuse to report it as
content or to drop it. Change no Tree format ([decision D4](#9-open-decisions-for-dan)).

**R17. Colocate with interleaved Git commands (SCRUM-351).** When an
IDE, script, hook or CI job runs `git` beside the ord repository directory,
no state is lost and none diverges silently. Each interleaving in the
corpus ends imported, parked (`refs/ord/parked/...`, `crates/pqvcs-cli-git/src/git/drift.rs`)
or refused with a recovery command.

**R18. Undo one change or one run (SCRUM-352).** Reverse a single
revision or one agent run while keeping every classified independent edit
in the supported corpus. Show the effect with a dry run first. Record the
reversal as a forward operation with existing op codes. Unresolvable
overlap becomes a first-class conflict, not a lost edit. Dependency-aware
undo plans stay in M12 (SCRUM-345).

**R19. Benchmark speed and first use against Git and jj (SCRUM-353).**
Compare `ord`, `git` and `jj` on status, log, diff, snapshot and
rehearsal over pinned repositories, with pinned versions, hardware,
warm and cold runs and signing profile. Script and time the first five
minutes in an existing `.git` repository. The Trail's targets are
proposals; M9 records measurements, not claims.

**R20. Ship a TUI and an editor bridge (SCRUM-354).** A built-in TUI and
editor integrations read only the documented JSON contracts of R10 and
existing commands; they hold no logic the CLI lacks. They add no
dependency to the default verifier build. Which editors ship in M9 is
[decision D1](#9-open-decisions-for-dan).

## 5. Qualification and decision evidence

**R21. Qualify both systems on one candidate.** Run native Linux and
native Windows on the same source, lockfile and fixtures. Keep
`deny.toml`, `pqvcs-build-firewall`, Gitleaks, action SHA pins,
`scripts/privacy-guard.py` and tracked hooks intact. A filtered run,
emulation or an earlier host run cannot substitute.

**R22. Record engineering and hypotheses separately.** Report engineering
pass or fail per acceptance criterion. Report the 30% repair-time and
zero-loss hypotheses as measured outcomes with their protocols. Only
Daniel can accept M9; a report is not acceptance.

## 6. Acceptance criteria

IDs are local to M9. Each row is required for an engineering pass. Evidence
means a recorded observation on the candidate, not a planned command.

| ID | Acceptance criterion | Evidence |
| --- | --- | --- |
| AC-01 | R2, R10: the M8 1.0 unit is unchanged. | No diff under `docs/format-spec`, `docs/m7/wire-vectors`, `docs/m8/compatibility-vectors` or `crates/pqvcs-kernel/vectors`; `DomainTag::ALL` and op codes unchanged; M8 `PINS`, `VECTORS`, `READER` and `LEGACY` pass. |
| AC-02 | R3: read-only commands change nothing. | Before/after digests of working tree, ord repository directory, `.git` and refs are equal for every M9a and doctor command; a network-denied run gives the same JSON. |
| AC-03 | R4: inventory names every unavailable input. | Each availability state reached by a fixture with its reason; truncation at the bound plus one. |
| AC-04 | R5: pairwise rehearsal is exact and repeatable. | Corpus pairs classified as pinned; two runs byte-identical; oracle disagreements listed; no disposable store left after success, error and interrupt. |
| AC-05 | R6: aggregate simulation finds order effects. | A fixture with an order-dependent conflict and one with divergent clean trees are both reported; a budget stop is `incomplete`. |
| AC-06 | R7: repair waves follow real conflicts. | Corpus wave counts for real-conflict and file-overlap rules; each placement explained; unavailable candidates outside every wave. |
| AC-07 | R8: repair packages are complete and bound. | Packages validate against the schema; base, heads and paths match the rehearsal; a changed input digest is refused. |
| AC-08 | R9: the corpus reproduces what it pins. | Totals of section R9 for recovered inputs; unrecoverable inputs listed; synthetic cases pass on both systems. |
| AC-09 | R10, R21: CLI, JSON and Git adapter qualify on both systems. | Native Linux and Windows runs of every M9 command, both object formats, shallow, missing-object and refused-layout fixtures; JSON schemas validate. |
| AC-10 | R11, R22: dogfood runs on the live PR stream. | Recorded rehearsal of the open Ordinality PRs, baseline and post-M9a repair-time samples under the declared protocol, error-grammar check results. |
| AC-11 | R12: workspaces are isolated. | Two workspaces edit, snapshot and check out concurrently with no cross-workspace write; moved, missing and WSL paths diagnosed. |
| AC-12 | R13: doctor and recovery keep promised work. | Each orphan class reached; cleanup refused while work is only local; recovery uses existing op codes. |
| AC-13 | R14: zero loss across the failure corpus. | Kill at every named boundary on both systems; restart shows all promised state or the exact recovery command. |
| AC-14 | R15: hook parity is verified. | Gap list against jj with each row checked by an existing or new test. |
| AC-15 | R16: submodules and LFS round-trip. | Gitlink import/export/checkout round-trip, `.gitmodules` preserved, format mismatch refused, missing LFS object reported. |
| AC-16 | R17: interleaved Git leaves no lost state. | Every corpus interleaving ends imported, parked or refused with a recovery command. |
| AC-17 | R18: selective undo keeps independent edits. | Single-revision and single-run undo over the corpus; independent edits kept; overlap becomes a conflict. |
| AC-18 | R19: benchmarks are reproducible. | Pinned comparison results for the five operations and the scripted first-five-minutes run on both systems. |
| AC-19 | R20: TUI and bridge use only public contracts. | TUI and the chosen editor integrations drive status, log, diff, blame and conflicts from documented JSON; default build graph unchanged. |

## 7. Non-goals

- Review continuity, approval carry-forward and resolution memory: M10
  (SCRUM-321).
- CI applicability, proof of fix, release lineage and interaction bisect:
  M11 (SCRUM-322).
- Agent intent, read-set tracking, handoffs, change decomposition and
  dependency-aware undo plans: M12 (SCRUM-345). Only SCRUM-352 moves forward.
- Build, test or semantic checks inside rehearsal. Rehearsal is textual and
  structural, as in the Trail; build compatibility is reported "not
  evaluated".
- Landing, merging, pushing or rebasing a candidate. M9 recommends; people
  and the merge queue act.
- Declarative workspace environments (shared caches, ports, copied local
  configuration). The Trail proposes them; no Jira task holds them.
- Colocating a Git linked worktree (`.git` as a file stays refused in
  `colocate`, `crates/pqvcs-cli-git/src/git/colocate.rs`).
- New signed or logged records, hosted service changes, an AI merge engine,
  binary locks, cross-repository change sets, macOS support and public
  performance claims.

## 8. Source gaps

- The Trail export has `isPossiblyPartial: true`. Its 56,966-character body
  ends with its link list, so the text looks complete, but tables arrive
  flattened and nobody has compared it with the web page.
- The Trail names 5 of the 29 conflicting pairs and no head commit IDs, so
  the original snapshot cannot be rebuilt from the Trail alone. GitHub PR
  heads change; recovering them is part of SCRUM-329.
- Every Jira task has a one-line description and no acceptance field,
  comments or links. The acceptance criteria above are drafted from those
  lines, the epic validation targets and the Trail.
- Trail command names (`ord rehearse`, `ord workspace`, `ord workspace
  doctor`) are proposals, not current functionality.
- The repository directory is `.ord` (`REPO_DIR` in
  `crates/pqvcs-cli-core/src/repo.rs`). This spec uses "the ord repository
  directory" and adds no legacy-named path or identifier.
- The task map calls PR #664 the main start for SCRUM-332. #664 is
  conflicting with main and reuses `pqvcs/view/v2` and op code 16, which
  main already assigned to tags (PR #544). It cannot land as written.

## 9. Open decisions for Dan

These need Daniel's decision; engineering cannot settle them.

- [x] **D1. Scope cuts.** M9 holds 17 tasks in three epics. Recommendation:
  keep M9a and M9b whole; in M9c keep SCRUM-349 to SCRUM-352; ship
  SCRUM-354 with the TUI and a VS Code bridge only, moving JetBrains and
  Neovim to a follow-up; keep SCRUM-353 as measurement only.
  Decision (Dan, 2026-12-22): approved as recommended.
- [x] **D2. The 30% repair-time hypothesis.** Approve the measurement
  protocol in [design section 8](design.md#8-qualification-and-measurement),
  and decide whether the number is a gate or a reported outcome.
  Recommendation: reported outcome; M9 passes on AC-01 to AC-19.
  Decision (Dan, 2026-12-22): approved as recommended.
- [x] **D3. Close SCRUM-349.** Main already has native pre-save hooks and
  the opt-in `pre-commit` bridge (PR #716). Recommendation: close it after
  AC-14's gap list; open one small follow-up only if you want `post-save`,
  `commit-msg` or a hook timeout.
  Decision (Dan, 2026-12-22): approved as recommended.
- [x] **D4. SCRUM-350 tree-format risk.** Submodule pointers already fit
  the frozen format (`pqvcs/gitlink/v1`, Entry_Kind 6). Recommendation:
  approve "no Tree change in M9"; anything that needs one stops for a
  separate wire review.
  Decision (Dan, 2026-12-22): approved as recommended.
- [x] **D5. Naming.** M9 formats and paths land after the repository directory
  rename to `.ord`. Decide that rename, the schema prefix for new
  local formats (`pqvcs/...` as today, or a new prefix) and the command
  names (`rehearse`, `workspace`).
  Decision: rename the repository directory to `.ord` before M9 formats land; schema prefix and command names follow the recommendation.
- [x] **D6. Workspace placement.** Choose local-only workspace state with
  existing ops (recommended), or a new View version and op codes as PR
  #664 tried, which needs M8 change control and new numbers because
  `pqvcs/view/v2` and op 16 are taken.
  Decision (Dan, 2026-12-22): approved as recommended.
- [x] **D7. PR #690 (`pqvcs/conflict/v2`).** Decide whether multi-sided
  conflicts go through M8 change control at all. Recommendation: not an M9
  dependency; M9 uses `pqvcs/conflict/v1`.
  Decision (Dan, 2026-12-22): approved as recommended.
- [x] **D8. Local formats added after the freeze.** PRs #521 and #544
  merged after the freeze PR #528 and added op codes 13 to 16 and
  `pqvcs/view/v2`. Confirm whether such additive local versions sit inside
  or outside the frozen unit, so M9's "no new op code" rule is the right
  line.
  Decision: additive local versions added after the freeze count as inside the frozen unit; M9 adds no new op codes.
