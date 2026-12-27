# M9 design: integration rehearsal, native workspaces and everyday switching

**Status:** proposed implementation design for the [requirements](requirements.md).
Use the [task list](tasks.md) for order and evidence. Command names below
(`ord rehearse`, `ord workspace`, `ord workspace doctor`, `ord tui`) are
proposals pending [decision D5](requirements.md#9-open-decisions-for-dan);
none exists on main today. Code references were checked on `origin/main`
at `8a1c4b5d`.

Consider 40 open pull requests that each merge cleanly into main. Twenty
nine pairs still conflict, and only two of the 40 heads are in the local
object store. The rehearsal must say which 38 it could not judge, find the
29 real conflicts among 72 shared-file pairs, put the rest into four
repair waves and hand each owner a package that names the exact base. If
an agent's workspace dies halfway through a repair, its unsaved work must
still be there after restart. None of this may write a signed byte the
M8 freeze did not already allow.

## 1. Architecture and ownership

```text
 candidates: ord revisions, Git refs, explicit commits, [opt-in GitHub PRs]
                 |
                 v
 inventory ---> availability states (missing never means clean)
                 |
                 v
 ScanOverlayStore (in memory, over the repository store, never persisted)
                 |
   merge_trees + integrate base selection
                 |
       pairs ---> groups/orders ---> conflict graph ---> repair waves
                                                             |
                                                             v
                                     repair packages (JSON / text, stdout or user file)

 workspace A (primary)   workspace B (linked)       ord repository directory
   own wc-state, lock      own wc-state, lock  ---->  shared objects, oplog, View
          \                      /                    local-only workspace state
           +---- doctor (read-only) ----> recovery via existing forward ops
```

| Owner | Boundary and responsibility |
| --- | --- |
| `pqvcs-kernel` | Unchanged. Canonical Tree, Change, View, Conflict, GitLink and `pqvcs/localop/v1` records keep their bytes, tags and op codes. |
| `pqvcs-cli` rehearsal module (new, proposed `crates/pqvcs-cli-rehearse/src/rehearse/`) | Inventory, overlay store setup, pairwise and group rehearsal, graph, waves, packages. Pure graph and wave functions take typed inputs and do no I/O. Read-only: holds `LockMode::Read` at most. |
| `pqvcs-cli` existing merge code | `merge_trees` and `first_conflict_path` (`crates/pqvcs-cli-wc/src/wc/tree_merge.rs`), DAG, LCA and virtual-base helpers (`crates/pqvcs-cli-engine/src/commands/integrate.rs`). Reused as is; M9 adds callers, not a second merger. |
| `pqvcs-cli` Git adapter | Read candidate objects through `CatFile` (`crates/pqvcs-cli-git/src/git/binary.rs`). Tree conversion from `crates/pqvcs-cli-git/src/git/import.rs` is factored to take a `&dyn ObjectStore` so rehearsal converts into the overlay. |
| `pqvcs-cli` workspace module (new) | Workspace identity, link files, per-workspace state and locks, doctor, recovery journal. |
| `pqvcs-cli` existing recovery paths | `RESCUE` and `RUN_CLOSED` handling, `resume_export` (`crates/pqvcs-cli-git/src/git/sync.rs`), parked commits (`crates/pqvcs-cli-git/src/git/drift.rs`), `undo` and `undo_run`. Doctor calls them; it does not reimplement them. |
| GitHub adapter (opt-in) | Reads PR metadata with `gh` and fetches missing heads into a disposable bare Git store. Never writes the user's `.git`. |
| `pqvcs-bench` | Adds git and jj comparison workloads next to `workload.rs`, `runner.rs` and `stats.rs`. |
| TUI and editor bridge | Separate binary or feature, outside the default verifier build graph. Reads only documented JSON. |
| `docs/m9/` | Schemas, corpus manifest, gap list and qualification evidence. Not wire input. |

## 2. M9a: rehearsal data flow

### 2.1 Inventory

Collect candidates in this order: explicit `--candidate` arguments, ord
branches and revisions from the current View, Git refs when the repository
is colocated, then opt-in GitHub pull requests. Give each a stable sort key
(source, then name or PR number). Resolve its head and declared base, then
probe availability without writing:

| State | Test | Next step shown to the user |
| --- | --- | --- |
| `available` | Head, its tree closure and the base are readable. | None. |
| `missing-objects` | `CatFile` returns none for a needed object. | The exact `git fetch` or `--github-fetch` that would supply it. |
| `shallow` | The base or merge base lies behind a shallow boundary (`shallow_commits` in `git/import.rs`). | Deepen the clone. |
| `format-mismatch` | Candidate object format differs from the repository's. | None; refused. |
| `unsupported` | A layout `colocate` refuses, or a Git mode import refuses. | The refusal reason. |
| `unreadable` | Permission or I/O error. | The path and error. |
| `unknown` | The adapter could not answer (offline, rate limit). | Retry the adapter. |

Bound: 256 candidates by default, 1,024 maximum. Above the bound list the
first N by sort key and report the remainder as `truncated`.

### 2.2 Pairwise rehearsal in a disposable store

Open one `ScanOverlayStore` (`crates/pqvcs-cli-wc/src/wc/overlay.rs`) over the
repository's store. It reads existing objects through and keeps every new
object in memory. Rehearsal never calls `persist`, so the overlay is the
disposable store and process exit removes it. Cap overlay memory (default
1 GiB); reaching the cap stops with `incomplete` and the pairs done so far.

1. Pin the base: one commit or revision and its tree ID and hash algorithm.
   Convert Git trees into the overlay through the factored import
   conversion, under the repository's `.gitattributes` rules.
2. Integrate each candidate alone: `merge_trees(base, base, candidate)`
   with the merge base from `integrate.rs`. A conflict here marks the
   candidate `conflicts-with-base`; it joins no pair.
3. For each unordered pair `(a, b)` sorted by key, merge the two
   individual results with the pinned base as the common base, as the
   Trail did. Record shared paths before merging, then the outcome.
4. Classify: `clean-disjoint`, `clean-overlap`, `conflict` (paths and
   conflict kinds from the result tree), `unavailable` or `error`.

Pairs run in a deterministic order. Parallel workers may share the read
path but each owns its overlay writes; results are sorted before output.
In the corpus only, run `git merge-tree --write-tree` on the same inputs
and list every disagreement with ord's result. A disagreement is a finding
to explain, not an automatic failure, because ord's merger records some
cases (mode, symlink, binary) differently from Git.

### 2.3 Aggregate simulation and ordering

Take connected sets of pairwise-clean candidates that share at least one
path. For each set of size 3 up to `--group-size` (default 3, maximum 8),
integrate in `--orders` orders (default: each candidate last once). Report
a group conflict that no pair showed, and clean results whose trees differ
by order. Budget: `--max-groups` (default 512). Skipped groups are listed
by key. A wave from 2.4 is also integrated as one group before output; a
failing wave is split and the split is explained.

### 2.4 Conflict graph and repair waves

Nodes are `available` candidates. An edge joins two candidates with a
`conflict` pair, a group conflict or an order effect. Edges carry their
evidence (paths, group, orders). Waves follow the Trail's greedy rule,
which `briefs` in `scripts/automation/pr_brief.py` already uses with file
overlap: in sort-key order put each candidate in the first wave holding no
neighbor. Output both counts: waves by real conflict and waves by file
overlap alone. Each placement carries one line, for example "wave 2:
conflicts with #517 (wave 1) in `crates/pqvcs-cli-agent/src/commands/agent.rs`".
Unavailable and `conflicts-with-base` candidates are listed outside the
waves. The rule is deterministic, not optimal; the output says so.

### 2.5 Repair packages

One package per candidate that has edges or conflicts with the base. It
holds the base pin, the candidate's head, the heads of conflicting
candidates, conflicted paths with kind, the wave and the suggested order,
the checks the caller passed with `--check` (never inferred) and the
digest of every input. Text output is for people; JSON follows
`pqvcs/repair-package/v1`. The package is advice. It cannot move a ref,
land a change or authorize anything.

### 2.6 GitHub adapter

Off unless the user passes `--github <owner/repo>`. It reads open PRs
with `gh` (paginated until the reported total is reached), pins each head
SHA and base, then fetches missing heads into a temporary bare repository
that uses the user's object directory as a read-only alternate. Rehearsal
reads from both; the temporary repository is deleted on every exit path.
No `gh` or no network makes the affected candidates `unknown`.

## 3. M9b: workspace identity, isolation and recovery

### 3.1 Identity and layout

A workspace has a 16-byte random ID, a name (unique, same rules as branch
names), an owner, a root path, an integration target and a creation time.
The primary workspace is the existing repository root. A linked workspace's
root holds an ord repository directory with one file, `workspace-link`
(`pqvcs/workspace-link/v1`), naming the shared directory and the workspace
ID. Opening follows the link once, checks owner and non-symlink as
`open_checked` (`crates/pqvcs-cli-core/src/repo.rs`) does, and refuses chains.

Per-workspace local state lives under the shared ord repository directory
in `workspaces/<id hex>/`: the `pqvcs/workspace-state/v1` file, that
workspace's `wc-state` (`pqvcs/wcstate/v1`, `crates/pqvcs-cli-core/src/wc/state.rs`),
its checkout marker and its `lock`. The primary keeps its current paths.
A linked workspace is not colocated with Git; Git sees only the primary.

Lock order is fixed: workspace lock, then the repository `lock`
(`LockMode`) for an operation-log append. A command holds no other
workspace's lock.

### 3.2 Recording a linked workspace's work without a format change

The View holds one `working_copy` today. M9 does not add a View version
([decision D6](requirements.md#9-open-decisions-for-dan)). SCRUM-332
starts with a spike that records a linked workspace's snapshot as an
existing operation type moving a reserved-prefix branch `workspace:<name>`
in the current View version, the same way `parked:<branch>:<n>` names
parked commits today. The spike passes only if `ord verify`, the M8
independent reader and an unmodified older `ord` all accept the result.
If it fails, stop and return to D6; do not add an op code.

The reserved prefix is refused as a user branch name, excluded from Git
export in M9 and shown in `ord log` with its workspace name.

### 3.3 Doctor and orphan classes

`ord workspace doctor` is read-only: it scans each workspace's disk
through a `ScanOverlayStore` and reads locks with non-blocking probes.

| Class | Detection on main's primitives | Recovery offered |
| --- | --- | --- |
| Dead agent wrapper | `runs/<run>/active` lock not held and `OpIndex::run_is_open` (`crates/pqvcs-cli-core/src/ops.rs`) true, as `classify_run_status` in `commands/agent.rs` does. | Close the run with the existing `RUN_CLOSED` (10) path. |
| Unsaved files | Disk scan differs from the workspace's `wc-state`. | Snapshot, or `RESCUE` (9) before any checkout. |
| Unpublished revisions | Revision not reachable from any exported ref or other workspace. | Name it; refuse cleanup. |
| Interrupted checkout | Workspace checkout marker present. | The existing restore resume. |
| Interrupted Git export | Pending export state that `resume_export` handles. | `ord git sync`. |
| Parked Git commits | `refs/ord/parked/...` and `parked:` branches. | Show and offer integrate. |
| Stale lock, missing or moved root, foreign path | Lock probe; root missing; link mismatch; `/mnt/<drive>/` path on Windows or `C:\` on Linux. | Exact reason and the relink or forget command. |

Cleanup (`ord workspace forget`, removal of a root) is refused while any
class above holds work reachable only there. `--force` is human-only, as
`--no-verify` is for hooks, and still writes a rescue first.

### 3.4 Durability boundaries

Every M9 local state write uses the same named steps, which the failure
corpus kills at:

| Step | Action | Linux | Windows |
| --- | --- | --- | --- |
| B1 | Write a temporary file in the target directory and `sync_all`. | Data durable. | Data durable (`FlushFileBuffers`). |
| B2 | Rename over the target. | Atomic replace. | Atomic on NTFS with POSIX rename semantics (see the `claim` note in `repo.rs`); a sharing violation is retried with a bound. |
| B3 | Flush the directory (`flush_dir`). | `fsync` on the directory. | No-op: `flush_dir_raw` does nothing on Windows. |
| B4 | Append the operation (when one is recorded). | Existing operation-log durability. | Same. |

Promise: on Linux, state after B3 survives process kill and power loss on
ext4 and xfs. On Windows, state after B2 survives process kill; power-loss
durability of the directory entry rests on NTFS metadata journaling and is
reported as "not proven" unless a test shows more. A reader that finds a
temporary file beside a valid target keeps the target and removes the
temporary file. A multi-step recovery writes `pqvcs/recovery-journal/v1`
first and resumes from its last completed step.

## 4. M9c: switching surface

**Hooks.** Main already has the native `pre-save` hook, the configured
hook and the opt-in Git `pre-commit` bridge (`crates/pqvcs-cli-git/src/git/binary/hooks.rs`).
They run before the write lock, scrub `ORD_AGENT_KEY` and `ORD_AGENT_RUN`,
set `ORD_REPO_ROOT` and `ORD_SIGNER_KIND`, refuse FIFO and broken-symlink
hooks, and refuse `--no-verify` for agents. M9 adds `docs/m9/hooks-gap.md`
and tests for any unverified row; no new hook type unless D3 asks for one.

**Submodules.** Import maps Git mode `0o160000` to Entry_Kind 6 with a
`GitLink` target (`crates/pqvcs-cli-git/src/git/import.rs`). Export writes it
back as `0o160000` and refuses an object-format mismatch
("submodule object format does not match Git", `git/export.rs`). Checkout
never touches a submodule path (`checkout_never_touches_a_submodule_path`
in `wc/checkout/git_tests.rs`); `ord resolve` refuses to extract a submodule side;
`ord status` prints `submodule`. M9 adds round-trip tests with
`.gitmodules`, nested and moved submodules, and a read-only submodule
state report that delegates update to `git submodule`.

**Git LFS.** A path under any Git `filter` attribute is converted by Git
(`asks_git` in `git/convert.rs`), so `filter=lfs` already round-trips the
pointer when git-lfs is installed. M9 detects an LFS pointer whose object
is absent from `.git/lfs/objects`, reports it in status and doctor, and
refuses any cleanup that would lose the only copy. No LFS transfer code.

**Interleaved Git.** The colocation sync imports Git-side moves, parks
divergent commits and detects interference (`detect_interference` in
`git/sync.rs`). M9 adds an interleaving corpus: commit, amend, checkout,
rebase, reset, stash, branch delete, tag, gc and index-only edits, each
from a hook, an IDE-like loop and a CI-like script, before, during and
after `ord` commands. Each case must end imported, parked or refused with
a recovery command. Open PRs #591, #723, #585 and #598 cover parts of this
and are rebased first.

**Selective undo.** `ord undo --run` previews and reverses one agent run as
a forward operation (`crates/pqvcs-cli-agent/src/commands/undo_run.rs`), and
`ord undo` has `--dry-run` (`commands/undo.rs`). M9 adds single-revision
undo and path-scoped run undo (open PR #626 first), using `UNDO` (4) and
`UNDO_RUN` (8). Overlaps become `pqvcs/conflict/v1` conflicts.

**Benchmarks.** `pqvcs-bench` gains a comparison runner for `ord`, `git`
and `jj` on status, log, diff, snapshot and rehearsal, using pinned
repositories (Ordinality itself, a synthetic 100,000-file tree, the M9a
corpus). It records tool versions, hardware, warm or cold cache and signing
profile. The first-five-minutes script times `ord init` in an existing
`.git` clone through first save, status, log and Git sync.

**TUI and editor bridge.** The TUI is a separate binary or a non-default
feature; its terminal dependency needs `deny.toml` and firewall review.
It shows status, log graph (`commands/log_graph.rs`), diff, blame
(`ord blame`), conflicts and the M9a waves by calling the library the CLI
uses. The editor bridge is the documented JSON of section 5 plus one
reference VS Code extension; JetBrains and Neovim follow D1.

## 5. Data formats and placement

Rules for every new format:

1. Name it `pqvcs/<thing>/v<N>` (prefix pending D5) and check that the
   string equals no `DomainTag` and no tag in
   [`01-encoding.md`](../format-spec/01-encoding.md). An unknown version is
   refused, never guessed.
2. JSON output rides inside the `ordinality.cli.v1` envelope
   (`crates/pqvcs-cli-runtime/src/json.rs`) with a payload `schema` field, as
   `pqvcs/proof-verify-result/v1` does in `commands/proof_output.rs`.
3. Local files are canonical (minified, sorted keys, UTF-8, LF), bounded
   (64 KiB unless stated), written with B1 to B3, never synced, exported
   or pushed, and refused when damaged rather than read as empty, as
   `wc-state` is.
4. Each schema gets a JSON Schema file under `docs/m9/schemas/` checked
   by `scripts/test_artifact_schemas.py` through `validate_instance` in
   `scripts/validate_artifact_schemas.py`. None goes under
   `docs/format-spec`, which stays the frozen wire.

| Format | Kind | Placement | Written by |
| --- | --- | --- | --- |
| `pqvcs/rehearsal-inventory/v1` | JSON output | stdout | `ord rehearse inventory` |
| `pqvcs/rehearsal/v1` | JSON output (pairs, groups, graph, waves) | stdout or user file | `ord rehearse` |
| `pqvcs/repair-package/v1` | JSON output | stdout or user file | `ord rehearse package` |
| `pqvcs/workspace-link/v1` | Local file, 4 KiB | linked root's ord repository directory, `workspace-link` | `ord workspace add` |
| `pqvcs/workspace-state/v1` | Local file | shared ord repository directory, `workspaces/<id>/state` | workspace commands, one writer per file |
| `pqvcs/orphan-report/v1` | JSON output | stdout | `ord workspace doctor` |
| `pqvcs/recovery-journal/v1` | Local file | shared ord repository directory, `recovery/<id>` | recovery commands |
| `pqvcs/m9-corpus-manifest/v1` | Docs artifact | `docs/m9/corpus/manifest.json` | corpus script |
| `pqvcs/m9-bench-result/v1` | Docs artifact | `docs/m9/evidence/` | benchmark runner |

Submodules and LFS need no new format: the pointer is the frozen
`pqvcs/gitlink/v1` record, and LFS pointer text is Git's own format.

## 6. Failure and recovery behavior

| Failure | Behavior |
| --- | --- |
| Candidate objects missing | `missing-objects` with the fetch hint; excluded from pairs, groups and waves. |
| Overlay memory cap or group budget reached | Stop that stage with `incomplete`, keep completed results, exit 2. |
| Merge engine error on one pair | That pair is `error` with the message; other pairs continue; exit 1 if any `error`. |
| Interrupt during rehearsal | Nothing to clean in the repository; the GitHub adapter's temporary store is removed by its guard and by the next run if a crash left it. |
| Damaged or unknown-version local file | Refuse the workspace with the path and the recovery command; never treat as empty. |
| Crash between B1 and B3 | Next open keeps the old target, removes the temporary file and reports nothing lost. |
| Crash inside a multi-step recovery | Resume from the journal's last completed step; an operation already recorded is not recorded again. |
| Two commands on one workspace | Second waits on the workspace lock, then fails with the existing busy error after the bound. |
| Old `ord` opens a linked workspace | Its ord repository directory holds only `workspace-link`, so the old binary refuses to open it; it never initializes over it. |
| Git moved a ref during sync | Existing import-and-replan; divergent commits are parked. |

Exit codes reuse the proof verifier's meanings: 0 a complete result
(conflicts are data, not failure), 1 a refusal or error, 2 incomplete
input, 64 usage, 74 unreadable input. `main` in
`crates/pqvcs-cli/src/main.rs` already maps 1 and 74; 2 and 64 follow the
proof commands.

## 7. Windows and Linux differences

| Area | Linux | Windows | M9 handling |
| --- | --- | --- | --- |
| Directory durability | `fsync` on a directory. | None (`flush_dir_raw` is a no-op). | Section 3.4 names a weaker Windows promise. |
| Rename | Atomic replace. | Atomic on NTFS; fails while another process holds the file open; FAT and exFAT cannot replace a directory. | Bounded retry, then a clear error; open PR #603 unifies retries. |
| Locks | Advisory. | Mandatory; an antivirus or indexer may hold files. | Probe without blocking; report the holder when known. |
| Path names | Case-sensitive bytes. | Case-insensitive, reserved names, length limits. | Reuse `NameFolding` and `Normalization` (`crates/pqvcs-cli-core/src/wc/portable.rs`); open PR #598. |
| Owner check | UID (`require_owner`). | SID (`crates/pqvcs-cli-core/src/windows_owner.rs`). | Same checks for link files and workspace state. |
| Executable bit and symlinks | From disk. | Kept from the previous tree; symlinks fall back to files without privilege. | Rehearsal works on trees, so it is unaffected; doctor reports fallbacks. |
| Foreign paths | `C:\...` from a Windows tool. | `/mnt/c/...` from WSL. | Doctor names the mismatch and the mapped path; no automatic rewrite. |
| Hooks | Shebang. | `.cmd`, `.bat`, `.exe`, shebang via `sh`. | Already in `hooks.rs`. |
| Git | System Git. | Git for Windows; `core.autocrlf`, `core.fsmonitor`. | Attributes and conversion already defer to Git; the corpus runs on both. |

On Windows the shells that run repository tests must put Git for Windows
`bash` ahead of WSL's `bash.exe`.

## 8. Qualification and measurement

**Corpus.** `docs/m9/corpus/manifest.json` pins every input by object ID
and SHA-384. It has three parts:

1. The Trail snapshot. Recover each PR's head as it stood between
   `eb40fc0f` (committed 2026-12-20T16:35:51Z) and the Trail's creation
   (2026-12-20T21:58:32Z) from the PR timeline (`gh api` timeline events,
   paginated). If the recovered heads reproduce 29 conflicting pairs and
   43 clean overlaps, pin them. Otherwise record which heads could not be
   recovered and the totals they give.
2. A current snapshot of the open Ordinality PRs, pinned on the day it is
   taken. This is the dogfood input.
3. Synthetic cases generated by a deterministic script: renames,
   deletions, mode changes, binary files, symlinks, submodules,
   criss-cross bases, order-dependent groups, divergent clean trees and
   missing objects.

Objects for parts 1 and 2 go in a thin Git bundle with `eb40fc0f` (or the
part 2 base) as its prerequisite. Commit it under `docs/m9/corpus/` only
if it is at most 8 MiB and passes Gitleaks and the privacy guard;
otherwise stop and ask where it lives.

**Repair-time protocol (hypothesis, [D2](requirements.md#9-open-decisions-for-dan)).**
A repair episode starts when a PR first shows a merge conflict with main or
fails in the merge queue, and ends when a conflict-free head is pushed.
Sources are GitHub timeline events and Mergify check runs, read live.
Baseline: the 14 days before M9a packages are used. Treatment: the 14 days
after. Report episode count, median and p90 elapsed time, pushes per
episode and the open-PR count in each window. A 30% lower median supports
the hypothesis. Agent count and PR volume change between windows, so the
result is evidence, not proof.

**Native runs.** Every task's tests run on native Linux and native Windows
with PowerShell 7. No emulation. The final run uses one source revision
for both systems.

## 9. Compatibility with the frozen M8 1.0 wire format

M9 reads every existing record and writes only records main can already
write:

| Area | Reads | Writes |
| --- | --- | --- |
| Objects | Tree, Change, View v1 and v2, Conflict v1, GitLink v1, blobs and chunk manifests. | The same kinds, only through existing commands (save, undo, rescue, run close). Rehearsal writes only to its in-memory overlay. |
| Operations | `pqvcs/localop/v1` with op codes 1 to 16 (`crates/pqvcs-kernel-primitives/src/record/localop.rs`). | Existing op codes only. |
| Reserved tags | None. | None; `workspace/v1`, `workattempt/v1`, `workcheckpoint/v1` and `localop/v2` stay refused. |
| Hosted and protected proofs | Unchanged; M9 touches no `pqvcs-server-*` or `pqvcs-hosted-*` crate. | None. |

Checks that prove it, run in every task's verification and in the final
run: no diff under `docs/format-spec/`, `docs/m7/wire-vectors/`,
`docs/m7/roster-transition-vectors/`, `docs/m8/compatibility-vectors/` and
`crates/pqvcs-kernel/vectors/`; M8 labels `PINS`, `VECTORS`, `READER` and
`LEGACY` from the [M8 commands](../m8/tasks.md#4-verification-commands);
and an M9 test asserting that `DomainTag::ALL` and the op-code list equal
their values at `8a1c4b5d`. A change any of these catches is out of M9
scope by R2.

PRs #664 and #690 do not meet this table. #664 replaces the View tag with
`pqvcs/view/v2`, which main already uses for tags (PR #544), and adds op
codes 16 and 17, where 16 is already `TAG`. #690 adds `pqvcs/conflict/v2`
to `DomainTag::ALL`. Both need D6 or D7 before any M9 task builds on them.
