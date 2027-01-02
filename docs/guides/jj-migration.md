# Migrating from Jujutsu (`jj`) to Ordinality (`ord`)

> **Early developer preview.** Ordinality is a local-first early developer
> preview with no server, no background daemon, and no multi-user landing
> service. File formats are drafts and not frozen, no FIPS-validated build is
> shipped and no CNSA 2.0 compliance claim is offered, no hardware-backed keys
> are provided, and Git author and committer identities remain unverified claims.

If you already use Jujutsu (`jj`), Ordinality (`ord`) will feel immediately
familiar: both treat the working copy as a live change, snapshot automatically
without a staging area, track durable Change IDs across rewrites, preserve
conflicts during rebases, colocate beside `.git`, and record an operation log
for effortless undo.

Where Ordinality differs is its focus on **cryptographically verifiable history
and coding-agent control**: every operation in `.ord/oplog` is signed, coding
agents run under path-scoped ephemeral delegations with one-command per-run
rollback, and accepted changes can emit portable `.ocp` proof bundles that
verify completely offline.

---

## What stays familiar vs. what is different

### Familiar concepts from `jj`

- **Automatic working-copy snapshots:** Writing commands snapshot modified
  files before running, so you never lose edits by forgetting to stage them.
- **Stable Change IDs (`k`–`z`):** Each logical change keeps a 32-letter
  `k`–`z` Change ID across rewrites (`ord evolog` traces how a change evolved).
- **Revsets and `@`:** `@` refers to the working-copy change, and revset
  expressions work across `ord log`, `ord diff`, `ord rebase`, and `ord show`.
- **Conflict-preserving history editing:** `ord rebase` and `ord merge` record
  conflicts as first-class state rather than aborting midway; resolve them when
  ready with `ord resolve`.
- **Colocated `.git` and linked workspaces:** `ord init` colocates `.ord`
  beside `.git` by default, and `ord workspace add` creates linked working
  copies sharing one store and operation log.

### Key differences in Ordinality

1. **`ord save` is the everyday boundary:** Instead of `jj describe` + `jj new`
   (or `jj commit`), everyday Ordinality work uses `ord save -m "..."` to
   describe the current change, advance the active branch, and open a fresh
   working-copy change. (`ord describe` is also available when you only want to
   edit a revision's message.)
2. **Signed, append-only operation log:** Every operation in `.ord/oplog` is
   cryptographically signed by either your local device key or a delegated
   ephemeral agent key (default composite profile: ML-DSA-87 + ECDSA P-384, or
   strict ML-DSA-87). Run `ord verify` to check the full operation log and Git
   bridge mappings offline.
3. **Delegated agent runs and per-run rollback:** `ord agent --name <id>
   --scope "<glob>" --deny-path "<glob>" -- <cmd>` runs a coding agent under an
   ephemeral key with pre-mutation path checks. Out-of-scope edits are refused
   before authoritative history or Git moves, and `ord undo --run <prefix>`
   reverts an entire agent run in one command.
4. **Portable offline `.ocp` proof bundles:** `ord proof create` packages a
   change together with its signed authorization, policy/warrant checks, and
   Git bridge mapping into a canonical `.ocp` file that another machine or CI
   job can verify offline with `ord proof verify`.

---

## `jj`-to-`ord` command equivalence table

### Working copy and everyday workflow

| Jujutsu (`jj`) | Ordinality (`ord`) | Notes |
| --- | --- | --- |
| `jj git init --colocate` | `ord init` | Colocates `.ord` beside `.git` by default (`--no-git` for standalone). |
| `jj git clone --colocate <url>` | `ord clone <url>` | Clones Git repo and initializes `.ord` colocation in one step. |
| `jj status` (`jj st`) | `ord status` | Snapshots working copy first (`--no-snapshot` for read-only). |
| `jj diff` | `ord diff` | Shows working-copy or revision diffs. |
| `jj commit -m "msg"` | `ord save -m "msg"` | Describes current change, advances branch, and starts a new change. |
| `jj describe -m "msg"` | `ord describe -m "msg"` | Edits a revision's description without creating a new change. |
| `jj restore <path>` | `ord restore <path>` | Restores files from parent or `--from <rev>`. |
| `jj show <rev>` | `ord show <rev>` | Shows metadata, file stats, and patch (defaults to `@`). |
| `jj log` | `ord log` | Lists revision history (supports revsets and `--ops`). |
| `jj evolog` | `ord evolog` | Traces how a Change ID evolved across rewrites. |
| `jj file annotate <path>` | `ord file annotate <path>` / `ord blame <path>` | Line-by-line attribution with signer provenance. |
| `jj file show <path>` / `jj file list` | `ord file show <path>` / `ord file list` | Inspects files at any revision without modifying the working copy. |

### History editing and branches

| Jujutsu (`jj`) | Ordinality (`ord`) | Notes |
| --- | --- | --- |
| `jj bookmark list/create/set/rename/delete` | `ord branch <list\|create\|set\|rename\|delete>` | Synced with colocated Git `refs/heads/*`; `ord bookmark` is a built-in alias. `ord branch create --track <upstream>` configures upstream tracking on creation, and `ord branch rename` migrates colocated `.git/config` tracking (both record local tracking transitions restored by `ord undo` and `ord redo`). |
| `jj bookmark track/untrack` | `ord branch track <upstream> [<branch>]` / `ord branch untrack [<branch>]` | Configures or clears `branch.<name>.remote` and `branch.<name>.merge` in colocated `.git/config`, recording a signed branch operation and local tracking transition restored by `ord undo` and `ord redo`. |
| `jj edit <rev>` | `ord edit <rev>` | Positions `@` directly on `<rev>` for in-place editing; subsequent working-copy snapshots rewrite `<rev>` and auto-replay descendants in one signed operation (refuses immutable revisions unless `--force`). |
| `jj new <branch>` | `ord switch <branch-or-rev>` / `ord switch -c <name> --track <upstream>` | Switches working copy onto a new child change, updating `.ord/head` and colocated Git `HEAD` (optionally configuring upstream tracking when creating a branch). |
| `jj next --edit` / `jj prev --edit` | `ord next --edit` / `ord prev --edit` | Steps directly onto the next or previous revision in a stack (combine with `--conflict --edit` to jump directly onto the next or previous conflicted revision). |
| `jj squash` | `ord squash` | Folds changes from one revision into another. |
| `jj absorb` | `ord absorb` | Conservatively folds unambiguous hunks into originating ancestor revisions. |
| `jj fix` | `ord fix` | Formats matching files across mutable revisions in one signed operation. |
| `jj split` | `ord split` | Partitions a revision into two sequential revisions by path. |
| `jj rebase -d <dest>` | `ord rebase -d <dest>` | Rebases revisions while preserving conflicts. |
| `jj new <rev1> <rev2>` (merge) | `ord merge <rev>...` | Creates a multi-parent merge revision. |
| `jj duplicate <rev>` | `ord duplicate <rev>` | Copies revisions with new Change IDs onto an optional destination. |
| `jj revert -r <rev>` | `ord revert <rev>` | Creates inverse commit(s) on the active branch without rewriting history (alias `backout`). |
| `jj abandon <rev>` | `ord abandon <rev>` | Removes revisions from active history and reparents children. |
| `jj resolve` / `jj resolve -r <rev>` | `ord resolve` / `ord resolve -r <rev>` | Inspects and resolves conflicts interactively or non-interactively on `@` or any mutable revision (`-r <rev>` replays descendants in one signed operation). |
| `jj workspace <add\|list\|forget\|update-stale>` | `ord workspace <add\|list\|forget\|update-stale>` | Manages linked working copies sharing one `.ord` store and signed oplog. |

### Operation log, Git bridge, and Ordinality-only commands

| Jujutsu (`jj`) | Ordinality (`ord`) | Notes |
| --- | --- | --- |
| `jj undo` | `ord undo` / `ord redo` | Reverses or replays the last signed operation, files included. |
| `jj op log` | `ord op log` | Lists cryptographically signed operations with signer/run metadata. |
| `jj op show <op>` / `jj op diff` | `ord op show <op>` / `ord op diff` | Inspects signed operation payloads and repository-view diffs. |
| `jj op restore <op>` | `ord op restore <op>` | Appends a signed restore operation to return to an earlier view. |
| `jj git fetch` | `ord git fetch` | Fetches from Git remote and imports updated refs into `.ord`. |
| `jj git push` | `ord git push` | Exports to `.git` and pushes (supports `--stack`). |
| *(no `jj` equivalent)* | `ord agent --name <id> --scope "<glob>" -- <cmd>` | Runs a coding agent under a path-scoped ephemeral delegation key. |
| *(no `jj` equivalent)* | `ord undo --run <prefix>` | Rolls back every operation from a single agent run in one command. |
| *(no `jj` equivalent)* | `ord proof create` / `ord proof verify` | Creates and offline-verifies portable `.ocp` proof bundles. |
| *(no `jj` equivalent)* | `ord verify` | Verifies the entire signed operation log and Git bridge offline. |
| *(no `jj` equivalent)* | `ord provenance` / `ord who` | Summarizes signed human and agent provenance for revisions or paths. |

---

## Signed operation logs vs. `jj`'s operation log

In `jj`, the operation log is a local safety net for undo and concurrency
recovery, but entries are unsigned.

In Ordinality, every entry in `.ord/oplog` is signed and chained into the local
trust kernel:

```console
$ ord op log
$ ord op show <op-id>
$ ord op diff --from <op-a> --to <op-b>
$ ord verify
```

Because each operation records which key signed it—your local device key or a
specific delegated agent run key—you can audit human vs. agent edits offline
with `ord provenance` and `ord who <path>`, and roll back an entire agent
session without untangling interleaved edits:

```console
$ ord agent list
$ ord undo --run <run-prefix> --dry-run
$ ord undo --run <run-prefix> --yes
```

> **Note on sandboxing and local attribution:** Device keys are software keys
> protected by OS filesystem permissions. By default, `ord agent` enforces
> native OS sandboxing on Linux (Landlock, namespaces, or `bwrap`) and macOS
> (Seatbelt); Windows AppContainer containment remains in preview. Passing
> `--sandbox off` explicitly opts out to cooperative-only attribution and path
> scoping (not OS process containment). See the
> [Agent workflows and parallel workspaces guide](agent-workflows.md) for full
> details and reusable `agent.profile.<name>.*` guardrails.

---

## Portable `.ocp` proof bundles

When you need to hand a reviewer or CI pipeline verifiable evidence of *why* a
change was accepted—not just a Git commit SHA—create a portable `.ocp` proof
bundle:

```console
$ ord proof create -m "add parser fix" --output parser-fix.ocp
$ ord proof show parser-fix.ocp
$ ord proof verify --repo . parser-fix.ocp
proof accepted
```

For agent-authored changes, issue a one-time `.acw` warrant from outside the
agent run (`ord proof warrant --run <run-id> --output change.acw`), create the
bundle inside the run (`ord proof create --warrant change.acw --output
change.ocp`), and verify it offline in CI with `ord proof verify` or the
[`actions/verify-proof`](https://github.com/Ordinality-Labs/ordinality/blob/main/actions/verify-proof/README.md) GitHub Action.

---

## Where to go next

- [Onboarding tutorial](tutorial.md) — five-minute hands-on walkthrough of
  `ord init`, `ord save`, `ord undo`, `ord agent`, and `ord proof verify`.
- [Agent workflows and parallel workspaces guide](agent-workflows.md) —
  path-scoped guardrails, named profiles, and parallel `ord workspace` runs.
- [Proof bundles and hosted controls guide](proofs-and-hosted.md) — full
  reference for `.ocp` bundles, `.acw` warrants, and offline verification.
- [CLI command reference](../reference/cli-commands.md) — complete index of all
  visible `ord` commands and subcommands.
