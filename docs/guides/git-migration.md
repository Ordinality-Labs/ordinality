# Migrating from Git to Ordinality (`ord`)

> **Early developer preview.** Ordinality is a local-first early developer
> preview with no server, no background daemon, and no multi-user landing
> service. File formats are drafts and not frozen, no FIPS-validated build is
> shipped and no CNSA 2.0 compliance claim is offered, no hardware-backed keys
> are provided, and Git author and committer identities remain unverified claims.

Ordinality (`ord`) sits alongside an ordinary `.git` repository—without
replacing GitHub, GitLab, or your existing CI—so you can adopt automatic
working-copy snapshots, signed operation history, path-scoped coding-agent
guardrails, and portable offline proof bundles without leaving Git behind.

If you want a hands-on five-minute walkthrough first, start with the
[Onboarding tutorial](tutorial.md).

---

## Core mental-model shifts

### 1. No staging area (`git add`)—your working copy is always a change

In Git, edits sit unstaged in the working tree until you run `git add` to copy
them into the index and `git commit` to record a commit.

In Ordinality, there is no separate index to manage:

- **Your working copy is already a change (`@`).**
- **Every writing command snapshots your files first.** Running `ord status`,
  `ord save`, `ord branch`, `ord rebase`, or `ord agent` automatically records
  your current working-copy edits as a signed snapshot operation before doing
  its own work.
- **`ord save -m "..."` describes the current change and starts a fresh empty
  one.** You can still save a subset of paths with `ord save -m "..." <path>...`
  or fold edits into the previous saved change with `ord save --amend`.

### 2. Colocated `.git` + `.ord`—keep your remotes, PRs, and CI

By default, `ord init` and `ord clone` create a **colocated repository** with
both `.git/` and `.ord/` at the project root:

```text
my-project/
  .git/     # Ordinary Git repo used by IDEs, hooks, remotes, and CI
  .ord/     # Signed append-only Ordinality history and operation log
  src/
```

- `ord` synchronizes branches, tags, and commits with `.git` whenever you run
  an `ord` command—there is no background daemon or filesystem watcher.
- Push, pull, fetch, manage remotes, and open pull requests with `ord fetch`,
  `ord pull`, `ord push`, `ord git remote`, `ord pr`, or ordinary `git`
  commands.
- You can also read a concise cheat sheet offline in your terminal at any time
  with `ord help git-migration`.
- See the [Git colocation user guide](../m3/README.md) for full bridge details,
  drift handling, submodules, and LFS pass-through.

### 3. Append-only signed operation log and one-command undo

In Git, recovering from a mistaken `git rebase`, `git reset`, or messy coding
agent session often requires digging through `git reflog` and manually
reconstructing commits.

In Ordinality, every state change is recorded as a signed operation in
`.ord/oplog`. Undo and restore append new operations—they never erase history:

- `ord undo` takes back the most recent operation (files included).
- `ord undo --run <prefix>` rolls back an entire coding-agent run in one
  command.
- `ord op log` and `ord op restore <op-id>` let you inspect or jump back to any
  prior repository state.

---

## Git-to-`ord` command equivalence table

### Repository setup and remotes

| Git command | Ordinality (`ord`) equivalent | Notes |
| --- | --- | --- |
| `git init` | `ord init` | Creates `.ord` colocated with `.git` (pass `--no-git` for standalone). |
| `git clone <url>` | `ord clone <url>` | Clones via Git and initializes `.ord` colocation in one step (also `ord git clone`; supports `--filter=blob:none --sparse` with deferred promisor objects that avoid fetching out-of-cone blobs). |
| `git fetch` | `ord fetch` | Fetches from Git remote and imports remote-tracking refs into `ord` (also `ord git fetch`). |
| `git pull` | `ord pull` | Fast-forward-only by default; supports `--rebase`, `--merge`, `--stack`, and `--dry-run` (opt-in `git.auto_sync_lfs` / `git.auto_sync_submodules` preferences sync LFS/submodules automatically). |
| `git push` | `ord push` | Exports local `ord` revisions to `.git` and pushes (also `ord git push`; supports `--stack`, `-u`, `-f`, `-n`). |
| `git remote ...` | `ord git remote <list\|add\|remove\|rename\|set-url\|show>` | Lists or manages colocated Git remotes and syncs remote-tracking refs (bare `ord git remote` lists remotes). |
| `git worktree add <dir>` | `ord workspace add <dir>` | Creates a linked working copy sharing one `.ord` object store and oplog. |
| `git sparse-checkout ...` | `ord git sparse <init\|set\|add\|list\|disable>` | Manages colocated Git sparse-checkout patterns and batch-hydrates newly included promisor blobs on demand. |
| `git lfs ...` | `ord git lfs <pull\|fetch\|push\|checkout\|status\|track\|untrack\|ls-files\|migrate\|prune>` | Delegates Git LFS operations and syncs Ordinality (set `ord config set git.auto_sync_lfs true` to auto-run `git lfs pull` after `ord switch` and `ord pull`). |
| `git submodule ...` | `ord git submodule <init\|update\|sync\|status\|add\|deinit\|foreach\|set-url>` | Delegates Git submodule operations and syncs Ordinality (set `ord config set git.auto_sync_submodules true` to auto-run `git submodule update --init --recursive` after `ord switch` and `ord pull`). |

### Everyday editing and inspection

| Git command | Ordinality (`ord`) equivalent | Notes |
| --- | --- | --- |
| `git status` | `ord status` | Snapshots working copy first (pass `--no-snapshot` for read-only). |
| `git diff` | `ord diff` | Shows line-level diff for working copy or between revisions. |
| `git add <file> && git commit -m "msg"` | `ord save -m "msg"` | No staging step; pass `<file>...` to save specific paths only. |
| `git commit --amend` | `ord save --amend` | Updates the previous saved change with current working-copy edits. |
| `git commit --amend --only -m "msg"` | `ord describe -m "msg"` | Updates the description of a revision without touching file contents. |
| `git restore <file>` | `ord restore <file>` | Restores files from the parent or another revision (`--from <rev>`). |
| `git log` | `ord log` | Lists revisions (pass `--ops` or use `ord op log` for signed operations). |
| `git show <rev>` | `ord show <rev>` | Shows revision metadata, file stats, and unified patch (defaults to `@`). |
| `git range-diff` | `ord range-diff` | Compares revision ranges or a change against its predecessor. |
| `git blame <file>` | `ord blame <file>` | Attributes lines to originating revision and signer (alias for `ord file annotate`). |
| `git grep <pattern>` | `ord file search <pattern>` | Searches tracked files at any revision without changing the working copy. |
| `git bisect ...` | `ord bisect <start\|good\|bad\|skip\|run\|status\|reset>` | Local binary search with offline signer and agent-run attribution. |

### Branches, tags, and stashes

| Git command | Ordinality (`ord`) equivalent | Notes |
| --- | --- | --- |
| `git branch` | `ord branch list` | Lists signed branches synced with colocated Git `refs/heads/*` (pass `-v` for upstream tracking status). |
| `git branch <name>` | `ord branch create <name> [--track <upstream>]` | Creates a branch and optionally configures upstream tracking (also aliased as `ord bookmark`). |
| `git branch -m [<old>] <new>` | `ord branch rename [<old>] <new> [-f\|--force]` | Renames a local branch (defaults to active branch), updates `.ord/head`, and migrates `[branch "<old>"]` in colocated `.git/config`. Records local tracking transitions so `ord undo` and `ord redo` restore the signed branch name, `.ord/head`, and `.git/config` tracking. |
| `git branch -u <upstream> [<branch>]` | `ord branch track <upstream> [<branch>]` | Configures `branch.<name>.remote` and `branch.<name>.merge` in colocated `.git/config`, recording a signed branch operation and local tracking transition restored by `ord undo` and `ord redo`. |
| `git branch --unset-upstream [<branch>]` | `ord branch untrack [<branch>]` | Clears upstream tracking config for a branch in colocated `.git/config`, recording a signed branch operation and local tracking transition restored by `ord undo` and `ord redo`. |
| `git switch <branch>` / `git checkout -b <name> --track <upstream>` | `ord switch <branch>` / `ord switch -c <name> --track <upstream>` | Updates working copy, `.ord/head`, colocated Git `HEAD`, and optional upstream tracking (alias `checkout`). |
| `git tag <name>` / `git tag -a <name>` / `git tag -s <name>` | `ord tag set <name> [-a\|-m <msg>\|-s]` | Creates lightweight, annotated (`-a`/`-m`), and post-quantum signed (`-s`) tags synced with `refs/tags/*`; inspect with `ord tag show` and verify with `ord tag verify`. |
| `git stash push` / `git stash pop` | `ord stash push` / `ord stash pop` | Signed stashes (`push`, `list`, `show`, `apply`, `pop`, `drop`, `clear`); see also `ord shelve`. |

### History rewriting and conflict resolution

| Git command | Ordinality (`ord`) equivalent | Notes |
| --- | --- | --- |
| `git rebase <dest>` | `ord rebase -d <dest>` | Rebases revisions and preserves conflicts as first-class state instead of aborting; also supports linear splicing (`-A`/`--insert-after`, `-B`/`--insert-before`) and preview (`-n`/`--dry-run`). |
| `git rebase -i <base>` (with `--exec`, `--continue`, `--abort`) | `ord rebase -i <base>` | Edits a linear stack plan interactively in your editor; supports `--exec <cmd>` (pausing on failure), `--continue`, and `--abort`. |
| `git merge <rev>` | `ord merge <rev>` | Creates a multi-parent merge revision. |
| `git cherry-pick <rev>` | `ord cherry-pick <rev>` | Replays revisions linearly onto the active branch (alias `pick`). |
| `git revert <rev>` | `ord revert <rev>` | Creates inverse commit(s) on the active branch without rewriting history; supports `--parent` / `-m` for merges and `--no-commit` (alias `backout`). |
| `git rebase -i` (one-step squash/fixup) | `ord squash` / `ord absorb` | `ord squash` folds changes; `ord absorb` folds unambiguous hunks into ancestor revisions. |
| `git reset -p` / split commit | `ord split` | Partitions a revision into two sequential revisions by path. |
| `git commit --no-edit` copy | `ord duplicate` | Copies revisions with new Change IDs onto an optional destination. |
| Drop commit in `git rebase -i` | `ord abandon <rev>` | Removes revisions from active history and reparents children. |
| Resolve conflict markers | `ord resolve` | Inspects and resolves working-copy conflicts cleanly. |

### Undo and Ordinality-only workflows

| Goal | Ordinality (`ord`) command | Notes |
| --- | --- | --- |
| Undo last VCS action | `ord undo` / `ord redo` | Reverses or replays the last operation, files included. |
| Undo an entire coding-agent run | `ord undo --run <prefix>` | Rolls back every operation recorded by one agent run in one command. |
| Inspect/restore operation history | `ord op log` / `ord op restore <op>` | Browse or restore any historical repository snapshot. |
| Run a coding agent with path guardrails | `ord agent --name <id> --scope "src/**" -- <cmd>` | Enforces allow/deny path globs before authoritative history or Git moves. |
| Create & verify offline proof bundle | `ord proof create` / `ord proof verify --repo . <file>.ocp` | Produces portable `.ocp` receipts verified offline without network access. |
| Verify entire repo history offline | `ord verify` | Cryptographically checks signed operations and Git bridge mappings. |
| Inspect who changed a path | `ord who <path>` / `ord provenance` | Reports signed human and agent attribution (Git metadata is advisory). |

---

## Adopting Ordinality in an existing Git repo

You can try Ordinality inside any existing Git repository in under a minute
without rewriting Git history or altering remote branches:

```console
$ cd my-existing-git-repo
$ ord init
initialized ord repository at /path/to/my-existing-git-repo
  git colocation: active
  signing profile: default
  device key: ...
  tracked files: ...
```

`ord init` adds `/.ord/` to `.git/info/exclude` (so `git status` stays clean
and `git clean -fdx` does not delete `.ord/`), imports your current `HEAD` and
local branch tips, and leaves your `.git` config and hooks untouched.

If you ever want to stop using Ordinality in that clone, removing `.ord/` and
the `/.ord/` line in `.git/info/exclude` leaves your `.git` repository intact.

---

## Where to go next

- [Onboarding tutorial](tutorial.md) — five-minute hands-on walkthrough of
  `ord init`, `ord save`, `ord undo`, `ord agent`, and `ord proof verify`.
- [Git colocation user guide](../m3/README.md) — deep dive into Git bridge
  import/export, drift recovery, parked commits, and submodules.
- [Local CLI user guide](../m2/README.md) — complete guide to snapshots,
  revsets, undo, and offline verification.
- [CLI command reference](../reference/cli-commands.md) — full index of all
  visible `ord` commands and subcommands.
