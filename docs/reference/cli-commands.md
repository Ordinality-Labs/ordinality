# Ordinality (`ord`) CLI command reference

> **Early developer preview.** Default `ord` is local-first preview software
> under active development with zero hosted network calls, no background
> daemon, and no hosted multi-tenant SaaS or multi-user landing service (an
> opt-in self-hosted single-tenant governance appliance is packaged separately
> under [`deploy/appliance/`](../../deploy/appliance/README.md)). File formats
> are drafts and not frozen, Git author and committer identities are unverified
> claims, and neither the default composite profile nor the strict ML-DSA-87
> profile is represented as CNSA 2.0 compliant, with no FIPS-validated build or
> cryptographic certification offered.

For installation, quickstart examples, and overview, see the
[repository README](https://github.com/Ordinality-Labs/ordinality/blob/main/README.md) or the [documentation hub](../README.md).
For detailed flags and examples for each command, see the
[Local CLI user guide](../m2/README.md),
[Agent workflows and parallel workspaces guide](../guides/agent-workflows.md),
[Git colocation user guide](../m3/README.md),
[Revision integration and conflict resolution guide](../guides/integration-and-conflicts.md),
and [Proof bundles and local hosted-policy guide](../guides/proofs-and-hosted.md).

## Command reference

The `ord` CLI ships 60 local commands covering everyday version control,
history editing, agent attribution, portable proofs, and Git colocation.

### Repository and everyday workflow

| Command | Description |
| --- | --- |
| `ord init` | Create an Ordinality repository in the current or target directory (colocated with Git by default, or standalone with `--no-git`). |
| `ord clone` | Clone a Git repository and initialize Ordinality colocation in one step (supports `--branch`, `--depth`, `--filter`, `--sparse`, `--single-branch`, `--recursive`, and `--json`; partial clones defer out-of-cone promisor blobs until needed). |
| `ord fetch` | Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality (supports `--prune`, `--all`, and `--json`; also `ord git fetch`). |
| `ord pull` | Fetch from a Git remote and integrate upstream changes into the current branch (`--ff-only` by default, or `--rebase` / `--merge`, plus `--dry-run` and `--json`). |
| `ord push` | Export local changes, push to a Git remote, and sync updated remote-tracking refs (supports `--stack`, `--tags`, `--delete`, `-f`, `-u`, `-n`, and `--json`; also `ord git push`). |
| `ord workspace` | Manage linked working copies sharing one `.ord` object store and signed operation log (`add`, `list`, `root`, `resolve`, `rename`, `remove`, `forget`, `prune`, `update-stale`). |
| `ord status` | Show what changed in the working copy. |
| `ord diff` | Show line-level changes in the working copy or between revisions. |
| `ord save` | Describe the current change and start a new one (supports `--amend` and path-scoped saves). |
| `ord branch` | Create, list, move, rename, track/untrack, or delete signed branches synced with colocated Git `refs/heads/*` (`list`, `create`, `set`, `rename`, `track`, `untrack`, `delete`); also aliased as `ord bookmark`. |
| `ord switch` | Switch the working copy and local `.ord/head` to a branch (or `-` for the previous branch) or detached revision, syncing colocated Git `HEAD` (alias `checkout`). |
| `ord stash` | Save, list, inspect, reapply, drop, or clear uncommitted working-copy changes as signed stashes (`push`, `list`, `show`, `apply`, `pop`, `drop`, `clear`; supports named stashes, `-p`/`--patch`, and pathspecs). |
| `ord tag` | Create, list, describe, inspect, verify, or delete lightweight, annotated, and signed tags synced with colocated Git `refs/tags/*` (`list`, `describe`, `set`, `show`, `verify`, `delete`). |
| `ord restore` | Take files back from another revision. |
| `ord shelve` | Park and reapply uncommitted working-copy edits as named local shelves (`push`, `list`, `show`, `apply`, `pop`, `drop`). |
| `ord apply` | Apply unified diff patches to the working copy. |
| `ord undo` | Take back the last operation—or an entire agent run via `ord undo --run <prefix>`—files included. |
| `ord redo` | Redo the last undone operation, files included. |

### Setup, maintenance, and diagnostics

| Command | Description |
| --- | --- |
| `ord gc` | Pack loose objects into compressed packfiles and clean up stale files. |
| `ord clean` | Preview or remove ignored and oversized untracked artifacts from the working copy (`--dry-run`, `--force`, `--ignored`, `--too-large`, `--json`). |
| `ord doctor` | Check local environment, repository health, stranded local work, interrupted operations, and stale locks (read-only by default; supports `--strict`, `--fix`, `-n`/`--dry-run`, and `--yes`). |
| `ord config` | Inspect or update repository configuration and preferences (`list`, `get`, `set`, `unset`, `path`). |
| `ord version` | Identify this Ordinality binary (supports `--json`). |
| `ord completions` | Generate static or dynamic shell completion scripts (`bash`, `zsh`, `fish`, `powershell`) for `ord` or `ordinality`. |
| `ord bugreport` | Generate a sanitized diagnostic bundle for bug reports (read-only). |

### History editing and conflict resolution

| Command | Description |
| --- | --- |
| `ord describe` | Update the description of a revision. |
| `ord squash` | Fold changes from one revision into another. |
| `ord absorb` | Conservatively fold unambiguous hunks into their originating ancestor revisions. |
| `ord fix` | Format matching files across mutable revisions in one signed operation. |
| `ord split` | Partition a revision into two sequential revisions by path or hunk. |
| `ord abandon` | Remove revisions from the active history and reparent their children. |
| `ord rebase` | Rebase revisions onto a new destination (`-d`), splice revisions linearly (`-A`/`--insert-after`, `-B`/`--insert-before`), or run interactive / command-checked plans (`-i`/`--interactive <BASE>`, `--exec`, `--continue`, `--abort`), with `-n`/`--dry-run` preview, cached conflict resolution replay (unless `--no-reuse-resolutions`), and conflict preservation. |
| `ord merge` | Merge two or more revisions into a multi-parent change. |
| `ord duplicate` | Copy revisions with new Change IDs, optionally onto a new destination. |
| `ord cherry-pick` | Replay revisions linearly onto the active branch or working copy (alias `pick`). |
| `ord revert` | Create inverse commits that undo the changes of one or more revisions (alias `backout`). |
| `ord resolve` | Inspect and resolve conflicts on `@` or any mutable revision (`-r <rev>`, interactively or non-interactively), and list, clear, export, or import the local resolution cache (`--cache-list`, `--cache-clear`, `--cache-export`, `--cache-import`). |
| `ord edit` | Position the working copy `@` directly on a mutable revision for in-place editing (auto-replays descendants on subsequent snapshots; supports `--carry`, `--discard`, `--dry-run`, `--force`, and `--json`). |
| `ord next` | Step the working-copy parent forward to a child revision along a linear stack (supports `[OFFSET]`, `--conflict`, and `--edit`). |
| `ord prev` | Step the working-copy parent backward to a parent revision along a linear stack (supports `[OFFSET]`, `--conflict`, and `--edit`). |

### Agent control, proofs, and verification

| Command | Description |
| --- | --- |
| `ord agent` | Run a command (such as a coding agent) under its own delegated key, or inspect, review, compare, promote, and manage recorded runs (`list`, `show`, `diff`, `policy`, `close`, `watch`, `review`, `checkpoint`, `rollback`, `compare`, `promote`). |
| `ord proof` | Create, warrant, verify, protect, or inspect portable proof bundles (`create`, `warrant`, `verify`, `protect`, `show`). |
| `ord bundle` | Export, offline-verify, inspect packaged refs (`list-refs`), and atomically import self-contained signed history bundles (`.ordb`, including branches, lightweight/annotated/signed tags, `--prefix`, and `--no-tags`; see [bundle wire format](../format-spec/bundle.md)) across air-gapped repositories (`create`, `verify`, `list-refs`, `import`). |
| `ord verify` | Verify the entire repository history and Git bridge records offline. |
| `ord provenance` | Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline). |
| `ord who` | Show this computer's device key, who changed a path, or declared `CODEOWNERS` offline (`--owners <PATH>`). |
| `ord key` | Export, list, label, rotate, revoke, back up, restore, and manage local trust and team manifests for signer keys (`export`, `export-manifest`, `import`, `list`, `label`, `trust`, `untrust`, `rotate`, `revoke`, `backup`, `restore`). |

### Inspection and Git colocation

| Command | Description |
| --- | --- |
| `ord context` | Emit a read-only, budget-capped repository orientation packet covering status, diffstat, branches, recent log, agent guardrails, and workspaces (`--max-bytes`, `--log-limit`, `--section`, `--profile`, `--path`, `--json`). |
| `ord show` | Inspect one revision's metadata, optional file stats, and unified patch (defaults to `@`). |
| `ord range-diff` | Compare two revision ranges or a revision against its predecessor using `Change_ID`s. |
| `ord log` | List revisions or signed operations. |
| `ord evolog` | Trace how a change evolved across rewrites (`save`, `restore`, `rebase`). |
| `ord op` | Inspect and filter signed operations (`--op-type`, `--author`, `--since`, `--until`, `--reverse`), export operation timelines (`--format <text\|dot\|mermaid\|html>`), compare repository views between operations, restore prior views interactively or by ID, and compact old operation-log prefixes into checkpoints (`log`, `show`, `diff`, `restore`, `abandon`). |
| `ord file` | Inspect files at any revision, diagnose ignore rules, or explicitly track and untrack paths in `@` (`annotate`, `show`, `list`, `search`, `untrack`, `track`, `check-ignore`). |
| `ord blame` | Attribute each line of a file to its originating revision and signer with built-in syntax highlighting (`--syntax`), whitespace/ignore-rev filtering (`-w`, `--ignore-rev`, `--ignore-revs-file`), and rename tracking (`-M`/`--find-renames`, `--no-follow`) (alias for `ord file annotate`). |
| `ord archive` | Export a reproducible `.tar`, `.tar.gz`, or `.zip` source archive from any revision without `.ord/`, `.git/`, or ignored files (`--rev`, `--format`, `--prefix`, `-o`/`--output`, `[PATH...]`, `--json`). |
| `ord bisect` | Binary-search revision history with local-only state and offline signer/run attribution (`start`, `good`, `bad`, `skip`, `run`, `status`, `reset`). |
| `ord git` | Set up, sync, or bridge a colocated Git repository (`colocate`, `sync`, `clone`, `fetch`, `pull`, `push`, `remote`, `lfs`, `submodule`, `sparse`, `mapping`, `setup-signing`, and drift handling), including LFS/submodule parity subcommands, batched sparse promisor hydration, and opt-in auto-sync preferences. |
| `ord pr` | Check readiness offline, or list, view, inspect/reply/resolve review comments and threads, create (single or stacked with optional verified `.ocp` proof receipts), sync stacks (retargeting bases and refreshing stack links and proof receipts), manage daily lifecycle, inspect stack status and CI checks (with watch/stack/failed-log modes), review (including inline comments), or merge single or stacked pull/merge requests via native synchronous HTTPS transport (authenticating via forge environment tokens or `git credential fill`, with automatic fallback to external CLIs when native credentials are absent) across GitHub (`github`, fallback `gh`, full capabilities), GitLab (`gitlab`, fallback `glab`, full capabilities), Azure DevOps (`azure-devops`, fallback `az`, full capabilities except merge queue), Gitea / Forgejo (`gitea` / `forgejo`, fallback `tea`, full capabilities except merge queue), Bitbucket Cloud (`bitbucket`, REST 2.0, full capabilities except merge queue), and Bitbucket Data Center (`bitbucket-dc`, REST 1.0, full capabilities except merge queue) (`check`, `list`, `view`, `comments`, `reply`, `resolve-thread`, `create`, `sync`, `checkout`, `checks`, `edit`, `close`, `reopen`, `ready`, `diff`, `status`, `review`, `merge`). |
| `ord rehearse` | Rehearse candidate branches and pull requests in memory without modifying the working copy or refs (`inventory`, `pairs`, `plan`, `package`). |

### Hidden and compatibility commands (`ord help --all`)

- `ord hosted` — hidden from default `ord --help` unless built with `--features hosted-client`; always accessible via `ord hosted --help` and `ord help --all`. Manages local enrollment pins, signed policies, sync gates, and optional self-hosted appliance sync over TLS 1.3 (`preview`, `enroll`, `unenroll`, `logout`, `status`, `trust-publisher`, `policy-import`, `disable-sync`, `enable-sync`, and with `--features hosted-client`: `login`, `policy-pull`, `proof-push`, `sync-status`).
- `ord sparse` — deprecated hidden compatibility shim forwarding to `ord git sparse <init|set|add|list|disable>`.
- `ord rehearse pr` — deprecated hidden compatibility shim forwarding to `ord pr view`.
