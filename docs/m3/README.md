# Git colocation user guide

Git colocation lets one project have both an `ord` repository and a real Git repository at the same root:

```text
project/
  .git/
  .ord/
  <your files>
```

`ord` remains the signed history. Git remains the repository your IDE, hooks, CI checkout and local `git` commands already understand. The bridge synchronizes the two when you run `ord`; there is no daemon, watcher or server.

## Start colocation

In a project that already has Git, run:

```console
ord init
```

or explicitly pass `--git` (the default; mutually exclusive with `--no-git`):

```console
ord init --git
```

This creates `.ord`, uses the existing `.git`, imports the commits at `HEAD` and the local branch tips, and snapshots the working files. Only those tip commits are imported at first; their older parents stay in Git as boundary commits. Later Git work is imported as it becomes reachable.

In a folder with no `.git`, the same command creates one with Git's `git init` when Git is usable.

To keep Git out of a new repository, run:

```console
ord init --no-git
```

### `ord clone [-b | --branch <branch>] [--depth <n>] [--filter <spec>] [--sparse] [--single-branch] [--recursive] [--json] <url> [<directory>]`

Clones a Git repository and initializes Ordinality colocation in one step (equivalent to `ord git clone`):

```console
ord clone https://example.com/org/repo.git
ord clone --branch main --depth 1 --recursive <url> <directory>
ord clone --filter blob:none --sparse --single-branch <url> <directory>
ord clone --json <url> <directory>
```

Pass `--filter <spec>` for a partial clone omitting objects matching a Git filter spec (for example `blob:none` or `tree:0`), `--sparse` to initialize a sparse checkout with only root-level files populated initially, `--single-branch` to clone only the history leading to the tip of a single branch, `--recursive` to initialize and clone submodules, or `--json` to emit the `ordinality.cli.v1` JSON envelope (`pqvcs/clone/v1`). If colocated initialization fails after `git clone`, `ord clone` removes the newly created directory before returning the error.

### `ord fetch [--prune] [--all | <remote>] [--json] [<refspec>...]`

Fetches from a Git remote (or all configured remotes with `--all`, mutually exclusive with `<remote>`) and immediately imports and synchronizes remote-tracking refs into Ordinality (equivalent to `ord git fetch`; exclusive write lock):

```console
ord fetch
ord fetch --prune origin
ord fetch --all
ord fetch --json
```

Pass `--prune` to remove remote-tracking references that no longer exist on the remote, `--all` to fetch from all configured remotes, or `--json` to emit the `ordinality.cli.v1` JSON envelope (`pqvcs/git-fetch/v1`).

### `ord pull [--rebase | --merge | --ff-only] [--stack] [--prune] [--force] [-n | --dry-run] [--json] [<remote>] [<branch>]`

Fetches from a Git remote and integrates upstream changes into the current branch (equivalent to `ord git pull`; exclusive write lock):

```console
ord pull
ord pull --rebase origin main
ord pull --merge origin main
ord pull --stack --prune
ord pull --dry-run --json
```

By default `ord pull` uses fast-forward-only integration (`--ff-only`) and suggests `ord pull --rebase` or `ord pull --merge` if the local branch has diverged. Pass `--rebase` to replay local changes on top of the fetched tip, `--merge` to create a native Ordinality merge revision, `--stack` to fetch trunk and restack all local branches in the current stack onto trunk (conflicts with `--merge` and `--ff-only`), `--prune` to prune stale remote-tracking refs and remove local branches whose upstream is gone and merged into trunk, `--force` to allow pulling during an active Git operation or with unsaved working-copy edits, `-n` / `--dry-run` to preview without modifying history, or `--json` to emit the `ordinality.cli.v1` JSON envelope (`pqvcs/pull/v1`).

### `ord push [--stack [--include-trunk] | --tags | -d | --delete <ref>...] [-f | --force] [-u | --set-upstream] [-n | --dry-run] [--no-verify] [--json] [<remote>] [<refspec>...]`

Exports local changes, pushes to a Git remote (defaulting to the branch's configured remote or `origin`), and synchronizes updated remote-tracking refs into Ordinality (equivalent to `ord git push`; exclusive write lock):

```console
ord push
ord push -u origin main
ord push --stack --dry-run
ord push --tags
ord push -d feature/old
ord push --json
```

Pass `--stack` to push all local branches in the current stack using `--force-with-lease` (mutually exclusive with `<refspec>...`, `--tags`, and `-d` / `--delete`; `--include-trunk` requires `--stack`), `--tags` to push all local tags (`refs/tags/*`) to the remote (mutually exclusive with `--stack` and `-d` / `--delete`), `-d` / `--delete <ref>` to delete the specified ref(s) on the remote (mutually exclusive with `--stack`, `--tags`, `-u` / `--set-upstream`, and `<refspec>...`), `-f` / `--force` to force-update safely with `--force-with-lease`, `-u` / `--set-upstream` to set upstream tracking, `-n` / `--dry-run` to preview without pushing, `--no-verify` to skip repository `pre-push` hooks (allowed for human device signers only; refused in `ord agent` runs), or `--json` to emit the `ordinality.cli.v1` JSON envelope (`pqvcs/git-push/v1`).

### `ord git <colocate | sync | clone | fetch | pull | push | remote | lfs | submodule | sparse | mapping | setup-signing>`

The `ord git` subcommands manage and inspect the colocated Git bridge. Global `--json` emits the `ordinality.cli.v1` JSON envelope on `colocate`, `sync`, `clone`, `fetch`, `pull`, `push`, `remote`, `sparse`, `mapping`, and `setup-signing` (`lfs` and `submodule` are pass-through Git commands and do not support `--json`):

- `ord git colocate [--json]`: adds Git colocation to an existing `ord` repository at its root (exclusive write lock; requires Git 2.34+):

  ```console
  ord git colocate
  ```

- `ord git sync [--allow-unavailable] [--json]`: imports Git-side work and exports saved `ord` revisions once without doing other work (exclusive write lock). Pass `--allow-unavailable` to exit `0` with a degraded status message when Git is unavailable or refuses repository ownership:

  ```console
  ord git sync
  ord git sync --allow-unavailable
  ```

- `ord git clone [-b | --branch <branch>] [--depth <n>] [--filter <spec>] [--sparse] [--single-branch] [--recursive] [--json] <url> [<directory>]`: clones a Git repository and initializes Ordinality colocation in one step (equivalent to `ord clone`).

- `ord git fetch [--prune] [--all | <remote>] [--json] [<refspec>...]`: fetches from a Git remote (or all configured remotes with `--all`, mutually exclusive with `<remote>`) and immediately imports and synchronizes remote-tracking refs into Ordinality (equivalent to `ord fetch`; exclusive write lock). Pass `--prune` to remove remote-tracking references that no longer exist on the remote:

  ```console
  ord git fetch
  ord git fetch --prune origin
  ord git fetch --all
  ```

- `ord git pull [--rebase | --merge | --ff-only] [--stack] [--prune] [--force] [-n | --dry-run] [--json] [<remote>] [<branch>]`: fetches from a Git remote and integrates upstream changes into the current branch (equivalent to `ord pull`; exclusive write lock).

- `ord git push [--stack [--include-trunk] | --tags | -d | --delete <ref>...] [-f | --force] [-u | --set-upstream] [-n | --dry-run] [--no-verify] [--json] [<remote>] [<refspec>...]`: exports local changes, pushes to a Git remote (defaulting to the branch's configured remote or `origin`), and synchronizes updated remote-tracking refs into Ordinality (equivalent to `ord push`; exclusive write lock). Pass `--stack` to push all local branches in the current stack using `--force-with-lease` (mutually exclusive with `<refspec>...`, `--tags`, and `-d` / `--delete`; `--include-trunk` requires `--stack`), `--tags` to push all local tags (`refs/tags/*`) to the remote (mutually exclusive with `--stack` and `-d` / `--delete`), `-d` / `--delete <ref>` to delete the specified ref(s) on the remote (mutually exclusive with `--stack`, `--tags`, `-u` / `--set-upstream`, and `<refspec>...`), `-f` / `--force` to force-update safely with `--force-with-lease`, `-u` / `--set-upstream` to set upstream tracking, `-n` / `--dry-run` to preview without pushing, or `--no-verify` to skip repository `pre-push` hooks (allowed for human device signers only; refused in `ord agent` runs):

  ```console
  ord git push
  ord git push -u origin main
  ord git push --stack --dry-run
  ord git push --tags
  ord git push -d feature/old
  ```

- `ord git remote [list | add [-f] <name> <url> | remove <name> | rename <old> <new> | set-url [--push] <name> <url> | show [-n] <name>] [--json]`: manages Git remotes in a colocated repository and automatically synchronizes remote-tracking refs into Ordinality after mutating operations. Bare `ord git remote` defaults to `list` (pass global `-v`/`--verbose` to display fetch/push URLs). Read-only subcommands (`list` and `show`) take a shared read lock; mutating subcommands (`add`, `remove`, `rename`, `set-url`) enforce remote-action approval during `ord agent` runs and sync Ordinality after updating Git:

  ```console
  ord git remote -v
  ord git remote add upstream https://example.com/org/repo.git
  ord git remote set-url origin https://example.com/org/fork.git
  ord git remote show -n origin
  ```

- `ord git lfs <pull | fetch | push | checkout | status> [<args>...]`: delegates Git LFS operations to `git lfs` and keeps Ordinality synchronized after working-tree updates.
- `ord git submodule <init | update | sync | status | add> [<args>...]`: delegates Git submodule operations to `git submodule` and keeps Ordinality synchronized afterward.
- `ord git sparse <init [--cone | --no-cone] | set [--no-cone] <path>... | add <path>... | list | disable> [--json]`: manages Git sparse-checkout patterns in a colocated repository while preserving Ordinality's skip-worktree index tracking (`list` takes a shared read lock; see [Sparse checkouts](#sparse-checkouts)).

- `ord git mapping [--json]`: lists every Git commit recorded in the replayed bridge mapping with its corresponding `ord` revision, sorted as `<Git_ID> <Revision>` lines (including commits from older and undone exports and imports). It opens the repository under a shared read lock, takes no snapshot, and never reads `.git`. Pass `--json` to emit the `ordinality.cli.v1` JSON envelope with `data.entries` (`[{"git":"<hex>","revision":"<revision>"}]`):

  ```console
  ord git mapping
  ord git mapping --json
  ```

- `ord git setup-signing [--global] [-n | --dry-run] [--ssh-key <PATH>] [--allowed-signers <PATH>] [--principal <IDENTITY>] [--program <PATH>] [--format <ssh|dual>] [--json]`: configures Git SSH commit/tag signing (`gpg.format=ssh` and `gpg.ssh.program` pointing at `pqvcs-sign`) along with an OpenSSH Ed25519 signing key and `allowed_signers` entry. Pass `--global` to write to `~/.gitconfig` instead of the current repository, `-n` / `--dry-run` to preview planned paths and `git config` values without writing changes, or `--format dual` to emit companion `.pqsig` files alongside OpenSSH `SSHSIG` signatures:

  ```console
  ord git setup-signing --dry-run
  ord git setup-signing --format dual
  ```

Colocation writes the `/.ord/` line in `.git/info/exclude`, writes `.ord/git/config`, and creates an empty bare repository at `.ord/.git`. That marker protects `.ord` from a normal `git clean -fdx`. Except for that exclude line and the files Git itself writes during `git init`, the bridge does not change Git configuration or hooks. The bridge's own plumbing does not run hooks; a user's `git commit` still runs its normal Git hooks.

For ordinary `ord` commands, if Git is missing or older than 2.34, the bridge turns off for that command and the command continues without Git. `ord git colocate` requires a usable Git; install Git 2.34 or newer, or set `ORD_GIT` to the full path of a suitable `git`, then retry.

Colocation refuses a `.git` file, a bare repository, or a repository with `core.worktree` set; it names the reason and does not change `.git`. Use the main non-bare working repository instead. For a linked worktree, use its main repository for `ord`.

If Git refuses the repository because of ownership, run `git status` and follow Git's `safe.directory` instructions for that exact path, then run `ord git sync` again.

### `ord pr <check | list | view | comments | create | sync | checkout | checks | edit | close | reopen | ready | diff | status | review | reply | resolve-thread | merge>`

The `ord pr` subcommands run local read-only readiness checks (`check`) and manage pull/merge requests across GitHub (`gh` / `ORD_GH`), GitLab (`glab` / `ORD_GLAB`), Gitea and Forgejo (`tea` / `ORD_TEA`), Azure DevOps (`az` / `ORD_AZ`), and Bitbucket Cloud / Bitbucket Data Center (`bitbucket` / `bitbucket-dc` via native HTTPS) from a colocated repository, delegating external CLI transport when used and native HTTPS otherwise. Ordinality automatically detects the forge and repository from your Git remote URL (or accepts `--forge <github|gitlab|gitea|forgejo|azure-devops|bitbucket|bitbucket-dc>`, `--remote <REMOTE>`, and `--repo <REPO>` for self-hosted or multi-forge instances) and always releases `.ord` repository locks before making network calls or invoking external forge CLIs.

- `ord pr check [--head <BRANCH> | --stack] [--base <BRANCH>] [--against <REV>]... [--compare <OLD_REVSET> | --predecessors] [--require-proof] [--proof <PATH>] [--overlay-cap-mib <MIB>] [--remote <REMOTE>] [--require-trusted] [--fail-on-revoked] [--local-trust-only] [--require-owners] [--json]`: runs a strictly local, read-only readiness preflight under a shared read lock with zero network calls and zero repository mutations. Orchestrates offline repository verification, signed human/agent provenance (with an advisory note for unverified Git metadata), signer trust and revocation policy checks (`--require-trusted` to block on untrusted or revoked signers/delegators, `--fail-on-revoked` to block on revoked signers/delegators, and `--local-trust-only` to evaluate only the repository-local trust store), offline `CODEOWNERS` coverage checks (`--require-owners` to fail readiness with `blocked` when any changed path in `base..head` lacks declared `CODEOWNERS`), in-memory merge rehearsal against the base branch and optional `--against <REV>` sibling candidates, optional `Change_ID`-aware range-diff (`--compare` / `--predecessors`), and offline `.ocp` proof verification (`--proof` / `--require-proof`). Exits `0` (`ready`), `1` (`blocked`), or `2` (`incomplete`).
- `ord pr list [--state <open|closed|merged|all>] [--limit <N>] [--json]`: lists pull or merge requests on the detected forge.
- `ord pr view <NUMBER> [--no-diff] [--comments [--unresolved]] [--json]`: displays metadata and diff for a pull or merge request, optionally including review decisions, top-level comments, and inline review threads (`--comments`, with `--unresolved` filtering).
- `ord pr comments <NUMBER> [--unresolved] [--json]`: inspects the normalized review decision, top-level reviews/comments, and inline file/line review threads (with optional `--unresolved` filtering) for a pull or merge request.
- `ord pr create [--base <BRANCH>] [--head <BRANCH>] [--title <TITLE>] [--body <TEXT>] [--draft] [--push] [--stack] [-r | --reviewer <USER>]... [--auto-reviewers] [-a | --assignee <USER>]... [-l | --label <LABEL>]... [-m | --milestone <MILESTONE>] [--web] [--fill] [--check] [--attach-proof] [--proof <PATH>] [--attach-provenance] [--local-trust-only] [--dry-run] [--json]`: creates a pull or merge request for the current branch, or creates and retargets a full bottom-to-top stack of requests with `--stack` (maintaining stack navigation links and refreshing `.ocp` proof receipts on re-run). When `--push` is passed, stale Ordinality commits are exported to Git before pushing. Specify reviewers, assignees, labels, and milestones with `-r` / `--reviewer <USER>` (repeatable), `--auto-reviewers` (to resolve per-branch reviewers offline from repository `CODEOWNERS`), `-a` / `--assignee <USER>` (repeatable), `-l` / `--label <LABEL>` (repeatable), and `-m` / `--milestone <MILESTONE>`. Pass `--fill` to populate title and body from commit history, `--web` to open the creation flow in a browser, `--attach-provenance` (with optional `--local-trust-only`) to embed an offline-verified Markdown provenance summary, and `--check` to run the read-only readiness preflight first and abort before pushing or invoking the external forge CLI (`gh`, `glab`, `tea`, or `az`) if readiness is `blocked` or `incomplete`. Pass `--attach-proof` (or `--proof <PATH>`) to verify a local `.ocp` change proof bundle offline and embed its verified receipt in the request body; pass `--dry-run` to inspect planned forge commands without invoking the external forge CLI.
- `ord pr sync [--base <BRANCH>] [--no-push] [--dry-run] [--json]`: fetches remote trunk, queries forge states for local stack branches, prunes merged local branches, rebases surviving stack branches in topological order, exports and pushes updated refs, and retargets open PR/MR base branches while refreshing surviving stack navigation links (removing stale stack blocks when a single PR/MR remains) and existing verified `.ocp` proof receipts in a single edit call per surviving request.
- `ord pr checkout <NUMBER> [--workspace <PATH> | --isolated] [--force] [--dry-run] [--json]`: checks out a pull or merge request branch locally. Pass `--workspace <PATH>` to check out into a secondary linked Git worktree at `<PATH>`, or `--isolated` to check out into a managed workspace under `.ord/pr-workspaces/<name>` (`--workspace` and `--isolated` are mutually exclusive). For in-place checkouts, pass `--force` to override the clean working-copy guard when unsaved edits are present.
- `ord pr checks [<NUMBER> | --stack [--base <BRANCH>]] [--watch [--interval <SECONDS>] [--timeout <SECONDS>]] [--failed-logs [--max-log-bytes <BYTES>]] [--json]`: displays CI check or pipeline statuses for a single pull/merge request or across every branch in the local stack in bottom-to-top order (`--stack`), optionally polling until checks settle or `--timeout` expires (`--watch`, exiting `1` on failure or `124` on timeout) and fetching bounded failure logs (`--failed-logs`).
- `ord pr edit <NUMBER> [--title <TITLE>] [--body <TEXT>] [--base <BRANCH>] [--add-label <LABEL>] [--remove-label <LABEL>] [--dry-run] [--json]`: edits metadata, base branch, or labels on a pull or merge request.
- `ord pr close <NUMBER> [--comment <TEXT>] [--delete-branch] [--dry-run] [--json]`: closes an open pull or merge request.
- `ord pr reopen <NUMBER> [--comment <TEXT>] [--dry-run] [--json]`: reopens a closed pull or merge request.
- `ord pr ready <NUMBER> [--undo] [--dry-run] [--json]`: marks a draft pull or merge request ready for review (or converts back to draft with `--undo`).
- `ord pr diff <NUMBER> [--json]`: prints the unified diff for a pull or merge request.
- `ord pr status [--stack [--base <BRANCH>]] [--json]`: shows pull or merge request status for the current branch and authenticated user, or renders the bottom-to-top local stack topology joined with linked PR/MR state, CI check buckets, and review decisions under `--stack`.
- `ord pr review <NUMBER> <--approve | --request-changes | --comment> [--body <TEXT>] [--path <FILE> --line <N>] [--dry-run] [--json]`: submits a review (or inline file/line review comment) on a pull or merge request.
- `ord pr reply <NUMBER> --thread <ID> --body <TEXT> [--dry-run] [--json]`: posts a reply to an existing inline review thread (identified via `ord pr comments`).
- `ord pr resolve-thread <NUMBER> --thread <ID> [--undo] [--dry-run] [--json]`: marks an inline review thread resolved (or unresolved with `--undo`).
- `ord pr merge [<NUMBER> | --stack [--upto <BRANCH|NUMBER>] [--base <BRANCH>] [--skip-checks] [--skip-reviews]] [--merge | --squash | --rebase] [--delete-branch] [--auto] [--dry-run] [--json]`: merges a single pull or merge request, or preflight-checks and lands a ready stack bottom-to-top under `--stack` (retargeting each immediate child to trunk when supported, refreshing surviving stack links, and failing closed before any merge if any target is draft, closed, unapproved, has failing/pending CI checks, or cannot verify checks/reviews on the target forge unless `--skip-checks` / `--skip-reviews` is passed).

```console
ord pr check --json
ord pr check --stack --require-proof
ord pr list
ord pr create --check --push --draft
ord pr create --stack --attach-proof --dry-run
ord pr review 42 --approve
ord pr merge 42 --squash --delete-branch
```

## What Export does

Every writing `ord` command imports Git-side work first, snapshots the working copy, does its own work, and exports saved history back to Git. For example:

```console
printf "notes\n" > notes.txt
ord save -m "add notes"
git log -1
git status --short
```

After `ord save`, Export writes an ordinary Git commit for the saved revision, moves the current branch or `main`, points `HEAD` at the right place, and resets Git's index when `HEAD` moved. `git log` shows the saved change. Unsaved working-copy edits are not committed; they remain working-tree changes for Git.

Before the index is reset, staged content that is neither the old `HEAD` nor the working copy is stored in a rescue revision. The output shows `rescued <n> files into <Change_ID prefix>`; use `ord restore --from <Change_ID prefix> <path>` to get a rescued path back. An empty initial index on an unborn branch is Git's starting state, not staged content, and does not create a rescue.

The exported commit has Git's configured author and committer when they exist. Otherwise it uses a `ord` identity derived from the signing key. It records the change time in UTC and carries the change ID in a `ord-change` header. The commit message is the change description.

`ord` synchronizes local branch refs (`refs/heads/*`), tags (`refs/tags/*`, including lightweight, annotated, and signed tags managed with `ord tag`), remote-tracking refs (`refs/remotes/*`), its parked refs (`refs/ord/parked/*`), and `HEAD`. It does not manage Git notes, the stash, or other custom refs. Ordinary `ord` commands remain offline; `ord` contacts a Git remote or forge only when you explicitly run remote-facing subcommands such as `ord clone`, `ord pull`, `ord git clone`, `ord git fetch`, `ord git pull`, `ord git push`, `ord git lfs <pull|fetch|push>`, `ord git submodule <update|add>`, or `ord pr` (and you can still run `git fetch`, `git push`, or `git pull` directly and sync afterward).

If a Git command used by Export fails, `ord` reports the Git command, exit status and error output. The sync point is not advanced, so the next command retries. Wait for any other Git process to finish, then run:

```console
ord git sync
```

If the failure happened after the `ord` operation was recorded, do not undo just to retry; the recorded work is still in history. Run `ord git sync`.

## What Import does

Git-side work is picked up by the next `ord` command. For example:

```console
printf "more\n" >> notes.txt
git add notes.txt
git commit -m "edit notes"
ord status
```

The `ord status` command first imports the Git commit as a git-observed revision in a signed git import operation. The exact commit bytes are kept. Git author and committer names are shown as unverified claims; the signature that matters for `ord` history is the signature on the import operation. A Git commit made directly from the current working-copy change reuses that change's ID, so it means what `ord save` means.

This also applies to local branch changes made by commands such as `git commit`, `git merge`, `git rebase`, `git reset` and `git checkout`. When Git moves `HEAD` to another commit and `ord` did not move it, the working-copy change is re-parented to that commit. Files are not rewritten during that step; the following snapshot records what is actually on disk.

A commit made inside a `ord agent` run is imported under that run's agent key, so `ord undo --run` can cover it.

After an import, normal commands still apply:

```console
ord log
ord verify
```

`ord verify` checks the signed repository and bridge records without reading `.git`. If verification fails, keep the `.ord` directory intact, run `ord verify --repair --dry-run` to check whether a verified operation-log prefix can be salvaged (and `ord verify --repair --yes` to back up `.ord`, truncate `.ord/oplog` to the verified prefix, re-sync the working copy, and re-verify), or run `ord bugreport` to generate a sanitized diagnostic bundle. See [SUPPORT.md](https://github.com/Ordinality-Labs/ordinality/blob/main/SUPPORT.md) for recovery guidance and support channels.

## Drift and parked commits

Drift means Git and `ord` both changed the same branch since the last sync. The rule is:

- if only Git moved the ref, Git wins, even backwards;
- if only `ord` moved it, `ord` wins;
- if both moved it, `ord` wins and the Git-side commit is parked.

A parked commit is kept on a `ord` branch named like `parked:main:1` and a Git ref named like `refs/ord/parked/main/1`. Nothing is deleted. When this happens, the command prints the parked branch, the Git ref, the commit's first message line, and the recovery commands.

Use the printed revision with `ord restore` when you want its files in the working copy:

```console
ord restore --from <revision>
```

Or use Git to cherry-pick the parked commit onto the current Git branch:

```console
git cherry-pick refs/ord/parked/<branch>/<n>
```

Then run:

```console
ord git sync
```

If the cherry-pick conflicts, finish it with `git cherry-pick --continue` or abandon it with `git cherry-pick --abort`, then run `ord git sync`.

If a ref update fails because another Git process changed the ref at the same time, `ord` retries the import and transaction up to three times. If Git is still busy, no ref or sync point is changed. Wait for the other Git command to finish and run `ord git sync`.

## Line endings

`ord` always signs and stores the bytes exactly as they are on disk. Conversion happens only at the Git boundary:

- Export writes the blob bytes that `git add` would store.
- Import records the file bytes that `git checkout` would write.

This lets `core.autocrlf=true`, `.gitattributes`, `core.eol` and Git's other text settings work for Git without changing what `ord` signed. Paths using a Git filter, `ident` or `working-tree-encoding` are converted by Git itself.

A file whose only `ord` change disappears after Git's clean conversion is shown by `ord status` as:

```text
line endings only (Git sees no change)
```

If `git status` and `ord status` disagree, compare both outputs before editing. Check the path's `.gitattributes` and Git's `core.autocrlf` setting. To accept the bytes on disk, run `ord save -m <message>`. To return paths to the parent revision, run `ord restore <path>`.

## Submodules

Use Git's own submodule commands, for example:

```console
git submodule add <repository> <path>
git submodule update --init
ord git sync
```

Import records the submodule commit as a submodule entry pointing at a Git link object. Snapshot keeps that entry even when the submodule directory is empty or uninitialized. Checkout never writes, replaces or removes files inside the submodule path; Git owns that directory.

If a submodule is not initialized, initialize or update it with `git submodule update --init <path>`. If `ord status` shows an unexpected submodule state, run `git submodule status` first, repair it with Git, then run `ord git sync`.

## Sparse checkouts

Use `ord git sparse` to manage Git sparse-checkout patterns while keeping Ordinality's skip-worktree tracking synchronized, for example:

```console
ord git sparse init --cone
ord git sparse set <directory>
```

Paths Git marks skip-worktree stay unchanged in `ord` snapshots. They are not recorded as deleted merely because Git did not materialize them. `ord status` lists them as outside Git's sparse checkout.

To adjust or expand the materialized directories, update the sparse-checkout set with `ord git sparse`:

```console
ord git sparse set <directory>
ord git sparse add <other-directory>
```

To materialize the full working tree again, run `ord git sparse disable`. If a file you need is absent, do not recreate it by hand unless you intend to change it. First check whether it is excluded by sparse checkout with `ord git sparse list`.

## Git operations in progress

A merge, cherry-pick, revert, rebase, `git am` or bisect is "in progress" while Git has not finished it. During one, `ord` can still export other objects and branch refs other than the branch `HEAD` is attached to; it leaves that branch, `HEAD` and the Git index alone. `ord status` names the operation.

`ord restore`, `ord undo` and `ord undo --run` refuse to run without `--force`, because rewriting the index or files could destroy Git's operation state. Prefer finishing or aborting the Git operation first:

```console
git merge --continue
```

or:

```console
git merge --abort
```

For a rebase, use:

```console
git rebase --continue
```

or:

```console
git rebase --abort
```

Then run:

```console
ord git sync
```

Use `--force` only when you deliberately want `ord` to proceed while that Git operation exists.

## What Git can write into .ord

`git checkout` can write a `.ord/` path if a hostile or malformed Git commit contains one. `ord` cannot prevent Git from writing working-tree bytes there, but it never records `.ord` paths from Git into a normal tree. They are kept only as foreign entries attached to the commit record, and the import prints a warning naming the commit and path.

Do not check out untrusted commits in a colocated repository. If you see this warning, run:

```console
ord verify
```

`verify` does not depend on `.git`; it checks the signed repository and bridge records. If it fails, keep `.ord` intact and run `ord verify --repair --dry-run` to check whether a verified prefix can be salvaged (or `ord verify --repair --yes` to back up `.ord` and salvage the prefix), restore `.ord` from a known-good copy if reachable objects are damaged, or collect sanitized diagnostics with `ord bugreport` (see [SUPPORT.md](https://github.com/Ordinality-Labs/ordinality/blob/main/SUPPORT.md)). If it passes and the warning came only from an imported foreign entry, remove the untrusted working-tree state with Git or move to a clean checkout, then run `ord git sync`.

### `ord bugreport [--output <PATH>] [--json]`

Collects a read-only, redacted diagnostic summary to attach to an issue report: CLI version, platform, non-secret `.ord/config` fields, recent operation metadata, read-only `ord verify` status, and (when local hosted state exists) a strictly local, redacted `## Hosted State (Redacted, Local-Only)` Markdown section and matching `repository.hosted` JSON diagnostic fields (`pin_present`, `pin_valid`, `transport_present`, `transport_valid`, `credentials_present`, `credentials_valid`, `credentials_permissions_ok`, `identity`, `expires_at_ms`, `expired`). It works inside or outside a repository, writes Markdown to stdout by default (or to `<PATH>` with `--output`, or `ordinality.cli.v1` JSON with `--json`), never reads private keys, `Secret_Key_Text`, or working-copy file contents, and redacts home directories, repository absolute paths, tokens, and key material.

## Documented differences

Experiment 2 marks these rows as documented differences. The headings are the anchors named by `scripts/experiment-2/commands.tsv`.

### git clean and the .ord repository

The Marker_Repo is the empty bare repository at `.ord/.git`. Together with the `/.ord/` line in `.git/info/exclude`, it makes ordinary cleans leave the `ord` repository in place:

```console
git clean -fdx
git clean -fdX
```

Those commands remove untracked and ignored working files as Git normally does, but `.ord` remains. The Experiment 2 scenario checks that behavior.

Double force is different:

```console
git clean -ffdx
```

Git treats `.ord` as a nested repository and removes it, including the signed history. Do not run that command in a colocated working copy unless you intend to delete the `ord` repository. If you did run it, stop writing in that checkout and restore `.ord` from a backup or another copy; Git cannot recreate it.

If `git clean -fdx` ever removes or damages `.ord`, do not run more write commands. Keep the remaining files, restore `.ord` from backup, then run `ord verify` before using the copy again.

### git status and git add

`git status` and `git add` do not see `.ord` because colocation adds this line to `.git/info/exclude`:

```text
/.ord/
```

Therefore `git add .` does not stage the signed repository, and `git status --short --untracked-files=all` does not list it. This differs from a plain Git repository only because the colocated repository contains the extra `.ord` directory.

The same line makes `.ord` an ignored directory, so `git status --ignored` lists it as `!! .ord/`. JetBrains IDEs run that form and show `.ord` among ignored files. Experiment 2's IDE replay accepts this one entry as the documented difference and nothing else.

If `.ord` appears in `git status`, inspect `.git/info/exclude` and make sure the `/.ord/` line appears exactly once. Then run:

```console
git status --short --untracked-files=all
ord git sync
```

Do not commit `.ord` into Git.

### git gc after ord undo

`ord` never deletes Git objects and never runs `git gc`, `git prune` or `git repack`. You can still run those Git commands yourself. After `ord undo`, an undone exported commit can be unreferenced in Git, so this can prune it:

```console
git gc --prune=now
```

The signed `ord` history still has the revision and the commit record. The next export writes any missing object again instead of treating it as lost. Run:

```console
ord git sync
git fsck --strict
```

If `ord git sync` reports that a needed object is missing and leaves a ref unchanged, do not run more cleanup commands. Run `ord verify` to check the signed repository, keep the checkout intact, and repair or replace `.git` from a known-good copy before continuing.

### git worktree add

A linked worktree made with Git is a plain Git worktree, not another colocated `ord` working copy:

```console
git worktree add <path> HEAD
```

The new worktree has a `.git` file rather than a `.git` directory, has no `.ord`, and is not bridged. `ord` colocation refuses that layout. Use the main repository working copy for `ord` commands.

If you no longer need the linked worktree, remove it with Git:

```console
git worktree remove <path>
```

Then run this in the main working copy:

```console
ord git sync
```

## Checking the result

For normal daily use, these three commands show both sides and check the signed records:

```console
git status --short
ord status
ord verify
```

`git fsck --strict` can check Git's object database when you need it:

```console
git fsck --strict
```

A clean result does not mean Git authors or committers were verified. They remain unverified claims inside imported commit bytes; `ord verify` verifies the signed operations and the commit-to-revision mapping.
