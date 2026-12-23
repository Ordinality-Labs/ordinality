# Revision integration and conflict resolution guide

Ordinality supports conflict-preserving revision integration (`ord rebase`, `ord merge`, `ord duplicate`, `ord revert`) and structured working-copy conflict inspection and resolution (`ord resolve`).

> **Early developer preview.** Ordinality is a local-first early developer preview with no server, no background daemon, and no multi-user landing service. File formats are drafts and not frozen, no FIPS or CNSA 2.0 compliance claim is offered, and Git author/committer identities remain unverified claims.

## How conflict-preserving integration works

Unlike workflows that halt mid-rebase or mid-merge in an unrecorded state, `ord rebase`, `ord merge`, `ord duplicate`, and `ord revert` record a signed operation in the append-only operation log even when paths conflict. Any conflicting path is recorded as a first-class conflict entry in the resulting tree and materialized with 3-way conflict markers for text files (or the current side for binary files).

Every integration command can be undone cleanly with `ord undo`.

### Locking and Git colocation behavior

- `ord rebase`, `ord merge`, `ord duplicate`, `ord revert`, and mutating `ord resolve` modes (`--take`, `--mark-resolved`, `--tool`) acquire an exclusive write lock (`LockMode::Write`), recover any interrupted checkout, close dead agent runs, and snapshot the working copy before performing their work.
- `ord revert --dry-run`, `ord resolve --list`, and `ord resolve --extract` acquire a shared read lock (`LockMode::Read`), do not snapshot the working copy, and record no operations.
- In a colocated Git repository, `ord rebase`, `ord merge`, `ord duplicate`, `ord revert`, and mutating `ord resolve` refuse to run while a Git operation (such as `git merge`, `git rebase`, or `git cherry-pick`) is in progress unless `--force` is passed.

---

## Command reference

### `ord rebase [-r <rev> | -s <rev> | -b <rev>] -d <dest>... [--force]`

Rebases revisions onto one or more destination revisions, automatically replaying descendants and preserving any conflicts as first-class tree entries.

Selection flags (mutually exclusive; defaults to rebasing the current working-copy revision):

- `-r <rev>` / `--revision <rev>`: rebase only `<rev>`; its descendants are rebased onto `<rev>`'s original parents.
- `-s <rev>` / `--source <rev>`: rebase `<rev>` and all of its descendants onto `<dest>...`.
- `-b <rev>` / `--branch <rev>`: rebase the whole branch containing `<rev>` relative to `<dest>...`.

Required and optional flags:

- `-d <dest>...` / `--destination <dest>...`: one or more destination revisions to rebase onto (may be repeated).
- `--force`: allow rebasing while a colocated Git operation is in progress.

Example:

```console
# Rebase a feature revision and all of its descendants onto main
ord rebase -s topic -d main

# Rebase a single revision onto main
ord rebase -r @- -d main
```

If nothing needs rebasing, `ord rebase` prints `nothing to rebase`. Otherwise it prints `rebased <n> revision(s)` and lists any conflicted paths with a hint to run `ord resolve`.

---

### `ord merge <rev>... [-m <message>] [--no-ff] [--force]`

Merges two or more revisions into a multi-parent change (or fast-forwards when merging a single descendant revision without `--no-ff`), preserving any conflicts as first-class tree entries.

Arguments and flags:

- `<rev>...`: one or more revisions to merge. Pass one revision to merge it into the current line of work, or two or more revisions to create an explicit multi-parent merge.
- `-m <message>` / `--message <message>`: description for the merge revision.
- `--no-ff`: create a merge revision even when a fast-forward is possible.
- `--force`: allow merging while a colocated Git operation is in progress.

Example:

```console
# Merge a topic branch into the current line of work
ord merge topic -m "Merge topic into main"

# Create an explicit multi-parent merge without fast-forwarding
ord merge main topic --no-ff -m "Integrate topic"
```

If the current line of work already contains the target revision, `ord merge` prints `already up to date`. When conflicts occur, `ord merge` records the merge revision and lists the conflicted paths.

---

### `ord duplicate <rev>... [-d <dest>...] [--force]`

Copies one or more revisions with newly generated `Change_ID` values while leaving the original source revisions untouched.

Arguments and flags:

- `<rev>...`: one or more revisions (or revset expressions) to duplicate.
- `-d <dest>...` / `--destination <dest>...`: optional destination revision(s) to replay the duplicated revisions onto (may be repeated). Without `-d`, duplicated revisions keep their original parents.
- `--force`: allow duplicating while a colocated Git operation is in progress.

Example:

```console
# Duplicate a revision in place with a fresh Change_ID
ord duplicate topic

# Replay a revision onto main while keeping the original intact
ord duplicate topic -d main
```

---

### `ord revert <rev>... [--into <dest> | --no-save] [--exclude <path>] [--dry-run] [--json] [--force] [-- <path>...]`

Backs out one or more historical revisions (human saves, single saves inside an agent run, or Git-imported commits) by applying each revision's 3-way inverse delta while keeping later non-overlapping edits and append-only signed history intact.

Arguments and flags:

- `<rev>...`: one or more revisions (or revset expressions) to revert. Multiple revisions are ordered in reverse topological order so children are inverted before their parents.
- `--into <dest>`: destination revision onto which the inverse change chain is created (default `@`; conflicts with `--no-save`).
- `--no-save`: fold the inverse 3-way merge directly into the working-copy change without creating separate history nodes (conflicts with `--into`).
- `--exclude <path>`: exclude a file or directory path prefix from the revert (may be repeated).
- `-- <path>...`: restrict the revert to specific file or directory paths while keeping untouched paths equal to the destination tree.
- `-n` / `--dry-run`: preview planned changes and conflicts under `LockMode::Read` without modifying `.ord` state or working-copy files.
- `--json`: emit structured JSON output (`ordinality.cli.v1`) for both normal execution and `--dry-run` previews.
- `--force`: allow reverting while a colocated Git operation is in progress.

Example:

```console
# Revert an earlier revision onto @ while preserving later edits
ord revert @--

# Revert multiple revisions onto another destination in reverse topological order
ord revert rev1 rev2 --into main

# Preview a revert without mutating repository state
ord revert rev1 --dry-run

# Apply only selected paths into the working copy before saving
ord revert rev1 --no-save -- src/lib.rs
```

When later edits overlap the reverted revision, `ord revert` records first-class conflict entries (`ConflictOrigin::Revert`) with dedicated diff3 markers and prints an `ord resolve` hint. Running `ord undo` reverses the recorded revert operation and restores the prior `View` and working copy in one step.

---

### `ord resolve <mode> [--all | <path>...] [--force]`

Inspects and resolves working-copy conflicts created by `ord rebase`, `ord merge`, `ord duplicate`, `ord revert`, or `ord undo --run`.

Exactly one mode flag must be chosen:

- `--list`: lists all conflicted paths in the working copy along with their conflict kind and sides. Runs under a shared read lock (`LockMode::Read`) and modifies nothing.
- `--extract <dest> --side <side> <path>`: writes one side of a single conflicted `<path>` to `<dest>` without changing repository state. Runs under a shared read lock (`LockMode::Read`).
- `--take <side> (--all | <path>...)`: resolves the selected conflicted paths by taking one side directly (exclusive write lock).
- `--mark-resolved [--allow-markers] (--all | <path>...)`: resolves the selected conflicted paths using their current on-disk content (exclusive write lock). By default, `ord resolve --mark-resolved` refuses text files that still contain Ordinality conflict markers unless `--allow-markers` is passed.
- `--tool <tool> (--all | <path>...)`: launches an external 3-way merge tool for the selected conflicted paths and records the resolved results (exclusive write lock). Built-in presets are `vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, and `opendiff`; custom commands can also be configured via `$ORD_MERGETOOL`.

Conflict side values (`--side` and `--take`):

- `current` (alias `ours`): the working-copy / ours side of the conflict.
- `after` (alias `base`): the common base / after-agent-run side of the conflict.
- `before` (alias `theirs`): the incoming / theirs / before-agent-run side of the conflict.

Common flags:

- `--all`: target all conflicted paths in the working copy (valid with `--take`, `--mark-resolved`, and `--tool`).
- `--force`: allow mutating resolution while a colocated Git operation is in progress.

Examples:

```console
# Inspect all conflicted paths
ord resolve --list

# Extract the incoming side of notes.txt to a temporary file for inspection
ord resolve --extract /tmp/notes.theirs.txt --side theirs notes.txt

# Resolve a conflict by keeping the current (ours) side
ord resolve --take ours notes.txt

# Edit notes.txt manually to remove conflict markers, then mark it resolved
ord resolve --mark-resolved notes.txt

# Launch an external 3-way merge tool on all conflicted files
ord resolve --tool meld --all
```
