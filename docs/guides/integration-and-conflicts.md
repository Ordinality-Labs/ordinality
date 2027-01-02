# Revision integration and conflict resolution guide

Ordinality supports conflict-preserving revision integration (`ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord revert`, and `ord agent promote` into a drifted workspace) and structured working-copy conflict inspection and resolution (`ord resolve`).

> **Early developer preview.** Ordinality is a local-first early developer preview with no server, no background daemon, and no multi-user landing service. File formats are drafts and not frozen, no FIPS-validated build is shipped and no CNSA 2.0 compliance claim is offered, and Git author/committer identities remain unverified claims.

## How conflict-preserving integration works

Unlike workflows that halt mid-rebase or mid-merge in an unrecorded state, `ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord revert`, and `ord agent promote` (when 3-way merging into a drifted workspace) record a signed operation in the append-only operation log even when paths conflict. Any conflicting path is recorded as a first-class conflict entry in the resulting tree and materialized with 3-way conflict markers for text files (or the current side for binary files).

Every integration command can be undone cleanly with `ord undo`.

### Locking and Git colocation behavior

- `ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord revert`, and mutating `ord resolve` modes (interactive mode on `@`, `--take`, `--mark-resolved`, and `--tool`) acquire an exclusive write lock, recover any interrupted checkout, close dead agent runs, and snapshot the working copy before performing their work.
- `ord resolve --cache-clear` acquires an exclusive write lock to remove cached resolution files from `.ord/resolution-cache/` without snapshotting the working copy or recording an operation.
- `ord merge --dry-run`, `ord cherry-pick --dry-run`, `ord revert --dry-run`, `ord resolve --list`, `ord resolve --show`, `ord resolve --extract`, `ord resolve --cache-list`, and `ord resolve -r <rev>` (without a mutating mode flag) acquire a shared read lock, do not snapshot the working copy, and record no operations.
- In a colocated Git repository, `ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord revert`, and mutating `ord resolve` refuse to run while a Git operation (such as `git merge`, `git rebase`, or `git cherry-pick`) is in progress unless `--force` is passed.

---

## Command reference

### `ord rebase [-r <rev> | -s <rev> | -b <rev>] (-d <dest>... | -A <rev> | -B <rev> | -i [<base>] | --autosquash [<base>] | --exec <cmd>... | --continue | --abort) [--no-autosquash] [--no-reuse-resolutions] [-n | --dry-run] [-f | --force]`

Rebases revisions onto one or more destination revisions, splices revisions linearly into a stack, or runs an atomic interactive, `--autosquash`, or `--exec` rebase plan, automatically replaying descendants, reusing matching manual conflict resolutions from `.ord/resolution-cache/` when enabled, and preserving any remaining conflicts as first-class tree entries.

Selection flags (mutually exclusive; defaults to rebasing the current working-copy revision):

- `-r <rev>` / `--revision <rev>`: rebase only `<rev>`; its descendants are rebased onto `<rev>`'s original parents.
- `-s <rev>` / `--source <rev>`: rebase `<rev>` and all of its descendants onto the target placement.
- `-b <rev>` / `--branch <rev>`: rebase the whole branch containing `<rev>` relative to the destination.

Placement and mode flags (at least one placement or mode flag is required):

- `-d <dest>...` / `--destination <dest>...`: one or more destination revisions to rebase onto (may be repeated; mutually exclusive with `-A`/`--insert-after` and `-B`/`--insert-before`).
- `-A <rev>` / `--insert-after <rev>`: splice moved revision(s) immediately after `<rev>`, reparenting `<rev>`'s children onto the moved tip.
- `-B <rev>` / `--insert-before <rev>`: splice moved revision(s) immediately before `<rev>`, reparenting `<rev>` onto the moved tip.
- `-i` / `--interactive [<base>]`: edit a linear stack plan interactively in your configured editor (optionally starting from `<base>`). Conflicts with `-A`/`--insert-after`, `-B`/`--insert-before`, `--continue`, `--abort`, and `-n`/`--dry-run`.
- `--autosquash [<base>]`: automatically reorder and fold `fixup! <subject>` and `squash! <subject>` commits immediately after their matching target revisions (exact subject match first, then unique prefix match). When combined with `-i`/`--interactive`, pre-arranges the todo sheet; when used without `-i`, runs non-interactively without launching an editor. Conflicts with `--no-autosquash`, `-A`/`--insert-after`, `-B`/`--insert-before`, `--continue`, `--abort`, and `-n`/`--dry-run`.
- `--exec <cmd>`: run a shell command after each rebased commit (may be repeated); pauses on non-zero exit so you can inspect or fix the tree and resume with `--continue` or cancel with `--abort`. Conflicts with `-A`/`--insert-after`, `-B`/`--insert-before`, `--continue`, `--abort`, and `-n`/`--dry-run`.
- `--continue`: resume a paused interactive or `--exec` rebase after editing or resolving conflicts.
- `--abort`: abort a paused interactive or `--exec` rebase and restore the original view (combine with `-f`/`--force` to remove an unreadable `.ord/rebase-state` directly).

Optional flags:

- `--no-autosquash`: disable automatic `fixup!`/`squash!` reordering for this interactive rebase even when the `rebase.auto_squash` preference is `true` (conflicts with `--autosquash`).
- `-n` / `--dry-run`: show what `ord rebase` would change under a shared read lock without modifying the repository or working copy.
- `--no-reuse-resolutions`: disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/` for this invocation (overrides the `merge.reuse_resolutions` preference, which defaults to `true`).
- `-f` / `--force`: allow rebasing while a colocated Git operation is in progress, or remove an unreadable `.ord/rebase-state` directly when used with `--abort`.

Example:

```console
# Rebase a feature revision and all of its descendants onto main
ord rebase -s topic -d main

# Rebase a single revision onto main
ord rebase -r @- -d main

# Splice a revision immediately after main or before topic
ord rebase -r @- -A main
ord rebase -r @- -B topic

# Interactively edit a linear stack and run tests after each commit
ord rebase -i main --exec "cargo test"
ord rebase --continue
ord rebase --abort

# Fold fixup!/squash! commits non-interactively above main
ord rebase --autosquash main

# Override rebase.auto_squash=true for one interactive rebase
ord rebase -i --no-autosquash main

# Preview a rebase without modifying repository state
ord rebase -d main -n

# Rebase onto main without replaying cached conflict resolutions
ord rebase -d main --no-reuse-resolutions
```

If nothing needs rebasing, `ord rebase` prints `nothing to rebase`. Otherwise it prints `rebased <n> revision(s)`, reports any replayed paths as `auto-resolved <path> from cache` (or `would auto-resolve <path> from cache` under `--dry-run`), and lists any remaining conflicted paths with a hint to run `ord resolve`. With `--json`, `pqvcs/rebase/v1` payloads include an `auto_resolved` array of repository-relative paths resolved from `.ord/resolution-cache/` (empty when no cached resolutions were replayed).

---

### `ord merge <rev>... | --from-rehearsal <PATH> --wave <N> [--strict-all-candidates] [-m <message>] [--no-ff] [--no-reuse-resolutions] [-f | --force] [-n | --dry-run]`

Merges two or more revisions into a multi-parent change (or fast-forwards when merging a single descendant revision without `--no-ff`), or lands a drift-verified wave from a saved `ord rehearse plan --json` file, preserving any conflicts as first-class tree entries.

Arguments and flags:

- `<rev>...`: one or more revisions to merge. Pass one revision to merge it into the current line of work, or two or more revisions to create an explicit multi-parent merge (required unless `--from-rehearsal` is passed; conflicts with `--from-rehearsal`, `--wave`, and `--strict-all-candidates`).
- `--from-rehearsal <PATH>`: land a verified wave from a saved `ord rehearse plan --json` file (requires `--wave`; conflicts with `<rev>...`).
- `--wave <N>`: 1-indexed wave number to land from `--from-rehearsal` (requires `--from-rehearsal`; conflicts with `<rev>...`).
- `--strict-all-candidates`: verify every candidate in the rehearsal plan for drift, not only the pinned base and target wave members (requires `--from-rehearsal`; conflicts with `<rev>...`).
- `-m <message>` / `--message <message>`: description for the merge revision.
- `--no-ff`: create a merge revision even when a fast-forward is possible.
- `--no-reuse-resolutions`: disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/` for this invocation (overrides the `merge.reuse_resolutions` preference, which defaults to `true`; `--from-rehearsal` never consults the cache).
- `-f` / `--force`: allow merging while a colocated Git operation is in progress.
- `-n` / `--dry-run`: show what `ord merge` would change under a shared read lock without modifying the repository or working copy.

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

### `ord cherry-pick <rev>... [--no-commit] [--no-reuse-resolutions] [--dry-run] [--force] [--json]` (alias `ord pick`)

Replays one or more revisions (or revset expressions) linearly in argument order onto the active branch or working copy, generating fresh `Change_ID` values while leaving the original source revisions untouched.

When `@` is a clean, empty working copy on top of a single parent, `ord cherry-pick` unwraps `@` onto its parent, replays each selected revision linearly on top of the previous created revision, advances the attached active branch to the final created revision, and places a fresh empty `@` on top. When `@` has uncommitted edits or a non-empty description, `ord cherry-pick` replays directly onto `@`. When detached, named branches remain unchanged and a fresh empty `@` is placed on the last picked revision.

Arguments and flags:

- `<rev>...`: one or more revisions (or revset expressions) to cherry-pick linearly in argument order.
- `--no-commit`: fold the sequential 3-way diffs directly into `@` in place (preserving `@`'s `Change_ID`, parents, and description) without creating new commits or advancing any named branch.
- `--no-reuse-resolutions`: disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/` for this invocation (overrides the `merge.reuse_resolutions` preference, which defaults to `true`).
- `-n` / `--dry-run`: preview what `ord cherry-pick` would change under a shared read lock without modifying `.ord/oplog`, `.ord/objects`, or the working copy.
- `-f` / `--force`: allow cherry-picking while a colocated Git operation is in progress.
- `--json`: emit a versioned `pqvcs/cherry-pick/v1` JSON envelope.

Examples:

```console
# Backport a single fix onto the active branch
ord cherry-pick hotfix

# Replay multiple disconnected commits linearly in argument order (using the pick alias)
ord pick rev1 rev2 rev3

# Apply commit deltas into @ without committing or moving branches
ord cherry-pick --no-commit rev1 rev2

# Preview a cherry-pick without modifying repository state
ord cherry-pick --dry-run rev1
```

If any replayed revision produces a conflict, `ord cherry-pick` records the conflicted tree and prints `ord resolve` hints. Run `ord undo` to restore the prior `View`, branch tips, and working-copy files in one step.

---

### `ord revert <rev>... [-m|--parent <N>] [--no-commit] [--no-reuse-resolutions] [--dry-run] [--force] [--json]` (alias `ord backout`)

Creates attributed inverse commits that undo the changes of one or more revisions (or revset expressions) linearly in argument order without rewriting DAG history, leaving the original target revisions untouched.

When `@` is a clean, empty working copy on top of a single parent, `ord revert` unwraps `@` onto its parent, applies each inverse 3-way merge linearly on top of the previous created revision, advances the attached active branch to the final inverse commit, and places a fresh empty `@` on top. When `@` has uncommitted edits or a non-empty description, `ord revert` builds directly onto `@`. When detached, named branches remain unchanged and a fresh empty `@` is placed on the last inverse commit.

Arguments and flags:

- `<rev>...`: one or more revisions (or revset expressions) to revert linearly in argument order.
- `-m` / `--parent <N>`: 1-based parent number to reverse against when reverting a multi-parent merge revision (required when any target is a merge revision; rejected for root revisions or out-of-range indices).
- `--no-commit`: apply the sequential inverse 3-way merges directly into `@` in place (preserving `@`'s `Change_ID`, parents, and description) without creating new commits or advancing any named branch.
- `--no-reuse-resolutions`: disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/` for this invocation (overrides the `merge.reuse_resolutions` preference, which defaults to `true`).
- `-n` / `--dry-run`: preview what `ord revert` would change under a shared read lock without modifying `.ord/oplog`, `.ord/objects`, or the working copy.
- `-f` / `--force`: allow reverting while a colocated Git operation is in progress.
- `--json`: emit a versioned `pqvcs/revert/v1` JSON envelope.

Examples:

```console
# Create an inverse commit for a pushed revision on the active branch
ord revert bad-change

# Revert multiple revisions in order (using the backout alias)
ord backout rev2 rev1

# Revert a merge commit against its first parent
ord revert --parent 1 merge-rev

# Apply inverse changes into @ without committing or moving branches
ord revert --no-commit rev1 rev2

# Preview a revert without modifying repository state
ord revert --dry-run rev1
```

If any inverse merge produces a conflict, `ord revert` records the conflicted tree and prints `ord resolve` hints. Run `ord undo` to restore the prior `View`, branch tips, and working-copy files in one step.

---

### `ord resolve [-r <rev>] [--list | --show | --extract <dest> --side <side> | --take <side> [--hunk <N>] | --mark-resolved [--allow-markers] | --tool [<tool>] | --cache-list | --cache-clear | --cache-export <path> [--cache-key <key>...] | --cache-import <path> [--overwrite] [--dry-run]] [--all | <path>...] [--dry-run] [--force]`

Inspects and resolves conflicts in the working copy (`@`) or a targeted revision (`-r` / `--revision`) created by `ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord revert`, or `ord undo --run`, and manages the local conflict resolution cache under `.ord/resolution-cache/`.

Committed resolutions from `--take`, `--mark-resolved`, and `--tool` are recorded best-effort in `.ord/resolution-cache/` so mutating commands (`ord rebase`, `ord rebase -i`, `ord merge`, `ord cherry-pick`, `ord revert`, `ord pull`, `ord resolve`, `ord squash`, `ord absorb`, `ord fix`, `ord abandon`, `ord split`, `ord describe`, `ord duplicate`, `ord switch --carry`, `ord stash apply`/`pop`, `ord apply --3way`, `ord save --amend`, and `ord pr sync`) can replay identical conflicts automatically unless disabled by `--no-reuse-resolutions` (where supported) or `merge.reuse_resolutions = false`. Read-only rehearsal (`ord rehearse`) and rehearsal-wave merges (`ord merge --from-rehearsal`) never consult `.ord/resolution-cache/` so rehearsal verdicts stay deterministic.

Mode flags are optional (at most one mode flag may be passed):

- **Interactive mode (default when no mode flag is passed)**: `ord resolve [-r <rev>] [<path>...]` launches an interactive conflict-resolution wizard showing bounded diff3 hunks and prompting to resolve each conflicted path (exclusive write lock). For working-copy text conflicts, choose `h` to enter the interactive hunk-by-hunk stepper, which supports picking a side per hunk (`ours`/`theirs`/`base`/`both`), toggling unified diff vs raw conflict preview (`d` / `diff`), undoing previous hunk edits (`u` / `undo`, also offered at the mark-resolved prompt after clearing all hunks), applying a side to all remaining hunks at once (`all <side>` or `rest <side>`, for example `all ours`, `all theirs`, or `all both`), stepping (`n`/`p`), and opening `$EDITOR` (`e`). When `-r <rev>` targets a non-`@` mutable revision, each accepted resolution rewrites `<rev>` and replays its descendants in one signed operation, and the on-disk `r=mark-resolved` action is hidden. Passing `--all` without a mode flag launches the configured merge tool (`merge.tool`, `merge.tool_cmd`, or `$ORD_MERGETOOL`) when one is configured.
- `--list`: lists all conflicted paths along with their conflict kind, hunk counts, and sides. Runs under a shared read lock, modifies nothing, and cannot be combined with `--all` or `<path>...`.
- `--show [--all | <path>...]`: shows bounded inline diff3 conflict hunks (or non-text summaries) for conflicted paths. Runs under a shared read lock.
- `--extract <dest> --side <side> <path>`: writes one side of a single conflicted `<path>` to `<dest>` without changing repository state. Runs under a shared read lock, requires `--side`, and cannot be combined with `--all`.
- `--take <side> [--hunk <N>] (--all | <path>...)`: resolves the selected conflicted paths by taking one side directly (exclusive write lock). Pass `--hunk <N>` (1-based; requires `--take`) to resolve only the Nth conflict hunk in a working-copy text conflict (including `--take both --hunk <N>`).
- `--mark-resolved [--allow-markers] (--all | <path>...)`: resolves the selected conflicted paths using their current on-disk content (exclusive write lock). By default, `ord resolve --mark-resolved` refuses text files that still contain Ordinality conflict markers unless `--allow-markers` is passed.
- `--tool [<tool>] (--all | <path>...)`: launches an external 3-way merge tool for the selected conflicted paths and records the resolved results (exclusive write lock). The `<tool>` value is optional: when omitted, `ord` resolves the tool from repository/user preferences (`mergetool`, `merge.tool`, `merge.tool_cmd`), `$ORD_MERGETOOL`, or an installed preset on `PATH`. Built-in presets are `vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, and `opendiff` (plus `custom` and `env`).
- `--cache-list`: lists valid, non-expired cached conflict resolutions in `.ord/resolution-cache/` (newest first). Runs under a shared read lock, modifies nothing, cannot be combined with `-r`, `--all`, `--dry-run`, or `<path>...`, and emits `pqvcs/resolve/v1` JSON (`mode: "cache_list"`) with `--json`.
- `--cache-clear`: removes all cached resolution files under `.ord/resolution-cache/`. Runs under an exclusive write lock without snapshotting the working copy or recording an operation, cannot be combined with `-r`, `--all`, `--dry-run`, or `<path>...`, and emits `pqvcs/resolve/v1` JSON (`mode: "cache_clear"`) with `--json`.
- `--cache-export <path> [--cache-key <key>...] [<path>...]`: exports valid, non-expired entries from `.ord/resolution-cache/` together with the full transitive closure of their canonical objects (`Blob`, `FileManifest` + `Chunk`s, nested `Tree`s, and `GitLink`s) to a digest-verified `pqvcs/resolution-cache-bundle/v1` JSON file at `<path>` (see the [Resolution Cache Bundle Wire Format](../format-spec/resolution-cache-bundle.md) and [JSON Schema](../m9/schemas/resolution-cache-bundle-v1.schema.json)). Runs offline under a shared read lock without modifying the repository, supports optional path-hint and `--cache-key` filtering, and emits `pqvcs/resolve/v1` JSON (`mode: "cache_export"`) with `--json`, where `data.digest` is the domain-separated canonical payload SHA-384 digest (distinct from the raw file `file_sha384` recorded in `digests.resolution_bundle_sha384` by `ord rehearse package --resolution-bundle`).
- `--cache-import <path> [--overwrite] [--dry-run]`: parses a `pqvcs/resolution-cache-bundle/v1` JSON bundle (see the [wire specification](../format-spec/resolution-cache-bundle.md)), verifies its top-level canonical SHA-384 `digest`, validates every object with `PreparedObject::prepare`, checks transitive completeness, refuses `EntryKind::Conflict`, stages verified objects into the local object store, and writes `.cache` files atomically without modifying Views, refs, or the operation log. Skips existing local entries by default unless `--overwrite` is passed, supports `--dry-run` (read lock) to preview counts without writing, and emits `pqvcs/resolve/v1` JSON (`mode: "cache_import"`) with `--json` reporting the verified canonical `data.digest`.

Conflict side values (`--side` and `--take`):

- `current` (alias `ours`): the working-copy / ours side of the conflict.
- `after` (alias `base`): the common base / after-agent-run side of the conflict.
- `before` (alias `theirs`): the incoming / theirs / before-agent-run side of the conflict.
- `side-<N>` (also `add-<N>` or `<N>`, 1-based): explicit index into the conflict's added sides (for multi-way conflicts).
- `base-<N>` (1-based): explicit index into the conflict's base sides (for multi-way conflicts).

Common flags:

- `-r <rev>` / `--revision <rev>`: target revision to inspect or resolve (defaults to the working copy `@`).
- `--all`: target all conflicted paths in the targeted revision (valid with `--show`, `--take`, `--mark-resolved`, `--tool`, or bare `ord resolve --all` with a configured merge tool; mutually exclusive with `<path>...`, `--list`, `--extract`, `--cache-list`, and `--cache-clear`).
- `--dry-run`: preview conflict resolution, descendant replays, or `--cache-import` without mutating `.ord/` or the working copy.
- `--force`: allow mutating resolution while a colocated Git operation is in progress.

Examples:

```console
# Launch the interactive conflict-resolution wizard on the working copy
ord resolve

# Inspect all conflicted paths or preview inline diff3 hunks
ord resolve --list
ord resolve --show notes.txt
ord resolve -r topic --show --all

# Extract the incoming side (or explicit side-2) of notes.txt for inspection
ord resolve --extract /tmp/notes.theirs.txt --side theirs notes.txt
ord resolve --extract /tmp/notes.side2.txt --side side-2 notes.txt

# Resolve a conflict by keeping the current (ours) side
ord resolve --take ours notes.txt

# Edit notes.txt manually to remove conflict markers, then mark it resolved
ord resolve --mark-resolved notes.txt

# Launch a configured or explicit external 3-way merge tool on all conflicted files
ord resolve --tool --all
ord resolve --tool meld --all

# Inspect or clear locally cached conflict resolutions
ord resolve --cache-list
ord resolve --cache-list --json
ord resolve --cache-clear
```

---

### `ord edit <rev> [--carry | --discard] [--dry-run] [--force] [--json]`

Positions the working copy `@` directly on an existing mutable `<rev>` without creating a child change, leaving local `.ord/head` (and colocated Git `HEAD`) detached. Subsequent working-copy snapshots rewrite `<rev>` in place (preserving its `Change_ID` and recording the prior revision in `predecessors`), automatically replay any strict descendants in topological order with conflict preservation, remap affected branch tips, and record the entire update as a single signed operation reversible with one `ord undo`.

Flags:

- `--carry`: keep uncommitted working-copy edits on disk when moving `@` onto `<rev>` (mutually exclusive with `--discard`).
- `--discard`: discard uncommitted working-copy edits before positioning `@` on `<rev>` (mutually exclusive with `--carry`).
- `-n` / `--dry-run`: preview the target revision without modifying the working copy or recording an operation.
- `-f` / `--force`: allow editing an immutable/protected revision (`immutable()`) or proceeding during an in-progress colocated Git operation.
- `--json`: emit machine-readable `ordinality.cli.v1` JSON output.

You can also step through a stack in place with `ord next --edit` / `ord prev --edit`, or jump directly onto the next or previous conflicted revision with `ord next --conflict --edit` / `ord prev --conflict --edit` (see [`ord next` and `ord prev` in the Local CLI user guide](../m2/README.md)).

---

### `ord describe [-r <rev>] [-m <message>] [--dry-run] [--force]`

Updates the description of a revision (defaulting to the working-copy revision `@`), preserving its `Change_ID`, recording the prior revision in `Change.predecessors`, and replaying any descendants.

Arguments and flags:

- `-r <rev>` / `--revision <rev>`: revision whose description to update (default `@`).
- `-m <message>` / `--message <message>`: new description text (opens the configured editor on an interactive terminal when omitted).
- `-n` / `--dry-run`: preview the rewrite without modifying the repository or working copy.
- `--force`: allow describing while a colocated Git operation is in progress.

---

### `ord absorb [--from <rev>] [--into <revset>] [-n|--dry-run] [--force] [<path>...]`

Conservatively folds unambiguous UTF-8 text hunks from a source revision (default `@`) into their originating mutable ancestor revisions and replays intermediate and descendant revisions in one atomic `op_type::REBASE` operation.

Arguments and flags:

- `--from <rev>`: source revision to absorb changes from (default `@`).
- `--into <revset>`: override the mutable candidate target revisions (by default, strict ancestors of the source revision that are not reachable from remote-tracking branches).
- `-n` / `--dry-run`: preview planned hunk-to-revision routing and skip reasons under a shared read lock without modifying the repository or working copy.
- `--force`: allow absorbing while a colocated Git operation is in progress.
- `--json`: emit a single `ordinality.cli.v1` envelope with `data.schema` set to `pqvcs/absorb/v1` listing absorbed hunks, rewritten revisions, and skipped hunks.
- `<path>...`: restrict absorb to changes under these repository paths (default: all modified files in the source revision).

Ambiguous, multi-owner, binary, newly created, deleted, out-of-scope, remote-tracked, or non-matching hunks are left untouched in the source revision with explicit skip diagnostics. One `ord undo` reverses the entire rewrite and restores colocated Git state.

---

### `ord fix [-s <revset> | -r <revset>] [--include-unchanged-files] [--tool <name>] [-n|--dry-run] [--force] [--json]`

Runs configured stdin-to-stdout formatters across matching regular files in mutable revisions, rebases non-targeted descendants, updates the working copy, and syncs colocated Git refs in one atomic `op_type::REBASE` operation.

Arguments and flags:

- `-s <revset>` / `--source <revset>`: format the specified revision(s) and their mutable descendants (cannot be combined with `-r`/`--revset`).
- `-r <revset>` / `--revset <revset>`: format the exact revision(s) matched by `<revset>` without expanding descendants (cannot be combined with `-s`/`--source`).
- `--include-unchanged-files`: format all matching regular files in each target revision's tree instead of only files changed relative to each revision's parent(s).
- `--tool <name>`: run only the named configured formatter tool(s) (repeatable).
- `-n` / `--dry-run`: preview planned formatting changes under a shared read lock without modifying `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
- `--force`: allow fixing while a colocated Git operation is in progress.
- `--json`: emit a single `ordinality.cli.v1` envelope (`"command":"fix"`) with `data.schema` set to `pqvcs/fix/v1` and fields `dry_run`, `noop`, `op_id`, `tools_used`, `cache_hits`, `tool_invocations`, `formatted_file_count`, `rewritten_count`, `error_count`, `rewritten_revisions`, `errors`, and `conflicts`.

Formatter tools are configured via layered preferences (`ord config set`):

- `fix.tool.<name>.command`: stdin-to-stdout formatter command line (supports optional `$path` placeholder; parsed without a shell—on Windows backslashes are literal so embed a literal double quote by wrapping the argument in single quotes instead of writing `\"`).
- `fix.tool.<name>.patterns`: comma-separated repository-relative path globs (for example `**/*.rs`).
- `fix.tool.<name>.enabled`: `true` or `false` (defaults to `true`).
- `fix.default_revset`: default revset when neither `-s` nor `-r` is passed (defaults to `mutable() & ancestors(@)`).

Revisions matching `immutable()` are refused before mutating any state. Symlinks, binary or non-UTF-8 files, and conflicted tree entries are skipped safely. Identical file blobs across a stack invoke each matching formatter once via in-memory content-addressed caching. When a formatter exits non-zero on a file, that file is left unchanged and the tool's stderr is reported. One `ord undo` reverses the entire rewrite and restores colocated Git state.

---

### `ord squash [-r <rev> | --from <rev> --into <dest>] [-m <message>] [-p | --patch] [--hunk <SPEC>...] [--expected-tree <TREE>] [-n | --dry-run] [--force] [<path>...]`

Folds all or selected path or hunk changes from a source revision into a destination revision (defaulting to squashing `@` into `@-`), recording both prior revisions in `Change.predecessors` and replaying descendants with conflict preservation.

Arguments and flags:

- `-r <rev>` / `--revision <rev>`: source revision to squash into its parent (cannot be combined with `--from` or `--into`).
- `--from <rev>` / `--into <dest>`: explicit source and destination revisions.
- `-m <message>` / `--message <message>`: description for the resulting destination revision.
- `-p` / `--patch` (aliases `-i` / `--interactive`): interactively select individual hunks to squash (conflicts with `--hunk`).
- `--hunk <SPEC>`: non-interactively select hunks to squash (`<path>:<indices>`, for example `src/lib.rs:1,3`; repeatable; conflicts with `-p`/`--patch`).
- `--expected-tree <TREE>`: expected source revision tree hash (or prefix); fails with a refresh hint if stale.
- `<path>...`: optional paths to squash; remaining changes stay in the source revision.
- `-n` / `--dry-run`: preview the rewrite without modifying the repository or working copy.
- `--force`: allow squashing while a colocated Git operation is in progress.

---

### `ord split [-r <rev>] [-m <message>] [-p | --patch] [--hunk <SPEC>...] [--expected-tree <TREE>] [-n | --dry-run] [--force] [--json] [<path>...]`

Splits a revision (defaulting to `@`) into two sequential revisions by path or hunk: the first revision keeps the original `Change_ID` with the selected paths or hunks, and the second revision receives a new `Change_ID` with the remaining changes. Descendants are replayed onto the second revision.

Arguments and flags:

- `-r <rev>` / `--revision <rev>`: revision to split (default `@`).
- `-m <message>` / `--message <message>`: description for the first split revision.
- `-p` / `--patch` (aliases `-i` / `--interactive`): interactively select hunks for the first revision (conflicts with `--hunk`).
- `--hunk <SPEC>`: non-interactively select hunks (`<path>:<indices>`, for example `src/lib.rs:1,3` or `1-2`; repeatable; conflicts with `-p`/`--patch`).
- `--expected-tree <TREE>`: expected target revision tree hash (or prefix); fails with a refresh hint if stale.
- `<path>...`: paths to place into the first revision.
- `-n` / `--dry-run`: preview the rewrite without modifying the repository or working copy.
- `--force`: allow splitting while a colocated Git operation is in progress.
- `--json`: emit a single `ordinality.cli.v1` JSON envelope (`"command":"split"`) for non-interactive path or `--hunk` splits (supported whenever `-p`/`--patch` is not set).

---

### `ord abandon [<rev>...] [--dry-run] [--force]`

Abandons one or more revisions (defaulting to `@`), reparenting non-abandoned descendants onto surviving parents with conflict preservation, updating affected local branches, and checking out the updated working copy when `@` is abandoned.

Arguments and flags:

- `<rev>...`: revision(s) to abandon (default `@`).
- `-n` / `--dry-run`: preview the rewrite without modifying the repository or working copy.
- `--force`: allow abandoning while a colocated Git operation is in progress.