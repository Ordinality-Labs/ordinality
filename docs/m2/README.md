# Local CLI user guide

`ord` is Ordinality's local command-line tool. It keeps a signed, append-only repository on one computer. This early developer preview is local-first with no server, no background daemon, no network sync, and no multi-user landing service. File formats are drafts, no FIPS-validated build is shipped and no CNSA 2.0 compliance claim is made, and Git author/committer identities remain unverified claims.

The model is simple:

- Your working copy is a change.
- Every writing command snapshots your files first.
- `ord save` describes that change and starts a new one.
- Every state change is a signed operation in `.ord/oplog`.
- Undo and restore add operations. They never delete history.

## Day one

Open a terminal in the project folder and run:

```console
ord init
```

Edit files as you normally do. Then run:

```console
ord status
```

`status` shows what changed. When the work is worth naming, save it:

```console
ord save -m "first draft"
```

A successful save prints:

```text
saved <Change_ID>: first draft
```

The Change_ID is 32 letters from `k` through `z`. It is not a hex revision ID.

Keep editing. You do not need to save before trying commands. The next writing command snapshots the edit first. To take back the most recent snapshot, save, restore or undo-by-run operation, run:

```console
ord undo
```

To take one file back from the parent revision, run:

```console
ord restore notes.txt
```

To see the history, run:

```console
ord log
```

To check the whole repository offline, run:

```console
ord verify
```

That is the daily loop: edit, `status`, `save`, and use `undo` or `restore` when needed.

## What every command does first

Writing commands open the repository with an exclusive write lock. Before doing their own work in an existing repository, writing commands (`ord status`, `ord save`, `ord branch create`, `ord branch set`, `ord branch delete`, `ord switch`, `ord stash push`, `ord stash pop`, `ord stash drop`, `ord rebase`, `ord merge`, `ord duplicate`, `ord fix`, `ord restore`, `ord undo`, `ord undo --run`, `ord op restore`, `ord tag set`, `ord tag delete`, `ord agent -- <command>...`, `ord git colocate`, `ord git sync`, `ord git pull`, `ord proof create`, and mutating `ord resolve` modes) do this first:

1. retries paths left pending by an earlier checkout;
2. finishes an interrupted checkout when needed;
3. closes any dead agent run;
4. snapshots the working copy.

Note that `ord config set`/`unset`, `ord gc` (without `--dry-run`), `ord resolve --cache-clear`, and mutating `ord hosted` subcommands (`enroll`, `unenroll`, `logout`, `trust-publisher`, `policy-import` without `--dry-run`, `disable-sync`, `enable-sync`) also take an exclusive write lock, but update only `.ord/config`, `.ord/objects/`, `.ord/resolution-cache/`, or local hosted pin/policy/credential state without snapshotting the working copy.

A snapshot records changed files as a new revision of the working-copy change. If nothing changed, it records nothing. This is why an edit is not lost just because you did not save it.

When files changed since the last save, `ord save -m <message>` records two operations: the automatic snapshot that captures the changed files, and then the save that describes the change and moves `main`. `ord undo` takes those two operations back one at a time. The first `ord undo` takes back the save, its message and the branch move, and the files stay on disk. A second `ord undo` takes back the snapshot, and the files go back to how they were before.

```console
echo bad > bad.txt
ord save -m bad
ord undo
ord undo
```

After the first `ord undo`, `bad.txt` is still there. After the second, `bad.txt` is gone. `ord log --ops` shows the snapshot and the save as two operations.

Only one writer uses a repository at a time. By default a second writer waits up to 30 seconds (configurable with `--lock-timeout <DURATION>`), then fails with:

```text
ord: the repository is locked by another ord process
```

Read-only commands take a shared read lock, do not snapshot the working copy, and record no operations. These are:

- `ord status --no-snapshot`, `ord diff`, `ord log`, `ord evolog`, `ord op` (`log`, `show`, `diff`), `ord who`, and `ord verify`;
- `ord file` (`annotate`, `show`, `list`, `search`) and `ord blame`;
- `ord agent list`, `ord agent show`, `ord agent diff`, `ord agent policy`, `ord agent watch`, `ord agent checkpoint list`, and `ord agent compare`;
- `ord config list`, `ord config get`, and `ord config path`;
- `ord branch list`, `ord stash list`, and `ord stash show`;
- `ord tag list` and `ord tag describe`;
- `ord key list` and `ord key export`;
- `ord git mapping`;
- `ord resolve --list`, `ord resolve --show`, `ord resolve --extract`, and `ord resolve --cache-list`;
- `ord switch --dry-run`, `ord stash pop --dry-run`, `ord git pull --dry-run`, `ord fix --dry-run`, `ord undo --dry-run` (including `ord undo --run <prefix> --dry-run`), `ord op restore --dry-run`, `ord verify --repair --dry-run`, `ord apply --check`, `ord apply --dry-run`, `ord agent review --dry-run`, and `ord gc --dry-run`;
- `ord proof warrant`, `ord hosted preview`, `ord hosted status`, and `ord hosted policy-import --dry-run`.

`ord version`, `ord completions`, `ord doctor` (without `--fix`), `ord proof show`, `ord proof verify`, and `ord proof protect` do not require a repository write lock (`ord doctor` reads a repository read-only by default when present and only modifies lock or workspace metadata with `--fix` without `--dry-run`; `ord proof verify` and `ord proof protect` can read an explicit `--repo` or `--object-root` read-only without modifying repository state).

Commands can run in a subdirectory. `ord` walks upward until it finds the nearest `.ord` directory.

## What is recorded

A snapshot records files, executable files, symlinks, directories and conflicts in the working copy. It does not record empty directories below the root.

`.gitignore` rules apply to paths that are not already tracked. `.ord` and `.git` are always skipped. A directory below the root that contains `.ord` or `.git` is also skipped as a nested repository boundary. If such a directory was already tracked, its previous entries stay in the tree and a warning is shown.

If a file or directory cannot be read, the previous tree entries for that path and below are kept and a warning names the path. They are not recorded as deleted.

File bytes are stored exactly as they are on disk. Line endings are never converted. If a file's only change is between CRLF and LF, `ord status` labels it `(line endings only)`.

A new untracked file larger than `max_new_file_size` is not added automatically. The default is 1,048,576 bytes (1 MiB). `ord status` lists it under `too large to add automatically:` and shows the command to add it. Use:

```console
ord save --include <path>
```

Set `max_new_file_size` to `0` for no limit with:

```console
ord config set max_new_file_size 0
```

Reset it back to the 1 MiB default with `ord config unset max_new_file_size`. A file already tracked has no size limit.

## Installing when another `ord` exists

`ord` is a short command name, and other software can already occupy it. Ordinality's installer therefore never guesses identity from the file name. It runs the candidate's `ord version --json` interface and installs or replaces only binaries that positively identify themselves as Ordinality's `ord`.

```console
scripts/install-ord.sh
```

By default this builds the release binary and installs two commands in `~/.local/bin`:

- `ord`, the intended CLI name;
- `ordinality`, the explicit unambiguous invocation of Ordinality's CLI.

If an unrelated `ord` already wins `PATH` resolution, the installer refuses before writing anything. It does not overwrite or shadow that binary. In that situation either remove/reorder the other command yourself, or install only the explicit name:

```console
scripts/install-ord.sh --alias-only
ordinality status
```

An existing destination is never overwritten when it is unrelated or unidentified. `--upgrade` can replace a destination only when that destination positively identifies itself as Ordinality's `ord`. A build without the installer can always be invoked explicitly by path, for example `target/release/ord status`.

The dogfood scripts follow the same rule: they call the exact freshly built binary by path and never resolve a bare `ord` through `PATH`.

## Scripting contract: JSON and exit statuses

Human-readable output is for people and may change between releases. Machine consumers should use a command's explicit `--json` mode.

### `ordinality.cli.v1` envelope commands

`--json` is a global option accepted before or after any subcommand. Almost every `ord` command emits the standard `ordinality.cli.v1` JSON envelope when `--json` is passed (and `ord provenance <revset>` also supports `--format json`).

The only commands excluded from `--json` support are:

- `ord completions` (writes raw shell completion scripts);
- `ord git lfs` and `ord git submodule` (pass-through Git commands; `ord git <colocate|sync|clone|fetch|pull|push|remote|mapping|setup-signing|sparse>` support `--json`).

Each successful `ordinality.cli.v1` command writes exactly one minified JSON object, terminated by a newline, to standard output:

```json
{"schema":"ordinality.cli.v1","command":"verify","ok":true,"data":{}}
```

The `schema` value is `ordinality.cli.v1`. Existing fields and their meanings are stable in this schema. Later releases may add fields; consumers must ignore fields they do not know. A breaking change uses a new schema value.

When one of these commands invoked with `--json` fails—whether during startup (alias expansion, preference loading, argument parsing, or `--json` combined with `--quiet`) or while running—standard output is empty and standard error ends with one error envelope:

```json
{"schema":"ordinality.cli.v1","command":"verify","ok":false,"error":{"kind":"no_repository","message":"..."}}
```

`error.kind` is stable machine-readable data (for example, `invalid_usage` for argument-parsing or `--json`/`--quiet` conflicts, `invalid_config` for malformed preferences or aliases, and `io` for I/O failures). For clap argument-parsing errors and `--json`/`--quiet` conflicts, `invalid_usage` error envelopes also attach `error.clap_kind` (the clap error kind name, such as `"ArgumentConflict"` for `--json` combined with `--quiet`). `message` is a human diagnostic, not a stable field to parse. For pre-parse or parse failures where no known subcommand can be inferred, `command` falls back to `"ord"`. `--help` and `--version` remain non-errors even when combined with `--json`, writing normal text to standard output with exit `0`. When `--json` is active, warnings are included inside `data.warnings` rather than printed to standard error, and commands that do not support JSON output (such as `ord completions` or `ord git lfs`) fail with `error.kind = "json_unsupported"` on standard error (exit `1`).

### Proof commands and `ORD_LEGACY_PROOF_JSON`

`ord proof create --json`, `ord proof warrant --json`, `ord proof show --json`, and `ord proof verify --json` all emit the unified `ordinality.cli.v1` envelope (success on standard output, refusals and incomplete verdicts as structured error envelopes on standard error). To maintain backward compatibility during migration, setting `ORD_LEGACY_PROOF_JSON=1` restores the legacy `pqvcs/proof-create-result/v1`, `pqvcs/proof-verify-result/v1`, `pqvcs/proof-refusal/v1`, and `pqvcs/proof-incomplete/v1` stdout payloads.

See the [Proof bundles and offline hosted controls guide](../guides/proofs-and-hosted.md) for details.

### Exit statuses

Exit statuses across the CLI are:

- `0`: success (including accepted proofs in `ord proof create` and `ord proof verify`);
- `1`: the command failed (including verification failure, repository errors, alias/preference load errors, structured refusals from `ord proof create` or `ord proof verify`, `json_unsupported` errors, and I/O errors in `--json` mode), or effective differences were detected by `ord diff --exit-code`;
- `2` / `64`: command-line usage error (`64` (`EX_USAGE`) for `ord proof verify` argument-parser errors; `2` for general CLI usage errors and `--json` with `--quiet` conflicts; emits an `ordinality.cli.v1` `invalid_usage` envelope on stderr when `--json` is active), or `2` when `ord diff --check` reports whitespace or conflict-marker findings;
- `3`: `IncompleteProof` verdict from `ord proof verify` (missing dependency objects or capsule sections);
- `74` (`EX_IOERR`): I/O error while reading inputs in `ord proof verify` in human (non-`--json`) mode.

`ord agent -- <command>...` is an exception after a child command has successfully launched: it exits with the child command's status (or `1` if the child died from a signal) so callers can distinguish child failures. Before the child launches, and for `ord agent <list|show|diff|compare|promote|policy|close|watch|review|checkpoint|rollback>`, `ord agent` uses the standard `0`/`1`/`2` rules.

## Command reference

### Global flags

Every command accepts these global options before or after the subcommand:

- `-C <path>`: run as if `ord` were started in `<path>` (Git-style). May be repeated; each `-C` path is resolved relative to the previous one, and both repository-relative and external relative paths resolve against the effective `-C` directory.
- `-R <path>` / `--repository <path>`: target the repository at `<path>` (Jujutsu-style) without changing how external relative paths (such as `PQVCS_KEY_DIR` or proof bundle output paths) resolve against the caller's working directory.
- `--color <when>`: when to emit ANSI color in human-readable output: `auto` (default; enables color on interactive terminals unless disabled by environment), `always`, or `never`. Color is always disabled for `--json` output.
- `--no-pager`: write output directly to standard output without spawning a pager.
- `--time <format>`: timestamp format for human-readable output: `relative` (human-friendly relative ages such as `5m ago`, `3h ago`, or `YYYY-MM-DD`) or `utc` (exact UTC RFC 3339 timestamps `YYYY-MM-DDTHH:MM:SSZ`). Defaults to `relative` on interactive terminals and `utc` when output is redirected.
- `--json`: write one minified `ordinality.cli.v1` JSON envelope instead of human prose (mutually exclusive with `-q`/`--quiet`; see [`ordinality.cli.v1` envelope commands](#ordinalitycliv1-envelope-commands) for excluded commands).
- `--non-interactive`: disable interactive prompts and editor launches; fail fast or use non-interactive defaults.
- `--lock-timeout <DURATION>`: maximum time to wait for the repository lock (accepts `ms`, `s`, or `m` suffixes, or bare milliseconds, such as `500ms`, `10s`, or `2m`).

Passing both `-C` and `-R`/`--repository` is a usage error (exit status `2`). Passing both `--json` and `-q`/`--quiet` is also a usage error (exit status `2`).

Every command also accepts mutually exclusive verbosity flags:

- `-q` / `--quiet`: suppress non-error warnings and advisory output.
- `-v` / `--verbose`: emit additional diagnostic context on standard error.

Passing both `-q`/`--quiet` and `-v`/`--verbose` is a usage error (exit status `2`).

### `ord init [--git | --no-git] [--strict] [--sha512] [<directory>]`

Creates a repository in `<directory>`, or in the current directory when `<directory>` is omitted. Missing parent directories are created automatically; an existing non-directory path is rejected with an I/O error.

Defaults:

- Git colocation enabled (`--git` is the default when a usable Git 2.34+ is available; see the [Git colocation user guide](../m3/README.md));
- SHA-384 object IDs;
- the default composite signature profile.

Flags:

- `--git`: explicitly enable Git colocation (the default; mutually exclusive with `--no-git`).
- `--no-git`: opt out of Git colocation and create a standalone Ordinality repository.
- `--sha512`: use SHA-512 for object IDs.
- `--strict`: use the strict profile, ML-DSA-87 only.

The command builds `.ord` inside a temporary `.ord-init-<random>` directory, then renames it to `.ord`. It records the init operation and takes the first snapshot.

If `.ord` already exists, nothing outside the temporary directory is changed, the temporary directory is removed, and the command reports that the repository exists.

The first time `ord` needs your device key, it creates the key without prompting and prints this notice once:

```text
Created device key <Key_ID> (stored in <key-store directory>)
```

The private key is not stored in the repository. See [Device keys and backups](#device-keys-and-backups).

### `ord status [--no-snapshot] [--json]`

Snapshots the working copy, then shows the working-copy change and its parent.

Pass `--no-snapshot` to inspect the working copy under a shared read lock without recording a snapshot operation, accessing the device signing key, or writing to `.ord/` or `.git/`. Unsaved working-copy edits are scanned into an ephemeral in-memory overlay so the output still reflects live disk state.

Changed paths are listed as `added`, `modified`, `deleted` or `kind changed`. A modified file whose bytes differ only in CRLF against LF line endings is labeled `(line endings only)`. The output also lists every conflict, every unmaterialized path with its reason, every pending path with its reason, files too large to add automatically, rescues and portability warnings. In a colocated repository it also lists submodules that are not at their recorded commit (`submodules (read-only; ord never writes them):`, with the `git submodule update` command to run) and Git LFS pointer files whose object is absent from `.git/lfs/objects` (`lfs objects missing (pointer kept as is):`, with `git lfs pull`). Ord never writes a submodule path and never fetches an LFS object.

A file too large to add automatically is shown with the command that adds it:

```console
ord save --include <path>
```

A rescue line has this form:

```text
rescued <n> files into <Change_ID prefix>
```

An unmaterialized path is still in history. It could not be written on this disk. A pending path is still at its old content. The next command retries it.

Pass `--json` to emit the `ordinality.cli.v1` JSON envelope with `"command":"status"`. The `data` object contains `working_copy`, `working_copy_prefix`, `parent`, `parent_prefix`, `changes`, `conflicts`, `unmaterialized_paths`, `pending_paths`, `too_large`, `rescues`, `portability_warnings`, `git` (`null` in standalone repositories, or an object with `status` `"active"`, `"unavailable"`, or `"ownership_refused"`), `bisect` (`null`, or an active bisect session object with `state` `"isolated"`, `"in_progress"`, or `"ambiguous"`, `original_revision`, `original_revision_prefix`, `current`, `current_prefix`, `culprit`, `culprit_prefix`, `bad`, `bad_prefix`, `good_count`, `skipped_count`, and `steps_count`), `rebase` (`null`, or an active paused-rebase object with `state`, `current_head`, `current_head_prefix`, `original_view`, `original_view_prefix`, `remaining_steps`, `continue_command`, and `abort_command`), and `warnings`.

### `ord context [--max-bytes <bytes>] [--log-limit <n>] [--section <section>] [--profile <name>] [--path <path>]... [--json]`

Emits a single read-only, budget-capped repository orientation packet under a shared read lock. `ord context` never takes a working-copy snapshot, never writes to `.ord/` or `.git/`, never touches signing keys, and never reads or exposes `ORD_AGENT_KEY`.

Sections included by default:

- `status`: working-copy changes, conflicts, unmaterialized/pending paths, rescues, portability warnings, colocated Git status, and active bisect/rebase state.
- `diffstat`: per-file line insertions/deletions and summary counts against `@-` (without unified patch hunks).
- `branches`: active branch/HEAD state, linear stack summary, and tracked branch list with upstream status.
- `log`: recent revision summaries starting from `@` (capped by `--log-limit`, default `10`).
- `agent`: active `ord agent` run identity (from `ORD_AGENT_RUN`, if set), resolved guardrail policy (`--profile` selects a named `agent.profile.<name>.*` profile), bounded `dead_runs` (open runs without held active locks), and bounded `recent_runs` (recent ended or closed runs).
- `workspaces`: sibling workspaces sharing the same `.ord` store, active agent runs per workspace, and working-copy staleness.

Flags:

- `--max-bytes <bytes>`: cap the rendered `--json` envelope size in bytes (default `65536`, minimum `512`). When truncation is required, sections are trimmed in deterministic priority order (`identity`, `agent`, `status` with conflicts before changes, `diffstat`, `branches`, `log`, `workspaces`) and `data.budget` reports `max_bytes`, `used_bytes`, `truncated`, `omitted_sections`, `omitted_counts`, and `drill_down` recovery commands.
- `--log-limit <n>`: maximum number of recent revisions to include in `log` (default `10`).
- `--section <section>`: restrict output to specific sections (`status`, `diffstat`, `branches`, `log`, `agent`, `workspaces`; repeatable or comma-separated).
- `--profile <name>`: resolve agent guardrails with the named `agent.profile.<name>.*` profile active.
- `--path <path>`: limit `status` and `diffstat` to matching file or directory paths (repeatable).
- `--json`: emit the `ordinality.cli.v1` JSON envelope with `"command":"context"`.

### `ord diff [-r <rev> | --from <rev> --to <rev>] [-U <n>] [--stat | --name-only | --name-status | --word-diff | -y | --side-by-side | --unified | --tool <tool>] [--syntax <auto|always|never>] [--width <cols>] [--overflow <wrap|truncate>] [-M [N]] [-c [N]] [--exit-code] [--check] [-w | --ignore-all-space] [-b | --ignore-space-change] [--ignore-blank-lines] [--json] [<path>...]`

Shows unified line-level diffs or per-file change summaries under a shared read lock. `ord diff` never takes a persisted working-copy snapshot and never records an operation.

By default, `ord diff` compares `@-` (the working-copy change's first parent, or the empty tree if `@` has no parent) against the live working copy (`@`). Whenever default arguments are used or an endpoint references `@`, unsaved working-copy edits are scanned into an ephemeral in-memory overlay so pre-save diffs reflect disk state without modifying `.ord/` or `.git/`.

Flags:

- `-r <rev>` / `--revision <rev>`: show changes introduced by a single revision compared against its first parent (mutually exclusive with `--from` and `--to`).
- `--from <rev>`: starting revision for the comparison.
- `--to <rev>`: ending revision for the comparison (defaults to `@`).
- `-U <n>` / `--context <n>`: number of unchanged context lines around each unified diff hunk (defaults to `diff.context` or `3`).
- `--stat`: show per-file change kinds and line counts instead of unified hunks (mutually exclusive with `--name-only`, `--name-status`, `--word-diff`, `-y`/`--side-by-side`, `--unified`, `--width`, `--overflow`, `--tool`, and `--check`).
- `--name-only`: show only the paths of changed files instead of unified hunks (mutually exclusive with `--stat`, `--name-status`, `--word-diff`, `-y`/`--side-by-side`, `--unified`, `--width`, `--overflow`, `--tool`, and `--check`).
- `--name-status`: show changed file paths with their status codes (`A`/`M`/`D`/`R`/`C`) instead of unified hunks (mutually exclusive with `--stat`, `--name-only`, `--word-diff`, `-y`/`--side-by-side`, `--unified`, `--width`, `--overflow`, `--tool`, and `--check`).
- `--word-diff`: render inline word-level diffs (`[-old-]{+new+}`) instead of line-only hunks (mutually exclusive with `--stat`, `--name-only`, `--name-status`, `-y`/`--side-by-side`, `--unified`, `--width`, `--overflow`, `--tool`, and `--check`).
- `--syntax <auto|always|never>`: control built-in syntax highlighting on terminal diffs (`auto`, `always`, or `never`; defaults to `diff.syntax` or `auto`).
- `-y` / `--side-by-side`: show changes in a built-in two-column side-by-side layout (falls back to unified below 60 columns; mutually exclusive with `--unified`, `--stat`, `--name-only`, `--name-status`, `--word-diff`, `--tool`, and `--check`).
- `--unified`: show changes in single-column unified layout (overrides `diff.layout=side-by-side`; mutually exclusive with `-y`/`--side-by-side`, `--stat`, `--name-only`, `--name-status`, `--word-diff`, `--width`, `--overflow`, and `--tool`).
- `--width <cols>`: target terminal width in columns for side-by-side output (defaults to `COLUMNS`, terminal width, or `80`; mutually exclusive with `--unified`, `--stat`, `--name-only`, `--name-status`, `--word-diff`, and `--tool`).
- `--overflow <wrap|truncate>`: control how long lines overflow side-by-side panes (`wrap` or `truncate`; defaults to `diff.side_by_side_overflow` or `wrap`; mutually exclusive with `--unified`, `--stat`, `--name-only`, `--name-status`, `--word-diff`, and `--tool`).
- `-M` / `--find-renames [N]`: detect renamed files (optional similarity percentage `0..=100`, default `50`).
- `-c` / `--find-copies [N]`: detect copied files as well as renames (optional similarity percentage `0..=100`, default `50`).
- `--tool <tool>`: launch an external 2-way diff tool (`vimdiff`, `meld`, `kdiff3`, `code`, `smerge`, `opendiff`, `custom`, or `env`); `$ORD_DIFFTOOL` is honored when set (mutually exclusive with `--stat`, `--name-only`, `--name-status`, `--json`, `--word-diff`, `-y`/`--side-by-side`, `--unified`, `--width`, `--overflow`, `--exit-code`, and `--check`).
- `--exit-code`: exit with status `1` if effective differences exist, `0` otherwise (mutually exclusive with `--tool`).
- `--check`: check added lines for trailing whitespace, space-before-tab indentation, and conflict markers, exiting with status `2` on findings (mutually exclusive with `--tool`, `--stat`, `--name-only`, `--name-status`, `--word-diff`, and `-y`/`--side-by-side`).
- `-w` / `--ignore-all-space`: ignore all whitespace when comparing lines.
- `-b` / `--ignore-space-change`: ignore changes in the amount of whitespace.
- `--ignore-blank-lines`: ignore changes whose lines are all blank.
- `--json`: emit the `ordinality.cli.v1` JSON envelope with `"command":"diff"` and `data` containing `from`, `to`, `files`, and `summary` (omitting patch text when combined with `--stat`).
- `<path>...`: optional file or directory path filters relative to the current working directory.

### `ord show [<rev>] [-U <n>] [--stat] [--word-diff] [-M] [-c] [--json] [<path>...]`

Shows a single revision's metadata, verified signer provenance, and unified diff against its first parent (or the empty tree for a root revision) under a shared read lock. `ord show` never mutates `.ord/` or `.git/`; when `<rev>` is omitted or references `@`, unsaved working-copy edits are scanned into an ephemeral in-memory overlay.

Flags:

- `<rev>`: revision to inspect (defaults to `@`).
- `-U <n>` / `--context <n>`: number of unchanged context lines around each unified diff hunk (default `3`).
- `--stat`: show per-file change kinds and line counts instead of unified hunks.
- `--word-diff`: render inline word-level diffs (`[-old-]{+new+}`).
- `-M` / `--find-renames [N]`: detect renamed files (default similarity threshold `50%`).
- `-c` / `--find-copies [N]`: detect copied files (default similarity threshold `50%`).
- `--json`: emit the `ordinality.cli.v1` JSON envelope with `"command":"show"` containing revision metadata, provenance, `files`, and `summary`.
- `<path>...`: optional file or directory path filters relative to the current working directory.

### `ord save [-m <message>] [--message <message>] [--include <path>...] [--allow-empty] [--amend | --fixup <rev> | --squash <rev>] [--no-verify] [-p | --patch] [<path>...]`

Describes the current working-copy change and starts a new working-copy change on top of it. The new change starts with the same tree and no description; it is empty in the sense that nothing has changed since the save.

Flags:

- `-m <message>` or `--message <message>`: the description.
- `--include <path>...`: add these files whatever their size.
- `--allow-empty`: save even when the tree equals the parent's tree.
- `--amend`: rewrite the previous saved change (`@-`) while preserving its `Change_ID` and recording the previous revision in `predecessors` (visible in `ord evolog`). If `-m` is omitted, keeps the previous description.
- `--fixup <rev>`: create a `fixup! <subject>` change targeting `<rev>` for `ord rebase --autosquash` without launching an editor (conflicts with `--squash` and `--amend`).
- `--squash <rev>`: create a `squash! <subject>` change targeting `<rev>` for `ord rebase --autosquash`, pre-populating the editor when interactive without `-m`/`-F` (conflicts with `--fixup` and `--amend`).
- `--no-verify`: skip pre-save hooks (allowed for human device signers only; refused in `ord agent` runs).
- `-p` / `--patch` (aliases `-i` / `--interactive`): interactively select individual hunks to include in the saved change; unselected hunks remain in the working copy.
- `<path>...`: optional file or directory paths to save; unsaved edits in other paths remain in the working copy.

When `main` is unset, or still points at the saved change's parent, the same save operation moves `main` to the saved revision.

On success the output is:

```text
saved <Change_ID>
```

or, with a message:

```text
saved <Change_ID>: <message>
```

If there is nothing to save and `--allow-empty` was not given, the command records nothing and fails with:

```text
ord: nothing to save
```

### `ord restore [--from <revision>] [-p | --patch] [--hunk <SPEC>...] [--expected-tree <TREE>] [-n | --dry-run] [-f | --force] [--json] [<path>...]`

Takes paths or selected diff hunks from another revision and checks them out.

Without paths or hunk selectors, it restores every path. With paths, it restores only those paths. Paths are relative to where you run the command. The default revision is `@-`, the parent of the working-copy change.

Arguments and flags:

- `--from <revision>`: revision to take files or hunks from (default `@-`, the parent).
- `-p` / `--patch`: interactively select individual diff hunks to restore (conflicts with `--hunk`).
- `--hunk <SPEC>`: non-interactively select hunks to restore (`<path>:<indices>`, for example `src/lib.rs:1,3`; repeatable; conflicts with `-p`/`--patch`).
- `--expected-tree <TREE>`: expected working-copy tree hash (or prefix); fails with a refresh hint if the working copy is stale.
- `-n` / `--dry-run`: preview what restore would change without modifying the repository or working copy.
- `-f` / `--force`: allow restore during an active Git operation (overrides the Git-operation guard).
- `--json`: emit a single `ordinality.cli.v1` JSON envelope (`"command":"restore"`, payload schema `pqvcs/restore/v1`).

Revision names are:

- `@`: the working-copy change's current revision;
- any local branch name in the current view (such as `main`, `topic`, `fix-auth`, or `parked:HEAD:1`); exact branch names are matched before suffix parsing and prefix matching;
- a unique Change_ID prefix of at least 4 letters from `k` through `z`;
- a unique revision digest prefix of at least 6 lowercase hex digits, optionally prefixed with the repository hash name and a colon, such as `sha384:`;
- parent and ancestor offsets appended to any base revision: repeated `-` suffixes (such as `@-`, `@--`, `topic-`) or `~<n>` offsets with `n >= 1` (such as `@~2`, `main~3`, `topic~2`), each stepping along first parents.

A successful restore prints one line per path:

```text
restored <path>
```

or, for every path:

```text
restored all paths
```

Before checkout replaces or removes disk content that is not already recorded, `ord` stores that content in a rescue revision. Output then includes:

```text
rescued <n> files into <Change_ID prefix>
```

Use the shown prefix to get a rescued path back:

```console
ord restore --from <Change_ID prefix> <path>
```

Restore can also print `unmaterialized <path>` and `pending <path>` lines when checkout cannot write a path now.

### `ord clean [--dry-run | -n] [--force | -f] [--ignored] [--too-large] [--json] [<path>...]`

Previews or removes ignored and oversized (`too_large`) untracked working-copy artifacts without touching tracked files, `.ord/`, `.git/`, nested repositories, or `WcState` unmaterialized/pending paths.

- Without `--force` (`-f`), `ord clean` defaults to dry-run preview mode (`--dry-run`) and deletes nothing.
- Pass `--force` (`-f`) to delete matching files and empty parent directories; restrict the category with `--ignored` or `--too-large`, or scope to specific `<path>...` prefixes.
- Supports `--json` for `ordinality.cli.v1` structured output.

### `ord shelve <push | list | show | apply | pop | drop>`

Compatibility alias that delegates to the unified signed `ord stash` operation log (`.ord/oplog`) to park and reapply uncommitted working-copy edits as named stashes without creating a saved revision or running `pre-save` hooks, while preserving read/show/apply/pop/drop compatibility for legacy `.ord/shelves/<name>.json` files.

Subcommands:

- `ord shelve push <name> [-m <message>] [--force] [--dry-run | -n] [<path>...]`: delegates to `ord stash push --name <name>`, recording a signed `stash_push` operation in `.ord/oplog` and restoring the shelved paths (or whole tree) to `@-`.
- `ord shelve list [--json]`: delegates to `ord stash list`, listing active signed stashes (newest first) plus any legacy `.ord/shelves/<name>.json` entries.
- `ord shelve show <name> [--stat] [-U <N>] [--json]`: delegates to `ord stash show <name>`, displaying metadata and the diff between the stash's base tree and stashed tree (supporting both signed stashes and legacy `.ord/shelves/<name>.json` files).
- `ord shelve apply <name> [--force] [--dry-run | -n]`: delegates to `ord stash apply <name>`, reapplying the stash onto the working copy using 3-way merge while keeping the entry intact. Overlapping edits are recorded as `EntryKind::Conflict` entries resolvable via `ord resolve`.
- `ord shelve pop <name> [--force] [--dry-run | -n]`: delegates to `ord stash pop <name>`, reapplying the stash using 3-way merge and marking the stash popped (or removing a legacy `.ord/shelves/<name>.json` file) only when the merge is conflict-free; if conflicts occur, the entry is preserved for recovery.
- `ord shelve drop <name> [--force] [--dry-run | -n]`: delegates to `ord stash drop <name>`, recording a signed `stash_drop` operation reversible with `ord undo` (or removing a legacy `.ord/shelves/<name>.json` file) so subsequent `ord gc` runs can reclaim unreferenced objects.

Active stashes and legacy shelves are local-only (never exported to Git) and are treated as reachability roots by `ord gc`. Mutating `ord shelve` operations refuse to run during an active Git operation unless `--force` is passed.

### `ord apply [-p <N>] [--include <glob>] [--exclude <glob>] [--directory <root>] [--reverse] [--check] [--dry-run | -n] [--3way] [--save [-m <message>] [--no-verify]] [--force] [--json] [<patch>...]`

Applies one or more unified diff patches natively to the working copy without spawning external `patch(1)` or `git apply` processes. Pass `-` or omit `<patch>` to read from standard input.

Flags:

- `-p <N>` / `--strip <N>`: strip `<N>` leading path components from patch paths (default `1`).
- `--include <glob>`: only apply changes to files matching `<glob>` (repeatable; `--exclude` takes precedence).
- `--exclude <glob>`: skip changes to files matching `<glob>` (repeatable; takes precedence over `--include`).
- `--directory <root>`: prepend `<root>` subdirectory prefix to all patch paths before filtering and applying.
- `--reverse`: apply hunks in reverse (invert additions, deletions, and file creation/deletion). Note that `-R` is reserved for the global `--repository` flag.
- `--check` / `-n` / `--dry-run`: simulate patch application under a read lock without mutating `.ord` or writing to disk.
- `--3way`: when a hunk does not match exactly, synthesize a 3-way merge and record unresolved hunks as `EntryKind::Conflict` entries resolvable with `ord resolve` instead of writing `.rej` or `.orig` files.
- `--save` (with optional `-m` / `--message <message>` and `--no-verify` for human device signers): describe and save the applied change in a single signed save operation that `ord undo` reverses cleanly.
- `--force`: allow apply during an active Git operation.
- `--json`: emit a machine-readable JSON envelope (`ordinality.cli.v1`) with file statuses, hunk counts, conflict paths, and operation IDs.

Every target path is validated before any mutation (rejecting absolute paths, `..` traversal, NUL bytes, `.ord`/`.git` aliases, Windows-unportable names, and out-of-scope agent delegation paths).

### Formatting revisions with `ord fix`

`ord fix [-s <revset> | -r <revset>] [--include-unchanged-files] [--tool <name>] [-n | --dry-run] [--force] [--json]` runs configured stdin-to-stdout formatters across matching regular files in mutable revisions, rebases non-targeted descendants, updates the working copy, and syncs colocated Git refs in one atomic signed rebase operation (reversible with `ord undo`; see also the [Revision integration and conflict resolution guide](../guides/integration-and-conflicts.md)). Without `--dry-run`, `ord fix` opens the repository with an exclusive write lock and snapshots the working copy first; with `-n` / `--dry-run`, it opens the repository with a shared read lock and modifies nothing.

Flags:

- `-s <revset>` / `--source <revset>`: format the specified revision(s) and their mutable descendants (mutually exclusive with `-r`/`--revset`; repeatable).
- `-r <revset>` / `--revset <revset>`: format the exact revision(s) matched by `<revset>` without expanding descendants (mutually exclusive with `-s`/`--source`; repeatable).
- `--include-unchanged-files`: format all matching regular files in each target revision's tree instead of only files changed relative to each revision's parent(s).
- `--tool <name>`: run only the named configured formatter tool(s) (repeatable).
- `-n` / `--dry-run`: preview planned formatting changes under a shared read lock without modifying `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
- `--force`: allow fixing while a colocated Git operation is in progress.
- `--json`: emit the `ordinality.cli.v1` JSON envelope (`"command":"fix"`) with `data.schema` set to `"pqvcs/fix/v1"`, containing `dry_run`, `noop`, `op_id`, `tools_used`, `cache_hits`, `tool_invocations`, `formatted_file_count`, `rewritten_count`, `error_count`, `rewritten_revisions`, `errors`, and `conflicts`.

Formatter tools are configured via layered preferences (`ord config set`):

- `fix.tool.<name>.command`: stdin-to-stdout formatter command line (supports optional `$path` placeholder).
- `fix.tool.<name>.patterns`: comma-separated repository-relative path globs (for example `**/*.rs`).
- `fix.tool.<name>.enabled`: `true` or `false` (defaults to `true`).
- `fix.default_revset`: default revset when neither `-s` nor `-r` is passed (defaults to `mutable() & ancestors(@)`).

Revisions matching `immutable()` are refused before mutating any state. Symlinks, binary or non-UTF-8 files, and conflicted tree entries are skipped safely. Identical file blobs across a stack invoke each matching formatter once via in-memory content-addressed caching, and non-zero formatter exits leave that file unchanged while reporting stderr.

### `ord undo [--op <Op_ID prefix> [--selective] | --run <Run_ID prefix> [--stat] [--patch] | -r <rev> [--parent <N>]] [-i | --interactive] [-y | --yes] [-n | --dry-run] [-f | --force] [--exclude <path>...] [--json] [<path>...]`

Takes back one step, files included, or reverses a specific operation, agent run, or revision.

Flags:

- `--op <Op_ID prefix>`: target the named operation instead of the most recent undoable operation (mutually exclusive with `--run` and `-r`/`--revision`).
- `--selective`: undo only the target operation's file changes via 3-way merge while keeping newer operations (requires `--op`; mutually exclusive with `--run` and `-r`/`--revision`).
- `--run <Run_ID prefix>`: undo one agent run's file changes while keeping later work where possible (mutually exclusive with `--op` and `-r`/`--revision`; see [`ord undo --run`](#ord-undo---run-run_id-prefix--y----yes--n----dry-run--f----force---stat---patch---exclude-path---json-path)).
- `-r <rev>` / `--revision <rev>`: undo a single revision's file changes via 3-way merge while keeping later edits (mutually exclusive with `--op` and `--run`).
- `--parent <N>`: 1-based parent index to reverse against when `-r`/`--revision` names a merge revision (requires `--revision`).
- `-y` / `--yes`: apply an `--op`, `--selective`, `--run`, or `--revision` undo without prompting `[y/N/d/s]` for interactive confirmation (required in `--json` or non-interactive mode, which otherwise fails with `NeedsYes` / `confirmation_required`).
- `-n` / `--dry-run`: preview what `ord undo` would change under a read lock without modifying the repository or working copy.
- `-f` / `--force`: allow undo while a colocated Git operation is in progress.
- `--stat`: show per-file diffstat in the undo preview or summary.
- `-p` / `--patch`: show unified diff patches in the undo preview or summary.
- `-i` / `--interactive`: without a target flag, opens an interactive operation picker from the operation log; with `--selective`, `--run`, or `-r`/`--revision`, interactively selects individual diff hunks to undo (cannot be combined with `--op` unless `--selective` is also passed; conflicts with `--hunks`, `--dry-run`, and `--json`).
- `--hunks <path>:<indices>`: non-interactively select hunks to undo (repeatable; requires `--selective`, `--run`, or `-r`/`--revision`).
- `--exclude <path>...`: exclude file or directory paths when undoing with `--selective`, `--run`, or `-r`/`--revision` (repeatable).
- `<path>...`: undo only these file or directory paths when undoing with `--selective`, `--run`, or `-r`/`--revision`.
- `--json`: emit the `ordinality.cli.v1` JSON envelope.

Without `--op`, the target is the most recent snapshot, save, restore or undo-by-agent-run operation that is not already undone. Running `ord undo` again takes back the next earlier one. Init, run start, run end, rescue and run closed operations are not plain undo targets.

A save you make while files changed is two operations, the automatic snapshot and then the save, so it takes two undos. The first `ord undo` takes back the save, its message and its branch move, and the files stay on disk. The second `ord undo` takes back the snapshot, and the files go back to how they were before.

```console
echo bad > bad.txt
ord save -m bad
ord undo
ord undo
```

After the first `ord undo`, `bad.txt` is still there. After the second, `bad.txt` is gone. `ord log --ops` shows the snapshot and the save as two operations.

With `--op`, the target is the named operation:

```console
ord undo --op <Op_ID prefix>
```

Use `ord log --ops` to see operation IDs, or run bare `ord undo -i` / `ord undo --interactive` to pick an operation interactively from the operation log. The undo restores the view from before that operation and checks out its working-copy tree. Before applying, `ord undo --op` prints a confirmation preview (with optional `--stat` or `-p`/`--patch` output) and prompts `[y/N/d/s]` (`y`/`yes` to apply, `N` to cancel, `d`/`diff` to inspect the unified patch, `s`/`stat` to inspect the diffstat) unless `-y`/`--yes` is passed. In `--json`, non-interactive, or agent-run modes, omitting `-y`/`--yes` fails closed with `NeedsYes` (`confirmation_required`).

Undoing an undo is the redo form. Run `ord undo --op <the undo operation's Op_ID prefix>` (with `-y`/`--yes` in non-interactive or `--json` mode). That restores the state the earlier undo replaced and clears that undo's marks. Later plain undos can then take the redone operations back again.

Undo never removes an operation, revision or object. It records a new operation and prints a short summary (plus `--stat` or `-p`/`--patch` output when requested; with `--op`, it prints the confirmation preview before applying unless `-y`/`--yes` is passed). If there is nothing to undo, it records nothing and fails with:

```text
ord: nothing to undo
```

### `ord redo [--dry-run | -n] [--force]`

Reverses the most recent `ord undo` operation, restoring the view and working-copy tree it replaced.

Flags:

- `-n` / `--dry-run`: preview what `ord redo` would change under a read lock without modifying the repository or working copy.
- `--force`: allow redo while a colocated Git operation is in progress.

Running `ord redo` repeatedly steps forward through consecutive `ord undo` operations. Recording a new view-changing operation (such as saving or snapshotting new edits) supersedes earlier undos, so `ord redo` then fails with:

```text
ord: nothing to redo
```

Like `ord undo`, `ord redo` never deletes operations, revisions, or objects; it records a new signed undo operation targeting the undone step and clears its undo marks.

### `ord agent [--profile <name>] [--name <name>] [--hours <h> | --ttl <duration>] [--timeout <duration>] [--on-scope-violation <revert|keep|prompt>] [--scope <glob>]... [--deny-path <glob>]... [--max-files <n>] [--max-lines <n>] [--max-bytes <n>] [-m <text>] [--no-default-deny] [--allow-expired-exit] [--isolated] [--workspace <name>] [--base <rev>] -- <command>...`

Runs one command, normally a coding agent, under a key made for that one run.

Flags and defaults:

- `--profile <name>`: activate a named guardrail profile defined in user-global or repository-local preferences (`agent.profile.<name>.*`).
- `--name <name>`: the workload becomes `local:<name>`. Defaults to the configured `agent.default_name` preference or `agent`. The name must be 1 to 64 printable ASCII bytes.
- `--hours <h>`: the delegation lasts this many hours (backward-compatible alias for `--ttl`; conflicts with `--ttl`). Defaults to the configured `agent.default_hours` preference or `8`. The allowed range is 1 to 168.
- `--ttl <duration>`: how long the agent's delegation lasts, supporting `s`, `m`, and `h` units from `1s` to `168h` (conflicts with `--hours`; defaults to the configured preference or `8h`).
- `--timeout <duration>`: maximum wall-clock runtime for the child command, supporting `s`, `m`, and `h` units (for example `30s`, `15m`, `2h`).
- `--on-scope-violation <revert|keep|prompt>`: action when the run ends with out-of-scope edits (`revert`, `keep`, or `prompt`; defaults to the configured preference or `revert`). In `prompt` mode on an interactive terminal, prompts to approve under the local device key, revert, or keep on disk (falling back to `revert` when non-interactive).
- `--scope <glob>`: allowed repository-relative path glob(s) (repeatable; defaults to the configured `agent.default_scope` preference or `**`).
- `--deny-path <glob>`: denied repository-relative path glob(s) overriding `--scope` (repeatable; merged additively with configured `agent.deny_paths`).
- `--max-files <n>`: maximum number of changed files allowed in the run (positive integer; defaults to the configured `agent.default_max_files` preference or unbounded).
- `--max-lines <n>`: maximum total added plus deleted lines allowed across regular files in the run (positive integer; defaults to the configured `agent.default_max_lines` preference or unbounded).
- `--max-bytes <n>`: maximum total diff byte size allowed in the run (positive integer; defaults to the configured `agent.default_max_bytes` preference or unbounded).
- `-m <text>` / `--message <text>`: optional human-readable description or task label for this agent run (1 to 4096 UTF-8 bytes).
- `--no-default-deny`: clear inherited preference and profile deny paths for this run only.
- `--allow-expired-exit`: preserve the child process exit status even if the delegation expires before the run closes.
- `--isolated`: provision an ephemeral managed secondary workspace under `.ord/agent-workspaces/<name>` (and a linked Git worktree when colocated), run the child command inside it, and leave the caller's working copy untouched (rolling back the workspace if child launch fails).
- `--workspace <name>`: custom name for the isolated workspace (requires `--isolated`; defaults to `agent-<run_prefix>`).
- `--base <rev>`: base revision revset for the isolated workspace (requires `--isolated`; defaults to `@-`, or the initial root).
- `--sandbox <strict|workspace|off>`: native OS sandbox enforcement mode (`workspace` by default; `strict` restricts reads to system directories, active workspace, `.ord`, and `--allow-read`; `off` disables OS sandboxing and env scrubbing). Fails closed if the host OS cannot enforce the requested mode.
- `--network <off|allowlist|host>`: outbound network policy (`off` by default in sandboxed runs; `allowlist` proxies only `--allow-host` targets; `host` allows unrestricted host networking).
- `--allow-host <host[:port]>`: allowed outbound host (and optional port) when `--network allowlist` is active (repeatable; merged additively with `agent.network_allowlist`).
- `--allow-read <path>`: extra host path allowed for read-only access under `--sandbox strict` (repeatable; merged with `agent.allow_read`).
- `--allow-write <path>`: extra host path allowed for read-write access under `--sandbox workspace` or `strict` (repeatable; merged with `agent.allow_write`).
- `--allow-env <VAR>`: host environment variable name to pass through environment scrubbing in sandboxed modes (repeatable; merged with `agent.allow_env`).
- `--run-id-file <path>`: write the 32-character lowercase hex run ID (followed by a newline) to `<path>` immediately after `RUN_START` succeeds and before spawning the child command.

Example:

```console
ord agent --name coder --hours 2 --scope "src/**" --deny-path "src/secrets/**" -m "refactor parser" -- ./run-agent.sh
```

The command after `--` runs with its normal input, output and error. `ord agent` adds two environment variables:

- `ORD_AGENT_RUN`: the 32-digit hex Run_ID;
- `ORD_AGENT_KEY`: the secret agent key text.

The agent key is generated in memory. It is never written to disk. Your device key signs a delegation for it before the run starts. The delegation is stored at:

```text
.ord/runs/<Run_ID hex>/delegation
```

The run's active lock is:

```text
.ord/runs/<Run_ID hex>/active
```

The delegation covers this repository, the resolved path scope (default `**`, narrowed by `--scope` and `--deny-path` guardrails), the land action, and the time window from the run start through the chosen number of hours.

When `ord` runs inside the agent's environment, its operations are signed by the agent key and name the delegation and Run_ID. If only one environment variable is set, if the key does not match the delegation, or if the time is outside the delegation window, `ord` refuses to run and records nothing.

When the command exits, `ord agent` snapshots and records the run end as the agent, drops the key, and exits with the command's exit status. If the command died from a signal, the exit status is 1. If the delegation expired during the run, `ord agent` records no end operation and prints:

```text
ord: the agent run's delegation expired; recording no end operation
```

Do not treat agent attribution as containment. The agent key is in the environment of the agent's process tree. A process running as the same OS user can also read your device key file. Local agent attribution is cooperative in this preview. Real containment needs a sandbox without access to the key directory.

### `ord agent` subcommands: `list`, `show`, `diff`, `policy`, `close`, `watch`, `review`, `checkpoint`, `rollback`, `compare`, and `promote`

In addition to running a child command, `ord agent` provides eleven subcommands (`list`, `show`, `diff`, `policy`, `watch`, `checkpoint list`, and `compare` are read-only under a shared read lock with no working-copy snapshot; `close`, `checkpoint`, `rollback`, and `promote` acquire an exclusive write lock unless `-n`/`--dry-run` is passed; `review` prompts lock-free before acquiring a write lock unless `-n`/`--dry-run` is passed):

- `ord agent list [-n <count>] [--status <active|ended|closed|dead>] [--failed] [--json]`: lists recorded agent runs newest first. Use `-n <count>` to limit results, `--status` to filter by lifecycle status (`active`, `ended`, `closed`, or `dead`), `--failed` to show only runs that exited with a non-zero exit code, and `--json` for `ordinality.cli.v1` output.
- `ord agent show <Run_ID prefix> [--stat] [--patch] [--json]`: shows metadata, delegation details, lifecycle status, recorded checkpoints, and changed files for a single agent run identified by a unique `Run_ID` hex prefix. Pass `--stat` for per-file change kinds and line counts, `--patch` for unified diffs, and `--json` for `ordinality.cli.v1` output.
- `ord agent diff <Run_ID prefix> [--stat] [--json] [<path>...]`: shows unified diffs (or per-file line counts with `--stat`) for one agent run, optionally filtered by `<path>...`. Pass `--json` for `ordinality.cli.v1` output.
- `ord agent policy [--profile <name>] [--json]`: shows the resolved effective agent guardrails (name, hours, TTL, timeout, `on_scope_violation`, `remote_actions`, allowed scope, and deny paths) together with the source layer (`default`, `global`, `local`, or named profile) for each value. Pass `--profile <name>` to preview a specific profile and `--json` for `ordinality.cli.v1` output.
- `ord agent close (<Run_ID prefix> | --all) [--snapshot] [--json]`: explicitly closes one dead agent run identified by `<Run_ID prefix>`, or all dead agent runs with `--all` (`<Run_ID prefix>` and `--all` are mutually exclusive; one is required). By default records a zero-revision `run closed` operation; pass `--snapshot` to snapshot the current working copy into the `run closed` operation, and `--json` for `ordinality.cli.v1` output.
- `ord agent watch [<Run_ID prefix>] [--interval <DURATION>] [--stat] [--patch] [--json]`: watches an active agent run read-only (taking a shared read lock per poll cycle, released between intervals) and streams live uncommitted working-copy file changes and scope annotations against the run's starting view until the run ends. Omit `<Run_ID prefix>` to follow the sole active run, pass `--interval` (default `500ms`) to adjust polling cadence, `--stat` or `--patch` for diff details, and `--json` for newline-delimited JSON events.
- `ord agent review <Run_ID prefix> [--exclude <path>...] [--save] [-m | --message <text>] [-n | --dry-run] [--json] [<path>...]`: interactively reviews files and hunks changed by a finished agent run with a keep-oriented prompt (`y`, `n`, `s`, `e`, `u`, `q`), reverts rejected changes via a Device-signed `UNDO_RUN` operation (3-way merging or recording conflicts if later human edits exist), and optionally records a Device-signed `SAVE` revision when `--save` or `-m`/`--message` is supplied. Pass `-n`/`--dry-run` (optionally with `--json`) to preview reviewable files and change counts without modifying the repository or working copy.
- `ord agent checkpoint <name> [-m | --message <text>] [--json]` / `ord agent checkpoint list [--json]`: inside an active agent run, saves a named local checkpoint under `.ord/runs/<run_id>/checkpoints` referencing a standard snapshot (or the current run operation when clean) without creating saved revisions in the DAG. Use `list` (optionally with `--run` for another run) to inspect recorded checkpoints.
- `ord agent rollback (<name> | --to-start) [--run <prefix>] [-y | --yes] [-n | --dry-run] [--stat] [-p | --patch] [-f | --force] [--json]`: restores the working copy to a named checkpoint or to the run's `run start` state by appending a forward operation-restore record. Before applying, it prints a tree-transition preview (with optional `--stat` diffstat or `-p`/`--patch` unified diffs) and prompts `[y/N/d/s]` (`y`/`yes` to apply, `N` to cancel, `d`/`diff` for patch, `s`/`stat` for diffstat) unless `-y`/`--yes` is passed; in `--json` or non-interactive mode (including inside active agent runs), omitting `-y`/`--yes` fails with `NeedsYes` (`confirmation_required`). Pass `-n` / `--dry-run` to preview the file diff without mutating disk or operation-log state, or `-f` / `--force` to override the active Git-operation guard.
- `ord agent compare <Run_ID prefix> <Run_ID prefix>... [--stat] [--patch] [--path <path>...] [--json]`: compares two or more recorded agent runs side by side under a shared read lock without modifying `.ord/` or the working copy. Resolves each run's actual workspace working-copy tree, reports status, exit codes, timeout state, duration, checkpoints, base-view alignment, diffstats, and file overlap (shared vs. unique paths), and emits deterministic `ordinality.cli.v1` JSON when `--json` is passed.
- `ord agent promote <Run_ID prefix> [--save] [-m | --message <text>] [--discard <Run_ID prefix>...] [--keep-workspaces] [-n | --dry-run] [-f | --force] [--json]`: promotes a finished winning agent run's output tree into the current workspace. When the target workspace still matches the run's start `base_tree`, applies the winning tree directly via a forward Device-signed `OP_RESTORE` transaction; when `current_tree` has drifted from `base_tree`, runs a deterministic 3-way tree merge by default (writing the merged revision via `RESTORE`) and records overlapping edits as `pqvcs/conflict/v1` conflict entries resolvable with `ord resolve`. Optionally records a Device-signed `SAVE` revision when `--save` or `-m`/`--message` is supplied, refusing `--save` if unresolved conflicts remain (re-run without `--save`, resolve with `ord resolve`, and then run `ord save`). Pass `-f`/`--force` to bypass the 3-way drift merge (restoring the winning snapshot verbatim and overwriting drifted edits) in addition to overriding the active Git-operation guard. Marks losing runs discarded in local `.ord/runs/<run_id>/metadata` via `--discard` without mutating signed history. After promotion succeeds, automatically removes ephemeral workspaces created by `ord agent --isolated` for the promoted and `--discard` runs unless `--keep-workspaces` is passed; user-managed workspaces created with `ord workspace add` are never deleted. Pass `-n`/`--dry-run` to preview writes, removals, discard targets, and ephemeral workspace cleanups without acquiring a write lock or modifying `.ord/`.

### Ctrl-C and the run closed case

Ctrl-C usually reaches the whole foreground process group. The `ord agent` wrapper can die with the agent before it records the run end. The agent key is then gone.

The next writing command checks each run with a start operation and no end or run closed operation. If the run's `active` lock is still held, the run is alive and is left alone. If the lock can be taken, the wrapper is dead. A device-mode writing command snapshots the current files and records a Device-signed run closed operation using its current Device_Key. An agent-mode writer can do the same only when its own delegating Device_Key is already available in its key store. Neither case requires the dead run's original delegating device. The second input is the dead run's start operation. Otherwise the agent-mode command fails closed with the dead-run recovery error; run a writing `ord` command outside the agent first.

Undo by run counts that run closed snapshot as part of the run. In `ord log --ops`, its type is shown as:

```text
run closed
```

### `ord undo --run <Run_ID prefix> [-y | --yes] [-n | --dry-run] [-f | --force] [--stat] [--patch] [--exclude <path>...] [--json] [<path>...]`

Reverts one agent run's file changes while keeping later work where possible.

Find the Run_ID prefix in `ord log`, `ord log --ops`, or `ord agent list`. Then run:

```console
ord undo --run <Run_ID prefix>
```

Pass `-n` / `--dry-run` to preview the plan under a read lock without snapshotting or modifying the repository, `--stat` or `--patch` to include diffstat or unified patches in the preview, `--exclude <path>...` or positional `<path>...` arguments to narrow the affected paths, and `-f` / `--force` to proceed during an in-progress colocated Git operation.

Before changing anything, the command prints a preview. There is one line for each path the run changed, with one of these actions:

- `revert`: put back the entry from before the run;
- `remove`: remove something the run added;
- `restore`: restore something the run removed;
- `merge`: cleanly 3-way merge non-overlapping text edits between the before-run content and your later changes;
- `conflict`: make a conflict entry because later changes overlap with the run's edits or cannot be merged cleanly;
- `refusing`: refuse the undo because the current working-copy entry for that path is already a conflict (resolve the existing conflict first with `ord resolve`).

The preview ends with totals. On a terminal, `ord` asks:

```text
Undo these changes? [y/N]
```

In a non-interactive script or pipe, pass `--yes`:

```console
ord undo --run <Run_ID prefix> --yes
```

Without confirmation, it fails with:

```text
ord: refusing to apply without confirmation: pass --yes
```

The run's before-tree is the working-copy tree before its start operation. The after-tree is the tree after its end or run closed operation, or after its last operation if it has neither. A path changed by the agent key, or by the run closed operation, is part of the run.

A path changed during the run only by Device-signed operations is not part of the run and is left as it is. If you later edited a text file that the agent also changed, `ord undo --run` performs a 3-way text merge against what the run left (`after` as base, `current` as your later state, `before` as the pre-run state): non-overlapping edits merge cleanly (`merge`), while overlapping edits or non-text changes create a conflict (`conflict`) instead of deleting your work.

For a conflicted path:

- the base side is what the run left (`after`);
- the current side is what you have now (`current`);
- the other side is what was there before the run (`before`).

A binary conflict writes the current side. A text conflict uses marker lines `<<<<<<< current`, `||||||| after agent run`, `=======` and `>>>>>>> before agent run`, in that order. The current side follows the first marker, the base side follows the second, and the before-run side follows `=======`. You can inspect or resolve conflicts with `ord resolve` (see the [Revision integration and conflict resolution guide](../guides/integration-and-conflicts.md)), or edit the file to the content you want and let the next snapshot record it as a normal file again.

Undo by run is a forward change. The run's operations, revisions and branch moves remain in the operation log.

### `ord log [-n <count>] [--author <text>] [--since <date>] [--until <date>] [--reverse] [--ops [--op-type <type>] | [-r <revset>] [--all] [--no-graph] [--graph-style <auto|unicode|ascii>] [--format <text|dot|mermaid|html>] [--grep <text>] [-S <text>] [-G <regex>] [-T <template>] [--stat] [--name-status] [-p | --patch | -s | --no-patch] [-L <range:file>] [--follow] [-M [N]] [--show-signature] [--shortlog [--summary] [--numbered]] [-w | --ignore-all-space] [-b | --ignore-space-change] [--ignore-blank-lines] [<path>...]]`

Without `--ops`, `ord log` renders revisions in deterministic topological order with a **DAG graph by default**, starting from `@` and its ancestors.

Flags accepted in both revision mode and `--ops` mode:

- `-n <count>`: limit the number of entries shown.
- `--author <text>`: show only revisions or operations whose signer (or Git author) contains `<text>`.
- `--since <date>`: show only entries at or after this UTC date/time or relative duration (for example, `2026-12-01` or `7d`).
- `--until <date>`: show only entries at or before this UTC date/time or relative duration.
- `--reverse`: reverse output order (oldest first).

Revision-mode flags (mutually exclusive with `--ops`):

- `-r <revset>` / `--revision <revset>`: select revisions using a revision name (including branch names, tag names, or `tag:<name>`) or revset expression (default `@`). Supported revset operators and functions include union (`a | b`), intersection (`a & b`), difference (`a ~ b`), ranges (`a..b`, `..b`, `a..`), parentheses `(expr)`, `all()`, `heads([expr])`, `ancestors(expr)`, `description(text)`, and `author(text)`.
- `--all`: show revisions reachable from `@`, all local branches, tags, and remote branches.
- `--no-graph`: print flat revision lines without the DAG graph.
- `--graph-style <auto|unicode|ascii>`: graph connector and glyph style (default `auto`).
- `--format <text|dot|mermaid|html>`: output format (`text`, `dot`, `mermaid`, or `html`; default `text`).
- `--grep <text>`: show only revisions whose description contains `<text>`.
- `-S <text>`: show only revisions that change the occurrence count of literal `<text>` in a changed text file.
- `-G <regex>`: show only revisions with an inserted or deleted line matching `<regex>` in a changed text file.
- `-T <template>` / `--template <template>`: format each revision using `<template>` (overrides `log.template`).
- `--stat`: show per-revision changed-file statistics.
- `--name-status`: show per-revision changed paths with status codes (`A`/`M`/`D`/`C`, plus `R` for renames reported with `--follow`).
- `-p` / `--patch`: show unified diff patches for each listed revision (mutually exclusive with `-s`/`--no-patch` and `--shortlog`).
- `-s` / `--no-patch`: suppress diff patch output (useful with `-L`; mutually exclusive with `-p`/`--patch`).
- `-L <range:file>`: trace the evolution of a line range (`START,END:FILE`, `START,+COUNT:FILE`) or function (`:FUNC:FILE`) (repeatable; mutually exclusive with `--shortlog`).
- `--follow`: follow file history across renames (requires a single `<path>`).
- `-M` / `--find-renames [N]`: detect renamed files (optional similarity percentage `0..=100`, default `50`).
- `--show-signature`: cryptographically verify each revision's creator operation signature and agent delegation chain.
- `--shortlog`: group matched revisions by contributor (human signer or delegated agent run; mutually exclusive with `-p`/`--patch`, `--stat`, `--name-status`, `-T`/`--template`, and `-L`).
- `--summary`: with `--shortlog`, suppress revision titles and show only revision counts per contributor (requires `--shortlog`).
- `--numbered`: with `--shortlog`, sort contributors by revision count descending (requires `--shortlog`).
- `-w` / `--ignore-all-space`: ignore all whitespace when comparing lines.
- `-b` / `--ignore-space-change`: ignore changes in the amount of whitespace.
- `--ignore-blank-lines`: ignore changes whose lines are all blank.
- `<path>...`: show only revisions where at least one requested file or directory changed relative to its parent; paths are read relative to the current directory and do not need to exist.

Operation-log flags:

- `--ops`: list signed operations instead of revisions.
- `--op-type <type>`: show only operations of this type (for example, `rebase`, `save`, or `run start`); requires `--ops`.

The working-copy revision (`@`) is marked with `@` in the graph/marker column; other revisions use `o` in graph mode or a space with `--no-graph`. Each revision row has:

```text
<graph/marker> <Change_ID prefix> <Revision prefix> <time> <signer>  <description>
```

The time is UTC in the form `YYYY-MM-DDTHH:MM:SSZ`. The signer is one of:

```text
you <Key_ID prefix>
other device <Key_ID prefix>
agent <Run_ID prefix> <workload ID>
```

A revision made by a rescue operation has ` [rescue]` after the signer. One made by a run closed operation has ` [run closed]`.

With `--ops`, operations are listed newest first:

```text
<Op_ID prefix>  <time>  <type>  <signer>  (undone)
```

`(undone)` appears only when the operation is undone. Operation types include `init`, `snapshot`, `save`, `undo`, `restore`, `run start`, `run end`, `undo run`, `rescue`, `run closed`, `git import`, `git export`, `rebase`, `merge`, `duplicate`, and `tag`.

`ord log` is a listing, not a proof. A tampered operation log can make a false claim about a signer. Use `ord verify` to check it.

### `ord archive [--rev <rev>] [--format <tar|tar.gz|zip>] [--prefix <dir>] [-o <path>] [--json] [path...]`

Opens the repository with a shared read lock, resolves `--rev` (default `@`) without creating snapshots or operations, and writes a reproducible POSIX PAX/USTAR `.tar`, `.tar.gz`, or `.zip` source archive excluding `.ord/`, `.git/`, and ignored files.

Flags:

- `-r <rev>` / `--rev <rev>`: revision or revset to export (default `@`).
- `--format <tar|tar.gz|zip>`: archive format (inferred from `-o` extension when omitted; defaults to `tar` on stdout).
- `--prefix <dir>`: relative directory prefix prepended to every entry path (rejects `..`, NUL bytes, leading slashes, and `.ord`/`.git` components).
- `-o <path>` / `--output <path>`: write atomically to `<path>` instead of streaming raw archive bytes to stdout.
- `--json`: with `-o <path>`, emit an `ordinality.cli.v1` JSON summary (`"command":"archive"`) with `revision`, `format`, `output`, `entry_count`, `bytes`, `sha256`, and `submodules`. Refused when streaming to stdout.

Conflicted entries (`EntryKind::Conflict`) fail before writing any output file, and submodule entries are exported deterministically as empty directory placeholders.

### `ord range-diff (<range1> <range2> | <base> <rev1> <rev2> | -r <revision>) [--stat] [--no-patch] [-U <N>] [--json]`

Opens the repository with a shared read lock, takes no persisted snapshot, and compares two revision ranges or a revision against its first `Change.predecessors` entry. Revisions are paired by stable `Change_ID` first, falling back to line-level patch similarity for unpaired or duplicated revisions.

Input forms:

- `<range1> <range2>`: compare two revset ranges (for example, `old_base..old_tip new_base..new_tip`).
- `<base> <rev1> <rev2>`: shorthand for `<base>..<rev1>` against `<base>..<rev2>`.
- `-r <revision>` / `--revision <revision>`: compare `<revision>` against its first predecessor in `Change.predecessors`.

Flags:

- `--stat`: include per-revision file stats.
- `--no-patch`: omit unified inter-diff hunks for modified (`!`) entries.
- `-U <N>` / `--context <N>`: number of unchanged context lines around each hunk (default `3`).
- `--json`: emit an `ordinality.cli.v1` envelope (`"command":"range-diff"`).

Each entry is classified as equal (`=`), modified (`!`), removed (`<`), or added (`>`). Modified entries display a unified inter-diff of the normalized per-revision patches.

### `ord evolog [-r <revision>] [-n <count>] [--no-graph] [--stat] [--json]`

Opens the repository with a shared read lock, takes no snapshot, and traces the predecessor evolution history (`Change.predecessors`) of a revision (default `@`) newest first.

Flags:

- `-r <revision>` / `--revision <revision>`: revision to trace (default `@`).
- `-n <count>`: show at most `<count>` predecessor revisions.
- `--no-graph`: print flat lines without the ASCII DAG graph.
- `--stat`: show per-step file changes (`A`, `M`, `D`) relative to each revision's first predecessor.
- `--json`: emit an `ordinality.cli.v1` envelope (`"command":"evolog"`).

Each entry shows the Change_ID prefix, Revision prefix, UTC timestamp, signer, creating `Op_ID` and operation type, optional `[rescue]`/`[run closed]` tag, and escaped description.

### `ord op <log | show | diff | restore | abandon>`

Inspects signed operations in `.ord/oplog` (`log`, `show`, `diff` under a shared read lock without modifying repository state), restores the repository and working copy to a past operation's output state (`restore` under an exclusive write lock, or a shared read lock with `-n`/`--dry-run`), or compacts old prefix operations into a signed checkpoint (`abandon` under an exclusive write lock, or a shared read lock with `-n`/`--dry-run`).

Subcommands:

- `ord op log [-n <count>] [--op-type <type>] [--author <text>] [--since <date>] [--until <date>] [--reverse] [--format <text|dot|mermaid|html>] [--json]`: lists signed operations newest first (matching `ord log --ops`). Filter with `--op-type <type>` (for example `rebase`, `save`, or `run start`), `--author <text>` (matching signer or agent run ID), `--since <date>` / `--until <date>` (UTC date/time or relative duration such as `2026-12-01` or `7d`), and `--reverse` (oldest first). Use `--format <text|dot|mermaid|html>` to select the non-JSON output format (`text` default, `dot` Graphviz digraph, `mermaid` flowchart, or `html` self-contained offline timeline viewer; conflicts with `--json`). With `--json`, emits an `ordinality.cli.v1` envelope (`"command":"op log"`).
- `ord op show <op> [--stat] [-p | --patch] [--json]`: resolves `<op>` (an `Op_ID` hex prefix, `<alg>:<hex>` prefix, or `@` for the latest operation) and displays operation metadata, signer or agent run, undone state, second input, Git sync summary, created revisions, working-copy change, branch deltas (added/moved/deleted), optional `--stat` working-copy file changes, and optional `-p` / `--patch` unified diffs. With `--json`, emits `"command":"op show"`.
- `ord op diff --from <op1> [--to <op2>] [--stat] [-p | --patch] [--json]`: compares the output views of two operations (`--to` defaults to `@`), showing working-copy revision changes, branch deltas, optional `--stat` working-copy file changes, and optional `-p` / `--patch` unified diffs. With `--json`, emits `"command":"op diff"`.
- `ord op restore (<op> | -i | --interactive) [-y | --yes] [-n | --dry-run] [--stat] [-p | --patch] [--force] [--json]`: restores the repository view and working copy to `<op>`'s output state as a new signed `op_restore` operation (without deleting later operations), or opens an interactive operation picker when `-i` / `--interactive` is passed (conflicts with `<op>`, `--dry-run`, and `--json`). Before applying, it prints a preview (including branch deltas and optional `--stat` diffstat or `-p`/`--patch` unified diffs) and prompts `[y/N/d/s]` (`y`/`yes` to apply, `N` to cancel, `d`/`diff` for patch, `s`/`stat` for diffstat) unless `-y`/`--yes` is passed; in `--json` or non-interactive mode, omitting `-y`/`--yes` fails with `NeedsYes` (`confirmation_required`). Pass `-n` / `--dry-run` to preview working-copy and branch changes under a read lock, or `--force` to proceed during an active Git operation. With `--json`, emits `"command":"op restore"`.
- `ord op abandon (<range> | --before <date> | --keep <count>) [-n | --dry-run] [--force] [--json]`: compacts an old prefix of `.ord/oplog` into a device-signed `checkpoint` operation (type 25) preserving the surviving `View`, boundary hashes, active Git bridge mappings, and open agent-run/stash state, invalidating `.ord/opindex.cache` so subsequent `ord gc` can reclaim abandoned objects. Refuses to run inside `ord agent` sessions and refuses to prune operations required by open agent runs, active stashes, or blocking orphans unless `--force` is passed outside an agent run. Pass `-n` / `--dry-run` to preview under a read lock. With `--json`, emits `"command":"op abandon"`.

### `ord provenance <revset> [--format <text|markdown|json>]`

Summarizes signed human and agent provenance for every revision matched by `<revset>` (for example, `main..@`) under a shared read lock (no working-copy snapshot).

Before printing any provenance claims, `ord provenance` runs full offline verification of the repository's operation log and signatures. If verification fails (such as a tampered operation log), the command exits with status `1` (and emits an `ordinality.cli.v1` error envelope under `--format json`) instead of reporting unverified provenance.

Arguments and flags:

- `<revset>`: revset expression selecting the revisions to summarize (for example, `main..@` or `@`).
- `--format <text|markdown|json>`: output format (default `text`):
  - `text`: human-readable summary grouped by human signers (`Key_ID` prefixes) and agent runs (`Run_ID` prefixes, signer keys, and workloads) with changed file paths and offline verification status.
  - `markdown`: PR-ready Markdown report with escaped descriptions, file paths, revset text, and workload names.
  - `json`: standard `ordinality.cli.v1` JSON envelope (`"command":"provenance"`).

Note: Git author/committer fields and optional `Ord-Signer` / `Ord-Agent-Run` Git trailers (controlled via `ord config set git_provenance_trailers true`) are advisory claims until verified offline with `ord verify` or `ord proof verify`.

### `ord who [[-r <revision>] [-n <count>] <path> | --owners <path>]`

Without a path, shows this computer's device key information. It never creates a key:

```text
Key_ID:    <full Key_ID hex>
Profile:   <default or strict>
Algorithm: <algorithm ID>
Key store: <key-store path>
```

Inside an agent run it also prints:

```text
Run_ID:    <full Run_ID hex>
```

If no device key exists yet, the first line is:

```text
Key_ID:    none yet (ord creates it when it first records a change)
```

With a path, `ord who <path>` lists revisions newest first where that path changed along the first-parent line, starting from `-r` / `--revision <revision>` (default `@`). `-n <count>` limits the number of matching revisions shown. Both `-r` / `--revision` and `-n` require `<path>`. Each row starts with `added`, `changed` or `deleted`, followed by the same revision row used by `ord log`. If the path never changed, the output is:

```text
no revision changed <path>
```

Pass `--owners <path>` to perform an offline `CODEOWNERS` lookup for `<path>` instead of listing revision history. `--owners` requires `<path>` and conflicts with `-r` / `--revision` and `-n`. It prints the normalized `Path`, the matched `CODEOWNERS` file (and line number when a rule matches), the matching `Pattern`, and the declared `Owners` (or `unowned` / `none found` when no rule or `CODEOWNERS` file applies).

The path is read relative to the current directory. It does not need to exist.

### `ord config <list | get <key> | set <key> <value> | unset <key> | path> [--global | --local | --when-path <prefix> | --when-remote <pattern>] [--json]`

Inspects or safely updates strict repository storage configuration in `.ord/config` and layered user-global, conditional (`[when.path "<prefix>"]` / `[when.remote "<pattern>"]`), or repository-local preferences.

`.ord/config` defines 22 repository storage keys (6 immutable and 16 mutable):

- Immutable keys fixed at repository initialization (`format`, `repository`, `hash`, `profile`, `case_insensitive`, and `normalization`). Attempting to modify them with `set` or `unset` exits with status `1` without changing `.ord/config`.
- Mutable keys and their `unset` reset defaults:
  - `max_new_file_size`: resets to `1048576` (1 MiB);
  - `git_provenance_trailers`: resets to `false`;
  - `mergetool`: clears to unset (empty string in text output, `null` in JSON);
  - `pre_save_hook`: clears to unset (empty string in text output, `null` in JSON);
  - `commit_msg_hook`: clears to unset (empty string in text output, `null` in JSON);
  - `post_save_hook`: clears to unset (empty string in text output, `null` in JSON);
  - `pre_push_hook`: clears to unset (empty string in text output, `null` in JSON);
  - `allow_tracked_pre_save_hook`: resets to `false`;
  - `allow_tracked_hooks`: resets to `false`;
  - `git_pre_commit_hook`: resets to `false`;
  - `git_hooks`: resets to `false`;
  - `git_pre_push_hook`: resets to `false`;
  - `hook_timeout_seconds`: resets to `60`;
  - `lock_timeout_ms`: clears to unset (empty string in text output, `null` in JSON);
  - `auto_pack_loose_objects`: resets to `256`;
  - `auto_pack_loose_bytes`: resets to `33554432` (32 MiB).

Layered user preferences (`core.editor`, `commit.template`, `user.name`, `user.email`, `key.dir`, `ui.color`, `ui.pager`, `ui.time`, `diff.context`, `diff.layout`, `diff.side_by_side_overflow`, `diff.syntax`, `diff.tool`, `diff.tool_cmd`, `merge.tool`, `merge.tool_cmd`, `merge.reuse_resolutions` (default `true`), `rebase.auto_squash` (default `false`), `git.auto_sync_lfs` (default `false`), `git.auto_sync_submodules` (default `false`), `log.default_revset`, `log.template`, `revset.trunk`, `revset.immutable_heads`, `fix.default_revset`, `fix.tool.<name>.<command|patterns|enabled>`, `agent.default_name`, `agent.default_hours`, `agent.default_ttl`, `agent.default_timeout`, `agent.on_scope_violation`, `agent.remote_actions`, `agent.default_scope`, `agent.deny_paths`, `agent.sandbox`, `agent.network`, `agent.network_allowlist`, `agent.allow_read`, `agent.allow_write`, `agent.allow_env`, `agent.default_max_files`, `agent.default_max_lines`, `agent.default_max_bytes`, `agent.profile.<name>.<name|hours|ttl|timeout|on_scope_violation|remote_actions|scope|deny_paths|sandbox|network|network_allowlist|allow_read|allow_write|allow_env|max_files|max_lines|max_bytes>`, `alias.<name>`, and `revset-alias.<name>`) live in separate user-global (`$ORD_CONFIG_HOME/preferences`, `$XDG_CONFIG_HOME/ord/preferences`, or `~/.config/ord/preferences` on Unix; `%APPDATA%\ord\preferences` on Windows) and repository-local (`.ord/preferences`) files written atomically. User-global preferences may also define `[when.path "<prefix>"]` and `[when.remote "<pattern>"]` conditional blocks evaluated in file order between global defaults and repository-local preferences (`Default < Global < Conditional < Local`).

#### Local resolution cache (`.ord/resolution-cache/`)

When `merge.reuse_resolutions` is enabled (the default, `true`), `ord resolve` records committed conflict resolutions in `.ord/resolution-cache/` so `ord rebase` can replay identical conflicts automatically without altering any `pqvcs-kernel` object or signed-record format (override per rebase with `--no-reuse-resolutions`, or inspect and clear entries with `ord resolve --cache-list` and `ord resolve --cache-clear`).

- **Key and filename**: Each entry is stored at `.ord/resolution-cache/<sha384-hex>.cache` (96 lowercase hex characters). The key is the SHA-384 digest of the domain prefix `ord/resolution-cache-key/v1\0` followed by the canonically encoded, sorted `(bases, adds)` conflict-side multisets (ignoring `ConflictOrigin` and side ordering while preserving multiplicity).
- **Record format (`version = 1`)**: Atomically published UTF-8 `key = value` lines containing `version = 1`, `created_at` (Unix timestamp in seconds), `kind` (`absent`, `file`, `executable`, `symlink`, `directory`, or `submodule`; unresolved `conflict` entries are never cached), `target` (`<alg>:<hex>` object ID, omitted when `kind = absent`), and optional `path_hex` (hex-encoded repository-relative path hint).
- **Bounds and graceful degradation**: Reads are capped at `MAX_CACHE_FILE_LEN = 4096` bytes per file, and pruning enforces `DEFAULT_MAX_CACHE_ENTRIES = 512` entries and `DEFAULT_MAX_CACHE_AGE_SECS = 2592000` (30 days). Missing, expired, corrupt, or dangling entries degrade silently to normal cache misses.

Subcommands:

- `ord config list [--global | --local | --when-path <prefix> | --when-remote <pattern>] [--json]`: prints all 22 `.ord/config` keys plus effective preferences under a shared read lock (or only user-global preferences with `--global`, a specific conditional block with `--when-path` / `--when-remote`, or `.ord/config` plus repository-local preferences with `--local`).
- `ord config get <key> [--global | --local | --when-path <prefix> | --when-remote <pattern>] [--json]`: reads one `.ord/config` key or preference key under a shared read lock.
- `ord config set <key> <value> [--global | --local | --when-path <prefix> | --when-remote <pattern>] [--json]`: updates one of the 16 mutable `.ord/config` keys under an exclusive write lock, or writes a preference key atomically to the selected scope (defaults to repository-local when no scope flag is passed).
- `ord config unset <key> [--global | --local | --when-path <prefix> | --when-remote <pattern>] [--json]`: resets one of the 16 mutable `.ord/config` keys to its default above, or removes a preference key from the selected scope.
- `ord config path [--global | --local] [--json]`: prints the path to `.ord/config` (default), the user-global preferences file (`--global`), or `.ord/preferences` (`--local`).

Scope flags `--global`, `--local`, `--when-path`, and `--when-remote` are mutually exclusive (except `--global` may be combined with `--when-path` or `--when-remote`):

- `--global`: operates on user-global preferences and works outside a repository. Repository storage keys from `.ord/config` cannot be read, set, or unset with `--global`.
- `--when-path <prefix>` / `--when-remote <pattern>`: operates on a conditional block in user-global preferences (works outside a repository; rejects `.ord/config` storage keys and conflicts with `--local`).
- `--local`: operates on repository-local `.ord/config` and `.ord/preferences`.
- Neither flag: merges repository-local preferences over matching conditional blocks and user-global preferences for `list` and `get`, writes preference updates (`set`/`unset`) to `.ord/preferences`, and returns `.ord/config` for `path`.

### `ord verify [--trusted-only] [--fail-on-revoked] [--local-trust-only] [--repair [-n | --dry-run] [--yes]] [--json]`

Checks the whole repository offline. It does not use the network and does not snapshot the working copy.

Flags:

- `--trusted-only`: fail with exit status `1` if any verified device signer or agent delegator is not locally trusted.
- `--fail-on-revoked`: fail with exit status `1` if any verified device signer or agent delegator is revoked.
- `--local-trust-only`: evaluate only the repository-local trust store without loading the user-global key store.
- `--repair`: salvage a verified operation-log prefix when a mid-file oplog frame is corrupt (backs up `.ord`, truncates `.ord/oplog` to the verified prefix, re-syncs the working copy, and re-verifies).
- `-n` / `--dry-run`: preview what `ord verify --repair` would do under a shared read lock without modifying `.ord/` or the working copy (requires `--repair`).
- `--yes`: apply `ord verify --repair` without asking for interactive confirmation (requires `--repair`).
- `--json`: emit the `ordinality.cli.v1` JSON envelope with verification counts, signer kinds, and operation-log tail state.

When every check passes, the first output line is exactly:

```text
verified <n> operations by <k> signers; <m> objects
```

It is followed by one line for each signer:

```text
  <Key_ID hex> device
  <Key_ID hex> agent run <Run_ID hex>
```

If objects of kinds this build does not know were present, they were checked for their hash only and the output includes:

```text
<u> objects of unknown kinds checked for their hash only
```

`verify` exits with status 0. If any check fails, it reports the first affected operation and exits with status 1:

```text
ord: verification failed at operation <position>: <reason>
```

See [What `verify` proves](#what-verify-proves).

### `ord doctor [--strict] [--fix [--dry-run] [--yes]] [--json]`

Runs strictly read-only, non-blocking environment and repository health checks by default without acquiring an exclusive write lock, taking a snapshot, or modifying `.ord` (works both inside and outside an `.ord` repository), with optional guarded auto-repair via `--fix`:

Flags:

- `--strict`: exit with status `1` if any check error or orphan item is found.
- `--fix`: automatically repair safe, deterministic lock and workspace metadata issues.
- `-n` / `--dry-run`: preview planned `ord doctor --fix` actions without modifying `.ord/` or `.git/` (requires `--fix`).
- `--yes`: apply `ord doctor --fix` without asking for interactive confirmation (requires `--fix`).
- `--json`: emit the `ordinality.cli.v1` envelope (`"command":"doctor"`, payload schema `"ordinality.doctor.v1"`).

Checks performed:

- Environment checks: `keystore` (device key store path via `PQVCS_KEY_DIR` or platform default), `repository` (read-only repository discovery, key store outside repo, and operation index health, or informational status outside a repository), `preferences` (user-global and repository-local preference validation plus `user.name`/`user.email` status), and `git` (Git binary availability and colocation status).
- Repository orphan scan (when inside an `.ord` repository):
  - Dead agent runs (`dead_agent_run`) whose `RUN_START` is open while `.ord/runs/<run>/active` is not locked;
  - Unsaved working-copy edits (`unsaved_files`) scanned through an ephemeral in-memory overlay;
  - Unpublished revisions (`unpublished_revision`) not reachable from exported Git refs or current Views;
  - Interrupted checkouts (`interrupted_checkout`, `.ord/checkout-pending`) and interrupted Git exports (`interrupted_git_export`, `.ord/git/export-pending`);
  - Parked Git commits (`parked_git_commit`) under `parked:<branch>:<n>` or `refs/ord/parked/...`;
  - Contended or stale locks and missing, moved, or foreign workspace roots (`stale_lock_or_root`).
- Hosted state checks (strictly local, read-only; run when local hosted state exists under `.ord/` without making network calls): `hosted_enrollment` (validates `.ord/hosted-enrollment` / `.ord/hosted-pin` presence and integrity), `hosted_transport` (validates `.ord/hosted-transport` endpoint and service identity), and `hosted_credentials` (checks `.ord/hosted-credentials.conf` validity, `0600` file permissions, and expiry without exposing secrets).

Each reported orphan item includes whether it is reachable elsewhere (`reachable_elsewhere` and `reachability_locations`), whether it blocks `ord gc`, and the exact forward-op recovery command to run next. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"doctor"`, payload schema `"ordinality.doctor.v1"`) with `healthy`, `in_repository`, `checks`, and (inside a repository) `blocking_gc`, `root`, `colocated`, `counts`, and `orphans`.

### `ord gc [--dry-run] [--keep-discarded-days <days>] [--force] [--json]`

Compacts reachable loose objects into compressed draft v3 (`ORDPACK\x03`) Zstd packfiles under `.ord/objects/packs/`, consolidates existing packs (including upgrading legacy packs with `format_version < 3` — `ORDPACK\x01` and `ORDPACK\x02` — to v3), and removes superseded or unreachable loose objects and stale crash artifacts.

Without `--dry-run`, `ord gc` opens the repository with an exclusive write lock and runs the same shared read-only orphan scanner used by `ord doctor` before deleting anything. When blocking orphans or active recovery markers exist and `--force` is not passed, `ord gc` refuses without deleting objects, temp files, or recovery sidecars (error kind `gc_blocked_by_orphans`). When clear (or under human `--force`), it walks the full operation-log reachability graph (plus `.ord/wc-state` references), then:

- **Pack consolidation and legacy-to-v3 upgrade:** when multiple published packs exist, any published pack contains unreachable entries, a legacy pack (`format_version < 3`, i.e., `ORDPACK\x01` or `ORDPACK\x02`) is present, or newly packed loose objects can be merged with an existing pack, `ord gc` streams all reachable objects for the store's hash algorithm into a single new atomic v3 (`ORDPACK\x03`) `.pack` and sorted `.idx` pair before removing the superseded pack pairs and loose copies. Otherwise, any remaining reachable loose objects are published into a new v3 `.pack`/`.idx` pair before unlinking their loose copies.
- **Cleanup:** removes unreachable loose objects, orphaned `.tmp-*` staging files, unpublished `.pack` files without a sibling `.idx`, abandoned init staging directories, and aged `.discarded-<unix-ms>-<offset>` recovery sidecars.

Flags:

- `--dry-run`: opens the repository with a shared read lock, reports what would be packed, consolidated (`packs_consolidated`, `pack_bytes_reclaimed`), and reclaimed (and whether the orphan guard would block a real run), and modifies no files.
- `--keep-discarded-days <days>`: retains `.discarded-<unix-ms>-<offset>` log recovery sidecars newer than `<days>` days (default `7`; pass `0` to remove all discarded sidecars).
- `--force`: proceeds even when blocking orphans exist (human-only; refused inside `ord agent` runs with `agent_gc_force`). When unsaved working-copy files exist, records a `RESCUE` (9) forward operation before pruning.
- `--json`: emits the `ordinality.cli.v1` JSON envelope (`"command":"gc"`) with compaction, consolidation (`packs_consolidated`, `pack_bytes_reclaimed`), cleanup, and guard counts.

### `ord version [--json]`

Identifies this binary as Ordinality's `ord` without opening or locking a repository.

- Without `--json`, prints `ord <version> (<commit>, Ordinality)` (including the short build commit SHA, or `unknown` outside Git).
- With `--json`, emits an `ordinality.cli.v1` JSON envelope containing `product`, `binary`, `version`, `package`, and `commit` (the short build commit SHA). Installers use this interface to avoid overwriting unrelated `ord` binaries on `PATH`.

### `ord completions [--dynamic | --static] [--command-name <name>] <bash | zsh | fish | powershell>`

Generates a shell completion script for `bash`, `zsh`, `fish`, or `powershell` on standard output without opening or requiring a repository.

Flags and modes:

- `--dynamic` (default): emits a dynamic completion registration script that queries `ord` at tab-completion time (mutually exclusive with `--static`).
- `--static`: emits a static-only completion script without dynamic repository queries (mutually exclusive with `--dynamic`).
- `--command-name <name>`: embeds `<name>` in generated completion scripts (defaults to the invoked binary name, e.g. `ord` or `ordinality`).

Shell examples:

- `ord completions bash` writes a dynamic Bash completion registration script suitable for `eval "$(ord completions bash)"` (pass `--static` to save a static script to `~/.local/share/bash-completion/completions/ord`).
- `ord completions zsh` writes a dynamic Zsh completion registration script suitable for `eval "$(ord completions zsh)"` (or `--static` for a `#compdef ord` file on `fpath`).
- `ord completions fish` writes dynamic Fish completion registration rules suitable for `ord completions fish | source` (or `--static` for `~/.config/fish/completions/ord.fish`).
- `ord completions powershell` writes a dynamic PowerShell completion registration script suitable for your PowerShell `$PROFILE` (or `--static` for static `Register-ArgumentCompleter` rules).

### `ord file <annotate | show | list | search | untrack | track | check-ignore>`

Inspects tracked files at any revision, diagnoses ignore rules, and explicitly tracks or untracks working-copy paths in `@`. Read-only subcommands (`annotate`, `show`, `list`, `search`, `check-ignore`) open the repository with a shared read lock, take no snapshot, and record no operations.

Subcommands:

- `ord file annotate [-r <revision> | --revision <revision>] [-L <start,end>] [-w | --ignore-all-space] [--ignore-rev <rev>...] [--ignore-revs-file <file>] [--no-follow | -M [<percent>] | --find-renames [<percent>]] [--syntax <auto|always|never>] [--json] <path>`: walks the revision DAG read-only to attribute each line of `<path>` to its originating revision and cryptographic signer or agent run. Use `-r` / `--revision` to choose a revision (default `@`), `-L START,END` for an inclusive 1-based line range, `-w` / `--ignore-all-space` to ignore whitespace changes across revisions, `--ignore-rev <rev>` (repeatable; revsets or Git SHAs) and `--ignore-revs-file <file>` (pass `""` to disable `blame.ignoreRevsFile`) to skip formatting revisions, `--no-follow` to disable rename following or `-M` / `--find-renames [<percent>]` (0–100, default 50; conflicts with `--no-follow`) to tune rename detection, `--syntax <auto|always|never>` to control built-in syntax highlighting (defaults to `diff.syntax` or `auto`), and `--json` for `ordinality.cli.v1` output.
- `ord file show [-r <revision>] [--max-bytes <bytes>] [--json] <path>`: writes the verified raw bytes of `<path>` at `<revision>` (default `@`) directly to standard output without escaping, keeping binary files and pipes intact. With `--json`, emits a bounded `ordinality.cli.v1` envelope (`revision`, `path`, `size`, `returned_bytes`, `truncated`, `encoding`, `content`) using `utf8` for text and `base64` for binary files.
- `ord file list [-r <revision>] [--json] [<path>...]`: lists tracked files in `<revision>` (default `@`) in sorted repository-relative order, optionally filtered by `<path>...` prefixes. Use `--json` for `ordinality.cli.v1` output.
- `ord file search [-r <revision>] [-F | --fixed-strings] [-i | --ignore-case] [--json] <pattern> [<path>...]`: searches tracked text files at `<revision>` (default `@`) using a regular expression (or literal string with `-F` / `--fixed-strings`), skipping binary blobs cleanly. Use `-i` / `--ignore-case` for case-insensitive matching, `<path>...` to restrict by path prefixes, and `--json` for `ordinality.cli.v1` output.
- `ord file untrack [--dry-run | -n] [--json] <path>...`: stops tracking `<path>...` in `@` without deleting files from disk. Each target must be tracked in `@` and matched by an active ignore rule (for example in `.gitignore` or `.git/info/exclude`). Recorded in the operation log so `ord undo` restores tracking cleanly.
- `ord file track [--dry-run | -n] [--json] <path>...`: snapshots matching untracked or oversized (`too_large`) working-copy paths into `@` without creating a saved revision.
- `ord file check-ignore [-v | --verbose] [--json] <path>...`: read-only ignore-rule diagnostics under a shared read lock. Reports whether each path is ignored, its current tracked state in `@`, and with `--verbose` (or `--json`) the matching rule source file, 1-based line number, raw pattern text, and negation flag.

### `ord blame [-r <revision> | --revision <revision>] [-L <start,end>] [-w | --ignore-all-space] [--ignore-rev <rev>...] [--ignore-revs-file <file>] [--no-follow | -M [<percent>] | --find-renames [<percent>]] [--syntax <auto|always|never>] [--json] <path>`

Top-level alias for `ord file annotate`. Opens the repository under a shared read lock and attributes each line of `<path>` to its originating revision and signer (or agent run). Supports `-r` / `--revision`, `-L <start,end>`, `-w` / `--ignore-all-space`, `--ignore-rev <rev>`, `--ignore-revs-file <file>`, `--no-follow`, `-M` / `--find-renames [<percent>]`, and `--syntax <auto|always|never>` (built-in syntax highlighting, defaulting to `diff.syntax` or `auto`). With `--json`, emits the `ordinality.cli.v1` envelope with `"command":"file annotate"`.

Example:

```console
ord blame -r main -L 1,20 --syntax always -w src/lib.rs
```

### `ord branch <list | create | set | rename | track | untrack | delete>`

Creates, lists, moves, renames, configures upstream tracking for, or deletes local named branches stored in the repository view and synced with colocated Git `refs/heads/*`. Also available under the alias `ord bookmark`.

Subcommands:

- `ord branch [list] [-v | --verbose] [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists all local branches in the current view, marking the active branch (from local `.ord/head` or colocated Git `HEAD`) with `*`. Bare `ord branch` defaults to `list`. Pass `-v` / `--verbose` to show upstream tracking, ahead/behind counts, and `[gone]` status. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"branch list"`) with `data.head` and `data.branches`.
- `ord branch create <name> [-r <revision> | --revision <revision>] [--track <upstream>] [--json]`: opens with an exclusive write lock and creates a new local branch pointing to a saved revision (defaults to `@-`; pointing a branch at the working-copy change `@` is refused). Refuses to overwrite an existing branch. Pass `--track <upstream>` in a colocated Git repository to configure `branch.<name>.remote` and `branch.<name>.merge` in `.git/config`. Records a signed operation and syncs with colocated Git `refs/heads/*`.
- `ord branch set <name> [-r <revision> | --revision <revision>] [-f | --force] [--json]`: opens with an exclusive write lock and creates or moves a local branch pointing to a saved revision (defaults to `@-`; `@` is refused). `<name>` must be a valid Git ref name under `refs/heads/`, cannot begin with `-`, cannot be `@` or `HEAD`, and cannot collide as a path prefix with an existing branch (for example `feat` and `feat/a`). Pass `-f` / `--force` to move an existing branch. Records a signed operation and syncs with colocated Git `refs/heads/*`.
- `ord branch rename [<old>] <new> [-f | --force] [--json]`: opens with an exclusive write lock and renames `<old>` (or the currently active branch when `<old>` is omitted) to `<new>` in one signed `BRANCH` operation, updating `.ord/head` and colocated Git `HEAD` when active and migrating any `[branch "<old>"]` section to `[branch "<new>"]` in colocated `.git/config`. Refuses invalid names, path-prefix collisions with unrelated branches, overwriting an existing `<new>` branch, or renaming a branch checked out in another linked workspace unless `-f` / `--force` is passed. `ord undo` restores the signed branch name and `.ord/head` state, but does not revert external `.git/config` tracking edits.
- `ord branch track <upstream> [<branch>] [--json]`: validates `<upstream>` (e.g. `origin/main` or `refs/remotes/origin/main`) against configured Git remotes and fetched remote-tracking refs, then writes `branch.<name>.remote` and `branch.<name>.merge` in colocated `.git/config` for `<branch>` (defaults to the active branch). Requires a colocated Git repository. Because `.git/config` lives outside the signed operation log, `ord undo` does not revert tracking edits.
- `ord branch untrack [<branch>] [--json]`: clears `branch.<name>.remote` and `branch.<name>.merge` from colocated `.git/config` for `<branch>` (defaults to the active branch), removing the empty `[branch "<name>"]` section when no other keys remain. Requires a colocated Git repository.
- `ord branch delete <name> [-f | --force] [--json]`: opens with an exclusive write lock, removes an existing branch from the current view, records a signed operation, and syncs with colocated Git `refs/heads/*`. Deleting the currently active branch is refused unless `-f` / `--force` is passed (which detaches local `.ord/head`).

### `ord switch [<target>] [-c | --create [-r <revision> | --revision <revision>] [--track <upstream>]] [--detach] [--carry | --discard] [-n | --dry-run] [-f | --force] [--json]`

Switches the active local branch (tracked in local-only `.ord/head`) or detaches `HEAD` at a revision, guarding unsaved working-copy edits unless `--carry` or `--discard` is passed, materializing the target tree crash-safely, creating a new working-copy change parented on the target revision, and syncing colocated Git `HEAD` in one step (reversible with `ord undo`). Also available under the alias `ord checkout`.

Flags and forms:

- `ord switch <branch>`: switches to an existing local branch `<branch>` and attaches `.ord/head` (and colocated Git `HEAD`) to it. Refuses without mutating `.ord/`, `.git/`, or working-copy files if unsaved edits exist unless `--carry` or `--discard` is passed.
- `ord switch -`: toggles back to the most recent prior attached branch recorded in local `.ord/head` history that still exists in the current view.
- `-c` / `--create` (mutually exclusive with `--detach`): creates a new local branch `<target>` at `<revision>` (defaults to `@-`; `@` is refused) and switches to it.
- `-r <revision>` / `--revision <revision>` (requires `-c`/`--create`): starting revision when creating a new branch with `-c`/`--create` (defaults to `@-`).
- `--track <upstream>` (requires `-c`/`--create`): validates `<upstream>` in a colocated Git repository and configures `branch.<target>.remote` and `branch.<target>.merge` in `.git/config` (previewed without mutating disk state under `-n` / `--dry-run`). `ord undo` restores the signed branch and `.ord/head`, but does not revert `.git/config` tracking edits.
- `--detach` (mutually exclusive with `-c`/`--create`): detaches `.ord/head` (and colocated Git `HEAD`) at `<target>` revision (defaults to `@-` when `<target>` is omitted; `@` is refused).
- `--carry` (mutually exclusive with `--discard`): carries unsaved working-copy edits onto the target branch or revision (copying directly when the target tree matches `@-`, or three-way merging and recording conflicts when divergent).
- `--discard` (mutually exclusive with `--carry`): snapshots unsaved working-copy edits into the old working-copy revision, switches cleanly to the target tree, and prints the orphaned Change ID with `ord undo` and `ord restore --from <change_id>` recovery hints.
- `-n` / `--dry-run`: previews the planned branch, HEAD, and working-copy changes under a shared read lock without mutating `.ord/`, `.git/`, or the working copy, reflecting the same guard, `--carry`, and `--discard` behavior.
- `-f` / `--force`: allows switching during an active Git merge or rebase (otherwise refused). Does not override the unsaved working-copy edits guard.
- `--json`: emits the `ordinality.cli.v1` envelope (`"command":"switch"`) including `carried_edits`, `orphaned_change_id`, `orphaned_revision`, and `conflicts`.

In colocated Git repositories, `ord switch` updates `.git/HEAD` and `refs/heads/*` directly without leaving spurious `refs/ord/parked/*` refs. Subsequent `ord save` commands advance the active branch recorded in `.ord/head` (or leave HEAD detached when detached), and `ord undo` / `ord redo` reconcile `.ord/head` against the restored view.

### `ord next [<offset>] [--conflict] [--edit] [--carry | --discard] [-n | --dry-run] [-f | --force] [--json]`

Steps the working-copy parent (`@-`) forward along a linear stack of direct child revisions in the active view graph (default offset `1`; zero or negative offsets are rejected). Re-attaches `.ord/head` when the target revision is a unique local branch tip, or detaches `HEAD` when zero or multiple branches point to it. Refuses without mutating `.ord/` or the working copy when there is no child revision or when a fork has multiple children (printing up to five candidate revisions and suggesting `ord switch --detach <rev>`).

Flags:

- `<offset>` (mutually exclusive with `--conflict`): positive integer step count (defaults to `1`).
- `--conflict` (mutually exclusive with `<offset>`): jumps to the nearest conflicted descendant along a linear path.
- `--edit`: edit the target revision directly in place without creating a child working-copy change (equivalent to stepping and running `ord edit`; see [`ord edit` in the revision integration and conflict resolution guide](../guides/integration-and-conflicts.md)).
- `--carry` (mutually exclusive with `--discard`): carries unsaved working-copy edits onto the target revision.
- `--discard` (mutually exclusive with `--carry`): discards unsaved working-copy edits into an unreferenced snapshot revision before stepping.
- `-n` / `--dry-run`: previews the planned transition without mutating `.ord/`, `.git/`, or the working copy.
- `-f` / `--force`: allows stepping during an active Git merge/rebase or onto a branch checked out in another workspace.
- `--json`: emits the `ordinality.cli.v1` envelope (`"command":"next"`).

### `ord prev [<offset>] [--conflict] [--edit] [--carry | --discard] [-n | --dry-run] [-f | --force] [--json]`

Steps the working-copy parent (`@-`) backward along a linear stack of parent revisions (default offset `1`; zero or negative offsets are rejected). Re-attaches `.ord/head` when the target revision is a unique local branch tip, or detaches `HEAD` when zero or multiple branches point to it. Refuses without mutating `.ord/` or the working copy when at a root commit or when a merge commit has multiple parents (printing up to five candidate parents and suggesting `ord switch --detach <rev>`).

Flags:

- `<offset>` (mutually exclusive with `--conflict`): positive integer step count (defaults to `1`).
- `--conflict` (mutually exclusive with `<offset>`): jumps to the nearest conflicted ancestor along a linear path.
- `--edit`: edit the target revision directly in place without creating a child working-copy change (equivalent to stepping and running `ord edit`; see [`ord edit` in the revision integration and conflict resolution guide](../guides/integration-and-conflicts.md)).
- `--carry` (mutually exclusive with `--discard`): carries unsaved working-copy edits onto the target revision.
- `--discard` (mutually exclusive with `--carry`): discards unsaved working-copy edits into an unreferenced snapshot revision before stepping.
- `-n` / `--dry-run`: previews the planned transition without mutating `.ord/`, `.git/`, or the working copy.
- `-f` / `--force`: allows stepping during an active Git merge/rebase or onto a branch checked out in another workspace.
- `--json`: emits the `ordinality.cli.v1` envelope (`"command":"prev"`).

### `ord stash <push | list | show | apply | pop | drop | clear>`

Temporarily shelves uncommitted working-copy edits as signed, undoable operations in `.ord/oplog` (with read/show/apply/pop/drop compatibility for legacy `.ord/shelves/<name>.json` files). `ord shelve` is retained as a compatibility alias backed by the same signed operation log.

Subcommands:

- `ord stash push [-m <message> | --message <message>] [--name <name>] [-p | --patch] [-f | --force] [-n | --dry-run] [<paths>...]`: snapshots the working copy (optionally filtered to `<paths>` or interactively selected hunks with `-p`), stores the edits as a stashed change, and resets those changes in the working copy. Records a signed `stash_push` operation.
- `ord stash [list] [--json]`: opens the repository with a shared read lock and lists active signed stashes newest-first (`stash@{0}`, ...) plus any legacy `.ord/shelves/*.json` entries. Bare `ord stash` defaults to `list`. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"stash list"`) with `data.stashes`.
- `ord stash show [<stash>] [--stat] [-U <N> | --context <N>] [--json]`: opens the repository with a shared read lock and displays metadata and the diff (or `--stat` summary) stored in a signed stash (by `stash@{n}` or name) or legacy shelf without mutating the repository. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"stash show"`) with stash metadata, `files`, and `summary`.
- `ord stash apply [<stash>] [-f | --force] [-n | --dry-run]`: three-way merges the stashed change onto the current working copy while keeping the stash entry intact.
- `ord stash pop [<stash>] [-f | --force] [-n | --dry-run]`: three-way merges the stashed change (default `stash@{0}`) onto the current working copy and marks the stash popped. Records a signed `stash_pop` operation. Pass `-n` / `--dry-run` to preview without mutating.
- `ord stash drop [<stash>]`: marks a stashed change dropped without applying it (default `stash@{0}`). Records a signed `stash_drop` operation reversible with `ord undo`.
- `ord stash clear`: drops all active signed stashes via signed `stash_drop` operations without touching legacy `.ord/shelves/*.json` files.

### `ord git sparse <init | set | add | list | disable>`

Manages Git sparse-checkout patterns in a colocated repository while preserving Ordinality's skip-worktree index tracking. (The deprecated top-level `ord sparse` shim remains available for compatibility and warns on stderr.)

Subcommands:

- `ord git sparse init [--cone | --no-cone] [--json]`: initializes Git sparse-checkout (cone mode by default) in a colocated repository.
- `ord git sparse set [--no-cone] <path>... [--json]`: replaces the active sparse-checkout directories or patterns.
- `ord git sparse add <path>... [--json]`: adds directories or patterns to the active sparse-checkout list.
- `ord git sparse list [--json]`: lists active sparse-checkout patterns and skip-worktree index entries without acquiring a write lock.
- `ord git sparse disable [--json]`: disables sparse-checkout and materializes the full working tree.

### `ord sparse` (deprecated)

Deprecated hidden compatibility shim for `ord git sparse <init | set | add | list | disable>`. Invoking `ord sparse ...` emits a deprecation notice on stderr and delegates to the same sparse-checkout handler (without polluting `--json` stdout).

### `ord tag <list | describe | set | show | verify | delete>`

Creates, lists, describes, inspects, verifies, or deletes lightweight, annotated, and signed tags stored in the repository view (`pqvcs/tag/v1` + `pqvcs/view/v4` for annotated/signed tags) and synced with colocated Git `refs/tags/*`.

Subcommands:

- `ord tag list [PATTERN]... [--contains <rev>] [--points-at <rev>] [--sort <key>] [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists tags in the current view (`<name> [annotated|signed]  <Change_ID prefix> <Revision prefix>  <description>`). Supports glob pattern filtering (`*` and `?`), `--contains <rev>`, `--points-at <rev>`, and `--sort` (`name`, `-name`, `version`, `-version`, `creatordate`, `-creatordate`). With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"tag list"`) with `data.tags` (including `tag_type` and `signed`).
- `ord tag describe [rev] [--tags] [--match <glob>]... [--exclude <glob>]... [--exact-match] [--always] [--first-parent] [--abbrev <n>] [--json]`: opens the repository with a shared read lock and describes `rev` (defaults to `@`) using the nearest reachable annotated or signed tag (or lightweight tags as well with `--tags`), emitting `<tag>` on an exact match or `--abbrev 0`, `<tag>-<distance>-g<rev_prefix>` otherwise, or `<rev_prefix>` with `--always`. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"tag describe"`).
- `ord tag set <name> [-r <revision> | --revision <revision>] [-a | --annotate] [-m <msg> | --message <msg> | -F <path> | --file <path>] [-s | --sign | --no-sign] [-f | --force] [--dry-run]`: opens with an exclusive write lock and creates a lightweight, annotated, or signed tag pointing to a saved revision (defaults to `@-`; tagging the working-copy change `@` is refused). `<name>` must be a valid Git ref name under `refs/tags/` and cannot begin with `-`. Passing `-a`/`--annotate`, `-m`/`--message`, `-F`/`--file`, or `-s`/`--sign` creates a native `Tag` object (opening the configured editor when no message is supplied). In colocated repos with `tag.gpgsign = true`, annotated tags are automatically signed unless `--no-sign` is passed. Pass `-f` / `--force` to move an existing tag, or `--dry-run` to preview tag type and signing mode without writing. Records a signed `tag` operation and syncs with colocated Git `refs/tags/*`.
- `ord tag show <name> [--json]`: opens with a shared read lock and displays the tag's target revision, tag type (`lightweight`, `annotated`, `signed`), tagger, timestamp, message, and signature summary.
- `ord tag verify <name> [--json]`: opens with a shared read lock and verifies the tag's native post-quantum signature (and colocated Git signature when present); exits 0 on valid signatures and non-zero on invalid, unsigned, or lightweight tags.
- `ord tag delete <name> [--dry-run]`: opens with an exclusive write lock, removes an existing tag from the current view, records a signed `tag` operation, and syncs with colocated Git `refs/tags/*`.

Tags can be referenced in revsets by exact name (when a branch and tag share a name, the branch takes precedence) or unambiguously as `tag:<name>`. `ord log` displays tag badges alongside branch badges.

### `ord workspace <add | list | root | resolve | rename | remove | forget | prune | update-stale>`

Manages multiple named working copies sharing a single `.ord` object store and signed operation log, including optional linked Git worktree colocation. Each workspace keeps its own working-copy lock, `head`, `bisect-state.json`, `rebase-state`, `wc-state`, `checkout-pending`, and `wc-rev` in its local `.ord/` directory while secondary workspace root paths are recorded in the primary repository's `.ord/workspaces/<name>/root` registry and `.ord/objects`, `.ord/oplog`, `.ord/config`, `.ord/signers`, and `.ord/runs` remain shared, allowing concurrent `ord agent`, `ord switch`, `ord save`, `ord bisect`, and `ord rebase -i` runs across separate workspaces without cross-workspace state corruption or lock contention.

Subcommands:

- `ord workspace add <path> [--name <name>] [-r <revision> | --revision <revision>] [--json]`: creates a secondary workspace at `<path>` (defaulting the workspace name to the target directory's basename; `default` is reserved for the primary workspace), initializes its local `.ord/head` as detached, records its root in `.ord/workspaces/<name>/root`, checking out the requested revision (or `@` when omitted) and recording a signed `workspace` operation in the shared operation log. In a colocated Git repository, creates or attaches a validated linked Git worktree at `<path>` and adds `/.ord/` to the shared Git `info/exclude`. Fails atomically and rolls back local directory setup if any step fails.
- `ord workspace list [--json]`: opens the repository with a shared read lock, takes no snapshot, and lists all workspaces (`default` and every registered secondary workspace) with their current revision and active-workspace marker. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"workspace list"`).
- `ord workspace root [<name>] [--json]`: prints the root directory path of the current workspace (or the named workspace from the local `.ord/workspaces/<name>/root` registry).
- `ord workspace resolve <name> [--json]`: resolves a single registered workspace's path, availability, and staleness strictly read-only in O(1) without scanning sibling workspaces or the operation index. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"workspace resolve"`) containing `name`, `found`, `path`, `available`, `stale`, `unavailable_reason`, and `registered_workspaces`.
- `ord workspace rename <old> <new> [--json]`: renames a secondary workspace in the shared View, `.ord/workspaces/<name>/root` registry, and `<workspace>/.ord/workspace` pointer file. Refuses to rename `default`.
- `ord workspace remove <name> [-f | --force] [--json]`: removes a secondary workspace from the shared View, local registry, colocated Git worktree (when present), and disk. Refuses to remove `default`, the currently active workspace, or a workspace with unsaved working-copy changes or an active bisect or rebase session unless `-f`/`--force` is passed.
- `ord workspace forget <name> [--json]`: removes a secondary workspace from the shared repository view and local registry and records a signed `workspace` operation without deleting files on disk. Refuses to forget `default`.
- `ord workspace prune [-n | --dry-run] [--json]`: removes stale secondary workspaces whose directories no longer exist on disk from the shared View, local registry, and (when colocated) Git worktree metadata. Pass `-n`/`--dry-run` to preview without modifying state.
- `ord workspace update-stale [--json]`: updates the current workspace's working copy and local `wc-rev` when another workspace rewrote or moved its target revision (which otherwise refuses mutations with a stale-workspace error).

Single-workspace repositories continue encoding views as `pqvcs/view/v1` (or `v2` when tags are present) until a second workspace is added (`pqvcs/view/v3`).

### `ord key <export | export-manifest | import | list | label | trust | untrust | rotate | revoke | backup | restore>`

Manages signer public key export, team signer manifests, local device key rotation, revocation, passphrase-encrypted backup and restore, human-readable labels, and local trust decisions backed by a two-tier local-first trust store (user-global `<device_key_dir>/key-trust` honoring `ORD_KEY_DIR` / `PQVCS_KEY_DIR`, with optional repo-local overrides in `<repo_dir>/key-trust`).

Subcommands:

- `ord key export [<KEY_ID>] [--output <PATH>]`: exports the active device public key (or a specified repository signer `Key_ID` or unique hex prefix of at least 4 characters) in `pqvcs/publickey/v1` format without exposing secret key bytes.
- `ord key export-manifest [<KEY_ID>] [--all] [--label <NAME>] [--output <PATH>] [--no-public-key]`: exports or deterministically updates a plain-text `format = 1` team signer manifest for the active device key, a specific repository signer `Key_ID` (or unique hex prefix of at least 4 characters), or all repository signers (`--all`) without exposing secret key bytes.
- `ord key import <MANIFEST> [--local] [--dry-run] [--check] [--prune] [--yes]`: validates a plain-text team signer manifest and any inline or relative `pqvcs/publickey/v1` files, previews a deterministic diff, requires explicit confirmation (`--yes` or interactive prompt; never auto-trusts repository-tracked manifests), installs public keys into `.ord/signers/`, and atomically updates the user-global or repo-local (`--local`) trust store. Pass `--check` (conflicts with `--dry-run` and `--yes`) to check whether the target trust store matches the manifest without modifying disk state (exits `1` on drift), or `--prune` to clear trust (or record explicit local untrust overrides) for keys in the target scope absent from the manifest.
- `ord key list [--full] [--json]`: lists the active device key, repository signers, and local trust store entries with `Key_ID` (12-character prefixes with shortest unique prefixes highlighted by default, or full 96-character IDs with `--full`), label, trust/revocation status, revocation reason, and scope. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"key list"`).
- `ord key label <KEY_ID> <LABEL> [--local]`: assigns a human-readable label to a full 96-character hex `Key_ID` or unique hex prefix (at least 4 characters) in user-global or repo-local (`--local`) scope. Labels are displayed in `ord log`, `ord who`, `ord file annotate`, `ord blame`, `ord verify`, and `ord provenance`.
- `ord key trust <KEY_FILE_OR_KEY_ID> [--label <NAME>] [--local]`: marks a signer key as locally trusted from a `pqvcs/publickey/v1` file path (installing it into the repository `signers/` directory when run inside a repository; existing files take precedence over hex prefixes), a full 96-character hex `Key_ID`, or a unique hex prefix (at least 4 characters) matching a known key, optionally assigning a label at the same time.
- `ord key untrust <KEY_ID> [--local]`: clears local trust for a full 96-character hex `Key_ID` or unique hex prefix (at least 4 characters), or records a repo-local untrust override with `--local`, without deleting signer files in `signers/`.
- `ord key rotate [--local] [--label <NAME>]`: atomically archives the existing active device key under a unique non-overwriting backup entry in the private key directory, generates a fresh device keypair for the active profile, installs the new public key into `.ord/signers/` without removing historical signer files, and carries over or assigns the label.
- `ord key revoke <KEY_ID> [--local] [--reason <REASON>]`: marks a signer `Key_ID` (full 96-character hex ID or unique hex prefix of at least 4 characters) as revoked in user-global or repo-local (`--local`) scope without deleting signer files in `signers/`, preserving offline history verification.
- `ord key backup --output <PATH> [--passphrase-env <VAR> | --passphrase-file <PATH> | --passphrase-stdin] [--json]`: encrypts the active device key with a passphrase (PBKDF2-HMAC-SHA256 + AES-256-GCM, `pqvcs/key-backup/v1`) and writes it atomically to `<PATH>` with `0600` permissions on Unix.
- `ord key restore <BACKUP_FILE> [--passphrase-env <VAR> | --passphrase-file <PATH> | --passphrase-stdin] [--json]`: decrypts and validates an encrypted device key backup file, non-overwritingly archives any existing valid or damaged device key in the private key directory, and atomically installs the restored key with `0600` permissions on Unix.

Use `ord verify --trusted-only` to fail verification (exit status `1`) when any verified device signer or agent delegator is untrusted or revoked, or `ord verify --fail-on-revoked` to fail with exit status `1` when any verified device signer or agent delegator is revoked.

### `ord rehearse inventory`

Lists integration candidates and says why each is or is not available. Opens the repository with a shared read lock and writes nothing to the working copy, the ord repository directory, `.git`, any ref or any remote.

`ord rehearse inventory [--candidate <rev>]... [--github <owner/repo>] [--forge [--remote <remote>] [--repo <repo>]] [--limit <n>] [--json]`

- Sources, in order: `--candidate` arguments, ord branches, Git branch refs of a colocated repository, and open pull/merge requests when `--github` or `--forge` is given. `--github` runs `gh pr list` only (no fetch) and `--forge` queries the auto-detected Git remote forge across GitHub (`gh`), GitLab (`glab`), Gitea and Forgejo (`tea`), Azure DevOps (`az`), and Bitbucket Cloud / Bitbucket Data Center (`bitbucket` / `bitbucket-dc` via native HTTPS) (configurable with `--remote <remote>` and `--repo <repo>`, which require `--forge`); these are the only options that can use the network (`ORD_GH` / `ORD_GLAB` / `ORD_TEA` / `ORD_AZ` name alternate executables). If the required forge CLI (`gh`, `glab`, `tea`, or `az`) or native HTTP request is missing or fails, one `unknown` row says so.
- States: `available`, `missing-objects`, `shallow`, `format-mismatch`, `unsupported`, `unreadable`, `unknown`. Each unavailable row carries a reason and the next step.
- Rows sort by source, then name (byte order). At most `--limit` rows are listed (default 256, maximum 1024); the rest are reported as truncated.
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse inventory"`) whose `data.schema` is `pqvcs/rehearsal-inventory/v1`.

### `ord rehearse pairs`

Merges every candidate onto one pinned base, then every pair of candidates, in memory. Opens the repository with a shared read lock. The new objects live in an in-memory overlay that is never persisted, so nothing changes in the working copy, the ord repository directory, `.git`, any ref, the operation log or any remote.

`ord rehearse pairs [--base <rev>] [--candidate <rev>]... [--github <owner/repo>] [--forge [--remote <remote>] [--repo <repo>]] [--limit <n>] [--overlay-cap-mib <n>] [--format <text|matrix|dot|mermaid>] [--json]`

- Candidates are the ones `ord rehearse inventory` lists (including `--forge`, `--remote`, and `--repo`). Only `available` ones are merged; the others are listed with their reason and join no pair.
- `--base` pins one ord revision or Git commit. Without it, the one base every available candidate declares is used; different bases are an error. Each candidate is first integrated onto the base from its own merge base. One that conflicts with the base is `conflicts-with-base` and joins no pair. The base and the candidates must be the same kind, all Git commits or all ord revisions.
- Each pair is merged with the pinned base as common base and gets one class: `clean-disjoint` (no shared path), `clean-overlap` (both changed the same file, merged cleanly: file overlap, not a conflict), `conflict` (true merge conflict, with each path and its kind: `add-add`, `modify-delete`, `content`, `kind-mismatch`, `symlink`, `submodule`) or `error`. Conflicts are ord's own merge result. It has no rename detection and can conflict where Git merges.
- A Git tree whose attributes hand conversion to Git (`filter`, `ident`, `working-tree-encoding`) is refused, because that needs a scratch directory.
- `--overlay-cap-mib` (default 1024) bounds the new objects held in memory. Reaching it stops the run with `complete: false` and the reason; finished pairs are kept.
- `--format <text|matrix|dot|mermaid>` selects the non-JSON output format: `text` (default summary and non-disjoint details), `matrix` (symmetric terminal conflict matrix with legend and index key), `dot` (Graphviz DOT graph), or `mermaid` (Mermaid flowchart). Conflicts with `--json`.
- The same input gives byte-identical output. With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse pairs"`) whose `data.schema` is `pqvcs/rehearsal/v1`.

### `ord rehearse plan`

Runs the full local, read-only rehearsal pipeline in one in-memory session: inventory, base rehearsal, pairwise rehearsal, bounded aggregate group and order simulation, pure conflict graph construction, deterministic greedy repair waves, and aggregate wave merge verification and splitting. Opens the repository with a shared read lock and writes nothing to the working copy, `.ord`, `.git`, any ref, or any remote.

`ord rehearse plan [--base <rev>] [--candidate <rev>]... [--github <owner/repo>] [--forge [--remote <remote>] [--repo <repo>]] [--limit <n>] [--overlay-cap-mib <n>] [--group-size <n>] [--orders <n>] [--max-groups <n>] [--json]`

- Bounded group simulation tests connected sets of pairwise-clean candidates that share at least one changed path up to `--group-size` (default 3, maximum 8), up to `--max-groups` groups (default 512). By default, every group is simulated with each candidate last once; `--orders <n>` caps or selects deterministic orders.
- Group classes: `clean`, `conflict`, `order-dependent-conflict` (some orders merge cleanly while others conflict, recording exact triggering orders), `divergent-trees` (multiple orders merge cleanly to distinct tree IDs, recording both tree IDs and producing orders), or `error`.
- The conflict graph includes only `available` candidates as nodes and adds edges only for real pair conflicts, group conflicts, order-dependent conflicts, and order effects (never for clean file overlaps).
- Repair waves use deterministic greedy smallest-wave coloring (explicitly noted as not claiming minimum-wave optimality), report both `real_conflict_waves` and `file_overlap_waves`, exclude `unavailable` and `conflicts-with-base` candidates with their reasons, and verify each multi-candidate wave by aggregate merge (splitting and recording any wave that still conflicts).
- Stopping early at `--max-groups` or `--overlay-cap-mib` exits with status `2` and emits `complete: false`, `incomplete_reason`, and `groups.skipped_groups`.
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse plan"`) whose `data.schema` is `pqvcs/rehearsal/v1` and `data.stage` is `"plan"`.

### `ord rehearse package`

Emits an advisory-only, digest-bound repair package for one conflicted candidate. Never modifies any branch, working copy, `.ord`, `.git`, ref, or remote.

`ord rehearse package --candidate <rev> [--base <rev>] [--github <owner/repo>] [--forge [--remote <remote>] [--repo <repo>]] [--limit <n>] [--overlay-cap-mib <n>] [--group-size <n>] [--orders <n>] [--max-groups <n>] [--from-rehearsal <path>] [--check <cmd>]... [--output <path>] [--resolution-bundle <path>] [--json]`

- `--candidate <rev>` selects one conflicted candidate by exact name, `source:name`, short branch name (`refs/heads/<name>`), or pinned head. Refuses unavailable or conflict-free candidates.
- When `--from-rehearsal <path>` is given, parses the saved `ord rehearse plan --json` (or `pairs --json`) output and re-verifies every pinned base head, base tree, and candidate head against the local repository before emitting; mismatched or stale inputs are refused.
- `--check <cmd>` (repeatable) records caller-provided verification commands verbatim; no checks are invented or executed.
- `--output <path>` writes the package to a file instead of stdout.
- `--resolution-bundle <path>` reads matching local entries from `.ord/resolution-cache/` for the package's conflicted paths without mutating the repository, writes a companion `pqvcs/resolution-cache-bundle/v1` file to `<path>` (see the [Resolution Cache Bundle Wire Format](../format-spec/resolution-cache-bundle.md)), and records the raw file SHA-384 (`file_sha384`, over the exact serialized bundle bytes including `digest` and trailing `\n`) as the optional `digests.resolution_bundle_sha384` field in `pqvcs/repair-package/v1` (distinct from the domain-separated canonical payload `digest` reported by `ord resolve --cache-export --json`).
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse package"`) whose `data.schema` is `pqvcs/repair-package/v1`.

### `ord rehearse pr` (deprecated)

Deprecated hidden compatibility shim that forwards to `ord pr view` (emitting a deprecation warning on stderr). Inspects one pull request or merge request's metadata and unified diff across GitHub (`gh` / `ORD_GH`), GitLab (`glab` / `ORD_GLAB`), Gitea and Forgejo (`tea` / `ORD_TEA`), Azure DevOps (`az` / `ORD_AZ`), and Bitbucket Cloud / Bitbucket Data Center (`bitbucket` / `bitbucket-dc` via native HTTPS) in strictly read-only mode (releasing any `.ord` lock before making network calls or invoking the external forge CLI).

`ord rehearse pr <number> [--github <owner/repo>] [--forge <github|gitlab|gitea|forgejo|azure-devops|bitbucket|bitbucket-dc>] [--remote <remote>] [--repo <repo>] [--no-diff] [--json]`

- `<number>`: pull request or merge request number to inspect.
- `--github <owner/repo>`: explicit GitHub repository (`OWNER/REPO`); when omitted, the forge and repository are inferred from the colocated Git remote (optionally overridden with `--forge <github|gitlab|gitea|forgejo|azure-devops|bitbucket|bitbucket-dc>`, `--remote <remote>`, and `--repo <repo>`).
- `--no-diff`: show only pull/merge request metadata without fetching the unified diff.
- With `--json`, emits the `ordinality.cli.v1` envelope (`"command":"rehearse pr"`) containing `forge`, `repo`, `number`, `title`, `state`, `author`, `base_ref`, `head_ref`, `head_oid`, `url`, `body`, `draft` (boolean), and `diff`.

### `ord bisect <start | good | bad | skip | run | status | reset>`

Binary-searches revision history across linear and merge-containing DAGs to isolate the first bad revision without recording operations in `.ord/oplog`, writing to `.ord/objects`, or touching `.git/BISECT_LOG`.

- `ord bisect start [--bad <rev>] --good <rev>... [--no-checkout] [--json] [-- <path>...]`: starts a local bisect session in `.ord/bisect-state.json` (`pqvcs/bisect-state/v1`). Requires a clean working copy with no unresolved conflicts. Resolves all revision arguments through the standard revset resolver (including `@`, branches, `Change_ID` / `Revision` prefixes, parent offsets, `run:<prefix>`, and `run:<prefix>:before`). When one or more trailing `<path>...` filters are provided after `--`, candidate planning prunes revisions that do not modify any listed file or directory relative to their parents.
- `ord bisect good [<rev>] [--json]` / `ord bisect bad [<rev>] [--json]` / `ord bisect skip [<rev>...] [--json]`: marks the current candidate (or explicit revision(s)) and materializes the next balanced-ancestor midpoint into the working copy.
- `ord bisect run [--isolated] [--json] -- <command> [args...]`: runs `<command>` automatically on each candidate (exit `0` = good, `125` = skip, `1..=127` = bad, `>= 128` or signal = abort). With `--isolated`, materializes each candidate in a temporary directory without touching the active working copy.
- `ord bisect status [--json]`: displays the active bisect bounds, remaining candidates, estimated steps, and current tested revision.
- `ord bisect reset [--json]`: restores the original working-copy tree and removes `.ord/bisect-state.json`.

When a culprit is isolated, `ord bisect` reports its `Revision`, `Change_ID`, description, offline-verified signer `Key_ID`, and coding-agent `Run_ID` (with a ready-to-run `ord undo --run <prefix>` hint when an agent run introduced the regression). While a bisect session is active, mutating commands (`save`, `rebase`, `merge`, `restore`, `undo`) refuse until you run `ord bisect reset`. All subcommands support `--json` in the `ordinality.cli.v1` envelope with payload schema `pqvcs/bisect/v1`.

## What `verify` proves

`ord verify` checks that:

- each signer's operations form that signer's signed local-operation chain;
- every public key file in `.ord/signers/<Key_ID hex>` holds the key named by its file name;
- every agent run's delegation signature verifies under a device key in `.ord/signers/`;
- every agent-signed operation names its delegation's Entry_ID and Run_ID;
- every agent-signed operation is signed by the delegation's agent key;
- every agent operation's client time is inside the delegation window;
- no delegation lasts more than 7 days;
- each operation's first input is the previous operation's first output;
- every undo operation's second input names an earlier operation;
- every run closed operation is Device-signed and names the start operation of a run with no end operation;
- every object reachable from any operation's outputs exists in `.ord/objects/`, hashes to its Object_ID, and decodes as its kind when this build knows that kind.

Together, those checks prove that the repository is internally consistent and that the operations are signed by the listed keys.

They do not prove that a listed device key is yours. Compare the device Key_ID in the verify output with the full Key_ID printed by `ord who`. This is a trust-on-first-use limit in the current local preview until a planned identity log exists.

`verify` also does not prove containment of an agent. It proves which key signed an operation. It does not prove the agent could not read or use your device key, because a same-user process can read the device key file.

## Windows working-copy behavior

Windows cannot represent every tree. `ord` never renames or converts a path to make it fit. A path it cannot write is left unmaterialized with a reason, kept in history, and carried forward by later snapshots.

### Names and case

- `ord init` probes whether the disk is case-insensitive and records the answer in `.ord/config`.
- On a case-insensitive disk, if `README` and `readme` occur in one tree, the first name in byte order is written. The others are unmaterialized with reason `case clash`.
- Reserved device names are unmaterialized: `CON`, `PRN`, `AUX`, `NUL`, `COM0` to `COM9`, `COM¹` to `COM³`, `LPT0` to `LPT9` and `LPT¹` to `LPT³`. ASCII case does not matter, and anything from the first `.` is ignored for this check.
- Names containing `<`, `>`, `:`, `"`, `\`, `|`, `?`, `*` or a byte below 32 are unmaterialized.
- Names ending in a space or period are unmaterialized.
- A component longer than 255 UTF-16 code units is unmaterialized.
- A name that is not valid UTF-8 is unmaterialized on checkout. A disk name that is not valid Unicode is skipped on snapshot with a warning.
- A `~` followed by a digit can be an 8.3 short-name alias of an existing file. Such an alias is left unmaterialized rather than replacing the long-named file.
- `.ord` and `.git` are never recorded. Tree names that fold to `.ord` or `.git`, or to `ORD~<digits>` or `GIT~<digits>` in any case, are rejected on every platform. This includes trailing-space and trailing-period forms and Unicode simple-uppercase lookalikes.

A new path that is valid on this disk but invalid on another platform is still recorded. The snapshot or save that records it shows a portability warning naming the path and reason.

### Long paths

Paths longer than 260 characters work through the Rust standard library's verbatim-path support. No registry setting is needed for `ord` itself. Other tools can still fail on those paths. Saving a new path longer than 260 characters shows a portability warning.

### Files in use and read-only files

When Windows or another program holds a file open, checkout retries replacement after 50, 100, 200, 400 and 800 ms. If it still cannot replace the file, it leaves the old file in place, records the path as pending, and continues with the others. The next command retries pending paths first.

A read-only file is not retried. It becomes pending at once with the reason `read-only file`.

### Symlinks, junctions and executable files

Creating a symlink can require a privilege or Developer Mode. If creation fails for lack of privilege, `ord` writes a plain file containing the link target. Snapshot reads that file back as the same symlink, so the tree does not change unless you edit it.

`ord` never writes through a symlink in a parent path. A symlink in a parent path can be replaced only after its target text is stored; the target is never written through it. A Windows junction (or other non-symlink reparse point) is treated as an unsupported entry rather than a symlink: `ord` leaves it untouched at both leaf and parent paths, never reads or writes through it, and records any descendant path blocked by a parent junction as unmaterialized (`path in the way`).

Windows has no executable bit. Snapshot keeps an existing file's kind, file or executable file, from the previous tree. A new file is recorded as a plain file. Checkout writes executable files as plain files on Windows.

### Bytes and line endings

File bytes are exactly the bytes on disk. CRLF is never converted to LF, and LF is never converted to CRLF. `ord status` labels a file whose only difference is line endings as `(line endings only)`.

### Crash note

Windows has no portable directory flush in this code. After a power cut, a just-created object or signer file can be missing even though an operation names it. `ord verify` then reports the missing object. The working files are still on disk for the next snapshot.

## Device keys and backups

Your device key signs local operations. One key exists per OS user per algorithm binding and is shared by all repositories.

The device key directory is chosen in this order:

1. `PQVCS_KEY_DIR`, when that environment variable is set, on every platform;
2. `%LOCALAPPDATA%\pqvcs` on Windows;
3. `$XDG_DATA_HOME/pqvcs` when `XDG_DATA_HOME` is set and not empty;
4. `$HOME/.local/share/pqvcs` otherwise.

The usual paths are:

```text
C:\Users\<you>\AppData\Local\pqvcs
~/.local/share/pqvcs
```

Depending on the profile and build, a key file is named one of:

```text
device-key-default
device-key-default-interim
device-key-strict
```

The private key is plaintext inside that file. Public keys are stored in the repository as `.ord/signers/<Key_ID hex>`; private keys are never stored there. On Unix, the key directory is mode `0700`, the key file is mode `0600`, and group- or world-accessible files and directories are refused. On Windows, the file inherits the access rules of `%LOCALAPPDATA%`, normally the user, SYSTEM and Administrators. Protection is file permissions plus disk encryption.

Back up the device key directory the way you would back up SSH private keys. For example, on Windows PowerShell:

```powershell
Copy-Item "$env:LOCALAPPDATA\pqvcs" "D:\backups\pqvcs" -Recurse
```

On Linux:

```console
cp -a "$HOME/.local/share/pqvcs" /mnt/backups/pqvcs
```

If `PQVCS_KEY_DIR` is set, back up that directory instead. Keep the backup private. Do not print or commit the key file.

The key store never overwrites, renames or deletes an existing key entry. If the key is lost, the next command creates a new device key and later operations form a new signer chain. The public keys already in `.ord/signers/` remain part of the repository history.

Device keys are separate from the signing on-ramp's keys. `ord` never reads or signs with an on-ramp key, and nothing moves or deletes the on-ramp's key files. `PQVCS_SIGN_KEY_DIR` is the on-ramp's separate directory variable.

## Current preview limits

- Ordinality is a local-first early developer preview with no server, no background daemon, no network sync, and no multi-user landing service.
- `sync`, `park`, and `land` are not commands in this preview.
- File formats are drafts and not frozen; do not assume forward or backward compatibility.
- No FIPS-validated build is shipped and no CNSA 2.0 compliance claim is offered.
- Git author and committer identities are unverified claims inside Git commit bytes.
- Agent attribution is cooperative. A same-user agent can read the device key file.
- After Ctrl-C kills `ord agent`, the next device-mode writing command records a Device-signed `run closed` snapshot. An agent-mode writer can recover only when its own delegating Device_Key is already available. That snapshot is part of the dead run for undo by run; other agent-mode commands fail closed until recovery happens.
- New untracked files over 1 MiB are not added automatically unless `max_new_file_size` is changed. Use `ord save --include <path>`.
- Device keys are plaintext files protected by file permissions and disk encryption, not hardware-backed keys. Back them up like SSH keys.
- Apple Developer code signing and notarization are not supported in this preview (macOS prebuilt binaries for Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin` are ad-hoc signed / unsigned, so Gatekeeper may require clearing quarantine attributes or allowing execution in Privacy & Security).

## Exit statuses and error output

Exit statuses are:

- `0`: success;
- `1`: a failed operation (including verification failure, repository errors, alias/preference load errors, structured refusals from `ord proof create` or `ord proof verify`, and I/O errors in `--json` mode);
- `2` / `64`: a usage error from argument parsing (`64` (`EX_USAGE`) for `ord proof verify` usage errors; `2` for general CLI usage errors and `--json` with `--quiet` conflicts);
- `3`: an `IncompleteProof` verdict from `ord proof verify` (missing dependency objects or capsule sections);
- `74`: an I/O error (`EX_IOERR`) while reading inputs in `ord proof verify` in human (non-`--json`) mode.

Errors are printed as:

```text
ord: <reason>
```

Warnings are printed as:

```text
ord: warning: <reason>
```

Paths and descriptions are escaped before display. Printable ASCII bytes other than `\` are shown as they are, `\` is shown as `\\`, and every other byte is shown as `\xHH`.

If a command fails after it already recorded an operation, the error names that operation and the recovery command:

```text
ord: recorded operation <Op_ID prefix>; run 'ord undo' to take it back: <reason>
```

`ord agent -- <command>...` is different for its child command: after a successful launch and run end, its exit status is the child command's exit status (or `1` if killed by a signal).
