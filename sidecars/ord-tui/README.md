# `ord-tui` — Opt-in Ratatui TUI for Ordinality

`ord-tui` is an isolated, opt-in terminal UI built with `ratatui` and `crossterm` that renders live Ordinality repository state exclusively through the documented `ordinality.cli.v1` JSON contract (`ord --json`).

## Architecture & Guardrails

- **Standalone workspace**: `sidecars/ord-tui/Cargo.toml` defines its own `[workspace]`, keeping the default `ord` binary, verifier build graph, and root `Cargo.lock` completely unchanged.
- **Zero duplicated domain logic**: All repository reads and mutations are delegated to `ord --json` subprocesses with `--lock-timeout`.
- **Read-only by default**: Inspection panes invoke read-only commands (`ord status --no-snapshot --json`, `ord log --all --json`, `ord diff --json`, `ord blame --json`, `ord evolog --json`, `ord resolve --list --json`, `ord agent list --json`, `ord verify --json`, `ord rehearse plan --json`).
- **Dry-run-first mutations**: Destructive or history-rewriting actions (`restore`, `switch`, `squash`, `rebase`, `abandon`, `undo`, `redo`, `resolve --mark-resolved`, and `undo --run`) always run `--dry-run --json` first and display the preview in a confirmation modal before executing. Non-interactive flags (`--non-interactive`) are passed wherever supported (`save`, `switch`), and interactive external editors or prompts are never spawned inside raw mode.

## One-Command Installation

Install `ord` and `ord-tui` together with SHA-256 and GitHub build provenance verification:

- **macOS / Linux (POSIX installer)**:
  ```bash
  scripts/install-ord.sh --with-tui
  # Upgrade an existing install:
  scripts/install-ord.sh --with-tui --upgrade
  # Or build both from a local checkout:
  scripts/install-ord.sh --from-source --with-tui
  ```
- **Windows / PowerShell**:
  ```powershell
  pwsh scripts/install-ord.ps1 -WithTui
  # Upgrade an existing install:
  pwsh scripts/install-ord.ps1 -WithTui -Upgrade
  ```
- **Homebrew (macOS & Linux, numbered stable releases only)**:
  Homebrew installation via `Ordinality-Labs/tap` is reserved for numbered stable releases published by `.github/workflows/release.yml` and is not populated for `v0.1.0-preview.N` prereleases (during the preview, use the installer scripts above, the prebuilt GitHub Release archives, the evaluation container, or Cargo source builds):
  ```bash
  brew tap Ordinality-Labs/tap && brew install ordinality
  ```
- **Evaluation container**:
  ```bash
  docker build -t ordinality-eval .
  docker run -it --rm ordinality-eval
  # `ord`, `ordinality`, `pqvcs-sign`, and `ord-tui` are on PATH.
  ```

## Install from GitHub Releases (Manual)

Tagged GitHub Releases and `v0.1.0-preview.N` prereleases publish `ord-tui-<tag>-<target>` archives for Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`, `aarch64`) alongside `SHA256SUMS` and GitHub build provenance attestations:

```bash
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf ord-tui-<tag>-<target>.tar.gz
./ord-tui -C /path/to/repo
```

On Windows, extract `ord-tui-<tag>-<target>.zip` and run `.\ord-tui.exe -C C:\path\to\repo`.

## Build & Run from Source

```bash
cargo build --manifest-path sidecars/ord-tui/Cargo.toml
cargo run --manifest-path sidecars/ord-tui/Cargo.toml -- -C /path/to/repo --ord-bin /path/to/ord
# Disable mouse capture on startup for immediate native terminal text selection:
cargo run --manifest-path sidecars/ord-tui/Cargo.toml -- --no-mouse -C /path/to/repo
```

### CLI Options

| Flag | Description |
| --- | --- |
| `-C`, `--repo <PATH>` | Target Ordinality repository directory (defaults to `.`) |
| `--ord-bin <PATH>` | Path to the `ord` binary (defaults to `ORD_BIN` or `ord` on `PATH`) |
| `--lock-timeout <DURATION>` | Repository lock timeout passed to `ord --lock-timeout` (defaults to `5s`) |
| `--proof <PATH>` | Optional `.ocp` proof bundle to inspect in the Proof/Waves tab |
| `--config <PATH>` | Path to a TOML configuration file (overrides `ORD_TUI_CONFIG` and XDG default) |
| `--no-mouse` | Disable terminal mouse capture (allows immediate native terminal text selection) |
| `-V`, `--version` | Print version information and exit |
| `--json` | Emit minified JSON output (supported with `--version`) |

## Configuration (TOML)

`ord-tui` loads optional theme, diff view, and keybinding customization from a TOML file using the following resolution order:

1. `--config <PATH>` CLI flag
2. `ORD_TUI_CONFIG` environment variable
3. `$XDG_CONFIG_HOME/ord-tui/config.toml` (falling back to `$HOME/.config/ord-tui/config.toml`)

If no config file exists at the default XDG path, `ord-tui` starts cleanly with built-in defaults. Any syntax error, missing explicit config file, unknown section or action/color key, invalid color value, or attempt to rebind `Ctrl+c` produces a non-fatal warning and falls back to defaults.

### Supported TOML sections

- **`[theme]`**: select a built-in preset with `preset = "dark" | "light" | "high-contrast"` (top-level `theme = "light"` shorthand is also supported) and optionally override semantic color keys directly under `[theme]`.
- **`[theme.colors]` / `[colors]`**: override individual semantic palette tokens (such as `accent`, `border_focused`, `diff_added`, `diff_deleted`, `diff_hunk_selected`) on top of the active preset.
- **`[keys]` / `[keymap]`**: rebind normal-mode actions (snake_case or kebab-case action names) to a key string or array of key strings. `Ctrl+c` is reserved as a non-remappable emergency exit binding in all modes.
- **`[diff]`**: configure default diff presentation with `layout = "unified" | "side-by-side"` (aliases `"split"` and `"sbs"` are also accepted; defaults to `"unified"`) and boolean `wrap = true | false` to set initial code line wrapping.
- **`[commands.<id>]`**: declare user-defined commands surfaced in the Command Palette (`Ctrl+p`) and optionally bound to a shortcut key (`key`). Supports `title`, `command` (string or argv array), optional `tab` / `tabs` scope, optional `prompt`, and `output = "terminal" | "banner" | "modal"`. Template variables (`{{revision}}`, `{{change_id}}`, `{{file}}`, `{{agent_run}}`, `{{workspace}}`, `{{prompt}}`, `{{repo}}`) are expanded directly into structured `argv` elements without shell interpolation.

Example `$XDG_CONFIG_HOME/ord-tui/config.toml`:

```toml
[theme]
preset = "high-contrast"

[theme.colors]
accent = "cyan"
diff_hunk_selected = "#22c55e"

[diff]
layout = "side-by-side"
wrap = true

[keys]
next_block = "}"
prev_block = "{"
toggle_hunk = "Space"
clear_hunks = "c"
toggle_wrap = "W"

[commands.test_file]
title = "Run Cargo Test"
command = ["cargo", "test", "--", "{{prompt}}"]
tab = "status"
prompt = "Filter test name:"
output = "modal"
key = "Ctrl+t"
```

## Mouse Controls & Capture Toggle

Mouse capture is enabled by default in interactive terminals (and disabled cleanly on normal exit, `Ctrl+c`, or panic):

- **Wheel / Trackpad scroll**: Scrolls the hovered list pane, detail pane, `Proof/Waves` pane, `ConfirmModal` dry-run preview, or `PickerModal` list without changing keyboard focus.
- **Left-click**: Switches tabs in the header bar (on both wide and 80-column compact layouts), focuses split panes, and selects exact rows in scrolled or filtered lists and pickers.
- **Double-click**: Activates the selected list row or picker entry (equivalent to pressing `Enter`; destructive actions still open their dry-run confirmation modal first).
- **Modal trapping**: Clicks and wheel events while the help overlay or any modal is open never modify underlying tabs or panes.
- **Native text selection**: Launch with `ord-tui --no-mouse`, or press `Alt+m` / `F2` at runtime to toggle terminal mouse capture off and back on (feedback is shown in the footer banner).

## Keybindings

Built-in views include an inline unified diff preview pane on the **Status** tab (showing the selected file's diff below the compact repository summary when terminal height permits) and built-in syntax highlighting across **Diff**, **Blame**, and **Conflicts** (with unified and side-by-side layouts toggled via `v`).

| Key | Action |
| --- | --- |
| `1`–`9`, `0`, `-`, `[`, `]` | Switch views (`TabStatus` `1`, `TabLog` `2`, `TabDiff` `3`, `TabBlame` `4`, `TabEvolog` `5`, `TabConflicts` `6`, `TabAgents` `7`, `TabProof` `8`, `TabPrs` `9`, `TabWorkspaces` `0`, `TabOplog` `-`; `PrevTab` `[`, `NextTab` `]`); tabs load lazily on first visit |
| `Alt+m` / `F2` | Toggle terminal mouse capture on/off (allows native terminal text selection) |
| `Tab` / `Shift+Tab` | Toggle focus between left and right panes in split views (`TogglePane`) |
| `j` / `k` / `Up` / `Down` | Move selection or scroll the focused detail pane (`MoveDown` / `MoveUp`) |
| `g` / `G` | Jump to top / bottom of the focused list or detail pane (`JumpTop` / `JumpBottom`) |
| `Ctrl+d` / `Ctrl+u` | Scroll half a page down / up in the focused pane (`HalfPageDown` / `HalfPageUp`) |
| `PgUp` / `PgDn` | Scroll detail pane by a page (`PageUp` / `PageDown`) |
| `{` / `}` | Jump to previous / next hunk (Diff tab) or conflict block (Conflicts tab) (`PrevBlock` / `NextBlock`) |
| `Space` / `c` (Diff tab) | Toggle / clear hunk selection (`ToggleHunk` / `ClearHunks`); apply selected hunks with `x` (`Restore`), `L` (`Split`), or `S` (`Squash`) |
| `h` / `l` / `Left` / `Right`, `Home` (Status / Diff / Blame / Conflicts / PRs) | Pan horizontally / reset horizontal scroll to column 0 when line wrap is off (`ScrollLeft` / `ScrollRight` / `ResetHScroll`; on Conflicts, `h` resolves the selected hunk) |
| `W` (Status / Diff / Blame / Conflicts / PRs) | Toggle code line wrapping (`ToggleWrap`) |
| `v` (Diff / Conflicts / PRs tabs) | Toggle unified / side-by-side diff layout with syntax highlighting (`ToggleDiffLayout`) |
| `/` (non-Log list tabs) / `f` | Incremental case-insensitive filter for the active list (`Filter`; `Enter` keeps filter, `Esc` clears) |
| `/` / `n` / `N` (focused right detail pane) | Search inside focused detail pane and jump to next / previous match (`PaneSearch` / `SearchNext` / `SearchPrev`) |
| `Enter` | Inspect diff or activate selected file, revision, or item (`Activate`) |
| `b` (Status tab) | Open Blame for selected file (`OpenBlame`) |
| `d` (Oplog / Agents / Evolog tabs) | Open read-only diff for selected entry (`OpenDiff`) |
| `e` (Log tab) | Open Evolution Log for selected revision (`OpenEvolog`) |
| `s` (Status / Log tabs) | Prompt for message and run `ord save -m <msg> --non-interactive --json` (`Save`) |
| `d` (Status / Log tabs) | Prompt for message and run `ord describe` on `@` or selected revision (`Describe`) |
| `c` (Status / Log tabs) | Open branch picker (`ord branch list --json`) and dry-run preview `ord switch --non-interactive` (`BranchSwitch`) |
| `n` (Status / Log tabs) | Prompt for name and create a branch (`ord branch create`) (`BranchCreate`) |
| `D` (Status / Log tabs) | Open branch picker and confirm `ord branch delete` (`BranchDelete`) |
| `M` / `v` / `z` (Status / Log tabs) | Merge revisions (`ord merge`, `Merge`), revert revision (`ord revert`, `Revert`), or open stash menu (`ord stash`, `Stash`) |
| `X` (Status tab) | Dry-run preview and confirm `ord clean` for untracked files (`Clean`) |
| `x` (Status / Diff tabs) | Dry-run preview and confirm `ord restore -- <path>` (Status) or hunk-scoped `ord restore --hunk ...` for selected hunks (Diff) (`Restore`) |
| `L` (Status / Log / Diff tabs) | Dry-run preview and confirm `ord split` by path or hunk-scoped `ord split --hunk ...` for selected hunks (Diff) (`Split`) |
| `/` (Log tab) | Filter log by revset (`ord log -r <revset> --json`; empty resets to `--all`) (`LogRevset`) |
| `m` (Log tab) | Compare two revisions via `ord diff --from --to` (`LogCompare`) |
| `Ctrl+p` | Open fuzzy-searchable Command Palette across all built-in actions, tabs, and `[commands.<id>]` entries (`CommandPalette`) |
| `:` | Open ad-hoc command prompt (suspends TUI cleanly and refreshes repo state on exit) (`AdHocCommand`) |
| `T` / `E` / `C` / `Ctrl+y` | Cycle built-in theme preset (`dark` / `light` / `high-contrast`, `SwitchTheme`), open Error Inspector (`ErrorInspector`), or copy selected identifier via OSC 52 (`CopyIdentifier`) |
| `e` (Status / Diff / Conflicts) | Open selected file in `$VISUAL` / `$EDITOR` (suspends/resumes TUI cleanly and refreshes) (`OpenEditor`) |
| `S` (Log / Diff tabs) | Enter visual DAG target selection (`j`/`k`, `Enter` to preview, `m` for manual revset) for `ord squash` (Log) or hunk-scoped `ord squash --hunk ...` (Diff) (`Squash`) |
| `R` (Log tab) | Enter visual DAG target selection (`j`/`k`, `Enter` to preview, `m` for manual revset) for `ord rebase` (`Rebase`) |
| `A` (Log tab) | Dry-run preview and confirm `ord abandon` for selected revision (`Abandon`) |
| `R` / `D` / `m` (Oplog tab) | Dry-run preview and restore selected operation (`ord op restore`, `OpRestore` `R`), diff selected operation to `@` via `ord op diff` (`OpDiff` `D`), or compare two operations via `ord op diff` (`OpCompare` `m`) |
| `h` / `n` / `N` / `t` / `m` (Conflicts tab) | Resolve selected conflict hunk (`ConflictResolveHunk` `h`), jump to next/previous conflict hunk (`ConflictNextHunk` `n` / `ConflictPrevHunk` `N`), pick conflict side (`current`/`after`/`before`) for `ord resolve --take <side>` (`ConflictTakeFile` `t`), or dry-run preview and confirm `ord resolve --mark-resolved` (`ConflictMarkResolved` `m`) |
| `d` / `c` / `R` / `m` / `P` / `x` / `u` (Agents tab) | Agent Diff (`AgentDiff`) / Checkpoint (`AgentCheckpoint`) / Rollback dry-run (`AgentRollback`) / Compare (`AgentCompare`) / Promote dry-run (`AgentPromote`) / Close (`AgentClose`) / Selective Undo (`Undo`) |
| `n` / `R` / `x` / `D` / `P` / `U` (Workspaces tab) | Workspace Add (`WorkspaceAdd`) / Rename (`WorkspaceRename`) / Remove (`WorkspaceRemove`) / Forget (`WorkspaceForget`) / Prune dry-run (`WorkspacePrune`) / Update Stale (`WorkspaceUpdateStale`) |
| `w` / `a` / `c` (Workspaces tab) | Toggle live watch stream (`WatchToggle`), toggle watch filter All/Selected (`WatchFilterToggle`), or clear watch events (`WatchClear`) |
| `F` / `p` / `P` / `Y` / `y` (non-PRs) / `Ctrl+x` (Global) | Git Fetch (`RemoteFetch`), Pull (`RemotePull`), Push (non-Agents/Workspaces, `RemotePush`), Sync (`GitSync`), open Git menu (`GitMenu`), or cancel in-flight remote operation (`CancelRemote`) |
| `y` / `K` / `o` / `N` / `M` (PRs tab) | PR Sync stack (`PrSync`), run readiness check (`PrCheck`), checkout PR (`PrCheckout`), create PR (`PrCreate`), or mark ready/draft (`PrReady`) |
| `s` / `d` / `t` / `R` / `a` / `x` / `m` (PRs tab) | Cycle PR detail view Overview/Diff/Threads (`PrCycleDetailView`), view PR diff (`PrViewDiff`), view review threads (`PrViewThreads`), submit PR review (`PrReview`), reply to selected thread (`PrReply`), resolve/unresolve selected thread (`PrResolveThread`), or merge PR (`PrMerge`) |
| `u` (other tabs) / `U` (other tabs) | Dry-run preview of `ord undo` (`Undo`) / `ord redo` (`Redo`) |
| `r` | Refresh active tab in the background and mark other tabs dirty (`Refresh`) |
| `?` / `Esc` | Toggle help overlay (`Help`) / cancel modal without mutating repo or clear active filter (`CancelOrClear`) |
| `q` / `Ctrl+c` | Quit (`Quit`; `Ctrl+c` exits cleanly from all modes and modals) |
