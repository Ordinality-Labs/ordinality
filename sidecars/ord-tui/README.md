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

## Mouse Controls & Capture Toggle

Mouse capture is enabled by default in interactive terminals (and disabled cleanly on normal exit, `Ctrl+c`, or panic):

- **Wheel / Trackpad scroll**: Scrolls the hovered list pane, detail pane, `Proof/Waves` pane, `ConfirmModal` dry-run preview, or `PickerModal` list without changing keyboard focus.
- **Left-click**: Switches tabs in the header bar (on both wide and 80-column compact layouts), focuses split panes, and selects exact rows in scrolled or filtered lists and pickers.
- **Double-click**: Activates the selected list row or picker entry (equivalent to pressing `Enter`; destructive actions still open their dry-run confirmation modal first).
- **Modal trapping**: Clicks and wheel events while the help overlay or any modal is open never modify underlying tabs or panes.
- **Native text selection**: Launch with `ord-tui --no-mouse`, or press `Alt+m` / `F2` at runtime to toggle terminal mouse capture off and back on (feedback is shown in the footer banner).

## Keybindings

| Key | Action |
| --- | --- |
| `1`–`9`, `0`, `-`, `[`, `]` | Switch views (Status, Log, Diff, Blame, Evolog, Conflicts, Agents, Proof/Waves, PRs, Workspaces, Oplog); tabs load lazily on first visit |
| `Alt+m` / `F2` | Toggle terminal mouse capture on/off (allows native terminal text selection) |
| `Tab` / `Shift+Tab` | Toggle focus between left and right panes in split views |
| `j` / `k` / `Up` / `Down` | Move selection or scroll the focused detail pane |
| `g` / `G` | Jump to top / bottom of the focused list or detail pane |
| `Ctrl+d` / `Ctrl+u` | Scroll half a page down / up in the focused pane |
| `PgUp` / `PgDn` | Scroll detail pane by 10 lines |
| `/` (non-Log list tabs) / `f` | Incremental case-insensitive filter for the active list (`Enter` keeps filter, `Esc` clears) |
| `Enter` | Inspect diff for selected file or revision |
| `b` (Status tab) | Open Blame for selected file |
| `e` (Log tab) | Open Evolution Log for selected revision |
| `s` (Status / Log tabs) | Prompt for message and run `ord save -m <msg> --non-interactive --json` |
| `d` (Status / Log tabs) | Prompt for message and run `ord describe` on `@` or selected revision |
| `c` (Status / Log tabs) | Open branch picker (`ord branch list --json`) and dry-run preview `ord switch --non-interactive` |
| `n` (Status / Log tabs) | Prompt for name and create a branch (`ord branch create`) |
| `D` (Status / Log tabs) | Open branch picker and confirm `ord branch delete` |
| `x` (Status tab) | Dry-run preview and confirm `ord restore -- <path>` for selected file |
| `/` (Log tab) | Filter log by revset (`ord log -r <revset> --json`; empty resets to `--all`) |
| `S` (Log tab) | Prompt for destination and dry-run preview `ord squash` for selected revision |
| `R` (Log tab) | Prompt for destination and dry-run preview `ord rebase` for selected revision |
| `A` (Log tab) | Dry-run preview and confirm `ord abandon` for selected revision |
| `t` (Conflicts tab) | Pick conflict side (`current`/`after`/`before`) and run `ord resolve --take <side>` |
| `m` (Conflicts tab) | Dry-run preview and confirm `ord resolve --mark-resolved` for selected path |
| `u` (Agents tab) | Dry-run preview of `ord undo --run <id>` |
| `u` (other tabs) / `U` | Dry-run preview of `ord undo` / `ord redo` |
| `r` | Refresh active tab in the background and mark other tabs dirty |
| `?` / `Esc` | Toggle help overlay / cancel modal without mutating repo / clear active filter |
| `q` / `Ctrl+c` | Quit (`Ctrl+c` exits cleanly from all modes and modals) |
