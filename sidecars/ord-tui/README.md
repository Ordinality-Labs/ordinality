# `ord-tui` — Opt-in Ratatui TUI for Ordinality

`ord-tui` is an isolated, opt-in terminal UI built with `ratatui` and `crossterm` that renders live Ordinality repository state exclusively through the documented `ordinality.cli.v1` JSON contract (`ord --json`).

## Architecture & Guardrails

- **Standalone workspace**: `sidecars/ord-tui/Cargo.toml` defines its own `[workspace]`, keeping the default `ord` binary, verifier build graph, and root `Cargo.lock` completely unchanged.
- **Zero duplicated domain logic**: All repository reads and mutations are delegated to `ord --json` subprocesses with `--lock-timeout`.
- **Read-only by default**: Inspection panes invoke read-only commands (`ord status --no-snapshot --json`, `ord log --all --json`, `ord diff --json`, `ord blame --json`, `ord evolog --json`, `ord resolve --list --json`, `ord agent list --json`, `ord verify --json`, `ord rehearse plan --json`).
- **Dry-run-first agent undo**: Pressing `u` on an agent run always runs `ord undo --run <id> --dry-run --json` first and displays the planned file actions in a confirmation modal before executing `ord undo --run <id> --yes --json`.

## Install from GitHub Releases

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
```

## Keybindings

| Key | Action |
| --- | --- |
| `1`–`8`, `[`, `]` | Switch views (Status, Log, Diff, Blame, Evolog, Conflicts, Agents, Proof/Waves); tabs load lazily on first visit |
| `Tab` / `Shift+Tab` | Toggle focus between left and right panes in split views |
| `j` / `k` / `Up` / `Down` | Move selection or scroll the focused detail pane |
| `g` / `G` | Jump to top / bottom of the focused list or detail pane |
| `Ctrl+d` / `Ctrl+u` | Scroll half a page down / up in the focused pane |
| `PgUp` / `PgDn` | Scroll detail pane by 10 lines |
| `/` | Incremental case-insensitive filter for the active list (`Enter` keeps filter, `Esc` clears) |
| `Enter` | Inspect diff for selected file or revision |
| `b` (Status tab) | Open Blame for selected file |
| `e` (Log tab) | Open Evolution Log for selected revision |
| `u` (Agents tab) | Dry-run preview of `ord undo --run <id>` |
| `r` | Refresh active tab in the background and mark other tabs dirty |
| `?` / `Esc` | Toggle help overlay / close modal / clear active filter |
| `q` / `Ctrl+c` | Quit (`Ctrl+c` exits cleanly from all modes and modals) |
