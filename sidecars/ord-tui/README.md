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
| `1`–`8`, `Tab`, `Shift+Tab` | Switch views (Status, Log, Diff, Blame, Evolog, Conflicts, Agents, Proof/Waves) |
| `j` / `k` / `Up` / `Down` | Move selection |
| `PgUp` / `PgDn` | Scroll diff, blame, or proof/waves pane |
| `Enter` | Inspect diff for selected file or revision |
| `b` (Status tab) | Open Blame for selected file |
| `e` (Log tab) | Open Evolution Log for selected revision |
| `u` (Agents tab) | Dry-run preview of `ord undo --run <id>` |
| `r` | Refresh active view |
| `?` | Toggle help overlay |
| `q` / `Ctrl+C` | Quit |
