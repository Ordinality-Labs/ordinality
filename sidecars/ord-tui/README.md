# `ord-tui` — Opt-in Ratatui TUI for Ordinality

`ord-tui` is an isolated, opt-in terminal UI built with `ratatui` and `crossterm` that renders live Ordinality repository state exclusively through the documented `ordinality.cli.v1` JSON contract (`ord --json`).

## Architecture & Guardrails

- **Standalone workspace**: `sidecars/ord-tui/Cargo.toml` defines its own `[workspace]`, keeping the default `ord` binary, verifier build graph, and root `Cargo.lock` completely unchanged.
- **Zero duplicated domain logic**: All repository reads and mutations are delegated to `ord --json` subprocesses with `--lock-timeout` and `--non-interactive`.
- **Dry-run-first history rewrites & destructive writes**: `squash`, `rebase`, `abandon`, `restore`, dirty `switch`, and agent `undo` always run `--dry-run --json` first and show a confirmation modal before executing any mutation. Pressing `Esc` cancels any modal without modifying the repository.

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
- **Homebrew (macOS & Linux)**:
  ```bash
  brew install ordinality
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
| `s` (Status / Log) | Save working-copy changes (`ord save -m <message>`) |
| `d` (Status / Log) | Describe revision (`ord describe -m <message>`) |
| `B` (Status / Log) | Create branch (`ord branch create`) |
| `D` (Status / Log) | Pick and confirm branch deletion (`ord branch delete`) |
| `w` (Status / Log) | Switch branch (`ord switch`; dry-run `--carry`/`--discard` preview if dirty) |
| `x` (Status tab) | Dry-run preview and restore selected file (`ord restore`) |
| `S` (Log tab) | Dry-run preview and squash selected revision (`ord squash`) |
| `R` (Log tab) | Pick destination, dry-run preview, and rebase selected revision (`ord rebase`) |
| `A` (Log tab) | Dry-run preview and abandon selected revision (`ord abandon`) |
| `u` (Agents tab) | Dry-run preview of `ord undo --run <id>` |
| `r` | Refresh active view |
| `?` | Toggle help overlay |
| `Esc` | Cancel any active modal without changing the repository |
| `q` / `Ctrl+C` | Quit |
