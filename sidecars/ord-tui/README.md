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
| `r` | Refresh active view |
| `?` | Toggle help overlay |
| `Esc` | Cancel any active modal without changing the repository |
| `q` / `Ctrl+C` | Quit |
