# Ordinality VS Code Extension

Reference Visual Studio Code extension for [Ordinality](https://github.com/Ordinality-Labs/ordinality).

## Architecture

- Invokes the local `ord` CLI exclusively with `--json` and parses the documented `ordinality.cli.v1` envelope.
- Holds zero repository domain logic — all status, Change IDs, log graphs, diffs, blame, evolution logs, conflicts, agent runs, offline verification, and proof inspection come directly from `ord --json`.
- Uses read-only commands (`ord status --no-snapshot --json`, `ord log --all --json`, `ord blame --json`, `ord evolog --json`, `ord resolve --list --json`, `ord agent list --json`, `ord verify --json`) with `--lock-timeout` so concurrent CLI and editor calls respect workspace locks and surface structured error hints.
- Agent run undo (`Ordinality: Preview & Undo Agent Run`) always runs `ord undo --run <id> --dry-run --json` first and requires explicit confirmation before executing `ord undo --run <id> --yes --json`.

## Build, Test & Package

```bash
cd editors/vscode
npm install
npm test
npm run package
```

Install the generated `.vsix` package in VS Code via `code --install-extension ordinality-vscode-0.1.0.vsix`.
