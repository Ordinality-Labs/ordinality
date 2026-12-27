# Ordinality VS Code Extension

Reference Visual Studio Code extension for [Ordinality](https://github.com/Ordinality-Labs/ordinality).

## Features

- **Native multi-root Source Control**: Automatically discovers every `.ord` repository across `vscode.workspace.workspaceFolders`, registers a dedicated `vscode.scm.createSourceControl` provider per repository, and reacts to workspace folder additions and removals.
- **Working-copy status & inline gutter diffs**: Exposes Working Copy Changes and Conflicts resource groups and implements `QuickDiffProvider` (`ordinality-rev:`) for inline editor gutter diff markers.
- **Everyday write commands via `ord --json`**: Supports `save` (also bound to the SCM input box), `describe`, `branch` (create/delete/switch), `switch`, `squash`, and `rebase`, all invoked with `--lock-timeout` and surfacing structured `OrdClientError` hints.
- **Guarded destructive & history-rewriting operations**: `squash`, `rebase`, `branch delete`, destructive `switch`, and `undoAgentRun` run dry-run previews and/or require explicit modal confirmation before mutating history.

## Architecture

- Invokes the local `ord` CLI exclusively with `--json` and parses the documented `ordinality.cli.v1` envelope.
- Holds zero repository domain logic — all status, Change IDs, log graphs, diffs, blame, evolution logs, conflicts, agent runs, offline verification, proof inspection, and mutations come directly from `ord --json`.
- Uses read-only commands (`ord status --no-snapshot --json`, `ord log --all --json`, `ord blame --json`, `ord evolog --json`, `ord resolve --list --json`, `ord agent list --json`, `ord verify --json`) for inspection and `--lock-timeout` on every invocation so concurrent CLI and editor calls respect workspace locks and surface structured error hints.
- Agent run undo (`Ordinality: Preview & Undo Agent Run`) always runs `ord undo --run <id> --dry-run --json` first and requires explicit confirmation before executing `ord undo --run <id> --yes --json`.

## Install from GitHub Releases

Tagged GitHub Releases and `v0.1.0-preview.N` prereleases publish `ordinality-vscode-<tag>.vsix` alongside `SHA256SUMS` and GitHub build provenance attestations (this preview package is distributed via GitHub Releases rather than the VS Marketplace or Open VSX):

```bash
sha256sum -c --ignore-missing SHA256SUMS
code --install-extension ordinality-vscode-<tag>.vsix
```

## Build, Test & Package from Source

```bash
cd editors/vscode
npm ci
npm test
npm run package
```

Install the generated `.vsix` package in VS Code via `code --install-extension ordinality-vscode-0.1.0.vsix`.
