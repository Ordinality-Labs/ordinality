# Ordinality VS Code Extension

> **Early developer preview.** This Visual Studio Code extension is early
> developer preview software under active development—not a production release,
> a production-readiness claim, or a compatibility promise. File formats are
> drafts and not frozen, neither the default composite profile nor the strict
> ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated
> build or cryptographic certification is offered.

Reference Visual Studio Code extension for [Ordinality](https://github.com/Ordinality-Labs/ordinality).

## Features

- **Native multi-root Source Control**: Automatically discovers every `.ord` repository across `vscode.workspace.workspaceFolders`, registers a dedicated `vscode.scm.createSourceControl` provider per repository, and reacts to workspace folder additions and removals.
- **Working-copy status, inline discard & gutter diffs**: Exposes Working Copy Changes and Conflicts resource groups, inline file discard backed by `ord restore --json` (with dry-run preview and modal confirmation), and `QuickDiffProvider` (`ordinality-rev:`) for inline editor gutter diff markers.
- **Everyday write & history commands via `ord --json`**: Supports `save` (bound to the SCM input box), `describe`, `branch` (create/delete/switch), `switch`, `squash`, `rebase`, `undo`, `redo`, `stash` (save/list/pop/apply/drop), and `abandon`, all invoked with `--lock-timeout` and surfacing structured `OrdClientError` hints.
- **Inline conflict resolution**: Open a 3-way merge editor (mapping its `Other (Theirs)` pane to the `before` conflict side) or side-by-side diff, choose a resolution side (`current` (`ours`), `before` (`theirs`), or `after` (`base`)), or mark files resolved directly from the SCM Conflicts group or Conflicts view via `ord resolve --json`.
- **Expandable Revision Log & historical diffs**: Expand any revision in the Revision Log to inspect its changed files via `ord show --stat --json` and open `vscode.diff` comparisons against the parent revision.
- **Native File Timeline (`ord log --follow --json`)**: Open the VS Code Timeline view for any tracked file to browse rename-following history with Change IDs, signers, and timestamps, and click any entry to open a side-by-side diff via `ordinality-rev:`.
- **Source Control Graph & Interactive Commit Graph webview**: Attaches a `SourceControlHistoryProvider` to VS Code's built-in Source Control Graph and contributes an **Ordinality: Commit Graph** webview rendering interactive SVG DAG lanes (`parents`, `effective_parents`, branches, remotes, tags, and conflict badges) under a strict zero-network, zero-inline-script Content Security Policy with filtering, incremental pagination, changed-file diffs, and quick actions (`evolog`, `switch`, `squash`, `rebase`).
- **Toggleable inline blame & hover details**: Displays active-line blame annotations (`TextEditorDecorationType`) with hover metadata (change ID, revision, signer, timestamp) cached per document version, alongside the `Ordinality: Show File Blame` virtual document fallback.
- **Guarded destructive & history-rewriting operations**: `discardFile`, `undo`, `redo`, `restoreOperation`, `stash drop`, `abandon`, `squash`, `rebase`, `branch delete`, destructive `switch`, and `undoAgentRun` run dry-run previews and/or require explicit modal confirmation before mutating history.

## Onboarding & Workspace Trust

- **Onboarding commands**: Run **Ordinality: Verify CLI Availability** (`ordinality.checkCli`) to confirm the `ord` executable is reachable, **Ordinality: Initialize Repository** (`ordinality.init`) to initialize a workspace folder (with automatic Git colocation for existing Git projects), or **Ordinality: Clone Repository** (`ordinality.clone`) to clone a remote repository and open it in VS Code.
- **Getting Started walkthrough**: Contributes the **Get Started with Ordinality** (`ordinality.gettingStarted`) walkthrough, guiding you through verifying the `ord` CLI, initializing or cloning a repository, and inspecting your working copy.
- **Limited Workspace Trust support**: Declares `capabilities.untrustedWorkspaces.supported: "limited"`. The extension requires a trusted workspace before invoking the `ord` CLI executable (views show a Restricted Mode prompt when untrusted), and `ordinality.executablePath` is restricted to User or Remote (Machine) settings so workspace settings cannot override the executable path.

## Architecture

- Invokes the local `ord` CLI exclusively with `--json` and parses the documented `ordinality.cli.v1` envelope.
- Holds zero repository domain logic — all status, Change IDs, log graphs, diffs, blame, evolution logs, conflicts, agent runs, offline verification, proof inspection, and mutations come directly from `ord --json`.
- Uses read-only commands (`ord status --no-snapshot --json`, `ord log --all --json`, `ord show --stat --json`, `ord blame --json`, `ord evolog --json`, `ord resolve --list --json`, `ord agent list --json`, `ord verify --json`) for inspection and `--lock-timeout` on every invocation so concurrent CLI and editor calls respect workspace locks and surface structured error hints.
- Agent run undo (`Ordinality: Preview & Undo Agent Run`) always runs `ord undo --run <id> --dry-run --json` first and requires explicit confirmation before executing `ord undo --run <id> --yes --json`.

## Installation

### VS Code Marketplace & Open VSX Registry

Tagged stable releases publish automatically to the **Visual Studio Code Marketplace** and the **Open VSX Registry** (used by Cursor, VSCodium, and other compatible editors). Preview tags (`v0.1.0-preview.N`) publish as pre-release versions when marketplace credentials are configured.

- **VS Code**: Open the Extensions view (`Ctrl+Shift+X` / `Cmd+Shift+X`) and search for `Ordinality` (`ordinality-labs.ordinality-vscode`), or install via CLI:
  ```bash
  code --install-extension ordinality-labs.ordinality-vscode
  ```
- **Cursor / VSCodium (Open VSX)**: Search for `Ordinality` (`ordinality-labs.ordinality-vscode`) in the Extensions view, or install via CLI (e.g. `codium --install-extension ordinality-labs.ordinality-vscode`).

### Manual Install & Verification from GitHub Releases

Every tagged GitHub Release and `v0.1.0-preview.N` prerelease also publishes `ordinality-vscode-<tag>.vsix` alongside `SHA256SUMS` and GitHub build provenance attestations for offline verification:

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
