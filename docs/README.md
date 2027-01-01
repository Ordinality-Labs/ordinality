# Ordinality documentation

> **Early developer preview.** The default `ord` preview is local-first
> software under active development with zero hosted network calls, no
> background daemon, and no multi-user landing service or hosted SaaS. An
> opt-in self-hosted single-tenant governance appliance is packaged separately
> in [`deploy/appliance/README.md`](../deploy/appliance/README.md) for use with
> `--features hosted-client` builds. File formats are drafts and are not frozen,
> Git author and committer identities are unverified claims, neither the default
> composite profile nor the strict ML-DSA-87 profile is represented as CNSA 2.0
> compliant, and no FIPS validation, hardware-backed keys, or cryptographic
> certification is offered.

This hub organizes Ordinality's public user guides, draft format specifications,
interactive workflow prototypes, and archived engineering directories by topic.
Visit the [project website](https://ordinality.dev/) for the product overview
and platform quickstart, browse the
[in-repo documentation index](SUMMARY.md) or
[interactive workflow prototypes](prototypes/README.md) (offline browser
walkthrough via `python3 -m http.server 8765 --directory docs/prototypes`),
or start with the [repository overview](../README.md) for installation,
quickstart commands, and preview limitations.

## User guides

- [Five-minute onboarding tutorial](guides/tutorial.md) — step-by-step hands-on
  walkthrough of `ord init`, `ord save`, `ord undo`, `ord agent`, and
  `ord proof verify`.
- [Migrating from Git](guides/git-migration.md) — Git-to-`ord` command
  equivalence table, auto-snapshots, staging-free saves, and `.git` colocation.
- [Migrating from Jujutsu (`jj`)](guides/jj-migration.md) — `jj`-to-`ord`
  command equivalence table, signed operation logs, and portable `.ocp` proof
  bundles.
- [CLI command reference](reference/cli-commands.md) — complete index of all 60
  visible `ord` commands and their subcommands.
- [Parallel agents sandbox demo](../examples/parallel-agents-demo/README.md) —
  self-contained runnable sample exercising `ord workspace`,
  `agent.profile.<name>.*`, scope refusal, offline `.ocp` verification, and
  `ord undo --run`.
- [Local CLI user guide](m2/README.md) — everyday `ord` commands, working-copy
  snapshots, agent runs, undo and restore, offline verification, Windows
  behavior, and device key backups.
- [Agent workflows and parallel workspaces guide](guides/agent-workflows.md) —
  path-scoped guardrails (`--scope`, `--deny-path`), reusable
  `agent.profile.<name>.*` policies, parallel `ord workspace` runs, and
  coding-tool wrapper patterns.
- [Git colocation user guide](m3/README.md) — running `ord` alongside `.git`,
  export and import behavior, drift and parked commits, line endings,
  submodules, sparse checkouts, and documented Git differences.
- [Revision integration and conflict resolution guide](guides/integration-and-conflicts.md) —
  `ord rebase`, `ord merge`, `ord duplicate`, and `ord resolve` workflows.
- [Proof bundles and hosted controls guide](guides/proofs-and-hosted.md) —
  `ord proof` creation, warrants, offline verification, default offline
  `ord hosted` controls, and opt-in `--features hosted-client` TLS appliance
  sync.
- [Self-hosted single-tenant governance appliance](../deploy/appliance/README.md) —
  opt-in Docker Compose governance appliance (policy and proof intake, witness,
  custody, and telemetry services) paired with `--features hosted-client` `ord`
  builds.
- [Signing CLI user guide](onramp/README.md) — signing and verifying release
  files and CI artifacts with `pqvcs-sign`.
- [GitHub Action: `pqvcs-sign`](../actions/sign/README.md) — source-available
  composite GitHub Action for signing release assets with `pqvcs-sign`
  (starter workflow: [`examples/ci/sign-release.yml`](../examples/ci/sign-release.yml)).
- [GitHub Action: `verify-proof`](../actions/verify-proof/README.md) —
  source-available composite GitHub Action for verifying `.ocp` proof bundles
  offline with `ord proof verify` (starter workflow:
  [`examples/ci/verify-proofs.yml`](../examples/ci/verify-proofs.yml)).
- [GitHub Action: `verify-provenance`](../actions/verify-provenance/README.md) —
  source-available composite GitHub Action for verifying signed-history
  provenance offline with `ord provenance` (starter workflow:
  [`examples/ci/verify-provenance.yml`](../examples/ci/verify-provenance.yml)).
- [Five-minute proof demo guide](guides/five-minute-demo.md) —
  automated demo walkthrough, offline verification steps, and archive options.
- [Interactive TUI (`ord-tui`)](../sidecars/ord-tui/README.md) —
  opt-in standalone Ratatui terminal UI backed by `ord --json`, with release
  download, `SHA256SUMS` verification, and quickstart instructions.
- [MCP stdio server (`ord-mcp`)](../sidecars/ord-mcp/README.md) —
  opt-in standalone local-first Model Context Protocol (MCP) JSON-RPC 2.0
  server over `stdio` backed by `ord --json` (see
  [agent workflows](guides/agent-workflows.md) for client configuration).
- [VS Code extension (`ordinality-vscode`)](../editors/vscode/README.md) —
  native multi-root VS Code Source Control provider, per-file Timeline
  (`ord log --follow --json`), Source Control Graph, interactive Commit Graph
  webview, inline gutter diffs, and everyday `ord --json` write commands
  distributed as a release `.vsix`.
- [Neovim plugin (`ordinality.nvim`)](../editors/neovim/README.md) —
  dependency-light Neovim 0.10+ Lua plugin over `ord --json` (`vim.system`,
  `vim.json`) for working-copy status, inline virtual-text blame, rename-following
  file history with diffs, revision log viewing, optional Telescope/fzf-lua
  pickers, and core write commands (`save`, `describe`, `switch`, `undo`).
- [Isolated Sentry telemetry sidecar](../sidecars/sentry-telemetry/README.md) —
  optional standalone outer-process wrapper for capturing CLI traces.

## Format specifications (draft)

All file and wire formats below are **drafts and not frozen**. Byte-exact golden
vectors live under `crates/pqvcs-kernel/vectors/` (published test keys only;
never use them for real signatures).

- [Core file-format specification](format-spec/README.md) — canonical encoding,
  objects, keys and signatures, signed records, logs, and offline verifier
  rules.
- [Local history formats](m2/format.md) — local repository layout, operation
  log, trees, changes, and agent delegations.
- [Git bridge formats](m3/format.md) — colocated Git mapping, import/export
  records, and parked ref formats.
- [Signing artifact and key formats](onramp/format.md) — `.pqsig` signature and
  key file byte layouts.

## Interactive workflow prototypes

- [Web and core workflow prototypes](prototypes/README.md) — static local HTML
  prototypes illustrating the action log, conflict resolver, offline proof
  inspector, and Git bridge views. Launch offline from
  [`docs/prototypes/index.html`](prototypes/index.html) with
  `python3 -m http.server 8765 --directory docs/prototypes` (zero external
  requests, no backend or daemon).

## Archived engineering milestone folders

The numbered directories below contain internal engineering specifications,
qualification contracts, wire tables, and Python verification harnesses used by
the repository's test and validation suites. Their paths are kept intact for
automation and compatibility manifests.

- `docs/m4/` — wire tables, independent Python verification and replay
  harnesses, [independent acceptance guide](m4/independent-acceptance-guide.md),
  and [operations guide](m4/operations-guide.md).
- `docs/m5/` — proof demo and verifier contracts
  ([demo contract](m5/demo-contract.md),
  [verifier contract](m5/verifier-contract.md)), schema test plan, and proof
  fixtures.
- `docs/m6/` — local baseline and hosted fixture contracts
  ([local baseline contract](m6/local-baseline-contract.md),
  [hosted fixture contract](m6/hosted-fixture-contract.md)).
- `docs/m7/` — offline isolation, roster transition vectors, wire tables, and
  synthetic qualification contracts ([design](m7/design.md),
  [offline isolation](m7/offline-isolation.md)).
- `docs/m8/` — wire compatibility matrices, qualification case registries, and
  compatibility manifests ([overview](m8/README.md),
  [wire compatibility](m8/wire-compatibility.md)).
- `docs/m9/` — draft integration rehearsal, workspace and switching-surface
  specification ([requirements](m9/requirements.md), [design](m9/design.md),
  [tasks](m9/tasks.md)).
- `docs/agent-context/` — workspace architecture and contributor conventions
  ([architecture](agent-context/architecture.md),
  [conventions](agent-context/conventions.md)).
