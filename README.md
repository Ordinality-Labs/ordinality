# Ordinality

[![CI check](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml)
[![CodeQL](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml)
[![Reproducible build](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml)
[![License: Apache-2.0](.github/badges/license-apache-2.0.svg)](LICENSE)

> **Early developer preview.** Ordinality is local-first preview software under
> active development—no server, no daemon, and no production hosted service.
> This is a source-only preview for building, inspecting, and evaluating the
> implementation; it is not a numbered release, a production-readiness claim,
> or a compatibility promise.

Ordinality lets a team turn coding agents loose in parallel without giving up
control of Git. It sits alongside an ordinary `.git` repository—without
replacing GitHub, GitLab, or CI—and gives every accepted change a portable,
offline-verifiable proof receipt: what changed, what the agent was allowed to
touch, which rules were applied, how the merge came out, when the result was
safely written, and where it landed in Git.

If an agent steps outside its lane, Ordinality refuses the change before the
authoritative history or Git moves. Because Ordinality tracks each agent run
and its before/after state as signed operations, a bad agent run can be rolled
back in one command with `ord undo --run <run-prefix>` instead of making a
human reconstruct it from pull requests.

## Interactive walkthrough (no install required)

Explore Ordinality's core workflows in your browser before installing Rust or cloning the repository:

- **Launch hosted walkthrough:** [https://ordinality-labs.github.io/ordinality/](https://ordinality-labs.github.io/ordinality/) (step through the Core Workflow Suite, Home Workbench, How It Works, Action Log Inspector, and Try It Locally pages)
- **Run the exact same pages offline:** clone the repository and open [`docs/prototypes/index.html`](docs/prototypes/index.html) directly in a browser, or serve locally with:
  ```console
  python3 -m http.server 8765 --directory docs/prototypes
  ```

> **Static prototype notice:** The walkthrough is a self-contained static HTML/CSS/JS prototype backed by simulated local fixtures modeled on `ord` CLI output. It makes zero external network or CDN requests and is not connected to a live backend, daemon, or server.

## How it works

```mermaid
flowchart LR
    A["Parallel Coding Agents<br/>(ord agent --name ...)"] --> S["Signed Operation History<br/>& Path-Scoped Checks"]
    S -->|"In-scope change"| P["Portable Proof Bundle<br/>(ord proof create / verify)"]
    S -->|"Out-of-scope edit"| X["Refused Before<br/>History or Git Moves"]
    P --> G["Colocated Git Repo<br/>(.git via ord git sync)"]
    S -.->|"Bad agent run"| U["One-Command Rollback<br/>(ord undo --run ...)"]
    U -.-> G
```

## Quick terminal walkthrough

The excerpt below was captured directly from a compiled `ord` binary in a
disposable Git repository. It initializes Ordinality beside Git, runs a scoped
coding agent, creates and verifies a portable proof bundle offline, and rolls
back the agent run in one command:

```console
$ export ORD="${ORD:-ordinality}"   # or path to target/release/ord
$ "$ORD" init
initialized ord repository at /tmp/ord-demo.7B8HHZ/repo
  git colocation: active
  signing profile: default
  device key: 97c468267181
  tracked files: 0
next: ord status, ord save -m "<message>", ord verify
$ "$ORD" agent --name coder -- sh -c 'printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" > lib.rs && "$ORD" save -m "add helper"'
saved pmqoruur (1 added, 0 modified, 0 deleted): add helper
proof /tmp/ord-demo.7B8HHZ/repo/.ord/objects/sha384/e0/32c12b6bc89442e583246cc3a1b91a1f297095f7a9e13c7a04092fcaf20090b88da7bf8bb94ee4a76a550c05293a6e
$ printf 'release notes\n' > NOTES.md && "$ORD" proof create -m "add notes" --output notes.ocp
proof /tmp/ord-demo.7B8HHZ/repo/notes.ocp
$ "$ORD" proof verify notes.ocp
proof accepted
$ "$ORD" agent list
2e7f0427  ended   2026-12-24T07:29:44Z  2026-12-24T07:29:44Z  0s       5 ops  local:coder  sh -c 'printf "fn add(a: i32, b: i32) -> i32 { a + b }\\n" > lib.rs &...
$ "$ORD" undo --run 2e7f0427 --yes
remove lib.rs
1 path to undo: 0 revert, 1 remove, 0 restore, 0 conflict
undid agent run 2e7f0427c89c12b6be27a73dcadba115
```

Want to see the full positive and negative path—including an out-of-scope agent
refusal with zero Git mutations and network-isolated proof verification? Run
the automated five-minute demo in [`scripts/m5-demo-contract.sh`](scripts/m5-demo-contract.sh)
and follow the talk track in [`docs/m5/demand-test-kit.md`](docs/m5/demand-test-kit.md):

```console
cargo build --locked -p pqvcs-cli
bash scripts/m5-demo-contract.sh --ord target/debug/ord
```

## How Ordinality compares

Ordinality is designed to colocate with your existing Git workflow rather than
replace Git, your forge, or your artifact-signing pipeline.

| Capability | Ordinality (`ord`) | Git | Jujutsu (`jj`) | Sigstore |
| --- | --- | --- | --- | --- |
| **Colocates beside `.git`** | Yes (`ord init` / `ord git colocate`) without replacing GitHub, GitLab, or CI | Native `.git` repository | Yes (colocated `.jj` + `.git`) | No (artifact & identity signing, not a VCS) |
| **Signed operation history** | Every operation is signed and append-only in the local trust kernel | Optional per-commit GPG/SSH signatures; no signed operation log | Operation log for undo, not cryptographically signed | Signs build artifacts/attestations, not VCS operations |
| **Agent-run rollback** | Built-in per-run tracking and `ord undo --run <prefix>` | Manual `git revert` / `git reset` across commits | Operation undo (`jj op undo`), no per-agent-run scope | Not applicable |
| **Offline proof receipts** | Portable `.ocp` bundles verified offline without repo or network access | No portable authorization/merge/durability receipt | No portable proof receipt | Online Rekor transparency log by default (offline bundles require separate setup) |

## Evaluate in a container

If you are evaluating `ord` and `pqvcs-sign` on macOS — or on Linux or Windows
without installing Rust 1.100.1 or MSVC Build Tools locally — build and run the
Linux evaluation container from the repository root. Because macOS is not a
supported native platform in this preview, macOS evaluators should use this
Linux evaluation container or the Dev Container below.

```console
docker build -t ordinality-eval .
docker run --rm ordinality-eval ord version --json
docker run --rm --network=none ordinality-eval ord-demo
docker run --rm -it ordinality-eval
```

The container builds `pqvcs-cli` and `pqvcs-sign` with the pinned Rust 1.100.1
toolchain and includes `ord`, `ordinality`, `pqvcs-sign`, `ord-demo`, `git`,
`bash`, and `python3` ready for the disposable-repository quickstart. The
bundled `ord-demo` wrapper runs the five-minute proof demo under
`/opt/ordinality`; pass `--network=none` so Step 6's offline verification
succeeds cleanly when container seccomp restricts `unshare`. VS Code Dev
Containers and GitHub Codespaces users can also open the repository directly
using `.devcontainer/devcontainer.json` and run `bash scripts/m5-demo-contract.sh`
immediately—`/usr/local/bin/ord` is already on `PATH` (if container seccomp
restricts `unshare`, run with `--network=none` or `--offline-runner`).

## Build from source

Prerequisites:

- A Rust toolchain managed by [rustup](https://rustup.rs/). The repository
  pins Rust 1.100.1 in `rust-toolchain.toml` and rustup uses that pin.
- Git 2.34 or newer for Git colocation.
- Python 3 (`python3` or `python`) for the Linux quickstart JSON parsing,
  local validation scripts, and tracked Git hooks.
- On Linux, `cmake`, a C compiler (for example, `gcc` or `clang`, required to
  build `aws-lc-sys`), and Bash for source builds, `scripts/install-ord.sh`, and
  `scripts/check.sh`. (macOS is not a supported native platform in this preview;
  use the Linux evaluation container or Dev Container above.)
- On native Windows, Visual Studio 2022 Build Tools with the **Desktop
  development with C++** workload, including the MSVC x64 compiler and linker,
  plus PowerShell 7 (`pwsh`) for `scripts/install-ord.ps1` and
  `scripts/check.ps1`.
- `cargo-deny` for the complete validation script. `cargo-nextest` is used
  when installed; the scripts fall back to `cargo test` when it is absent.

Build the two command-line tools:

```console
rustup toolchain install
cargo build --locked --release -p pqvcs-cli -p pqvcs-sign
```

The binaries are then:

```text
target/release/ord              # Linux
target/release/pqvcs-sign       # Linux
target\release\ord.exe          # Windows
target\release\pqvcs-sign.exe   # Windows
```

`ord` is a short name that may already be used by unrelated software. Invoke
the freshly built binary by path, or use the collision-aware installer. The
installer never overwrites or shadows an unrelated `ord`; it can install only
the explicit `ordinality` invocation name:

On Linux:

```console
scripts/install-ord.sh --alias-only
ordinality version --json
```

On native Windows (PowerShell 7):

```powershell
pwsh scripts/install-ord.ps1 -AliasOnly
ordinality version --json
```

`scripts/install-ord.ps1` installs into `%LOCALAPPDATA%\Ordinality\bin` by
default (override with `-Prefix DIR`), supports `-Bin PATH` and `-Upgrade`,
verifies binary identity through `ord version --json`, and refuses to overwrite
or shadow an unrelated `ord` on `PATH`. If `%LOCALAPPDATA%\Ordinality\bin` is
not yet on your `PATH`, add it or invoke the installed binary by its full path.

Run the complete local validation suite on Linux with:

```console
cargo install --locked cargo-deny --version 0.22.3      # once, if not already installed
cargo install --locked cargo-nextest --version 0.9.152   # optional but recommended
scripts/check.sh
```

On Windows, run:

```powershell
pwsh scripts/check.ps1
```

Add `-Quick` to the Windows command for a shorter validation loop.

Enable the repository's tracked Git hooks once per clone (`.githooks/pre-commit`
and `.githooks/pre-push`). Both hooks always run `scripts/privacy-guard.py`
and path-scope Rust, dependency, workflow, and automation checks via
`scripts/ci-scope.sh`—running formatting, build-firewall, Clippy, `cargo-deny`,
action-pin, and automation checks on commit, and the matching checks plus the
full validation suite on push when Rust paths change:

```console
scripts/install-hooks.sh        # Linux
```

```powershell
pwsh scripts/install-hooks.ps1  # Windows
```

## Command reference

The `ord` CLI ships 30 local commands covering everyday version control,
history editing, agent attribution, portable proofs, offline hosted controls,
and Git colocation.

### Repository and everyday workflow

| Command | Description |
| --- | --- |
| `ord init` | Create an Ordinality repository in the current or target directory (colocated with Git by default, or standalone with `--no-git`). |
| `ord status` | Show what changed in the working copy. |
| `ord diff` | Show line-level changes in the working copy or between revisions. |
| `ord save` | Describe the current change and start a new one. |
| `ord tag` | Create, list, or delete lightweight tags synced with colocated Git `refs/tags/*` (`list`, `set`, `delete`). |
| `ord restore` | Take files back from another revision. |
| `ord apply` | Apply unified diff patches natively to the working copy. |
| `ord undo` | Take back the last operation—or an entire agent run via `ord undo --run <prefix>`—files included. |
| `ord redo` | Redo the last undone operation, files included. |
| `ord gc` | Pack reachable loose objects into compressed packfiles and clean up stale files. |
| `ord config` | Inspect or update repository configuration. |
| `ord version` | Identify this Ordinality binary (supports `--json`). |

### History editing and conflict resolution

| Command | Description |
| --- | --- |
| `ord rebase` | Rebase revisions onto a new destination, preserving conflicts. |
| `ord merge` | Merge two or more revisions into a multi-parent change. |
| `ord duplicate` | Copy revisions with new Change IDs, optionally onto a new destination. |
| `ord resolve` | Inspect and resolve working-copy conflicts. |
| `ord rehearse` | Rehearse integrating several candidates in memory without modifying the repository (`inventory`, `pairs`). |

### Agent control, proofs, and verification

| Command | Description |
| --- | --- |
| `ord agent` | Run a command (such as a coding agent) under its own delegated key, or inspect recorded runs (`list`, `show`). |
| `ord proof` | Create, warrant, inspect, or offline-verify portable proof bundles (`create`, `warrant`, `verify`, `protect`, `show`). |
| `ord hosted` | Manage strictly local, offline hosted-enrollment state, publisher trust, and policy/sync controls (never contacts a server). |
| `ord verify` | Verify the entire repository history and Git bridge records offline. |
| `ord provenance` | Summarize verified signed human and agent provenance for a revision range. |
| `ord who` | Show this computer's device key, or who changed a path. |
| `ord key` | Export, list, label, and manage local trust for signer keys (`export`, `list`, `label`, `trust`, `untrust`). |

### Inspection and Git colocation

| Command | Description |
| --- | --- |
| `ord log` | List revisions or signed operations. |
| `ord evolog` | Trace how a change evolved across rewrites (`save`, `restore`, `rebase`). |
| `ord op` | Inspect signed operations and compare repository views between operations (`log`, `show`, `diff`). |
| `ord file` | Inspect files at any revision without modifying the working copy (`list`, `search`, `annotate`). |
| `ord blame` | Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`). |
| `ord git` | Set up or sync a colocated Git repository (`colocate`, `sync`, `mapping`, and drift handling). |

## Important limitations

- The default `ord` preview has no server, daemon, network sync, multi-user
  landing service, or numbered release. Optional hosted-service binaries in the
  source tree remain synthetic, local-only qualification artifacts, not a
  production service or release.
- The file formats are drafts and are not frozen; do not rely on forward or
  backward compatibility yet.
- Git author and committer identities are unverified claims inside Git commit
  bytes. Ordinality verification covers the signed Ordinality operations and
  the Git bridge mapping; it does not authenticate arbitrary Git metadata.
- Agent attribution is cooperative within the local user account. Device keys
  are software keys protected by filesystem permissions and disk encryption,
  not hardware-backed keys.
- `pqvcs-sign` signatures do not yet have a witnessed transparency log, trusted
  timestamp, revocation mechanism, or completeness proof.
- Neither the default composite profile nor the strict ML-DSA-87 profile is
  represented as CNSA 2.0 compliant, and no FIPS-validated build or
  cryptographic certification is offered.
- Native source builds are validated in CI on Linux (`x86_64`) and Windows
  (`x86_64`). macOS is not a supported platform in this preview (the `macos-15`
  workflow job runs only on manual dispatch, and prebuilt binaries, notarized
  packages, and Homebrew formulae are not published); macOS evaluators should
  run the Linux CLI inside the evaluation container or Dev Container above, and
  this remains early developer preview software.
- No binaries, release tags, packages, Marketplace listings, or production
  migration path are published as part of this source snapshot.

## Disposable-repository quickstart

### Five-minute agent-proof demo

Run the automated five-minute Ordinality Proof demo in one command—either in
Docker without installing Rust locally, or from a source checkout after
building `ord` with `cargo build --locked --release -p pqvcs-cli -p pqvcs-sign`
(requires Python 3):

```console
# Docker (no local Rust toolchain required)
docker build -t ordinality-eval .
docker run --rm --network=none ordinality-eval ord-demo
```

```bash
# Linux / GitHub Codespaces / VS Code Dev Containers
bash scripts/m5-demo-contract.sh
```

```powershell
# Native Windows PowerShell (auto-wires scripts/m7-offline.py for Step 6)
pwsh scripts/m5-demo-contract.ps1
```

The runner selects `ord` in precedence order: `--ord <path>`, `ORD_BIN`,
`target/release/ord` (or `target\release\ord.exe` on Windows),
`target/debug/ord`, and finally `ord` on `PATH` (such as `/usr/local/bin/ord`
in Docker and Codespaces). On Linux, Step 6 isolates verification via `unshare`
or verifies a `--network=none` container automatically; on Windows,
`scripts/m5-demo-contract.ps1` automatically configures `scripts/m7-offline.py run`
(Windows Sandbox or a zero-network AppContainer) when neither
`--offline-runner` nor `ORD_M5_OFFLINE_RUNNER` is provided. It runs entirely
locally in a temporary Git-colocated repository with disposable software keys,
draft file formats, and no server or daemon—exercising an in-scope agent change
with a portable proof receipt, an out-of-scope refusal (`ERR_ACW_SCOPE`) with
zero durable or Git mutations, and offline copied-bundle verification. See
[`docs/m5/demand-test-kit.md`](docs/m5/demand-test-kit.md) for the presenter
walkthrough and archive options.

### Linux shell

The following Linux shell session uses a temporary directory, a temporary
Ordinality device key, and a disposable signing key. It does not write to your
normal Ordinality or signing key stores.

```bash
# Build first, from the repository root.
cargo build --locked --release -p pqvcs-cli -p pqvcs-sign

ORD="$PWD/target/release/ord"
PQSIGN="$PWD/target/release/pqvcs-sign"
DEMO="$(mktemp -d)"
export PQVCS_KEY_DIR="$DEMO/ord-keys"

mkdir "$DEMO/repo"
cd "$DEMO/repo"
git init -q -b main
git config user.name "Preview Tester"
git config user.email "preview@example.invalid"

printf 'first draft\n' > notes.txt
"$ORD" init
"$ORD" status
"$ORD" save -m "first signed change"
"$ORD" verify

# The saved revision is visible as an ordinary Git commit.
git log --oneline -1

# A Git-side edit is imported into the signed history on the next sync.
printf 'edited through git\n' >> notes.txt
git add notes.txt
git commit -q -m "git-side edit"
"$ORD" git sync
"$ORD" git mapping --json

# Sign and verify a release-like file with a disposable key.
printf 'release bytes\n' > artifact.txt
KEY_ID="$("$PQSIGN" keygen --out preview-key --json | python3 -c 'import json, sys; print(json.load(sys.stdin)["data"]["key_id"])')"
"$PQSIGN" sign --key-file preview-key --tag v0.0-preview artifact.txt
"$PQSIGN" verify artifact.txt --key "$KEY_ID" --tag v0.0-preview

# Dispose of the repository and every disposable key created above.
cd /
rm -rf "$DEMO"
```

### Native Windows PowerShell

The following PowerShell 7 (`pwsh`) session uses a temporary directory and a
temporary Ordinality device key. It exercises `ord.exe` both standalone
(`--no-git`) and colocated with Git, then verifies the signed history. It does
not write to your normal Ordinality key store.

```powershell
# Build first, from the repository root.
cargo build --locked --release -p pqvcs-cli -p pqvcs-sign

$RepoRoot = (Get-Location).Path
$Ord = Join-Path $RepoRoot 'target\release\ord.exe'
$PqSign = Join-Path $RepoRoot 'target\release\pqvcs-sign.exe'
$Demo = Join-Path $env:TEMP ("ord-preview-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Demo | Out-Null
$env:PQVCS_KEY_DIR = Join-Path $Demo 'ord-keys'

# Standalone evaluation without the Git bridge.
$Standalone = Join-Path $Demo 'standalone'
New-Item -ItemType Directory -Path $Standalone | Out-Null
Set-Location $Standalone
& $Ord init --no-git
Set-Content notes.txt "standalone draft`n"
& $Ord status
& $Ord save -m 'standalone signed change'
& $Ord verify

# Colocated evaluation beside a real Git repository.
$Repo = Join-Path $Demo 'repo'
New-Item -ItemType Directory -Path $Repo | Out-Null
Set-Location $Repo
git init -q -b main
git config user.name 'Preview Tester'
git config user.email 'preview@example.invalid'
& $Ord init
Set-Content notes.txt "first draft`n"
& $Ord status
& $Ord save -m 'first signed change'
& $Ord verify
git log --oneline -1

# Sign and verify a release-like file with a disposable key.
Set-Content artifact.txt "release bytes`n"
$KeyId = (& $PqSign keygen --out preview-key --json | ConvertFrom-Json).data.key_id
& $PqSign sign --key-file preview-key --tag v0.0-preview artifact.txt
& $PqSign verify artifact.txt --key $KeyId --tag v0.0-preview

# Dispose of the repository and every disposable key created above.
Set-Location $env:TEMP
Remove-Item -Recurse -Force $Demo
Remove-Item Env:PQVCS_KEY_DIR
```

For installation-independent evaluation, prefer invoking binaries by their
full build paths as shown. If another `ord` exists on `PATH`, do not replace
it; use `ordinality` (via `scripts/install-ord.sh --alias-only` on POSIX or
`pwsh scripts/install-ord.ps1 -AliasOnly` on Windows) or the exact binary path.

## Technical architecture

Ordinality's trust kernel (`pqvcs-kernel`) writes canonical objects, chunked
blobs, signed records, operation logs, and Merkle proofs, then verifies the
resulting history offline against byte-exact golden vectors.

- **Signature profiles:** The current default signature profile combines
  ML-DSA-87 with ECDSA P-384 using the RFC 10073 composite algorithm
  identifier; a strict ML-DSA-87-only profile is also implemented. These are
  implementation facts, not cryptographic certification or compliance claims.
- **Git colocation bridge:** The bridge imports Git-side commits and exports
  saved Ordinality revisions as ordinary Git commits, keeping signed bridge
  records verifiable alongside `.git` so existing Git tools, IDEs, hooks, and
  local workflows inspect the same working copy.
- **Standalone artifact signing (`pqvcs-sign`):** Generates and uses software
  signing keys for artifact signing, signature inspection, pinned-key
  verification, CI secret setup, and a source-available composite GitHub Action
  under `actions/sign`.
- **Kernel benchmarks (`pqvcs-bench`):** A benchmark harness used during kernel
  development.
- **Synthetic hosted-transport qualification binaries:** The source tree also
  contains optional `pqvcs-hosted-service` service, adapter, and daemon
  binaries (`pqvcs-m8-production-service`, `pqvcs-m8-production-adapter`,
  `backup_custody`, `telemetry_server`, and `witness_operator`) for synthetic,
  local-only hosted-transport qualification. They are not part of the default
  `ord` preview or a production service, and no external tenant data is in
  scope.

> Ordinality uses `.ord`, `refs/ord/`, and `ord-change` for its repository
> layout, Git bridge refs, and commit headers. The internal `pqvcs-*` crate and
> package names are intentionally preserved workspace identifiers.

## Technical documentation

Browse the [documentation hub](docs/README.md) for a topic-indexed guide to all
user documentation, draft format specifications, and archived engineering
directories, or jump directly to a guide below:

- [Five-minute proof demo and demand-test kit](docs/m5/demand-test-kit.md)
- [Local CLI user guide](docs/m2/README.md)
- [Git colocation user guide](docs/m3/README.md)
- [Revision integration and conflict resolution guide](docs/guides/integration-and-conflicts.md)
- [Local proof bundles and offline hosted controls guide](docs/guides/proofs-and-hosted.md)
- [Signing CLI user guide](docs/onramp/README.md)
- [Core file-format specification](docs/format-spec/README.md)
- [Local history formats](docs/m2/format.md)
- [Git bridge formats](docs/m3/format.md)
- [Signing artifact and key formats](docs/onramp/format.md)
- [Artifact signing GitHub Action source and usage](actions/sign/README.md)
- [Proof verification GitHub Action source and usage](actions/verify-proof/README.md)
- [Isolated Sentry telemetry sidecar](sidecars/sentry-telemetry/README.md)

The golden test vectors under `crates/pqvcs-kernel/vectors/` are part of the
format evidence. Private keys appearing in those vectors or fixtures are
published test keys only; never use them for real signatures.

## Repository layout

- `crates/pqvcs-kernel`: trust kernel and golden format vectors
- `crates/pqvcs-keystore`: software key-file storage rules
- `crates/pqvcs-cli`: the `ord` local CLI and Git bridge
- `crates/pqvcs-sign`: the signing CLI
- `crates/pqvcs-bench`: benchmark harness
- `docs`: public user and format documentation
- `actions/sign`: source-available composite GitHub Action for artifact signing
- `actions/verify-proof`: source-available composite GitHub Action for offline `.ocp` proof verification
- `scripts`: build, validation, installation, and notice-maintenance scripts

## License and security reports

Ordinality is licensed under the Apache License, Version 2.0; see
[LICENSE](LICENSE). Third-party package notices are in [NOTICE](NOTICE).

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build prerequisites,
validation checks, and pull request guidelines.

Report vulnerabilities privately through the instructions in
[SECURITY.md](SECURITY.md). Do not open public issues, discussions, or pull
requests for vulnerability reports.

Project repository: <https://github.com/Ordinality-Labs/ordinality>
