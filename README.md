# Ordinality

[![CI check](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml)
[![CodeQL](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml)
[![Reproducible build](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml)
[![License: Apache-2.0](.github/badges/license-apache-2.0.svg)](LICENSE)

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

> **Early developer preview.** Default `ord` is local-first software with zero
> hosted network calls, no background daemon, and no hosted multi-tenant SaaS or
> production service (an opt-in self-hosted single-tenant governance appliance
> for `--features hosted-client` builds is packaged separately in
> [`deploy/appliance/README.md`](deploy/appliance/README.md) and
> [`deploy/helm/ordinality-appliance/README.md`](deploy/helm/ordinality-appliance/README.md)).
> Prebuilt `v0.1.0-preview.N` binaries (Linux/Windows `x86_64`/`aarch64`, and
> ad-hoc signed / unsigned macOS Apple Silicon `aarch64-apple-darwin` & Intel
> `x86_64-apple-darwin`, not Apple Developer notarized) and GHCR evaluation
> containers are for evaluation only—not a stable release, production-readiness
> claim, or compatibility promise, with no FIPS-validated build,
> no CNSA 2.0 compliance claim (for either default or strict profiles), and no
> cryptographic certification offered. See
> [Important limitations](#important-limitations).

## Try it now

- **Project website:** Visit [https://ordinality.dev/](https://ordinality.dev/) for the product overview, interactive platform quickstart (`/try/`), documentation index (`/docs/`), and preview status (`/status/`).
- **Runnable local sandbox:** Run [`examples/parallel-agents-demo/`](examples/parallel-agents-demo/) (`bash examples/parallel-agents-demo/run.sh`) to test parallel `ord workspace` runs, reusable `agent.profile.<name>.*` guardrails, out-of-scope refusal with zero Git mutations, offline `.ocp` proof verification, and `ord undo --run` inside a disposable directory.
- **Documentation and offline interactive walkthrough:** Browse the in-repo documentation index at [`docs/SUMMARY.md`](docs/SUMMARY.md) (under [`docs/`](docs/)), or launch the interactive browser walkthrough offline from [`docs/prototypes/index.html`](docs/prototypes/index.html) (`python3 -m http.server 8765 --directory docs/prototypes`). The prototype is a self-contained static HTML/CSS/JS app backed by simulated local fixtures with zero external requests and no backend or daemon.
- **Five-minute proof demo:** Follow [`docs/guides/five-minute-demo.md`](docs/guides/five-minute-demo.md) to run the automated proof creation, out-of-scope refusal, and zero-network offline verification walkthrough on Linux, macOS, or Windows.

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

Captured from a compiled `ord` binary in a disposable Git repository (refused
out-of-scope writes exit `1`, automatically revert the rejected file, and leave
history unchanged):

```console
$ export ORD="${ORD:-ordinality}"
$ "$ORD" init
initialized ord repository at /tmp/ord-demo.TVKCTB/repo
  git colocation: active
  signing profile: default
  device key: 7f05f2e8812c
  tracked files: 0
$ "$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" > src/lib.rs && "$ORD" save -m "add helper"'
saved xqxyoqxz (1 added, 0 modified, 0 deleted): add helper
$ "$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && "$ORD" save -m "leak secret"'; echo "exit=$?"
ord: path(s) out of delegation scope: src/secrets/key.txt (allowed: src/**; denied: src/secrets/**)
hint: ord agent will automatically revert rejected path(s) on disk when this run closes; pass '--on-scope-violation keep' to preserve them for inspection
ord: automatically reverted out-of-scope path(s): src/secrets/key.txt
exit=1
$ printf 'release notes\n' > NOTES.md && "$ORD" proof create -m "add notes" --output notes.ocp
proof /tmp/ord-demo.TVKCTB/repo/notes.ocp
$ "$ORD" proof verify --repo . notes.ocp
proof accepted
$ "$ORD" agent list
RUN       STATUS     STARTED               ENDED                 DURATION  OPS    WORKLOAD     SUMMARY
b4e3fead  failed(1)  2026-12-29T08:14:25Z  2026-12-29T08:14:25Z  0s        2 ops  local:coder  sh -c 'mkdir -p src/secrets && printf "top-secret\\n" > src/secrets/k...
ab448baf  ended      2026-12-29T08:14:25Z  2026-12-29T08:14:25Z  0s        5 ops  local:coder  sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b ...
$ "$ORD" undo --run ab448baf --yes
remove src/lib.rs
1 path to undo: 0 revert, 1 remove, 0 restore, 0 conflict
undid agent run ab448baf0a2f36173dba134322695475
```

## How Ordinality compares

| Capability | Ordinality (`ord`) | Git | Jujutsu (`jj`) | Sigstore |
| --- | --- | --- | --- | --- |
| **Colocates beside `.git`** | Yes (`ord init` / `ord git colocate`) without replacing GitHub, GitLab, or CI | Native `.git` repository | Yes (colocated `.jj` + `.git`) | No (artifact & identity signing, not a VCS) |
| **Signed operation history** | Every operation is signed and append-only in the local trust kernel | Optional per-commit GPG/SSH signatures; no signed operation log | Operation log for undo, not cryptographically signed | Signs build artifacts/attestations, not VCS operations |
| **Agent-run rollback** | Built-in per-run tracking and `ord undo --run <prefix>` | Manual `git revert` / `git reset` across commits | Operation undo (`jj op undo`), no per-agent-run scope | Not applicable |
| **Offline proof receipts** | Portable `.ocp` bundles verified offline without repo or network access | No portable authorization/merge/durability receipt | No portable proof receipt | Online Rekor transparency log by default |

## Install prebuilt binaries

Tagged GitHub Releases and `v0.1.0-preview.N` prereleases publish `ord-<tag>-<target>`, `pqvcs-sign-<tag>-<target>`, `ord-tui-<tag>-<target>`, and `ord-mcp-<tag>-<target>` archives for all 6 targets alongside the `ordinality-vscode-<tag>.vsix` VS Code extension package, all covered by `SHA256SUMS` and GitHub build provenance attestations (`actions/attest-build-provenance`):

- **Linux:** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (`.tar.gz`)
- **macOS:** Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin` (`.tar.gz`; ad-hoc signed / unsigned—not Apple Developer signed or notarized, so Gatekeeper may require clearing quarantine attributes or allowing execution in Privacy & Security)
- **Windows:** `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` (`.zip`)

### Homebrew (numbered stable releases only)

Homebrew installation via `Ordinality-Labs/tap` (`brew tap Ordinality-Labs/tap && brew install ordinality`) is reserved for numbered stable releases published by `.github/workflows/release.yml` and is not populated for `v0.1.0-preview.N` prereleases. For the `0.1.0` early developer preview, use the prebuilt GitHub Release archives above, the collision-aware installer scripts, the GHCR evaluation container, or a local Cargo source build.

### Collision-aware installer scripts (Linux, macOS, and Windows)

To avoid shadowing an unrelated `ord` on `PATH`, install the explicit `ordinality` alias (verifies `SHA256SUMS` and `ord version --json`; pass `--with-mcp` on Linux/macOS or `-WithMcp` on Windows to also install `ord-mcp`, or `--with-sign`/`-WithSign` and `--with-tui`/`-WithTui` for `pqvcs-sign` and `ord-tui`):

```console
scripts/install-ord.sh --alias-only       # Linux / macOS
pwsh scripts/install-ord.ps1 -AliasOnly   # Windows (PowerShell 7)
```

Verify any downloaded archive independently:

```console
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify ord-<tag>-<target>.tar.gz --repo Ordinality-Labs/ordinality
```

To build from local source, install the pinned Rust toolchain (`rustup toolchain install`) plus the native build prerequisites required by `aws-lc-sys`—**Linux:** `cmake` and a C compiler (`gcc` or `clang`), **macOS:** `cmake` and Xcode Command Line Tools, **Windows:** Visual Studio 2022 Build Tools (**Desktop development with C++**)—then see [CONTRIBUTING.md](CONTRIBUTING.md) for full build instructions.

### Interactive TUI (`ord-tui`)

Build and run the standalone Ratatui TUI sidecar from source (requires an interactive terminal and `ord` on `PATH` or `--ord-bin`):

```console
cargo build --manifest-path sidecars/ord-tui/Cargo.toml
cargo run --manifest-path sidecars/ord-tui/Cargo.toml -- -C /path/to/repo --ord-bin /path/to/ord
```

See [`sidecars/ord-tui/README.md`](sidecars/ord-tui/README.md) for keybindings, architecture guardrails, and prebuilt release archives.

## Evaluate in a container

Run the published Linux evaluation container from GHCR without installing Rust locally (includes `ord` with `hosted-client`, `pqvcs-sign` with `https-transport`, `ord-tui`, and `ord-mcp`; build with `--build-arg ORD_OFFLINE_ONLY=true` for an offline-only image):

```console
docker run --rm ghcr.io/ordinality-labs/ordinality:preview ord version --json
docker run --rm --network=none ghcr.io/ordinality-labs/ordinality:preview ord-demo
docker run --rm -it ghcr.io/ordinality-labs/ordinality:preview
```

VS Code Dev Containers and GitHub Codespaces users can open `.devcontainer/devcontainer.json` and run `bash examples/parallel-agents-demo/run.sh` or the [five-minute proof demo](docs/guides/five-minute-demo.md) immediately (`/usr/local/bin/ord` is on `PATH`).

## Command overview

The `ord` CLI ships 60 visible commands across five workflow groups (see the full table of all commands and subcommands in [`docs/reference/cli-commands.md`](docs/reference/cli-commands.md)):

| Workflow group | Key commands |
| --- | --- |
| **Repository & everyday workflow** | `ord init`, `ord clone`, `ord fetch`, `ord pull`, `ord push`, `ord workspace`, `ord status`, `ord diff`, `ord save`, `ord branch`, `ord switch`, `ord stash`, `ord tag`, `ord restore`, `ord shelve`, `ord apply`, `ord undo`, `ord redo` |
| **History editing & conflicts** | `ord describe`, `ord squash`, `ord absorb`, `ord fix`, `ord split`, `ord abandon`, `ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord revert`, `ord resolve`, `ord edit`, `ord next`, `ord prev` |
| **Agent control, proofs & keys** | `ord agent`, `ord proof`, `ord bundle`, `ord verify`, `ord provenance`, `ord who`, `ord key` |
| **Inspection & Git colocation** | `ord context`, `ord show`, `ord range-diff`, `ord log`, `ord evolog`, `ord op`, `ord file`, `ord blame`, `ord archive`, `ord bisect`, `ord git`, `ord pr`, `ord rehearse` |
| **Maintenance & diagnostics** | `ord gc`, `ord clean`, `ord doctor`, `ord config`, `ord version`, `ord completions`, `ord bugreport` |

> **Self-hosted governance controls (hidden from default `ord --help`):**
> `ord hosted` is hidden from default `ord --help` unless built with `--features hosted-client`, and remains accessible via `ord hosted --help` and `ord help --all`. In default builds it operates strictly offline on local enrollment pins, signed policies, and sync gates; opt-in `--features hosted-client` makes it visible in `ord --help` and adds TLS appliance sync and HTTPS bundle fetches against the self-hosted single-tenant governance appliance in [`deploy/appliance/README.md`](deploy/appliance/README.md).

## Important limitations

- **Local-first preview only:** The default `ord` preview has no background daemon, no hosted network calls, no multi-user landing service, and no numbered stable release, crates.io package, or GitHub Marketplace listing. An opt-in self-hosted single-tenant governance appliance is packaged separately in [`deploy/appliance/README.md`](deploy/appliance/README.md) (for use with `--features hosted-client` builds); it is an early preview self-hosted deployment, not a hosted multi-tenant SaaS or production-certified service. File formats are drafts and not frozen.
- **Unverified Git metadata & cooperative local attribution:** Git author/committer identities are unverified claims; Ordinality verifies signed operations and Git bridge mappings. Device keys are software keys protected by OS filesystem permissions and disk encryption, not hardware-backed keys.
- **Signer backends (`pqvcs-sign`):** Standard prebuilt release archives, Homebrew packages for numbered stable releases, the GHCR evaluation container, `actions/sign`, and `--from-source --with-sign` installers include `https-transport` out of the box (`"https_transport": true` in `pqvcs-sign --version --json`). Air-gapped `pqvcs-sign-offline` release archives, `ORD_OFFLINE_ONLY=true` container builds, and default `cargo build -p pqvcs-sign` builds remain strictly zero-network (`"https_transport": false`; pass `--oidc-jwks` or `--offline` for offline OIDC verification). `pqvcs-sign` supports local software keys, native OS keychain storage (macOS Keychain, Linux Secret Service, Windows Credential Manager), opt-in native PKCS#11 module loading (`cryptoki`, requires `--features pkcs11`) and external helper bridges (`PQVCS_PKCS11_HELPER`), and native HTTPS cloud KMS signers (AWS KMS SigV4, GCP KMS, Azure Key Vault) plus custom proxy/helper bridges (`PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`). No hosted public transparency log service is operated by default.
- **No compliance or certification claims:** Neither the default composite profile (ML-DSA-87 + ECDSA P-384, RFC 10073) nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated build or cryptographic certification is offered.
- **CI & release platforms:** Native source builds are validated continuously in CI on Linux (`x86_64`), Windows (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`). Tagged releases and `v0.1.0-preview.N` prereleases publish archives for all 6 Linux, macOS, and Windows targets; macOS binaries are ad-hoc signed / unsigned and not Apple Developer notarized.

## Documentation

Browse the [documentation hub](docs/README.md) or jump directly to a guide:

- **Getting started & migration:** [Five-minute onboarding tutorial](docs/guides/tutorial.md) · [Migrating from Git](docs/guides/git-migration.md) · [Migrating from Jujutsu (`jj`)](docs/guides/jj-migration.md) · [Five-minute proof demo guide](docs/guides/five-minute-demo.md)
- **Core references:** [CLI command reference](docs/reference/cli-commands.md) · [Parallel agents sandbox demo](examples/parallel-agents-demo/) · [Agent workflows and parallel workspaces guide](docs/guides/agent-workflows.md)
- **User guides:** [Local CLI user guide](docs/m2/README.md) · [Git colocation user guide](docs/m3/README.md) · [Revision integration and conflict resolution guide](docs/guides/integration-and-conflicts.md) · [Proof bundles and hosted controls guide](docs/guides/proofs-and-hosted.md) · [Self-hosted single-tenant governance appliance](deploy/appliance/README.md) · [Kubernetes Helm chart](deploy/helm/ordinality-appliance/README.md) · [Signing CLI user guide](docs/onramp/README.md)
- **Format specs (draft):** [Core file-format specification](docs/format-spec/README.md) · [Local history formats](docs/m2/format.md) · [Git bridge formats](docs/m3/format.md) · [Signing artifact and key formats](docs/onramp/format.md) (golden vectors under `crates/pqvcs-kernel/vectors/` use published test keys only)
- **GitHub Actions, visual tools & sidecars:** [`actions/sign`](actions/sign/README.md) · [`actions/verify-proof`](actions/verify-proof/README.md) · [`actions/verify-provenance`](actions/verify-provenance/README.md) · [Interactive TUI (`ord-tui`)](sidecars/ord-tui/README.md) · [MCP stdio server (`ord-mcp`)](sidecars/ord-mcp/README.md) · [VS Code extension (`ordinality-vscode`)](editors/vscode/README.md) · [Neovim plugin (`ordinality.nvim`)](editors/neovim/README.md) · [Isolated Sentry telemetry sidecar](sidecars/sentry-telemetry/README.md)

## Repository layout

- `crates/` — Cargo workspace crates (`pqvcs-kernel` trust kernel, `pqvcs-cli` / `ord`, `pqvcs-sign`, Git bridge, proof codecs, and internal test/simulation crates). See [`docs/agent-context/architecture.md`](docs/agent-context/architecture.md) for the complete crate inventory.
- `sidecars/` — Standalone opt-in companion workspaces (`sidecars/ord-tui/` Ratatui TUI, `sidecars/ord-mcp/` local-first MCP stdio server, and `sidecars/sentry-telemetry/` isolated telemetry wrapper).
- `editors/` — Editor integrations (`editors/vscode/` native multi-root VS Code Source Control extension with Timeline, Source Control Graph, and Commit Graph webview; `editors/neovim/` Neovim 0.10+ Lua plugin over `ord --json`).
- `examples/` — Runnable sandbox demo (`examples/parallel-agents-demo/`) and starter GitHub Actions workflows (`examples/ci/`).
- `docs/` — Public user guides, CLI reference, draft format specifications, and interactive prototypes.
- `actions/` — Source-available composite GitHub Actions (`actions/sign`, `actions/verify-proof`, and `actions/verify-provenance`).
- `scripts/` — Build, validation, installer, and automation scripts.

- `deploy/` — Opt-in self-hosted single-tenant governance appliance packaging ([`deploy/appliance/README.md`](deploy/appliance/README.md)).

## Community vs. Enterprise licensing

Ordinality uses an **open-core** model:

- **Community (Apache-2.0):** Local `ord` CLI, Git colocation bridge, `pqvcs-sign`, `pqvcs-kernel`, offline `.ocp` proof creation and `ord proof verify`, and read-only audit inspection remain permanently free and zero-network under [LICENSE](LICENSE) (see `[workspace.metadata.ordinality.licensing]` in [Cargo.toml](Cargo.toml)).
- **Enterprise Self-Hosted Appliance (Commercial):** Self-hosted single-tenant governance appliance capabilities (`pqvcs-hosted-service`, witness/custody/telemetry daemons; see [deploy/appliance/README.md](deploy/appliance/README.md)) require an offline ML-DSA-87 signed commercial license with zero phone-home telemetry. Contact paths are in [SUPPORT.md](SUPPORT.md).

## Contributing, notices, and security

- **Contributing & building from source:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Third-party notices:** See [NOTICE](NOTICE).
- **Security vulnerabilities:** Report privately via [SECURITY.md](SECURITY.md)—do not open public issues or pull requests.

Project website: <https://ordinality.dev/> · Repository: <https://github.com/Ordinality-Labs/ordinality>
