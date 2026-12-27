# Ordinality

[![CI check](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/check.yml)
[![CodeQL](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/codeql.yml)
[![Reproducible build](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml/badge.svg?branch=main)](https://github.com/Ordinality-Labs/ordinality/actions/workflows/repro.yml)
[![License: Apache-2.0](.github/badges/license-apache-2.0.svg)](LICENSE)

> **Early developer preview.** The default `ord` preview is local-first
> software under active development with zero hosted network calls, no
> background daemon, and no multi-tenant hosted SaaS or production service. An
> opt-in self-hosted single-tenant governance appliance is packaged separately
> in [`deploy/appliance/README.md`](deploy/appliance/README.md) (Docker Compose)
> and [`deploy/helm/ordinality-appliance/README.md`](deploy/helm/ordinality-appliance/README.md)
> (Kubernetes Helm) for use with `--features hosted-client` builds. Prebuilt
> `v0.1.0-preview.N` binaries, the Homebrew tap, and the GHCR evaluation and
> appliance containers are not yet published until `v0.1.0-preview.1` is tagged;
> evaluate today by building from source or building the local Docker containers.
> This is not a numbered stable release, a production-readiness claim, a
> compatibility promise, or a cryptographic certification claim.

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

## Try it now

- **Runnable local sandbox:** Run [`examples/parallel-agents-demo/`](examples/parallel-agents-demo/) (`bash examples/parallel-agents-demo/run.sh`) to test parallel `ord workspace` runs, reusable `agent.profile.<name>.*` guardrails, out-of-scope refusal with zero Git mutations, offline `.ocp` proof verification, and `ord undo --run` inside a disposable directory.
- **Browser walkthrough (offline prototype):** Open [`docs/prototypes/index.html`](docs/prototypes/index.html) offline (`python3 -m http.server 8765 --directory docs/prototypes`). This is a self-contained static HTML/CSS/JS prototype backed by simulated local fixtures with zero external requests and no backend or daemon.
- **Hosted walkthrough status:** The GitHub Pages deployment at `https://ordinality-labs.github.io/ordinality/` (defined in `.github/workflows/pages.yml`) is not yet published until GitHub Pages is enabled on the repository.
- **Five-minute proof demo:** Run `bash scripts/m5-demo-contract.sh` (Linux) or `pwsh scripts/m5-demo-contract.ps1` (Windows) and follow [`docs/guides/five-minute-demo.md`](docs/guides/five-minute-demo.md).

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
hint: rejected path(s) were kept on disk; run 'ord restore src/secrets/key.txt'
exit=1
$ printf 'release notes\n' > NOTES.md && "$ORD" proof create -m "add notes" --output notes.ocp
proof /tmp/ord-demo.TVKCTB/repo/notes.ocp
$ "$ORD" proof verify --repo . notes.ocp
proof accepted
$ "$ORD" undo --run f7a21458 --yes
remove src/lib.rs
undid agent run f7a2145894f13b81d18e8ab9a4331381
```

## How Ordinality compares

| Capability | Ordinality (`ord`) | Git | Jujutsu (`jj`) | Sigstore |
| --- | --- | --- | --- | --- |
| **Colocates beside `.git`** | Yes (`ord init` / `ord git colocate`) without replacing GitHub, GitLab, or CI | Native `.git` repository | Yes (colocated `.jj` + `.git`) | No (artifact & identity signing, not a VCS) |
| **Signed operation history** | Every operation is signed and append-only in the local trust kernel | Optional per-commit GPG/SSH signatures; no signed operation log | Operation log for undo, not cryptographically signed | Signs build artifacts/attestations, not VCS operations |
| **Agent-run rollback** | Built-in per-run tracking and `ord undo --run <prefix>` | Manual `git revert` / `git reset` across commits | Operation undo (`jj op undo`), no per-agent-run scope | Not applicable |
| **Offline proof receipts** | Portable `.ocp` bundles verified offline without repo or network access | No portable authorization/merge/durability receipt | No portable proof receipt | Online Rekor transparency log by default |

## Installing `ord` and release distribution

> **Publication status:** Prebuilt binaries, Homebrew formulae (`Ordinality-Labs/homebrew-tap`), and the GHCR evaluation container (`ghcr.io/ordinality-labs/ordinality:preview`) are not yet published until `v0.1.0-preview.1` is tagged via `.github/workflows/release.yml`. Until then, install from source (`--from-source` / `-FromSource`) or build the evaluation container locally (`docker build -t ordinality-eval .`).

Once `v0.1.0-preview.1` is published, tagged GitHub Releases publish `ord-<tag>-<target>.*` and `pqvcs-sign-<tag>-<target>.*` archives for 5 targets with `SHA256SUMS` and GitHub build provenance attestations (`actions/attest-build-provenance`):

- **Linux:** `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (`.tar.gz`)
- **macOS:** Apple Silicon `aarch64-apple-darwin` (`.tar.gz`; ad-hoc signed / unsigned—not Apple Developer signed or notarized, so Gatekeeper may require clearing quarantine attributes or allowing execution in Privacy & Security; Intel macOS `x86_64-apple-darwin` is not supported natively)
- **Windows:** `x86_64-pc-windows-msvc` (verified bit-identical across two isolated Windows build environments), `aarch64-pc-windows-msvc` (`.zip`)

### Collision-aware installer scripts (Linux, Apple Silicon macOS, and Windows)

To avoid shadowing an unrelated `ord` on `PATH`, install the explicit `ordinality` alias from this source checkout (verifies `ord version --json`; once a release or prerelease is published, omitting `--from-source` / `-FromSource` downloads the matching archive and verifies `SHA256SUMS`):

```console
scripts/install-ord.sh --from-source --alias-only       # Linux / Apple Silicon macOS
pwsh scripts/install-ord.ps1 -FromSource -AliasOnly     # Windows (PowerShell 7)
```

Verify any downloaded release archive independently:

```console
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify ord-<tag>-<target>.tar.gz --repo Ordinality-Labs/ordinality
```

To build from local source, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Evaluate in a container

If you prefer an isolated Linux environment without installing Rust locally (or if you are on Intel macOS, which is not supported natively), build and run the evaluation container directly from this repository (built with default features only, so `pqvcs-sign` is offline-only for HTTPS unless rebuilt with `--features https-transport`):

```console
docker build -t ordinality-eval .
docker run --rm ordinality-eval ord version --json
docker run --rm --network=none ordinality-eval ord-demo
docker run --rm -it ordinality-eval
```

Published GHCR images (`ghcr.io/ordinality-labs/ordinality:preview` and `ghcr.io/ordinality-labs/ordinality:v0.1.0-preview.1`) are not yet published until `v0.1.0-preview.1` is tagged.

VS Code Dev Containers and GitHub Codespaces users can open `.devcontainer/devcontainer.json` and run `bash examples/parallel-agents-demo/run.sh` or `bash scripts/m5-demo-contract.sh` immediately (`/usr/local/bin/ord` is on `PATH`).

## Command overview

The `ord` CLI ships 51 visible commands across five workflow groups (see the full table of all commands and subcommands in [`docs/reference/cli-commands.md`](docs/reference/cli-commands.md)):

| Workflow group | Key commands |
| --- | --- |
| **Repository & everyday workflow** | `ord init`, `ord clone`, `ord pull`, `ord workspace`, `ord status`, `ord diff`, `ord save`, `ord branch`, `ord switch`, `ord stash`, `ord restore`, `ord undo`, `ord redo` |
| **History editing & conflicts** | `ord describe`, `ord squash`, `ord absorb`, `ord split`, `ord abandon`, `ord rebase`, `ord merge`, `ord duplicate`, `ord cherry-pick`, `ord resolve` |
| **Agent control, proofs & keys** | `ord agent`, `ord proof`, `ord verify`, `ord provenance`, `ord who`, `ord key`, `ord hosted` |
| **Inspection & Git colocation** | `ord show`, `ord range-diff`, `ord log`, `ord evolog`, `ord op`, `ord file`, `ord blame`, `ord bisect`, `ord git`, `ord sparse`, `ord pr`, `ord rehearse` |
| **Maintenance & diagnostics** | `ord gc`, `ord doctor`, `ord config`, `ord version`, `ord completions`, `ord bugreport` |

> **Experimental preview command (hidden from default `ord --help`):**
> `ord hosted` (offline-only local enrollment pins, signed policies, and sync gates in default builds; opt-in `--features hosted-client` adds TLS appliance sync and HTTPS bundle fetches against the self-hosted single-tenant governance appliance in [`deploy/appliance/README.md`](deploy/appliance/README.md)) remains available for opted-in evaluation and qualification. Run `ord hosted --help` to inspect its subcommands.

## Important limitations

- **Local-first preview only:** The default `ord` preview has no background daemon, no hosted network calls, no multi-user landing service, and no numbered stable release, crates.io package, or GitHub Marketplace listing. An opt-in self-hosted single-tenant governance appliance is packaged separately in [`deploy/appliance/README.md`](deploy/appliance/README.md) (for use with `--features hosted-client` builds); it is an early preview self-hosted deployment, not a hosted multi-tenant SaaS or production-certified service. File formats are drafts and not frozen.
- **Unverified Git metadata & cooperative local attribution:** Git author/committer identities are unverified claims; Ordinality verifies signed operations and Git bridge mappings. Device keys are software keys protected by OS filesystem permissions and disk encryption, not hardware-backed keys.
- **Signer backends (`pqvcs-sign`):** Future release/preview archives, Homebrew packages, and GHCR container images (not yet published until `v0.1.0-preview.1` is tagged), installers, GitHub Actions, and default source builds compile `pqvcs-sign` with default features only and are offline-only for HTTPS (`--tlog-url`, online OIDC JWKS discovery, and `PQVCS_KMS_ENDPOINT` require rebuilding from source with `--features https-transport`; for offline OIDC verification, pass `--oidc-jwks` or `--offline`). It ships no native PKCS#11 HSM driver, no native cloud KMS SDK, and no native Windows OS keychain integration: PKCS#11 delegates to `PQVCS_PKCS11_HELPER`, cloud KMS delegates to `PQVCS_KMS_HELPER` or a custom `PQVCS_KMS_ENDPOINT` HTTPS proxy (requires `--features https-transport`), and native OS keychain lookup works on macOS and Linux only. No hosted public transparency log service is operated by default.
- **No compliance or certification claims:** Neither the default composite profile (ML-DSA-87 + ECDSA P-384, RFC 10073) nor the strict ML-DSA-87 profile is represented as CNSA 2.0 compliant, and no FIPS-validated build or cryptographic certification is offered.
- **CI & release platforms:** Native source builds are validated continuously in CI on Linux (`x86_64`), Windows (`x86_64`), and Apple Silicon macOS (`aarch64-apple-darwin`, `macos-15`). Prebuilt binaries, Homebrew formulae, and the GHCR evaluation container are not yet published until `v0.1.0-preview.1` is tagged via `.github/workflows/release.yml` (which packages `ord` and `pqvcs-sign` archives for Linux `x86_64`/`aarch64`, Apple Silicon macOS `aarch64-apple-darwin`, and Windows `x86_64`/`aarch64` with `SHA256SUMS` and GitHub build provenance attestations). Intel macOS (`x86_64-apple-darwin`) and Apple Developer notarization are not supported in the initial release milestone.

## Documentation

Browse the [documentation hub](docs/README.md) or jump directly to a guide:

- **Core references:** [CLI command reference](docs/reference/cli-commands.md) · [Parallel agents sandbox demo](examples/parallel-agents-demo/) · [Five-minute proof demo guide](docs/guides/five-minute-demo.md) · [Agent workflows and parallel workspaces guide](docs/guides/agent-workflows.md)
- **User guides:** [Local CLI user guide](docs/m2/README.md) · [Git colocation user guide](docs/m3/README.md) · [Revision integration and conflict resolution guide](docs/guides/integration-and-conflicts.md) · [Proof bundles and hosted controls guide](docs/guides/proofs-and-hosted.md) · [Self-hosted single-tenant governance appliance](deploy/appliance/README.md) · [Kubernetes Helm chart](deploy/helm/ordinality-appliance/README.md) · [Signing CLI user guide](docs/onramp/README.md)
- **Format specs (draft):** [Core file-format specification](docs/format-spec/README.md) · [Local history formats](docs/m2/format.md) · [Git bridge formats](docs/m3/format.md) · [Signing artifact and key formats](docs/onramp/format.md) (golden vectors under `crates/pqvcs-kernel/vectors/` use published test keys only)
- **GitHub Actions & sidecars:** [`actions/sign`](actions/sign/README.md) · [`actions/verify-proof`](actions/verify-proof/README.md) · [Isolated Sentry telemetry sidecar](sidecars/sentry-telemetry/README.md)

## Repository layout

- `crates/` — Cargo workspace crates (`pqvcs-kernel` trust kernel, `pqvcs-cli` / `ord`, `pqvcs-sign`, Git bridge, proof codecs, and internal test/simulation crates). See [`docs/agent-context/architecture.md`](docs/agent-context/architecture.md) for the complete crate inventory.
- `examples/` — Runnable sandbox demo (`examples/parallel-agents-demo/`) and starter GitHub Actions workflows (`examples/ci/`).
- `docs/` — Public user guides, CLI reference, draft format specifications, and interactive prototypes.
- `actions/` — Source-available composite GitHub Actions (`actions/sign` and `actions/verify-proof`).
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

Project repository: <https://github.com/Ordinality-Labs/ordinality>
