# Contributing to Ordinality

Thank you for your interest in contributing to Ordinality.

> **Early developer preview:** Default `ord` is local-first early developer
> preview software with zero hosted network calls, no background daemon, and no
> hosted multi-tenant SaaS or multi-user landing service (an opt-in self-hosted
> single-tenant governance appliance is packaged separately under
> [`deploy/appliance/`](deploy/appliance/README.md)). File formats are drafts
> and are not frozen. Do not claim FIPS validation, CNSA 2.0 compliance (for
> either default or strict profiles), hardware-backed keys, cryptographic
> certification, or compatibility guarantees in code, documentation, or pull
> requests.

## Naming conventions

Use post-migration naming in all new documentation, templates, and user-facing
text: `ord`, `Ordinality`, `.ord`, `refs/ord/`, and `ord-change`. Internal
workspace crates retain their `pqvcs-*` package identifiers (`pqvcs-kernel`,
`pqvcs-keystore`, `pqvcs-cli`, `pqvcs-sign`, `pqvcs-bench`,
`pqvcs-build-firewall`).

## Reporting issues and security vulnerabilities

- **Security vulnerabilities:** Report vulnerabilities privately through GitHub
  Security Advisories by following [SECURITY.md](SECURITY.md). Do **not** open
  public issues, discussions, or pull requests for vulnerability reports.
- **Bug reports and feature requests:** Use the structured templates under
  [GitHub Issues](https://github.com/Ordinality-Labs/ordinality/issues/new/choose).
- **Preview questions and general feedback:** See [SUPPORT.md](SUPPORT.md) or
  open a structured issue via
  [GitHub Issues](https://github.com/Ordinality-Labs/ordinality/issues/new/choose).

## Local build prerequisites

- A Rust toolchain managed by [rustup](https://rustup.rs/). The repository pins
  the exact toolchain in `rust-toolchain.toml`:
  ```console
  rustup toolchain install
  ```
- Git 2.34 or newer for Git colocation.
- Python 3 for privacy, action-pin, and automation checks.
- **Linux:** `cmake`, a C compiler (`gcc` or `clang` for `aws-lc-sys`), and Bash
  for `scripts/check.sh`.
- **macOS (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`):**
  `cmake`, Xcode Command Line Tools, and Bash for `scripts/check.sh`.
  Continuous CI runs on Apple Silicon (`macos-15`), while release workflows
  build prebuilt archives for both Apple Silicon and Intel macOS (ad-hoc signed
  / unsigned, not Apple Developer notarized).
- **Windows:** Visual Studio 2022 Build Tools with the **Desktop development
  with C++** workload (MSVC x64 compiler and linker) and PowerShell 7 (`pwsh`)
  for `scripts/check.ps1`.
- `cargo-deny` (required for the complete validation suite) and `cargo-nextest`
  (optional; scripts fall back to `cargo test` when absent):
  ```console
  cargo install --locked cargo-deny --version 0.22.3
  cargo install --locked cargo-nextest --version 0.9.152
  ```

**Entropy source configuration:** `.cargo/config.toml` sets
`AWS_LC_SYS_NO_JITTER_ENTROPY = "1"` (without `force = true`) for workspace and
container builds (including `cargo build`, `cargo test`,
`scripts/install-ord.sh`, `scripts/install-ord.ps1`, `scripts/repro-record.ps1`,
and `Dockerfile`). Because Ordinality ships no FIPS-validated build, disabling
`aws-lc-sys`'s unoptimized CPU jitter entropy module removes its 60-83 ms
cold-start stall and seeds AWS-LC's DRBG directly from the OS CSPRNG plus
hardware RNG (`RDRAND` on x86-64 or `RNDR` on AArch64). Override with
`AWS_LC_SYS_NO_JITTER_ENTROPY=0` in your environment if needed.

## Building and installing from source

Build the two command-line tools with the pinned toolchain:

```console
rustup toolchain install
cargo build --locked --profile release-dist -p pqvcs-cli -p pqvcs-sign
```

Output binaries:

```text
target/release-dist/ord              # Linux / macOS
target/release-dist/pqvcs-sign       # Linux / macOS
target\release-dist\ord.exe          # Windows
target\release-dist\pqvcs-sign.exe   # Windows
```

To build and install locally with the collision-aware installer (which refuses
to overwrite or shadow an unrelated `ord` on `PATH`), pass `--from-source` /
`-FromSource`, or pass `--bin PATH` / `-Bin PATH` for an already-built binary:

```console
# Linux / macOS
scripts/install-ord.sh --bin target/release-dist/ord --alias-only
# or: scripts/install-ord.sh --from-source --alias-only
ordinality version --json
```

```powershell
# Native Windows (PowerShell 7)
pwsh scripts/install-ord.ps1 -Bin target\release-dist\ord.exe -AliasOnly
# or: pwsh scripts/install-ord.ps1 -FromSource -AliasOnly
ordinality version --json
```

Pass `--with-sign` (Linux / macOS) or `-WithSign` (Windows) to also install
`pqvcs-sign` alongside `ordinality` (or override its path with `--sign-bin PATH`
/ `-SignBin PATH`). `scripts/install-ord.ps1` installs into
`%LOCALAPPDATA%\Ordinality\bin` by default (override with `-Prefix DIR`) and
verifies binary identity through `ord version --json` (and
`pqvcs-sign --version --json`).

## Local validation entrypoints

Bare Cargo commands (`cargo check`, `cargo build`, `cargo test`) target
`[workspace].default-members` in `Cargo.toml` (the production CLI, kernel,
wire, proof, and hosted-service crate closure). Pass `--workspace` whenever
you want to compile or test all workspace members, including simulation,
qualification, adapter, benchmark, and build-firewall crates.

Before opening a pull request, run the full local validation suite for your
platform:

- **Linux/POSIX:**
  ```console
  scripts/check.sh
  ```
  Use `scripts/check.sh --compile-only` to run static checks and compilation
  without executing the full test suite, or `scripts/check.sh --worker -p <pkg>
  -E '<nextest filter>'` for targeted iteration.
- **Windows (PowerShell 7):**
  ```powershell
  pwsh scripts/check.ps1
  ```
  Pass `-Quick` for a shorter local validation loop.

### Individual guardrails

The full suite and CI enforce these checks — do not remove, weaken, or bypass
them:

```console
cargo fmt --all -- --check
cargo run -q --locked -p pqvcs-build-firewall -- .
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance -- -D warnings
cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings
cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core -- -D warnings
cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration -- -D warnings
cargo test --locked -p pqvcs-hosted-client --lib
cargo deny --locked --all-features check
python3 scripts/privacy-guard.py
python3 scripts/check-action-pins.py
python3 scripts/naming-guard.py --strict-baseline
python3 scripts/check-python-imports.py
python3 scripts/check-cli-mldsa-cfg.py
python3 scripts/check-no-path-attrs.py
python3 scripts/check-wildcard-reexports.py
python3 scripts/check-archive-bin-allowlist.py
python3 scripts/check-feature-parity.py
python3 scripts/update-third-party-notice.py --check
python3 scripts/check-file-size-ratchet.py --check-slack
python3 scripts/check-visibility-ratchet.py
python3 scripts/check-cli-docs-coverage.py
python3 scripts/cli_contract_audit.py
python3 docs/m4/gen_wire_table.py --check
python3 docs/m7/gen_wire_table.py --check
python3 scripts/automation/stitch_snapshot.py check
python3 -m unittest scripts/test_artifact_schemas.py scripts/test_artifact_schemas_batch.py
python3 -m unittest scripts/test_check_fmt.py
python3 -m unittest scripts/test_check_python_imports.py scripts/test_check_wildcard_reexports.py scripts/test_check_feature_parity.py
python3 -m unittest discover -s scripts -p 'test_doc_honesty.py'
python3 docs/prototypes/prototype_audit.py --json
python3 -m unittest docs/prototypes/test_prototype_audit.py
python3 -m unittest docs/prototypes/test_prototype_css_audit.py
git diff --check
```

### Standalone `ord-tui`, `ord-mcp`, and VS Code extension checks

`sidecars/ord-tui` (standalone Cargo workspace), `sidecars/ord-mcp` (standalone
MCP stdio server workspace, see [`sidecars/ord-mcp/README.md`](sidecars/ord-mcp/README.md)),
and `editors/vscode` (VS Code extension) require a locally built
`target/debug/ord` binary for their integration tests (`sidecars/ord-tui` and
`editors/vscode` are also validated by required Linux CI lanes `linux_ord_tui`
and `linux_vscode_extension`):

```console
# Build the local ord binary once (shared by ord-tui, ord-mcp, and editors/vscode tests)
cargo build --locked -p pqvcs-cli --bin ord

# ord-tui standalone workspace
cargo fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check
cargo check --locked --manifest-path sidecars/ord-tui/Cargo.toml
cargo clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings
cargo nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml

# ord-mcp standalone workspace
cargo fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check
cargo check --locked --manifest-path sidecars/ord-mcp/Cargo.toml
cargo clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path sidecars/ord-mcp/Cargo.toml

# VS Code extension (install Node.js/npm dependencies once with `npm ci`)
(cd editors/vscode && npm ci && npm test && npm run package)
python3 -m zipfile -t editors/vscode/ordinality-vscode-*.vsix
```

### Standalone `ord-mcp` checks

`sidecars/ord-mcp` (standalone Cargo workspace for the MCP stdio server) is
validated by the required Linux CI lane `linux_ord_mcp` and requires a locally
built `target/debug/ord` binary for its integration tests (tracked Git hooks in
`.githooks/` do not run `sidecars/ord-mcp` checks automatically):

```console
cargo build --locked -p pqvcs-cli --bin ord
cargo fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check
cargo clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings
cargo nextest run --locked --manifest-path sidecars/ord-mcp/Cargo.toml
```

### Tracked Git hooks

Enable the repository's tracked Git hooks once per clone (`core.hooksPath=.githooks`)
to run `scripts/privacy-guard.py`, formatting, Clippy, policy checks, and scoped
standalone package checks (`sidecars/sentry-telemetry`, `sidecars/ord-tui`,
`editors/vscode`, and `infra/pulumi`) automatically on commit and push (set
`ORD_FULL_PREPUSH=1` to run the full validation suite locally on push):

```console
scripts/install-hooks.sh        # Linux/POSIX
```

```powershell
pwsh scripts/install-hooks.ps1  # Windows
```

## Commit and pull request expectations

- Base pull requests on `main`.
- Keep changes focused and well-scoped, with clear commit messages explaining
  what changed and why.
- Use an allowed Git commit author email (for example, your GitHub
  `@users.noreply.github.com` address). The `Privacy & hygiene guard` workflow
  and `scripts/privacy-guard.py` reject personal `@gmail.com` addresses, local
  home-directory paths, secrets, and `.env` files.
- Keep GitHub Actions external `uses:` references pinned to full 40-character
  commit SHAs (`python3 scripts/check-action-pins.py`).
- Fill out `.github/PULL_REQUEST_TEMPLATE.md` when opening your pull request.
- All required checks on `main` (`check (linux)`, `check (windows)`,
  `check (macos apple silicon)`, `Gitleaks secret scan`, and
  `Privacy & hygiene guard`) must pass before merge. Both `.mergify.yml` and
  GitHub branch ruleset `29454572` (with
  `strict_required_status_checks_policy: false`, since Mergify manages
  merge-queue ordering) enforce this five-check set; maintainers verify and
  synchronize ruleset alignment with
  `python3 scripts/automation/ruleset_sync.py --verify` / `--apply` or
  `.github/workflows/ruleset-sync.yml`.

## Maintainer operations

Repository administration tasks that require admin permissions (GitHub topics,
Discussions enablement, dry-run remote branch hygiene, and ruleset `29454572`
remediation) are documented in
[docs/github-storefront-and-branch-hygiene.md](docs/github-storefront-and-branch-hygiene.md).

Repository maintainers and authorized automation with a repository grant may
apply `trunk-fix` only to minimal, targeted PRs that repair a broken `main`,
such as fixing a broken required check or a ratchet regression that blocks the
merge queue. Never use it for feature work, refactors, or routine fixes. Remove
the label if the PR stops being a trunk repair.

When one or more of the five required checks fail on `main`,
`.github/workflows/trunk-fix-labeler.yml`
(`scripts/automation/trunk_fix_labeler.py`) automatically labels up to 3 oldest
eligible, non-draft repair PRs targeting `main` (excluding `hold` and
`app/mergify` batch PRs) that pass all five required checks and meet bounded
diff criteria, and posts a deduplicated status comment. Once all five required
checks on `main` return to green, the workflow automatically removes
automation-applied `trunk-fix` labels. Maintainers retain full override
authority: manually adding `hold` or removing `trunk-fix` prevents the labeler
from re-applying it to the same commit, and automated cleanup does not strip
manually applied `trunk-fix` labels.
