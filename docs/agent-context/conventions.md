# Conventions, prerequisites, and local checks

## Source boundaries

- Domain/authorization types: `crates/pqvcs-kernel/`. Signing/keys: `pqvcs-sign/`, `pqvcs-keystore/`.
- CLI orchestration: `crates/pqvcs-cli/`. Keep filesystem/process work out of the sans-I/O `pqvcs-server-*` crates; put hosted/test JSON parsing in adapter crates.
- Preserve neighboring exports in `lib.rs` and prefer module-qualified imports for new APIs. Insert declarations near neighbors, never drop existing exports.
- `Cargo.toml` pins workspace dependencies exactly; update `Cargo.lock` and firewall qualification deliberately.

## Change rules

- Read the owning module and adjacent tests before editing; keep refusals fail-closed and preserve stable error codes, bounds, and canonical ordering.
- For server/storage/publication changes, test mismatched bindings, retry, stale-writer, capacity, and no-replace behavior.
- Preserve published M4/M5 wire contracts and fixture meanings; keep local scratch files (`.agent-context-task*`, `.m5*`) out of commits.

## Prerequisites

- Pinned Rust toolchain from `rust-toolchain.toml` (`rustup toolchain install`) — required for compilation, clippy, and tests. For read-only orientation or non-Rust tasks on fresh sandboxes, avoid bare `cargo` calls (which trigger a ~20 s `rustup` download): read `Cargo.toml` and `docs/agent-context/architecture.md`, run `python3 scripts/automation/stitch_snapshot.py workspace-map`, or use `RUSTUP_TOOLCHAIN=stable cargo metadata --no-deps --format-version 1` if `stable` is already preinstalled.
- Python 3 (`python3` or `python`) for validation scripts, unittest suites, and tracked Git hooks
- `cargo-deny` (required): `cargo install --locked cargo-deny --version 0.22.3`
- `cargo-nextest` (optional; scripts fall back to `cargo test`): `cargo install --locked cargo-nextest --version 0.9.152`

## Individual check commands

```sh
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
python3 scripts/check-file-size-ratchet.py --check-slack
python3 scripts/check-visibility-ratchet.py
python3 scripts/check-cli-docs-coverage.py
python3 docs/m4/gen_wire_table.py --check
python3 docs/m7/gen_wire_table.py --check
python3 scripts/automation/stitch_snapshot.py check
python3 -m unittest discover -s scripts -p 'test_doc_honesty.py'
python3 docs/prototypes/prototype_audit.py --json
python3 -m unittest docs/prototypes/test_prototype_audit.py
python3 -m unittest discover -s scripts/automation
python3 -m unittest scripts/automation/test_ci_runner.py
python3 -m unittest discover -s scripts/m8_lab -p 'test_*.py'
python3 -m unittest discover -s docs/m4 -p 'test_standalone_format.py'
python3 -m unittest docs/m5/test_proof_fixtures.py docs/m5/test_verifier_contract.py docs/m5/test_demo_contract.py docs/m6/test_local_baseline.py docs/m7/test_m7_offline.py
bash scripts/onramp-action-test.sh [default|strict]   # Linux/macOS, offline
bash scripts/experiment-2/selftest.sh
gitleaks detect --source . --redact --verbose --exit-code 1 --log-opts "origin/main..HEAD"
```

Tracked hooks (`.githooks/pre-commit` and `.githooks/pre-push`) run `scripts/privacy-guard.py` on all staged or non-delete pushed paths, including `docs/`-only changes. Changes under `scripts/ci-runner/*` classify as `automation=true` (and `rust=false`), running `scripts/automation` unit tests (including `scripts/automation/test_ci_runner.py`) in tracked hooks and CI without invoking Cargo or `scripts/check.sh`.

Workspace defaults: bare `cargo check`, `cargo build`, and `cargo test` target `[workspace].default-members` (the production crate closure); pass `--workspace` for all workspace members (simulation, qualification, adapter, benchmark, and firewall crates).

Doctests: pass doctest-enabled packages explicitly (`cargo test --locked --doc -p <pkg>...`); avoid bare `--workspace` (runs rustdoc on `doctest = false` crates). Full suites: `scripts/check.sh` / `pwsh scripts/check.ps1`. Worker loop: `bash scripts/check.sh --worker -p <pkg> -E '<nextest filter>'`.

Reproducible build check (Windows, PowerShell 7): run `pwsh scripts/repro-record.ps1 -EnvId local-a -Work C:\repro-a\tree -Out record-a.txt` and `pwsh scripts/repro-record.ps1 -EnvId local-b -Work D:\repro-b\src -Out record-b.txt` (two separate worktree paths) to build both `ord.exe` and `pqvcs-sign.exe` and emit per-binary PE summaries (`<Out-stem>.pe.txt` and `<Out-stem>.pqvcs-sign.pe.txt`, overridable via `-PeSummaryOut` and `-SignPeSummaryOut`), then verify bit-identity with `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- compare-builds [--checksums-out repro-sha256sums.txt] record-a.txt record-b.txt` (on mismatch, inspect both PE summaries with `python3 scripts/diff-pe-summary.py record-a.pe.txt record-b.pe.txt` and `python3 scripts/diff-pe-summary.py record-a.pqvcs-sign.pe.txt record-b.pqvcs-sign.pe.txt`).

## CI parity and lane gating

- **Signing & verify-proof action tests (local parity & CI composite smoke):** run `bash scripts/onramp-action-test.sh default` and `bash scripts/onramp-action-test.sh strict` locally on Linux (offline; also run by `scripts/check.sh --ci-static`) to test `actions/sign/run.sh` with a prebuilt `pqvcs-sign` binary and stand-in `gh`. In GitHub Actions, `.github/workflows/check.yml` (`linux_sign_action`) executes `uses: ./actions/sign` end-to-end whenever `sign_action` is `true` (`actions/sign/*`, `actions/fetch-preview-binary.sh`, `scripts/fetch-release-binary.sh`, `crates/pqvcs-sign/*`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, or `actions/setup-rust-toolchain/*`), and `linux_verify_proof_action` exercises `uses: ./actions/verify-proof` whenever `verify_proof_action` is `true` (`actions/verify-proof/*`, `actions/fetch-preview-binary.sh`, `scripts/fetch-release-binary.sh`, `crates/pqvcs-cli/*` excluding `crates/pqvcs-cli/tests/*`, crates/pqvcs-cli/benches/*, and crates/pqvcs-cli/examples/*, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, or `actions/setup-rust-toolchain/*`). The cold-runner variants `linux_sign_action_cold` and `linux_verify_proof_action_cold` run on pull requests when `action_cold` is `true` (`actions/*`, `scripts/fetch-release-binary.sh`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/*`, or `.github/workflows/check.yml`), on `workflow_dispatch`, or with the `full-ci` label.
- **Sentry telemetry sidecar validation (`sidecars/sentry-telemetry` standalone workspace):** validate locally with `cargo fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check`, `cargo check --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml`, `cargo clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings`, and `cargo nextest run --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml`. Tracked hooks run scoped sidecar checks automatically (`.githooks/pre-commit` runs `cargo fmt --check` and `cargo clippy`; `.githooks/pre-push` runs all four checks with a `cargo test` fallback when `cargo-nextest` is absent, and also runs them under `ORD_FULL_PREPUSH=1`). In GitHub Actions, `.github/workflows/check.yml` runs these four commands in `linux_sentry_sidecar` and `windows_sentry_sidecar` whenever `sidecars/sentry-telemetry/*`, `rust-toolchain.toml`, or `.github/workflows/check.yml` changes.
- **`ord-tui` terminal UI sidecar validation (`sidecars/ord-tui` standalone workspace, local parity & CI `linux_ord_tui`):** build the CLI binary with `cargo build --locked -p pqvcs-cli --bin ord`, then validate locally with `cargo fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check`, `cargo check --locked --manifest-path sidecars/ord-tui/Cargo.toml`, `cargo clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings`, and `cargo nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml`. Tracked hooks run scoped `ord-tui` checks automatically (`.githooks/pre-commit` runs `cargo fmt --check` and `cargo clippy` when `sidecars/ord-tui/*` is staged or on fail-open; `.githooks/pre-push` builds `ord` once and runs all four checks with a `cargo test` fallback when `cargo-nextest` is absent, and also runs them under `ORD_FULL_PREPUSH=1`). In GitHub Actions, `.github/workflows/check.yml` runs `linux_ord_tui` (required by `check (linux)`) whenever `sidecars/ord-tui/*`, `crates/pqvcs-cli/*` (excluding `tests/*`, `benches/*`, and `examples/*`), `rust-toolchain.toml`, or `.github/workflows/check.yml` changes.
- **VS Code extension checks (`editors/vscode`, local parity & CI `linux_vscode_extension`):** build the CLI binary with `cargo build --locked -p pqvcs-cli --bin ord`, then run `(cd editors/vscode && npm ci && npm test && npm run package && python3 -m zipfile -t ordinality-vscode-*.vsix)` to verify the packaged `.vsix` archive. Tracked hooks run `npm run compile` in `.githooks/pre-commit` when `editors/vscode/*` is staged or on fail-open, and build `ord` once then run `npm test`, `npm run package`, and VSIX archive verification in `.githooks/pre-push` (including under `ORD_FULL_PREPUSH=1`), failing closed with `npm ci` instructions if `npm` or `node_modules` is missing in `editors/vscode`. In GitHub Actions, `.github/workflows/check.yml` runs `linux_vscode_extension` (required by `check (linux)`) whenever `editors/vscode/*`, `crates/pqvcs-cli/*` (excluding `tests/*`, `benches/*`, and `examples/*`), `rust-toolchain.toml`, or `.github/workflows/check.yml` changes.
- **CI secondary-lane gating (enforced by `.github/workflows/check.yml`, `scripts/ci-scope.sh`, and `scripts/ci-scope-graph.py`):** on both `pull_request` and `push` events (including pushes to `main` via `resolve_main_push_base`), when `can_diff` is `true` and `gha_rust` is `true`, `scripts/ci-scope.sh` and `scripts/ci-scope-graph.py` compute `fault`, `no_default`, `e5`, and `doctest` from changed Cargo crate dependency closures (failing closed when `can_diff` is `false` or on workspace manifest, toolchain, script, or workflow changes, and skipping all four when `gha_rust` is `false`); `tier` is diagnostic only. On non-draft pull requests, `windows_static` runs whenever `windows_rust` is `true` (required by `check (windows)`). The `full-ci` label gates `windows_build`, `windows_shard`, `windows_secondary_fault_build`, `windows_secondary_fault_shard`, `windows_secondary_no_default_build`, and `windows_secondary_no_default_shard` on pull requests (as well as `linux_sign_action_cold` and `linux_verify_proof_action_cold` unless `action_cold` is `true` or the run is a `workflow_dispatch`), while `!full-ci` pull requests run `windows_pr_core_build` and the 6-shard `windows_pr_core_shard` job when `windows_rust` is `true`; on macOS, `macos_build`, `macos_clippy`, `macos_shard`, and `macos_secondary` are gated behind `full-ci` or `macos_specific` (which matches macOS CI support files and Rust files containing `target_os = "macos"`) on standard pull requests, and run unconditionally on non-pull-request events such as `push` to `main` and `workflow_dispatch` (required by `check (macos apple silicon)`). Reproduce platform static/clippy PR gates locally with `pwsh scripts/check.ps1 -CiStatic` on Windows, and on macOS with `cargo clippy --locked -p pqvcs-path-guard -p pqvcs-kernel -p pqvcs-keystore -p pqvcs-sign -p pqvcs-cli-core -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli-runtime -p pqvcs-cli-hosted -p pqvcs-cli-engine -p pqvcs-cli-proof -p pqvcs-cli-rehearse -p pqvcs-cli-agent -p pqvcs-cli-inspect -p pqvcs-cli-mutate -p pqvcs-cli -p pqvcs-wire -p pqvcs-wire-proofs -p pqvcs-proof-verifier -p pqvcs-hosted-client -p pqvcs-test-git-shim --lib --bins --tests --examples -- -D warnings` and `cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration -- -D warnings`.
- **Pulumi TypeScript checks (local parity & CI `linux_pulumi`):** run `(cd infra/pulumi && npm ci && npm run typecheck && npm run build)` and `(cd infra/pulumi/policy && npm ci && npm run typecheck && npm run build)` whenever `infra/pulumi/*` changes. Tracked hooks run `npm run typecheck` and `npm run build` automatically for modified Pulumi packages in `.githooks/pre-commit` and for both packages in `.githooks/pre-push` (including under `ORD_FULL_PREPUSH=1`), failing closed with `npm ci` instructions if `npm` or `node_modules` is missing.
- **Appliance container checks (local parity & CI `linux_appliance_container`):** run `docker compose -f deploy/appliance/docker-compose.yml config --quiet`, `helm lint deploy/helm/ordinality-appliance --set postgres.password=ci-lint-placeholder`, `helm template ordinality-ci deploy/helm/ordinality-appliance --set postgres.password=ci-lint-placeholder --set oidc.jwksUri=https://idp.example.com/.well-known/jwks.json --set oidc.jwksRefreshSecs=300 >/dev/null`, `docker build -f deploy/appliance/Dockerfile -t ordinality-appliance:ci-smoke .`, and smoke-test the compiled appliance binaries (`/usr/local/bin/pqvcs-appliance --help`, `/usr/local/bin/pqvcs-hosted-service daemon --help`, and `/usr/local/bin/pqvcs-m8-production-service --help`) inside the container whenever `deploy/appliance/*`, `deploy/helm/*`, `.dockerignore`, `rust-toolchain.toml`, `Cargo.toml`, `Cargo.lock`, `.cargo/*`, `.github/workflows/check.yml`, `scripts/prune_target_cache.py`, `scripts/prune_target_cache_units.py`, `crates/pqvcs-m8-production-service/*`, `crates/pqvcs-hosted-service/*`, or any non-dev transitive workspace dependency (e.g. `crates/pqvcs-hosted-store/*`, excluding dependency `tests/`, `benches/`, and `examples/`) changes.
- **Static conformance suites (local parity & CI `linux_conformance_static`):** run `python3 docs/m4/gen_wire_table.py --check`, `python3 docs/m7/gen_wire_table.py --check`, `python3 -m unittest discover -s <dir> -p 'test_*.py'` for each of `docs/m4`, `docs/m5`, `docs/m6`, `docs/m7`, and `docs/m9`, `python3 -m unittest $(LC_ALL=C find docs/m8 -maxdepth 1 -type f -name 'test_*.py' ! -name 'test_qualification_cases.py' | LC_ALL=C sort)` (with `PQVCS_RUN_AWS_LC_INTEGRATION=1` and `cargo build --locked -p pqvcs-primitive-boundary --bin aws_lc_primitive_boundary` when verifying the AWS-LC boundary), `python3 docs/prototypes/prototype_audit.py --json`, and `python3 -m unittest docs/prototypes/test_prototype_audit.py`.
- **Docs static audits (local parity & CI `linux_docs_static`):** run `python3 -m unittest discover -s scripts -p 'test_doc_honesty.py'`, `python3 scripts/check-cli-docs-coverage.py`, `python3 docs/prototypes/prototype_audit.py`, `python3 docs/prototypes/prototype_audit.py --json`, and `python3 -m unittest docs/prototypes/test_prototype_audit.py`.
- **Prototype browser suites (local parity & CI `linux_prototype_browser`):** with pinned `playwright==1.65.2` and Chromium (`python3 -m playwright install --with-deps chromium`), run `python3 docs/prototypes/run_browser_tests.py` (auto-discovers and executes all 1280x800 Playwright prototype suites under `docs/prototypes/`).
- **Repository ratchets:** `python3 scripts/check-file-size-ratchet.py --check-slack` (zero slack tolerance by default) and `python3 scripts/check-visibility-ratchet.py`.
- **Automation & CI script unit tests (local parity & CI `linux_automation`):** `python3 scripts/automation/run_tests.py` (covers CI scoping, cache-pruning dry-runs, required-check contracts, release distribution and preview-release workflow tests, git hooks, and — when `pwsh` is installed — `scripts/check.ps1 -ActiveUnitsFile` invocation tests; local full `scripts/check.sh` and `pwsh scripts/check.ps1` runs also execute `python3 -m unittest scripts/test_check_python_imports.py scripts/test_check_wildcard_reexports.py scripts/test_check_feature_parity.py`).
- **Required checks contract:** `python3 -m unittest scripts/automation/test_required_checks.py` · live ruleset check/fix: `python3 scripts/automation/ruleset_sync.py --verify` / `--apply`.
