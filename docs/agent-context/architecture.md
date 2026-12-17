# Workspace architecture

## Crates

- `crates/pqvcs-kernel/` - domain types, canonical records, authorization primitives.
- `crates/pqvcs-sign/` - signing CLI and signature operations.
- `crates/pqvcs-keystore/` - key storage and key lifecycle.
- `crates/pqvcs-cli/` - `ord` command orchestration, repository, working copy, Git bridge.
- `crates/pqvcs-server-core/` - sans-I/O server and proof composition logic.
- `crates/pqvcs-server-error/` - shared server error types.
- `crates/pqvcs-server-qualification/` - server qualification contracts.
- `crates/pqvcs-server-sim/` - integration simulation and scenarios.
- `crates/pqvcs-evidence-gate-adapter/` - strict JSON evidence and handoff adapters.
- `crates/pqvcs-feature-qualification-adapter/` - feature qualification executable adapter.
- `crates/pqvcs-e5-test-adapter/` - E5 test lane adapter.
- `crates/pqvcs-build-firewall/` - dependency, trust-boundary, and release checks.
- `crates/pqvcs-bench/` - benchmarks.

## Entry points

- Workspace membership, pinned dependencies, and profiles: `Cargo.toml`.
- CLI binary and dispatch: `crates/pqvcs-cli/src/main.rs`, `crates/pqvcs-cli/src/lib.rs`.
- CLI repository state: `crates/pqvcs-cli/src/repo.rs`, `crates/pqvcs-cli/src/ops.rs`.
- Working-copy scan and checkout: `crates/pqvcs-cli/src/wc/`.
- Git import/export and colocation: `crates/pqvcs-cli/src/git/`.
- Kernel public API: `crates/pqvcs-kernel/src/lib.rs`.
- Server-core modules: `crates/pqvcs-server-core/src/lib.rs`.
- Local verification: `scripts/check.sh`, `scripts/check.ps1`, `.github/workflows/check.yml`.
