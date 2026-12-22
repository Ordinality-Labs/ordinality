# Workspace architecture

## Crates

- `crates/pqvcs-kernel/` - domain types, canonical records, authorization primitives.
- `crates/pqvcs-sign/` - signing CLI and signature operations.
- `crates/pqvcs-keystore/` - key storage and key lifecycle.
- `crates/pqvcs-cli/` - `ord` command orchestration, repository, working copy, Git bridge.
- `crates/pqvcs-wire/` - sans-I/O portable wire, policy, enrollment, and proof-carrying change codecs and verifiers.
- `crates/pqvcs-wire-test-support/` - dev-only independent byte encoders for `pqvcs-wire` and `pqvcs-server-core` tests.
- `crates/pqvcs-server-core/` - sans-I/O server and proof composition logic.
- `crates/pqvcs-server-error/` - shared server error types.
- `crates/pqvcs-server-qualification/` - server qualification contracts.
- `crates/pqvcs-server-sim/` - integration simulation and scenarios.
- `crates/pqvcs-hosted-net/` - mTLS 1.3 hosted transport layer.
- `crates/pqvcs-hosted-store/` - fenced PostgreSQL hosted store and custody adapters.
- `crates/pqvcs-hosted-service/` - hosted service dispatch, admission, and standalone daemon binaries.
- `crates/pqvcs-nextest-adapter-common/` - shared cargo-nextest subprocess runner and JSON evidence parsers for qualification adapters.
- `crates/pqvcs-evidence-gate-adapter/` - strict JSON evidence and handoff adapters.
- `crates/pqvcs-feature-qualification-adapter/` - feature qualification executable adapter.
- `crates/pqvcs-e5-test-adapter/` - E5 test lane adapter.
- `crates/pqvcs-build-firewall/` - dependency, trust-boundary, and release checks.
- `crates/pqvcs-dev-feature-unify/` - dev-only workspace feature unification crate keeping host `syn` features aligned across workspace and interim builds.
- `crates/pqvcs-bench/` - benchmarks.

## Entry points

- Workspace dependencies and profiles: `Cargo.toml`.
- CLI: `crates/pqvcs-cli/src/{main,lib,repo,ops}.rs`, `wc/`, `git/`.
- Kernel / server-core APIs: `crates/pqvcs-kernel/src/lib.rs`, `crates/pqvcs-server-core/src/lib.rs`.
- Verification: `scripts/check.sh`, `scripts/check.ps1`, `.github/workflows/check.yml`.
