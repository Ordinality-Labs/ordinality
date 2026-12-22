# Workspace architecture

## Crates

- `crates/pqvcs-kernel/` - domain types, canonical records, authorization primitives.
- `crates/pqvcs-sign/` - signing CLI and signature operations.
- `crates/pqvcs-keystore/` - key storage and key lifecycle.
- `crates/pqvcs-cli/` - `ord` command orchestration, repository, working copy, Git bridge.
- `crates/pqvcs-server-core/` - sans-I/O server composition facade and shared domain re-exports.
- `crates/pqvcs-server-admission/` - sans-I/O admission and landing policy logic.
- `crates/pqvcs-server-concealment/` - sans-I/O concealment and visibility logic.
- `crates/pqvcs-server-foundation/` - sans-I/O server foundation types and helpers.
- `crates/pqvcs-server-governance/` - sans-I/O governance and key-policy logic.
- `crates/pqvcs-server-hosted/` - sans-I/O hosted-service protocol and dispatch logic.
- `crates/pqvcs-server-identity/` - sans-I/O server identity and signer verification logic.
- `crates/pqvcs-server-ops/` - sans-I/O server operation processing and reconciliation logic.
- `crates/pqvcs-server-proofs/` - sans-I/O proof composition, checkpoints, and witness verification logic.
- `crates/pqvcs-server-error/` - shared server error types.
- `crates/pqvcs-server-qualification/` - server qualification contracts.
- `crates/pqvcs-wire/` - shared wire protocol encoding and framing primitives.
- `crates/pqvcs-wire-test-support/` - dev-only independent byte encoders for `pqvcs-wire` and `pqvcs-server-core` tests.
- `crates/pqvcs-server-sim/` - integration simulation and scenarios.
- `crates/pqvcs-nextest-adapter-common/` - shared nextest adapter execution and parsing helpers.
- `crates/pqvcs-hosted-net/` - mTLS 1.3 hosted transport layer.
- `crates/pqvcs-hosted-store/` - fenced PostgreSQL hosted store and custody adapters.
- `crates/pqvcs-hosted-service/` - hosted service dispatch, admission, and standalone daemon binaries.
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
