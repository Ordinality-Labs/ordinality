# Conventions and local checks

## Source boundaries

- New domain and authorization types belong in `crates/pqvcs-kernel/`.
- Signing and key storage belong in `crates/pqvcs-sign/` and `crates/pqvcs-keystore/`.
- CLI orchestration belongs in `crates/pqvcs-cli/`; keep filesystem and process work out of `pqvcs-server-core`.
- Server-core evaluation stays sans-I/O; put hosted/test JSON parsing in an adapter crate.
- Preserve module ownership and neighboring exports in `lib.rs`; use module-qualified imports for new APIs unless a root re-export is needed.
- `Cargo.toml` pins workspace dependencies exactly; update `Cargo.lock` and firewall qualification deliberately.

## Change rules

- Read the owning module and its adjacent tests before editing.
- Keep refusals fail-closed; do not turn missing evidence or estimates into affirmative results.
- Keep canonical ordering, bounds, and stable error codes covered by focused tests.
- For storage or publication changes, inspect retry, stale-writer, and no-replace behavior.
- For M4/M5 docs and fixture changes, preserve the published wire contracts and fixture meanings.
- Leave local scratch files (including `.agent-context-task*` and `.m5*`) out of commits.

## Commands

```sh
cargo fmt --all -- --check
cargo run -q --locked -p pqvcs-build-firewall -- .
python3 -m unittest discover -s docs/m4
python3 -m unittest discover -s docs/m5
scripts/check.sh --docs-conformance
scripts/check.sh
```

Windows full check: `pwsh scripts/check.ps1` (or `pwsh scripts/check.ps1 -DocsConformance` for M4/M5 docs conformance only).

Focused Rust loop: `bash scripts/check.sh --worker -p <package> -E '<nextest filter>'`.
