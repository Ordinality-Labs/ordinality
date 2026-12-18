# M5 document and code map

## Specification and fixtures

- `docs/m5/design.md` - PCC layers, bundle fields, verification order, ACW semantics, M4 boundaries.
- `docs/m5/requirements.md` - product and verifier requirements, demo acceptance, non-goals.
- `docs/m5/tasks.md` - task DAG, dependencies, implementation waves, verification commands.
- `docs/m5/demo-contract.md` - frozen six-step user-facing proof demo and refusal oracle.
- `docs/m5/demo_contract.py` - executable demo contract and schema checks.
- `docs/m5/verifier-contract.md` - offline verifier inputs, outputs, ordering, fixtures.
- `docs/m5/verifier_contract.py` - executable fixture verifier contract.
- `docs/m5/hosted-witness-operations.md` - paid-tier hosted witness operations, retention, export, tenant-isolation, and replay proposal.
- `docs/m5/schema-test-plan.md` - malformed, mutation, resource-bound, and refusal matrix.
- `docs/m5/test_*.py` - executable contract and fixture tests.

## Implementation landmarks

- `crates/pqvcs-kernel/src/record/agent_change_warrant.rs` - canonical warrant and signing format.
- `crates/pqvcs-kernel/src/record/delegation.rs` - delegation validation and coverage semantics.
- `crates/pqvcs-server-core/src/change_proof.rs` - PCC evidence model and composition.
- `crates/pqvcs-server-core/src/offline_bundle.rs` - kind-2 capsule durable lifecycle.
- `crates/pqvcs-server-core/src/proof_composition.rs` - M4 orthogonal proof statuses.
- `crates/pqvcs-server-core/src/lib.rs` re-exports `m5_handoff` from `pqvcs-server-qualification`.
- `crates/pqvcs-evidence-gate-adapter/src/m5_handoff.rs` - strict handoff packet adapter.
- `crates/pqvcs-cli/src/proof.rs` - CLI proof construction and verification flow.

## Focused checks

```sh
python3 -m unittest discover -s docs/m5
scripts/check.sh --docs-conformance
cargo run -q --locked -p pqvcs-build-firewall -- .
```

Windows docs conformance check: `pwsh scripts/check.ps1 -DocsConformance`.
