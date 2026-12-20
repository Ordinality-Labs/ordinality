# M8-4.2 independent service and custody boundary audit

**Audit result: complete, not approved.** This is an evidence-backed non-author audit of candidate `3872576c7e3d987f222432bfdd20c5d5cb5ebd5e` (`origin/m8/wave3-integrated`). It is not a qualification pass, not independent freeze approval, and not authorization for external admission. G1 remains **closed**, G3 remains **ineligible**, all evidence remains synthetic/local-only, and no external tenant data was used.

The machine-readable validator input is `docs/m8/audit-service.json`. Its validator result is evidence-format validation only, not audit approval. The complete service/custody delta inventory is `docs/m8/audit-service-input-manifest.json`: 71 paths selected by the service/custody-facing `78722bb..3872576c` diff rule, with no sampling substitution.

## Reviewer independence and parallel-work boundary

Reviewer identity: `devin-cli/swe-2-1-max` M8-4.2 session, a non-author machine reviewer. The reviewer did not author or commit the measured candidate. The Entire live-session collision check could not be completed because the local Entire CLI is not logged in; this is recorded as an evidence limitation, not hidden. The measured candidate is the pre-audit revision. The audit commit only records review evidence and must not be interpreted as the measured implementation revision.

A read-only process check observed the user-reported parallel process `PID 3015246` running `/usr/bin/devin ... --prompt-file /tmp/prompt-m8-w3-real.txt ...`; it is the externally running `M8-3.2..M8-3.6 --mode real` lane process on the same candidate. No unlanded, partial, or future output from that process is used or claimed here. PostgreSQL/background lane resources were not touched.

## Audit method

1. Read `docs/m8/tasks.md`, `docs/m8/requirements.md`, `docs/m8/design.md`, the M8 case registry/fragments, and the M7 inherited audit ledger requirements.
2. Enumerated the complete 71-path service/custody-facing delta and hashed every row into the input manifest.
3. Traced the actual production composition path, not merely module presence:
   `pqvcs-m8-production-service` → `PgHostedStore` → `ControlPlaneService<PgHostedStore>` → `ProductionDispatcher` → `EncryptedIntakeListener`.
4. Traced the real-lane harness path:
   `scripts/m7-qualify.py` case/profile validation → pinned `adapter-runner` → `pqvcs_m8_production_adapter.rs` request validation/process and network prerequisite checks → `execute_case`.
5. Compared inherited M7 findings and M8 acceptance requirements against implementation and landed evidence. Contract tests, in-memory tests and module tests were not treated as real PostgreSQL/service qualification.
6. Ran the required verification commands and recorded real exit statuses.

## Actual backend-path findings

### Production service composition

`crates/pqvcs-hosted-service/src/bin/pqvcs_m8_production_service.rs` constructs a real `PgHostedStore` and passes it to the legacy `ControlPlaneService` port at lines 456-466, builds the scoped admission provider at lines 520-573, constructs `ProductionDispatcher` at lines 575-582, configures leaf-pin checked TLS at lines 584-729, and binds the encrypted listener at lines 795-799. This is a real process boundary rather than an in-process harness.

However, the M8 fenced transaction coordinator is not used by that request path. `TransactionCoordinator` is implemented in `crates/pqvcs-hosted-store/src/transaction.rs` and `PgHostedStore` implements `FencedTransactionStore`, but repository-wide tracing found production uses only in module tests and `tests/m8_ingress.rs`; `ControlPlaneService` remains generic over the older `HostedStateStore` port and commits through that port. Likewise, `cover_journal_entry_before_ack`/`cover_snapshot_before_ack` are used in custody tests, not by the production service. The production binary constructs operations and recovery adapter instances but only keeps them alive in `_operational_boundaries` at lines 791-793; no ingress effect, operation mutation, recovery switch or acknowledgement path invokes them. This is the central composition gap.

### Admission and ingress

The ingress ordering is strong in the local contract: nonempty identity, canonical route allowlist, hard payload ceiling, enrolled scope resolution and admission before payload decoding, embedded-scope equality, optional nonce redemption, and admission recheck before effects. Foreign scope and external closure use the uniform `host-deny-scope` surface. Admission evaluation checks exact tenant/revision/terms digest/scope/build/time, signer separation and revocation, tenant consent, G2 continuation, and rollout authority before payload exposure.

Positive admission is deliberately only `isolated_fixture_control`; `external_closed` remains fail-closed. This is correct for the current boundary. The audit nevertheless rejects any production/external-readiness interpretation: the signed revision input model uses structural validity flags rather than an independently verified cryptographic signature chain, and delayed/background recheck helpers are not composed into a production worker path. External admission therefore remains closed, not approved.

### Transport

`crates/pqvcs-hosted-net/src/tls.rs` implements the production TLS endpoint with TLS 1.3-only rustls versions (`with_protocol_versions` at lines 428/443), mutual authentication, root/pin enrollment, revocation, rotation overlap, endpoint logging, nonce/body/frame/deadline defenses, and tests for wrong peer, expiry, revocation, downgrade, cleartext, redirect, replay, mutation, oversize and operator-role binding. The daemon tests exercise real loopback mTLS for backup, telemetry and witness services.

This does not prove the whole storage/custody backend path uses equivalent TLS 1.3 pinned sessions. PostgreSQL access in `crates/pqvcs-hosted-store/src/lib.rs` uses `native_tls` with `SslMode::Require` and an optional root certificate; it does not establish the same leaf-pin/TLS 1.3-only evidence boundary as the service transport. No landed independent session capture or real lane evidence exists on this candidate. The transport area is therefore failed as an end-to-end boundary even though the service TLS implementation itself is substantial.

### Store and transactions

The PostgreSQL store partitions rows by the canonical hosted-scope digest, uses transactions, row locks, generation/fence comparison, no-replace object publication, fresh-connection rereads, synchronous durability settings, quota rows and transaction-intent rows. `TransactionCoordinator` treats exact committed retries as inert, changed intents as conflicts, and missing independent coverage as `Indeterminate` rather than acknowledgement. These are strong local design properties.

The decisive qualification gap is that these properties are exercised through memory-backed contract tests, not a live PostgreSQL lane in the landed evidence. In addition, the production control-plane path does not call `TransactionCoordinator`; it still uses the older `HostedStateStore` commit port. The store area is failed for the measured production boundary.

### Custody

`crates/pqvcs-hosted-store/src/custody.rs` has a robust typed model: six pairwise-distinct operator/domain roles, exact canonical coverage statements, independent receipt verification, exact journal-head/sequence/floor/key binding, acknowledgement only through exact coverage, stale/gap/keyless/corrupt restore denial, and no plaintext/private-key material in coverage evidence. The backup daemon is a real local mTLS file-backed custody service with immutable digest-checked objects and contiguous journals.

But no production acknowledgement path requires `CustodyCoverageReceipt`; the only uses are in custody tests. There is no landed independent backup-custody process/database evidence for the measured candidate. Custody is failed as an integrated production boundary.

### Operations, privacy and redaction

The operations adapter and telemetry daemon use fixed-shape redacted observations, bounded files, audit-chain checkpoints, audit-loss write prevention, incident routing, write freezes, dual approval and simulated notification drafts. Tests cover missing samples, integrity alarms, unavailable telemetry, malformed shape, atomic checkpoints and incident containment. The production binary initializes these adapters, but the request path does not use them as enforcement/control evidence. The telemetry daemon is local loopback/file-backed and no real TELEMETRY-01 deployment evidence is landed.

The privacy/redaction implementation is positive at source level, but live end-to-end privacy evidence is absent. Privacy-redaction coverage is therefore blocked rather than passed.

### Recovery

Store recovery and service recovery implement sealed snapshots, contiguous journals, key versions, floor comparison, quarantined restore, pending-work reconciliation, RTO bounds, ordered checklist and dual distinct approvals, manual one-shot routing activation, stale-writer refusal and no automatic canary promotion. These are important local controls.

They are not invoked by the production request path, and no timed live restore with independent process/database/custody observations is landed. Recovery is failed as a production boundary.

### Native and real lanes

No final native Linux/Windows evidence is landed on this candidate; M8-4.3/M8-4.4 work is parallel or pending. Native coverage is blocked.

The real-lane blocker is explicit, not speculative. `crates/pqvcs-hosted-service/src/bin/pqvcs_m8_production_adapter.rs` validates immutable requests, executable pins, independent OS processes and actual endpoint connectivity, and its evidence builder refuses missing authoritative rereads/database sequences/custody sequences/state-before-after data. But `execute_case` at lines 1047-1063 always returns `ERR_M8_ADAPTER_UNSUPPORTED`: “no complete real production execution is registered”. Therefore the current candidate cannot produce PASS evidence for any of the 12 non-native real lanes, regardless of how strong the harness validation is. This does not mean the parallel process was disturbed or its future output fabricated; it means no unlanded evidence may be claimed and the current source cannot complete those lanes as-is.

## Finding dispositions

The JSON vocabulary has no deferred/open state. `rejected-with-evidence` below means this audit rejects the corresponding closure/qualification/approval claim on the measured candidate; it does not assert that future work cannot fix it.

| ID | Severity | Disposition | Evidence-backed conclusion |
|---|---:|---|---|
| M8-4.2-F-001 | critical | rejected-with-evidence | Real production case execution is absent: the adapter always fails closed with `ERR_M8_ADAPTER_UNSUPPORTED`; no real-lane PASS can be claimed. |
| M8-4.2-F-002 | critical | rejected-with-evidence | M8 transaction, custody, operations and recovery controls are not composed into the production request/effect path; they are module/test-bound controls. |
| M8-4.2-F-003 | major | rejected-with-evidence | Admission is correctly external-closed and carefully scoped, but production-grade cryptographic authenticity of signed terms/approvals and production worker recheck integration are not established. |
| M8-4.2-F-004 | major | rejected-with-evidence | Service TLS 1.3/mTLS is implemented, but end-to-end pinned TLS evidence across PostgreSQL/custody paths is not established. |
| M8-4.2-F-005 | major | rejected-with-evidence | The GUARDS chain fails on the measured candidate in the automation unittest suite; guard-clean status is not established. |
| M7A-F-01 | major | verified-closed | The narrow M7 implementation absence “no production TLS endpoint” is closed in source by the TLS 1.3 production listener and daemon wiring; this does not qualify live deployment. |
| M7A-F-02 | critical | rejected-with-evidence | Real production adapter closure is not established because case execution is unregistered. |
| M7A-F-03 | major | rejected-with-evidence | Ingress hardening exists, but production traffic proof and full worker/admission integration are absent. |
| M7A-F-04 | critical | rejected-with-evidence | Live PostgreSQL plus independent custody coverage before acknowledgement remains unproven and uncomposed. |
| M7A-F-05 | major | rejected-with-evidence | Windows/native qualification remains unlanded. |
| M7A-F-06 | major | rejected-with-evidence | Wire/evidence-index closure is outside this service audit and no landed M8-4.1 result is claimed here. |
| M7A-F-07 | critical | rejected-with-evidence | Any 1.0 wire-freeze approval claim is rejected; freeze approval remains not claimed. |
| FULL-LINUX-CHECK | major | rejected-with-evidence | Full Linux validation is not accepted from parallel or unlanded work. |

## Verification commands actually run

| Label | Command | Exit | Result |
|---|---|---:|---|
| AUDIT-SERVICE | `ORD_M8_AUDIT_SERVICE=docs/m8/audit-service.json python3 scripts/m8-check.py audit-service` | 0 | validator status `validated`; evidence digest `sha384:be6d8c32a4a7e1b5b1a409ea03ab4655d51ee2d4dabf5350bfebd3271ad31d2d7b29c1cd988da1e9bba75933224bab7f`; boundary explicitly says this is validation of submitted evidence only, not independent review or freeze approval |
| FIREWALL | `cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- . && cargo deny --locked --all-features check && cargo build --locked -p pqvcs-cli --no-default-features --target-dir target/m8-interim` | 0 | firewall PASS; `cargo deny` ended `advisories ok, bans ok, licenses ok, sources ok` with duplicate-version warnings; no-default CLI build finished |
| GUARDS | `python3 scripts/check-action-pins.py && python3 -m unittest discover -s scripts/automation && git log -1 --format="%H %ae"` | 1 | action pins passed; automation unittest ran 51 tests and failed with one error: `test_real_server_core_registry_parses` → `ValueError: not a disjoint module addition; resolve manually`; final `git log` step did not execute because of `&&` |
| FORMAT | `cargo fmt --all -- --check` | 0 | passed |
| DIFF | `git diff --check` | 0 | passed |

Raw redacted command logs and their digests are indexed by `docs/m8/audit-service-verification-summary.json`; full local logs are in the ignored local evidence directory `target/m8-4.2-audit/` and are not represented as committed source evidence.

## Required claims

- `externalAdmission`: **closed**
- `g3`: **ineligible**
- `simulatedRealResults`: **false**
- `contractResultsSubstituted`: **false**
- `freezeApproval`: **not-claimed**

No security/compliance gate was weakened. No production endpoint, external tenant data, PR, Jira action, deprecated remote, force push, or interference with `PID 3015246`/`ord-m8-w3-pg-*` is part of this audit.
