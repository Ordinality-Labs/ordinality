# M7-1.6 operations health, audit and redacted telemetry contract

This document freezes the M7-1.6 operations-signal contract required by design
section 6. The implementation is the sans-I/O module
`crates/pqvcs-server-hosted-ops/src/hosted_operations.rs`; the machine-readable pin
is `docs/m7/operations-contract.json`; the independent oracle is
`scripts/m7_operations_contract.py`.

The contract is intentionally a reducer and type boundary, not a production
adapter. It performs no filesystem, network, database, asynchronous or
wall-clock I/O. The hosted-service rows that own adapters supply real clocks,
durable stores and exporters. This row defines what those adapters must prove.

## Operations sink boundary

`OperationsSink` is the optional observability boundary represented logically
as `TELEMETRY-01`. It accepts only:

- metrics whose labels are fixed operation, phase, result, deployment and
  severity enums;
- restricted traces whose only identifier is an opaque 16-byte correlation ID;
- synthetic-canary results keyed by fixed canary kind.

The sink is separate from mandatory audit. Telemetry loss raises the separate
`telemetry-unavailable` alarm, but must not alter proof, authorization or
mutation verdicts. Missing samples are unknown. An adapter must never manufacture
a healthy sample, proof refusal, proof success, or any other verdict to conceal
telemetry loss.

The fixed metric cardinality is 16 operations × 5 phases × 8 outcomes × 5
deployments × 4 severity classes = **12,800** label tuples. Duplicate tuples in
one batch are refused. Tenant names, paths, keys, tokens, payloads, user names,
hostnames, arbitrary exception strings and free-form labels have no
representation in the telemetry types.

## Audit chain and atomic mutation rule

Every audit event canonicalizes exactly these redacted fields:

1. scope digest;
2. scoped pseudonymous actor alias;
3. request digest;
4. fixed action;
5. subject digest;
6. revision;
7. fixed outcome;
8. event time; and
9. prior event digest.

The event digest is SHA-384 over the canonical payload, including the prior
event digest. Genesis uses 48 zero bytes as its prior digest. Witness repair is
an audited action. Replay recomputes canonical bytes and digests and refuses a
wrongly linked or inconsistent chain instead of repairing it silently.

`AuditCheckpoint` is independently transportable and covers only scope digest,
head digest, event count and checkpoint time. It is designed to be persisted or
transmitted independently of the primary audit store so a single store failure
cannot rewrite both the chain and its only checkpoint. `verify_audit_checkpoint`
compares an independently transported checkpoint with an independently replayed
chain head, event count and scope.

`commit_scoped_mutation` exposes the atomic boundary required by the design:
the adapter receives the scoped mutation and the exact prepared audit event in
one durable commit call. If mandatory audit durability is unavailable before
commit, the mutation is blocked and the chain does not advance. A lost response
is `host-indeterminate`; it is never manufactured into success or inert retry.
There is no mutate-first/audit-later fallback in the contract.

Audit access is bounded by scoped, pseudonymous, expiring permits with fixed
`read-events`, `read-checkpoint` and `export-audit` capabilities. One read page
or export batch is capped at 256 events. Retention is finite and is capped in
this qualification contract at 1,048,576 events per scope; overflow is refused
before allocation. These are qualification ceilings, not production retention
terms.

## Liveness and readiness

Liveness reports process progress only. A live process is not therefore ready,
and liveness must never be used as a proof, authorization or readiness signal.
Unknown clock or heartbeat state makes liveness `Unknown`.

Readiness is conservative. Unknown or unavailable state in any mandatory
prerequisite is `NotReady`:

- configuration and version pins;
- service identity and certificate digest pins;
- service clock/freshness;
- durable schema compatibility;
- core storage;
- mandatory audit durability;
- recovery snapshot/journal coverage; and
- witness readiness required for the operation being admitted.

A `NotReady` result requires isolating the affected scope from new work until the
prerequisite is reconciled.

Unavailable or unknown optional telemetry is `Degraded`; unavailable or unknown
backup custody is `Degraded`; exhausted bounded capacity is `Degraded`. `Ready`
requires every mandatory prerequisite to be healthy and no bounded capacity
dimension to be exhausted.

Only `NotReady` outcomes count as failed readiness probes for the two-failed-
probe alarm. Degradation is visible and alarming through its own signals, but it
is not silently relabeled as either healthy or a mandatory-dependency outage.

## Detection timing and clearing

The pinned detection window is 15 seconds.

- Two consecutive missing samples fire `missing-samples` at SEV2 within the
  next sample.
- Two consecutive failed readiness probes fire `readiness-failed` at SEV2 within
  the next sample.
- Unexpected failures above 1% (100 basis points) must persist for two
  consecutive minutes before `unexpected-failure-rate` fires at SEV2.
- Integrity violation, cross-scope access, fork evidence, purge-deadline miss
  and purge-safety-floor violation page immediately at SEV1.
- Telemetry loss raises a separate SEV3 alarm.
- Saturation at or above 80% of approved capacity raises a SEV3 warning.
- Starved or unknown fair progress for the other tenant raises a SEV2 fairness alarm and is never healthy.
- Empty windows are unknown, never healthy.
- Ordinary alarms clear only after two healthy windows.
- Integrity-class alarms move to owner-review-required after two healthy
  windows and clear only after owner review.

The reducer retains a bounded window history and rejects non-contiguous or
non-monotonic windows. A missing sample has a neutral shape: it cannot carry
stale readiness, health, saturation or integrity fields forward. It does not
manufacture missing samples.

## Measurement shape

Latency reports p50/p95/p99 separately for local, transport, storage
and witness phases, plus an independent end-to-end measurement. End-to-end is
never substituted for a phase measurement and must at least cover the sum of
recorded phases. Deliberate fault-window and expected negative operations are
reported separately and excluded from the availability denominator. The
availability summary evaluates the 99% completion-within-deadline target.

## Saturation, severity and containment

The saturation gauges are bounded and cover request age, retry age, queue
depth, oldest-job age, witness lag, export time remaining and backup lag.
`SaturationLimits` requires every dimension to have a finite non-zero approved
bound and `evaluate_saturation` reports every exceeded fixed dimension.
Capacity overflow is refused before allocation, and fair progress for the other
tenant must remain observable while saturated.

The severity contract is:

| Severity | Meaning | Containment | Escalation | Clearance |
| --- | --- | --- | --- | --- |
| SEV1 | integrity, cross-scope, fork or purge-safety event | stop scoped mutation and preserve evidence | page immediately; drill acknowledgement within 5 minutes | two healthy windows plus owner review |
| SEV2 | service correctness or availability page | degrade or stop affected workload without changing proof outcomes | page after the pinned detection threshold; drill acknowledgement within 15 minutes | two healthy windows |
| SEV3 | capacity or optional telemetry warning | shed or queue nonessential work inside approved capacity | operator warning | two healthy windows |

## Dashboards and canaries

`operations-contract.json` pins six dashboard families: service availability,
latency phases, saturation and lag, alarms and readiness, audit chain, and
synthetic canaries. Every family pins its input series and denominator; in
particular, the availability denominator excludes deliberate fault windows and
expected negative cases. These are fixed dashboard contracts for the
hosted-service adapter rather than free-form local visualizations.

The synthetic canary families are enrollment, policy-publish, witness, archive,
review, export, download and lifecycle. Canary identity is synthetic and opaque;
canaries never use production tenant content. A passing canary must complete
within its deadline and carry non-zero synthetic proof and audit-event digests.
Before evidence exists those digests are zero; a pass may never use zero digests.
Unknown canary outcomes are unknown, never healthy.

## Redaction

Redaction applies to normal, failure, crash, backup and alert paths. All sinks
are limited to fixed enums, digests, counts, durations, bounded ages and opaque
correlation identifiers. Raw content and exception text are prohibited. The
qualification harness secret scanner remains active over manifest, oracle and
result output.

## Verification and merge posture

Required focused commands for this row are:

```sh
cargo test --locked -p pqvcs-server-ops m7sig
bash scripts/check.sh --worker -p pqvcs-server-ops -E 'test(m7sig)'
python -m unittest docs/m7/test_m7_operations_contract.py
python scripts/m7-qualify.py signals --mode contract
cargo fmt --all -- --check
cargo clippy --locked -p pqvcs-server-ops --all-targets -- -D warnings
```

Wave 0 owned the shared qualification harness. This branch keeps M7-1.6 cases
in the independent `operations-contract.json` overlay and adds only a narrow
loader/overlay bridge in `scripts/m7-qualify.py` so the required `signals`
command is executable before Wave 0 integration. The integrator can later
flatten the same immutable `M7Q-SIG-*` cases into the canonical manifest and
retire the overlay without changing case IDs, assertions or oracle behavior.
