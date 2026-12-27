# M7-3.4 rollout qualification drill

Scope: readers-first rollout control, design-section-6 load accounting, synthetic canary abort, witness-roster rotation, rollback/forward-recovery selection, stale-writer fencing, and repeated portable exit on recovered synthetic state.

## Local executable drill

`crates/pqvcs-hosted-service/tests/integration/rollout_drill.rs` implements the local integration drill. It uses the real hosted reducers, the durable `LifecycleWorker` state/fence machine, the shared review queue reducer, frozen real proof bytes, and the frozen `rostertransition/v1` epoch-one vector. It does not use external tenant data and does not claim G1/G2/G3 approval.

The measured eligible workload is exactly the frozen design mix:

| family | eligible operations |
| --- | ---: |
| enrollment | 40 |
| policy-publish | 160 |
| witness | 200 |
| archive | 160 |
| review | 160 |
| export | 80 |
| download | 80 |
| lifecycle | 60 |
| audit | 60 |
| **total eligible** | **1,000** |

Thirty-six additional planned scope-denial negatives are measured as expected negatives and are excluded from the availability denominator. They are not part of the 1,000-operation eligible denominator.

The adapter is local and in-memory. Operations are measured at millisecond resolution. The local adapter separates service execution, canonical serialization, scoped-state hashing, and witness-pin hashing as its local/transport/storage/witness cost centers; no network, external witness service, production database, or external tenant IO is implied. The independently measured end-to-end value is never allowed below the sum of the quantized component measurements. This makes the output suitable for contract development and regression evidence only, not real qualification evidence.

Each successful run writes `target/m7-rollout-qualification.json` with `"realQualificationEvidence": false`. The file carries the exact denominator, exclusions, measured local workload duration alongside the frozen 30-minute target, p50/p95/p99 values, resource ceilings, alert transition times, rotation digest, recovery decisions, stale-writer fence result, and portable replay result produced by that run. The synchronous local adapter has no external asynchronous queue, witness service or backup service; those absent ages are explicitly marked at the one-millisecond measurement floor rather than treated as production measurements.

## Rollout and recovery invariants

1. Readers are upgraded first; negotiated capabilities, schema floors, verified backup evidence, side-effect-free shadow reads, a passing synthetic canary, control comparison, exit rehearsal, qualification-window hold, and target evidence are separate manual-gate inputs.
2. A failed synthetic canary halts promotion. No reducer performs automatic promotion.
3. Before successor commit, compatible binary rollback is permitted only while data and writer fences are retained. History rollback is always prohibited.
4. The roster transition must verify as an authorized chain. The drill uses `docs/m7/roster-transition-vectors/accept-epoch-1.bin`, checks roster epoch 1, continuity floor 11, and the frozen roster digest, then validates the exact witness roster pin against that verified epoch.
5. After successor commit, compatible rollback and history rollback are prohibited; only forward recovery with legacy writers fenced, retained data/fences, compatible reader/writer, and new authorized pins is permitted.
6. Forward recovery requires the complete ordered recovery checklist, dual approval, disabled client traffic, and an old-writer fence. The routing switch remains manual.
7. After a forward write, a stale pre-write generation/fence commit must be refused by the durable store fence. This is the local proof that a legacy writer cannot write after cutover.
8. Portable exit is repeated on the recovered post-canary state. The frozen export is downloaded again and `verify_export_portable` replays it offline from only the export bytes and embedded objects.

## Harness registration

`docs/m7/qualification-case-manifest.json` pins `M7Q-ROLLOUT-001` through `M7Q-ROLLOUT-004` in the existing `rollout` real suite. `scripts/m7-qualify.py` validates their exact case IDs, tenant/client coverage, assertion sets, measurement evidence requirement, witness-key revocation, and stale-writer fault pins. These registrations make the real lane fail closed until a production-shaped disposable profile and adapter runner exist; the local Rust drill is not represented as real qualification evidence.

Targeted local commands:

```sh
cargo nextest run -p pqvcs-hosted-service --test rollout_drill \
  m7rollout_design6_load_abort_rotation_forward_recovery_and_exit
python3 -m unittest docs/m7/test_m7_qualify.py
```
