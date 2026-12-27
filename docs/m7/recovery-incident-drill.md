# M7-3.3 local recovery and incident drill

This drill rehearses deployment recovery and incident response inside the
synthetic/local-only M7 boundary. It uses the production lifecycle reducer,
sealed-backup/journal validation, quarantine restore fencing, and incident
control reducer. Its store, custody, key, schedule, approval, and notification
adapters are local test adapters.

**Boundary.** Passing these tests is necessary local qualification evidence,
but it is not production-adapter `RESTORE` or `INCIDENT` evidence. It does not
claim independent PostgreSQL/network service qualification, external tenant
data admission, real notification delivery, G2 approval, or production RTO.
The generated evidence JSON explicitly carries
`"realQualificationEvidence":false`.

## Deployment-loss rehearsal

`m7restore_deployment_loss_recovers_acknowledged_pending_revocation_cancellation_tombstones`
in `crates/pqvcs-hosted-service/tests/integration/lifecycle.rs` performs this sequence:

1. Acknowledge archive intake, export creation, and purge work in the durable
   lifecycle worker.
2. Revoke the exporter grant and verify that the revocation denies use.
3. Inject loss after the cancellation mutation commits but before its pending
   result is completed.
4. Seal a snapshot at journal sequence 1, commit the final post-purge state as
   journal sequence 2, replicate both to independent test custody, and lose the
   original worker.
5. Restore in quarantine, compare the three acknowledged pending subjects and
   one pending cancellation exactly, replay the journal suffix, and rebuild a
   fresh worker only from validated plaintext.
6. Re-enroll the fresh authorization fixture, reapply the exporter revocation,
   reconcile the pending cancellation without reissue, verify exact inert
   archive/purge results, and prove the tombstone prevents resurrection.
7. Advance the recovery writer fence, reject the pre-recovery fence, corrupt
   both copies of the backup ciphertext, and verify the second restore remains
   quarantined with `ERR_RECOVERY_MANIFEST` semantics while the first checked
   restore and journal head remain intact.

The drill writes non-secret measurements to
`target/m7-recovery-incident-drill.json`: last covered journal sequence,
actual journal gap, acknowledged/pending/reconciled counts, wall-clock restore
readiness elapsed milliseconds, total drill elapsed milliseconds, and the
3,600,000 ms design RTO budget. RPO is zero missing acknowledged effects in
this rehearsal because the validated journal head covers every acknowledged
pending row before declared loss; the actual recorded gap is zero.

## Incident rehearsal

`m7inc_m7_3_3_disclosure_operator_compromise_and_fork_rehearsal` in
`crates/pqvcs-server-hosted-ops/tests/unit/hosted_incident/part_1.rs` exercises the incident
reducer as one drill chain:

- disclosure alarm: SEV1 routing, scoped mutation/unsafe-read freeze,
  preserved-evidence access with mandatory audit, and a notification-decision
  draft that is simulated-only;
- operator compromise: missed acknowledgement classification, simulated-only
  escalation page, rejection of a revoked approval, distinct dual recovery
  approval, and approved freeze lift;
- fork/conflicting witnesses: refusal of destructive history rollback,
  forward-only recovery after successor commit with fenced legacy writers, and
  SEV1 promotion halt;
- closure: ordered containment, evidence, notification-decision, recovery,
  owner-review, corrective-action, and retest timestamps.

No real notification endpoint exists in these tests. `NotificationDelivery` is
always `SimulatedOnly` and recipients are synthetic families, not people or
addresses.

## Focused verification

```text
cargo nextest run --locked -p pqvcs-hosted-service --test lifecycle
cargo nextest run --locked -p pqvcs-server-ops -E 'test(m7inc)'
cargo nextest run --locked -p pqvcs-cli -E 'test(independent_verifier_accepts_copied_bundle_in_another_process_and_directory)'
```

The portable-proof replay lane is intentionally the existing independent
process/directory verifier test for the exact positive proof bundle archived
by the drill. It compares original stdout/exit and snapshots the isolated
directory before/after. This is reused REPLAY evidence, not a new production
service replay adapter.
