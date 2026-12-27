//! M8-2.6 retained-copy lifecycle and portable-exit regression tests.
//! All timestamps are logical fixture time; no test sleeps or reads a wall clock.

use pqvcs_hosted_service::LifecycleWorker;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_runtime::hosted_archive::ExportArtifact;
use pqvcs_server_hosted_runtime::hosted_exit::{verify_export_portable, TrustedServiceTime};
use pqvcs_server_hosted_runtime::hosted_scope::{HostOutcome, HostedCaller};
use pqvcs_wire::hosted_enrollment::HostedGrant;

use crate::support::exit_harness::{
    admitted_exit_terms, artifact_from, default_exit_client_grants, exit_fixture, retain_at,
    EXIT_CANCEL_EXPORT_LONG, EXIT_CANCEL_EXPORT_SHORT, EXIT_EXPORTER, EXIT_NOW,
};
use crate::support::test_store::{self, expected, input, produced, request, worker, CLIENT};

fn interval(lo_ms: u64, hi_ms: u64) -> TrustedServiceTime {
    TrustedServiceTime::Known(TimeIntervalMs::new(lo_ms, hi_ms).unwrap())
}

#[test]
fn m8_lifecycle_checked_intervals_gate_freeze_release_expiry_and_purge() {
    let fixture = exit_fixture(31, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;

    let export = artifact_from(
        worker
            .create_export_checked(
                fixture.client,
                &request("m8-freeze"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(1_009, 1_010),
                &fixture.scopes,
            )
            .unwrap(),
    );
    let decoded =
        pqvcs_server_hosted_runtime::hosted_archive::verify_export_inventory(&export).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets.len(), 1);
    assert_eq!(decoded.proof_sets[0].objects.len(), input.objects.len() + 1);

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-freeze"),
                interval(expiry, expiry),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));

    for (name, time) in [
        ("m8-purge-equality", interval(expiry, expiry)),
        ("m8-purge-straddling", interval(expiry, expiry + 1)),
    ] {
        let outcome = worker
            .run_purge_checked(&request(name), &fixture.scope, time)
            .unwrap();
        assert!(
            matches!(outcome, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty()),
            "purge before a complete post-expiry interval must not delete: {outcome:?}"
        );
        assert!(worker
            .store_mut()
            .archive
            .is_published(&fixture.scope, receipt.proof_id));
    }

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-freeze"),
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            TrustedServiceTime::Unknown,
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeUnavailable)
    ));
    assert!(matches!(
        worker
            .create_export_checked(
                fixture.client,
                &request("m8-late-freeze"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        worker.run_purge_checked(
            &request("m8-purge-unknown-time"),
            &fixture.scope,
            TrustedServiceTime::Unknown,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeUnavailable)
    ));
    assert!(worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let purged = worker
        .run_purge_checked(
            &request("m8-purge-after-expiry"),
            &fixture.scope,
            interval(expiry + 1, expiry + 2),
        )
        .unwrap();
    assert!(
        matches!(purged, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id]),
        "post-expiry purge did not purge exactly the expired proof: {purged:?}"
    );
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
    assert!(matches!(
        worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            interval(expiry + 1, expiry + 1),
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
    ));
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    assert!(matches!(
        restarted.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            interval(expiry + 1, expiry + 1),
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
    ));
}

#[test]
fn m8_lifecycle_cancellation_cutoff_and_grants_are_rechecked_on_every_delivery() {
    let mut fixture = exit_fixture(32, EXIT_CANCEL_EXPORT_SHORT, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_SHORT);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let export = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-cancel-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("m8-revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("m8-cancel-export"),
                1_020,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("m8-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 1_200);
    let second_exporter = HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER);
    assert!(matches!(
        worker
            .create_export(
                second_exporter,
                &request("m8-queued-after-cancel"),
                &fixture.scope,
                &[receipt.proof_id],
                1_101,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let at_cutoff = artifact_from(
        worker
            .download_export_checked(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                interval(cancel.export_cutoff_ms, cancel.export_cutoff_ms),
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(at_cutoff.bytes, export.bytes);
    assert!(matches!(
        worker
            .download_export_checked(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                interval(cancel.export_cutoff_ms, cancel.export_cutoff_ms + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
    assert!(matches!(
        worker
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                cancel.export_cutoff_ms + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
}

#[test]
fn m8_lifecycle_interrupted_purge_resumes_without_duplication_or_resurrection() {
    let fixture = exit_fixture(33, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;

    worker.store_mut().fail_delete_after_apply_once = true;
    assert!(worker
        .run_purge(&request("m8-interrupted-purge"), &fixture.scope, expiry + 1)
        .is_err());
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let retry = worker
        .run_purge(&request("m8-interrupted-purge"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(
        matches!(retry, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id]),
        "interrupted purge did not resume exactly once: {retry:?}"
    );
    let repeat = worker
        .run_purge(&request("m8-repeat-purge"), &fixture.scope, expiry + 2)
        .unwrap();
    assert!(
        matches!(repeat, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty()),
        "repeated purge duplicated effects: {repeat:?}"
    );

    let snapshot = worker
        .store_mut()
        .state
        .as_ref()
        .expect("committed lifecycle state")
        .bytes
        .clone();
    let service =
        pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_state_snapshot(
            &snapshot,
        )
        .unwrap();
    assert!(matches!(
        service.read_proof_set(
            fixture.client,
            &fixture.scope,
            receipt.proof_id,
            expiry + 2,
            &fixture.scopes,
            worker.store_mut(),
        ),
        HostOutcome::RetentionExpired
    ));
}

#[test]
fn m8_lifecycle_unsafe_and_colliding_names_are_rejected_before_worker_effects() {
    let fixture = exit_fixture(34, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let input = input(&fixture.scope);
    let valid_expected = expected(&input);
    let mut worker = worker();

    for bad_name in [
        "../proof.ocp",
        "/proof.ocp",
        "objects//proof.ocp",
        "objects/./proof.ocp",
        "objects/../proof.ocp",
        "objects/proof?.ocp",
        "objects/proof\0.ocp",
    ] {
        let mut bad = input.clone();
        bad.proof_name = bad_name.to_owned();
        assert!(worker
            .retain_proof_set(
                fixture.client,
                &request("m8-unsafe-proof-name"),
                &bad,
                EXIT_NOW,
                &fixture.scopes,
                &valid_expected,
            )
            .is_err());
    }

    assert!(!input.objects.is_empty());
    for bad_name in [
        "../dep.bin",
        "/dep.bin",
        "objects//dep.bin",
        "objects/./dep.bin",
        "objects/../dep.bin",
        "objects/dep?.bin",
    ] {
        let mut bad = input.clone();
        bad.objects[0].name = bad_name.to_owned();
        assert!(worker
            .retain_proof_set(
                fixture.client,
                &request("m8-unsafe-object-name"),
                &bad,
                EXIT_NOW,
                &fixture.scopes,
                &valid_expected,
            )
            .is_err());
    }

    let mut collision = input.clone();
    collision.objects[0].name = input.proof_name.to_ascii_uppercase();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("m8-case-colliding-name"),
            &collision,
            EXIT_NOW,
            &fixture.scopes,
            &valid_expected,
        )
        .is_err());

    let store = worker.store_mut();
    assert!(store.state.is_none());
    assert!(store.pending.is_empty());
    let counts = store.archive.counts();
    assert_eq!(counts.stage, 0);
    assert_eq!(counts.publish, 0);
}

#[test]
fn m8_lifecycle_rebuilt_false_inventory_is_detected_before_portable_release() {
    let fixture = exit_fixture(35, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let artifact = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-inventory-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );

    let decoded =
        pqvcs_server_hosted_runtime::hosted_archive::verify_export_inventory(&artifact).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    let replay = verify_export_portable(&artifact.bytes, &produced().trust_anchors).unwrap();
    assert_eq!(replay.proof_ids, vec![receipt.proof_id]);
    assert!(matches!(
        verify_export_portable(
            &artifact.bytes,
            &pqvcs_server_proofs_change::change_proof::ProofTrustAnchors::empty(),
        ),
        Err(pqvcs_server_hosted_runtime::hosted_exit::HostedExitError::PortableReplayRefused(_))
    ));

    let mut altered_package = artifact.bytes.clone();
    let last = altered_package.len() - 1;
    altered_package[last] ^= 1;
    assert!(
        pqvcs_server_hosted_runtime::hosted_archive::verify_export_inventory(&ExportArtifact {
            receipt: artifact.receipt.clone(),
            bytes: altered_package,
        })
        .is_err()
    );
    let mut false_receipt = artifact.clone();
    false_receipt.receipt.object_count += 1;
    assert!(
        pqvcs_server_hosted_runtime::hosted_archive::verify_export_inventory(&false_receipt)
            .is_err()
    );

    let snapshot = worker
        .store_mut()
        .state
        .as_ref()
        .expect("committed lifecycle state")
        .bytes
        .clone();
    assert!(
        pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_state_snapshot(
            &snapshot
        )
        .is_ok()
    );
    assert!(
        snapshot.starts_with(pqvcs_server_hosted_runtime::hosted_archive::STATE_SNAPSHOT_V2_TAG)
    );
    let proof_bytes = produced().proof_bytes.as_slice();
    assert!(
        snapshot
            .windows(proof_bytes.len())
            .position(|window| window == proof_bytes)
            .is_none(),
        "compact v2 lifecycle snapshot must not inline proof bytes"
    );
    let digest_offset = snapshot
        .windows(receipt.package_digest.len())
        .position(|window| window == receipt.package_digest)
        .expect("package digest in v2 lifecycle snapshot");
    let mut rebuilt = snapshot;
    rebuilt[digest_offset] ^= 1;
    assert!(
        pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_state_snapshot(
            &rebuilt
        )
        .is_err()
    );
}

#[test]
fn m8_lifecycle_expiry_before_cutoff_exact_and_plus_one_millisecond() {
    let fixture = exit_fixture(36, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-long-window-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("m8-long-window-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert!(expiry < cancel.export_cutoff_ms);

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-long-window-export"),
                interval(expiry, expiry),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-long-window-export"),
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
}

mod f2_transactional_lifecycle {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use pqvcs_hosted_service::{
        ControlPlaneOperationsAudit, LifecycleTransactionContext, ARCHIVE_STATE_SUBJECT,
    };
    use pqvcs_hosted_store::transaction::{
        CommitInput, FencedCommitReceipt, FencedResolution, FencedTransactionStore,
        ImmutableObject, ImmutableWriteReceipt, OperationIntent, TransactionCoverage,
    };
    use pqvcs_hosted_store::{
        HostedAuditReplay, HostedStateStore, JournalSnapshot, PendingResolution, StateCommit,
        StateSnapshot,
    };
    use pqvcs_server_error::StorageFailure;
    use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
    use pqvcs_server_hosted_ops::hosted_operations::{AuditAction, AuditChain, AuditEvent};
    use pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore;
    use pqvcs_server_proofs_change::change_proof::sha384;
    use pqvcs_server_sim::SimArchiveStore;
    use pqvcs_wire::hosted_enrollment::HostedScope;

    #[derive(Debug, Default)]
    struct SharedTxLifecycleState {
        archive: SimArchiveStore,
        fence_seq: u64,
        state: Option<StateSnapshot>,
        time_state: Option<StateSnapshot>,
        journal: BTreeMap<u64, Vec<u8>>,
        audit_rows: Vec<Vec<u8>>,
        pending: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, u64)>,
        committed: BTreeMap<(Vec<u8>, Vec<u8>), (OperationIntent, FencedCommitReceipt)>,
        fail_next_commit: bool,
        committed_state_lens: Vec<usize>,
        committed_journal_lens: Vec<usize>,
        load_journal_calls: usize,
        load_journal_from_calls: Vec<(u64, usize)>,
        time_load_calls: usize,
    }

    #[derive(Debug, Clone, Default)]
    struct SharedTxLifecycleStore {
        inner: Arc<Mutex<SharedTxLifecycleState>>,
    }

    impl SharedTxLifecycleStore {
        fn audit_rows(&self) -> Vec<Vec<u8>> {
            self.inner.lock().unwrap().audit_rows.clone()
        }

        fn state_revision(&self) -> u64 {
            self.inner
                .lock()
                .unwrap()
                .state
                .as_ref()
                .map_or(0, |s| s.revision)
        }

        fn inject_commit_failure(&self) {
            self.inner.lock().unwrap().fail_next_commit = true;
        }

        fn state_bytes(&self) -> Vec<u8> {
            self.inner
                .lock()
                .unwrap()
                .state
                .as_ref()
                .map(|s| s.bytes.clone())
                .unwrap_or_default()
        }

        fn journal_entries(&self) -> Vec<(u64, Vec<u8>)> {
            self.inner
                .lock()
                .unwrap()
                .journal
                .iter()
                .map(|(seq, payload)| (*seq, payload.clone()))
                .collect()
        }

        fn committed_state_lens(&self) -> Vec<usize> {
            self.inner.lock().unwrap().committed_state_lens.clone()
        }

        fn committed_journal_lens(&self) -> Vec<usize> {
            self.inner.lock().unwrap().committed_journal_lens.clone()
        }

        fn load_journal_calls(&self) -> usize {
            self.inner.lock().unwrap().load_journal_calls
        }

        fn load_journal_from_calls(&self) -> Vec<(u64, usize)> {
            self.inner.lock().unwrap().load_journal_from_calls.clone()
        }

        fn time_load_calls(&self) -> usize {
            self.inner.lock().unwrap().time_load_calls
        }

        fn bump_fence_externally(&self) {
            let mut guard = self.inner.lock().unwrap();
            guard.fence_seq += 1;
            let next_fence = guard.fence_seq;
            if let Some(state) = guard.state.as_mut() {
                state.fence = FenceToken::new(next_fence);
            }
        }

        fn bump_time_high_water_externally(&self, new_high_water_ms: u64) {
            let mut guard = self.inner.lock().unwrap();
            let (rev, fence) = guard
                .time_state
                .as_ref()
                .map_or((0, 0), |s| (s.revision, s.fence.get()));
            guard.time_state = Some(StateSnapshot {
                revision: rev + 1,
                fence: FenceToken::new(fence + 1),
                bytes: new_high_water_ms.to_be_bytes().to_vec(),
            });
        }

        fn set_raw_state(
            &self,
            revision: u64,
            fence: u64,
            bytes: Vec<u8>,
            audit_rows: Vec<Vec<u8>>,
        ) {
            let mut guard = self.inner.lock().unwrap();
            guard.state = Some(StateSnapshot {
                revision,
                fence: FenceToken::new(fence),
                bytes,
            });
            guard.audit_rows = audit_rows;
            guard.fence_seq = guard.fence_seq.max(fence);
        }

        fn archive_counts(&self) -> pqvcs_server_sim::SimArchiveCounts {
            self.inner.lock().unwrap().archive.counts()
        }

        fn is_published(&self, scope: &HostedScope, proof_id: [u8; 48]) -> bool {
            self.inner
                .lock()
                .unwrap()
                .archive
                .is_published(scope, proof_id)
        }

        fn is_export_published(&self, scope: &HostedScope, export_digest: [u8; 48]) -> bool {
            self.inner
                .lock()
                .unwrap()
                .archive
                .is_export_published(scope, export_digest)
        }

        fn published_bytes(&self, scope: &HostedScope, proof_id: [u8; 48]) -> Option<Vec<u8>> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .published_bytes(scope, proof_id)
                .map(<[u8]>::to_vec)
        }

        fn export_bytes(&self, scope: &HostedScope, export_digest: [u8; 48]) -> Option<Vec<u8>> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .export_bytes(scope, export_digest)
                .map(<[u8]>::to_vec)
        }

        fn corrupt_published_blob(&self, scope: &HostedScope, proof_id: [u8; 48]) {
            let mut guard = self.inner.lock().unwrap();
            let bytes = guard
                .archive
                .published_bytes_mut(scope, proof_id)
                .expect("published blob exists");
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
        }

        fn corrupt_export_blob(&self, scope: &HostedScope, export_digest: [u8; 48]) {
            let mut guard = self.inner.lock().unwrap();
            let bytes = guard
                .archive
                .export_bytes_mut(scope, export_digest)
                .expect("export blob exists");
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
        }
    }

    impl HostedArchiveStore for SharedTxLifecycleStore {
        fn stage_package(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .stage_package(scope, id, bytes)
        }
        fn sync_staged_package(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
        ) -> Result<(), StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .sync_staged_package(scope, id)
        }
        fn read_staged_package(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
        ) -> Result<Vec<u8>, StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .read_staged_package(scope, id)
        }
        fn publish_package_no_replace(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
            bytes: &[u8],
        ) -> Result<bool, StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .publish_package_no_replace(scope, id, bytes)
        }
        fn sync_package_parent(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
        ) -> Result<(), StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .sync_package_parent(scope, id)
        }
        fn read_published_package(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
        ) -> Result<Vec<u8>, StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .read_published_package(scope, id)
        }
        fn delete_package(
            &mut self,
            scope: &HostedScope,
            id: &[u8; 48],
        ) -> Result<(), StorageFailure> {
            self.inner.lock().unwrap().archive.delete_package(scope, id)
        }
        fn publish_export_no_replace(
            &mut self,
            scope: &HostedScope,
            export_digest: &[u8; 48],
            bytes: &[u8],
        ) -> Result<bool, StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .publish_export_no_replace(scope, export_digest, bytes)
        }
        fn read_export_package(
            &mut self,
            scope: &HostedScope,
            export_digest: &[u8; 48],
        ) -> Result<Vec<u8>, StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .read_export_package(scope, export_digest)
        }
        fn delete_export_package(
            &mut self,
            scope: &HostedScope,
            export_digest: &[u8; 48],
        ) -> Result<(), StorageFailure> {
            self.inner
                .lock()
                .unwrap()
                .archive
                .delete_export_package(scope, export_digest)
        }
    }

    impl HostedStateStore for SharedTxLifecycleStore {
        fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
            let mut guard = self.inner.lock().unwrap();
            if subject == pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT {
                guard.time_load_calls += 1;
                Ok(guard.time_state.clone())
            } else {
                Ok(guard.state.clone())
            }
        }

        fn commit(
            &mut self,
            subject: &[u8],
            expected_revision: u64,
            expected_fence: FenceToken,
            next_fence: FenceToken,
            state: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            let mut guard = self.inner.lock().unwrap();
            let slot = if subject == pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT {
                &mut guard.time_state
            } else {
                &mut guard.state
            };
            let (rev, fence) = slot
                .as_ref()
                .map_or((0, FenceToken::new(0)), |s| (s.revision, s.fence));
            if rev != expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: rev,
                });
            }
            if fence != expected_fence {
                return Err(StorageFailure::FenceMismatch {
                    expected: expected_fence.get(),
                    actual: fence.get(),
                });
            }
            let next_rev = rev + 1;
            *slot = Some(StateSnapshot {
                revision: next_rev,
                fence: next_fence,
                bytes: state.to_vec(),
            });
            Ok(StateCommit {
                revision: next_rev,
                fence: next_fence,
            })
        }

        fn load_journal(
            &mut self,
            subject: &[u8],
        ) -> Result<Option<JournalSnapshot>, StorageFailure> {
            self.load_journal_from(subject, 0)
        }

        fn load_journal_from(
            &mut self,
            subject: &[u8],
            min_sequence: u64,
        ) -> Result<Option<JournalSnapshot>, StorageFailure> {
            let (head, entries) = {
                let mut guard = self.inner.lock().unwrap();
                guard.load_journal_calls += 1;
                let entries: Vec<_> = guard
                    .journal
                    .range(min_sequence..)
                    .map(|(sequence, payload)| pqvcs_hosted_store::JournalEntry {
                        sequence: *sequence,
                        payload: payload.clone(),
                    })
                    .collect();
                guard
                    .load_journal_from_calls
                    .push((min_sequence, entries.len()));
                let head = if subject == pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT {
                    guard.time_state.clone()
                } else {
                    guard.state.clone()
                };
                (head, entries)
            };
            match head {
                None if entries.is_empty() => Ok(None),
                None => Err(StorageFailure::Corrupted),
                Some(head) => Ok(Some(JournalSnapshot { head, entries })),
            }
        }

        fn append_journal(
            &mut self,
            _subject: &[u8],
            _expected_revision: u64,
            _expected_fence: FenceToken,
            _next_fence: FenceToken,
            _head: &[u8],
            _event: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<StateCommit, StorageFailure> {
            Err(StorageFailure::PermissionDenied)
        }

        fn resolve(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
        ) -> Result<PendingResolution, StorageFailure> {
            Ok(PendingResolution::Absent)
        }

        fn reserve_pending(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
            _key_input: &[u8],
            _request_digest: [u8; 48],
        ) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn complete_pending(
            &mut self,
            _operation: &[u8],
            _request_id: &[u8],
            _request_digest: [u8; 48],
            _result: &[u8],
            _audit: &[u8],
            _outbox: &[Vec<u8>],
        ) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    impl HostedAuditReplay for SharedTxLifecycleStore {
        fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
            assert_eq!(subject, ARCHIVE_STATE_SUBJECT);
            Ok(self.inner.lock().unwrap().audit_rows.clone())
        }
    }

    impl FencedTransactionStore for SharedTxLifecycleStore {
        fn resolve_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
        ) -> Result<FencedResolution, StorageFailure> {
            let guard = self.inner.lock().unwrap();
            let key = (operation.to_vec(), request_id.to_vec());
            if let Some((intent, receipt)) = guard.committed.get(&key) {
                return Ok(FencedResolution::Committed {
                    intent: intent.clone(),
                    receipt: Box::new(receipt.clone()),
                });
            }
            if let Some((intent, fence)) = guard.pending.get(&key) {
                return Ok(FencedResolution::Pending {
                    intent: intent.clone(),
                    reservation_fence: *fence,
                });
            }
            Ok(FencedResolution::Absent)
        }

        fn reserve_operation(
            &mut self,
            intent: &OperationIntent,
            commit: &CommitInput,
        ) -> Result<(), StorageFailure> {
            let mut guard = self.inner.lock().unwrap();
            let (rev, fence) = guard
                .state
                .as_ref()
                .map_or((0, 0), |s| (s.revision, s.fence.get()));
            if rev != commit.expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: commit.expected_revision,
                    actual: rev,
                });
            }
            if fence != commit.expected_fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: commit.expected_fence.get(),
                    actual: fence,
                });
            }
            guard.fence_seq += 1;
            let res_fence = guard.fence_seq;
            let key = (intent.operation.clone(), intent.request_id.clone());
            guard.pending.insert(key, (intent.clone(), res_fence));
            Ok(())
        }

        fn abort_pending_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
            reservation_fence: u64,
        ) -> Result<(), StorageFailure> {
            let mut guard = self.inner.lock().unwrap();
            let key = (operation.to_vec(), request_id.to_vec());
            if let Some((_, fence)) = guard.pending.get(&key)
                && *fence == reservation_fence
            {
                guard.pending.remove(&key);
            }
            Ok(())
        }

        fn write_no_replace(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<ImmutableWriteReceipt, StorageFailure> {
            test_store::stub_write_no_replace(path, bytes)
        }

        fn delete_no_replace(
            &mut self,
            path: &StoragePath,
            generation: u64,
            fence: FenceToken,
        ) -> Result<(), StorageFailure> {
            test_store::stub_delete_no_replace(path, generation, fence)
        }

        fn commit_operation(
            &mut self,
            intent: &OperationIntent,
            _objects: &[ImmutableObject],
            commit: &CommitInput,
        ) -> Result<FencedCommitReceipt, StorageFailure> {
            if commit.state.len() > 16_777_216 || commit.result.len() > 16_777_216 {
                return Err(StorageFailure::BoundsExceeded);
            }
            let mut guard = self.inner.lock().unwrap();
            if guard.fail_next_commit {
                guard.fail_next_commit = false;
                let key = (intent.operation.clone(), intent.request_id.clone());
                guard.pending.remove(&key);
                return Err(StorageFailure::Timeout);
            }
            let (rev, fence) = guard
                .state
                .as_ref()
                .map_or((0, 0), |s| (s.revision, s.fence.get()));
            if rev != commit.expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: commit.expected_revision,
                    actual: rev,
                });
            }
            if fence != commit.expected_fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: commit.expected_fence.get(),
                    actual: fence,
                });
            }
            guard.fence_seq += 1;
            let next_rev = rev + 1;
            let next_fence = guard.fence_seq;
            guard.state = Some(StateSnapshot {
                revision: next_rev,
                fence: FenceToken::new(next_fence),
                bytes: commit.state.clone(),
            });
            for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
                guard.journal.insert((idx as u64) + 1, legacy_entry.clone());
            }
            if let Some(entry) = &commit.journal_entry {
                guard.journal.insert(next_rev, entry.clone());
                guard.committed_journal_lens.push(entry.len());
            }
            guard.committed_state_lens.push(commit.state.len());
            guard.audit_rows.push(commit.audit.clone());
            let receipt = FencedCommitReceipt {
                revision: next_rev,
                fence: FenceToken::new(next_fence),
                result: commit.result.clone(),
                state_digest: sha384(&commit.state),
                audit_digest: sha384(&commit.audit),
                outbox_digest: [0; 48],
                quota_digest: [0; 48],
                effect_digest: sha384(&commit.state),
            };
            let key = (intent.operation.clone(), intent.request_id.clone());
            guard.pending.remove(&key);
            guard
                .committed
                .insert(key, (intent.clone(), receipt.clone()));
            Ok(receipt)
        }
    }

    #[derive(Clone)]
    struct ToggleCoverage {
        allow: Arc<AtomicBool>,
        checks: Arc<AtomicUsize>,
    }

    impl ToggleCoverage {
        fn new(allow: bool) -> Self {
            Self {
                allow: Arc::new(AtomicBool::new(allow)),
                checks: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn set_allow(&self, allow: bool) {
            self.allow.store(allow, Ordering::SeqCst);
        }

        fn checks(&self) -> usize {
            self.checks.load(Ordering::SeqCst)
        }
    }

    impl TransactionCoverage for ToggleCoverage {
        fn covers_commit(&mut self, _commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            Ok(self.allow.load(Ordering::SeqCst))
        }
    }

    fn open_tx_worker(
        store: SharedTxLifecycleStore,
        coverage: ToggleCoverage,
        commit_time_ms: u64,
    ) -> LifecycleWorker<SharedTxLifecycleStore> {
        let mut worker = LifecycleWorker::new(store.clone());
        let audit = ControlPlaneOperationsAudit::new([7u8; 48], commit_time_ms).unwrap();
        worker
            .install_transaction_coordinator(store, coverage, audit)
            .expect("install lifecycle transaction coordinator");
        worker
    }

    fn set_ctx(
        worker: &mut LifecycleWorker<SharedTxLifecycleStore>,
        actor: &str,
        scope: &HostedScope,
        tag: &[u8],
    ) {
        worker.set_transaction_context(LifecycleTransactionContext {
            actor: actor.to_owned(),
            scope: scope.clone(),
            request_digest: sha384(tag),
        });
    }

    #[test]
    fn f2_lifecycle_ordinary_flow_commits_effect_and_audit_atomically_and_replays_after_restart() {
        let fixture = exit_fixture(50, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW);
        let input = input(&fixture.scope);
        let expected_inv = expected(&input);

        // 1. Ordinary archive commits state + canonical AuditEvent atomically (rev 1).
        set_ctx(&mut worker, "client-1", &fixture.scope, b"arch-1");
        let archived = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-arch-1"),
                &input,
                interval(EXIT_NOW, EXIT_NOW),
                &fixture.scopes,
                &expected_inv,
            )
            .unwrap();
        let HostOutcome::Accepted(receipt) = archived else {
            panic!("expected archive Accepted, got {archived:?}");
        };
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);
        assert_eq!(coverage.checks(), 1);

        // Exact retry returns InertRetry with custody check and zero duplicate rows.
        set_ctx(&mut worker, "client-1", &fixture.scope, b"arch-1");
        let retry = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-arch-1"),
                &input,
                interval(EXIT_NOW, EXIT_NOW),
                &fixture.scopes,
                &expected_inv,
            )
            .unwrap();
        assert!(matches!(retry, HostOutcome::InertRetry(_)));
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);
        assert_eq!(coverage.checks(), 2);

        // 2. Ordinary export commits state + canonical AuditEvent atomically (rev 2).
        set_ctx(&mut worker, "client-1", &fixture.scope, b"exp-1");
        let exported = worker
            .create_export_checked(
                fixture.client,
                &request("f2-exp-1"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(EXIT_NOW + 10, EXIT_NOW + 10),
                &fixture.scopes,
            )
            .unwrap();
        assert!(matches!(exported, HostOutcome::Accepted(_)));
        assert_eq!(store.state_revision(), 2);
        assert_eq!(store.audit_rows().len(), 2);
        assert_eq!(coverage.checks(), 3);

        // Download is read-only: no state or audit append.
        let downloaded = worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("f2-exp-1"),
                interval(EXIT_NOW + 20, EXIT_NOW + 20),
                &fixture.scopes,
            )
            .unwrap();
        assert!(matches!(downloaded, HostOutcome::InertRetry(_)));
        assert_eq!(store.state_revision(), 2);
        assert_eq!(store.audit_rows().len(), 2);

        // 3. Restart worker: replays durable ARCHIVE_STATE_SUBJECT audit chain.
        drop(worker);
        let mut restarted = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW + 100);

        // 4. Ordinary cancel after restart chains onto rev 2 -> rev 3.
        set_ctx(&mut restarted, "admin-1", &fixture.scope, b"cancel-1");
        let cancelled = restarted
            .cancel_exports_checked(
                fixture.admin,
                &request("f2-cancel-1"),
                &fixture.scope,
                interval(EXIT_NOW + 100, EXIT_NOW + 100),
                &fixture.scopes,
            )
            .unwrap();
        assert!(matches!(cancelled, HostOutcome::Accepted(_)));
        assert_eq!(store.state_revision(), 3);
        assert_eq!(store.audit_rows().len(), 3);

        // 5. Ordinary purge after expiry chains onto rev 3 -> rev 4.
        let purge_time = receipt.expires_at_ms + 3_600_001;
        set_ctx(&mut restarted, "operator-1", &fixture.scope, b"purge-1");
        let purged = restarted
            .run_purge_checked(
                &request("f2-purge-1"),
                &fixture.scope,
                interval(purge_time, purge_time),
            )
            .unwrap();
        assert!(matches!(purged, HostOutcome::Accepted(_)));
        assert_eq!(store.state_revision(), 4);
        assert_eq!(store.audit_rows().len(), 4);
        assert_eq!(coverage.checks(), 5);

        // Verify unbroken AuditChain::replay over all durable ARCHIVE_STATE_SUBJECT rows.
        let events: Vec<AuditEvent> = store
            .audit_rows()
            .iter()
            .map(|row| AuditEvent::decode(row).expect("decode canonical audit event"))
            .collect();
        let chain = AuditChain::replay(&events).expect("unbroken lifecycle audit chain");
        assert_eq!(chain.event_count(), 4);
        let actions: Vec<AuditAction> = events.iter().map(|e| e.fact().action).collect();
        assert_eq!(
            actions,
            vec![
                AuditAction::Archive,
                AuditAction::Export,
                AuditAction::Lifecycle,
                AuditAction::Purge,
            ]
        );
        let expected_subject = sha384(ARCHIVE_STATE_SUBJECT);
        for (idx, event) in events.iter().enumerate() {
            assert_eq!(event.fact().subject_digest, expected_subject);
            assert_eq!(event.fact().revision, (idx as u64) + 1);
        }
    }

    #[test]
    fn f2_lifecycle_denials_leave_zero_accepted_effects_audit_or_custody() {
        let fixture = exit_fixture(51, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW);
        let valid_input = input(&fixture.scope);
        let valid_expected = expected(&valid_input);

        let outsider = HostedCaller {
            team_id: Some(fixture.scope.team_id),
            principal_id: [0xee; 16],
        };

        // 1. Unauthorized archive -> DenyScope, zero effects/audit/custody.
        set_ctx(&mut worker, "outsider", &fixture.scope, b"deny-arch");
        let deny_arch = worker
            .retain_proof_set_checked(
                outsider,
                &request("f2-deny-arch"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(deny_arch, HostOutcome::DenyScope));
        assert_eq!(store.state_revision(), 0);
        assert!(store.audit_rows().is_empty());
        assert_eq!(coverage.checks(), 0);

        // 2. Unauthorized export -> DenyScope, zero effects/audit/custody.
        set_ctx(&mut worker, "outsider", &fixture.scope, b"deny-exp");
        let deny_exp = worker
            .create_export_checked(
                outsider,
                &request("f2-deny-exp"),
                &fixture.scope,
                &[[1u8; 48]],
                interval(1_000, 1_000),
                &fixture.scopes,
            )
            .unwrap();
        assert!(matches!(deny_exp, HostOutcome::DenyScope));
        assert_eq!(store.state_revision(), 0);
        assert!(store.audit_rows().is_empty());
        assert_eq!(coverage.checks(), 0);

        // 3. Unauthorized cancel -> DenyScope, zero effects/audit/custody.
        set_ctx(&mut worker, "outsider", &fixture.scope, b"deny-cancel");
        let deny_cancel = worker
            .cancel_exports_checked(
                outsider,
                &request("f2-deny-cancel"),
                &fixture.scope,
                interval(1_000, 1_000),
                &fixture.scopes,
            )
            .unwrap();
        assert!(matches!(deny_cancel, HostOutcome::DenyScope));
        assert_eq!(store.state_revision(), 0);
        assert!(store.audit_rows().is_empty());
        assert_eq!(coverage.checks(), 0);

        // 4. Malformed inventory mismatch -> Err, zero effects/audit/custody.
        let mut bad_expected = valid_expected.clone();
        bad_expected.aggregate_bytes = bad_expected.aggregate_bytes.saturating_add(1);
        set_ctx(&mut worker, "client-1", &fixture.scope, b"bad-inv");
        assert!(worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-bad-inv"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &bad_expected,
            )
            .is_err());
        assert_eq!(store.state_revision(), 0);
        assert!(store.audit_rows().is_empty());
        assert_eq!(coverage.checks(), 0);

        // 5. Accept one valid archive, then reuse its request_id with a
        // different request digest -> Conflict with zero additional rows.
        set_ctx(&mut worker, "client-1", &fixture.scope, b"valid-1");
        let ok = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-conflict-id"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(ok, HostOutcome::Accepted(_)));
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);
        assert_eq!(coverage.checks(), 1);

        set_ctx(
            &mut worker,
            "client-1",
            &fixture.scope,
            b"different-payload",
        );
        let conflict = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-conflict-id"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(conflict, HostOutcome::Conflict));
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);
        assert_eq!(coverage.checks(), 1);
    }

    #[test]
    fn f2_lifecycle_commit_failure_persists_no_state_audit_or_custody() {
        let fixture = exit_fixture(52, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW);
        let valid_input = input(&fixture.scope);
        let valid_expected = expected(&valid_input);

        store.inject_commit_failure();
        set_ctx(&mut worker, "client-1", &fixture.scope, b"fail-commit");
        let failed = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-fail-commit"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(failed, HostOutcome::Indeterminate));
        assert_eq!(store.state_revision(), 0);
        assert!(store.audit_rows().is_empty());
        assert_eq!(coverage.checks(), 0);

        // Subsequent archive succeeds cleanly at rev 1.
        set_ctx(&mut worker, "client-1", &fixture.scope, b"after-fail");
        let ok = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-after-fail"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(ok, HostOutcome::Accepted(_)));
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);
        assert_eq!(coverage.checks(), 1);
    }

    #[test]
    fn f2_lifecycle_mandatory_custody_gates_acknowledgement_and_reconciles_on_retry() {
        let fixture = exit_fixture(53, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(false);
        let mut worker = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW);
        let valid_input = input(&fixture.scope);
        let valid_expected = expected(&valid_input);

        // Custody fails -> must withhold Accepted and return Indeterminate.
        set_ctx(&mut worker, "client-1", &fixture.scope, b"custody-gate");
        let first = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-custody-gate"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(first, HostOutcome::Indeterminate));
        assert_eq!(coverage.checks(), 1);
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);

        // Once custody recovers, exact retry reconciles cleanly as InertRetry
        // with zero duplicate state or audit rows.
        coverage.set_allow(true);
        set_ctx(&mut worker, "client-1", &fixture.scope, b"custody-gate");
        let retry = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("f2-custody-gate"),
                &valid_input,
                interval(1_000, 1_000),
                &fixture.scopes,
                &valid_expected,
            )
            .unwrap();
        assert!(matches!(retry, HostOutcome::InertRetry(_)));
        assert_eq!(coverage.checks(), 2);
        assert_eq!(store.state_revision(), 1);
        assert_eq!(store.audit_rows().len(), 1);
        let events: Vec<AuditEvent> = store
            .audit_rows()
            .iter()
            .map(|row| AuditEvent::decode(row).unwrap())
            .collect();
        let chain = AuditChain::replay(&events).expect("valid audit chain after custody retry");
        assert_eq!(chain.event_count(), 1);
    }

    fn padded_input(
        scope: &HostedScope,
        padding_bytes: usize,
        label: &str,
    ) -> pqvcs_server_hosted_runtime::hosted_archive::ProofSetInput {
        let mut proof_input = input(scope);
        let mut payload = vec![0x5a_u8; padding_bytes];
        for (idx, b) in label.as_bytes().iter().enumerate() {
            if idx < payload.len() {
                payload[idx] = *b;
            }
        }
        let object_id = sha384(&payload);
        proof_input.objects.push(
            pqvcs_server_hosted_runtime::hosted_archive::ArchiveObjectInput {
                name: format!("objects/{label}.bin"),
                kind: pqvcs_server_hosted_runtime::hosted_archive::ArchiveObjectKind::Policy,
                class: pqvcs_wire::hosted_enrollment::EvidenceClass::DependencyObjects,
                object_id,
                bytes: payload,
                in_declared_closure: false,
            },
        );
        proof_input
            .objects
            .sort_by(|left, right| left.name.cmp(&right.name));
        proof_input
    }

    /// Rewrites a v2 state snapshot into an authentic legacy v1 snapshot with
    /// inline proof and export package bytes while preserving the exact v1/v2
    /// shared tail (intakes, cancellations, deletion markers, revisions, audit).
    fn rewrite_v2_snapshot_as_legacy_v1(
        v2_bytes: &[u8],
        store: &SharedTxLifecycleStore,
    ) -> Vec<u8> {
        use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
        let mut reader = Reader::new(v2_bytes);
        reader
            .tag(pqvcs_server_hosted_runtime::hosted_archive::STATE_SNAPSHOT_V2_TAG)
            .expect("v2 tag");

        let mut out = Vec::new();
        out.extend_from_slice(b"pqvcs/hosted-archive-state/v1\0");

        let entry_count = usize::try_from(reader.n().expect("entry count")).unwrap();
        put_n(&mut out, entry_count).unwrap();
        for _ in 0..entry_count {
            let scope = HostedScope::decode(&mut reader).expect("scope");
            let proof_id = reader.k().expect("proof_id");
            let state = reader.u64().expect("state");
            let input_digest = reader.k().expect("input_digest");
            let _package_digest = reader.k().expect("package_digest");
            let _package_len = reader.u64().expect("package_len");
            let _intake_time_ms = reader.u64().expect("intake_time_ms");
            let _expires_at_ms = reader.u64().expect("expires_at_ms");
            let receipt_proof_id = reader.k().expect("r_proof_id");
            let receipt_proof_digest = reader.k().expect("r_proof_digest");
            let receipt_inv_rev = reader.u64().expect("r_inv_rev");
            let receipt_pkg_digest = reader.k().expect("r_pkg_digest");
            let receipt_expires_at = reader.u64().expect("r_expires_at");

            let package = store
                .published_bytes(&scope, proof_id)
                .expect("published proof bytes for v1 snapshot");

            scope.encode(&mut out).unwrap();
            put_b(&mut out, &proof_id).unwrap();
            put_u64(&mut out, state);
            put_b(&mut out, &input_digest).unwrap();
            put_b(&mut out, &package).unwrap();
            put_b(&mut out, &receipt_proof_id).unwrap();
            put_b(&mut out, &receipt_proof_digest).unwrap();
            put_u64(&mut out, receipt_inv_rev);
            put_b(&mut out, &receipt_pkg_digest).unwrap();
            put_u64(&mut out, receipt_expires_at);
        }

        let export_count = usize::try_from(reader.n().expect("export count")).unwrap();
        put_n(&mut out, export_count).unwrap();
        for _ in 0..export_count {
            let scope = HostedScope::decode(&mut reader).expect("export scope");
            let request_id = reader.b().expect("request_id").bytes.to_vec();
            let input_digest = reader.k().expect("export input_digest");
            let export_revision = reader.u64().expect("export_revision");
            let proof_count = usize::try_from(reader.n().expect("proof_count")).unwrap();
            let mut proof_ids = Vec::with_capacity(proof_count);
            for _ in 0..proof_count {
                proof_ids.push(reader.k().expect("export proof_id"));
            }
            let aggregate_bytes = reader.u64().expect("aggregate_bytes");
            let object_count = reader.u64().expect("object_count");
            let export_digest = reader.k().expect("export_digest");

            let package = store
                .export_bytes(&scope, export_digest)
                .expect("published export bytes for v1 snapshot");

            scope.encode(&mut out).unwrap();
            put_b(&mut out, &request_id).unwrap();
            put_b(&mut out, &input_digest).unwrap();
            put_u64(&mut out, export_revision);
            put_n(&mut out, proof_ids.len()).unwrap();
            for pid in &proof_ids {
                put_b(&mut out, pid).unwrap();
            }
            put_u64(&mut out, aggregate_bytes);
            put_u64(&mut out, object_count);
            put_b(&mut out, &export_digest).unwrap();
            put_b(&mut out, &package).unwrap();
        }

        // Append the exact shared tail bytes (intakes, cancellations, deletion markers, revisions, audit).
        out.extend_from_slice(&v2_bytes[reader.pos()..]);
        out
    }

    #[test]
    fn v2_offload_legacy_v1_snapshot_reads_migrates_and_rewrites_v2() {
        let keep = exit_fixture(60, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let expire = exit_fixture(61, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let added = exit_fixture(62, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let seed_store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut seed_worker = open_tx_worker(seed_store.clone(), coverage.clone(), EXIT_NOW);

        // 1. Archive a proof in `expire`, then archive a proof in `keep` later so
        //    we can purge `expire` while `keep` stays unexpired.
        let expire_input = input(&expire.scope);
        let expire_expected = expected(&expire_input);
        set_ctx(
            &mut seed_worker,
            "client-expire",
            &expire.scope,
            b"v1-exp-arch",
        );
        let HostOutcome::Accepted(expire_receipt) = seed_worker
            .retain_proof_set_checked(
                expire.client,
                &request("v1-exp-arch"),
                &expire_input,
                interval(EXIT_NOW, EXIT_NOW),
                &expire.scopes,
                &expire_expected,
            )
            .unwrap()
        else {
            panic!("expected expire archive Accepted");
        };

        let keep_time = expire_receipt.expires_at_ms + 100;
        let keep_input = padded_input(&keep.scope, 32 * 1024, "v1-keep");
        let keep_expected = expected(&keep_input);
        set_ctx(
            &mut seed_worker,
            "client-keep",
            &keep.scope,
            b"v1-keep-arch",
        );
        let HostOutcome::Accepted(keep_receipt) = seed_worker
            .retain_proof_set_checked(
                keep.client,
                &request("v1-keep-arch"),
                &keep_input,
                interval(keep_time, keep_time),
                &keep.scopes,
                &keep_expected,
            )
            .unwrap()
        else {
            panic!("expected keep archive Accepted");
        };

        // Create an export on `keep`.
        set_ctx(&mut seed_worker, "client-keep", &keep.scope, b"v1-keep-exp");
        let export_orig = artifact_from(
            seed_worker
                .create_export_checked(
                    keep.client,
                    &request("v1-keep-exp"),
                    &keep.scope,
                    &[keep_receipt.proof_id],
                    interval(keep_time + 10, keep_time + 10),
                    &keep.scopes,
                )
                .unwrap(),
        );

        // Cancel `keep` exports (export remains downloadable until cutoff).
        set_ctx(
            &mut seed_worker,
            "admin-keep",
            &keep.scope,
            b"v1-keep-cancel",
        );
        assert!(matches!(
            seed_worker
                .cancel_exports_checked(
                    keep.admin,
                    &request("v1-keep-cancel"),
                    &keep.scope,
                    interval(keep_time + 20, keep_time + 20),
                    &keep.scopes,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));

        // Purge `expire` to record a deletion marker.
        set_ctx(&mut seed_worker, "op", &expire.scope, b"v1-exp-purge");
        let HostOutcome::Accepted(purge_report) = seed_worker
            .run_purge_checked(
                &request("v1-exp-purge"),
                &expire.scope,
                interval(keep_time + 30, keep_time + 30),
            )
            .unwrap()
        else {
            panic!("expected expire purge Accepted");
        };
        assert_eq!(purge_report.purged_proof_ids, vec![expire_receipt.proof_id]);

        // Materialize a compacted checkpoint from the seeded store so we can
        // convert its v2 snapshot payload into an authentic legacy v1 snapshot.
        let mut replay_service =
            pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::new();
        for (_, payload) in seed_store.journal_entries() {
            if payload
                .starts_with(pqvcs_server_hosted_runtime::hosted_archive::LIFECYCLE_CHECKPOINT_TAG)
            {
                replay_service =
                    pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_checkpoint(
                        &payload,
                    )
                    .unwrap();
            } else {
                for delta in
                    pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_deltas(
                        &payload,
                    )
                    .unwrap()
                {
                    replay_service.apply_delta(&delta).unwrap();
                }
            }
        }
        let seed_v2_bytes = replay_service.encode_state_snapshot().unwrap();
        let v1_bytes = rewrite_v2_snapshot_as_legacy_v1(&seed_v2_bytes, &seed_store);
        assert!(v1_bytes.starts_with(b"pqvcs/hosted-archive-state/v1\0"));

        // Seed a fresh store with ONLY the legacy v1 snapshot and the published
        // proof blob (NO export blob in archive store, matching legacy v1).
        let upgraded_store = SharedTxLifecycleStore::default();
        let seed_rev = seed_store.state_revision();
        upgraded_store.set_raw_state(
            seed_rev,
            seed_rev,
            v1_bytes.clone(),
            seed_store.audit_rows(),
        );
        {
            let proof_blob = seed_store
                .published_bytes(&keep.scope, keep_receipt.proof_id)
                .unwrap();
            let mut s = upgraded_store.clone();
            s.publish_package_no_replace(&keep.scope, &keep_receipt.proof_id, &proof_blob)
                .unwrap();
        }
        assert!(!upgraded_store.is_export_published(&keep.scope, export_orig.receipt.export_digest));

        let mut upgraded = open_tx_worker(upgraded_store.clone(), coverage.clone(), keep_time + 40);

        // Pre-upgrade export must be downloadable and migrated to archive store.
        let downloaded = artifact_from(
            upgraded
                .download_export_checked(
                    keep.client,
                    &keep.scope,
                    &request("v1-keep-exp"),
                    interval(keep_time + 40, keep_time + 40),
                    &keep.scopes,
                )
                .unwrap(),
        );
        assert_eq!(downloaded.receipt, export_orig.receipt);
        assert_eq!(downloaded.bytes, export_orig.bytes);
        assert!(upgraded_store.is_export_published(&keep.scope, export_orig.receipt.export_digest));

        // Next mutation commits a compact v2 snapshot while preserving all state.
        let added_input = input(&added.scope);
        let added_expected = expected(&added_input);
        set_ctx(&mut upgraded, "client-added", &added.scope, b"v2-after-v1");
        assert!(matches!(
            upgraded
                .retain_proof_set_checked(
                    added.client,
                    &request("v2-after-v1"),
                    &added_input,
                    interval(keep_time + 50, keep_time + 50),
                    &added.scopes,
                    &added_expected,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));

        let head_after = upgraded_store.state_bytes();
        assert!(head_after.starts_with(pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_TAG));
        assert_eq!(
            head_after.len(),
            pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_BYTES
        );
        let journal_after = upgraded_store.journal_entries();
        assert_eq!(journal_after.len(), 1);
        assert!(journal_after[0]
            .1
            .starts_with(pqvcs_server_hosted_runtime::hosted_archive::LIFECYCLE_CHECKPOINT_TAG));
        assert!(
            journal_after[0].1.len() < v1_bytes.len(),
            "compacted v2 checkpoint ({} B) should be smaller than legacy v1 ({} B)",
            journal_after[0].1.len(),
            v1_bytes.len()
        );

        // Verify cancellation, export, and deletion marker are all preserved.
        set_ctx(
            &mut upgraded,
            "client-keep",
            &keep.scope,
            b"v2-post-cancel-exp",
        );
        assert!(matches!(
            upgraded
                .create_export_checked(
                    keep.client,
                    &request("v2-post-cancel-exp"),
                    &keep.scope,
                    &[keep_receipt.proof_id],
                    interval(keep_time + 60, keep_time + 60),
                    &keep.scopes,
                )
                .unwrap(),
            HostOutcome::DenyScope
        ));
        let decoded_service =
            pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_checkpoint(
                &journal_after[0].1,
            )
            .unwrap();
        assert!(decoded_service
            .deletion_marker_times(&expire.scope, expire_receipt.proof_id)
            .is_some());
    }

    #[test]
    fn v2_offload_capacity_exceeds_16mib_archive_and_keeps_snapshot_compact() {
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);
        let five_mib = 5 * 1024 * 1024;

        let mut first_fixture = None;
        let mut first_proof_id = None;
        for idx in 0..4_u8 {
            let fixture = exit_fixture(
                70 + idx,
                EXIT_CANCEL_EXPORT_LONG,
                default_exit_client_grants(),
            );
            let proof_input = padded_input(&fixture.scope, five_mib, &format!("cap-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "client-cap",
                &fixture.scope,
                format!("cap-arch-{idx}").as_bytes(),
            );
            let HostOutcome::Accepted(receipt) = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request(&format!("cap-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + u64::from(idx), EXIT_NOW + u64::from(idx)),
                    &fixture.scopes,
                    &exp,
                )
                .unwrap()
            else {
                panic!("expected 5 MiB archive #{idx} to succeed under 16 MiB MAX_RECORD_BYTES");
            };
            if idx == 0 {
                first_fixture = Some(fixture);
                first_proof_id = Some(receipt.proof_id);
            }
        }

        // 20 MiB of archived proofs committed, yet state head stays fixed-size (101 B).
        let snapshot = store.state_bytes();
        assert!(snapshot.starts_with(pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_TAG));
        assert_eq!(
            snapshot.len(),
            pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_BYTES,
            "state journal head must stay fixed-size for 20 MiB archived proofs"
        );

        // Create and idempotently retry a 5 MiB export; CommitInput.result stays compact.
        let fixture = first_fixture.unwrap();
        let proof_id = first_proof_id.unwrap();
        set_ctx(&mut worker, "client-cap", &fixture.scope, b"cap-export-0");
        let exported = artifact_from(
            worker
                .create_export_checked(
                    fixture.client,
                    &request("cap-export-0"),
                    &fixture.scope,
                    &[proof_id],
                    interval(EXIT_NOW + 10, EXIT_NOW + 10),
                    &fixture.scopes,
                )
                .unwrap(),
        );
        assert!(exported.bytes.len() > five_mib);

        set_ctx(&mut worker, "client-cap", &fixture.scope, b"cap-export-0");
        let retried = worker
            .create_export_checked(
                fixture.client,
                &request("cap-export-0"),
                &fixture.scope,
                &[proof_id],
                interval(EXIT_NOW + 10, EXIT_NOW + 10),
                &fixture.scopes,
            )
            .unwrap();
        let HostOutcome::InertRetry(retry_artifact) = retried else {
            panic!("expected InertRetry on export retry, got {retried:?}");
        };
        assert_eq!(retry_artifact.receipt, exported.receipt);
        assert_eq!(retry_artifact.bytes.len(), exported.bytes.len());
    }

    #[test]
    fn v2_offload_tampered_proof_and_export_blobs_fail_closed() {
        let fixture_proof = exit_fixture(80, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let fixture_export =
            exit_fixture(81, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);

        // 1. Tamper with published proof blob -> create_export fails closed with Incomplete.
        let inp1 = input(&fixture_proof.scope);
        let exp1 = expected(&inp1);
        set_ctx(&mut worker, "c1", &fixture_proof.scope, b"tamper-p1");
        let HostOutcome::Accepted(r1) = worker
            .retain_proof_set_checked(
                fixture_proof.client,
                &request("tamper-p1"),
                &inp1,
                interval(EXIT_NOW, EXIT_NOW),
                &fixture_proof.scopes,
                &exp1,
            )
            .unwrap()
        else {
            panic!("archive 1 failed");
        };
        store.corrupt_published_blob(&fixture_proof.scope, r1.proof_id);
        set_ctx(&mut worker, "c1", &fixture_proof.scope, b"tamper-e1");
        let out1 = worker
            .create_export_checked(
                fixture_proof.client,
                &request("tamper-e1"),
                &fixture_proof.scope,
                &[r1.proof_id],
                interval(EXIT_NOW + 1, EXIT_NOW + 1),
                &fixture_proof.scopes,
            )
            .unwrap();
        assert!(
            matches!(out1, HostOutcome::Incomplete),
            "tampered proof blob must fail closed with Incomplete, got {out1:?}"
        );

        // 2. Tamper with published export blob -> download_export fails closed with Incomplete.
        let inp2 = input(&fixture_export.scope);
        let exp2 = expected(&inp2);
        set_ctx(&mut worker, "c2", &fixture_export.scope, b"tamper-p2");
        let HostOutcome::Accepted(r2) = worker
            .retain_proof_set_checked(
                fixture_export.client,
                &request("tamper-p2"),
                &inp2,
                interval(EXIT_NOW + 2, EXIT_NOW + 2),
                &fixture_export.scopes,
                &exp2,
            )
            .unwrap()
        else {
            panic!("archive 2 failed");
        };
        set_ctx(&mut worker, "c2", &fixture_export.scope, b"tamper-e2");
        let export2 = artifact_from(
            worker
                .create_export_checked(
                    fixture_export.client,
                    &request("tamper-e2"),
                    &fixture_export.scope,
                    &[r2.proof_id],
                    interval(EXIT_NOW + 3, EXIT_NOW + 3),
                    &fixture_export.scopes,
                )
                .unwrap(),
        );
        store.corrupt_export_blob(&fixture_export.scope, export2.receipt.export_digest);
        let out2 = worker
            .download_export_checked(
                fixture_export.client,
                &fixture_export.scope,
                &request("tamper-e2"),
                interval(EXIT_NOW + 4, EXIT_NOW + 4),
                &fixture_export.scopes,
            )
            .unwrap();
        assert!(
            matches!(out2, HostOutcome::Incomplete),
            "tampered export blob must fail closed with Incomplete, got {out2:?}"
        );
    }

    #[test]
    fn v2_offload_purge_deletes_expired_proof_and_export_blobs_and_preserves_tombstones() {
        let fixture = exit_fixture(82, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);

        let inp = input(&fixture.scope);
        let exp = expected(&inp);
        set_ctx(&mut worker, "c", &fixture.scope, b"purge-arch");
        let HostOutcome::Accepted(receipt) = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("purge-arch"),
                &inp,
                interval(EXIT_NOW, EXIT_NOW),
                &fixture.scopes,
                &exp,
            )
            .unwrap()
        else {
            panic!("archive failed");
        };
        set_ctx(&mut worker, "c", &fixture.scope, b"purge-exp");
        let export = artifact_from(
            worker
                .create_export_checked(
                    fixture.client,
                    &request("purge-exp"),
                    &fixture.scope,
                    &[receipt.proof_id],
                    interval(EXIT_NOW + 10, EXIT_NOW + 10),
                    &fixture.scopes,
                )
                .unwrap(),
        );
        assert!(store.is_published(&fixture.scope, receipt.proof_id));
        assert!(store.is_export_published(&fixture.scope, export.receipt.export_digest));

        let purge_time = receipt.expires_at_ms + 10;
        set_ctx(&mut worker, "op", &fixture.scope, b"purge-run");
        let HostOutcome::Accepted(report) = worker
            .run_purge_checked(
                &request("purge-run"),
                &fixture.scope,
                interval(purge_time, purge_time),
            )
            .unwrap()
        else {
            panic!("purge failed");
        };
        assert_eq!(report.purged_proof_ids, vec![receipt.proof_id]);
        assert_eq!(report.purged_exports, 1);
        assert!(!store.is_published(&fixture.scope, receipt.proof_id));
        assert!(!store.is_export_published(&fixture.scope, export.receipt.export_digest));

        let mut service = pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::new();
        for (_, payload) in store.journal_entries() {
            for delta in
                pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_deltas(
                    &payload,
                )
                .unwrap()
            {
                service.apply_delta(&delta).unwrap();
            }
        }
        assert!(service
            .deletion_marker_times(&fixture.scope, receipt.proof_id)
            .is_some());
    }

    #[test]
    fn v2_offload_download_export_reads_single_blob_and_committed_retry_skips_snapshot_decode() {
        let fixture1 = exit_fixture(83, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let fixture2 = exit_fixture(84, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);

        let inp1 = input(&fixture1.scope);
        let exp1 = expected(&inp1);
        set_ctx(&mut worker, "c1", &fixture1.scope, b"rc-arch-1");
        let HostOutcome::Accepted(r1) = worker
            .retain_proof_set_checked(
                fixture1.client,
                &request("rc-arch-1"),
                &inp1,
                interval(EXIT_NOW, EXIT_NOW),
                &fixture1.scopes,
                &exp1,
            )
            .unwrap()
        else {
            panic!("archive 1 failed");
        };

        let inp2 = input(&fixture2.scope);
        let exp2 = expected(&inp2);
        set_ctx(&mut worker, "c2", &fixture2.scope, b"rc-arch-2");
        assert!(matches!(
            worker
                .retain_proof_set_checked(
                    fixture2.client,
                    &request("rc-arch-2"),
                    &inp2,
                    interval(EXIT_NOW + 1, EXIT_NOW + 1),
                    &fixture2.scopes,
                    &exp2,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));

        set_ctx(&mut worker, "c1", &fixture1.scope, b"rc-exp-1");
        let _export = artifact_from(
            worker
                .create_export_checked(
                    fixture1.client,
                    &request("rc-exp-1"),
                    &fixture1.scope,
                    &[r1.proof_id],
                    interval(EXIT_NOW + 2, EXIT_NOW + 2),
                    &fixture1.scopes,
                )
                .unwrap(),
        );

        // download_export reads exactly 1 export blob and 0 proof blobs.
        let before_counts = store.archive_counts();
        let downloaded = worker
            .download_export_checked(
                fixture1.client,
                &fixture1.scope,
                &request("rc-exp-1"),
                interval(EXIT_NOW + 3, EXIT_NOW + 3),
                &fixture1.scopes,
            )
            .unwrap();
        assert!(matches!(downloaded, HostOutcome::InertRetry(_)));
        let after_counts = store.archive_counts();
        assert_eq!(after_counts.read_export - before_counts.read_export, 1);
        assert_eq!(
            after_counts.read_published - before_counts.read_published,
            0
        );

        // Committed retries via TransactionCoordinator perform 0 decode_state_snapshot calls.
        let decodes_before =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count();
        set_ctx(&mut worker, "c1", &fixture1.scope, b"rc-arch-1");
        assert!(matches!(
            worker
                .retain_proof_set_checked(
                    fixture1.client,
                    &request("rc-arch-1"),
                    &inp1,
                    interval(EXIT_NOW + 3, EXIT_NOW + 3),
                    &fixture1.scopes,
                    &exp1,
                )
                .unwrap(),
            HostOutcome::InertRetry(_)
        ));
        set_ctx(&mut worker, "c1", &fixture1.scope, b"rc-exp-1");
        assert!(matches!(
            worker
                .create_export_checked(
                    fixture1.client,
                    &request("rc-exp-1"),
                    &fixture1.scope,
                    &[r1.proof_id],
                    interval(EXIT_NOW + 3, EXIT_NOW + 3),
                    &fixture1.scopes,
                )
                .unwrap(),
            HostOutcome::InertRetry(_)
        ));
        let decodes_after =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count();
        assert_eq!(
            decodes_after - decodes_before,
            0,
            "committed retries must not decode the archive state snapshot"
        );
    }

    #[test]
    #[ignore = "manual benchmark for v2 archive blob offloading"]
    fn v2_offload_benchmark_50_archives_50_downloads_50_retries() {
        use std::time::Instant;

        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);
        let payload_bytes = 512 * 1024; // 512 KiB per archive (25 MiB total)

        let mut archive_durations_us = Vec::with_capacity(50);
        let mut first_fixture = None;
        let mut first_input = None;
        let mut first_expected = None;
        let mut first_proof_id = None;

        for idx in 0..50_u8 {
            let fixture = exit_fixture(
                100 + idx,
                EXIT_CANCEL_EXPORT_LONG,
                default_exit_client_grants(),
            );
            let proof_input = padded_input(&fixture.scope, payload_bytes, &format!("bench-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "bench-client",
                &fixture.scope,
                format!("bench-arch-{idx}").as_bytes(),
            );
            let start = Instant::now();
            let HostOutcome::Accepted(receipt) = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request(&format!("bench-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + u64::from(idx), EXIT_NOW + u64::from(idx)),
                    &fixture.scopes,
                    &exp,
                )
                .unwrap()
            else {
                panic!("benchmark archive #{idx} failed");
            };
            archive_durations_us.push(start.elapsed().as_micros());
            if idx == 0 {
                first_fixture = Some(fixture);
                first_input = Some(proof_input);
                first_expected = Some(exp);
                first_proof_id = Some(receipt.proof_id);
            }
        }

        let snapshot_len = store.state_bytes().len();
        assert!(snapshot_len < 65_536);

        let fixture = first_fixture.unwrap();
        let inp0 = first_input.unwrap();
        let exp0 = first_expected.unwrap();
        let proof_id = first_proof_id.unwrap();

        set_ctx(&mut worker, "bench-client", &fixture.scope, b"bench-exp-0");
        let _export = artifact_from(
            worker
                .create_export_checked(
                    fixture.client,
                    &request("bench-exp-0"),
                    &fixture.scope,
                    &[proof_id],
                    interval(EXIT_NOW + 60, EXIT_NOW + 60),
                    &fixture.scopes,
                )
                .unwrap(),
        );

        let dl_start = Instant::now();
        for _ in 0..50 {
            let out = worker
                .download_export_checked(
                    fixture.client,
                    &fixture.scope,
                    &request("bench-exp-0"),
                    interval(EXIT_NOW + 61, EXIT_NOW + 61),
                    &fixture.scopes,
                )
                .unwrap();
            assert!(matches!(out, HostOutcome::InertRetry(_)));
        }
        let dl_total_us = dl_start.elapsed().as_micros();

        let decodes_before =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count();
        let retry_start = Instant::now();
        for _ in 0..50 {
            set_ctx(&mut worker, "bench-client", &fixture.scope, b"bench-arch-0");
            let out = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request("bench-arch-0"),
                    &inp0,
                    interval(EXIT_NOW + 61, EXIT_NOW + 61),
                    &fixture.scopes,
                    &exp0,
                )
                .unwrap();
            assert!(matches!(out, HostOutcome::InertRetry(_)));
        }
        let retry_total_us = retry_start.elapsed().as_micros();
        let decodes_delta =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count()
                - decodes_before;
        assert_eq!(decodes_delta, 0);

        let first10_avg = archive_durations_us[..10].iter().sum::<u128>() / 10;
        let last10_avg = archive_durations_us[40..].iter().sum::<u128>() / 10;
        println!(
            "BENCH v2_offload: 50x512KiB snapshot_bytes={snapshot_len} first10_avg_us={first10_avg} last10_avg_us={last10_avg} downloads_50_avg_us={} retries_50_avg_us={} retry_snapshot_decodes={decodes_delta}",
            dl_total_us / 50,
            retry_total_us / 50
        );
    }

    #[test]
    fn lifecycle_journal_50_mutations_and_50_downloads_at_most_one_decode() {
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);
        let decodes_before =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count();

        let mut first_fixture = None;
        let mut first_proof_id = None;
        for idx in 0..49_u8 {
            let fixture = exit_fixture(
                140 + idx,
                EXIT_CANCEL_EXPORT_LONG,
                default_exit_client_grants(),
            );
            let proof_input = padded_input(&fixture.scope, 256, &format!("dec50-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "c50",
                &fixture.scope,
                format!("dec50-arch-{idx}").as_bytes(),
            );
            let HostOutcome::Accepted(receipt) = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request(&format!("dec50-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + u64::from(idx), EXIT_NOW + u64::from(idx)),
                    &fixture.scopes,
                    &exp,
                )
                .unwrap()
            else {
                panic!("expected archive #{idx} Accepted");
            };
            if idx == 0 {
                first_fixture = Some(fixture);
                first_proof_id = Some(receipt.proof_id);
            }
        }

        // 50th mutation: create_export.
        let fixture = first_fixture.unwrap();
        let proof_id = first_proof_id.unwrap();
        set_ctx(&mut worker, "c50", &fixture.scope, b"dec50-exp-0");
        let _export = artifact_from(
            worker
                .create_export_checked(
                    fixture.client,
                    &request("dec50-exp-0"),
                    &fixture.scope,
                    &[proof_id],
                    interval(EXIT_NOW + 60, EXIT_NOW + 60),
                    &fixture.scopes,
                )
                .unwrap(),
        );

        // 50 consecutive download_export calls.
        let load_journal_before_dl = store.load_journal_calls();
        let decodes_before_dl =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count();
        for _ in 0..50 {
            let out = worker
                .download_export_checked(
                    fixture.client,
                    &fixture.scope,
                    &request("dec50-exp-0"),
                    interval(EXIT_NOW + 61, EXIT_NOW + 61),
                    &fixture.scopes,
                )
                .unwrap();
            assert!(matches!(out, HostOutcome::InertRetry(_)));
        }
        assert_eq!(
            store.load_journal_calls() - load_journal_before_dl,
            0,
            "steady-state download_export must not reload state from store"
        );
        assert_eq!(
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count()
                - decodes_before_dl,
            0,
            "steady-state download_export must perform zero snapshot decodes"
        );
        assert!(
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count()
                - decodes_before
                <= 1,
            "50 mutations and 50 downloads must trigger at most one initial snapshot decode"
        );
        assert_eq!(
            store.load_journal_calls(),
            1,
            "50 mutations and 50 downloads must trigger at most one initial load_journal call"
        );
    }

    #[test]
    fn lifecycle_journal_100_mutations_constant_state_head_and_single_delta() {
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);

        for idx in 0..100_u16 {
            let fixture = exit_fixture(
                (idx % 200) as u8 + 1,
                EXIT_CANCEL_EXPORT_LONG,
                default_exit_client_grants(),
            );
            let proof_input = padded_input(&fixture.scope, 128, &format!("c100-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "c100",
                &fixture.scope,
                format!("c100-arch-{idx}").as_bytes(),
            );
            let out = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request(&format!("c100-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + u64::from(idx), EXIT_NOW + u64::from(idx)),
                    &fixture.scopes,
                    &exp,
                )
                .unwrap();
            assert!(matches!(out, HostOutcome::Accepted(_)));
        }

        let state_lens = store.committed_state_lens();
        assert_eq!(state_lens.len(), 100);
        for (i, len) in state_lens.iter().enumerate() {
            assert_eq!(
                *len,
                pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_BYTES,
                "CommitInput.state at mutation #{i} must stay fixed-size ({} B)",
                pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_BYTES
            );
        }
        let journal_lens = store.committed_journal_lens();
        assert_eq!(journal_lens.len(), 100);
        // Every single-operation delta stays O(1) and compact (< 2 KiB), not O(N).
        for (i, len) in journal_lens.iter().enumerate() {
            assert!(
                *len > 0 && *len < 2_048,
                "journal delta #{i} should be compact O(1), got {len} bytes"
            );
        }
        // First and 100th journal deltas have nearly identical byte length.
        assert!(
            journal_lens[99].abs_diff(journal_lens[0]) <= 8,
            "delta #0 ({} B) and delta #99 ({} B) must stay constant size",
            journal_lens[0],
            journal_lens[99]
        );
    }

    #[test]
    fn lifecycle_journal_crash_recovery_fence_mismatch_inert_retry_and_v2_upgrade() {
        let f1 = exit_fixture(190, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let f2 = exit_fixture(191, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW);

        let inp1 = padded_input(&f1.scope, 256, "rec-1");
        let exp1 = expected(&inp1);
        set_ctx(&mut worker, "c-rec", &f1.scope, b"rec-arch-1");
        let HostOutcome::Accepted(r1) = worker
            .retain_proof_set_checked(
                f1.client,
                &request("rec-arch-1"),
                &inp1,
                interval(EXIT_NOW, EXIT_NOW),
                &f1.scopes,
                &exp1,
            )
            .unwrap()
        else {
            panic!("expected rec-arch-1 Accepted");
        };

        // 1. Fence mismatch invalidates cache and fails closed with Conflict,
        //    then subsequent operation reloads durable state and succeeds.
        store.bump_fence_externally();
        set_ctx(&mut worker, "c-rec", &f1.scope, b"rec-cancel-fence");
        let conflict = worker
            .cancel_exports_checked(
                f1.admin,
                &request("rec-cancel-fence"),
                &f1.scope,
                interval(EXIT_NOW + 1, EXIT_NOW + 1),
                &f1.scopes,
            )
            .unwrap();
        assert!(matches!(conflict, HostOutcome::Conflict));

        let inp2 = padded_input(&f2.scope, 256, "rec-2");
        let exp2 = expected(&inp2);
        let loads_before_recover = store.load_journal_calls();
        set_ctx(&mut worker, "c-rec", &f2.scope, b"rec-arch-2-ok");
        let HostOutcome::Accepted(r2) = worker
            .retain_proof_set_checked(
                f2.client,
                &request("rec-arch-2-ok"),
                &inp2,
                interval(EXIT_NOW + 2, EXIT_NOW + 2),
                &f2.scopes,
                &exp2,
            )
            .unwrap()
        else {
            panic!("expected rec-arch-2-ok Accepted after fence-mismatch cache invalidation");
        };
        assert_eq!(
            store.load_journal_calls() - loads_before_recover,
            1,
            "cache must be invalidated and reloaded once after fence mismatch"
        );

        // 2. InertRetry on an already-committed request returns InertRetry without
        //    corrupting cached state.
        set_ctx(&mut worker, "c-rec", &f1.scope, b"rec-arch-1");
        let retry = worker
            .retain_proof_set_checked(
                f1.client,
                &request("rec-arch-1"),
                &inp1,
                interval(EXIT_NOW + 3, EXIT_NOW + 3),
                &f1.scopes,
                &exp1,
            )
            .unwrap();
        assert!(matches!(retry, HostOutcome::InertRetry(rec) if rec == r1));

        // 3. Crash recovery: restart a brand-new worker on the same store and
        //    verify export creation and download work identically.
        let mut restarted = open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW + 4);
        set_ctx(&mut restarted, "c-rec", &f2.scope, b"rec-exp-2");
        let exported = artifact_from(
            restarted
                .create_export_checked(
                    f2.client,
                    &request("rec-exp-2"),
                    &f2.scope,
                    &[r2.proof_id],
                    interval(EXIT_NOW + 4, EXIT_NOW + 4),
                    &f2.scopes,
                )
                .unwrap(),
        );
        let downloaded = artifact_from(
            restarted
                .download_export_checked(
                    f2.client,
                    &f2.scope,
                    &request("rec-exp-2"),
                    interval(EXIT_NOW + 5, EXIT_NOW + 5),
                    &f2.scopes,
                )
                .unwrap(),
        );
        assert_eq!(downloaded, exported);

        // 4. Legacy v2 monolithic snapshot upgrade: seed a store with a monolithic
        //    v2 snapshot and empty journal, verify download works immediately and
        //    next mutation transitions cleanly to journal-head + checkpoint.
        let mut replay = pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::new();
        for (_, payload) in store.journal_entries() {
            for delta in
                pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_deltas(
                    &payload,
                )
                .unwrap()
            {
                replay.apply_delta(&delta).unwrap();
            }
        }
        let legacy_v2 = replay.encode_state_snapshot().unwrap();
        assert!(legacy_v2
            .starts_with(pqvcs_server_hosted_runtime::hosted_archive::STATE_SNAPSHOT_V2_TAG));

        let v2_store = SharedTxLifecycleStore::default();
        let rev = store.state_revision();
        v2_store.set_raw_state(rev, rev, legacy_v2, store.audit_rows());
        {
            let mut s = v2_store.clone();
            s.publish_export_no_replace(
                &f2.scope,
                &exported.receipt.export_digest,
                &exported.bytes,
            )
            .unwrap();
        }
        let mut v2_worker = open_tx_worker(v2_store.clone(), coverage.clone(), EXIT_NOW + 10);
        let dl_v2 = artifact_from(
            v2_worker
                .download_export_checked(
                    f2.client,
                    &f2.scope,
                    &request("rec-exp-2"),
                    interval(EXIT_NOW + 10, EXIT_NOW + 10),
                    &f2.scopes,
                )
                .unwrap(),
        );
        assert_eq!(dl_v2, exported);
        set_ctx(&mut v2_worker, "c-rec", &f2.scope, b"v2-cancel");
        assert!(matches!(
            v2_worker
                .cancel_exports_checked(
                    f2.admin,
                    &request("v2-cancel"),
                    &f2.scope,
                    interval(EXIT_NOW + 11, EXIT_NOW + 11),
                    &f2.scopes,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        assert!(v2_store
            .state_bytes()
            .starts_with(pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_TAG));
        assert_eq!(v2_store.journal_entries().len(), 1);
        assert!(v2_store.journal_entries()[0]
            .1
            .starts_with(pqvcs_server_hosted_runtime::hosted_archive::LIFECYCLE_CHECKPOINT_TAG));
    }

    #[test]
    fn lifecycle_journal_periodic_checkpoint_compaction_bounds_replay() {
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker =
            open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW).with_compaction_interval(10);

        let mut proof_ids = Vec::new();
        let mut fixtures = Vec::new();
        for idx in 0..25_u8 {
            let fixture = exit_fixture(
                200 + idx,
                EXIT_CANCEL_EXPORT_LONG,
                default_exit_client_grants(),
            );
            let proof_input = padded_input(&fixture.scope, 128, &format!("cp-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "cp-client",
                &fixture.scope,
                format!("cp-arch-{idx}").as_bytes(),
            );
            let HostOutcome::Accepted(receipt) = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request(&format!("cp-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + u64::from(idx), EXIT_NOW + u64::from(idx)),
                    &fixture.scopes,
                    &exp,
                )
                .unwrap()
            else {
                panic!("expected cp-arch-{idx} Accepted");
            };
            proof_ids.push(receipt.proof_id);
            fixtures.push(fixture);
        }

        // Checkpoints should have been written at sequences 10 and 20.
        let entries = store.journal_entries();
        assert_eq!(entries.len(), 25);
        assert!(entries[9]
            .1
            .starts_with(pqvcs_server_hosted_runtime::hosted_archive::LIFECYCLE_CHECKPOINT_TAG));
        assert!(entries[19]
            .1
            .starts_with(pqvcs_server_hosted_runtime::hosted_archive::LIFECYCLE_CHECKPOINT_TAG));
        assert!(entries[24]
            .1
            .starts_with(pqvcs_server_hosted_runtime::hosted_archive::LIFECYCLE_DELTA_TAG));

        // Restarting a fresh worker decodes the checkpoint at seq 20 (1 decode)
        // and replays only the 5 trailing deltas (21..=25).
        let decodes_before =
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count();
        let mut restarted = open_tx_worker(store.clone(), coverage, EXIT_NOW + 30);
        // Exporting proof #0 (from before checkpoint 10) and proof #24 (after checkpoint 20)
        // proves complete state preservation across compaction.
        set_ctx(&mut restarted, "cp-client", &fixtures[0].scope, b"cp-exp-0");
        let _ = artifact_from(
            restarted
                .create_export_checked(
                    fixtures[0].client,
                    &request("cp-exp-0"),
                    &fixtures[0].scope,
                    &[proof_ids[0]],
                    interval(EXIT_NOW + 30, EXIT_NOW + 30),
                    &fixtures[0].scopes,
                )
                .unwrap(),
        );
        set_ctx(
            &mut restarted,
            "cp-client",
            &fixtures[24].scope,
            b"cp-exp-24",
        );
        let _ = artifact_from(
            restarted
                .create_export_checked(
                    fixtures[24].client,
                    &request("cp-exp-24"),
                    &fixtures[24].scope,
                    &[proof_ids[24]],
                    interval(EXIT_NOW + 31, EXIT_NOW + 31),
                    &fixtures[24].scopes,
                )
                .unwrap(),
        );
        assert_eq!(
            pqvcs_server_hosted_runtime::hosted_archive::state_snapshot_decode_count()
                - decodes_before,
            1,
            "cold-start hydration after compaction should decode exactly 1 checkpoint"
        );
    }

    #[test]
    fn lifecycle_journal_hydration_bounds_fetch_to_latest_checkpoint_sequence() {
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker =
            open_tx_worker(store.clone(), coverage.clone(), EXIT_NOW).with_compaction_interval(10);

        let mut proof_ids = Vec::new();
        let mut fixtures = Vec::new();
        for idx in 0..35_u8 {
            let fixture = exit_fixture(
                100 + idx,
                EXIT_CANCEL_EXPORT_LONG,
                default_exit_client_grants(),
            );
            let proof_input = padded_input(&fixture.scope, 128, &format!("bnd-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "bnd-client",
                &fixture.scope,
                format!("bnd-arch-{idx}").as_bytes(),
            );
            let HostOutcome::Accepted(receipt) = worker
                .retain_proof_set_checked(
                    fixture.client,
                    &request(&format!("bnd-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + u64::from(idx), EXIT_NOW + u64::from(idx)),
                    &fixture.scopes,
                    &exp,
                )
                .unwrap()
            else {
                panic!("expected bnd-arch-{idx} Accepted");
            };
            proof_ids.push(receipt.proof_id);
            fixtures.push(fixture);
        }

        // Checkpoints at 10, 20, 30 plus 5 trailing deltas (31..=35); all 35 rows retained.
        assert_eq!(store.journal_entries().len(), 35);
        let calls_before = store.load_journal_from_calls().len();
        let mut restarted = open_tx_worker(store.clone(), coverage, EXIT_NOW + 40);
        for (i, tag) in [(0usize, "bnd-exp-0"), (34usize, "bnd-exp-34")] {
            set_ctx(
                &mut restarted,
                "bnd-client",
                &fixtures[i].scope,
                tag.as_bytes(),
            );
            let _ = artifact_from(
                restarted
                    .create_export_checked(
                        fixtures[i].client,
                        &request(tag),
                        &fixtures[i].scope,
                        &[proof_ids[i]],
                        interval(EXIT_NOW + 40 + i as u64, EXIT_NOW + 40 + i as u64),
                        &fixtures[i].scopes,
                    )
                    .unwrap(),
            );
        }
        assert_eq!(
            &store.load_journal_from_calls()[calls_before..],
            &[(30, 6)],
            "restarting after 35 mutations (interval 10) must request min_sequence=30 and fetch 6 rows"
        );
    }

    #[test]
    fn lifecycle_trusted_time_high_water_cache_skips_loads_and_fails_closed_on_regression() {
        let fixture = exit_fixture(230, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker = open_tx_worker(store.clone(), coverage, EXIT_NOW);
        let inp = padded_input(&fixture.scope, 128, "time-cache");
        let exp = expected(&inp);

        set_ctx(&mut worker, "tc", &fixture.scope, b"tc-arch");
        let HostOutcome::Accepted(r) = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("tc-arch"),
                &inp,
                interval(EXIT_NOW, EXIT_NOW + 100),
                &fixture.scopes,
                &exp,
            )
            .unwrap()
        else {
            panic!("expected tc-arch Accepted");
        };
        set_ctx(&mut worker, "tc", &fixture.scope, b"tc-exp");
        let _ = artifact_from(
            worker
                .create_export_checked(
                    fixture.client,
                    &request("tc-exp"),
                    &fixture.scope,
                    &[r.proof_id],
                    interval(EXIT_NOW + 10, EXIT_NOW + 100),
                    &fixture.scopes,
                )
                .unwrap(),
        );

        let loads_after_warmup = store.time_load_calls();
        // 20 downloads at the same interval end must perform 0 ARCHIVE_TIME_SUBJECT loads.
        for _ in 0..20 {
            let out = worker
                .download_export_checked(
                    fixture.client,
                    &fixture.scope,
                    &request("tc-exp"),
                    interval(EXIT_NOW + 10, EXIT_NOW + 100),
                    &fixture.scopes,
                )
                .unwrap();
            assert!(matches!(out, HostOutcome::InertRetry(_)));
        }
        assert_eq!(
            store.time_load_calls(),
            loads_after_warmup,
            "cached trusted-time high-water must skip redundant ARCHIVE_TIME_SUBJECT loads"
        );

        // Regressed interval must still fail closed with TimeRegressed before artifact release.
        let regressed = worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("tc-exp"),
            interval(EXIT_NOW, EXIT_NOW + 99),
            &fixture.scopes,
        );
        assert!(matches!(
            regressed,
            Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
        ));

        // External advance on store causes revision mismatch when worker tries to advance,
        // forcing cache refresh and failing closed if external high-water exceeds interval.end_ms().
        store.bump_time_high_water_externally(EXIT_NOW + 500);
        let stale_advance = worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("tc-exp"),
            interval(EXIT_NOW + 100, EXIT_NOW + 200),
            &fixture.scopes,
        );
        assert!(matches!(
            stale_advance,
            Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
        ));
    }

    #[test]
    #[ignore = "benchmark measuring O(1) lifecycle journal latency and payload bytes at 10/500/2000 entries"]
    fn lifecycle_journal_scaling_benchmark_10_500_2000_entries() {
        use std::time::Instant;

        let store = SharedTxLifecycleStore::default();
        let coverage = ToggleCoverage::new(true);
        let mut worker =
            open_tx_worker(store.clone(), coverage, EXIT_NOW).with_compaction_interval(0);

        let checkpoints = [10_usize, 500_usize, 2_000_usize];
        let mut durations_us = Vec::with_capacity(2_000);
        let mut baseline_archive =
            pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::new();

        for idx in 0..2_000_usize {
            let mut team_id = [0u8; 16];
            team_id[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            let scope = test_store::proof_scope(team_id);
            let mut scopes = pqvcs_server_hosted_runtime::hosted_scope::HostedScopeService::new();
            let client_grants = default_exit_client_grants();
            let preview = crate::support::exit_harness::exit_enrollment(
                &scope,
                crate::support::exit_harness::EXIT_RETENTION,
                EXIT_CANCEL_EXPORT_LONG,
            );
            assert!(matches!(
                scopes
                    .enroll(
                        &request("bench-enroll"),
                        preview,
                        vec![(test_store::CLIENT, client_grants)],
                    )
                    .unwrap(),
                HostOutcome::Accepted(_)
            ));
            scopes
                .set_proof_trust_anchors(&scope, produced().trust_anchors.clone())
                .unwrap();
            let client = pqvcs_server_hosted_runtime::hosted_scope::HostedCaller::enrolled(
                team_id,
                test_store::CLIENT,
            );
            let proof_input = padded_input(&scope, 128, &format!("scale-{idx}"));
            let exp = expected(&proof_input);
            set_ctx(
                &mut worker,
                "bench",
                &scope,
                format!("scale-arch-{idx}").as_bytes(),
            );
            let start = Instant::now();
            let HostOutcome::Accepted(_receipt) = worker
                .retain_proof_set_checked(
                    client,
                    &request(&format!("scale-arch-{idx}")),
                    &proof_input,
                    interval(EXIT_NOW + idx as u64, EXIT_NOW + idx as u64),
                    &scopes,
                    &exp,
                )
                .unwrap()
            else {
                panic!("scale archive #{idx} failed");
            };
            durations_us.push(start.elapsed().as_micros());

            // Replay into baseline_archive to measure what monolithic v2 snapshot
            // encode + decode + double-hash would transfer and cost at each checkpoint.
            let last_entry = store
                .journal_entries()
                .last()
                .expect("journal entry")
                .1
                .clone();
            for delta in
                pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_deltas(
                    &last_entry,
                )
                .unwrap()
            {
                baseline_archive.apply_delta(&delta).unwrap();
            }

            if checkpoints.contains(&(idx + 1)) {
                let state_len = store.state_bytes().len();
                let delta_len = *store.committed_journal_lens().last().unwrap();
                let window_start = (idx + 1).saturating_sub(10);
                let mut window: Vec<u128> = durations_us[window_start..=idx].to_vec();
                window.sort_unstable();
                let p50 = window[window.len() / 2];
                let p95 = window[(window.len() * 95) / 100];

                let mono_start = Instant::now();
                let mono_snap = baseline_archive.encode_state_snapshot().unwrap();
                let _ = sha384(&mono_snap);
                let _ = sha384(&mono_snap);
                let _ =
                    pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveService::decode_state_snapshot(
                        &mono_snap,
                    )
                    .unwrap();
                let mono_roundtrip_us = mono_start.elapsed().as_micros();
                let mono_pg_transfer_bytes = mono_snap.len() * 2; // write + reread_committed_operation

                println!(
                    "BENCH lifecycle_journal n={} | journal: state_bytes={} delta_bytes={} pg_transfer_bytes={} p50_us={} p95_us={} | monolithic_v2_baseline: snapshot_bytes={} pg_transfer_bytes={} codec_roundtrip_us={}",
                    idx + 1,
                    state_len,
                    delta_len,
                    (state_len + delta_len) * 2,
                    p50,
                    p95,
                    mono_snap.len(),
                    mono_pg_transfer_bytes,
                    mono_roundtrip_us
                );
                assert_eq!(
                    state_len,
                    pqvcs_hosted_service::LIFECYCLE_JOURNAL_HEAD_BYTES
                );
                assert!(delta_len < 2_048);
            }
        }
    }
}
