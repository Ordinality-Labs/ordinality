use super::*;
use pqvcs_server_hosted_runtime::hosted_archive::ExportReceipt;

type BatchPurgeCall = (Vec<[u8; 48]>, Vec<[u8; 48]>);

#[derive(Debug, Default)]
struct RecordingArchiveStore {
    inner: MemArchiveStore,
    deleted_packages: Vec<[u8; 48]>,
    deleted_exports: Vec<[u8; 48]>,
    batch_calls: Vec<BatchPurgeCall>,
    fail_delete_package: Option<[u8; 48]>,
    single_published_reads: usize,
    batch_published_reads: usize,
    last_batch_read_len: usize,
}

impl HostedArchiveStore for RecordingArchiveStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.inner.stage_package(scope, proof_id, bytes)
    }

    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner.sync_staged_package(scope, proof_id)
    }

    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner.read_staged_package(scope, proof_id)
    }

    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .publish_package_no_replace(scope, proof_id, bytes)
    }

    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.inner.sync_package_parent(scope, proof_id)
    }

    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.single_published_reads += 1;
        self.inner.read_published_package(scope, proof_id)
    }

    fn read_published_packages(
        &mut self,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
    ) -> Result<Vec<Vec<u8>>, StorageFailure> {
        self.batch_published_reads += 1;
        self.last_batch_read_len = proof_ids.len();
        self.inner.read_published_packages(scope, proof_ids)
    }

    fn delete_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        if self.fail_delete_package == Some(*proof_id) {
            return Err(StorageFailure::Corrupted);
        }
        self.deleted_packages.push(*proof_id);
        self.inner.delete_package(scope, proof_id)
    }

    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.inner
            .publish_export_no_replace(scope, export_digest, bytes)
    }

    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.inner.read_export_package(scope, export_digest)
    }

    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.deleted_exports.push(*export_digest);
        self.inner.delete_export_package(scope, export_digest)
    }

    fn purge_archive_batch(
        &mut self,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        export_digests: &[[u8; 48]],
    ) -> Result<(), StorageFailure> {
        self.batch_calls
            .push((proof_ids.to_vec(), export_digests.to_vec()));
        for proof_id in proof_ids {
            self.delete_package(scope, proof_id)?;
        }
        for export_digest in export_digests {
            self.delete_export_package(scope, export_digest)?;
        }
        Ok(())
    }
}

fn synthetic_proof_id(tag: u8, seq: u64) -> [u8; 48] {
    let mut id = [0_u8; 48];
    id[0] = tag;
    id[1..9].copy_from_slice(&seq.to_be_bytes());
    id
}

fn seed_synthetic_entry(
    service: &mut HostedArchiveService,
    scope: &HostedScope,
    proof_id: [u8; 48],
    seq: u64,
    expires_at_ms: u64,
    pending: bool,
) {
    let rev = service.next_revision(scope);
    let receipt = ArchiveReceipt {
        proof_id,
        proof_digest: sha384(&proof_id),
        inventory_revision: rev,
        package_digest: sha384(&rev.to_le_bytes()),
        expires_at_ms,
    };
    let delta = if pending {
        HostedArchiveDelta::RetainPending {
            scope: scope.clone(),
            request_id: format!("req-pending-{seq}").into_bytes(),
            input_digest: sha384(&seq.to_be_bytes()),
            package_digest: receipt.package_digest,
            package_len: 128,
            intake_time_ms: 1_000,
            expires_at_ms,
            receipt,
        }
    } else {
        HostedArchiveDelta::RetainStored {
            scope: scope.clone(),
            request_id: format!("req-stored-{seq}").into_bytes(),
            input_digest: sha384(&seq.to_be_bytes()),
            package_digest: receipt.package_digest,
            package_len: 128,
            intake_time_ms: 1_000,
            expires_at_ms,
            receipt,
        }
    };
    service.apply_delta(&delta).unwrap();
}

fn seed_synthetic_export(
    service: &mut HostedArchiveService,
    scope: &HostedScope,
    req_id: &[u8],
    proof_ids: Vec<[u8; 48]>,
) -> [u8; 48] {
    let rev = service.next_revision(scope);
    let export_digest = sha384(req_id);
    service
        .apply_delta(&HostedArchiveDelta::CreateExport {
            scope: scope.clone(),
            request_id: req_id.to_vec(),
            input_digest: sha384(&rev.to_be_bytes()),
            receipt: ExportReceipt {
                export_revision: rev,
                proof_ids,
                aggregate_bytes: 256,
                object_count: 1,
                export_digest,
            },
        })
        .unwrap();
    export_digest
}

#[test]
fn purge_matches_across_direct_delta_replay_snapshot_decode_and_restore() {
    let scope = positive_scope();
    let mut direct = HostedArchiveService::new();

    // Intentionally assign expiry times in reverse of proof_id lexicographical order
    // so deterministic proof_id-ascending output ordering is strictly tested.
    let p_a = synthetic_proof_id(0x10, 1); // expires 30_000
    let p_b = synthetic_proof_id(0x20, 2); // expires 10_000 (Pending)
    let p_c = synthetic_proof_id(0x30, 3); // expires 20_000
    let p_d = synthetic_proof_id(0x40, 4); // expires 50_000
    let p_max = synthetic_proof_id(0x50, 5); // expires u64::MAX

    seed_synthetic_entry(&mut direct, &scope, p_a, 1, 30_000, false);
    seed_synthetic_entry(&mut direct, &scope, p_b, 2, 10_000, true);
    seed_synthetic_entry(&mut direct, &scope, p_c, 3, 20_000, false);
    seed_synthetic_entry(&mut direct, &scope, p_d, 4, 50_000, false);
    seed_synthetic_entry(&mut direct, &scope, p_max, 5, u64::MAX, false);

    // Exports in non-sorted insertion order to verify lexicographical request_id ordering.
    let d_z = seed_synthetic_export(&mut direct, &scope, b"exp-z", vec![p_a, p_d]);
    let d_a = seed_synthetic_export(&mut direct, &scope, b"exp-a", vec![p_c]);
    let d_m = seed_synthetic_export(&mut direct, &scope, b"exp-m", vec![p_b, p_c]);
    let d_keep = seed_synthetic_export(&mut direct, &scope, b"exp-keep", vec![p_d, p_max]);

    // Prepare 3 independent replicas: v2 snapshot decode, restore_from_snapshot, and delta replay.
    let snap_bytes = direct.encode_state_snapshot().unwrap();
    let mut from_snapshot = HostedArchiveService::decode_state_snapshot(&snap_bytes).unwrap();
    let mut from_restore = HostedArchiveService::new();
    let restore_report = from_restore
        .restore_from_snapshot(direct.clone(), 10_000)
        .unwrap();
    assert_eq!(restore_report.restored_entries, 5);
    assert_eq!(restore_report.expired_entries, 0);
    let mut from_delta = HostedArchiveService::decode_state_snapshot(&snap_bytes).unwrap();

    direct.enable_delta_capture();
    from_snapshot.enable_delta_capture();
    from_restore.enable_delta_capture();

    let mut store_direct = RecordingArchiveStore::default();
    let mut store_snapshot = RecordingArchiveStore::default();
    let mut store_restore = RecordingArchiveStore::default();

    // 1. No-op at now_ms = 0 and at inclusive boundary now_ms = 10_000.
    for now_ms in [0_u64, 10_000_u64] {
        let r1 = direct
            .run_deletion_job(&scope, now_ms, &mut store_direct)
            .unwrap();
        let r2 = from_snapshot
            .run_deletion_job(&scope, now_ms, &mut store_snapshot)
            .unwrap();
        let r3 = from_restore
            .run_deletion_job(&scope, now_ms, &mut store_restore)
            .unwrap();
        assert!(r1.purged_proof_ids.is_empty());
        assert_eq!(r1.purged_exports, 0);
        assert_eq!(r1, r2);
        assert_eq!(r1, r3);
        assert!(direct.take_deltas().is_empty());
        assert!(from_snapshot.take_deltas().is_empty());
        assert!(from_restore.take_deltas().is_empty());
    }
    assert!(store_direct.deleted_packages.is_empty());
    assert!(store_direct.deleted_exports.is_empty());

    // 2. Multi-entry, multi-export purge at now_ms = 30_001 (p_a, p_b, p_c expire; p_d, p_max stay).
    let r_direct = direct
        .run_deletion_job(&scope, 30_001, &mut store_direct)
        .unwrap();
    let r_snapshot = from_snapshot
        .run_deletion_job(&scope, 30_001, &mut store_snapshot)
        .unwrap();
    let r_restore = from_restore
        .run_deletion_job(&scope, 30_001, &mut store_restore)
        .unwrap();

    // Proof IDs must be strictly ordered by proof_id ascending (p_a < p_b < p_c),
    // even though their expiry order was p_b (10k), p_c (20k), p_a (30k).
    assert_eq!(r_direct.purged_proof_ids, vec![p_a, p_b, p_c]);
    assert_eq!(r_direct.purged_exports, 3);
    assert_eq!(r_direct, r_snapshot);
    assert_eq!(r_direct, r_restore);

    // Backing store calls must follow exact deterministic order.
    assert_eq!(store_direct.deleted_packages, vec![p_a, p_b, p_c]);
    assert_eq!(store_direct.deleted_exports, vec![d_a, d_m, d_z]);
    assert_eq!(
        store_direct.deleted_packages,
        store_snapshot.deleted_packages
    );
    assert_eq!(store_direct.deleted_exports, store_snapshot.deleted_exports);
    assert_eq!(
        store_direct.deleted_packages,
        store_restore.deleted_packages
    );
    assert_eq!(store_direct.deleted_exports, store_restore.deleted_exports);

    let deltas_direct = direct.take_deltas();
    let deltas_snapshot = from_snapshot.take_deltas();
    let deltas_restore = from_restore.take_deltas();
    assert_eq!(deltas_direct, deltas_snapshot);
    assert_eq!(deltas_direct, deltas_restore);
    assert_eq!(
        deltas_direct,
        vec![HostedArchiveDelta::DeletionJob {
            scope: scope.clone(),
            deleted_at_ms: 30_001,
            purged_proofs: vec![(p_a, 30_000), (p_b, 10_000), (p_c, 20_000)],
            purged_export_requests: vec![b"exp-a".to_vec(), b"exp-m".to_vec(), b"exp-z".to_vec()],
        }]
    );

    for delta in &deltas_direct {
        from_delta.apply_delta(delta).unwrap();
    }

    assert_eq!(direct.audit_operations(), from_delta.audit_operations());
    assert_eq!(direct.audit_operations(), from_snapshot.audit_operations());
    assert_eq!(direct.audit_operations(), from_restore.audit_operations());
    assert_eq!(
        direct.encode_state_snapshot().unwrap(),
        from_delta.encode_state_snapshot().unwrap()
    );
    assert_eq!(
        direct.encode_state_snapshot().unwrap(),
        from_snapshot.encode_state_snapshot().unwrap()
    );
    assert_eq!(
        direct.encode_state_snapshot().unwrap(),
        from_restore.encode_state_snapshot().unwrap()
    );

    // 3. Purge at u64::MAX: p_d expires (and invalidates exp-keep), while p_max (u64::MAX) is
    // still inclusive and must NOT expire!
    store_direct.deleted_packages.clear();
    store_direct.deleted_exports.clear();
    let r_max_direct = direct
        .run_deletion_job(&scope, u64::MAX, &mut store_direct)
        .unwrap();
    let r_max_delta = from_delta
        .run_deletion_job(&scope, u64::MAX, &mut RecordingArchiveStore::default())
        .unwrap();
    assert_eq!(r_max_direct.purged_proof_ids, vec![p_d]);
    assert_eq!(r_max_direct.purged_exports, 1);
    assert_eq!(store_direct.deleted_exports, vec![d_keep]);
    assert_eq!(r_max_direct, r_max_delta);
    assert_eq!(
        direct.encode_state_snapshot().unwrap(),
        from_delta.encode_state_snapshot().unwrap()
    );
}

#[test]
fn export_deletion_cleans_all_back_references_and_leaves_no_stale_index_keys() {
    let scope = positive_scope();
    let mut direct = HostedArchiveService::new();
    direct.enable_delta_capture();

    let p1 = synthetic_proof_id(0x01, 1);
    let p2 = synthetic_proof_id(0x02, 2);
    let p3 = synthetic_proof_id(0x03, 3);

    seed_synthetic_entry(&mut direct, &scope, p1, 1, 10_000, false);
    seed_synthetic_entry(&mut direct, &scope, p2, 2, 20_000, false);
    seed_synthetic_entry(&mut direct, &scope, p3, 3, 30_000, false);

    // E1 spans [p1, p2], E2 spans [p2, p3], E3 spans [p3].
    let d1 = seed_synthetic_export(&mut direct, &scope, b"exp-1", vec![p1, p2]);
    let d2 = seed_synthetic_export(&mut direct, &scope, b"exp-2", vec![p2, p3]);
    let d3 = seed_synthetic_export(&mut direct, &scope, b"exp-3", vec![p3]);

    let snap = direct.encode_state_snapshot().unwrap();
    let mut replayed = HostedArchiveService::decode_state_snapshot(&snap).unwrap();
    let mut store = RecordingArchiveStore::default();

    // Purge p1 -> E1 is deleted; E1's back-reference on p2 MUST also be removed.
    let r1 = direct.run_deletion_job(&scope, 15_000, &mut store).unwrap();
    assert_eq!(r1.purged_proof_ids, vec![p1]);
    assert_eq!(r1.purged_exports, 1);
    assert_eq!(store.deleted_exports, vec![d1]);
    for delta in direct.take_deltas() {
        replayed.apply_delta(&delta).unwrap();
    }

    // Purge p2 -> ONLY E2 should be deleted (not E1 again).
    store.deleted_exports.clear();
    let r2 = direct.run_deletion_job(&scope, 25_000, &mut store).unwrap();
    assert_eq!(r2.purged_proof_ids, vec![p2]);
    assert_eq!(r2.purged_exports, 1);
    assert_eq!(store.deleted_exports, vec![d2]);
    for delta in direct.take_deltas() {
        replayed.apply_delta(&delta).unwrap();
    }

    // Purge p3 -> E3 is deleted, leaving both derived indexes completely empty.
    store.deleted_exports.clear();
    let r3 = direct.run_deletion_job(&scope, 35_000, &mut store).unwrap();
    assert_eq!(r3.purged_proof_ids, vec![p3]);
    assert_eq!(r3.purged_exports, 1);
    assert_eq!(store.deleted_exports, vec![d3]);
    for delta in direct.take_deltas() {
        replayed.apply_delta(&delta).unwrap();
    }

    // Verify zero stale scope or proof keys remain in either secondary index.
    let direct_debug = format!("{direct:?}");
    let replayed_debug = format!("{replayed:?}");
    assert!(
        direct_debug.contains("expiry_index: {}"),
        "expected empty expiry_index after full purge, got: {direct_debug}"
    );
    assert!(
        direct_debug.contains("exports_by_proof: {}"),
        "expected empty exports_by_proof after full purge, got: {direct_debug}"
    );
    assert!(
        replayed_debug.contains("expiry_index: {}"),
        "expected empty expiry_index after delta replay purge, got: {replayed_debug}"
    );
    assert!(
        replayed_debug.contains("exports_by_proof: {}"),
        "expected empty exports_by_proof after delta replay purge, got: {replayed_debug}"
    );
}

#[test]
fn decode_v1_snapshot_rebuilds_expiry_and_export_indexes() {
    let (scopes, scope, caller) = scope_service();
    let mut store = MemArchiveStore::default();
    let mut service = HostedArchiveService::new();
    let p1 = insert_valid_entry(&mut service, &mut store, &scope, 100, 128, 10_000);
    let p2 = insert_valid_entry(&mut service, &mut store, &scope, 101, 128, 20_000);
    let req_id = HostedRequestId::new(b"v1-export".to_vec()).unwrap();
    let selected = BTreeSet::from([p1, p2]);
    let HostOutcome::Accepted(artifact) = service
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected export creation to succeed");
    };

    // Construct a canonical v1 state snapshot matching decode_state_snapshot_v1.
    let mut v1 = Vec::new();
    v1.extend_from_slice(b"pqvcs/hosted-archive-state/v1\0");
    // 2 entries
    put_n(&mut v1, 2).unwrap();
    let mut entry_ids = [p1, p2];
    entry_ids.sort();
    for proof_id in entry_ids {
        let entry = &service.entries[&scope][&proof_id];
        let pkg = store.read_published_package(&scope, &proof_id).unwrap();
        scope.encode(&mut v1).unwrap();
        put_b(&mut v1, &proof_id).unwrap();
        put_u64(&mut v1, 2); // Stored
        put_b(&mut v1, &entry.input_digest).unwrap();
        put_b(&mut v1, &pkg).unwrap();
        // snapshot_encode_receipt
        put_b(&mut v1, &entry.receipt.proof_id).unwrap();
        put_b(&mut v1, &entry.receipt.proof_digest).unwrap();
        put_u64(&mut v1, entry.receipt.inventory_revision);
        put_b(&mut v1, &entry.receipt.package_digest).unwrap();
        put_u64(&mut v1, entry.receipt.expires_at_ms);
    }
    // 1 export
    put_n(&mut v1, 1).unwrap();
    scope.encode(&mut v1).unwrap();
    put_b(&mut v1, req_id.as_bytes()).unwrap();
    put_b(&mut v1, &[0xaa; 48]).unwrap(); // input_digest
    put_u64(&mut v1, artifact.receipt.export_revision);
    put_n(&mut v1, artifact.receipt.proof_ids.len()).unwrap();
    for pid in &artifact.receipt.proof_ids {
        put_b(&mut v1, pid).unwrap();
    }
    put_u64(&mut v1, artifact.receipt.aggregate_bytes);
    put_u64(&mut v1, artifact.receipt.object_count as u64);
    put_b(&mut v1, &artifact.receipt.export_digest).unwrap();
    put_b(&mut v1, &artifact.bytes).unwrap();
    // tail: 0 intakes, 0 cancellations, 0 markers, 1 inventory revision, 0 mutations, 0 audits
    put_n(&mut v1, 0).unwrap();
    put_n(&mut v1, 0).unwrap();
    put_n(&mut v1, 0).unwrap();
    put_n(&mut v1, 1).unwrap();
    scope.encode(&mut v1).unwrap();
    put_u64(&mut v1, artifact.receipt.export_revision);
    put_n(&mut v1, 0).unwrap();
    put_n(&mut v1, 0).unwrap();

    let mut decoded = decode_state_snapshot(&v1).unwrap();
    let mut rec_store = RecordingArchiveStore {
        inner: store,
        ..RecordingArchiveStore::default()
    };
    // At 15_000, p1 expires and invalidates the v1 export; p2 survives.
    let report = decoded
        .run_deletion_job(&scope, 15_000, &mut rec_store)
        .unwrap();
    assert_eq!(report.purged_proof_ids, vec![p1]);
    assert_eq!(report.purged_exports, 1);
    assert_eq!(
        rec_store.deleted_exports,
        vec![artifact.receipt.export_digest]
    );
    assert!(
        format!("{decoded:?}").contains("exports_by_proof: {}"),
        "v1 export back-references must be fully cleaned up"
    );
}

#[test]
fn store_delete_failure_preserves_remaining_index_entries_for_retry() {
    let scope = positive_scope();
    let mut service = HostedArchiveService::new();
    let p1 = synthetic_proof_id(0x01, 1);
    let p2 = synthetic_proof_id(0x02, 2);
    seed_synthetic_entry(&mut service, &scope, p1, 1, 10_000, false);
    seed_synthetic_entry(&mut service, &scope, p2, 2, 10_000, false);
    let export_digest = seed_synthetic_export(&mut service, &scope, b"exp-retry-1", vec![p1]);

    let mut store = RecordingArchiveStore {
        fail_delete_package: Some(p2),
        ..RecordingArchiveStore::default()
    };
    let err = service.run_deletion_job(&scope, 15_000, &mut store);
    assert!(err.is_err(), "expected failure when deleting p2 in batch");
    assert_eq!(store.batch_calls.len(), 1);
    assert_eq!(store.batch_calls[0], (vec![p1, p2], vec![export_digest]));
    // In-memory state and secondary indexes must remain untouched until
    // purge_archive_batch succeeds so a retry purges all expired items idempotently.
    assert!(!format!("{service:?}").contains("expiry_index: {}"));
    assert!(!format!("{service:?}").contains("exports_by_proof: {}"));

    // Clearing the injected failure and retrying must purge p1, p2, and the
    // invalidated export cleanly in one batch.
    store.fail_delete_package = None;
    let report = service
        .run_deletion_job(&scope, 15_000, &mut store)
        .unwrap();
    assert_eq!(report.purged_proof_ids, vec![p1, p2]);
    assert_eq!(report.purged_exports, 1);
    assert_eq!(store.batch_calls.len(), 2);
    assert_eq!(store.batch_calls[1], (vec![p1, p2], vec![export_digest]));
    assert!(format!("{service:?}").contains("expiry_index: {}"));
    assert!(format!("{service:?}").contains("exports_by_proof: {}"));
}

#[test]
fn batch_purge_deduplicates_export_digests_and_skips_empty_sweeps() {
    let scope = positive_scope();
    let mut service = HostedArchiveService::new();
    let p1 = synthetic_proof_id(0x01, 1);
    let p2 = synthetic_proof_id(0x02, 2);
    seed_synthetic_entry(&mut service, &scope, p1, 1, 10_000, false);
    seed_synthetic_entry(&mut service, &scope, p2, 2, 10_000, false);

    // Two distinct export requests referencing expired proofs with the same export_digest.
    let shared_digest = sha384(b"shared-export-artifact");
    for (req_id, proof_ids) in [
        (b"dup-exp-a".as_slice(), vec![p1]),
        (b"dup-exp-b".as_slice(), vec![p2]),
    ] {
        let rev = service.next_revision(&scope);
        service
            .apply_delta(&HostedArchiveDelta::CreateExport {
                scope: scope.clone(),
                request_id: req_id.to_vec(),
                input_digest: sha384(&rev.to_be_bytes()),
                receipt: ExportReceipt {
                    export_revision: rev,
                    proof_ids,
                    aggregate_bytes: 256,
                    object_count: 1,
                    export_digest: shared_digest,
                },
            })
            .unwrap();
    }

    let mut store = RecordingArchiveStore::default();
    // Empty sweep before expiry must not touch the store at all.
    let empty_report = service.run_deletion_job(&scope, 5_000, &mut store).unwrap();
    assert!(empty_report.purged_proof_ids.is_empty());
    assert_eq!(empty_report.purged_exports, 0);
    assert!(store.batch_calls.is_empty());

    // Expiry sweep passes deduplicated export_digests to one purge_archive_batch call.
    let report = service
        .run_deletion_job(&scope, 15_000, &mut store)
        .unwrap();
    assert_eq!(report.purged_proof_ids, vec![p1, p2]);
    assert_eq!(report.purged_exports, 2);
    assert_eq!(store.batch_calls.len(), 1);
    assert_eq!(store.batch_calls[0], (vec![p1, p2], vec![shared_digest]));
}

#[test]
fn purge_scaling_noop_and_targeted_export_invalidation() {
    let scope = positive_scope();
    let mut service = HostedArchiveService::new();
    let total_entries = 10_000_u64;
    let total_exports = 2_000_u64;

    let mut first_proof = [0_u8; 48];
    for seq in 0..total_entries {
        let proof_id = synthetic_proof_id(0x77, seq);
        if seq == 0 {
            first_proof = proof_id;
        }
        // Only seq == 0 expires at 50_000; all others expire far in the future.
        let expires_at_ms = if seq == 0 { 50_000 } else { 1_000_000 + seq };
        seed_synthetic_entry(&mut service, &scope, proof_id, seq, expires_at_ms, false);
    }
    let mut target_export_digest = [0_u8; 48];
    for exp_idx in 0..total_exports {
        let req_id = format!("scale-exp-{exp_idx:05}").into_bytes();
        let proof_id = synthetic_proof_id(0x77, exp_idx);
        let digest = seed_synthetic_export(&mut service, &scope, &req_id, vec![proof_id]);
        if exp_idx == 0 {
            target_export_digest = digest;
        }
    }

    let mut store = RecordingArchiveStore::default();

    // 1. 1,000 no-op purges at now_ms = 10_000 must touch zero store methods and stay fast.
    let noop_iters = 1_000_u32;
    let t0 = std::time::Instant::now();
    for _ in 0..noop_iters {
        let report = service
            .run_deletion_job(&scope, 10_000, &mut store)
            .unwrap();
        assert!(report.purged_proof_ids.is_empty());
        assert_eq!(report.purged_exports, 0);
    }
    let noop_elapsed = t0.elapsed();
    assert!(store.deleted_packages.is_empty());
    assert!(store.deleted_exports.is_empty());

    // 2. Single-entry purge at now_ms = 50_001 invalidates only the single referencing export.
    let t1 = std::time::Instant::now();
    let report = service
        .run_deletion_job(&scope, 50_001, &mut store)
        .unwrap();
    let active_elapsed = t1.elapsed();
    assert_eq!(report.purged_proof_ids, vec![first_proof]);
    assert_eq!(report.purged_exports, 1);
    assert_eq!(store.deleted_packages, vec![first_proof]);
    assert_eq!(store.deleted_exports, vec![target_export_digest]);

    eprintln!(
        "purge_scaling (N={total_entries}, E={total_exports}): {noop_iters}x noop={noop_elapsed:?} ({:?}/call), 1-entry+1-export purge={active_elapsed:?}",
        noop_elapsed / noop_iters
    );
}

#[test]
fn create_export_batches_32_published_package_reads_into_one_store_call() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = RecordingArchiveStore::default();
    let mut selected = BTreeSet::new();

    for seq in 1..=32_u64 {
        let proof_id =
            insert_valid_entry(&mut archive, &mut store.inner, &scope, seq, 256, 101_000);
        assert!(selected.insert(proof_id));
    }
    assert_eq!(selected.len(), 32);

    let req_id = HostedRequestId::new(b"batch-export-32".to_vec()).unwrap();
    let HostOutcome::Accepted(artifact) = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected 32-proof export to succeed");
    };

    assert_eq!(
        store.batch_published_reads, 1,
        "create_export must perform exactly 1 batched read_published_packages call"
    );
    assert_eq!(
        store.single_published_reads, 0,
        "create_export must not fall back to per-proof read_published_package calls"
    );
    assert_eq!(store.last_batch_read_len, 32);
    assert_eq!(
        artifact.receipt.proof_ids,
        selected.iter().copied().collect::<Vec<_>>()
    );
    assert!(verify_export_inventory(&artifact).is_ok());
}

#[test]
fn create_export_metadata_checks_short_circuit_before_batch_store_read() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = RecordingArchiveStore::default();

    let p1 = insert_valid_entry(&mut archive, &mut store.inner, &scope, 100, 128, 101_000);
    let p2 = insert_valid_entry(&mut archive, &mut store.inner, &scope, 101, 128, 101_000);
    let selected = BTreeSet::from([p1, p2]);
    let ordered: Vec<[u8; 48]> = selected.iter().copied().collect();
    let (first, second) = (ordered[0], ordered[1]);

    // Remove the earlier proof's package from storage so a store read would fail with Incomplete.
    store.inner.published.remove(&(scope.clone(), first));

    // Mark the later proof Pending -> must short-circuit with Indeterminate and 0 store reads.
    archive
        .entries
        .get_mut(&scope)
        .unwrap()
        .get_mut(&second)
        .unwrap()
        .state = EntryState::Pending;
    let req_pending = HostedRequestId::new(b"short-circuit-pending".to_vec()).unwrap();
    let outcome = archive
        .create_export(
            caller,
            &req_pending,
            &scope,
            &selected,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Indeterminate));
    assert_eq!(store.batch_published_reads, 0);
    assert_eq!(store.single_published_reads, 0);

    // Mark the later proof expired -> must short-circuit with RetentionExpired and 0 store reads.
    let second_entry = archive
        .entries
        .get_mut(&scope)
        .unwrap()
        .get_mut(&second)
        .unwrap();
    second_entry.state = EntryState::Stored;
    second_entry.expires_at_ms = 500;
    let req_expired = HostedRequestId::new(b"short-circuit-expired".to_vec()).unwrap();
    let outcome = archive
        .create_export(
            caller,
            &req_expired,
            &scope,
            &selected,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::RetentionExpired));
    assert_eq!(store.batch_published_reads, 0);
    assert_eq!(store.single_published_reads, 0);
}
