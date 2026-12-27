use std::time::Instant;

use super::*;
use pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveReadState;

fn read_state_test_scopes() -> (HostedScope, HostedCaller, HostedScopeService) {
    let scope = positive_scope();
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
            HostedGrant::RetentionAdministrator,
        ]),
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::DependencyObjects,
        ]),
        RetentionTerms {
            retention_ms: 100_000,
            cancellation_export_ms: 10_000,
        },
        [8; 48],
    )
    .unwrap();
    let caller = HostedCaller::enrolled(scope.team_id, [11; 16]);
    let mut scopes = HostedScopeService::new();
    assert!(matches!(
        scopes
            .enroll(
                &HostedRequestId::new(b"enroll-read-state".to_vec()).unwrap(),
                preview,
                vec![(
                    caller.principal_id,
                    BTreeSet::from([
                        HostedGrant::EnrolledReader,
                        HostedGrant::EvidenceWriter,
                        HostedGrant::EvidenceReader,
                        HostedGrant::Exporter,
                        HostedGrant::RetentionAdministrator,
                    ]),
                )],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    (scope, caller, scopes)
}

#[allow(clippy::too_many_arguments)]
fn assert_download_parity(
    service: &HostedArchiveService,
    read_state: &HostedArchiveReadState,
    caller: HostedCaller,
    scope: &HostedScope,
    request_id: &HostedRequestId,
    now_ms: u64,
    scopes: &HostedScopeService,
    store: &mut MemArchiveStore,
) {
    let expected = service.download_export(caller, scope, request_id, now_ms, scopes, store);
    let actual = read_state.download_export(caller, scope, request_id, now_ms, scopes, store);
    assert_eq!(
        actual,
        expected,
        "download_export parity mismatch at now_ms={now_ms} for request {:?}",
        request_id.as_bytes()
    );
}

#[test]
fn read_state_delta_parity_matches_hosted_archive_service_across_all_transitions() {
    let (scope, caller, scopes) = read_state_test_scopes();
    let unauth_caller = HostedCaller::enrolled(scope.team_id, [99; 16]);

    let mut service = HostedArchiveService::new();
    service.enable_delta_capture();
    let mut store = MemArchiveStore::default();

    // 1. RetainStored for p1 (expires 10_000) and p2 (expires 20_000).
    let p1 = insert_valid_entry(&mut service, &mut store, &scope, 40, 512, 10_000);
    let p2 = insert_valid_entry(&mut service, &mut store, &scope, 41, 512, 20_000);
    // Sync initial seed via from_service (insert_valid_entry mutates entries directly).
    let mut read_state = HostedArchiveReadState::from_service(&service);
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    // 2. RetainPending + ReconcileArchive via deltas.
    let p3 = [0x43; 48];
    let pending_delta = HostedArchiveDelta::RetainPending {
        scope: scope.clone(),
        request_id: b"pending-req-1".to_vec(),
        input_digest: [0x11; 48],
        package_digest: [0x12; 48],
        package_len: 256,
        intake_time_ms: 1_000,
        expires_at_ms: 30_000,
        receipt: ArchiveReceipt {
            proof_id: p3,
            proof_digest: [0x13; 48],
            inventory_revision: 3,
            package_digest: [0x12; 48],
            expires_at_ms: 30_000,
        },
    };
    service.apply_delta(&pending_delta).unwrap();
    read_state.apply_delta(&pending_delta).unwrap();
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    let reconcile_delta = HostedArchiveDelta::ReconcileArchive {
        scope: scope.clone(),
        proof_id: p3,
    };
    service.apply_delta(&reconcile_delta).unwrap();
    read_state.apply_delta(&reconcile_delta).unwrap();
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    // 3. Create two exports: exp_12 covers p1 & p2, exp_2 covers only p2.
    service.clear_pending_deltas();
    let exp_12_req = HostedRequestId::new(b"rs-exp-12".to_vec()).unwrap();
    let HostOutcome::Accepted(exp_12) = service
        .create_export(
            caller,
            &exp_12_req,
            &scope,
            &BTreeSet::from([p1, p2]),
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap()
    else {
        panic!("expected exp_12 creation to succeed");
    };
    for delta in &service.take_deltas() {
        read_state.apply_delta(delta).unwrap();
    }
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    let exp_2_req = HostedRequestId::new(b"rs-exp-2".to_vec()).unwrap();
    let HostOutcome::Accepted(exp_2) = service
        .create_export(
            caller,
            &exp_2_req,
            &scope,
            &BTreeSet::from([p2]),
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap()
    else {
        panic!("expected exp_2 creation to succeed");
    };
    for delta in &service.take_deltas() {
        read_state.apply_delta(delta).unwrap();
    }
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    let missing_req = HostedRequestId::new(b"rs-missing".to_vec()).unwrap();

    // Check parity across authorized, unauthorized, missing, and expiry boundaries.
    for now_ms in [1_000, 10_000, 10_001, 20_000, 20_001] {
        assert_download_parity(
            &service,
            &read_state,
            caller,
            &scope,
            &exp_12_req,
            now_ms,
            &scopes,
            &mut store,
        );
        assert_download_parity(
            &service,
            &read_state,
            caller,
            &scope,
            &exp_2_req,
            now_ms,
            &scopes,
            &mut store,
        );
        assert_download_parity(
            &service,
            &read_state,
            unauth_caller,
            &scope,
            &exp_12_req,
            now_ms,
            &scopes,
            &mut store,
        );
        assert_download_parity(
            &service,
            &read_state,
            caller,
            &scope,
            &missing_req,
            now_ms,
            &scopes,
            &mut store,
        );
    }

    // 4. Cancel scope at t=5_000 -> export_cutoff_ms = 15_000.
    let HostOutcome::Accepted(cancel) = service
        .cancel_service(caller, &scope, 5_000, &scopes)
        .unwrap()
    else {
        panic!("expected cancel_service to succeed");
    };
    assert_eq!(cancel.export_cutoff_ms, 15_000);
    for delta in &service.take_deltas() {
        read_state.apply_delta(delta).unwrap();
    }
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    for now_ms in [5_000, 15_000, 15_001] {
        assert_download_parity(
            &service,
            &read_state,
            caller,
            &scope,
            &exp_2_req,
            now_ms,
            &scopes,
            &mut store,
        );
    }

    // 5. No-op deletion job at t=10_000 (inclusive boundary).
    let noop = service
        .run_deletion_job(&scope, 10_000, &mut store)
        .unwrap();
    assert!(noop.purged_proof_ids.is_empty());
    for delta in &service.take_deltas() {
        read_state.apply_delta(delta).unwrap();
    }
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    // 6. Deletion job at t=12_000 purges p1 and invalidates exp_12, leaving exp_2 intact.
    let del = service
        .run_deletion_job(&scope, 12_000, &mut store)
        .unwrap();
    assert_eq!(del.purged_proof_ids, vec![p1]);
    assert_eq!(del.purged_exports, 1);
    for delta in &service.take_deltas() {
        read_state.apply_delta(delta).unwrap();
    }
    assert_eq!(read_state, HostedArchiveReadState::from_service(&service));

    for now_ms in [12_000, 15_000, 15_001] {
        assert_download_parity(
            &service,
            &read_state,
            caller,
            &scope,
            &exp_12_req,
            now_ms,
            &scopes,
            &mut store,
        );
        assert_download_parity(
            &service,
            &read_state,
            caller,
            &scope,
            &exp_2_req,
            now_ms,
            &scopes,
            &mut store,
        );
    }

    // 7. SHA-384 tamper rejection parity on exp_2.
    let _ = exp_12;
    store
        .exports
        .get_mut(&(scope.clone(), exp_2.receipt.export_digest))
        .unwrap()[0] ^= 0xff;
    let tampered =
        read_state.download_export(caller, &scope, &exp_2_req, 12_000, &scopes, &mut store);
    assert!(matches!(tampered, HostOutcome::Incomplete));
    assert_download_parity(
        &service,
        &read_state,
        caller,
        &scope,
        &exp_2_req,
        12_000,
        &scopes,
        &mut store,
    );
}

fn synthetic_proof_id(idx: u64) -> [u8; 48] {
    let mut id = [0u8; 48];
    id[..8].copy_from_slice(&idx.to_be_bytes());
    id[8] = 0xAB;
    id
}

fn seed_service_and_read_state(
    count: u64,
) -> (HostedScope, HostedArchiveService, HostedArchiveReadState) {
    let scope = positive_scope();
    let mut service = HostedArchiveService::new();
    let mut read_state = HostedArchiveReadState::new();
    for i in 1..=count {
        let proof_id = synthetic_proof_id(i);
        let delta = HostedArchiveDelta::RetainStored {
            scope: scope.clone(),
            request_id: format!("req-{i}").into_bytes(),
            input_digest: proof_id,
            package_digest: proof_id,
            package_len: 1024,
            intake_time_ms: 1_000,
            expires_at_ms: 100_000 + i,
            receipt: ArchiveReceipt {
                proof_id,
                proof_digest: proof_id,
                inventory_revision: i,
                package_digest: proof_id,
                expires_at_ms: 100_000 + i,
            },
        };
        service.apply_delta(&delta).unwrap();
        read_state.apply_delta(&delta).unwrap();
    }
    (scope, service, read_state)
}

#[test]
fn read_state_benchmark_10k_entries_incremental_delta_vs_full_service_clone() {
    let rounds = 40_u64;
    for total_entries in [1_000_u64, 10_000_u64] {
        let (scope, service, mut read_state) = seed_service_and_read_state(total_entries);

        let clone_start = Instant::now();
        for _ in 0..rounds {
            let cloned = std::hint::black_box(service.clone());
            drop(cloned);
        }
        let clone_avg_us = clone_start.elapsed().as_micros() as f64 / rounds as f64;

        let delta_start = Instant::now();
        for r in 1..=rounds {
            let id = synthetic_proof_id(total_entries + r);
            let delta = HostedArchiveDelta::RetainStored {
                scope: scope.clone(),
                request_id: format!("bench-req-{total_entries}-{r}").into_bytes(),
                input_digest: id,
                package_digest: id,
                package_len: 1024,
                intake_time_ms: 1_000,
                expires_at_ms: 500_000 + r,
                receipt: ArchiveReceipt {
                    proof_id: id,
                    proof_digest: id,
                    inventory_revision: total_entries + r,
                    package_digest: id,
                    expires_at_ms: 500_000 + r,
                },
            };
            read_state.apply_delta(&delta).unwrap();
        }
        let delta_avg_us = delta_start.elapsed().as_micros() as f64 / rounds as f64;

        eprintln!(
            "BENCH hosted_archive_read_state entries={total_entries} full_service_clone_avg_us={clone_avg_us:.1} incremental_delta_avg_us={delta_avg_us:.1} speedup={:.1}x",
            clone_avg_us / delta_avg_us.max(0.001)
        );
        if total_entries >= 10_000 {
            assert!(
                delta_avg_us * 10.0 < clone_avg_us,
                "expected incremental delta ({delta_avg_us:.1}us) to be >10x faster than full HostedArchiveService::clone ({clone_avg_us:.1}us) at {total_entries} entries"
            );
        }
    }
}
