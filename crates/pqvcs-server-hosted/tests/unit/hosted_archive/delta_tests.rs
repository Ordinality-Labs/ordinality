use super::*;

#[test]
fn lifecycle_delta_replay_matches_direct_execution_bit_for_bit() {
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
                &HostedRequestId::new(b"enroll-delta".to_vec()).unwrap(),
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
    let mut direct = HostedArchiveService::new();
    direct.enable_delta_capture();
    let mut store = MemArchiveStore::default();
    let mut journal: Vec<Vec<u8>> = Vec::new();

    // 1. Retain two proof sets (via direct RetainStored deltas).
    let p1 = insert_valid_entry(&mut direct, &mut store, &scope, 30, 1024, 10_000);
    let p2 = insert_valid_entry(&mut direct, &mut store, &scope, 31, 1024, 20_000);
    // Seed replayed from the same initial entries via checkpoint, then test
    // all high-level operations (export, cancel, deletion job, no-op deletion).
    let base_checkpoint = direct.encode_checkpoint().unwrap();

    // 2. Create export covering p1 and p2.
    let exp_req = HostedRequestId::new(b"delta-exp-1".to_vec()).unwrap();
    let selected = BTreeSet::from([p1, p2]);
    let HostOutcome::Accepted(created) = direct
        .create_export(
            caller, &exp_req, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected export creation to succeed");
    };
    journal.push(HostedArchiveService::encode_deltas(&direct.take_deltas()).unwrap());

    // 3. Cancel scope.
    let HostOutcome::Accepted(cancel_receipt) = direct
        .cancel_service(caller, &scope, 2_000, &scopes)
        .unwrap()
    else {
        panic!("expected cancel_service to succeed");
    };
    assert_eq!(cancel_receipt.cancelled_at_ms, 2_000);
    journal.push(HostedArchiveService::encode_deltas(&direct.take_deltas()).unwrap());

    // 4. No-op deletion job (before expiry) produces valid non-empty 0-delta record.
    let noop_report = direct.run_deletion_job(&scope, 5_000, &mut store).unwrap();
    assert!(noop_report.purged_proof_ids.is_empty());
    let noop_bytes = HostedArchiveService::encode_deltas(&direct.take_deltas()).unwrap();
    assert!(!noop_bytes.is_empty());
    journal.push(noop_bytes);

    // 5. Expiry deletion job purges p1 and invalidates the export.
    let del_report = direct.run_deletion_job(&scope, 15_000, &mut store).unwrap();
    assert_eq!(del_report.purged_proof_ids, vec![p1]);
    assert_eq!(del_report.purged_exports, 1);
    journal.push(HostedArchiveService::encode_deltas(&direct.take_deltas()).unwrap());

    // Replay checkpoint + all delta records onto a fresh reducer.
    let mut replayed = HostedArchiveService::decode_checkpoint(&base_checkpoint).unwrap();
    for raw in &journal {
        let deltas = HostedArchiveService::decode_deltas(raw).unwrap();
        for delta in &deltas {
            replayed.apply_delta(delta).unwrap();
        }
    }

    assert_eq!(
        direct.encode_state_snapshot().unwrap(),
        replayed.encode_state_snapshot().unwrap(),
        "replayed reducer snapshot must be bit-for-bit identical to direct execution"
    );
    assert_eq!(
        direct.mutation_count(&scope),
        replayed.mutation_count(&scope)
    );
    assert_eq!(direct.audit_operations(), replayed.audit_operations());
    assert_eq!(
        direct.deletion_marker_times(&scope, p1),
        replayed.deletion_marker_times(&scope, p1)
    );
    assert_eq!(
        direct.archived_package_len(&scope, p2),
        replayed.archived_package_len(&scope, p2)
    );
    // Also verify RetainPending + ReconcileArchive + RetainStored delta roundtrip.
    let mut pending_direct = HostedArchiveService::new();
    let pending_receipt = ArchiveReceipt {
        proof_id: [0x44; 48],
        proof_digest: [0x45; 48],
        inventory_revision: 1,
        package_digest: [0x46; 48],
        expires_at_ms: 50_000,
    };
    let pending_deltas = vec![
        HostedArchiveDelta::RetainPending {
            scope: scope.clone(),
            request_id: b"pending-req".to_vec(),
            input_digest: [0x47; 48],
            package_digest: [0x46; 48],
            package_len: 512,
            intake_time_ms: 1_000,
            expires_at_ms: 50_000,
            receipt: pending_receipt.clone(),
        },
        HostedArchiveDelta::ReconcileArchive {
            scope: scope.clone(),
            proof_id: [0x44; 48],
        },
        HostedArchiveDelta::RetainStored {
            scope: scope.clone(),
            request_id: b"stored-req".to_vec(),
            input_digest: [0x48; 48],
            package_digest: [0x49; 48],
            package_len: 1024,
            intake_time_ms: 2_000,
            expires_at_ms: 60_000,
            receipt: ArchiveReceipt {
                proof_id: [0x4a; 48],
                proof_digest: [0x4b; 48],
                inventory_revision: 2,
                package_digest: [0x49; 48],
                expires_at_ms: 60_000,
            },
        },
    ];
    let encoded_batch = HostedArchiveService::encode_deltas(&pending_deltas).unwrap();
    let decoded_batch = HostedArchiveService::decode_deltas(&encoded_batch).unwrap();
    assert_eq!(decoded_batch, pending_deltas);
    for d in &decoded_batch {
        pending_direct.apply_delta(d).unwrap();
    }
    assert_eq!(pending_direct.mutation_count(&scope), 2);
    assert_eq!(
        pending_direct.audit_operations(),
        &["archive-reconcile".to_owned(), "archive-retain".to_owned()]
    );
    // Roundtrip the resulting state through v2 snapshot decode to verify all invariants.
    let snap = pending_direct.encode_state_snapshot().unwrap();
    let decoded_snap = HostedArchiveService::decode_state_snapshot(&snap).unwrap();
    assert_eq!(decoded_snap.encode_state_snapshot().unwrap(), snap);
    let _ = created;
}

#[test]
fn audit_list_stays_bounded_above_65536_mutations_and_decodes_cleanly() {
    let (_, scope, _) = scope_service();
    let mut service = HostedArchiveService::new();
    for _ in 0..70_000_u64 {
        service.record_mutation(&scope, "archive-retain");
    }
    assert_eq!(service.mutation_count(&scope), 70_000);
    assert_eq!(service.audit_operations().len(), MAX_AUDIT_OPERATIONS);
    let snapshot = service.encode_state_snapshot().unwrap();
    let restored = HostedArchiveService::decode_state_snapshot(&snapshot).unwrap();
    assert_eq!(restored.mutation_count(&scope), 70_000);
    assert_eq!(restored.audit_operations().len(), MAX_AUDIT_OPERATIONS);
}
