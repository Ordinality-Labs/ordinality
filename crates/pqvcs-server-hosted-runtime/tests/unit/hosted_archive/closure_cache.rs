use super::{
    decode_state_snapshot, encode_state_snapshot, insert_valid_entry, object_closure_incomplete,
    scope_service, self_contained_proof_bytes, sha384, ArchiveObjectKind, ArchivedObject, BTreeSet,
    EvidenceClass, HostOutcome, HostedArchiveError, HostedArchiveService, HostedRequestId,
    MemArchiveStore,
};

#[test]
fn cached_closure_roots_avoid_read_change_proof_bundle_on_read_export_and_restore() {
    use pqvcs_server_proofs_change::offline_bundle::change_proof_bundle_read_count;

    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let p1 = insert_valid_entry(&mut archive, &mut store, &scope, 30, 1024, 101_000);
    // Pre-populate closure_roots as retain_proof_set does.
    let _ = archive
        .entries
        .get(&scope)
        .and_then(|m| m.get(&p1))
        .unwrap()
        .closure_roots
        .set(BTreeSet::new());

    let before = change_proof_bundle_read_count();
    let HostOutcome::Accepted(_read_back) =
        archive.read_proof_set(caller, &scope, p1, 1_000, &scopes, &mut store)
    else {
        panic!("expected cached read_proof_set to succeed");
    };
    assert_eq!(
        change_proof_bundle_read_count(),
        before,
        "cached read_proof_set must not invoke read_change_proof_bundle"
    );

    let selected = BTreeSet::from([p1]);
    let req_id = HostedRequestId::new(b"export-cached-closure".to_vec()).unwrap();
    let HostOutcome::Accepted(_artifact) = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected cached create_export to succeed");
    };
    assert_eq!(
        change_proof_bundle_read_count(),
        before,
        "cached create_export must not invoke read_change_proof_bundle"
    );

    // After v2 snapshot restore, closure_roots starts empty and is lazily
    // populated via extract_checked_object_closure_roots without invoking
    // read_change_proof_bundle.
    let snapshot = encode_state_snapshot(&archive).unwrap();
    let mut restored = decode_state_snapshot(&snapshot).unwrap();
    assert!(
        restored
            .entries
            .get(&scope)
            .and_then(|m| m.get(&p1))
            .unwrap()
            .closure_roots
            .get()
            .is_none(),
        "restored v2 snapshot entry starts with unpopulated closure_roots"
    );
    let HostOutcome::Accepted(_) =
        restored.read_proof_set(caller, &scope, p1, 1_000, &scopes, &mut store)
    else {
        panic!("expected restored read_proof_set to succeed");
    };
    assert!(
        restored
            .entries
            .get(&scope)
            .and_then(|m| m.get(&p1))
            .unwrap()
            .closure_roots
            .get()
            .is_some(),
        "first verified read after restore must lazily populate closure_roots"
    );
    let req_id2 = HostedRequestId::new(b"export-restored-closure".to_vec()).unwrap();
    let HostOutcome::Accepted(_) = restored
        .create_export(
            caller, &req_id2, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected restored create_export to succeed");
    };
    assert_eq!(
        change_proof_bundle_read_count(),
        before,
        "restored read_proof_set and create_export must never invoke read_change_proof_bundle"
    );
}

#[test]
fn object_closure_incomplete_rejects_malformed_and_bad_digest_envelopes() {
    let proof_bytes = self_contained_proof_bytes();

    // Malformed / truncated envelope.
    let bad_objects = vec![ArchivedObject {
        name: "objects/bad.ocp".to_owned(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: sha384(&proof_bytes[..32]),
        bytes: proof_bytes[..32].to_vec(),
    }];
    assert!(matches!(
        object_closure_incomplete(&bad_objects),
        Err(HostedArchiveError::ProofRefused(_))
    ));

    // Corrupted transport_digest.
    let mut bad_digest = proof_bytes;
    let last = bad_digest.len() - 1;
    bad_digest[last] ^= 0xff;
    let bad_digest_objects = vec![ArchivedObject {
        name: "objects/bad-digest.ocp".to_owned(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: sha384(&bad_digest),
        bytes: bad_digest,
    }];
    assert!(matches!(
        object_closure_incomplete(&bad_digest_objects),
        Err(HostedArchiveError::ProofRefused(_))
    ));
}
