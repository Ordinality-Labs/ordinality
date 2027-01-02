use std::sync::OnceLock;

use pqvcs_server_hosted_runtime::hosted_archive::archive_object_decode_count;
use pqvcs_server_proofs_change::change_proof::change_proof_bundle_read_count;

use super::{
    decode_state_snapshot, encode_archive_package, encode_export_package, encode_state_snapshot,
    insert_valid_entry, scope_service, self_contained_proof_bytes_with_seq, sha384, u64_len,
    verify_export_inventory, ArchiveEntry, ArchiveObjectKind, ArchiveReceipt, ArchivedObject,
    ArchivedProofSet, BTreeSet, EntryState, EvidenceClass, HostOutcome, HostedArchiveError,
    HostedArchiveService, HostedArchiveStore, HostedRequestId, MemArchiveStore, POSITIVE_PROOF,
};

fn insert_raw_package_entry(
    archive: &mut HostedArchiveService,
    store: &mut MemArchiveStore,
    scope: &pqvcs_wire::hosted_enrollment::HostedScope,
    proof_id: [u8; 48],
    inventory_revision: u64,
    expires_at_ms: u64,
    pkg: &[u8],
) {
    let pkg_digest = sha384(pkg);
    let pkg_len = u64_len(pkg.len()).unwrap();
    store
        .publish_package_no_replace(scope, &proof_id, pkg)
        .unwrap();
    archive.entries.entry(scope.clone()).or_default().insert(
        proof_id,
        ArchiveEntry {
            state: EntryState::Stored,
            input_digest: sha384(&inventory_revision.to_le_bytes()),
            package_digest: pkg_digest,
            package_len: pkg_len,
            intake_time_ms: 1_000,
            expires_at_ms,
            receipt: ArchiveReceipt {
                proof_id,
                proof_digest: [9; 48],
                inventory_revision,
                package_digest: pkg_digest,
                expires_at_ms,
            },
            closure_roots: OnceLock::new(),
        },
    );
}

fn build_proof_set(
    scope: &pqvcs_wire::hosted_enrollment::HostedScope,
    seq: u64,
    inventory_revision: u64,
    evaluation_time_ms: Option<u64>,
    object_roots: Vec<String>,
    dep_name: &str,
    proof_name: &str,
) -> ArchivedProofSet {
    let proof_bytes = self_contained_proof_bytes_with_seq(seq);
    let proof_id = sha384(&proof_bytes);
    let dep_bytes = vec![(seq & 0xff) as u8; 1024];
    let dep_id = sha384(&dep_bytes);
    let mut objects = vec![
        ArchivedObject {
            name: dep_name.to_owned(),
            kind: ArchiveObjectKind::Dependency,
            class: EvidenceClass::DependencyObjects,
            object_id: dep_id,
            bytes: dep_bytes,
        },
        ArchivedObject {
            name: proof_name.to_owned(),
            kind: ArchiveObjectKind::Proof,
            class: EvidenceClass::AcceptedProofBytes,
            object_id: proof_id,
            bytes: proof_bytes,
        },
    ];
    objects.sort_by(|left, right| left.name.cmp(&right.name));
    ArchivedProofSet {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_id,
        proof_digest: [9; 48],
        inventory_revision,
        intake_time_ms: 1_000,
        expires_at_ms: 101_000,
        evaluation_time_ms,
        object_roots,
        objects,
    }
}

#[test]
fn spliced_export_matches_encode_export_package_bit_for_bit_and_verifies() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();

    let ps1 = build_proof_set(
        &scope,
        101,
        1,
        Some(1_500),
        vec![
            "objects/root-a.bin".to_owned(),
            "objects/root-b.bin".to_owned(),
        ],
        "objects/p101-a-dep.bin",
        "objects/p101-z-proof.ocp",
    );
    let ps2 = build_proof_set(
        &scope,
        102,
        2,
        None,
        Vec::new(),
        "objects/p102-z-dep.bin",
        "objects/p102-a-proof.ocp",
    );
    let pkg1 = encode_archive_package(&ps1).unwrap();
    let pkg2 = encode_archive_package(&ps2).unwrap();
    insert_raw_package_entry(
        &mut archive,
        &mut store,
        &scope,
        ps1.proof_id,
        1,
        101_000,
        &pkg1,
    );
    insert_raw_package_entry(
        &mut archive,
        &mut store,
        &scope,
        ps2.proof_id,
        2,
        101_000,
        &pkg2,
    );

    let selected = BTreeSet::from([ps1.proof_id, ps2.proof_id]);
    let req_id = HostedRequestId::new(b"export-bit-for-bit-parity".to_vec()).unwrap();
    let HostOutcome::Accepted(artifact) = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected spliced create_export to succeed");
    };

    // Build reference export bytes using the canonical encode_export_package in BTreeSet proof_id order.
    let expected_sets = if ps1.proof_id < ps2.proof_id {
        vec![ps1, ps2]
    } else {
        vec![ps2, ps1]
    };
    let expected_bytes =
        encode_export_package(artifact.receipt.export_revision, &expected_sets).unwrap();
    let expected_digest = sha384(&expected_bytes);

    assert_eq!(
        artifact.bytes, expected_bytes,
        "spliced export bytes must match encode_export_package bit-for-bit"
    );
    assert_eq!(
        artifact.receipt.export_digest, expected_digest,
        "streaming SHA-384 export digest must match sha384(&bytes)"
    );
    assert_eq!(
        artifact.bytes.len(),
        artifact.bytes.capacity(),
        "pre-sized export buffer must have exact capacity with zero reallocations"
    );
    assert!(
        verify_export_inventory(&artifact).is_ok(),
        "verify_export_inventory must accept spliced export"
    );
}

#[test]
fn create_export_lazily_populates_closure_roots_after_v2_snapshot_restore() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let p1 = insert_valid_entry(&mut archive, &mut store, &scope, 201, 2048, 101_000);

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
        "v2 snapshot restore must leave closure_roots unpopulated"
    );

    let before_decodes = archive_object_decode_count();
    let before_reads = change_proof_bundle_read_count();
    let selected = BTreeSet::from([p1]);
    let req_id = HostedRequestId::new(b"export-after-restore-direct".to_vec()).unwrap();
    let HostOutcome::Accepted(artifact) = restored
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected create_export after v2 snapshot restore to succeed");
    };
    assert_eq!(
        archive_object_decode_count(),
        before_decodes,
        "create_export after restore must not invoke per-object decode_object"
    );
    assert_eq!(
        change_proof_bundle_read_count(),
        before_reads,
        "create_export after restore must not invoke read_change_proof_bundle"
    );
    assert!(verify_export_inventory(&artifact).is_ok());
    assert!(
        restored
            .entries
            .get(&scope)
            .and_then(|m| m.get(&p1))
            .unwrap()
            .closure_roots
            .get()
            .is_some(),
        "create_export must lazily populate closure_roots from the borrowed proof slice"
    );
}

#[test]
fn create_export_rejects_malformed_framing_and_distinguishes_duplicate_scopes() {
    let (scopes, scope, caller) = scope_service();

    // 1. Trailing bytes on a digest-matching archive package -> HostOutcome::Incomplete.
    {
        let mut archive = HostedArchiveService::new();
        let mut store = MemArchiveStore::default();
        let ps = build_proof_set(
            &scope,
            301,
            1,
            None,
            Vec::new(),
            "objects/p301-dep.bin",
            "objects/p301-proof.ocp",
        );
        let mut pkg = encode_archive_package(&ps).unwrap();
        pkg.push(0x42);
        insert_raw_package_entry(
            &mut archive,
            &mut store,
            &scope,
            ps.proof_id,
            1,
            101_000,
            &pkg,
        );
        let selected = BTreeSet::from([ps.proof_id]);
        let req_id = HostedRequestId::new(b"export-trailing".to_vec()).unwrap();
        let outcome = archive
            .create_export(
                caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Incomplete));
    }

    // 2. Truncated archive package -> HostOutcome::Incomplete.
    {
        let mut archive = HostedArchiveService::new();
        let mut store = MemArchiveStore::default();
        let ps = build_proof_set(
            &scope,
            302,
            1,
            None,
            Vec::new(),
            "objects/p302-dep.bin",
            "objects/p302-proof.ocp",
        );
        let mut pkg = encode_archive_package(&ps).unwrap();
        pkg.truncate(40);
        insert_raw_package_entry(
            &mut archive,
            &mut store,
            &scope,
            ps.proof_id,
            1,
            101_000,
            &pkg,
        );
        let selected = BTreeSet::from([ps.proof_id]);
        let req_id = HostedRequestId::new(b"export-truncated".to_vec()).unwrap();
        let outcome = archive
            .create_export(
                caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Incomplete));
    }

    // 3. Unsorted object names -> HostOutcome::Incomplete.
    {
        let mut archive = HostedArchiveService::new();
        let mut store = MemArchiveStore::default();
        let mut ps = build_proof_set(
            &scope,
            303,
            1,
            None,
            Vec::new(),
            "objects/p303-a-dep.bin",
            "objects/p303-z-proof.ocp",
        );
        ps.objects.reverse();
        let pkg = encode_archive_package(&ps).unwrap();
        insert_raw_package_entry(
            &mut archive,
            &mut store,
            &scope,
            ps.proof_id,
            1,
            101_000,
            &pkg,
        );
        let selected = BTreeSet::from([ps.proof_id]);
        let req_id = HostedRequestId::new(b"export-unsorted".to_vec()).unwrap();
        let outcome = archive
            .create_export(
                caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Incomplete));
    }

    // 4. Intra-package duplicate names (case-insensitive) -> HostOutcome::Incomplete.
    {
        let mut archive = HostedArchiveService::new();
        let mut store = MemArchiveStore::default();
        let ps = build_proof_set(
            &scope,
            304,
            1,
            None,
            Vec::new(),
            "objects/SameName.bin",
            "objects/samename.bin",
        );
        let pkg = encode_archive_package(&ps).unwrap();
        insert_raw_package_entry(
            &mut archive,
            &mut store,
            &scope,
            ps.proof_id,
            1,
            101_000,
            &pkg,
        );
        let selected = BTreeSet::from([ps.proof_id]);
        let req_id = HostedRequestId::new(b"export-intra-dup".to_vec()).unwrap();
        let outcome = archive
            .create_export(
                caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Incomplete));
    }

    // 5. Missing closure objects -> HostOutcome::Incomplete.
    {
        let mut archive = HostedArchiveService::new();
        let mut store = MemArchiveStore::default();
        let proof_bytes = POSITIVE_PROOF.to_vec();
        let proof_id = sha384(&proof_bytes);
        let ps = ArchivedProofSet {
            scope: scope.clone(),
            target: scope.target.clone(),
            proof_id,
            proof_digest: [9; 48],
            inventory_revision: 1,
            intake_time_ms: 1_000,
            expires_at_ms: 101_000,
            evaluation_time_ms: None,
            object_roots: Vec::new(),
            objects: vec![ArchivedObject {
                name: "objects/missing-closure.ocp".to_owned(),
                kind: ArchiveObjectKind::Proof,
                class: EvidenceClass::AcceptedProofBytes,
                object_id: proof_id,
                bytes: proof_bytes,
            }],
        };
        let pkg = encode_archive_package(&ps).unwrap();
        insert_raw_package_entry(&mut archive, &mut store, &scope, proof_id, 1, 101_000, &pkg);
        let selected = BTreeSet::from([proof_id]);
        let req_id = HostedRequestId::new(b"export-missing-closure".to_vec()).unwrap();
        let outcome = archive
            .create_export(
                caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
            )
            .unwrap();
        assert!(matches!(outcome, HostOutcome::Incomplete));
    }

    // 6. Cross-proof duplicate object name (case-insensitive) -> MalformedInput("duplicate object name").
    {
        let mut archive = HostedArchiveService::new();
        let mut store = MemArchiveStore::default();
        let ps1 = build_proof_set(
            &scope,
            305,
            1,
            None,
            Vec::new(),
            "objects/Shared.bin",
            "objects/p305-proof.ocp",
        );
        let ps2 = build_proof_set(
            &scope,
            306,
            2,
            None,
            Vec::new(),
            "objects/shared.bin",
            "objects/p306-proof.ocp",
        );
        let pkg1 = encode_archive_package(&ps1).unwrap();
        let pkg2 = encode_archive_package(&ps2).unwrap();
        insert_raw_package_entry(
            &mut archive,
            &mut store,
            &scope,
            ps1.proof_id,
            1,
            101_000,
            &pkg1,
        );
        insert_raw_package_entry(
            &mut archive,
            &mut store,
            &scope,
            ps2.proof_id,
            2,
            101_000,
            &pkg2,
        );
        let selected = BTreeSet::from([ps1.proof_id, ps2.proof_id]);
        let req_id = HostedRequestId::new(b"export-cross-dup".to_vec()).unwrap();
        let err = archive
            .create_export(
                caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                HostedArchiveError::MalformedInput("duplicate object name")
            ),
            "cross-proof duplicate object name must return MalformedInput, got {err:?}"
        );
    }
}

#[test]
fn create_export_never_invokes_per_object_decode_or_bundle_reread() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let mut selected = BTreeSet::new();
    for seq in 401..=404_u64 {
        let id = insert_valid_entry(&mut archive, &mut store, &scope, seq, 4096, 101_000);
        let _ = archive
            .entries
            .get(&scope)
            .and_then(|m| m.get(&id))
            .unwrap()
            .closure_roots
            .set(BTreeSet::new());
        selected.insert(id);
    }

    let before_decodes = archive_object_decode_count();
    let before_reads = change_proof_bundle_read_count();
    let req_id = HostedRequestId::new(b"export-zero-decode-regression".to_vec()).unwrap();
    let HostOutcome::Accepted(artifact) = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected create_export to succeed");
    };
    assert_eq!(
        archive_object_decode_count(),
        before_decodes,
        "create_export must never invoke per-object decode_object"
    );
    assert_eq!(
        change_proof_bundle_read_count(),
        before_reads,
        "create_export must never invoke read_change_proof_bundle"
    );
    assert_eq!(artifact.bytes.len(), artifact.bytes.capacity());

    // Sanity check that decode_object counter is live when read_proof_set runs.
    let first_id = *selected.iter().next().unwrap();
    let HostOutcome::Accepted(_) =
        archive.read_proof_set(caller, &scope, first_id, 1_000, &scopes, &mut store)
    else {
        panic!("expected read_proof_set to succeed");
    };
    assert!(
        archive_object_decode_count() > before_decodes,
        "read_proof_set should exercise decode_object and advance the counter"
    );
}

#[test]
#[ignore = "manual 32-proof 64 MiB export latency benchmark"]
fn benchmark_export_create_32_proofs_64_mib() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let mut proof_ids = BTreeSet::new();
    // 32 proofs * ~2 MiB each (~63.5 MiB total, within MAX_EXPORT_AGGREGATE_BYTES = 64 MiB)
    let dep_bytes = 2 * 1024 * 1024 - 16 * 1024;
    for seq in 1..=32_u64 {
        let id = insert_valid_entry(&mut archive, &mut store, &scope, seq, dep_bytes, 101_000);
        let _ = archive
            .entries
            .get(&scope)
            .and_then(|m| m.get(&id))
            .unwrap()
            .closure_roots
            .set(BTreeSet::new());
        proof_ids.insert(id);
    }
    let req_id = HostedRequestId::new(b"bench-export-64mib".to_vec()).unwrap();

    let t0 = std::time::Instant::now();
    let created = archive
        .create_export(
            caller, &req_id, &scope, &proof_ids, 1_000, &scopes, &mut store,
        )
        .unwrap();
    let create_elapsed = t0.elapsed();
    let HostOutcome::Accepted(artifact) = created else {
        panic!("expected 64 MiB export creation to be accepted");
    };
    eprintln!(
        "64 MiB (32 proofs) export benchmark: create={create_elapsed:?}, aggregate_bytes={}, export_len={}, export_cap={}",
        artifact.receipt.aggregate_bytes,
        artifact.bytes.len(),
        artifact.bytes.capacity()
    );
}
