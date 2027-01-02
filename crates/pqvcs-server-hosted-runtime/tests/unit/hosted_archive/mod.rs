use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64};
use pqvcs_server_hosted_runtime::hosted_archive::{
    decode_export_package, decode_state_snapshot, encode_archive_package, encode_export_package,
    encode_state_snapshot, intake_input_digest, object_closure_incomplete, u64_len, update_n,
    verify_archive_inventory, verify_export_inventory, ArchiveEntry, ArchiveObjectInput,
    ArchiveObjectKind, ArchiveReceipt, ArchivedObject, ArchivedProofSet, DeletionMarker,
    EntryState, HostedArchiveDelta, HostedArchiveError, HostedArchiveService, HostedArchiveStore,
    ProofSetInput, INTAKE_INPUT_TAG, MAX_AUDIT_OPERATIONS, STATE_SNAPSHOT_V2_TAG,
};
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::{
    decode as decode_change_proof, encode as encode_change_proof, PccValue, RecordKind,
};
use pqvcs_server_proofs_change::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_wire::sha384;
use std::collections::{BTreeMap, BTreeSet};

const POSITIVE_PROOF: &[u8] =
    include_bytes!("../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

fn arr16(bytes: &[u8]) -> [u8; 16] {
    bytes.try_into().expect("16-byte proof field")
}

fn positive_scope() -> HostedScope {
    let envelope = decode_change_proof(POSITIVE_PROOF).expect("positive fixture decodes");
    let header = envelope.record(RecordKind::Header).expect("header");
    let repository = envelope.record(RecordKind::Repository).expect("repository");
    let publication = envelope
        .record(RecordKind::Publication)
        .expect("publication");
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new(
            arr16(repository.bytes(2).expect("repository id")),
            header.uint(4).expect("format"),
            header.bytes(5).expect("hash algorithm").to_vec(),
            header.bytes(6).expect("signature profile").to_vec(),
        )
        .expect("repository identity"),
        arr16(repository.bytes(3).expect("authority journal")),
        arr16(repository.bytes(4).expect("target log")),
        publication.bytes(2).expect("publication target").to_vec(),
    )
    .expect("hosted scope")
}

fn scope_service() -> (HostedScopeService, HostedScope, HostedCaller) {
    let scope = positive_scope();
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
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
    let mut service = HostedScopeService::new();
    assert!(matches!(
        service
            .enroll(
                &HostedRequestId::new(b"enroll".to_vec()).unwrap(),
                preview,
                vec![(
                    caller.principal_id,
                    BTreeSet::from([
                        HostedGrant::EnrolledReader,
                        HostedGrant::EvidenceWriter,
                        HostedGrant::EvidenceReader,
                        HostedGrant::Exporter,
                    ])
                )],
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    (service, scope, caller)
}

fn strip_capsule_objects(capsule_bytes: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; 48], [u8; 48]) {
    let capsule = pqvcs_wire::capsule::decode(capsule_bytes).unwrap();
    let m = &capsule.manifest;
    let mut manifest = Vec::new();
    put_u64(&mut manifest, 1); // SubjectKind::Land
    put_b(&mut manifest, &m.domain).unwrap();
    put_b(&mut manifest, &m.repo).unwrap();
    for (alg, digest) in [&m.subject, &m.result] {
        put_b(&mut manifest, alg).unwrap();
        put_b(&mut manifest, digest).unwrap();
    }
    put_u64(&mut manifest, m.seq);
    put_u64(&mut manifest, m.index);
    put_n(&mut manifest, 0).unwrap(); // objects = []
    put_n(&mut manifest, m.statements.len()).unwrap();
    for (alg, digest) in &m.statements {
        put_b(&mut manifest, alg).unwrap();
        put_b(&mut manifest, digest).unwrap();
    }
    let manifest_hash = sha384(&manifest);
    let mut out = Vec::new();
    out.extend_from_slice(pqvcs_wire::capsule::TAG);
    put_u64(&mut out, pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT);
    put_b(&mut out, &manifest).unwrap();
    put_b(&mut out, &manifest_hash).unwrap();
    let sections_offset = capsule.manifest_hash_at + 48;
    out.extend_from_slice(&capsule_bytes[sections_offset..]);
    let capsule_digest = sha384(&out);
    (manifest, out, manifest_hash, capsule_digest)
}

fn self_contained_proof_bytes() -> Vec<u8> {
    let mut source = SliceBundleBytes::new(POSITIVE_PROOF);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    let mut envelope =
        decode_change_proof(&encode_change_proof(&bundle.envelope).unwrap()).unwrap();
    let mut rebuilt_capsule = None;
    for record in &mut envelope.records {
        match record.kind {
            RecordKind::Proposal => {
                for field in &mut record.fields {
                    if field.id == 4 || field.id == 5 {
                        field.value = PccValue::BytesList(Vec::new());
                    }
                }
            }
            RecordKind::Policy => {
                for field in &mut record.fields {
                    if field.id == 5 {
                        field.value = PccValue::Bytes(Vec::new());
                    }
                }
            }
            RecordKind::Capsule => {
                if let Some(PccValue::Bytes(bytes)) = record
                    .fields
                    .iter()
                    .find(|field| field.id == 4)
                    .map(|field| &field.value)
                {
                    rebuilt_capsule = Some(strip_capsule_objects(bytes));
                }
                if let Some((new_manifest, new_bytes, new_manifest_hash, new_capsule_digest)) =
                    rebuilt_capsule.take()
                {
                    for field in &mut record.fields {
                        match field.id {
                            2 => field.value = PccValue::Bytes(new_manifest.clone()),
                            3 => field.value = PccValue::Bytes(new_manifest_hash.to_vec()),
                            4 => field.value = PccValue::Bytes(new_bytes.clone()),
                            5 => field.value = PccValue::Bytes(new_capsule_digest.to_vec()),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let provisional = encode_change_proof(&envelope).unwrap();
    let envelope_digest = decode_change_proof(&provisional).unwrap().transport_digest;
    let capsule_digest = envelope
        .record(RecordKind::Capsule)
        .and_then(|record| record.bytes(5))
        .unwrap()
        .to_vec();
    if let Some(result) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        for field in &mut result.fields {
            match field.id {
                6 => field.value = PccValue::Bytes(envelope_digest.to_vec()),
                14 => field.value = PccValue::Bytes(capsule_digest.clone()),
                _ => {}
            }
        }
    }
    encode_change_proof(&envelope).unwrap()
}

#[test]
fn self_contained_proof_with_no_closure_roots_remains_complete() {
    let proof_bytes = self_contained_proof_bytes();
    let mut source = SliceBundleBytes::new(&proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    assert!(
        pqvcs_server_proofs_change::change_proof::object_closure_roots(&bundle.envelope).is_empty(),
        "stripped envelope must declare zero closure roots"
    );
    let proof_id = sha384(&proof_bytes);
    let (_scopes, scope, _caller) = scope_service();
    let proof_set = ArchivedProofSet {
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
            name: "objects/self-contained.ocp".to_owned(),
            kind: ArchiveObjectKind::Proof,
            class: EvidenceClass::AcceptedProofBytes,
            object_id: proof_id,
            bytes: proof_bytes,
        }],
    };
    assert!(!object_closure_incomplete(&proof_set.objects).unwrap());
    let exported = encode_export_package(1, &[proof_set]).unwrap();
    assert!(decode_export_package(&exported).is_ok());
}

#[test]
fn empty_object_roots_does_not_skip_closure_check_at_export_or_decode() {
    let proof_bytes = POSITIVE_PROOF.to_vec();
    let proof_id = sha384(&proof_bytes);
    let (scopes, scope, caller) = scope_service();
    let proof_set = ArchivedProofSet {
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
            name: "objects/incomplete.ocp".to_owned(),
            kind: ArchiveObjectKind::Proof,
            class: EvidenceClass::AcceptedProofBytes,
            object_id: proof_id,
            bytes: proof_bytes,
        }],
    };

    assert!(
        object_closure_incomplete(&proof_set.objects).unwrap(),
        "empty object_roots must not bypass closure completeness check"
    );

    let exported = encode_export_package(1, std::slice::from_ref(&proof_set)).unwrap();
    assert!(
        matches!(
            decode_export_package(&exported),
            Err(HostedArchiveError::ProofIncomplete)
        ),
        "decode_export_package must refuse missing closure objects even when object_roots is empty"
    );

    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let pkg = encode_archive_package(&proof_set).unwrap();
    let pkg_digest = sha384(&pkg);
    let pkg_len = u64_len(pkg.len()).unwrap();
    store
        .publish_package_no_replace(&scope, &proof_id, &pkg)
        .unwrap();
    archive.entries.entry(scope.clone()).or_default().insert(
        proof_id,
        ArchiveEntry {
            state: EntryState::Stored,
            input_digest: [4; 48],
            package_digest: pkg_digest,
            package_len: pkg_len,
            intake_time_ms: 1_000,
            expires_at_ms: 101_000,
            receipt: ArchiveReceipt {
                proof_id,
                proof_digest: [9; 48],
                inventory_revision: 1,
                package_digest: pkg_digest,
                expires_at_ms: 101_000,
            },
            closure_roots: std::sync::OnceLock::new(),
        },
    );
    let selected = BTreeSet::from([proof_id]);
    let outcome = archive
        .create_export(
            caller,
            &HostedRequestId::new(b"export-incomplete".to_vec()).unwrap(),
            &scope,
            &selected,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap();
    assert!(
        matches!(outcome, HostOutcome::Incomplete),
        "create_export must return Incomplete for missing closure objects even when object_roots is empty, got {outcome:?}"
    );
}

#[derive(Debug, Default)]
struct MemArchiveStore {
    staged: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
    published: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
    exports: BTreeMap<(HostedScope, [u8; 48]), Vec<u8>>,
}

impl HostedArchiveStore for MemArchiveStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.staged
            .insert((scope.clone(), *proof_id), bytes.to_vec());
        Ok(())
    }
    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        if self.staged.contains_key(&(scope.clone(), *proof_id)) {
            Ok(())
        } else {
            Err(StorageFailure::NotFound)
        }
    }
    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.staged
            .get(&(scope.clone(), *proof_id))
            .cloned()
            .ok_or(StorageFailure::NotFound)
    }
    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        let key = (scope.clone(), *proof_id);
        if let Some(existing) = self.published.get(&key) {
            return Ok(existing == bytes);
        }
        self.published.insert(key, bytes.to_vec());
        Ok(true)
    }
    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        if self.published.contains_key(&(scope.clone(), *proof_id)) {
            Ok(())
        } else {
            Err(StorageFailure::NotFound)
        }
    }
    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.published
            .get(&(scope.clone(), *proof_id))
            .cloned()
            .ok_or(StorageFailure::NotFound)
    }
    fn delete_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        let key = (scope.clone(), *proof_id);
        self.staged.remove(&key);
        self.published.remove(&key);
        Ok(())
    }
    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        let key = (scope.clone(), *export_digest);
        if let Some(existing) = self.exports.get(&key) {
            return Ok(existing == bytes);
        }
        self.exports.insert(key, bytes.to_vec());
        Ok(true)
    }
    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.exports
            .get(&(scope.clone(), *export_digest))
            .cloned()
            .ok_or(StorageFailure::NotFound)
    }
    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.exports.remove(&(scope.clone(), *export_digest));
        Ok(())
    }
}

fn self_contained_proof_bytes_with_seq(seq: u64) -> Vec<u8> {
    let mut source = SliceBundleBytes::new(POSITIVE_PROOF);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
    let mut envelope =
        decode_change_proof(&encode_change_proof(&bundle.envelope).unwrap()).unwrap();
    let mut rebuilt_capsule = None;
    for record in &mut envelope.records {
        match record.kind {
            RecordKind::Proposal => {
                for field in &mut record.fields {
                    if field.id == 4 || field.id == 5 {
                        field.value = PccValue::BytesList(Vec::new());
                    }
                }
            }
            RecordKind::Policy => {
                for field in &mut record.fields {
                    if field.id == 5 {
                        field.value = PccValue::Bytes(Vec::new());
                    }
                }
            }
            RecordKind::Capsule => {
                if let Some(PccValue::Bytes(bytes)) = record
                    .fields
                    .iter()
                    .find(|field| field.id == 4)
                    .map(|field| &field.value)
                {
                    let capsule = pqvcs_wire::capsule::decode(bytes).unwrap();
                    let m = &capsule.manifest;
                    let mut manifest = Vec::new();
                    put_u64(&mut manifest, 1); // SubjectKind::Land
                    put_b(&mut manifest, &m.domain).unwrap();
                    put_b(&mut manifest, &m.repo).unwrap();
                    for (alg, digest) in [&m.subject, &m.result] {
                        put_b(&mut manifest, alg).unwrap();
                        put_b(&mut manifest, digest).unwrap();
                    }
                    put_u64(&mut manifest, seq);
                    put_u64(&mut manifest, m.index);
                    put_n(&mut manifest, 0).unwrap(); // objects = []
                    put_n(&mut manifest, m.statements.len()).unwrap();
                    for (alg, digest) in &m.statements {
                        put_b(&mut manifest, alg).unwrap();
                        put_b(&mut manifest, digest).unwrap();
                    }
                    let manifest_hash = sha384(&manifest);
                    let mut out = Vec::new();
                    out.extend_from_slice(pqvcs_wire::capsule::TAG);
                    put_u64(&mut out, pqvcs_wire::capsule::KIND_PROVENANCE_RECEIPT);
                    put_b(&mut out, &manifest).unwrap();
                    put_b(&mut out, &manifest_hash).unwrap();
                    let sections_offset = capsule.manifest_hash_at + 48;
                    out.extend_from_slice(&bytes[sections_offset..]);
                    let capsule_digest = sha384(&out);
                    rebuilt_capsule = Some((manifest, out, manifest_hash, capsule_digest));
                }
                if let Some((new_manifest, new_bytes, new_manifest_hash, new_capsule_digest)) =
                    rebuilt_capsule.take()
                {
                    for field in &mut record.fields {
                        match field.id {
                            2 => field.value = PccValue::Bytes(new_manifest.clone()),
                            3 => field.value = PccValue::Bytes(new_manifest_hash.to_vec()),
                            4 => field.value = PccValue::Bytes(new_bytes.clone()),
                            5 => field.value = PccValue::Bytes(new_capsule_digest.to_vec()),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let provisional = encode_change_proof(&envelope).unwrap();
    let envelope_digest = decode_change_proof(&provisional).unwrap().transport_digest;
    let capsule_digest = envelope
        .record(RecordKind::Capsule)
        .and_then(|record| record.bytes(5))
        .unwrap()
        .to_vec();
    if let Some(result) = envelope
        .records
        .iter_mut()
        .find(|record| record.kind == RecordKind::Result)
    {
        for field in &mut result.fields {
            match field.id {
                6 => field.value = PccValue::Bytes(envelope_digest.to_vec()),
                14 => field.value = PccValue::Bytes(capsule_digest.clone()),
                _ => {}
            }
        }
    }
    encode_change_proof(&envelope).unwrap()
}

fn insert_valid_entry(
    archive: &mut HostedArchiveService,
    store: &mut MemArchiveStore,
    scope: &HostedScope,
    seq: u64,
    payload_bytes: usize,
    expires_at_ms: u64,
) -> [u8; 48] {
    let proof_bytes = self_contained_proof_bytes_with_seq(seq);
    let proof_id = sha384(&proof_bytes);
    let mut objects = Vec::new();
    if payload_bytes > 0 {
        let mut dep = vec![0u8; payload_bytes];
        for (i, b) in dep.iter_mut().enumerate() {
            *b = ((i as u64).wrapping_add(seq) & 0xff) as u8;
        }
        let dep_id = sha384(&dep);
        objects.push(ArchivedObject {
            name: format!("objects/p{seq:04}-a-dep.bin"),
            kind: ArchiveObjectKind::Dependency,
            class: EvidenceClass::DependencyObjects,
            object_id: dep_id,
            bytes: dep,
        });
    }
    objects.push(ArchivedObject {
        name: format!("objects/p{seq:04}-z-proof.ocp"),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: proof_id,
        bytes: proof_bytes,
    });
    let revision = archive.next_revision(scope);
    let proof_set = ArchivedProofSet {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_id,
        proof_digest: [9; 48],
        inventory_revision: revision,
        intake_time_ms: 1_000,
        expires_at_ms,
        evaluation_time_ms: None,
        object_roots: Vec::new(),
        objects,
    };
    let package = encode_archive_package(&proof_set).unwrap();
    let package_digest = verify_archive_inventory(&proof_set).expect("valid proof set");
    let package_len = u64_len(package.len()).unwrap();
    store
        .publish_package_no_replace(scope, &proof_id, &package)
        .unwrap();
    archive
        .apply_delta(&HostedArchiveDelta::RetainStored {
            scope: scope.clone(),
            request_id: format!("synthetic-retain-{seq}").into_bytes(),
            input_digest: sha384(&seq.to_le_bytes()),
            package_digest,
            package_len,
            intake_time_ms: 1_000,
            expires_at_ms,
            receipt: ArchiveReceipt {
                proof_id,
                proof_digest: [9; 48],
                inventory_revision: revision,
                package_digest,
                expires_at_ms,
            },
        })
        .unwrap();
    proof_id
}

#[test]
#[ignore = "manual multi-MiB latency benchmark"]
fn benchmark_export_create_retry_download_multi_mib() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let mut proof_ids = BTreeSet::new();
    // 8 proofs * 4 MiB = 32 MiB export package
    for seq in 1..=8_u64 {
        let id = insert_valid_entry(
            &mut archive,
            &mut store,
            &scope,
            seq,
            4 * 1024 * 1024,
            101_000,
        );
        proof_ids.insert(id);
    }
    let req_id = HostedRequestId::new(b"bench-export-32mib".to_vec()).unwrap();

    let t0 = std::time::Instant::now();
    let created = archive
        .create_export(
            caller, &req_id, &scope, &proof_ids, 1_000, &scopes, &mut store,
        )
        .unwrap();
    let create_elapsed = t0.elapsed();
    assert!(matches!(created, HostOutcome::Accepted(_)));

    let iters = 5_u32;
    let t1 = std::time::Instant::now();
    for _ in 0..iters {
        let retry = archive
            .create_export(
                caller, &req_id, &scope, &proof_ids, 1_000, &scopes, &mut store,
            )
            .unwrap();
        assert!(matches!(retry, HostOutcome::InertRetry(_)));
    }
    let retry_avg = t1.elapsed() / iters;

    let t2 = std::time::Instant::now();
    for _ in 0..iters {
        let dl = archive.download_export(caller, &scope, &req_id, 1_000, &scopes, &mut store);
        assert!(matches!(dl, HostOutcome::InertRetry(_)));
    }
    let download_avg = t2.elapsed() / iters;

    eprintln!(
        "32 MiB export benchmark: create={create_elapsed:?}, retry_avg={retry_avg:?}, download_avg={download_avg:?}"
    );
}

#[test]
fn create_export_idempotent_retry_and_conflict() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let p1 = insert_valid_entry(&mut archive, &mut store, &scope, 1, 1024, 101_000);
    let p2 = insert_valid_entry(&mut archive, &mut store, &scope, 2, 1024, 101_000);
    let req_id = HostedRequestId::new(b"export-retry-conflict".to_vec()).unwrap();

    let selected_1 = BTreeSet::from([p1]);
    let HostOutcome::Accepted(first) = archive
        .create_export(
            caller,
            &req_id,
            &scope,
            &selected_1,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap()
    else {
        panic!("expected initial export creation to be accepted");
    };
    assert!(verify_export_inventory(&first).is_ok());

    let HostOutcome::InertRetry(retried) = archive
        .create_export(
            caller,
            &req_id,
            &scope,
            &selected_1,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap()
    else {
        panic!("expected idempotent retry to return InertRetry");
    };
    assert_eq!(retried, first);

    // Conflicting request with a different proof set (including an unarchived proof ID)
    // must short-circuit with Conflict before scanning proof sets.
    let selected_conflict = BTreeSet::from([p1, p2]);
    let conflict = archive
        .create_export(
            caller,
            &req_id,
            &scope,
            &selected_conflict,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap();
    assert!(
        matches!(conflict, HostOutcome::Conflict),
        "expected Conflict for different proof selection, got {conflict:?}"
    );

    let selected_missing_conflict = BTreeSet::from([[0xee; 48]]);
    let conflict_missing = archive
        .create_export(
            caller,
            &req_id,
            &scope,
            &selected_missing_conflict,
            1_000,
            &scopes,
            &mut store,
        )
        .unwrap();
    assert!(
        matches!(conflict_missing, HostOutcome::Conflict),
        "expected Conflict before scanning missing proofs, got {conflict_missing:?}"
    );
}

#[test]
fn create_export_retry_rejects_expired_missing_or_pending_proof() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let p1 = insert_valid_entry(&mut archive, &mut store, &scope, 10, 512, 50_000);
    let selected = BTreeSet::from([p1]);
    let req_id = HostedRequestId::new(b"export-retry-guard".to_vec()).unwrap();

    assert!(matches!(
        archive
            .create_export(caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store)
            .unwrap(),
        HostOutcome::Accepted(_)
    ));

    // 1. Expired by entry expires_at_ms (strictly greater than expires_at_ms)
    let expired = archive
        .create_export(
            caller, &req_id, &scope, &selected, 50_001, &scopes, &mut store,
        )
        .unwrap();
    assert!(
        matches!(expired, HostOutcome::RetentionExpired),
        "expected RetentionExpired on retry after expiry, got {expired:?}"
    );

    // 2. Entry transitions to Pending
    archive
        .entries
        .get_mut(&scope)
        .unwrap()
        .get_mut(&p1)
        .unwrap()
        .state = EntryState::Pending;
    let pending = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap();
    assert!(
        matches!(pending, HostOutcome::Indeterminate),
        "expected Indeterminate on retry for Pending proof, got {pending:?}"
    );

    // 3. Entry missing/purged without deletion marker
    archive.entries.get_mut(&scope).unwrap().remove(&p1);
    let missing = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap();
    assert!(
        matches!(missing, HostOutcome::Incomplete),
        "expected Incomplete on retry when proof entry is missing, got {missing:?}"
    );

    // 4. Deletion marker present -> RetentionExpired
    archive.deletion_markers.insert(
        (scope.clone(), p1),
        DeletionMarker {
            expires_at_ms: 50_000,
            deleted_at_ms: 50_001,
        },
    );
    let marker_expired = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap();
    assert!(
        matches!(marker_expired, HostOutcome::RetentionExpired),
        "expected RetentionExpired on retry when deletion marker exists, got {marker_expired:?}"
    );
}

#[test]
fn download_export_after_snapshot_restore_and_rejects_tampered_blob_or_snapshot() {
    let (scopes, scope, caller) = scope_service();
    let mut archive = HostedArchiveService::new();
    let mut store = MemArchiveStore::default();
    let p1 = insert_valid_entry(&mut archive, &mut store, &scope, 20, 2048, 101_000);
    let p2 = insert_valid_entry(&mut archive, &mut store, &scope, 21, 2048, 101_000);
    let selected = BTreeSet::from([p1, p2]);
    let req_id = HostedRequestId::new(b"export-snapshot".to_vec()).unwrap();

    let HostOutcome::Accepted(created) = archive
        .create_export(
            caller, &req_id, &scope, &selected, 1_000, &scopes, &mut store,
        )
        .unwrap()
    else {
        panic!("expected export creation to succeed");
    };

    let snapshot = encode_state_snapshot(&archive).unwrap();
    assert!(snapshot.starts_with(STATE_SNAPSHOT_V2_TAG));
    assert!(
        snapshot.len() < created.bytes.len(),
        "v2 snapshot must not embed export payload bytes"
    );
    let restored = decode_state_snapshot(&snapshot).unwrap();

    let HostOutcome::InertRetry(downloaded) =
        restored.download_export(caller, &scope, &req_id, 1_000, &scopes, &mut store)
    else {
        panic!("expected download_export after snapshot restore to succeed");
    };
    assert_eq!(downloaded, created);
    assert!(verify_export_inventory(&downloaded).is_ok());

    // Tampering with the export blob in HostedArchiveStore must be rejected via SHA-384.
    store
        .exports
        .get_mut(&(scope.clone(), created.receipt.export_digest))
        .unwrap()[0] ^= 0xff;
    assert!(matches!(
        restored.download_export(caller, &scope, &req_id, 1_000, &scopes, &mut store),
        HostOutcome::Incomplete
    ));

    // Tampering with entry package_digest in v2 snapshot without matching receipt must fail decode.
    let mut tampered_archive = archive;
    tampered_archive
        .entries
        .get_mut(&scope)
        .unwrap()
        .get_mut(&p1)
        .unwrap()
        .package_digest[0] ^= 0xff;
    let tampered_snapshot = encode_state_snapshot(&tampered_archive).unwrap();
    assert!(
        decode_state_snapshot(&tampered_snapshot).is_err(),
        "decode_state_snapshot must reject inconsistent v2 metadata bindings"
    );
}

mod closure_cache;
mod delta_tests;
mod export_splice_tests;
mod index_tests;
mod intake_digest_tests;
