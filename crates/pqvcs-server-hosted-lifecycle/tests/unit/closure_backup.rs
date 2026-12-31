use std::collections::BTreeMap;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{put_id_list, HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    BoundedReadError, CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
    StorageObjectMetadata, StoragePath,
};
use pqvcs_server_ops_core::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_ops_core::land_receipt::{LandReceiptV1, ReceiptPin};
use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleVariant, Redacted};
use pqvcs_server_proofs_aux::merkle_projection::LeafCut;
use pqvcs_server_proofs_core::object_role_closure::{MarkerSignatureVerifier, ObjectClosurePins};
use pqvcs_server_proofs_core::proof_preimage::{
    encode_section12_body, encode_section6_body, ClosurePayload, DependencyCensus, NativeHasher,
    OccurrenceKey, PreimageForm, PreimageItem,
};

use pqvcs_server_hosted_lifecycle::closure_backup::{
    decode_backup_bundle, encode_backup_bundle, BackupHead, BackupInstallOutcome, BackupPaths,
    BoundaryMark, ClosureBackupError, ClosureBackupStore, ClosureVerificationInput, CommittedPin,
    ReceiptSignatureVerifier, RestoreHead, RestoreOutcome, VerifiedCommittedFacts, BACKUP_TAG,
};

fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end,
        root: vec![fill; 48],
    }
}

fn pin() -> CommittedPin {
    CommittedPin {
        role: StorageRole::A,
        native_hash: HashAlg::Sha384,
        descriptor: Descriptor {
            old: tuple(1, 24, 1),
            new: tuple(2, 32, 2),
            deny_generation: 5,
        },
        mark: BoundaryMark::New,
        generation: 9,
        projection: LeafCut {
            size: 9,
            root: vec![3; 48],
        },
        object_closure: vec![4; 48],
        closure: OccurrenceKey {
            seq: 41,
            form: PreimageForm::PbClosure,
            subject: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![5; 48],
            },
        },
    }
}

#[test]
fn pin_selects_exactly_one_boundary() {
    let mut selected = pin();
    assert_eq!(selected.selected_tuple(), &selected.descriptor.new);
    selected.mark = BoundaryMark::Old;
    assert_eq!(selected.selected_tuple(), &selected.descriptor.old);
    assert_ne!(selected.descriptor.old, selected.descriptor.new);
}

#[test]
fn backup_bundle_round_trips_exactly() {
    let original = pin();
    let capsule = b"capsule bytes";
    let bytes = encode_backup_bundle(&original, capsule).unwrap();
    assert!(bytes.starts_with(BACKUP_TAG));
    let (decoded, decoded_capsule) = decode_backup_bundle(&bytes).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded_capsule, capsule);
}

#[test]
fn backup_bundle_refuses_trailing_and_wrong_widths() {
    let mut bytes = encode_backup_bundle(&pin(), b"capsule").unwrap();
    bytes.push(0);
    assert!(matches!(
        decode_backup_bundle(&bytes),
        Err(ClosureBackupError::Corrupt("bundle.trailing"))
    ));

    let mut bad = pin();
    bad.object_closure.pop();
    assert!(matches!(
        encode_backup_bundle(&bad, b"capsule"),
        Err(ClosureBackupError::InvalidInput("pin.objectClosure.width"))
    ));
}

#[test]
fn backup_head_round_trips_and_rejects_trailing() {
    let head = BackupHead {
        generation: 9,
        bundle: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![7; 48],
        },
    };
    let mut bytes = head.encode().unwrap();
    assert_eq!(BackupHead::decode(&bytes).unwrap(), head);
    bytes.push(1);
    assert!(matches!(
        BackupHead::decode(&bytes),
        Err(ClosureBackupError::Corrupt("backupHead.trailing"))
    ));
}

#[test]
fn restore_head_round_trips_and_rejects_trailing() {
    let head = RestoreHead {
        generation: 9,
        bundle: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![7; 48],
        },
        object_closure: vec![4; 48],
    };
    let mut bytes = head.encode().unwrap();
    assert_eq!(RestoreHead::decode(&bytes).unwrap(), head);
    bytes.push(1);
    assert!(matches!(
        RestoreHead::decode(&bytes),
        Err(ClosureBackupError::Corrupt("restoreHead.trailing"))
    ));
}

#[test]
fn paths_are_distinct_and_files_cannot_be_root() {
    let root = StoragePath::root();
    let file = StoragePath::parse(b"backup/head").unwrap();
    assert!(matches!(
        BackupPaths::new(root.clone(), root.clone(), root.clone(), root.clone(), root),
        Err(ClosureBackupError::InvalidInput("paths.rootFile"))
    ));
    let paths = BackupPaths::new(
        StoragePath::parse(b"backup/bundles").unwrap(),
        file,
        StoragePath::parse(b"restore/objects").unwrap(),
        StoragePath::parse(b"restore/receipts").unwrap(),
        StoragePath::parse(b"restore/head").unwrap(),
    )
    .unwrap();
    let id = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0xab; 48],
    };
    assert!(paths
        .bundle_path(&id)
        .unwrap()
        .as_bytes()
        .starts_with(b"backup/bundles/sha384/"));
    assert!(paths
        .object_path(&id, &id)
        .unwrap()
        .as_bytes()
        .starts_with(b"restore/objects/sha384/"));
    let key = OccurrenceKey {
        seq: 9,
        form: PreimageForm::NonTargetReceipt,
        subject: id.clone(),
    };
    assert!(paths
        .receipt_path(&id, &key)
        .unwrap()
        .as_bytes()
        .starts_with(b"restore/receipts/sha384/"));
}

#[test]
fn paths_support_sha512_and_maximum_sequence_without_wide_segments() {
    let paths = BackupPaths::new(
        StoragePath::parse(b"backup/bundles").unwrap(),
        StoragePath::parse(b"backup/head.bin").unwrap(),
        StoragePath::parse(b"restore/objects").unwrap(),
        StoragePath::parse(b"restore/receipts").unwrap(),
        StoragePath::parse(b"restore/head.bin").unwrap(),
    )
    .unwrap();
    let bundle = TypedId {
        alg: HashAlg::Sha512,
        digest: vec![0x5a; 64],
    };
    let object = TypedId {
        alg: HashAlg::Sha512,
        digest: vec![0xa5; 64],
    };
    let object_path = paths.object_path(&bundle, &object).unwrap();
    for segment in object_path.as_bytes().split(|byte| *byte == b'/') {
        assert!(segment.len() <= 128, "segment width {}", segment.len());
    }
    assert!(object_path
        .as_bytes()
        .split(|byte| *byte == b'/')
        .any(|segment| segment == b"sha512"));

    let key = OccurrenceKey {
        seq: u64::MAX,
        form: PreimageForm::NonTargetReceipt,
        subject: object,
    };
    let receipt_path = paths.receipt_path(&bundle, &key).unwrap();
    for segment in receipt_path.as_bytes().split(|byte| *byte == b'/') {
        assert!(segment.len() <= 128, "segment width {}", segment.len());
    }
}

#[test]
fn paths_reject_head_directory_collisions_in_both_directions() {
    assert!(matches!(
        BackupPaths::new(
            StoragePath::parse(b"backup/bundles").unwrap(),
            StoragePath::parse(b"restore").unwrap(),
            StoragePath::parse(b"restore/objects").unwrap(),
            StoragePath::parse(b"restore/receipts").unwrap(),
            StoragePath::parse(b"restore/head.bin").unwrap(),
        ),
        Err(ClosureBackupError::InvalidInput(_))
    ));
    assert!(matches!(
        BackupPaths::new(
            StoragePath::parse(b"backup/bundles").unwrap(),
            StoragePath::parse(b"backup/head.bin").unwrap(),
            StoragePath::parse(b"restore/objects").unwrap(),
            StoragePath::parse(b"restore/receipts").unwrap(),
            StoragePath::parse(b"restore").unwrap(),
        ),
        Err(ClosureBackupError::InvalidInput(_))
    ));
}

#[derive(Clone)]
struct StoredObject {
    bytes: Vec<u8>,
    generation: u64,
    fence: FenceToken,
}

#[derive(Default)]
struct CountingMemFs {
    objects: BTreeMap<StoragePath, StoredObject>,
    read_object_bounded_calls: BTreeMap<StoragePath, usize>,
    create_batch_calls: usize,
    sync_dirs_calls: Vec<Vec<StoragePath>>,
    truncate_batch_outcomes: bool,
}

impl CountingMemFs {
    fn reset_counts(&mut self) {
        self.read_object_bounded_calls.clear();
        self.create_batch_calls = 0;
        self.sync_dirs_calls.clear();
    }

    fn bounded_reads(&self, path: &StoragePath) -> usize {
        self.read_object_bounded_calls
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

impl StorageFs for CountingMemFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let obj = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start >= obj.bytes.len() {
            return Ok(0);
        }
        let len = (obj.bytes.len() - start).min(buf.len());
        buf[..len].copy_from_slice(&obj.bytes[start..start + len]);
        Ok(len)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        *self
            .read_object_bounded_calls
            .entry(path.clone())
            .or_default() += 1;
        if max_bytes == 0 {
            return Err(BoundedReadError::ZeroReadBound);
        }
        let obj = self
            .objects
            .get(path)
            .ok_or(BoundedReadError::NotFoundAtStart)?;
        let start = usize::try_from(start_offset)
            .map_err(|_| BoundedReadError::Storage(StorageFailure::OutOfRange))?;
        let slice = obj.bytes.get(start..).unwrap_or(&[]);
        if !stop_at_limit && slice.len() > max_bytes {
            return Err(BoundedReadError::SizeLimitExceeded {
                bytes_read: max_bytes,
            });
        }
        Ok(slice[..slice.len().min(max_bytes)].to_vec())
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let obj = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        Ok(StorageObjectMetadata {
            generation: obj.generation,
            fence: obj.fence,
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(
            path.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation: 0,
                fence: FenceToken::new(0),
            },
        );
        Ok(())
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_batch_calls += 1;
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            match self.create_exclusive(path, bytes) {
                Ok(()) => outcomes.push(CreateExclusiveOutcome::Created),
                Err(StorageFailure::AlreadyExists) => {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                }
                Err(err) => return Err(err),
            }
        }
        if self.truncate_batch_outcomes {
            outcomes.pop();
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        let (generation, fence) = match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                (0, 0)
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let current = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
                if current.generation != generation || current.fence != fence {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                (generation.saturating_add(1), fence.get().saturating_add(1))
            }
        };
        let fence = FenceToken::new(fence);
        self.objects.insert(
            path.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation,
                fence,
            },
        );
        Ok(PublishReceipt { generation, fence })
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.sync_dirs_calls
            .push(paths.iter().map(|path| (*path).clone()).collect());
        Ok(())
    }
}

fn test_hash(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; alg.width()];
    for (index, byte) in bytes.iter().enumerate() {
        let slot = index % alg.width();
        out[slot] ^= byte.rotate_left((index % 8) as u32);
    }
    for (index, byte) in out.iter_mut().enumerate() {
        *byte ^= (index as u8).wrapping_mul(19).wrapping_add(7);
    }
    out
}

#[derive(Debug)]
struct TestHasher;

impl NativeHasher for TestHasher {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        Some(test_hash(alg, bytes))
    }
}

static TEST_HASHER: TestHasher = TestHasher;

#[derive(Debug)]
struct RejectUnusedVerifiers;
static REJECT_UNUSED: RejectUnusedVerifiers = RejectUnusedVerifiers;

impl MarkerSignatureVerifier for RejectUnusedVerifiers {
    fn verify_marker_signature(&self, _: &Redacted, _: &[u8], _: &[u8], _: &[u8]) -> Option<bool> {
        Some(false)
    }
}

impl ReceiptSignatureVerifier for RejectUnusedVerifiers {
    fn verify_receipt_signature(
        &self,
        _: &LandReceiptV1,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Option<bool> {
        Some(false)
    }
}

fn u(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}
fn n(v: usize) -> Vec<u8> {
    u32::try_from(v).unwrap_or(u32::MAX).to_be_bytes().to_vec()
}
fn b(bytes: &[u8]) -> Vec<u8> {
    [n(bytes.len()), bytes.to_vec()].concat()
}
fn typed_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: test_hash(HashAlg::Sha384, bytes),
    }
}
fn rec_id(id: &TypedId) -> Vec<u8> {
    [b(id.alg.name()), b(&id.digest)].concat()
}

struct RestoreFixture {
    capsule_bytes: Vec<u8>,
    census: DependencyCensus,
    pin: CommittedPin,
    profiles: ProfileSet,
    items: Vec<CapsuleItem>,
}

impl RestoreFixture {
    fn new(object_count: usize) -> Self {
        let mut items: Vec<CapsuleItem> = (0..object_count)
            .map(|idx| {
                let payload = format!("closure-object-payload-{idx:04}").into_bytes();
                CapsuleItem {
                    original: typed_id(&payload),
                    variant: CapsuleVariant::CasBytes(payload),
                }
            })
            .collect();
        items.sort_by_key(|item| rec_id(&item.original));
        let object_ids: Vec<TypedId> = items.iter().map(|item| item.original.clone()).collect();

        let closure_payload = ClosurePayload {
            objects: object_ids.clone(),
            decision_tuple: b"decision".to_vec(),
            time_material: Vec::new(),
            policy_payload: b"policy".to_vec(),
        }
        .encode()
        .expect("closure encodes");
        let closure_item = PreimageItem {
            seq: 41,
            form: PreimageForm::PbClosure,
            subject: typed_id(&closure_payload),
            payload: closure_payload,
            envelope: Vec::new(),
            packages: Vec::new(),
            evidence: Vec::new(),
        };

        let section6 = encode_section6_body(std::slice::from_ref(&closure_item)).expect("section6");
        let section12 = encode_section12_body(&items).expect("section12");

        let mut object_wire = Vec::new();
        for id in &object_ids {
            object_wire.extend_from_slice(&rec_id(id));
        }
        let manifest = [
            u(2),
            b(&[1u8; 16]),
            b(&[3u8; 16]),
            rec_id(&TypedId::sha384_filled(0x51)),
            rec_id(&TypedId::sha384_filled(0x52)),
            u(9),
            u(7),
            n(object_ids.len()),
            object_wire,
            n(0),
        ]
        .concat();
        let manifest_hash = test_hash(HashAlg::Sha384, &manifest);
        let mut capsule_bytes = [
            b"pqvcs/capsule/v1\0".to_vec(),
            u(2),
            b(&manifest),
            b(&manifest_hash),
            n(12),
        ]
        .concat();
        for kind in 1..=12u64 {
            let body = match kind {
                6 => section6.clone(),
                12 => section12.clone(),
                _ => n(0),
            };
            capsule_bytes.extend_from_slice(&u(kind));
            capsule_bytes.extend_from_slice(&b(&body));
        }

        let mut census = DependencyCensus::default();
        census.closures.insert(closure_item.key());

        let mut encoded_ids = Vec::new();
        put_id_list(&mut encoded_ids, &object_ids).expect("object id list");
        let pin = CommittedPin {
            role: StorageRole::A,
            native_hash: HashAlg::Sha384,
            descriptor: Descriptor {
                old: tuple(32, 272, 1),
                new: tuple(64, 528, 2),
                deny_generation: 5,
            },
            mark: BoundaryMark::New,
            generation: 9,
            projection: LeafCut {
                size: 9,
                root: vec![3; 48],
            },
            object_closure: test_hash(HashAlg::Sha384, &encoded_ids),
            closure: closure_item.key(),
        };

        Self {
            capsule_bytes,
            census,
            pin,
            profiles: ProfileSet::singleton(Profile::Strict),
            items,
        }
    }

    fn verification_input(&self) -> ClosureVerificationInput<'_> {
        ClosureVerificationInput {
            pin: &self.pin,
            census: &self.census,
            profiles: &self.profiles,
            object_pins: ObjectClosurePins {
                native_hash: HashAlg::Sha384,
                journal_log: [2; 16],
                target_log: [4; 16],
                region: b"eu-west-1",
                regional_markers_enabled: false,
                journal_cut_size: self.pin.selected_tuple().count,
                journal_checkpoint: TypedId::sha384_filled(0x90),
            },
            receipt_pin: ReceiptPin {
                domain: [1; 16],
                repo: [3; 16],
                journal_log: [2; 16],
                repo_log: [4; 16],
            },
            export_permitted: true,
            verified_boundary: VerifiedCommittedFacts {
                tuple: self.pin.selected_tuple().clone(),
                projection: self.pin.projection.clone(),
                object_closure: self.pin.object_closure.clone(),
                generation: self.pin.generation,
                closure: self.pin.closure.clone(),
            },
            hasher: &TEST_HASHER,
            marker_signatures: &REJECT_UNUSED,
            receipt_signatures: &REJECT_UNUSED,
            marker_facts: &[],
            historical_paths: &[],
            current_redactions: &[],
        }
    }
}

fn test_backup_paths() -> BackupPaths {
    BackupPaths::new(
        StoragePath::parse(b"backup/bundles").unwrap(),
        StoragePath::parse(b"backup/head.bin").unwrap(),
        StoragePath::parse(b"restore/objects").unwrap(),
        StoragePath::parse(b"restore/receipts").unwrap(),
        StoragePath::parse(b"restore/head.bin").unwrap(),
    )
    .unwrap()
}

fn install_fixture(
    store: &mut ClosureBackupStore<CountingMemFs>,
    fixture: &RestoreFixture,
) -> TypedId {
    let input = fixture.verification_input();
    match store
        .install_backup(&input, &fixture.capsule_bytes)
        .expect("install backup")
    {
        BackupInstallOutcome::Installed(report) => report.bundle,
        BackupInstallOutcome::AlreadyInstalled => panic!("expected fresh install"),
    }
}

#[test]
fn restore_fresh_multi_object_bundle_skips_readbacks_for_created_objects() {
    let fixture = RestoreFixture::new(16);
    let paths = test_backup_paths();
    let mut store = ClosureBackupStore::new(CountingMemFs::default(), paths.clone());
    let bundle_id = install_fixture(&mut store, &fixture);
    let input = fixture.verification_input();
    store.storage_mut().reset_counts();

    let outcome = store.restore_backup(&input).expect("fresh restore");
    assert!(matches!(
        outcome,
        RestoreOutcome::Restored(ref report) if report.object_count == 16 && report.receipt_count == 0
    ));
    assert_eq!(store.storage().create_batch_calls, 1);
    assert_eq!(store.storage().sync_dirs_calls.len(), 1);

    for item in &fixture.items {
        let path = paths
            .object_path(&bundle_id, &item.original)
            .expect("object path");
        assert_eq!(
            store.storage().bounded_reads(&path),
            0,
            "newly created object {path:?} must not be read back during fresh restore"
        );
        assert_eq!(
            store
                .storage()
                .objects
                .get(&path)
                .map(|obj| obj.bytes.as_slice()),
            Some(item.encode().expect("encode").as_slice())
        );
    }
}

#[test]
fn restore_partial_reads_back_only_already_exists_and_rejects_corrupt_bytes() {
    let fixture = RestoreFixture::new(4);
    let paths = test_backup_paths();
    let input = fixture.verification_input();

    // Case 1: Pre-existing objects with matching bytes are verified; newly created objects are not read back.
    let mut store = ClosureBackupStore::new(CountingMemFs::default(), paths.clone());
    let bundle_id = install_fixture(&mut store, &fixture);
    let existing_item = &fixture.items[0];
    let existing_path = paths
        .object_path(&bundle_id, &existing_item.original)
        .expect("existing path");
    store
        .storage_mut()
        .create_exclusive(&existing_path, &existing_item.encode().expect("encode"))
        .expect("seed existing object");
    store.storage_mut().reset_counts();

    let outcome = store.restore_backup(&input).expect("partial restore");
    assert!(matches!(outcome, RestoreOutcome::Restored(_)));
    assert_eq!(
        store.storage().bounded_reads(&existing_path),
        1,
        "AlreadyExists object must be read back exactly once"
    );
    for item in &fixture.items[1..] {
        let path = paths
            .object_path(&bundle_id, &item.original)
            .expect("created path");
        assert_eq!(
            store.storage().bounded_reads(&path),
            0,
            "Created object must not be read back during partial restore"
        );
    }

    // Case 2: Pre-existing object with mismatched bytes fails closed with Corrupt before restore_head publish.
    let mut corrupt_store = ClosureBackupStore::new(CountingMemFs::default(), paths.clone());
    let corrupt_bundle_id = install_fixture(&mut corrupt_store, &fixture);
    let corrupt_path = paths
        .object_path(&corrupt_bundle_id, &fixture.items[1].original)
        .expect("corrupt path");
    let mut wrong_bytes = fixture.items[1].encode().expect("encode");
    wrong_bytes[0] ^= 0xff;
    corrupt_store
        .storage_mut()
        .create_exclusive(&corrupt_path, &wrong_bytes)
        .expect("seed corrupt object");
    corrupt_store.storage_mut().reset_counts();

    assert_eq!(
        corrupt_store.restore_backup(&input),
        Err(ClosureBackupError::Corrupt("object.bytes"))
    );
    assert_eq!(corrupt_store.storage().bounded_reads(&corrupt_path), 1);
    assert!(
        !corrupt_store
            .storage()
            .objects
            .contains_key(paths.restore_head()),
        "restore head must not be published when an AlreadyExists object is corrupt"
    );
}

#[test]
fn restore_empty_bundle_syncs_directories_without_batch_create() {
    let fixture = RestoreFixture::new(0);
    let paths = test_backup_paths();
    let mut store = ClosureBackupStore::new(CountingMemFs::default(), paths.clone());
    install_fixture(&mut store, &fixture);
    let input = fixture.verification_input();
    store.storage_mut().reset_counts();

    let outcome = store.restore_backup(&input).expect("empty restore");
    assert!(matches!(
        outcome,
        RestoreOutcome::Restored(ref report) if report.object_count == 0 && report.receipt_count == 0
    ));
    assert_eq!(store.storage().create_batch_calls, 0);
    assert_eq!(store.storage().sync_dirs_calls.len(), 1);
    let synced = &store.storage().sync_dirs_calls[0];
    assert!(synced.contains(&StoragePath::parse(b"restore/objects").unwrap()));
    assert!(synced.contains(&StoragePath::parse(b"restore/receipts").unwrap()));
}

#[test]
fn restore_rejects_mismatched_create_exclusive_batch_outcome_length() {
    let fixture = RestoreFixture::new(2);
    let paths = test_backup_paths();
    let mut store = ClosureBackupStore::new(CountingMemFs::default(), paths.clone());
    install_fixture(&mut store, &fixture);
    let input = fixture.verification_input();
    store.storage_mut().truncate_batch_outcomes = true;

    assert_eq!(
        store.restore_backup(&input),
        Err(ClosureBackupError::Storage(StorageFailure::Backend(
            BackendError::new(BackendErrorKind::ProtocolViolation)
        )))
    );
    assert!(
        !store.storage().objects.contains_key(paths.restore_head()),
        "restore head must not be published on batch outcome length mismatch"
    );
}
