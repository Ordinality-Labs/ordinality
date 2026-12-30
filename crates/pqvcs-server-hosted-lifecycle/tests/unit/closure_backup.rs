use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_ops_core::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_proofs_aux::merkle_projection::LeafCut;
use pqvcs_server_proofs_core::proof_preimage::{OccurrenceKey, PreimageForm};

use pqvcs_server_hosted_lifecycle::closure_backup::{
    decode_backup_bundle, encode_backup_bundle, BackupHead, BackupPaths, BoundaryMark,
    ClosureBackupError, CommittedPin, RestoreHead, BACKUP_TAG,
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

#[path = "closure_backup_fixture.rs"]
mod restore_fixture;

mod restore_verification_tests {
    use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
    use pqvcs_server_hosted_lifecycle::closure_backup::{
        ClosureBackupError, ClosureBackupStore, RestoreOutcome,
    };

    use super::restore_fixture::{install_bundle, test_paths, BundleFixture, CountingFs, MemFs};

    #[test]
    fn fresh_restore_skips_readback_for_newly_created_objects() {
        let fixture = BundleFixture::new(64, true);
        let paths = test_paths();
        let mut store = ClosureBackupStore::new(CountingFs::new(MemFs::default()), paths.clone());
        let bundle = install_bundle(&mut store, &fixture);
        let receipts = fixture.receipt_verifier();
        let input = fixture.verification_input(&receipts);
        store.storage_mut().reset_counters();

        let report = match store.restore_backup(&input).expect("fresh restore") {
            RestoreOutcome::Restored(report) => report,
            RestoreOutcome::AlreadyRestored(_) => panic!("expected Restored"),
        };
        assert_eq!(report.object_count, 64);
        assert_eq!(report.receipt_count, 1);
        assert_eq!(store.storage().create_batch_calls, 1);
        assert_eq!(store.storage().sync_dirs_calls.len(), 1);

        for object in &fixture.objects {
            let path = paths.object_path(&bundle, &object.original).unwrap();
            assert_eq!(
                store.storage().reads(&path),
                0,
                "newly created object must not be read back"
            );
            assert_eq!(
                store.storage().inner.objects.get(&path).map(Vec::as_slice),
                Some(object.encode().unwrap().as_slice())
            );
        }
        let receipt_path = paths
            .receipt_path(&bundle, &fixture.receipt.as_ref().unwrap().key())
            .unwrap();
        assert_eq!(store.storage().reads(&receipt_path), 0);
        // Restore head is checked before materialization and verified after publish.
        assert_eq!(store.storage().reads(paths.restore_head()), 2);
    }

    #[test]
    fn partial_restore_verifies_only_already_existing_paths() {
        let fixture = BundleFixture::new(4, true);
        let paths = test_paths();
        let mut store = ClosureBackupStore::new(CountingFs::new(MemFs::default()), paths.clone());
        let bundle = install_bundle(&mut store, &fixture);

        let existing_0 = paths
            .object_path(&bundle, &fixture.objects[0].original)
            .unwrap();
        let existing_2 = paths
            .object_path(&bundle, &fixture.objects[2].original)
            .unwrap();
        store
            .storage_mut()
            .create_exclusive(&existing_0, &fixture.objects[0].encode().unwrap())
            .unwrap();
        store
            .storage_mut()
            .create_exclusive(&existing_2, &fixture.objects[2].encode().unwrap())
            .unwrap();

        let receipts = fixture.receipt_verifier();
        let input = fixture.verification_input(&receipts);
        store.storage_mut().reset_counters();

        assert!(matches!(
            store.restore_backup(&input).expect("partial restore"),
            RestoreOutcome::Restored(_)
        ));
        assert_eq!(store.storage().create_batch_calls, 1);
        assert_eq!(store.storage().sync_dirs_calls.len(), 1);
        assert_eq!(store.storage().reads(&existing_0), 1);
        assert_eq!(store.storage().reads(&existing_2), 1);
        assert_eq!(
            store.storage().reads(
                &paths
                    .object_path(&bundle, &fixture.objects[1].original)
                    .unwrap()
            ),
            0
        );
        assert_eq!(
            store.storage().reads(
                &paths
                    .object_path(&bundle, &fixture.objects[3].original)
                    .unwrap()
            ),
            0
        );
        assert_eq!(
            store.storage().reads(
                &paths
                    .receipt_path(&bundle, &fixture.receipt.as_ref().unwrap().key())
                    .unwrap()
            ),
            0
        );
    }

    #[test]
    fn partial_restore_fails_closed_when_existing_object_bytes_differ() {
        let fixture = BundleFixture::new(3, true);
        let paths = test_paths();
        let mut store = ClosureBackupStore::new(CountingFs::new(MemFs::default()), paths.clone());
        let bundle = install_bundle(&mut store, &fixture);

        let existing_path = paths
            .object_path(&bundle, &fixture.objects[1].original)
            .unwrap();
        let mut corrupt = fixture.objects[1].encode().unwrap();
        corrupt[0] ^= 0xff;
        store
            .storage_mut()
            .create_exclusive(&existing_path, &corrupt)
            .unwrap();

        let receipts = fixture.receipt_verifier();
        let input = fixture.verification_input(&receipts);
        store.storage_mut().reset_counters();

        assert_eq!(
            store.restore_backup(&input),
            Err(ClosureBackupError::Corrupt("object.bytes"))
        );
        assert_eq!(store.storage().reads(&existing_path), 1);
        assert!(!store
            .storage()
            .inner
            .objects
            .contains_key(paths.restore_head()));
    }

    #[test]
    fn restore_empty_bundle_syncs_directories_without_batch_write() {
        let fixture = BundleFixture::new(0, false);
        let paths = test_paths();
        let mut store = ClosureBackupStore::new(CountingFs::new(MemFs::default()), paths.clone());
        install_bundle(&mut store, &fixture);

        let receipts = fixture.receipt_verifier();
        let input = fixture.verification_input(&receipts);
        store.storage_mut().reset_counters();

        assert!(matches!(
            store.restore_backup(&input).expect("empty restore"),
            RestoreOutcome::Restored(_)
        ));
        assert_eq!(store.storage().create_batch_calls, 0);
        assert_eq!(store.storage().sync_dirs_calls.len(), 1);
        let synced = &store.storage().sync_dirs_calls[0];
        assert!(synced.contains(&StoragePath::parse(b"restore/objects").unwrap()));
        assert!(synced.contains(&StoragePath::parse(b"restore/receipts").unwrap()));
    }

    #[test]
    fn restore_rejects_mismatched_create_exclusive_batch_outcome_count() {
        let fixture = BundleFixture::new(2, true);
        let paths = test_paths();
        let mut store = ClosureBackupStore::new(CountingFs::new(MemFs::default()), paths.clone());
        install_bundle(&mut store, &fixture);
        store.storage_mut().truncate_batch_outcomes = true;

        let receipts = fixture.receipt_verifier();
        let input = fixture.verification_input(&receipts);

        assert_eq!(
            store.restore_backup(&input),
            Err(ClosureBackupError::Storage(StorageFailure::Backend(
                BackendError::new(BackendErrorKind::ProtocolViolation)
            )))
        );
        assert!(!store
            .storage()
            .inner
            .objects
            .contains_key(paths.restore_head()));
    }
}
