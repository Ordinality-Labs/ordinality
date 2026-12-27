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
