use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_foundation_test_support::MockFloorFs;
use pqvcs_server_hosted_lifecycle::closure_backup::{
    ClosureBackupError, ClosureBackupStore, RestoreOutcome,
};

use crate::closure_backup_fixture::{install_bundle, test_paths, BundleFixture, CountingFs};

#[test]
fn fresh_restore_skips_readback_for_newly_created_objects() {
    let fixture = BundleFixture::new(64, true);
    let paths = test_paths();
    let mut store = ClosureBackupStore::new(CountingFs::new(MockFloorFs::new()), paths.clone());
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
            store.storage().inner.bytes(&path),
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
    let mut store = ClosureBackupStore::new(CountingFs::new(MockFloorFs::new()), paths.clone());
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
    let mut store = ClosureBackupStore::new(CountingFs::new(MockFloorFs::new()), paths.clone());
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
    let mut store = ClosureBackupStore::new(CountingFs::new(MockFloorFs::new()), paths.clone());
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
    let mut store = ClosureBackupStore::new(CountingFs::new(MockFloorFs::new()), paths.clone());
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
