//! AT-03 closure backup install/restore crash and pin coverage (M4 task 3.5).

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::storage::{PublishMode, StorageFs};
use pqvcs_server_hosted::closure_backup::{
    BackupInstallOutcome, ClosureBackupError, ClosureBackupStore, ClosureVerificationInput,
    ReceiptSignatureVerifier, RedactionFence, RestoreOutcome,
};
use pqvcs_server_sim::{SimFs, SimStorageFs, SimStorageOperation};
use pqvcs_server_sim_test_support::closure_backup::{
    fake_hash, fixture, fixture_bundle, paths, receipt_verifier, retarget_witnesses,
    verification_input, ClosureFixture, GENERATION,
};

use pqvcs_server_sim_test_support::AcceptMarkers;

fn input<'a>(
    fixture: &'a ClosureFixture,
    receipts: &'a dyn ReceiptSignatureVerifier,
    redactions: &'a [RedactionFence],
) -> ClosureVerificationInput<'a> {
    verification_input(fixture, &AcceptMarkers, receipts, redactions)
}

fn store() -> ClosureBackupStore<SimStorageFs> {
    ClosureBackupStore::new(SimStorageFs::new(), paths())
}

fn object_file_bytes(
    store: &ClosureBackupStore<SimStorageFs>,
    bundle: &TypedId,
    item: &pqvcs_server_ops::redacted::CapsuleItem,
) -> Option<Vec<u8>> {
    let path = paths()
        .object_path(bundle, &item.original)
        .expect("object path");
    store.storage().file_bytes(&path).map(<[u8]>::to_vec)
}

fn restore_head_present(store: &ClosureBackupStore<SimStorageFs>) -> bool {
    store.storage().file_bytes(paths().restore_head()).is_some()
}

fn injected_fault() -> StorageFailure {
    StorageFailure::Backend(pqvcs_server_error::error::BackendError::with_detail(
        pqvcs_server_error::error::BackendErrorKind::Unavailable,
        "at03 injected deterministic crash fault",
    ))
}

fn install_fixture<S: StorageFs>(
    store: &mut ClosureBackupStore<S>,
    fixture: &ClosureFixture,
) -> TypedId {
    let receipts = receipt_verifier(fixture);
    let verification = input(fixture, &receipts, &[]);
    let outcome = store
        .install_backup(&verification, &fixture.capsule_bytes)
        .expect("install backup");
    match outcome {
        BackupInstallOutcome::Installed(report) => report.bundle,
        BackupInstallOutcome::AlreadyInstalled => panic!("first install must create the backup"),
    }
}

#[test]
fn at03_positive_install_restore_and_exact_retry_are_durable_and_verified() {
    let fixture = fixture();
    let mut store = store();
    let bundle = install_fixture(&mut store, &fixture);

    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    assert_eq!(
        store.install_backup(&verification, &fixture.capsule_bytes),
        Ok(BackupInstallOutcome::AlreadyInstalled),
        "same verified backup generation installs idempotently"
    );

    let restored = store.restore_backup(&verification).expect("restore backup");
    let report = match restored {
        RestoreOutcome::Restored(report) => report,
        RestoreOutcome::AlreadyRestored(_) => panic!("first restore must publish a head"),
    };
    assert_eq!(report.object_count, 2);
    assert_eq!(report.receipt_count, 1);
    assert!(report.head_receipt.is_some());

    let raw_path = paths()
        .object_path(&bundle, &fixture.raw_item.original)
        .expect("raw path");
    let marker_path = paths()
        .object_path(&bundle, &fixture.marker_item.original)
        .expect("marker path");
    let receipt_path = paths()
        .receipt_path(&bundle, &fixture.receipt_item.key())
        .expect("receipt path");
    assert_eq!(
        store.storage().file_bytes(&raw_path),
        Some(fixture.raw_item.encode().expect("raw encode").as_slice())
    );
    assert_eq!(
        store.storage().file_bytes(&marker_path),
        Some(
            fixture
                .marker_item
                .encode()
                .expect("marker encode")
                .as_slice()
        )
    );
    assert_eq!(
        store.storage().file_bytes(&receipt_path),
        Some(
            fixture
                .receipt_item
                .encode()
                .expect("receipt encode")
                .as_slice()
        )
    );
    assert!(restore_head_present(&store));
    assert!(store.storage().dir_was_synced(
        &pqvcs_server_foundation::storage::StoragePath::parse(b"restore/objects").unwrap()
    ));
    assert!(store.storage().dir_was_synced(
        &pqvcs_server_foundation::storage::StoragePath::parse(b"restore/receipts").unwrap()
    ));

    let retried = store
        .restore_backup(&verification)
        .expect("exact restore retry");
    match retried {
        RestoreOutcome::AlreadyRestored(report) => {
            assert_eq!(report.object_count, 2);
            assert_eq!(report.receipt_count, 1);
            assert_eq!(report.head_receipt, None);
        }
        RestoreOutcome::Restored(_) => panic!("exact retry must not republish"),
    }

    let bundle_path = paths().bundle_path(&bundle).expect("bundle path");
    assert!(store.storage().file_bytes(&bundle_path).is_some());
}

#[test]
fn at03_mutant_redacted_raw_backup_fails_before_any_restore_state() {
    let fixture = fixture();
    let mut store = store();
    let fence = RedactionFence {
        object: fixture.raw_item.original.clone(),
        tombstone_generation: GENERATION.saturating_add(1),
    };
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, std::slice::from_ref(&fence));

    assert_eq!(
        store.install_backup(&verification, &fixture.capsule_bytes),
        Err(ClosureBackupError::RedactedResurrection)
    );
    assert!(!restore_head_present(&store));
    assert!(store.storage().file_bytes(paths().backup_head()).is_none());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.raw_item).is_none());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.marker_item).is_none());
}

#[test]
fn at03_crash_before_restore_head_leaves_verifiable_tail_and_exact_retry_completes() {
    let fixture = fixture();
    let mut store = store();
    install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, injected_fault());
    let error = store.restore_backup(&verification).unwrap_err();
    assert!(matches!(
        error,
        ClosureBackupError::PublicationConflict(_) | ClosureBackupError::Storage(_)
    ));
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.raw_item).is_some());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.marker_item).is_some());
    assert!(!restore_head_present(&store));

    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);
    let outcome = store
        .restore_backup(&verification)
        .expect("retry completes");
    assert!(matches!(outcome, RestoreOutcome::Restored(_)));
    assert!(restore_head_present(&store));

    let outcome = store
        .restore_backup(&verification)
        .expect("second exact retry");
    assert!(matches!(outcome, RestoreOutcome::AlreadyRestored(_)));
}

#[test]
fn at03_crash_reopen_before_restore_head_keeps_only_durable_tail_and_retry_completes() {
    let fixture = fixture();
    let fs = SimFs::new();
    let mut store = ClosureBackupStore::new(fs, paths());
    let bundle = install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);

    store
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, injected_fault());
    let error = store.restore_backup(&verification).unwrap_err();
    assert!(matches!(
        error,
        ClosureBackupError::PublicationConflict(_) | ClosureBackupError::Storage(_)
    ));
    store
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);

    // Restart from the simulated durable view, not from the same volatile
    // in-memory state. Files whose parent directory was not synchronized must
    // be absent before the exact retry is allowed to complete.
    store.storage_mut().crash();
    let raw_path = paths()
        .object_path(&bundle, &fixture.raw_item.original)
        .expect("raw path");
    assert!(store.storage().volatile_bytes(&raw_path).is_some());
    assert!(store
        .storage()
        .volatile_bytes(paths().restore_head())
        .is_none());

    let reopened = store.into_storage();
    let mut reopened = ClosureBackupStore::new(reopened, paths());
    let outcome = reopened
        .restore_backup(&verification)
        .expect("post-crash retry completes");
    assert!(matches!(outcome, RestoreOutcome::Restored(_)));
    assert!(reopened
        .storage()
        .volatile_bytes(paths().restore_head())
        .is_some());
}

#[test]
fn at03_corrupt_immutable_backup_fails_closed_and_does_not_materialize_objects() {
    let fixture = fixture();
    let mut store = store();
    let bundle = install_fixture(&mut store, &fixture);
    let bundle_path = paths().bundle_path(&bundle).expect("bundle path");
    let original = store
        .storage()
        .file_bytes(&bundle_path)
        .expect("bundle bytes")
        .to_vec();
    let mut corrupt = original.clone();
    let index = corrupt.len().saturating_sub(1);
    if let Some(byte) = corrupt.get_mut(index) {
        *byte ^= 1;
    }
    let (generation, fence) = store
        .storage()
        .metadata(&bundle_path)
        .expect("bundle metadata");
    store
        .storage_mut()
        .publish(
            &bundle_path,
            &corrupt,
            PublishMode::ReplaceExpected { generation, fence },
        )
        .expect("test mutation of immutable object");

    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    assert_eq!(
        store.restore_backup(&verification),
        Err(ClosureBackupError::Corrupt("bundle.digest"))
    );
    assert!(!restore_head_present(&store));
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.raw_item).is_none());
    assert!(object_file_bytes(&store, &fixture_bundle(&fixture), &fixture.marker_item).is_none());

    let (generation, fence) = store
        .storage()
        .metadata(&bundle_path)
        .expect("mutated metadata");
    store
        .storage_mut()
        .publish(
            &bundle_path,
            &original,
            PublishMode::ReplaceExpected { generation, fence },
        )
        .expect("restore original test bytes");
    assert!(matches!(
        store
            .restore_backup(&verification)
            .expect("verified bytes restore"),
        RestoreOutcome::Restored(_)
    ));
}

#[test]
fn at03_backup_head_cannot_move_sideways_to_another_exclusive_pin_at_same_generation() {
    let fixture = fixture();
    let mut store = store();
    install_fixture(&mut store, &fixture);

    let mut old = fixture.clone();
    old.pin.mark = pqvcs_server_hosted::closure_backup::BoundaryMark::Old;
    retarget_witnesses(&mut old.witnesses, old.pin.descriptor.old.count);
    let receipts = receipt_verifier(&old);
    let old_input = input(&old, &receipts, &[]);
    assert_eq!(
        store.install_backup(&old_input, &old.capsule_bytes),
        Err(ClosureBackupError::BackupGenerationConflict)
    );
    let would_be_bundle =
        pqvcs_server_hosted::closure_backup::encode_backup_bundle(&old.pin, &old.capsule_bytes)
            .expect("encode refused old pin");
    let would_be_id = TypedId {
        alg: pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
        digest: fake_hash(
            pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
            &would_be_bundle,
        ),
    };
    let would_be_path = paths().bundle_path(&would_be_id).expect("would-be path");
    assert!(
        store.storage().file_bytes(&would_be_path).is_none(),
        "generation refusal must occur before any new durable backup bytes"
    );
    assert!(!restore_head_present(&store));

    let new_receipts = receipt_verifier(&fixture);
    let new_input = input(&fixture, &new_receipts, &[]);
    assert!(matches!(
        store
            .restore_backup(&new_input)
            .expect("original new pin still restores"),
        RestoreOutcome::Restored(_)
    ));
}

#[test]
fn at03_wrong_verified_pin_is_refused_without_overwriting_restore_head() {
    let fixture = fixture();
    let mut store = store();
    install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    assert!(matches!(
        store
            .restore_backup(&verification)
            .expect("initial restore"),
        RestoreOutcome::Restored(_)
    ));
    let original_head = store
        .storage()
        .file_bytes(paths().restore_head())
        .expect("restore head")
        .to_vec();

    let mut wrong = fixture.clone();
    wrong.pin.mark = pqvcs_server_hosted::closure_backup::BoundaryMark::Old;
    retarget_witnesses(&mut wrong.witnesses, wrong.pin.descriptor.old.count);
    let wrong_receipts = receipt_verifier(&wrong);
    let wrong_input = input(&wrong, &wrong_receipts, &[]);
    assert_eq!(
        store.restore_backup(&wrong_input),
        Err(ClosureBackupError::PinMismatch)
    );
    assert_eq!(
        store.storage().file_bytes(paths().restore_head()),
        Some(original_head.as_slice()),
        "wrong-pin restore must leave the durable restore head byte-for-byte unchanged"
    );
}

#[test]
fn at03_restore_backup_batches_writes_syncs_dirs_once_and_rereads_once() {
    use std::collections::BTreeMap;

    use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_foundation::storage::{
        CreateExclusiveOutcome, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata,
        StoragePath,
    };

    struct CountingSimFs {
        inner: SimFs,
        create_single_calls: usize,
        create_batch_calls: usize,
        sync_dirs_calls: Vec<Vec<StoragePath>>,
        read_at_offset_zero: BTreeMap<StoragePath, usize>,
        truncate_batch_outcomes: bool,
    }

    impl CountingSimFs {
        fn new() -> Self {
            Self {
                inner: SimFs::new(),
                create_single_calls: 0,
                create_batch_calls: 0,
                sync_dirs_calls: Vec::new(),
                read_at_offset_zero: BTreeMap::new(),
                truncate_batch_outcomes: false,
            }
        }
        fn reset_counters(&mut self) {
            self.create_single_calls = 0;
            self.create_batch_calls = 0;
            self.sync_dirs_calls.clear();
            self.read_at_offset_zero.clear();
        }
    }

    impl StorageFs for CountingSimFs {
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            if offset == 0 {
                *self.read_at_offset_zero.entry(path.clone()).or_default() += 1;
            }
            self.inner.read_at(path, offset, buf)
        }
        fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            self.inner.stat(path)
        }
        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.create_single_calls += 1;
            self.inner.create_exclusive(path, bytes)
        }
        fn create_exclusive_batch(
            &mut self,
            items: &[(&StoragePath, &[u8])],
        ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
            self.create_batch_calls += 1;
            let mut outcomes = self.inner.create_exclusive_batch(items)?;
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
            self.inner.publish(path, bytes, mode)
        }
        fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
            self.inner.sync_dir(path)
        }
        fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
            self.sync_dirs_calls
                .push(paths.iter().map(|p| (*p).clone()).collect());
            self.inner.sync_dirs(paths)
        }
    }

    let fixture = fixture();
    let mut store = ClosureBackupStore::new(CountingSimFs::new(), paths());
    let bundle_id = install_fixture(&mut store, &fixture);
    let receipts = receipt_verifier(&fixture);
    let verification = input(&fixture, &receipts, &[]);
    store.storage_mut().reset_counters();

    let outcome = store.restore_backup(&verification).expect("restore backup");
    assert!(matches!(outcome, RestoreOutcome::Restored(_)));
    assert_eq!(store.storage().create_single_calls, 0);
    assert_eq!(store.storage().create_batch_calls, 1);
    assert_eq!(store.storage().sync_dirs_calls.len(), 1);
    let raw_path = paths()
        .object_path(&bundle_id, &fixture.raw_item.original)
        .expect("raw path");
    let marker_path = paths()
        .object_path(&bundle_id, &fixture.marker_item.original)
        .expect("marker path");
    assert_eq!(
        store.storage().read_at_offset_zero.get(&raw_path).copied(),
        None,
        "newly created raw object must not be read back on fresh restore"
    );
    assert_eq!(
        store
            .storage()
            .read_at_offset_zero
            .get(&marker_path)
            .copied(),
        None,
        "newly created marker object must not be read back on fresh restore"
    );

    // Partial restore reads back only AlreadyExists objects, skipping Created ones.
    let mut partial_store = ClosureBackupStore::new(CountingSimFs::new(), paths());
    let partial_bundle_id = install_fixture(&mut partial_store, &fixture);
    let partial_raw_path = paths()
        .object_path(&partial_bundle_id, &fixture.raw_item.original)
        .expect("partial raw path");
    let partial_marker_path = paths()
        .object_path(&partial_bundle_id, &fixture.marker_item.original)
        .expect("partial marker path");
    partial_store
        .storage_mut()
        .create_exclusive(
            &partial_raw_path,
            &fixture.raw_item.encode().expect("raw encode"),
        )
        .expect("seed existing raw object");
    partial_store.storage_mut().reset_counters();
    let partial_outcome = partial_store
        .restore_backup(&verification)
        .expect("partial restore backup");
    assert!(matches!(partial_outcome, RestoreOutcome::Restored(_)));
    assert_eq!(
        partial_store
            .storage()
            .read_at_offset_zero
            .get(&partial_raw_path)
            .copied(),
        Some(1),
        "pre-existing raw object must be read back exactly once"
    );
    assert_eq!(
        partial_store
            .storage()
            .read_at_offset_zero
            .get(&partial_marker_path)
            .copied(),
        None,
        "newly created marker object must not be read back during partial restore"
    );

    // Mismatched outcomes.len() fails closed before restore_head publication.
    let mut bad_store = ClosureBackupStore::new(CountingSimFs::new(), paths());
    install_fixture(&mut bad_store, &fixture);
    bad_store.storage_mut().truncate_batch_outcomes = true;
    assert_eq!(
        bad_store.restore_backup(&verification),
        Err(ClosureBackupError::Storage(StorageFailure::Backend(
            BackendError::new(BackendErrorKind::ProtocolViolation)
        )))
    );
    assert!(bad_store
        .storage()
        .inner
        .volatile_bytes(paths().restore_head())
        .is_none());
}
