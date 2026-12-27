use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_hosted_lifecycle::client_land_sync::{
    classify_land_outcome, object_id, ClientLandSyncError, FetchedObject, LandIntentInput,
    LandNextAction, LandOutbox, LandRetryPolicy, LandTransportOutcome, RemoteCursor,
};

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn cursor(fill: u8) -> RemoteCursor {
    RemoteCursor {
        domain: [0xd0; 16],
        repo: [0xa0; 16],
        journal_log: [0x10; 16],
        repo_log: [0x11; 16],
        main_size: 2,
        main: id(fill),
        journal_size: 4,
        journal_root: id(fill.wrapping_add(1)),
        publication_serial: 6,
        publication_head: id(fill.wrapping_add(2)),
        receipt_bytes: Vec::new(),
    }
}

#[test]
fn cursor_round_trip_and_equal_size_root_change_refusal() {
    let cursor = cursor(7);
    let bytes = cursor.encode().expect("encode");
    assert_eq!(RemoteCursor::decode(&bytes).expect("decode"), cursor);
    let mut changed = cursor.clone();
    changed.main = id(8);
    assert_eq!(
        cursor.check_successor(&changed),
        Err(ClientLandSyncError::CursorRollback { field: "main" })
    );
}

#[test]
fn outbox_pending_and_completed_round_trip() {
    let pending = LandOutbox::pending(LandIntentInput {
        token: [9; 16],
        canonical_payload: b"payload".to_vec(),
        signed_intent: b"signed".to_vec(),
        entry: id(1),
        base_main_size: 2,
        base_main: id(2),
    })
    .expect("pending");
    let bytes = pending.encode().expect("encode");
    assert_eq!(LandOutbox::decode(&bytes).expect("decode"), pending);
    let completed = pending.completed(3, id(1)).expect("complete");
    let bytes = completed.encode().expect("encode completed");
    assert_eq!(
        LandOutbox::decode(&bytes).expect("decode completed"),
        completed
    );
}

#[test]
fn retry_classifier_preserves_strict_412_and_payload_422() {
    assert_eq!(
        classify_land_outcome(
            LandTransportOutcome::HeadMoved,
            LandRetryPolicy {
                max_attempts: 2,
                attempts_used: 1,
                strict_if_match: false,
            },
        ),
        LandNextAction::ReprepareOnActualHead {
            without_new_client_signature: true,
        }
    );
    assert_eq!(
        classify_land_outcome(
            LandTransportOutcome::HeadMoved,
            LandRetryPolicy {
                max_attempts: 2,
                attempts_used: 1,
                strict_if_match: true,
            },
        ),
        LandNextAction::StopPreconditionFailed
    );
    assert_eq!(
        classify_land_outcome(
            LandTransportOutcome::TokenPayloadMismatch,
            LandRetryPolicy {
                max_attempts: 2,
                attempts_used: 1,
                strict_if_match: false,
            },
        ),
        LandNextAction::StopTokenPayloadMismatch
    );
}

#[test]
fn fetched_object_binds_content_digest() {
    let bytes = b"object bytes".to_vec();
    let id = object_id(HashAlg::Sha384, &bytes);
    assert!(FetchedObject::new(id, bytes.clone()).is_ok());
    let wrong = TypedId {
        alg: HashAlg::Sha384,
        digest: vec![0; 48],
    };
    assert_eq!(
        FetchedObject::new(wrong, bytes),
        Err(ClientLandSyncError::ObjectIntegrity { field: "object" })
    );
}

#[test]
fn profile_set_is_not_needed_for_pure_sync_types() {
    let _ = Profile::Default;
}

#[test]
fn apply_verified_fetch_batches_writes_syncs_and_rereads_once() {
    use std::collections::BTreeMap;

    use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_foundation::storage::{
        CreateExclusiveOutcome, FenceToken, PublishMode, PublishReceipt, StorageFs,
        StorageObjectMetadata, StoragePath,
    };
    use pqvcs_server_hosted_lifecycle::client_land_sync::{
        apply_verified_fetch, fetch_closure_digest, ClientRemotePaths, VerifiedFetch,
    };

    struct CountingMemFs {
        objects: BTreeMap<StoragePath, (Vec<u8>, u64, u64)>,
        create_single_calls: usize,
        create_batch_calls: usize,
        sync_dir_calls: Vec<StoragePath>,
        sync_dirs_calls: Vec<Vec<StoragePath>>,
        read_calls: BTreeMap<StoragePath, usize>,
        truncate_batch_outcomes: bool,
        corrupt_on_reread: Option<StoragePath>,
    }

    impl CountingMemFs {
        fn new() -> Self {
            Self {
                objects: BTreeMap::new(),
                create_single_calls: 0,
                create_batch_calls: 0,
                sync_dir_calls: Vec::new(),
                sync_dirs_calls: Vec::new(),
                read_calls: BTreeMap::new(),
                truncate_batch_outcomes: false,
                corrupt_on_reread: None,
            }
        }
    }

    impl StorageFs for CountingMemFs {
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            *self.read_calls.entry(path.clone()).or_default() += 1;
            let Some((bytes, _, _)) = self.objects.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            let mut data = bytes.clone();
            if self.corrupt_on_reread.as_ref() == Some(path) && !data.is_empty() {
                data[0] ^= 0xFF;
            }
            let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if start > data.len() {
                return Err(StorageFailure::OutOfRange);
            }
            let slice = &data[start..];
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        }
        fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            let Some((_, generation, fence)) = self.objects.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            Ok(StorageObjectMetadata {
                generation: *generation,
                fence: FenceToken::new(*fence),
            })
        }
        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.create_single_calls += 1;
            if self.objects.contains_key(path) {
                return Err(StorageFailure::AlreadyExists);
            }
            self.objects.insert(path.clone(), (bytes.to_vec(), 0, 1));
            Ok(())
        }
        fn create_exclusive_batch(
            &mut self,
            items: &[(&StoragePath, &[u8])],
        ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
            self.create_batch_calls += 1;
            let mut outcomes = Vec::with_capacity(items.len());
            for (path, bytes) in items {
                if self.objects.contains_key(*path) {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                } else {
                    self.objects
                        .insert((*path).clone(), ((*bytes).to_vec(), 0, 1));
                    outcomes.push(CreateExclusiveOutcome::Created);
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
            let (gen_next, fence_next) = match mode {
                PublishMode::NoReplace => {
                    if self.objects.contains_key(path) {
                        return Err(StorageFailure::AlreadyExists);
                    }
                    (0, 1)
                }
                PublishMode::ReplaceExpected { generation, fence } => {
                    let Some((_, g, f)) = self.objects.get(path) else {
                        return Err(StorageFailure::NotFound);
                    };
                    if *g != generation {
                        return Err(StorageFailure::GenerationMismatch {
                            expected: generation,
                            actual: *g,
                        });
                    }
                    if *f != fence.get() {
                        return Err(StorageFailure::FenceMismatch {
                            expected: fence.get(),
                            actual: *f,
                        });
                    }
                    (generation + 1, fence.get() + 1)
                }
            };
            self.objects
                .insert(path.clone(), (bytes.to_vec(), gen_next, fence_next));
            Ok(PublishReceipt {
                generation: gen_next,
                fence: FenceToken::new(fence_next),
            })
        }
        fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
            self.sync_dir_calls.push(path.clone());
            Ok(())
        }
        fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
            self.sync_dirs_calls
                .push(paths.iter().map(|p| (*p).clone()).collect());
            Ok(())
        }
    }

    let paths = ClientRemotePaths::new(
        StoragePath::parse(b".ord/remotes/origin/pins").unwrap(),
        StoragePath::parse(b".ord/remotes/origin/outbox").unwrap(),
        StoragePath::parse(b".ord/remotes/origin/cursor").unwrap(),
        StoragePath::parse(b".ord/remotes/origin/objects").unwrap(),
    )
    .unwrap();
    let o1 = FetchedObject::new(object_id(HashAlg::Sha384, b"alpha"), b"alpha".to_vec()).unwrap();
    let o2 = FetchedObject::new(object_id(HashAlg::Sha384, b"beta"), b"beta".to_vec()).unwrap();
    let mut objects = vec![o1, o2];
    objects.sort_by(|a, b| a.id().cmp(b.id()));
    let closure = fetch_closure_digest(HashAlg::Sha384, &objects).unwrap();
    let fetch = VerifiedFetch::new(objects, closure, cursor(7)).unwrap();

    // Fresh apply: 1 create_exclusive_batch, 0 create_exclusive, 1 sync_dirs, 1 reread per object.
    let mut fs = CountingMemFs::new();
    let report = apply_verified_fetch(&mut fs, &paths, &fetch).expect("fresh apply");
    assert_eq!(report.objects_written, 2);
    assert_eq!(report.objects_existing, 0);
    assert_eq!(fs.create_single_calls, 0);
    assert_eq!(fs.create_batch_calls, 1);
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    assert!(fs.sync_dirs_calls[0].contains(paths.objects()));
    let sha384_dir = StoragePath::parse(b".ord/remotes/origin/objects/sha384").unwrap();
    assert!(fs.sync_dirs_calls[0].contains(&sha384_dir));
    // Each small object is read in one chunk + one EOF read (<=2 read_at calls, i.e., one read_object pass).
    let object_paths: Vec<StoragePath> = fs
        .objects
        .keys()
        .filter(|p| p.as_bytes().starts_with(b".ord/remotes/origin/objects/"))
        .cloned()
        .collect();
    assert_eq!(object_paths.len(), 2);
    for path in &object_paths {
        assert_eq!(fs.read_calls.get(path).copied().unwrap_or(0), 2);
    }

    // Re-apply with all objects existing: still 1 batch, 1 sync_dirs, 1 read_object pass per object.
    fs.read_calls.clear();
    fs.create_batch_calls = 0;
    fs.sync_dirs_calls.clear();
    let again = apply_verified_fetch(&mut fs, &paths, &fetch).expect("existing apply");
    assert_eq!(again.objects_written, 0);
    assert_eq!(again.objects_existing, 2);
    assert_eq!(fs.create_single_calls, 0);
    assert_eq!(fs.create_batch_calls, 1);
    assert_eq!(fs.sync_dirs_calls.len(), 1);
    for path in &object_paths {
        assert_eq!(fs.read_calls.get(path).copied().unwrap_or(0), 2);
    }

    // Mismatched outcomes.len() fails closed before cursor publication.
    let mut bad_len_fs = CountingMemFs::new();
    bad_len_fs.truncate_batch_outcomes = true;
    assert_eq!(
        apply_verified_fetch(&mut bad_len_fs, &paths, &fetch),
        Err(ClientLandSyncError::Storage(StorageFailure::Backend(
            BackendError::new(BackendErrorKind::ProtocolViolation)
        )))
    );
    assert!(!bad_len_fs.objects.contains_key(paths.cursor()));

    // Post-barrier tamper mismatch on newly written object fails closed before cursor publication.
    let mut tamper_fs = CountingMemFs::new();
    tamper_fs.corrupt_on_reread = Some(object_paths[0].clone());
    assert_eq!(
        apply_verified_fetch(&mut tamper_fs, &paths, &fetch),
        Err(ClientLandSyncError::ObjectIntegrity {
            field: "object.reread"
        })
    );
    assert!(!tamper_fs.objects.contains_key(paths.cursor()));
}
