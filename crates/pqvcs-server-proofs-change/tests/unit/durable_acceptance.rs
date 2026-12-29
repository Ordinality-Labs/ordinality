use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata,
    StoragePath, DEFAULT_MAX_OBJECT_BYTES,
};
use pqvcs_server_proofs_change::change_proof::PccDurabilityOutcome;
use pqvcs_wire::sha384;

use std::collections::BTreeMap;

use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_proofs_change::change_proof::durability_digest;
use pqvcs_server_proofs_change::durable_acceptance::{
    capture_durable_acceptance, decode_acceptance_record, encode_acceptance_record,
    CapturedDurableAcceptance, DurableAcceptanceBudget, DurableAcceptanceError,
    DurableAcceptanceInput, DurableAcceptancePaths,
};

#[derive(Debug, Clone)]
struct StoredObject {
    bytes: Vec<u8>,
    generation: u64,
    fence: u64,
}

#[derive(Debug, Default)]
struct MemoryStorage {
    objects: BTreeMap<StoragePath, StoredObject>,
    events: Vec<String>,
    bytes_read: BTreeMap<StoragePath, usize>,
    fail_sync: Option<StoragePath>,
    race_once: bool,
    race_head: Option<StoragePath>,
    race_bytes: Vec<u8>,
}

impl MemoryStorage {
    fn event(&mut self, kind: &str, path: &StoragePath) {
        self.events.push(format!(
            "{kind}:{}",
            String::from_utf8_lossy(&path.as_bytes())
        ));
    }

    fn event_count(&self, kind: &str, path: &StoragePath) -> usize {
        let needle = format!("{kind}:{}", String::from_utf8_lossy(&path.as_bytes()));
        self.events.iter().filter(|event| **event == needle).count()
    }

    fn bytes_read_for(&self, path: &StoragePath) -> usize {
        self.bytes_read.get(path).copied().unwrap_or(0)
    }

    fn head_bytes(&self, path: &StoragePath) -> Vec<u8> {
        self.objects.get(path).unwrap().bytes.clone()
    }
}

impl StorageFs for MemoryStorage {
    fn max_read_bytes(&self) -> usize {
        17
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if offset == 0 {
            self.event("read_start", path);
        }
        let object = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if offset >= object.bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let count = buf.len().min(object.bytes.len() - offset);
        buf[..count].copy_from_slice(&object.bytes[offset..offset + count]);
        *self.bytes_read.entry(path.clone()).or_default() += count;
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let object = self.objects.get(path).ok_or(StorageFailure::NotFound)?;
        Ok(StorageObjectMetadata {
            generation: object.generation,
            fence: FenceToken::new(object.fence),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.event("create", path);
        if self.objects.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.objects.insert(
            path.clone(),
            StoredObject {
                bytes: bytes.to_vec(),
                generation: 1,
                fence: 101,
            },
        );
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        if self.race_once
            && self.race_head.as_ref().is_some_and(|head| head == path)
            && bytes != self.race_bytes.as_slice()
        {
            self.race_once = false;
            let race_mode = match self.objects.get(path) {
                Some(current) => PublishMode::ReplaceExpected {
                    generation: current.generation,
                    fence: FenceToken::new(current.fence),
                },
                None => PublishMode::NoReplace,
            };
            let race_bytes = self.race_bytes.clone();
            self.publish(path, &race_bytes, race_mode)?;
        }
        self.event("publish", path);
        let current = self.objects.get(path).cloned();
        match (mode, current) {
            (PublishMode::NoReplace, Some(_)) => Err(StorageFailure::AlreadyExists),
            (PublishMode::ReplaceExpected { generation, fence }, Some(current)) => {
                if current.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: current.generation,
                    });
                }
                if current.fence != fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: current.fence,
                    });
                }
                let generation = current.generation + 1;
                let fence = current.fence + 1;
                self.objects.insert(
                    path.clone(),
                    StoredObject {
                        bytes: bytes.to_vec(),
                        generation,
                        fence,
                    },
                );
                Ok(PublishReceipt {
                    generation,
                    fence: FenceToken::new(fence),
                })
            }
            (PublishMode::ReplaceExpected { .. }, None) => Err(StorageFailure::NotFound),
            (PublishMode::NoReplace, None) => {
                self.objects.insert(
                    path.clone(),
                    StoredObject {
                        bytes: bytes.to_vec(),
                        generation: 1,
                        fence: 201,
                    },
                );
                Ok(PublishReceipt {
                    generation: 1,
                    fence: FenceToken::new(201),
                })
            }
        }
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.event("sync", path);
        if self.fail_sync.as_ref().is_some_and(|failed| failed == path) {
            Err(StorageFailure::Timeout)
        } else {
            Ok(())
        }
    }
}

fn paths() -> DurableAcceptancePaths {
    DurableAcceptancePaths::new(
        StoragePath::parse(b"objects").unwrap(),
        StoragePath::parse(b"staged").unwrap(),
        StoragePath::parse(b"acceptance/head").unwrap(),
    )
    .unwrap()
}

fn input(position: u64, operation: &[u8]) -> DurableAcceptanceInput {
    DurableAcceptanceInput {
        writer: vec![7u8; 48],
        operation_position: position,
        operation_bytes: operation.to_vec(),
        object_bytes: vec![b"z-last".to_vec(), b"a-first".to_vec()],
    }
}

fn capture(
    storage: &mut MemoryStorage,
    paths: &DurableAcceptancePaths,
    input: &DurableAcceptanceInput,
) -> Result<CapturedDurableAcceptance, DurableAcceptanceError> {
    capture_durable_acceptance(storage, paths, input, &DurableAcceptanceBudget::default())
}

#[test]
fn storage_durable_acceptance_first_capture_returns_complete_receipts() {
    let paths = paths();
    let mut storage = MemoryStorage::default();
    let input = input(9, b"operation-one");

    let captured = capture(&mut storage, &paths, &input).unwrap();
    let facts = captured.facts.clone();

    let operation_id = sha384(b"operation-one");
    let mut object_ids = input
        .object_bytes
        .iter()
        .map(|bytes| sha384(bytes).to_vec())
        .collect::<Vec<_>>();
    object_ids.sort();
    assert_eq!(facts.outcome, PccDurabilityOutcome::Durable);
    assert_eq!(facts.operation_id, operation_id.to_vec());
    assert_eq!(facts.operation_position, 9);
    assert_eq!(facts.object_ids, object_ids);
    assert_eq!(facts.append_operation_id, operation_id.to_vec());
    assert_eq!(facts.append_journal_sequence, 9);
    assert_eq!(facts.append_status, b"durable".to_vec());
    assert_eq!(facts.generation_writer, vec![7u8; 48]);
    assert_eq!(facts.generation, 1);
    assert_eq!(facts.fence, 201);
    assert!(facts.compared);
    assert!(facts.data_sync);
    assert!(facts.directory_sync);
    assert_eq!(facts.append_reread, facts.published_reread);
    assert_eq!(facts.staged_reread, facts.published_reread);
    assert_eq!(
        captured.record.bytes(1),
        Some(facts.operation_id.as_slice())
    );
    assert_eq!(captured.record.uint(2), Some(facts.operation_position));
    assert_eq!(
        captured.record.bytes_list(3),
        Some(facts.object_ids.as_slice())
    );
    assert_eq!(
        captured.record.bytes(16),
        Some(durability_digest(&captured.record).unwrap().as_slice())
    );

    let head_bytes = storage.head_bytes(&paths.acceptance_head);
    assert_eq!(sha384(&head_bytes).to_vec(), facts.published_reread);
    let decoded = decode_acceptance_record(&head_bytes).unwrap();
    assert_eq!(decoded.operation_bytes, b"operation-one".to_vec());

    let publish_index = storage
        .events
        .iter()
        .position(|event| event.starts_with("publish:acceptance/head"))
        .unwrap();
    let object_sync_index = storage
        .events
        .iter()
        .position(|event| event == "sync:objects")
        .unwrap();
    let staged_sync_index = storage
        .events
        .iter()
        .position(|event| event == "sync:staged")
        .unwrap();
    let head_sync_index = storage
        .events
        .iter()
        .rposition(|event| event == "sync:acceptance")
        .unwrap();
    assert!(object_sync_index < publish_index);
    assert!(staged_sync_index < publish_index);
    assert!(publish_index < head_sync_index);
}

#[test]
fn storage_durable_acceptance_exact_retry_returns_original_receipt_without_republish() {
    let paths = paths();
    let mut storage = MemoryStorage::default();
    let input = input(9, b"operation-one");
    let first = capture(&mut storage, &paths, &input).unwrap().facts;
    let first_generation = storage
        .objects
        .get(&paths.acceptance_head)
        .unwrap()
        .generation;
    let publish_count = storage.event_count("publish", &paths.acceptance_head);

    let retry = capture(&mut storage, &paths, &input).unwrap().facts;

    assert_eq!(retry.outcome, PccDurabilityOutcome::ExactRetry);
    assert_eq!(retry.operation_id, first.operation_id);
    assert_eq!(retry.operation_position, first.operation_position);
    assert_eq!(retry.object_ids, first.object_ids);
    assert_eq!(retry.append_reread, first.append_reread);
    assert_eq!(retry.generation, first.generation);
    assert_eq!(retry.fence, first.fence);
    assert!(retry.compared);
    assert!(retry.data_sync);
    assert!(retry.directory_sync);
    assert_eq!(
        storage.event_count("publish", &paths.acceptance_head),
        publish_count
    );
    assert_eq!(
        storage
            .objects
            .get(&paths.acceptance_head)
            .unwrap()
            .generation,
        first_generation
    );
}

#[test]
fn storage_durable_acceptance_stale_writer_loses_generation_fence_race() {
    let paths = paths();
    let mut storage = MemoryStorage::default();
    let first = input(1, b"operation-one");
    capture(&mut storage, &paths, &first).unwrap();

    let loser = input(2, b"loser-operation");
    let winner_writer = vec![8u8; 48];
    let winner_record =
        encode_acceptance_record(&winner_writer, 2, b"winner-operation", &[]).unwrap();
    storage.race_once = true;
    storage.race_head = Some(paths.acceptance_head.clone());
    storage.race_bytes = winner_record.clone();

    let error = capture(&mut storage, &paths, &loser).unwrap_err();

    assert!(matches!(
        error,
        DurableAcceptanceError::StaleWriter(StorageFailure::GenerationMismatch { .. })
    ));
    assert_eq!(storage.head_bytes(&paths.acceptance_head), winner_record);
    let decoded = decode_acceptance_record(&storage.head_bytes(&paths.acceptance_head)).unwrap();
    assert_eq!(decoded.operation_bytes, b"winner-operation".to_vec());
}

#[test]
fn storage_durable_acceptance_pre_publish_sync_failure_leaves_head_untouched() {
    let paths = paths();
    let mut storage = MemoryStorage {
        fail_sync: Some(paths.objects_prefix.clone()),
        ..Default::default()
    };
    let input = input(1, b"operation-one");

    let error = capture(&mut storage, &paths, &input).unwrap_err();

    assert!(matches!(
        error,
        DurableAcceptanceError::Storage {
            stage: "object directory sync",
            failure: StorageFailure::Timeout,
        }
    ));
    assert_eq!(
        storage.stat(&paths.acceptance_head).unwrap_err(),
        StorageFailure::NotFound
    );
    assert_eq!(storage.event_count("publish", &paths.acceptance_head), 0);
}

#[test]
fn storage_durable_acceptance_post_publish_sync_failure_is_indeterminate_then_exact_retry_converges(
) {
    let paths = paths();
    let mut storage = MemoryStorage {
        fail_sync: Some(paths.acceptance_head.parent()),
        ..Default::default()
    };
    let input = input(1, b"operation-one");

    let error = capture(&mut storage, &paths, &input).unwrap_err();

    assert!(matches!(
        error,
        DurableAcceptanceError::Indeterminate {
            stage: "acceptance directory sync",
            failure: StorageFailure::Timeout,
        }
    ));
    assert!(storage.stat(&paths.acceptance_head).is_ok());

    storage.fail_sync = None;
    let publish_count = storage.event_count("publish", &paths.acceptance_head);
    let retry = capture(&mut storage, &paths, &input).unwrap().facts;
    assert_eq!(retry.outcome, PccDurabilityOutcome::ExactRetry);
    assert_eq!(retry.operation_position, 1);
    assert_eq!(
        storage.event_count("publish", &paths.acceptance_head),
        publish_count
    );
}

#[test]
fn storage_durable_acceptance_conflicting_staged_bytes_fail_before_publication() {
    let paths = paths();
    let mut storage = MemoryStorage::default();
    let input = input(1, b"operation-one");
    let operation_id = sha384(&input.operation_bytes);
    let staged_path = paths.staged_path(&operation_id).unwrap();
    storage
        .create_exclusive(&staged_path, b"different staged bytes")
        .unwrap();

    let error = capture(&mut storage, &paths, &input).unwrap_err();

    assert_eq!(
        error,
        DurableAcceptanceError::ConflictingBytes("staged acceptance")
    );
    assert_eq!(
        storage.stat(&paths.acceptance_head).unwrap_err(),
        StorageFailure::NotFound
    );
    assert_eq!(storage.event_count("publish", &paths.acceptance_head), 0);
}

#[test]
fn storage_durable_acceptance_regressed_position_is_refused_without_publication() {
    let paths = paths();
    let mut storage = MemoryStorage::default();
    capture(&mut storage, &paths, &input(7, b"operation-one")).unwrap();
    let stale_position = input(7, b"operation-two");

    let error = capture(&mut storage, &paths, &stale_position).unwrap_err();

    assert_eq!(
        error,
        DurableAcceptanceError::OperationPositionRegression {
            current: 7,
            attempted: 7,
        }
    );
    assert_eq!(storage.event_count("publish", &paths.acceptance_head), 1);
}

#[test]
fn storage_durable_acceptance_without_objects_does_not_require_unused_object_directory() {
    let paths = paths();
    let mut storage = MemoryStorage {
        fail_sync: Some(paths.objects_prefix.clone()),
        ..Default::default()
    };
    let mut input = input(1, b"operation-without-objects");
    input.object_bytes.clear();

    let captured = capture(&mut storage, &paths, &input).unwrap();

    assert_eq!(captured.facts.outcome, PccDurabilityOutcome::Durable);
    assert!(captured.facts.object_ids.is_empty());
    assert_eq!(storage.event_count("sync", &paths.objects_prefix), 0);
}

#[test]
fn storage_durable_acceptance_capacity_bound_accepts_last_object_and_refuses_next() {
    let paths = paths();
    let budget = DurableAcceptanceBudget {
        max_objects: 2,
        ..Default::default()
    };

    let mut exact_storage = MemoryStorage::default();
    let exact_input = input(1, b"capacity-exact");
    capture_durable_acceptance(&mut exact_storage, &paths, &exact_input, &budget).unwrap();

    let mut over_input = input(1, b"capacity-over");
    over_input.object_bytes.push(b"third".to_vec());
    let mut over_storage = MemoryStorage::default();
    let error =
        capture_durable_acceptance(&mut over_storage, &paths, &over_input, &budget).unwrap_err();

    assert_eq!(
        error,
        DurableAcceptanceError::InvalidInput("objectBytes count")
    );
    assert!(over_storage.events.is_empty());
    assert_eq!(
        over_storage.stat(&paths.acceptance_head).unwrap_err(),
        StorageFailure::NotFound
    );
}

#[test]
fn storage_durable_acceptance_fresh_capture_reads_objects_and_staged_once_after_sync() {
    let paths = paths();
    let mut storage = MemoryStorage::default();
    let mut input = input(1, b"operation-single-reread");
    // Use multi-chunk payloads (> MemoryStorage::max_read_bytes() == 17) to exercise buffer reuse.
    input.object_bytes = vec![vec![0x11; 64], vec![0x22; 100], Vec::new()];

    let captured = capture(&mut storage, &paths, &input).unwrap();
    assert_eq!(captured.facts.outcome, PccDurabilityOutcome::Durable);

    let object_sync_index = storage
        .events
        .iter()
        .position(|event| event == "sync:objects")
        .unwrap();
    let staged_sync_index = storage
        .events
        .iter()
        .position(|event| event == "sync:staged")
        .unwrap();
    let publish_index = storage
        .events
        .iter()
        .position(|event| event == "publish:acceptance/head")
        .unwrap();

    for bytes in &input.object_bytes {
        let id = sha384(bytes);
        let path = paths.object_path(&id).unwrap();
        assert_eq!(storage.event_count("read_start", &path), 1);
        assert_eq!(storage.bytes_read_for(&path), bytes.len());
        let read_index = storage
            .events
            .iter()
            .position(|event| {
                event == &format!("read_start:{}", String::from_utf8_lossy(&path.as_bytes()))
            })
            .unwrap();
        assert!(object_sync_index < read_index);
        assert!(read_index < publish_index);
    }

    let operation_id = sha384(&input.operation_bytes);
    let staged_path = paths.staged_path(&operation_id).unwrap();
    let head_bytes = storage.head_bytes(&paths.acceptance_head);
    assert_eq!(storage.event_count("read_start", &staged_path), 1);
    assert_eq!(storage.bytes_read_for(&staged_path), head_bytes.len());
    let staged_read_index = storage
        .events
        .iter()
        .position(|event| {
            event
                == &format!(
                    "read_start:{}",
                    String::from_utf8_lossy(&staged_path.as_bytes())
                )
        })
        .unwrap();
    assert!(staged_sync_index < staged_read_index);
    assert!(staged_read_index < publish_index);
}

#[test]
fn storage_durable_acceptance_conflicting_existing_bytes_fail_before_sync_dir() {
    let paths = paths();
    let input = input(1, b"operation-conflict-before-sync");

    // 1. Conflicting payload object (same length, different bytes) fails before sync:objects.
    let mut storage = MemoryStorage::default();
    let first_obj_id = sha384(&input.object_bytes[0]);
    let first_obj_path = paths.object_path(&first_obj_id).unwrap();
    storage
        .create_exclusive(&first_obj_path, b"X-last")
        .unwrap();
    let err = capture(&mut storage, &paths, &input).unwrap_err();
    assert_eq!(
        err,
        DurableAcceptanceError::ConflictingBytes("payload object")
    );
    assert_eq!(storage.event_count("sync", &paths.objects_prefix), 0);
    assert_eq!(storage.event_count("publish", &paths.acceptance_head), 0);

    // 2. Oversized existing payload object triggers BoundsExceeded -> ConflictingBytes before sync:objects.
    let mut storage = MemoryStorage::default();
    let mut oversized = input.object_bytes[0].clone();
    oversized.extend_from_slice(b"-extra-trailing-bytes");
    storage
        .create_exclusive(&first_obj_path, &oversized)
        .unwrap();
    let err = capture(&mut storage, &paths, &input).unwrap_err();
    assert_eq!(
        err,
        DurableAcceptanceError::ConflictingBytes("payload object")
    );
    assert_eq!(storage.event_count("sync", &paths.objects_prefix), 0);
    assert_eq!(storage.event_count("publish", &paths.acceptance_head), 0);

    // 3. Conflicting existing staged record fails before sync:staged.
    let mut storage = MemoryStorage::default();
    let operation_id = sha384(&input.operation_bytes);
    let staged_path = paths.staged_path(&operation_id).unwrap();
    storage
        .create_exclusive(&staged_path, b"conflicting staged bytes")
        .unwrap();
    let err = capture(&mut storage, &paths, &input).unwrap_err();
    assert_eq!(
        err,
        DurableAcceptanceError::ConflictingBytes("staged acceptance")
    );
    assert_eq!(storage.event_count("sync", &paths.staged_prefix), 0);
    assert_eq!(storage.event_count("publish", &paths.acceptance_head), 0);
}

#[derive(Debug)]
struct WideBatchStorage {
    inner: MemoryStorage,
    max_read_bytes: usize,
    read_calls: BTreeMap<StoragePath, usize>,
    batch_calls: usize,
    last_batch_len: usize,
}

impl WideBatchStorage {
    fn new(max_read_bytes: usize) -> Self {
        Self {
            inner: MemoryStorage::default(),
            max_read_bytes,
            read_calls: BTreeMap::new(),
            batch_calls: 0,
            last_batch_len: 0,
        }
    }

    fn read_calls_for(&self, path: &StoragePath) -> usize {
        self.read_calls.get(path).copied().unwrap_or(0)
    }
}

impl StorageFs for WideBatchStorage {
    fn max_read_bytes(&self) -> usize {
        self.max_read_bytes
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        *self.read_calls.entry(path.clone()).or_default() += 1;
        if buf.len() > self.max_read_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        self.inner.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.batch_calls += 1;
        self.last_batch_len = items.len();
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            match self.inner.create_exclusive(path, bytes) {
                Ok(()) => outcomes.push(CreateExclusiveOutcome::Created),
                Err(StorageFailure::AlreadyExists) => {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                }
                Err(failure) => return Err(failure),
            }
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
}

#[test]
fn storage_durable_acceptance_widens_rereads_and_batches_payload_creates() {
    let paths = paths();
    let budget = DurableAcceptanceBudget::default();
    let payload_4m = vec![0xA5u8; 4 * 1024 * 1024];
    let payload_16m = vec![0x5Au8; 16 * 1024 * 1024];
    let id_4m = sha384(&payload_4m);
    let id_16m = sha384(&payload_16m);
    let path_4m = paths.object_path(&id_4m).unwrap();
    let path_16m = paths.object_path(&id_16m).unwrap();

    let mut storage = WideBatchStorage::new(DEFAULT_MAX_OBJECT_BYTES);
    let input = DurableAcceptanceInput {
        writer: vec![9u8; 48],
        operation_position: 1,
        operation_bytes: b"large-batch-op".to_vec(),
        object_bytes: vec![payload_4m, payload_16m],
    };

    let captured = capture_durable_acceptance(&mut storage, &paths, &input, &budget).unwrap();
    assert_eq!(captured.facts.outcome, PccDurabilityOutcome::Durable);
    assert_eq!(storage.batch_calls, 1);
    assert_eq!(storage.last_batch_len, 3);
    assert_eq!(storage.inner.event_count("sync", &paths.objects_prefix), 1);
    assert_eq!(storage.inner.event_count("sync", &paths.staged_prefix), 1);
    assert!(
        storage.read_calls_for(&path_4m) <= 2,
        "4 MiB reread should take at most 2 read_at calls, got {}",
        storage.read_calls_for(&path_4m)
    );
    assert!(
        storage.read_calls_for(&path_16m) <= 2,
        "16 MiB reread should take at most 2 read_at calls, got {}",
        storage.read_calls_for(&path_16m)
    );
}

#[derive(Debug, Default)]
struct CountingAcceptanceStorage {
    inner: MemoryStorage,
    create_single_calls: usize,
    create_batch_calls: usize,
    create_batch_lens: Vec<usize>,
    publish_calls: usize,
    sync_dir_calls: Vec<StoragePath>,
    sync_dirs_calls: Vec<Vec<StoragePath>>,
    truncate_batch_outcomes: bool,
}

impl CountingAcceptanceStorage {
    fn reset_counts(&mut self) {
        self.create_single_calls = 0;
        self.create_batch_calls = 0;
        self.create_batch_lens.clear();
        self.publish_calls = 0;
        self.sync_dir_calls.clear();
        self.sync_dirs_calls.clear();
    }
}

impl StorageFs for CountingAcceptanceStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.create_single_calls += 1;
        self.inner.create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_batch_calls += 1;
        self.create_batch_lens.push(items.len());
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            match self.inner.create_exclusive(path, bytes) {
                Ok(()) => outcomes.push(CreateExclusiveOutcome::Created),
                Err(StorageFailure::AlreadyExists) => {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                }
                Err(failure) => return Err(failure),
            }
        }
        if self.truncate_batch_outcomes && !outcomes.is_empty() {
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
        self.publish_calls += 1;
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.sync_dir_calls.push(path.clone());
        self.inner.sync_dir(path)
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.sync_dirs_calls
            .push(paths.iter().map(|path| (*path).clone()).collect());
        for path in paths {
            self.inner.sync_dir(path)?;
        }
        Ok(())
    }
}

#[test]
fn storage_durable_acceptance_coalesces_batch_creates_and_sync_dirs() {
    let paths = paths();
    let budget = DurableAcceptanceBudget::default();
    let multi_input = input(1, b"coalesced-multi-object");

    // 1. Fresh capture with 2 payload objects: 1 batch (2 objects + 1 staged), 0 single creates,
    //    1 pre-publication sync_dirs([objects, staged]), 1 publish, 1 head sync_dir([acceptance]).
    let mut storage = CountingAcceptanceStorage::default();
    let captured = capture_durable_acceptance(&mut storage, &paths, &multi_input, &budget).unwrap();
    assert_eq!(captured.facts.outcome, PccDurabilityOutcome::Durable);
    assert_eq!(storage.create_batch_calls, 1);
    assert_eq!(storage.create_batch_lens, vec![3]);
    assert_eq!(storage.create_single_calls, 0);
    assert_eq!(storage.publish_calls, 1);
    assert_eq!(
        storage.sync_dirs_calls,
        vec![vec![
            paths.objects_prefix.clone(),
            paths.staged_prefix.clone(),
        ]]
    );
    assert_eq!(storage.sync_dir_calls, vec![paths.acceptance_head.parent()]);

    // 2. Exact retry: 1 batch (3 items), 0 single creates, 0 publishes, 0 sync_dir,
    //    1 sync_dirs([objects, staged, acceptance]).
    storage.reset_counts();
    let retry = capture_durable_acceptance(&mut storage, &paths, &multi_input, &budget).unwrap();
    assert_eq!(retry.facts.outcome, PccDurabilityOutcome::ExactRetry);
    assert_eq!(storage.create_batch_calls, 1);
    assert_eq!(storage.create_batch_lens, vec![3]);
    assert_eq!(storage.create_single_calls, 0);
    assert_eq!(storage.publish_calls, 0);
    assert!(storage.sync_dir_calls.is_empty());
    assert_eq!(
        storage.sync_dirs_calls,
        vec![vec![
            paths.objects_prefix.clone(),
            paths.staged_prefix.clone(),
            paths.acceptance_head.parent(),
        ]]
    );

    // 3. Fresh capture + exact retry with 0 payload objects omits unused objects_prefix.
    let mut empty_input = input(2, b"coalesced-zero-objects");
    empty_input.object_bytes.clear();
    storage.reset_counts();
    let captured_empty =
        capture_durable_acceptance(&mut storage, &paths, &empty_input, &budget).unwrap();
    assert_eq!(captured_empty.facts.outcome, PccDurabilityOutcome::Durable);
    assert_eq!(storage.create_batch_calls, 1);
    assert_eq!(storage.create_batch_lens, vec![1]);
    assert_eq!(storage.create_single_calls, 0);
    assert_eq!(storage.publish_calls, 1);
    assert_eq!(
        storage.sync_dirs_calls,
        vec![vec![paths.staged_prefix.clone()]]
    );
    assert_eq!(storage.sync_dir_calls, vec![paths.acceptance_head.parent()]);

    storage.reset_counts();
    let retry_empty =
        capture_durable_acceptance(&mut storage, &paths, &empty_input, &budget).unwrap();
    assert_eq!(retry_empty.facts.outcome, PccDurabilityOutcome::ExactRetry);
    assert_eq!(storage.create_batch_calls, 1);
    assert_eq!(storage.create_batch_lens, vec![1]);
    assert_eq!(storage.create_single_calls, 0);
    assert_eq!(storage.publish_calls, 0);
    assert!(storage.sync_dir_calls.is_empty());
    assert_eq!(
        storage.sync_dirs_calls,
        vec![vec![
            paths.staged_prefix.clone(),
            paths.acceptance_head.parent(),
        ]]
    );

    // 4. Mismatched outcomes.len() fails closed before sync_dirs or publish.
    let mut bad_storage = CountingAcceptanceStorage {
        truncate_batch_outcomes: true,
        ..Default::default()
    };
    let err =
        capture_durable_acceptance(&mut bad_storage, &paths, &multi_input, &budget).unwrap_err();
    assert!(matches!(
        err,
        DurableAcceptanceError::Storage {
            stage: "object write",
            failure: StorageFailure::Backend(_),
        }
    ));
    assert!(bad_storage.sync_dirs_calls.is_empty());
    assert!(bad_storage.sync_dir_calls.is_empty());
    assert_eq!(bad_storage.publish_calls, 0);
}
