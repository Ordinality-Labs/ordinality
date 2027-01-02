use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::PathBuf;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

use super::tests::encoded_chunk;
use super::{DetachedOverlay, ScanOverlayStore, StagedObject, SPILL_PERSIST_BATCH_BYTES};

struct BatchRecordStore {
    inner: MemoryStore,
    batches: RefCell<Vec<(usize, usize)>>,
    hints: RefCell<Vec<(u64, u64)>>,
}

impl BatchRecordStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            batches: RefCell::new(Vec::new()),
            hints: RefCell::new(Vec::new()),
        }
    }
}

impl ObjectStore for BatchRecordStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        let count = objects.len();
        let bytes = objects
            .iter()
            .fold(0usize, |acc, obj| acc.saturating_add(obj.as_bytes().len()));
        self.batches.borrow_mut().push((count, bytes));
        self.inner.put_prepared_batch(objects)
    }

    fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        self.hints
            .borrow_mut()
            .push((expected_objects, expected_bytes));
    }
}

fn build_spilled_detached(
    memory_budget: usize,
    payloads: &[Vec<u8>],
) -> (DetachedOverlay, Vec<(ObjectId, Vec<u8>)>, PathBuf) {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let overlay =
        ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, memory_budget);
    let mut entries = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let id = overlay.put(payload).unwrap();
        entries.push((id, payload.clone()));
    }
    let spill_path = overlay
        .state
        .borrow()
        .spill_dir
        .as_ref()
        .expect("expected spill dir to be created")
        .path()
        .to_path_buf();
    (overlay.into_detached(), entries, spill_path)
}

fn spilled_file_path(detached: &DetachedOverlay, id: &ObjectId) -> PathBuf {
    let Some(StagedObject::Spilled { seq, .. }) = detached.written.get(id) else {
        panic!("expected object {id:?} to be spilled");
    };
    detached
        .spill_dir
        .as_ref()
        .expect("expected spill dir")
        .object_path(*seq)
}

#[test]
fn detached_persist_and_into_persist_span_multiple_spill_chunks_and_clean_up() {
    // One small in-memory object plus 7 spilled objects of ~1.5 MiB each (> 10 MiB total),
    // which must split across multiple 4 MiB SPILL_PERSIST_BATCH_BYTES chunks.
    let in_mem = encoded_chunk(&[0x01u8; 512]);
    let mut payloads = vec![in_mem.clone()];
    for idx in 0..7u8 {
        let mut raw = vec![idx.wrapping_add(0x10); 1_536 * 1024];
        raw[0] = idx;
        payloads.push(encoded_chunk(&raw));
    }
    let budget = in_mem.len().saturating_add(64);
    let expected_total_bytes = payloads
        .iter()
        .fold(0u64, |acc, p| acc.saturating_add(p.len() as u64));

    // 1. DetachedOverlay::persist_into
    let (detached_ref, entries_ref, spill_path_ref) = build_spilled_detached(budget, &payloads);
    assert!(spill_path_ref.is_dir());

    let target_ref = BatchRecordStore::new(HashAlgorithm::Sha384);
    detached_ref.persist_into(&target_ref).unwrap();

    assert_eq!(
        *target_ref.hints.borrow(),
        vec![(payloads.len() as u64, expected_total_bytes)]
    );
    let batches_ref = target_ref.batches.borrow();
    // 1 in-memory batch + at least 3 spilled batches (7 * 1.5 MiB > 10 MiB, max 2 per 4 MiB chunk).
    assert!(
        batches_ref.len() >= 4,
        "expected >= 4 batches, got {:?}",
        *batches_ref
    );
    assert_eq!(batches_ref[0], (1, in_mem.len()));
    for &(count, bytes) in &batches_ref[1..] {
        assert!(count >= 1);
        assert!(
            bytes <= SPILL_PERSIST_BATCH_BYTES,
            "spilled batch {bytes} exceeded limit {SPILL_PERSIST_BATCH_BYTES}"
        );
    }
    for (id, expected) in &entries_ref {
        assert_eq!(&target_ref.get(id).unwrap(), expected);
    }
    assert!(spill_path_ref.is_dir());
    drop(detached_ref);
    assert!(!spill_path_ref.exists());

    // 2. DetachedOverlay::into_persist_into
    let (detached_own, entries_own, spill_path_own) = build_spilled_detached(budget, &payloads);
    assert!(spill_path_own.is_dir());

    let target_own = BatchRecordStore::new(HashAlgorithm::Sha384);
    detached_own.into_persist_into(&target_own).unwrap();
    // Consuming the overlay drops its SpillDir once persistence finishes.
    assert!(!spill_path_own.exists());

    assert_eq!(
        *target_own.hints.borrow(),
        vec![(payloads.len() as u64, expected_total_bytes)]
    );
    let batches_own = target_own.batches.borrow();
    assert_eq!(*batches_own, *batches_ref);
    for (id, expected) in &entries_own {
        assert_eq!(&target_own.get(id).unwrap(), expected);
    }
}

#[test]
fn detached_persist_handles_oversized_single_spilled_object() {
    let small_before = encoded_chunk(&[0x21u8; 256 * 1024]);
    let oversized = encoded_chunk(&vec![0x22u8; SPILL_PERSIST_BATCH_BYTES + 256 * 1024]);
    let small_after = encoded_chunk(&[0x23u8; 256 * 1024]);
    let payloads = [small_before.clone(), oversized.clone(), small_after.clone()];

    // Zero memory budget forces all three objects to spill.
    let (detached_ref, entries_ref, spill_path_ref) = build_spilled_detached(0, &payloads);
    let target_ref = BatchRecordStore::new(HashAlgorithm::Sha384);
    detached_ref.persist_into(&target_ref).unwrap();

    let batches_ref = target_ref.batches.borrow().clone();
    assert_eq!(
        batches_ref,
        vec![
            (1, small_before.len()),
            (1, oversized.len()),
            (1, small_after.len()),
        ]
    );
    for (id, expected) in &entries_ref {
        assert_eq!(&target_ref.get(id).unwrap(), expected);
    }
    drop(detached_ref);
    assert!(!spill_path_ref.exists());

    let (detached_own, entries_own, spill_path_own) = build_spilled_detached(0, &payloads);
    let target_own = BatchRecordStore::new(HashAlgorithm::Sha384);
    detached_own.into_persist_into(&target_own).unwrap();
    assert!(!spill_path_own.exists());
    assert_eq!(*target_own.batches.borrow(), batches_ref);
    for (id, expected) in &entries_own {
        assert_eq!(&target_own.get(id).unwrap(), expected);
    }
}

#[test]
fn detached_persist_reports_corrupted_spill_file_and_cleans_up() {
    let payloads = [
        encoded_chunk(&[0x31u8; 96 * 1024]),
        encoded_chunk(&[0x32u8; 96 * 1024]),
        encoded_chunk(&[0x33u8; 96 * 1024]),
    ];

    // Borrowed persist_into
    let (detached_ref, entries_ref, spill_path_ref) = build_spilled_detached(0, &payloads);
    let corrupt_path_ref = spilled_file_path(&detached_ref, &entries_ref[1].0);
    fs::write(&corrupt_path_ref, b"corrupted-spill-bytes").unwrap();

    let target_ref = BatchRecordStore::new(HashAlgorithm::Sha384);
    let err_ref = detached_ref.persist_into(&target_ref).unwrap_err();
    assert!(
        matches!(err_ref, KernelError::Integrity(_)),
        "expected Integrity error, got {err_ref:?}"
    );
    drop(detached_ref);
    assert!(!spill_path_ref.exists());

    // Owned into_persist_into
    let (detached_own, entries_own, spill_path_own) = build_spilled_detached(0, &payloads);
    let corrupt_path_own = spilled_file_path(&detached_own, &entries_own[1].0);
    fs::write(&corrupt_path_own, b"corrupted-spill-bytes").unwrap();

    let target_own = BatchRecordStore::new(HashAlgorithm::Sha384);
    let err_own = detached_own.into_persist_into(&target_own).unwrap_err();
    assert!(
        matches!(err_own, KernelError::Integrity(_)),
        "expected Integrity error, got {err_own:?}"
    );
    assert!(!spill_path_own.exists());
}

#[test]
fn detached_persist_reports_missing_spill_file_and_cleans_up() {
    let payloads = [
        encoded_chunk(&[0x41u8; 96 * 1024]),
        encoded_chunk(&[0x42u8; 96 * 1024]),
        encoded_chunk(&[0x43u8; 96 * 1024]),
    ];

    // Borrowed persist_into
    let (detached_ref, entries_ref, spill_path_ref) = build_spilled_detached(0, &payloads);
    let missing_path_ref = spilled_file_path(&detached_ref, &entries_ref[2].0);
    fs::remove_file(&missing_path_ref).unwrap();

    let target_ref = BatchRecordStore::new(HashAlgorithm::Sha384);
    let err_ref = detached_ref.persist_into(&target_ref).unwrap_err();
    assert!(
        matches!(err_ref, KernelError::Io(ref err) if err.kind() == io::ErrorKind::NotFound),
        "expected NotFound Io error, got {err_ref:?}"
    );
    drop(detached_ref);
    assert!(!spill_path_ref.exists());

    // Owned into_persist_into
    let (detached_own, entries_own, spill_path_own) = build_spilled_detached(0, &payloads);
    let missing_path_own = spilled_file_path(&detached_own, &entries_own[2].0);
    fs::remove_file(&missing_path_own).unwrap();

    let target_own = BatchRecordStore::new(HashAlgorithm::Sha384);
    let err_own = detached_own.into_persist_into(&target_own).unwrap_err();
    assert!(
        matches!(err_own, KernelError::Io(ref err) if err.kind() == io::ErrorKind::NotFound),
        "expected NotFound Io error, got {err_own:?}"
    );
    assert!(!spill_path_own.exists());
}
