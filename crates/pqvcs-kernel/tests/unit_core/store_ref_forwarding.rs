use std::cell::Cell;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore, ObjectWriteBatch};

struct DummyBatch<'a> {
    inner: &'a MemoryStore,
    finished: &'a Cell<usize>,
}

impl ObjectStore for DummyBatch<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

impl ObjectWriteBatch for DummyBatch<'_> {
    fn finish(self: Box<Self>) -> Result<(), KernelError> {
        self.finished.set(self.finished.get().saturating_add(1));
        Ok(())
    }
}

struct CountingRefStore {
    inner: MemoryStore,
    contains_calls: Cell<usize>,
    contains_batch_calls: Cell<usize>,
    begin_write_batch_calls: Cell<usize>,
    finished_batches: Cell<usize>,
}

impl CountingRefStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            contains_calls: Cell::new(0),
            contains_batch_calls: Cell::new(0),
            begin_write_batch_calls: Cell::new(0),
            finished_batches: Cell::new(0),
        }
    }
}

impl ObjectStore for CountingRefStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.contains_calls
            .set(self.contains_calls.get().saturating_add(1));
        self.inner.contains(id)
    }

    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        self.contains_batch_calls
            .set(self.contains_batch_calls.get().saturating_add(1));
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.inner.contains(id)?);
        }
        Ok(out)
    }

    fn begin_write_batch(&self) -> Option<Box<dyn ObjectWriteBatch + '_>> {
        self.begin_write_batch_calls
            .set(self.begin_write_batch_calls.get().saturating_add(1));
        Some(Box::new(DummyBatch {
            inner: &self.inner,
            finished: &self.finished_batches,
        }))
    }
}

fn call_through_generic_store<S: ObjectStore>(
    store: S,
    ids: &[&ObjectId],
    new_blob: &[u8],
) -> (Vec<bool>, ObjectId) {
    let flags = store.contains_batch(ids).unwrap();
    let batch = store
        .begin_write_batch()
        .expect("&S must forward begin_write_batch");
    let written = batch.put(new_blob).unwrap();
    batch.finish().unwrap();
    (flags, written)
}

#[test]
fn borrowed_store_ref_forwards_contains_batch_and_begin_write_batch() {
    let store = CountingRefStore::new(HashAlgorithm::Sha384);
    let present_bytes = Blob {
        content: b"present-through-ref".to_vec(),
    }
    .encode()
    .unwrap();
    let missing_bytes = Blob {
        content: b"missing-through-ref".to_vec(),
    }
    .encode()
    .unwrap();
    let batch_bytes = Blob {
        content: b"written-in-forwarded-batch".to_vec(),
    }
    .encode()
    .unwrap();

    let present_id = store.put(&present_bytes).unwrap();
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &missing_bytes);

    let (flags, written_id) =
        call_through_generic_store(&store, &[&present_id, &missing_id], &batch_bytes);

    assert_eq!(flags, vec![true, false]);
    assert_eq!(
        store.contains_calls.get(),
        0,
        "&S::contains_batch must not degrade to serial contains()"
    );
    assert_eq!(store.contains_batch_calls.get(), 1);
    assert_eq!(store.begin_write_batch_calls.get(), 1);
    assert_eq!(store.finished_batches.get(), 1);
    assert_eq!(store.get(&written_id).unwrap(), batch_bytes);
}
