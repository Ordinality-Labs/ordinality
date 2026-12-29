use std::cell::Cell;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::{Blob, Chunk};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;

use super::{CappedStore, CAP_MESSAGE};
use crate::wc::overlay::ScanOverlayStore;

struct SpyStore {
    inner: MemoryStore,
    gets: Cell<usize>,
    batch_gets: Cell<usize>,
    batch_get_items: Cell<usize>,
}

impl SpyStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            gets: Cell::new(0),
            batch_gets: Cell::new(0),
            batch_get_items: Cell::new(0),
        }
    }
}

impl ObjectStore for SpyStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.set(self.gets.get() + 1);
        self.inner.get(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.batch_gets.set(self.batch_gets.get() + 1);
        self.batch_get_items
            .set(self.batch_get_items.get() + ids.len());
        self.inner.get_batch(ids)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn encoded_blob(data: &[u8]) -> Vec<u8> {
    Blob {
        content: data.to_vec(),
    }
    .encode()
    .unwrap()
}

fn encoded_chunk(data: &[u8]) -> Vec<u8> {
    Chunk {
        content: data.to_vec(),
    }
    .encode()
    .unwrap()
}

#[test]
fn get_batch_delegates_to_scan_overlay_store() {
    let backing = SpyStore::new(HashAlgorithm::Sha384);
    let a_bytes = encoded_blob(b"backing-a");
    let a_id = backing.put(&a_bytes).unwrap();
    let b_bytes = encoded_blob(b"backing-b");
    let b_id = backing.put(&b_bytes).unwrap();

    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
    let capped = CappedStore::new(&overlay, 1024 * 1024);

    let staged_bytes = encoded_chunk(b"staged-in-capped");
    let staged_id = capped.put(&staged_bytes).unwrap();

    let got = capped
        .get_batch(&[&b_id, &staged_id, &a_id, &b_id])
        .unwrap();
    assert_eq!(
        got,
        vec![b_bytes.clone(), staged_bytes, a_bytes.clone(), b_bytes]
    );
    assert_eq!(backing.gets.get(), 0);
    assert_eq!(backing.batch_gets.get(), 1);
    assert_eq!(backing.batch_get_items.get(), 2);
}

#[test]
fn put_prepared_batch_enforces_cap_deduplicates_and_sets_cap_reached() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    let obj_a = PreparedObject::prepare(HashAlgorithm::Sha384, encoded_blob(b"aaaa")).unwrap();
    let obj_b = PreparedObject::prepare(HashAlgorithm::Sha384, encoded_blob(b"bbbb")).unwrap();
    let obj_c = PreparedObject::prepare(HashAlgorithm::Sha384, encoded_blob(&[b'c'; 64])).unwrap();
    let len_a = u64::try_from(obj_a.as_bytes().len()).unwrap();
    let len_b = u64::try_from(obj_b.as_bytes().len()).unwrap();
    let cap = len_a + len_b;

    let capped = CappedStore::new(&overlay, cap);

    // Duplicate prepared objects within a batch only count once toward `used`.
    let ids = capped
        .put_prepared_batch(vec![obj_a.clone(), obj_a.clone(), obj_b.clone()])
        .unwrap();
    assert_eq!(
        ids,
        vec![obj_a.id().clone(), obj_a.id().clone(), obj_b.id().clone()]
    );
    assert_eq!(capped.used_bytes(), cap);
    assert!(!capped.cap_reached());
    assert_eq!(capped.get(obj_a.id()).unwrap(), obj_a.as_bytes());
    assert_eq!(capped.get(obj_b.id()).unwrap(), obj_b.as_bytes());

    // Pushing another distinct object past `cap` fails and sets `cap_reached`.
    let err = capped.put_prepared_batch(vec![obj_c.clone()]).unwrap_err();
    assert!(matches!(err, KernelError::InvalidParams(CAP_MESSAGE)));
    assert!(capped.cap_reached());

    // Once cap is reached, both `put` and `put_prepared_batch` are refused.
    let err_batch = capped.put_prepared_batch(vec![obj_a.clone()]).unwrap_err();
    assert!(matches!(err_batch, KernelError::InvalidParams(CAP_MESSAGE)));
    let err_single = capped.put(obj_a.as_bytes()).unwrap_err();
    assert!(matches!(
        err_single,
        KernelError::InvalidParams(CAP_MESSAGE)
    ));
}
