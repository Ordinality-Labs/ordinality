//! Immutable, content-addressed object storage (Requirement 3).
//!
//! One interface, [`ObjectStore`], with an in-memory and a filesystem
//! implementation (Requirement 3.7). Neither has a delete, update or overwrite
//! operation (Requirement 3.6).

mod fs;
mod memory;
mod pack;
mod pack_cache;

pub use fs::{CleanupStats, FsStore, FsStoreBatch};
pub use memory::MemoryStore;
pub use pack::PackSummary;
pub use pack_cache::PackIndexSnapshot;

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;

/// Upper bound on worker threads used by parallel batch operations.
const MAX_PARALLEL_WORKERS: usize = 16;

/// A validated, canonically encoded object paired with its precomputed [`ObjectId`].
///
/// Constructed only through validating constructors within `pqvcs-kernel` so
/// external callers cannot forge unvalidated bytes or mismatched digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedObject {
    id: ObjectId,
    bytes: Vec<u8>,
}

impl PreparedObject {
    /// Validates canonical object bytes (length bound and framing) and computes
    /// their [`ObjectId`] under `alg`.
    pub fn prepare(alg: HashAlgorithm, bytes: Vec<u8>) -> Result<Self, KernelError> {
        let len = u64::try_from(bytes.len()).map_err(|_| fs::object_too_large())?;
        fs::check_object_len(len)?;
        check_object(&bytes)?;
        let id = ObjectId::of_encoded(alg, &bytes);
        Ok(Self { id, bytes })
    }

    /// Wraps already-validated canonical object bytes and their matching Object_ID.
    pub(crate) fn new_validated(id: ObjectId, bytes: Vec<u8>) -> Self {
        Self { id, bytes }
    }

    /// Returns the precomputed Object_ID for this object.
    pub fn id(&self) -> &ObjectId {
        &self.id
    }

    /// Returns the canonical encoded bytes for this object.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Unwraps the precomputed Object_ID and owned encoded bytes without copying.
    pub(crate) fn into_parts(self) -> (ObjectId, Vec<u8>) {
        (self.id, self.bytes)
    }
}

/// An immutable object store.
pub trait ObjectStore {
    /// Stores canonical object bytes and returns their Object_ID (Requirement 3.1).
    ///
    /// The bytes must decode as a known object kind (blob, chunk or file
    /// manifest). Storing an object that is already present returns the same
    /// Object_ID and leaves the stored bytes unchanged (Requirement 3.3).
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError>;

    /// Returns the stored bytes for `id` after checking they hash to `id`.
    ///
    /// [`KernelError::Integrity`] if they don't (Requirement 3.4), and
    /// [`KernelError::NotFound`] if `id` is not stored (Requirement 3.5).
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError>;

    /// Whether an object with this Object_ID is stored. Does not verify it.
    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError>;

    /// Stores a slice of encoded objects and returns their Object_IDs in input order.
    ///
    /// The default implementation calls [`Self::put`] sequentially so `!Sync`
    /// wrappers continue working unchanged. Concurrent backends override this
    /// to validate and hash objects across bounded worker threads.
    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        let mut ids = Vec::with_capacity(encoded.len());
        for bytes in encoded {
            ids.push(self.put(bytes)?);
        }
        Ok(ids)
    }

    /// Stores a batch of pre-validated, pre-hashed objects and returns their
    /// Object_IDs in input order.
    ///
    /// The default implementation calls [`Self::put`] sequentially so `!Sync`
    /// wrappers continue working unchanged. Backends that own their storage
    /// override this to validate only the hash algorithm (and size limits) and
    /// move or stage owned payloads directly without re-decoding, re-hashing,
    /// or spawning another worker scope.
    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        let mut ids = Vec::with_capacity(objects.len());
        for obj in objects {
            ids.push(self.put(obj.as_bytes())?);
        }
        Ok(ids)
    }

    /// Fetches and verifies a slice of objects, returning their bytes in input order.
    ///
    /// The default implementation calls [`Self::get`] sequentially so `!Sync`
    /// wrappers continue working unchanged. Concurrent backends override this
    /// to read and verify objects across bounded worker threads.
    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.get(id)?);
        }
        Ok(out)
    }
}

/// Checks that `bytes` hash to `id`, returning [`KernelError::Integrity`] on mismatch.
fn verify_bytes(id: &ObjectId, bytes: &[u8]) -> Result<(), KernelError> {
    if id.alg().digest(bytes) == id.digest() {
        Ok(())
    } else {
        Err(KernelError::Integrity(id.clone()))
    }
}

/// Returns `bytes` if they hash to `id`, otherwise [`KernelError::Integrity`].
fn verified(id: &ObjectId, bytes: Vec<u8>) -> Result<Vec<u8>, KernelError> {
    verify_bytes(id, &bytes)?;
    Ok(bytes)
}

/// Returns the bounded parallel worker count for this host.
pub(crate) fn available_parallel_workers() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_PARALLEL_WORKERS)
}

/// Returns the bounded worker count for a batch of `item_count` items.
fn parallel_workers(item_count: usize) -> usize {
    item_count.min(available_parallel_workers())
}

/// Applies `f` to every item in `items` across bounded scoped worker threads.
///
/// Preserves exact input order in the returned vector. If one or more items
/// fail, returns the error for the lowest-indexed failing item deterministically.
pub(crate) fn try_map_parallel<T, U>(
    items: &[T],
    f: impl Fn(&T) -> Result<U, KernelError> + Sync,
) -> Result<Vec<U>, KernelError>
where
    T: Sync,
    U: Send,
{
    let worker_count = parallel_workers(items.len());
    if worker_count <= 1 {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(f(item)?);
        }
        return Ok(out);
    }

    type WorkerBatch<U> = Vec<(usize, Result<U, KernelError>)>;

    let next = AtomicUsize::new(0);
    let first_err_idx = AtomicUsize::new(usize::MAX);
    let worker_results: Result<Vec<WorkerBatch<U>>, KernelError> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let limit = first_err_idx.load(Ordering::Relaxed);
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= limit {
                        break;
                    }
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    match f(item) {
                        Ok(val) => local.push((idx, Ok(val))),
                        Err(err) => {
                            first_err_idx.fetch_min(idx, Ordering::Relaxed);
                            local.push((idx, Err(err)));
                            break;
                        }
                    }
                }
                local
            }));
        }

        let mut all = Vec::with_capacity(worker_count);
        let mut panicked = false;
        for handle in handles {
            match handle.join() {
                Ok(local) => all.push(local),
                Err(_) => panicked = true,
            }
        }
        if panicked {
            return Err(KernelError::Io(std::io::Error::other(
                "parallel worker thread panicked",
            )));
        }
        Ok(all)
    });

    let all = worker_results?;
    let mut slots: Vec<Option<U>> = (0..items.len()).map(|_| None).collect();
    let mut first_err: Option<(usize, KernelError)> = None;
    for local in all {
        for (idx, res) in local {
            match res {
                Ok(val) => {
                    if let Some(slot) = slots.get_mut(idx) {
                        *slot = Some(val);
                    }
                }
                Err(err) => {
                    if first_err.as_ref().is_none_or(|(best, _)| idx < *best) {
                        first_err = Some((idx, err));
                    }
                }
            }
        }
    }
    if let Some((_, err)) = first_err {
        return Err(err);
    }
    slots
        .into_iter()
        .map(|opt| {
            opt.ok_or_else(|| {
                KernelError::Io(std::io::Error::other("missing parallel worker output"))
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod test_dir {
    use std::path::{Path, PathBuf};

    /// A fresh directory under the system temp dir, removed on drop.
    pub(crate) struct TestDir(PathBuf);

    impl TestDir {
        pub(crate) fn new(name: &str) -> Self {
            for _ in 0..1_000 {
                let mut r = [0u8; 8];
                aws_lc_rs::rand::fill(&mut r).unwrap();
                let p = std::env::temp_dir().join(format!("pqvcs-{name}-{}", hex::encode(r)));
                match std::fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create {}: {e}", p.display()),
                }
            }
            panic!("could not create a uniquely named temporary directory after 1,000 attempts")
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_dir::TestDir;
    use super::*;
    use crate::encoding::Canonical;
    use crate::hash::HashAlgorithm;
    use crate::object::{Blob, Chunk};

    fn random_id(alg: HashAlgorithm) -> ObjectId {
        let mut d = vec![0u8; alg.len()];
        aws_lc_rs::rand::fill(&mut d).unwrap();
        ObjectId::from_digest(alg, &d).unwrap()
    }

    fn each_backend(test: impl Fn(&dyn ObjectStore, HashAlgorithm)) {
        for alg in HashAlgorithm::ALL {
            test(&MemoryStore::new(alg), alg);
            let dir = TestDir::new("store");
            test(&FsStore::new(dir.path(), alg), alg);
        }
    }

    #[test]
    fn random_absent_id_is_not_found() {
        each_backend(|store, alg| {
            let id = random_id(alg);
            assert!(matches!(store.get(&id), Err(KernelError::NotFound(ref i)) if *i == id));
            assert!(!store.contains(&id).unwrap());
        });
    }

    #[test]
    fn put_get_and_put_again() {
        each_backend(|store, alg| {
            let blob = Blob {
                content: b"hello".to_vec(),
            }
            .encode()
            .unwrap();
            let id = store.put(&blob).unwrap();
            assert_eq!(id, ObjectId::of_encoded(alg, &blob));
            assert!(store.contains(&id).unwrap());
            assert_eq!(store.get(&id).unwrap(), blob);
            assert_eq!(store.put(&blob).unwrap(), id);
            assert_eq!(store.get(&id).unwrap(), blob);
        });
    }

    #[test]
    fn put_rejects_bytes_that_are_not_an_object() {
        each_backend(|store, _| {
            assert!(matches!(
                store.put(b"not an object"),
                Err(KernelError::Decode(_))
            ));
            let mut bad = Chunk { content: vec![1] }.encode().unwrap();
            bad.push(0);
            assert!(matches!(store.put(&bad), Err(KernelError::Decode(_))));
        });
    }

    #[test]
    fn fs_layout_and_no_temp_files_left() {
        let dir = TestDir::new("store-layout");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let blob = Blob { content: vec![] }.encode().unwrap();
        let id = store.put(&blob).unwrap();
        let hex = hex::encode(id.digest());
        let expected = dir
            .path()
            .join("objects")
            .join("sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        assert_eq!(store.object_path(&id), expected);
        assert_eq!(std::fs::read(&expected).unwrap(), blob);
        let names: Vec<_> = std::fs::read_dir(expected.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(&hex[2..])]);
    }

    #[test]
    fn fs_corruption_is_an_integrity_error_and_put_does_not_rewrite() {
        let dir = TestDir::new("store-corrupt");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let blob = Blob {
            content: b"abc".to_vec(),
        }
        .encode()
        .unwrap();
        let id = store.put(&blob).unwrap();
        let path = store.object_path(&id);
        let mut corrupt = blob.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &corrupt).unwrap();
        assert!(matches!(store.get(&id), Err(KernelError::Integrity(ref i)) if *i == id));
        // The store never overwrites an existing object file.
        store.put(&blob).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    }

    #[test]
    fn batch_put_and_get_round_trip_and_preserve_order() {
        each_backend(|store, alg| {
            assert!(store.put_batch(&[]).unwrap().is_empty());
            assert!(store.get_batch(&[]).unwrap().is_empty());

            let encoded: Vec<Vec<u8>> = (0..12)
                .map(|i| {
                    Blob {
                        content: format!("batch-item-{i}").into_bytes(),
                    }
                    .encode()
                    .unwrap()
                })
                .collect();
            let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();

            // Single-item fast path.
            let single_ids = store.put_batch(&refs[..1]).unwrap();
            assert_eq!(single_ids.len(), 1);
            assert_eq!(single_ids[0], ObjectId::of_encoded(alg, refs[0]));
            assert_eq!(
                store.get_batch(&[&single_ids[0]]).unwrap(),
                vec![encoded[0].clone()]
            );

            // Multi-item batch with duplicate entry.
            let mut with_dup = refs.clone();
            with_dup.push(refs[3]);
            let ids = store.put_batch(&with_dup).unwrap();
            assert_eq!(ids.len(), encoded.len() + 1);
            for (id, bytes) in ids.iter().zip(with_dup.iter()) {
                assert_eq!(*id, ObjectId::of_encoded(alg, bytes));
            }
            assert_eq!(ids[3], ids[encoded.len()]);

            let id_refs: Vec<&ObjectId> = ids.iter().collect();
            let fetched = store.get_batch(&id_refs).unwrap();
            assert_eq!(fetched.len(), with_dup.len());
            for (got, expected) in fetched.iter().zip(with_dup.iter()) {
                assert_eq!(got.as_slice(), *expected);
            }
        });
    }

    #[test]
    fn batch_put_rejects_invalid_object_deterministically() {
        each_backend(|store, _| {
            let valid = Blob {
                content: b"ok".to_vec(),
            }
            .encode()
            .unwrap();
            let mut trailing = Chunk { content: vec![1] }.encode().unwrap();
            trailing.push(0);
            let inputs: [&[u8]; 4] = [&valid, b"not an object", &trailing, &valid];
            assert!(matches!(
                store.put_batch(&inputs),
                Err(KernelError::Decode(
                    crate::error::DecodeError::UnknownRecord { .. }
                ))
            ));
        });
    }

    #[test]
    fn batch_get_returns_first_missing_id_deterministically() {
        each_backend(|store, alg| {
            let present = Blob {
                content: b"present".to_vec(),
            }
            .encode()
            .unwrap();
            let present_id = store.put(&present).unwrap();
            let missing_first = random_id(alg);
            let missing_second = random_id(alg);
            let err = store
                .get_batch(&[&present_id, &missing_first, &present_id, &missing_second])
                .unwrap_err();
            assert!(
                matches!(err, KernelError::NotFound(ref id) if *id == missing_first),
                "expected first missing id {missing_first}, got {err:?}"
            );
        });
    }

    #[test]
    fn try_map_parallel_returns_lowest_index_error() {
        let items: Vec<usize> = (0..32).collect();
        let err = try_map_parallel(&items, |&i| {
            if i == 7 || i == 19 || i == 25 {
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
                return Err(KernelError::NotFound(id));
            }
            Ok(i * 2)
        })
        .unwrap_err();
        let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &7usize.to_be_bytes());
        assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
    }

    #[test]
    fn put_prepared_batch_round_trip_and_preserves_order() {
        use std::cell::RefCell;

        struct NonSyncStore {
            inner: MemoryStore,
            puts: RefCell<usize>,
        }

        impl ObjectStore for NonSyncStore {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                *self.puts.borrow_mut() += 1;
                self.inner.put(encoded)
            }

            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.inner.get(id)
            }

            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let make_prepared = |alg: HashAlgorithm| -> Vec<PreparedObject> {
            let mut items: Vec<PreparedObject> = (0..10)
                .map(|i| {
                    let bytes = Chunk {
                        content: format!("prepared-item-{i}").into_bytes(),
                    }
                    .encode()
                    .unwrap();
                    let id = ObjectId::of_encoded(alg, &bytes);
                    PreparedObject::new_validated(id, bytes)
                })
                .collect();
            // Include a duplicate entry to exercise idempotency.
            items.push(items[2].clone());
            items
        };

        each_backend(|store, alg| {
            assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
            let items = make_prepared(alg);
            let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
            let expected_bytes: Vec<Vec<u8>> =
                items.iter().map(|p| p.as_bytes().to_vec()).collect();
            let ids = store.put_prepared_batch(items).unwrap();
            assert_eq!(ids, expected_ids);
            for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
                assert_eq!(store.get(id).unwrap(), *bytes);
            }
        });

        // Also test FsStoreBatch and !Sync default implementation.
        for alg in HashAlgorithm::ALL {
            let dir = TestDir::new("prepared-fs-batch");
            let fs_store = FsStore::new(dir.path(), alg);
            let batch = fs_store.batch();
            assert!(batch.put_prepared_batch(Vec::new()).unwrap().is_empty());
            let items = make_prepared(alg);
            let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
            let expected_bytes: Vec<Vec<u8>> =
                items.iter().map(|p| p.as_bytes().to_vec()).collect();
            let ids = batch.put_prepared_batch(items).unwrap();
            assert_eq!(ids, expected_ids);
            batch.finish().unwrap();
            for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
                assert_eq!(fs_store.get(id).unwrap(), *bytes);
            }

            let non_sync = NonSyncStore {
                inner: MemoryStore::new(alg),
                puts: RefCell::new(0),
            };
            let items = make_prepared(alg);
            let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
            let ids = non_sync.put_prepared_batch(items).unwrap();
            assert_eq!(ids, expected_ids);
            assert_eq!(*non_sync.puts.borrow(), expected_ids.len());
        }
    }

    #[test]
    fn put_prepared_batch_rejects_mismatched_algorithm_without_partial_writes() {
        let good_bytes = Chunk {
            content: b"good".to_vec(),
        }
        .encode()
        .unwrap();
        let bad_bytes = Chunk {
            content: b"wrong-alg".to_vec(),
        }
        .encode()
        .unwrap();
        let good_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &good_bytes);
        let bad_id = ObjectId::of_encoded(HashAlgorithm::Sha512, &bad_bytes);
        let make_mixed = || {
            vec![
                PreparedObject::new_validated(good_id.clone(), good_bytes.clone()),
                PreparedObject::new_validated(bad_id.clone(), bad_bytes.clone()),
            ]
        };

        let mem = MemoryStore::new(HashAlgorithm::Sha384);
        assert!(matches!(
            mem.put_prepared_batch(make_mixed()),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(!mem.contains(&good_id).unwrap());

        let dir = TestDir::new("prepared-alg-mismatch-fs");
        let fs_store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        assert!(matches!(
            fs_store.put_prepared_batch(make_mixed()),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(!fs_store.contains(&good_id).unwrap());

        let batch = fs_store.batch();
        assert!(matches!(
            batch.put_prepared_batch(make_mixed()),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(!batch.contains(&good_id).unwrap());
        batch.finish().unwrap();
    }

    #[test]
    fn prepared_object_prepare_validates_and_hashes_once() {
        let err = PreparedObject::prepare(
            HashAlgorithm::Sha384,
            b"not-valid-canonical-object".to_vec(),
        )
        .unwrap_err();
        assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");

        let bytes = Chunk {
            content: b"prepared-payload".to_vec(),
        }
        .encode()
        .unwrap();
        let expected_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
        let prepared = PreparedObject::prepare(HashAlgorithm::Sha384, bytes.clone()).unwrap();
        assert_eq!(prepared.id(), &expected_id);
        assert_eq!(prepared.as_bytes(), bytes.as_slice());
    }
}
