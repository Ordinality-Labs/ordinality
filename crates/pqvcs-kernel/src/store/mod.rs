//! Immutable, content-addressed object storage (Requirement 3).
//!
//! One interface, [`ObjectStore`], with an in-memory and a filesystem
//! implementation (Requirement 3.7). Neither has a delete, update or overwrite
//! operation (Requirement 3.6).

mod async_batch;
#[cfg(test)]
mod async_batch_tests;
mod batch_pool;
#[doc(hidden)]
pub mod memory;
mod pool;

#[doc(hidden)]
pub use batch_pool::StoreBatchPool;
pub use memory::MemoryStore;
#[doc(hidden)]
pub use pool::BatchWorkerPool;

use std::ffi::OsStr;
use std::io;
use std::num::NonZeroUsize;
use std::sync::OnceLock;

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;

/// Store chunks are at most 16 MiB; metadata can describe much larger trees.
#[doc(hidden)]
pub const MAX_OBJECT_LEN: u64 = 256 << 20;

#[doc(hidden)]
pub fn object_too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB")
}

#[doc(hidden)]
pub fn check_object_len(len: u64) -> io::Result<()> {
    if len > MAX_OBJECT_LEN {
        return Err(object_too_large());
    }
    Ok(())
}

/// Upper bound on worker threads used by parallel batch operations.
pub(crate) const MAX_PARALLEL_WORKERS: usize = 16;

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
        let len = u64::try_from(bytes.len()).map_err(|_| object_too_large())?;
        check_object_len(len)?;
        check_object(&bytes)?;
        let id = ObjectId::of_encoded(alg, &bytes);
        Ok(Self { id, bytes })
    }

    /// Wraps already-validated canonical object bytes and their matching Object_ID.
    #[doc(hidden)]
    pub fn new_validated(id: ObjectId, bytes: Vec<u8>) -> Self {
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
    #[doc(hidden)]
    pub fn into_parts(self) -> (ObjectId, Vec<u8>) {
        (self.id, self.bytes)
    }
}

/// A scoped write batch returned by [`ObjectStore::begin_write_batch`].
///
/// Objects written through the batch are staged until [`finish`](Self::finish)
/// commits them durably. Dropping a batch without calling `finish` discards
/// any uncommitted staged writes.
pub trait ObjectWriteBatch: ObjectStore {
    /// Commits all staged writes in this batch durably.
    fn finish(self: Box<Self>) -> Result<(), KernelError>;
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

    /// Checks whether each Object_ID in `ids` is stored, returning results in
    /// input order without verifying object contents.
    ///
    /// The default implementation calls [`Self::contains`] sequentially so
    /// `!Sync` wrappers continue working unchanged. Concurrent backends
    /// override this to share a pack-index snapshot and probe loose paths
    /// across bounded worker threads.
    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.contains(id)?);
        }
        Ok(out)
    }

    /// Opens an optional file-scoped write batch for multi-object writes.
    ///
    /// Returns `None` by default so `!Sync` wrappers, in-memory stores, and
    /// callers already holding an `FsStoreBatch` write directly without
    /// nested commits. Backends that amortize durability barriers across
    /// multiple objects (such as `FsStore`) return `Some(batch)` so callers
    /// can stage all objects and commit once via [`ObjectWriteBatch::finish`].
    fn begin_write_batch(&self) -> Option<Box<dyn ObjectWriteBatch + '_>> {
        None
    }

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

    /// Stores a batch of pre-validated, pre-hashed objects and optionally
    /// returns cleared payload buffers for reuse by streaming callers.
    ///
    /// The default implementation forwards to [`Self::put_prepared_batch`] and
    /// returns no reclaimed buffers so wrapper stores and in-memory backends
    /// keep observing `put_prepared_batch` unchanged.
    #[doc(hidden)]
    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        Ok((self.put_prepared_batch(objects)?, Vec::new()))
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

    /// Hints that the caller expects to write at least `expected_objects`
    /// objects totaling approximately `expected_bytes` raw bytes.
    ///
    /// Backends that support threshold-based direct packfile streaming (such as
    /// `FsStoreBatch`) may use this hint to enter pack mode immediately on the
    /// first eligible write. The default implementation is a no-op.
    #[doc(hidden)]
    fn hint_expected_size(&self, _expected_objects: u64, _expected_bytes: u64) {}

    /// Fetches and verifies a slice of objects with a caller-supplied total
    /// payload byte hint, returning their bytes in input order.
    ///
    /// The default implementation forwards to [`Self::get_batch`] so existing
    /// wrapper stores and test mocks require no changes. Concurrent backends
    /// override this to parallelize small-count, large-payload batches (such as
    /// 2 to 16 chunks of a 1 MiB to 6 MiB file).
    #[doc(hidden)]
    fn get_batch_with_bytes(
        &self,
        ids: &[&ObjectId],
        _total_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        self.get_batch(ids)
    }

    /// Fetches and verifies the object for `id` if its canonical encoding
    /// starts with `prefix`, returning `Ok(None)` when the object is known not
    /// to match.
    ///
    /// `max_uncompressed_len_hint` is an optional conservative upper bound on
    /// canonical uncompressed byte length that backends may use to reject
    /// compressed or packed objects early without decompressing or hashing
    /// when the leading bytes cannot be inspected directly.
    ///
    /// Any `Ok(Some(bytes))` returned must still pass full integrity
    /// verification against `id` and start with `prefix`. Returns
    /// [`KernelError::NotFound`] if `id` is not stored.
    ///
    /// The default implementation calls [`Self::get`] and checks
    /// `raw.starts_with(prefix)` so existing wrapper stores, overlays, and
    /// test mocks remain backward compatible.
    #[doc(hidden)]
    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        _max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        let raw = self.get(id)?;
        if raw.starts_with(prefix) {
            Ok(Some(raw))
        } else {
            Ok(None)
        }
    }
}

impl<S: ObjectStore + ?Sized> ObjectStore for &S {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        (**self).put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        (**self).get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        (**self).contains(id)
    }

    fn contains_batch(&self, ids: &[&ObjectId]) -> Result<Vec<bool>, KernelError> {
        (**self).contains_batch(ids)
    }

    fn begin_write_batch(&self) -> Option<Box<dyn ObjectWriteBatch + '_>> {
        (**self).begin_write_batch()
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        (**self).put_batch(encoded)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        (**self).put_prepared_batch(objects)
    }

    fn put_prepared_batch_reclaim(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<(Vec<ObjectId>, Vec<Vec<u8>>), KernelError> {
        (**self).put_prepared_batch_reclaim(objects)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        (**self).get_batch(ids)
    }

    fn hint_expected_size(&self, expected_objects: u64, expected_bytes: u64) {
        (**self).hint_expected_size(expected_objects, expected_bytes);
    }

    fn get_batch_with_bytes(
        &self,
        ids: &[&ObjectId],
        total_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, KernelError> {
        (**self).get_batch_with_bytes(ids, total_bytes)
    }

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        (**self).get_if_prefix(id, prefix, max_uncompressed_len_hint)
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
#[doc(hidden)]
pub fn verified(id: &ObjectId, bytes: Vec<u8>) -> Result<Vec<u8>, KernelError> {
    verify_bytes(id, &bytes)?;
    Ok(bytes)
}

/// Environment variable that explicitly overrides the bounded worker budget
/// even when `NEXTEST` is set.
const WORKER_BUDGET_OVERRIDE_ENV: &str = "ORD_TEST_WORKERS";

static HOST_PARALLELISM: OnceLock<usize> = OnceLock::new();

/// Returns the host's available CPU parallelism (at least `1`), cached once
/// per process so repeated worker-budget and batch-sizing queries avoid
/// re-walking Linux cgroup files or querying OS scheduler APIs.
pub(crate) fn host_parallelism() -> usize {
    *HOST_PARALLELISM.get_or_init(|| {
        std::thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
    })
}

/// Returns whether the process-level host parallelism cache has been probed.
#[doc(hidden)]
pub fn is_host_parallelism_initialized() -> bool {
    HOST_PARALLELISM.get().is_some()
}

fn worker_budget_from_with(
    max_workers: usize,
    override_var: Option<&OsStr>,
    nextest_var: Option<&OsStr>,
    available_parallelism: impl FnOnce() -> Option<NonZeroUsize>,
) -> usize {
    let cap = max_workers.max(1);
    if let Some(override_count) = override_var
        .and_then(OsStr::to_str)
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count.min(cap);
    }
    if nextest_var.is_some_and(|value| !value.is_empty()) {
        return 1;
    }
    if cap <= 1 {
        return 1;
    }
    available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, cap)
}

/// Pure worker-budget calculation for bounded parallel production pools.
///
/// Precedence:
/// 1. Positive integer in `override_var` (clamped to `1..=max_workers`).
/// 2. `1` when `nextest_var` is non-empty so sharded `cargo-nextest` runs
///    avoid internal thread oversubscription.
/// 3. `available_parallelism` clamped to `1..=max_workers` (falling back to
///    `1` when parallelism cannot be queried).
#[doc(hidden)]
pub fn worker_budget_from(
    max_workers: usize,
    override_var: Option<&OsStr>,
    nextest_var: Option<&OsStr>,
    available_parallelism: Option<NonZeroUsize>,
) -> usize {
    worker_budget_from_with(max_workers, override_var, nextest_var, || {
        available_parallelism
    })
}

/// Returns the bounded parallel worker budget for this process, capped at
/// `max_workers` (at least `1`).
///
/// Honors positive `ORD_TEST_WORKERS` overrides, drops to `1` when `NEXTEST`
/// is non-empty so sharded `cargo-nextest` runs do not oversubscribe CPU
/// slots, and otherwise clamps cached [`std::thread::available_parallelism`]
/// to `1..=max_workers`.
#[doc(hidden)]
pub fn worker_budget(max_workers: usize) -> usize {
    worker_budget_from_with(
        max_workers,
        std::env::var_os(WORKER_BUDGET_OVERRIDE_ENV).as_deref(),
        std::env::var_os("NEXTEST").as_deref(),
        || NonZeroUsize::new(host_parallelism()),
    )
}

/// Returns the bounded parallel worker count for this host.
#[doc(hidden)]
pub(crate) fn available_parallel_workers() -> usize {
    worker_budget(MAX_PARALLEL_WORKERS)
}

/// Minimum number of items before `try_map_parallel` dispatches to the shared
/// store batch worker pool instead of running inline on the calling thread.
pub(crate) const PARALLEL_INLINE_THRESHOLD: usize = 16;

/// Minimum total payload bytes before `try_map_parallel_with_bytes` dispatches
/// to the shared store batch worker pool instead of running inline on the
/// calling thread.
#[doc(hidden)]
pub const PARALLEL_MIN_BYTES: usize = 64 * 1024;

/// Applies `f` to every item in `items` across the shared bounded store batch
/// worker pool when `items.len() > PARALLEL_INLINE_THRESHOLD`, or inline
/// otherwise.
///
/// Preserves exact input order in the returned vector. If one or more items
/// fail, returns the error for the lowest-indexed failing item deterministically.
#[doc(hidden)]
pub fn try_map_parallel<T, U>(
    items: &[T],
    f: impl Fn(&T) -> Result<U, KernelError> + Sync,
) -> Result<Vec<U>, KernelError>
where
    T: Sync,
    U: Send,
{
    if items.len() <= PARALLEL_INLINE_THRESHOLD || available_parallel_workers() <= 1 {
        return batch_pool::run_inline(items, f);
    }
    StoreBatchPool::global().try_map_slice(items, f)
}

/// Applies `f` to every item in `items` using an explicit `max_workers` budget.
///
/// Runs inline when `items.len() <= PARALLEL_INLINE_THRESHOLD` or when the
/// bounded worker count is at most `1`. Preserves exact input order and
/// deterministic lowest-index error reporting.
#[doc(hidden)]
pub fn try_map_parallel_with_workers<T, U>(
    items: &[T],
    max_workers: usize,
    f: impl Fn(&T) -> Result<U, KernelError> + Sync,
) -> Result<Vec<U>, KernelError>
where
    T: Sync,
    U: Send,
{
    let worker_count = items.len().min(max_workers);
    if items.len() <= PARALLEL_INLINE_THRESHOLD || worker_count <= 1 {
        return batch_pool::run_inline(items, f);
    }
    let global = StoreBatchPool::global();
    if worker_count == global.max_workers() {
        return global.try_map_slice(items, f);
    }
    StoreBatchPool::with_exact_workers(worker_count).try_map_slice(items, f)
}

/// Applies `f` to every item in `items` inline when `total_bytes` is below
/// `PARALLEL_MIN_BYTES` (or fewer than 2 items), otherwise dispatches across
/// the shared bounded store batch worker pool.
///
/// Preserves exact input order in the returned vector. If one or more items
/// fail, returns the error for the lowest-indexed failing item deterministically.
#[doc(hidden)]
pub fn try_map_parallel_with_bytes<T, U>(
    items: &[T],
    total_bytes: usize,
    f: impl Fn(&T) -> Result<U, KernelError> + Sync,
) -> Result<Vec<U>, KernelError>
where
    T: Sync,
    U: Send,
{
    if items.len() <= 1 || total_bytes < PARALLEL_MIN_BYTES || available_parallel_workers() <= 1 {
        return batch_pool::run_inline(items, f);
    }
    StoreBatchPool::global().try_map_slice_with_bytes(items, total_bytes, f)
}

/// Applies `f` mutably to every item in `items` inline when `total_bytes` is
/// below `PARALLEL_MIN_BYTES` (or fewer than 2 items), otherwise dispatches
/// across the shared bounded store batch worker pool with lock-free exclusive
/// per-index access.
///
/// Preserves exact input order in the returned vector. If one or more items
/// fail, returns the error for the lowest-indexed failing item deterministically.
#[doc(hidden)]
pub fn try_map_parallel_mut_with_bytes<T, U>(
    items: &mut [T],
    total_bytes: usize,
    f: impl Fn(&mut T) -> Result<U, KernelError> + Sync,
) -> Result<Vec<U>, KernelError>
where
    T: Send,
    U: Send,
{
    if items.len() <= 1 || total_bytes < PARALLEL_MIN_BYTES || available_parallel_workers() <= 1 {
        return batch_pool::run_inline_mut(items, f);
    }
    StoreBatchPool::global().try_map_slice_mut_with_bytes(items, total_bytes, f)
}
