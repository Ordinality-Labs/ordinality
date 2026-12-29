//! Bounded-memory object store overlay for ephemeral working-copy scans.
//!
//! Used by pre-mutation proof capture and read-only inspection/dry-runs so
//! newly scanned chunks, trees, changes, and views stay outside `.ord/objects`.
//! Objects within the in-memory byte budget remain in RAM; objects past the
//! budget spill into a lazily created private temporary directory that is
//! deleted automatically on drop.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::{verified, ObjectStore, PreparedObject};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

/// Default in-memory byte budget for [`ScanOverlayStore`] before spilling new
/// objects to a private temporary directory (2 MiB).
const DEFAULT_MEMORY_BUDGET_BYTES: usize = 2 * 1024 * 1024;

/// Maximum buffered byte size per `put_prepared_batch` flush when streaming
/// spilled objects into a target store (4 MiB).
const SPILL_PERSIST_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of backing objects held in [`ScanOverlayStore`]'s read cache.
const READ_CACHE_MAX_ENTRIES: usize = 256;
/// Maximum encoded size of a single backing object cached in memory (256 KiB).
const READ_CACHE_MAX_OBJECT_BYTES: usize = 256 * 1024;
/// Maximum total encoded bytes held in [`ScanOverlayStore`]'s read cache (4 MiB).
const READ_CACHE_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;

/// Monotonic fallback counter for unique spill directory names.
static SPILL_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct ReadCache {
    entries: HashMap<ObjectId, Vec<u8>>,
    total_bytes: usize,
}

impl ReadCache {
    fn get(&self, id: &ObjectId) -> Option<&[u8]> {
        self.entries.get(id).map(Vec::as_slice)
    }

    fn contains(&self, id: &ObjectId) -> bool {
        self.entries.contains_key(id)
    }

    fn insert(&mut self, id: ObjectId, bytes: Vec<u8>) {
        let len = bytes.len();
        if len > READ_CACHE_MAX_OBJECT_BYTES
            || self.entries.len() >= READ_CACHE_MAX_ENTRIES
            || self.entries.contains_key(&id)
        {
            return;
        }
        let Some(next_total) = self.total_bytes.checked_add(len) else {
            return;
        };
        if next_total > READ_CACHE_MAX_TOTAL_BYTES {
            return;
        }
        self.entries.insert(id, bytes);
        self.total_bytes = next_total;
    }
}

/// Private temporary directory holding spilled overlay objects, removed on drop.
struct SpillDir {
    path: PathBuf,
}

impl SpillDir {
    fn create() -> Result<Self, KernelError> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64u8 {
            let suffix = match ChangeId::random() {
                Ok(id) => hex::encode(id.0),
                Err(_) => format!("{:016x}", SPILL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)),
            };
            let candidate = base.join(format!("ord-overlay-{pid}-{suffix}"));
            match create_private_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(KernelError::Io(err)),
            }
        }
        Err(KernelError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not create unique overlay spill directory",
        )))
    }

    #[cfg(test)]
    fn path(&self) -> &Path {
        &self.path
    }

    fn object_path(&self, seq: u64) -> PathBuf {
        self.path.join(format!("{seq:016x}"))
    }
}

impl Drop for SpillDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(err) = file.write_all(bytes) {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(err) = file.write_all(bytes) {
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

/// One newly staged object in an overlay, either held in RAM or spilled to disk.
enum StagedObject {
    InMemory(PreparedObject),
    Spilled { seq: u64 },
}

#[derive(Default)]
struct OverlayState {
    written: HashMap<ObjectId, StagedObject>,
    in_memory_bytes: usize,
    spill_dir: Option<SpillDir>,
    next_spill_seq: u64,
}

impl OverlayState {
    fn spill_bytes(&mut self, bytes: &[u8]) -> Result<u64, KernelError> {
        if self.spill_dir.is_none() {
            self.spill_dir = Some(SpillDir::create()?);
        }
        let seq = self.next_spill_seq;
        self.next_spill_seq = self.next_spill_seq.wrapping_add(1);
        let Some(dir) = self.spill_dir.as_ref() else {
            return Err(KernelError::Io(io::Error::other(
                "overlay spill directory unavailable",
            )));
        };
        let path = dir.object_path(seq);
        write_private_file(&path, bytes).map_err(KernelError::Io)?;
        Ok(seq)
    }

    fn read_staged(&self, id: &ObjectId, staged: &StagedObject) -> Result<Vec<u8>, KernelError> {
        match staged {
            StagedObject::InMemory(prepared) => Ok(prepared.as_bytes().to_vec()),
            StagedObject::Spilled { seq } => {
                let Some(dir) = self.spill_dir.as_ref() else {
                    return Err(KernelError::NotFound(id.clone()));
                };
                let bytes = fs::read(dir.object_path(*seq)).map_err(KernelError::Io)?;
                verified(id, bytes)
            }
        }
    }
}

fn persist_staged_map(
    written: &HashMap<ObjectId, StagedObject>,
    spill_dir: Option<&SpillDir>,
    target: &dyn ObjectStore,
) -> Result<(), KernelError> {
    if written.is_empty() {
        return Ok(());
    }
    if spill_dir.is_none() {
        let mut objects = Vec::with_capacity(written.len());
        for staged in written.values() {
            if let StagedObject::InMemory(prepared) = staged {
                objects.push(prepared.clone());
            }
        }
        if !objects.is_empty() {
            target.put_prepared_batch(objects)?;
        }
        return Ok(());
    }

    let mut batch: Vec<PreparedObject> = Vec::new();
    let mut batch_bytes: usize = 0;
    for (id, staged) in written {
        let prepared = match staged {
            StagedObject::InMemory(prepared) => prepared.clone(),
            StagedObject::Spilled { seq } => {
                let Some(dir) = spill_dir else {
                    return Err(KernelError::NotFound(id.clone()));
                };
                let bytes = fs::read(dir.object_path(*seq)).map_err(KernelError::Io)?;
                let bytes = verified(id, bytes)?;
                PreparedObject::new_validated(id.clone(), bytes)
            }
        };
        let obj_len = prepared.as_bytes().len();
        if !batch.is_empty() && batch_bytes.saturating_add(obj_len) > SPILL_PERSIST_BATCH_BYTES {
            target.put_prepared_batch(std::mem::take(&mut batch))?;
            batch_bytes = 0;
        }
        batch_bytes = batch_bytes.saturating_add(obj_len);
        batch.push(prepared);
    }
    if !batch.is_empty() {
        target.put_prepared_batch(batch)?;
    }
    Ok(())
}

/// Bounded-memory overlay over a backing [`ObjectStore`]. New objects written
/// while scanning are validated and held once in memory as [`PreparedObject`]s
/// up to a byte budget, spilling excess objects into a lazily created private
/// temporary directory, unless [`Self::persist`], [`Self::persist_into`], or
/// [`Self::persist_to_fs`] is called; objects already present in the backing
/// store are validated and skipped without buffering, and existing repository
/// objects are read through the backing store with a bounded in-memory read
/// cache for small objects.
pub struct ScanOverlayStore<'a> {
    backing: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    memory_budget: usize,
    state: RefCell<OverlayState>,
    read_cache: RefCell<ReadCache>,
}

impl<'a> ScanOverlayStore<'a> {
    /// Creates an empty overlay over the repository object store with the
    /// default in-memory byte budget.
    pub fn new(backing: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self::with_memory_budget(backing, alg, DEFAULT_MEMORY_BUDGET_BYTES)
    }

    /// Creates an empty overlay with an explicit in-memory byte budget before
    /// spilling new objects to a private temporary directory.
    fn with_memory_budget(
        backing: &'a dyn ObjectStore,
        alg: HashAlgorithm,
        memory_budget: usize,
    ) -> Self {
        Self {
            backing,
            alg,
            memory_budget,
            state: RefCell::new(OverlayState::default()),
            read_cache: RefCell::new(ReadCache::default()),
        }
    }

    fn stage_prepared(&self, prepared: PreparedObject) -> Result<ObjectId, KernelError> {
        let id = prepared.id().clone();
        if self.state.borrow().written.contains_key(&id) || self.read_cache.borrow().contains(&id) {
            return Ok(id);
        }
        if self.backing.contains(&id)? {
            return Ok(id);
        }
        let mut state = self.state.borrow_mut();
        if state.written.contains_key(&id) {
            return Ok(id);
        }
        let obj_len = prepared.as_bytes().len();
        if state.in_memory_bytes.saturating_add(obj_len) <= self.memory_budget {
            state.in_memory_bytes = state.in_memory_bytes.saturating_add(obj_len);
            state
                .written
                .insert(id.clone(), StagedObject::InMemory(prepared));
        } else {
            let seq = state.spill_bytes(prepared.as_bytes())?;
            state
                .written
                .insert(id.clone(), StagedObject::Spilled { seq });
        }
        Ok(id)
    }

    /// Writes every newly staged object (in memory or spilled) into `target`
    /// through [`ObjectStore::put_prepared_batch`] calls.
    ///
    /// Objects already present in `self.backing` when passed to [`Self::put`]
    /// are validated without being buffered; callers passing a `target`
    /// distinct from `self.backing` receive only newly staged objects.
    pub fn persist_into(&self, target: &dyn ObjectStore) -> Result<(), KernelError> {
        let state = self.state.borrow();
        persist_staged_map(&state.written, state.spill_dir.as_ref(), target)
    }

    /// Writes every staged object into `store` through a single
    /// [`FsStore::batch`] durability flush.
    pub fn persist_to_fs(&self, store: &FsStore) -> Result<(), KernelError> {
        let batch = store.batch();
        self.persist_into(&batch)?;
        batch.finish()
    }

    /// Writes every staged object into the backing immutable store.
    pub fn persist(&self) -> Result<(), KernelError> {
        self.persist_into(self.backing)
    }

    /// Detaches the staged objects (and any spill directory) from the backing
    /// store reference so they can outlive a dropped repository lock and be
    /// persisted into a write batch later via [`DetachedOverlay::persist_into`].
    pub fn into_detached(self) -> DetachedOverlay {
        let state = self.state.into_inner();
        DetachedOverlay {
            written: state.written,
            spill_dir: state.spill_dir,
        }
    }
}

/// Owned staged objects (in memory and/or spilled) extracted from a
/// [`ScanOverlayStore`]. Any spill directory is deleted automatically on drop.
#[derive(Default)]
pub struct DetachedOverlay {
    written: HashMap<ObjectId, StagedObject>,
    spill_dir: Option<SpillDir>,
}

impl DetachedOverlay {
    /// Writes every staged object into `target` through
    /// [`ObjectStore::put_prepared_batch`] calls.
    pub fn persist_into(&self, target: &dyn ObjectStore) -> Result<(), KernelError> {
        persist_staged_map(&self.written, self.spill_dir.as_ref(), target)
    }
}

impl fmt::Debug for DetachedOverlay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetachedOverlay")
            .field("written", &self.written.len())
            .field("spilled", &self.spill_dir.is_some())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ScanOverlayStore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.borrow();
        f.debug_struct("ScanOverlayStore")
            .field("alg", &self.alg)
            .field("written", &state.written.len())
            .field("in_memory_bytes", &state.in_memory_bytes)
            .field("spilled", &state.spill_dir.is_some())
            .field("read_cache", &self.read_cache.borrow().entries.len())
            .finish_non_exhaustive()
    }
}

impl ObjectStore for ScanOverlayStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let prepared = PreparedObject::prepare(self.alg, encoded.to_vec())?;
        self.stage_prepared(prepared)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        let mut ids = Vec::with_capacity(objects.len());
        for prepared in objects {
            if prepared.id().alg() != self.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
            ids.push(self.stage_prepared(prepared)?);
        }
        Ok(ids)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        {
            let state = self.state.borrow();
            if let Some(staged) = state.written.get(id) {
                return state.read_staged(id, staged);
            }
        }
        if let Some(bytes) = self.read_cache.borrow().get(id) {
            return Ok(bytes.to_vec());
        }
        let bytes = self.backing.get(id)?;
        if bytes.len() <= READ_CACHE_MAX_OBJECT_BYTES {
            self.read_cache
                .borrow_mut()
                .insert(id.clone(), bytes.clone());
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.state.borrow().written.contains_key(id) || self.read_cache.borrow().contains(id) {
            return Ok(true);
        }
        self.backing.contains(id)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::object::{Blob, Chunk};
    use pqvcs_kernel::store::MemoryStore;

    use super::*;

    struct TempStoreDir(PathBuf);

    impl TempStoreDir {
        fn new(label: &str) -> Self {
            let dir = pqvcs_cli_core::test_tmp::temp_root().join(format!(
                "pqvcs-overlay-{label}-{}",
                hex::encode(ChangeId::random().unwrap().0)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempStoreDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct BatchSpyStore {
        inner: MemoryStore,
        gets: Cell<usize>,
        single_puts: Cell<usize>,
        batch_puts: Cell<usize>,
        batch_items: Cell<usize>,
        prepared_batch_puts: Cell<usize>,
        prepared_batch_items: Cell<usize>,
    }

    impl BatchSpyStore {
        fn new(alg: HashAlgorithm) -> Self {
            Self {
                inner: MemoryStore::new(alg),
                gets: Cell::new(0),
                single_puts: Cell::new(0),
                batch_puts: Cell::new(0),
                batch_items: Cell::new(0),
                prepared_batch_puts: Cell::new(0),
                prepared_batch_items: Cell::new(0),
            }
        }
    }

    impl ObjectStore for BatchSpyStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.single_puts.set(self.single_puts.get() + 1);
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }

        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.batch_puts.set(self.batch_puts.get() + 1);
            self.batch_items.set(self.batch_items.get() + encoded.len());
            self.inner.put_batch(encoded)
        }

        fn put_prepared_batch(
            &self,
            objects: Vec<PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            self.prepared_batch_puts
                .set(self.prepared_batch_puts.get() + 1);
            self.prepared_batch_items
                .set(self.prepared_batch_items.get() + objects.len());
            self.inner.put_prepared_batch(objects)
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
    fn put_validates_object_bytes_and_stores_single_copy() {
        let backing = MemoryStore::new(HashAlgorithm::Sha384);
        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

        let err = overlay.put(b"not-a-valid-canonical-object").unwrap_err();
        assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");
        assert!(overlay.state.borrow().written.is_empty());

        let bytes = encoded_blob(b"hello overlay");
        let id1 = overlay.put(&bytes).unwrap();
        let id2 = overlay.put(&bytes).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(overlay.state.borrow().written.len(), 1);
        assert_eq!(overlay.get(&id1).unwrap(), bytes);
        assert!(overlay.contains(&id1).unwrap());
        assert!(!backing.contains(&id1).unwrap());
    }

    #[test]
    fn reads_overlay_before_backing_on_get_and_contains() {
        let backing = MemoryStore::new(HashAlgorithm::Sha384);
        let backing_bytes = encoded_blob(b"already-persisted");
        let backing_id = backing.put(&backing_bytes).unwrap();

        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
        let overlay_bytes = encoded_chunk(b"ephemeral-overlay");
        let overlay_id = overlay.put(&overlay_bytes).unwrap();

        assert!(overlay.contains(&overlay_id).unwrap());
        assert_eq!(overlay.get(&overlay_id).unwrap(), overlay_bytes);
        assert!(overlay.contains(&backing_id).unwrap());
        assert_eq!(overlay.get(&backing_id).unwrap(), backing_bytes);

        let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded_blob(b"missing"));
        assert!(!overlay.contains(&missing_id).unwrap());
        assert!(matches!(
            overlay.get(&missing_id),
            Err(KernelError::NotFound(_))
        ));
    }

    #[test]
    fn put_skips_already_backed_objects_after_validating() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let existing_bytes = encoded_blob(b"already-in-backing");
        let existing_id = backing.put(&existing_bytes).unwrap();
        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

        // Corrupt bytes still fail fast even when overlay is empty.
        let err = overlay.put(b"corrupt-object").unwrap_err();
        assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");

        // Valid already-backed object returns its ID and leaves `written` empty.
        let got_id = overlay.put(&existing_bytes).unwrap();
        assert_eq!(got_id, existing_id);
        assert!(overlay.state.borrow().written.is_empty());
        assert!(overlay.contains(&existing_id).unwrap());
        assert_eq!(overlay.get(&existing_id).unwrap(), existing_bytes);

        // Persisting an empty overlay makes zero batch calls.
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        overlay.persist_into(&target).unwrap();
        assert_eq!(target.single_puts.get(), 0);
        assert_eq!(target.batch_puts.get(), 0);
        assert_eq!(target.prepared_batch_puts.get(), 0);
    }

    #[test]
    fn persist_and_persist_into_forward_through_put_prepared_batch() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
        let id_a = overlay.put(&encoded_blob(b"obj-a")).unwrap();
        let id_b = overlay.put(&encoded_chunk(b"obj-b")).unwrap();

        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        overlay.persist_into(&target).unwrap();
        assert_eq!(target.single_puts.get(), 0);
        assert_eq!(target.batch_puts.get(), 0);
        assert_eq!(target.batch_items.get(), 0);
        assert_eq!(target.prepared_batch_puts.get(), 1);
        assert_eq!(target.prepared_batch_items.get(), 2);
        assert!(target.contains(&id_a).unwrap());
        assert!(target.contains(&id_b).unwrap());

        overlay.persist().unwrap();
        assert_eq!(backing.single_puts.get(), 0);
        assert_eq!(backing.batch_puts.get(), 0);
        assert_eq!(backing.batch_items.get(), 0);
        assert_eq!(backing.prepared_batch_puts.get(), 1);
        assert_eq!(backing.prepared_batch_items.get(), 2);
        assert!(backing.contains(&id_a).unwrap());
        assert!(backing.contains(&id_b).unwrap());
    }

    #[test]
    fn persist_to_fs_and_batch_persist_into_fs_store_durably() {
        let dir = TempStoreDir::new("fs-batch");
        let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

        // Dropping an overlay without persisting creates nothing under objects/.
        {
            let ephemeral = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
            let id = ephemeral.put(&encoded_blob(b"never-persisted")).unwrap();
            assert!(ephemeral.contains(&id).unwrap());
        }
        assert!(!dir.0.join("objects").exists());

        // persist_to_fs flushes all buffered objects via FsStore::batch().
        let overlay = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
        let mut expected = Vec::new();
        for idx in 0..12u32 {
            let bytes = encoded_blob(format!("batch-object-{idx}").as_bytes());
            let id = overlay.put(&bytes).unwrap();
            expected.push((id, bytes));
        }
        overlay.persist_to_fs(&fs_store).unwrap();
        for (id, bytes) in &expected {
            assert!(fs_store.contains(id).unwrap());
            assert_eq!(&fs_store.get(id).unwrap(), bytes);
        }

        // persist_into(&batch) can share a single FsStoreBatch with extra objects.
        let overlay2 = ScanOverlayStore::new(&fs_store, HashAlgorithm::Sha384);
        let extra_a = encoded_chunk(b"shared-batch-a");
        let extra_b = encoded_chunk(b"shared-batch-b");
        let id_a = overlay2.put(&extra_a).unwrap();
        let batch = fs_store.batch();
        overlay2.persist_into(&batch).unwrap();
        let id_b = batch.put(&extra_b).unwrap();
        batch.finish().unwrap();

        assert_eq!(fs_store.get(&id_a).unwrap(), extra_a);
        assert_eq!(fs_store.get(&id_b).unwrap(), extra_b);

        // DetachedOverlay outlives the backing store reference and persists via put_prepared_batch.
        let detached_bytes = encoded_blob(b"detached-overlay-object");
        let (detached_id, detached) = {
            let ephemeral_backing = MemoryStore::new(HashAlgorithm::Sha384);
            let overlay3 = ScanOverlayStore::new(&ephemeral_backing, HashAlgorithm::Sha384);
            let id = overlay3.put(&detached_bytes).unwrap();
            (id, overlay3.into_detached())
        };
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        detached.persist_into(&target).unwrap();
        assert_eq!(target.prepared_batch_puts.get(), 1);
        assert_eq!(target.batch_puts.get(), 0);
        assert_eq!(target.get(&detached_id).unwrap(), detached_bytes);
    }

    #[test]
    fn spills_objects_past_memory_budget_serves_reads_persists_and_cleans_up() {
        let dir = TempStoreDir::new("spill");
        let fs_store = FsStore::new(&dir.0, HashAlgorithm::Sha384);

        // Small objects within budget never create a spill directory.
        let small = ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 4096);
        let small_bytes = encoded_blob(b"fits-in-memory");
        let small_id = small.put(&small_bytes).unwrap();
        assert!(small.state.borrow().spill_dir.is_none());
        assert_eq!(small.get(&small_id).unwrap(), small_bytes);
        drop(small);
        assert!(!dir.0.join("objects").exists());

        // Exceeding the memory budget lazily creates a private spill dir,
        // serves get/contains transparently, and removes the spill dir on drop.
        let spill_path_ephemeral = {
            let ephemeral =
                ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 256);
            let mut entries = Vec::new();
            for idx in 0..8u8 {
                let payload = vec![idx; 200];
                let encoded = encoded_chunk(&payload);
                let id = ephemeral.put(&encoded).unwrap();
                entries.push((id, encoded));
            }
            let spill_path = ephemeral
                .state
                .borrow()
                .spill_dir
                .as_ref()
                .expect("spill dir should be created once budget is exceeded")
                .path()
                .to_path_buf();
            assert!(spill_path.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = fs::metadata(&spill_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
            for (id, encoded) in &entries {
                assert!(ephemeral.contains(id).unwrap());
                assert_eq!(&ephemeral.get(id).unwrap(), encoded);
            }
            spill_path
        };
        assert!(!spill_path_ephemeral.exists());
        assert!(!dir.0.join("objects").exists());

        // persist_to_fs persists both in-memory and spilled objects cleanly.
        let persist_overlay =
            ScanOverlayStore::with_memory_budget(&fs_store, HashAlgorithm::Sha384, 256);
        let mut persisted = Vec::new();
        for idx in 10..18u8 {
            let encoded = encoded_chunk(&[idx; 200]);
            let id = persist_overlay.put(&encoded).unwrap();
            persisted.push((id, encoded));
        }
        let persist_spill_path = persist_overlay
            .state
            .borrow()
            .spill_dir
            .as_ref()
            .expect("spill dir expected")
            .path()
            .to_path_buf();
        persist_overlay.persist_to_fs(&fs_store).unwrap();
        for (id, encoded) in &persisted {
            assert!(fs_store.contains(id).unwrap());
            assert_eq!(&fs_store.get(id).unwrap(), encoded);
        }
        drop(persist_overlay);
        assert!(!persist_spill_path.exists());

        // DetachedOverlay keeps the spill dir alive until dropped and persists
        // spilled objects via persist_into.
        let mut detached_entries = Vec::new();
        let (detached, detached_spill_path) = {
            let backing = MemoryStore::new(HashAlgorithm::Sha384);
            let overlay =
                ScanOverlayStore::with_memory_budget(&backing, HashAlgorithm::Sha384, 256);
            for idx in 20..28u8 {
                let encoded = encoded_chunk(&[idx; 200]);
                let id = overlay.put(&encoded).unwrap();
                detached_entries.push((id, encoded));
            }
            let spill_path = overlay
                .state
                .borrow()
                .spill_dir
                .as_ref()
                .expect("spill dir expected")
                .path()
                .to_path_buf();
            (overlay.into_detached(), spill_path)
        };
        assert!(detached_spill_path.is_dir());
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        detached.persist_into(&target).unwrap();
        assert!(target.prepared_batch_puts.get() >= 1);
        assert_eq!(target.prepared_batch_items.get(), detached_entries.len());
        for (id, encoded) in &detached_entries {
            assert_eq!(&target.get(id).unwrap(), encoded);
        }
        drop(detached);
        assert!(!detached_spill_path.exists());
    }

    #[test]
    fn read_cache_hits_backing_once_bypasses_oversized_and_excludes_from_persist() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let small_bytes = encoded_blob(b"small-backing-object");
        let small_id = backing.put(&small_bytes).unwrap();
        let oversized_bytes = encoded_blob(&vec![b'x'; READ_CACHE_MAX_OBJECT_BYTES + 64]);
        let oversized_id = backing.put(&oversized_bytes).unwrap();

        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

        // Repeated reads of a small backing object hit backing only once.
        assert_eq!(overlay.get(&small_id).unwrap(), small_bytes);
        assert_eq!(overlay.get(&small_id).unwrap(), small_bytes);
        assert_eq!(overlay.get(&small_id).unwrap(), small_bytes);
        assert_eq!(backing.gets.get(), 1);
        assert!(overlay.contains(&small_id).unwrap());

        // Oversized blobs bypass the read cache and hit backing every time.
        assert_eq!(overlay.get(&oversized_id).unwrap(), oversized_bytes);
        assert_eq!(overlay.get(&oversized_id).unwrap(), oversized_bytes);
        assert_eq!(backing.gets.get(), 3);

        // Newly staged objects live in `written`; persisting writes only `written`.
        let staged_bytes = encoded_chunk(b"newly-staged-object");
        let staged_id = overlay.put(&staged_bytes).unwrap();
        let target = BatchSpyStore::new(HashAlgorithm::Sha384);
        overlay.persist_into(&target).unwrap();
        assert_eq!(target.prepared_batch_puts.get(), 1);
        assert_eq!(target.prepared_batch_items.get(), 1);
        assert!(target.contains(&staged_id).unwrap());
        assert!(!target.contains(&small_id).unwrap());
        assert!(!target.contains(&oversized_id).unwrap());

        // `into_detached` also exports only `written`, never read-cached entries.
        let detached = overlay.into_detached();
        let target2 = BatchSpyStore::new(HashAlgorithm::Sha384);
        detached.persist_into(&target2).unwrap();
        assert_eq!(target2.prepared_batch_items.get(), 1);
        assert!(target2.contains(&staged_id).unwrap());
        assert!(!target2.contains(&small_id).unwrap());
    }

    #[test]
    fn read_cache_enforces_total_byte_cap() {
        let backing = BatchSpyStore::new(HashAlgorithm::Sha384);
        let payload_len = READ_CACHE_MAX_OBJECT_BYTES - 128;
        let max_objects = READ_CACHE_MAX_TOTAL_BYTES / READ_CACHE_MAX_OBJECT_BYTES;
        let mut ids = Vec::new();
        for idx in 0..(max_objects + 2) {
            let mut payload = vec![b'a'; payload_len];
            let tag = idx.to_le_bytes();
            payload[..tag.len()].copy_from_slice(&tag);
            let id = backing.put(&encoded_blob(&payload)).unwrap();
            ids.push(id);
        }

        let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);
        for id in &ids {
            let _ = overlay.get(id).unwrap();
        }
        let cache = overlay.read_cache.borrow();
        assert!(cache.total_bytes <= READ_CACHE_MAX_TOTAL_BYTES);
        assert!(cache.entries.len() < ids.len());
        drop(cache);

        // The last object did not fit in the read cache, so reading it again hits backing.
        let gets_before = backing.gets.get();
        let _ = overlay.get(ids.last().unwrap()).unwrap();
        assert_eq!(backing.gets.get(), gets_before + 1);
    }
}
