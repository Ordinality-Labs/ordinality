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
use std::fs;
use std::io;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::private_fs::{create_private_dir, write_private_file_or_remove};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::object::check_object;
use pqvcs_kernel::store::{
    check_object_len, object_too_large, try_map_parallel_with_bytes, verified, ObjectStore,
    PreparedObject,
};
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
    budget_exhausted: bool,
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
        if len > READ_CACHE_MAX_OBJECT_BYTES || self.entries.contains_key(&id) {
            return;
        }
        if self.entries.len() >= READ_CACHE_MAX_ENTRIES {
            self.budget_exhausted = true;
            return;
        }
        let Some(next_total) = self.total_bytes.checked_add(len) else {
            self.budget_exhausted = true;
            return;
        };
        if next_total > READ_CACHE_MAX_TOTAL_BYTES {
            self.budget_exhausted = true;
            return;
        }
        self.entries.insert(id, bytes);
        self.total_bytes = next_total;
        if self.entries.len() >= READ_CACHE_MAX_ENTRIES
            || self.total_bytes >= READ_CACHE_MAX_TOTAL_BYTES
        {
            self.budget_exhausted = true;
        }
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

/// One newly staged object in an overlay, either held in RAM or spilled to disk.
enum StagedObject {
    InMemory(PreparedObject),
    Spilled { seq: u64, len: u64 },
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
        write_private_file_or_remove(&path, bytes).map_err(KernelError::Io)?;
        Ok(seq)
    }

    fn read_staged(&self, id: &ObjectId, staged: &StagedObject) -> Result<Vec<u8>, KernelError> {
        match staged {
            StagedObject::InMemory(prepared) => Ok(prepared.as_bytes().to_vec()),
            StagedObject::Spilled { seq, .. } => {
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
    let expected_objects = u64::try_from(written.len()).unwrap_or(u64::MAX);
    let expected_bytes = written.values().fold(0u64, |acc, staged| match staged {
        StagedObject::InMemory(prepared) => {
            acc.saturating_add(u64::try_from(prepared.as_bytes().len()).unwrap_or(u64::MAX))
        }
        StagedObject::Spilled { len, .. } => acc.saturating_add(*len),
    });
    target.hint_expected_size(expected_objects, expected_bytes);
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
            StagedObject::Spilled { seq, .. } => {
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
            state.written.insert(
                id.clone(),
                StagedObject::Spilled {
                    seq,
                    len: u64::try_from(obj_len).unwrap_or(u64::MAX),
                },
            );
        }
        Ok(id)
    }

    fn stage_slice(&self, id: ObjectId, bytes: &[u8]) -> Result<ObjectId, KernelError> {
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
        let obj_len = bytes.len();
        if state.in_memory_bytes.saturating_add(obj_len) <= self.memory_budget {
            state.in_memory_bytes = state.in_memory_bytes.saturating_add(obj_len);
            let prepared = PreparedObject::new_validated(id.clone(), bytes.to_vec());
            state
                .written
                .insert(id.clone(), StagedObject::InMemory(prepared));
        } else {
            let seq = state.spill_bytes(bytes)?;
            state.written.insert(
                id.clone(),
                StagedObject::Spilled {
                    seq,
                    len: u64::try_from(obj_len).unwrap_or(u64::MAX),
                },
            );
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

    /// Returns `true` when `id` is already held in memory (staged or cached)
    /// or the backing read cache still has headroom for additional objects.
    pub fn can_read_through_cache(&self, id: &ObjectId) -> bool {
        if let Some(StagedObject::InMemory(_)) = self.state.borrow().written.get(id) {
            return true;
        }
        let cache = self.read_cache.borrow();
        cache.contains(id) || !cache.budget_exhausted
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
        let len = u64::try_from(encoded.len()).map_err(|_| object_too_large())?;
        check_object_len(len)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.alg, encoded);
        self.stage_slice(id, encoded)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        match encoded {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.put(single)?]),
            _ => {}
        }
        let total_bytes = encoded
            .iter()
            .fold(0usize, |acc, bytes| acc.saturating_add(bytes.len()));
        let alg = self.alg;
        let ids = try_map_parallel_with_bytes(encoded, total_bytes, |bytes| {
            let len = u64::try_from(bytes.len()).map_err(|_| object_too_large())?;
            check_object_len(len)?;
            check_object(bytes)?;
            Ok(ObjectId::of_encoded(alg, bytes))
        })?;
        for (id, bytes) in ids.iter().zip(encoded.iter()) {
            self.stage_slice(id.clone(), bytes)?;
        }
        Ok(ids)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        for prepared in &objects {
            if prepared.id().alg() != self.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
        }
        let mut ids = Vec::with_capacity(objects.len());
        for prepared in objects {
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

    fn get_if_prefix(
        &self,
        id: &ObjectId,
        prefix: &[u8],
        max_uncompressed_len_hint: Option<u64>,
    ) -> Result<Option<Vec<u8>>, KernelError> {
        {
            let state = self.state.borrow();
            if let Some(staged) = state.written.get(id) {
                return match staged {
                    StagedObject::InMemory(prepared) => Ok(prepared
                        .as_bytes()
                        .starts_with(prefix)
                        .then(|| prepared.as_bytes().to_vec())),
                    StagedObject::Spilled { .. } => {
                        let bytes = state.read_staged(id, staged)?;
                        Ok(bytes.starts_with(prefix).then_some(bytes))
                    }
                };
            }
        }
        if let Some(bytes) = self.read_cache.borrow().get(id) {
            return Ok(bytes.starts_with(prefix).then(|| bytes.to_vec()));
        }
        let Some(bytes) = self
            .backing
            .get_if_prefix(id, prefix, max_uncompressed_len_hint)?
        else {
            return Ok(None);
        };
        if bytes.len() <= READ_CACHE_MAX_OBJECT_BYTES {
            self.read_cache
                .borrow_mut()
                .insert(id.clone(), bytes.clone());
        }
        Ok(Some(bytes))
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }

        enum Slot {
            Hit(Vec<u8>),
            Miss(usize),
        }

        let mut slots: Vec<Slot> = Vec::with_capacity(ids.len());
        let mut misses: Vec<&ObjectId> = Vec::new();
        let mut miss_index: HashMap<&ObjectId, usize> = HashMap::new();
        let mut miss_uses: Vec<usize> = Vec::new();

        {
            let state = self.state.borrow();
            let read_cache = self.read_cache.borrow();
            for &id in ids {
                if let Some(staged) = state.written.get(id) {
                    slots.push(Slot::Hit(state.read_staged(id, staged)?));
                } else if let Some(bytes) = read_cache.get(id) {
                    slots.push(Slot::Hit(bytes.to_vec()));
                } else if let Some(&idx) = miss_index.get(id) {
                    if let Some(count) = miss_uses.get_mut(idx) {
                        *count = count.saturating_add(1);
                    }
                    slots.push(Slot::Miss(idx));
                } else {
                    let idx = misses.len();
                    miss_index.insert(id, idx);
                    misses.push(id);
                    miss_uses.push(1);
                    slots.push(Slot::Miss(idx));
                }
            }
        }

        let mut fetched: Vec<Option<Vec<u8>>> = if misses.is_empty() {
            Vec::new()
        } else {
            let fetched = self.backing.get_batch(&misses)?;
            if fetched.len() != misses.len() {
                return Err(KernelError::Io(io::Error::other(
                    "backing store get_batch returned mismatched payload count",
                )));
            }
            {
                let mut read_cache = self.read_cache.borrow_mut();
                for (&id, bytes) in misses.iter().zip(&fetched) {
                    if bytes.len() <= READ_CACHE_MAX_OBJECT_BYTES {
                        read_cache.insert(id.clone(), bytes.clone());
                    }
                }
            }
            fetched.into_iter().map(Some).collect()
        };

        let mut out = Vec::with_capacity(ids.len());
        for slot in slots {
            match slot {
                Slot::Hit(bytes) => out.push(bytes),
                Slot::Miss(idx) => {
                    let remaining = miss_uses.get_mut(idx).ok_or_else(|| {
                        KernelError::Io(io::Error::other("missing batch miss count"))
                    })?;
                    let entry = fetched.get_mut(idx).ok_or_else(|| {
                        KernelError::Io(io::Error::other("missing batch payload"))
                    })?;
                    let bytes = if *remaining <= 1 {
                        *remaining = 0;
                        entry.take()
                    } else {
                        *remaining = remaining.saturating_sub(1);
                        entry.clone()
                    }
                    .ok_or_else(|| KernelError::Io(io::Error::other("missing batch payload")))?;
                    out.push(bytes);
                }
            }
        }
        Ok(out)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.state.borrow().written.contains_key(id) || self.read_cache.borrow().contains(id) {
            return Ok(true);
        }
        self.backing.contains(id)
    }
}

#[cfg(test)]
mod read_cache_tests;
#[cfg(test)]
mod tests;
