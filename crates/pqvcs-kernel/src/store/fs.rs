//! Filesystem object store.
//!
//! Layout: `<root>/objects/<alg>/<first two hex chars>/<remaining hex>`.
//! A new object is written to a temporary file in its target directory,
//! fsynced, then renamed into place. If the target already exists, nothing is
//! written (Requirement 3.3).
//!
//! Durability: on Unix each directory `put` creates (`<alg>/`, the shard) is
//! made durable by syncing its parent, and the shard is synced after the
//! rename, so an object is on stable storage when `put` returns. M2's
//! Operation_Log relies on that: objects first, then the Operation (M2
//! Requirement 5.8). Windows has no portable directory fsync, so there these
//! syncs do nothing (the M1 gap the M2 design names).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use super::pack::{self, PackSummary};
use super::pack_cache::{PackCache, PackIndexSnapshot};
use super::{try_map_parallel, verified, ObjectStore, PreparedObject};
use crate::atomic_rename;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;
use crate::regular_file;

// Store chunks are at most 16 MiB; metadata can describe much larger trees.
pub(super) const MAX_OBJECT_LEN: u64 = 256 << 20;

fn object_too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB")
}

fn check_object_len(len: u64) -> io::Result<()> {
    if len > MAX_OBJECT_LEN {
        return Err(object_too_large());
    }
    Ok(())
}

fn read_object(path: &Path) -> io::Result<Vec<u8>> {
    let (file, metadata) = regular_file::open_with_metadata(path, false)?;
    read_object_from(file, metadata.len())
}

fn read_object_from(mut reader: impl Read, hinted_len: u64) -> io::Result<Vec<u8>> {
    check_object_len(hinted_len)?;
    let hinted_usize = usize::try_from(hinted_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let buf_len = hinted_usize.checked_add(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(buf_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    bytes.resize(buf_len, 0);

    let mut filled: usize = 0;
    let mut saw_read = false;
    while !saw_read || filled < hinted_usize {
        let Some(dst) = bytes.get_mut(filled..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                saw_read = true;
                filled = filled.saturating_add(n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    bytes.truncate(filled);

    if filled > hinted_usize {
        let filled_u64 = u64::try_from(filled).map_err(|_| object_too_large())?;
        let remaining = MAX_OBJECT_LEN.saturating_add(1).saturating_sub(filled_u64);
        reader.take(remaining).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_OBJECT_LEN) {
            return Err(object_too_large());
        }
    }
    Ok(bytes)
}

/// Temporary file names start with this; object file names are pure hex, so they never collide.
const TEMP_PREFIX: &str = ".tmp-";

/// Distinguishes temporary files made by one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Counts of files and bytes removed by a filesystem maintenance operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CleanupStats {
    /// Number of files removed.
    pub files_removed: u64,
    /// Total bytes of the removed files.
    pub bytes_removed: u64,
}

/// An object store in a directory tree. IDs are computed with the store's hash algorithm.
#[derive(Debug, Clone)]
pub struct FsStore {
    root: PathBuf,
    alg: HashAlgorithm,
    pack_cache: Arc<PackCache>,
}

impl FsStore {
    /// A store rooted at `root`, naming new objects with `alg`.
    ///
    /// Directories are created as objects are written.
    pub fn new(root: impl Into<PathBuf>, alg: HashAlgorithm) -> Self {
        let root = root.into();
        let packs_dir = root.join("objects").join("packs");
        Self {
            root,
            alg,
            pack_cache: Arc::new(PackCache::new(packs_dir)),
        }
    }

    /// The hash algorithm used for new Object_IDs.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The directory that holds draft packfiles and their sorted indexes.
    pub fn packs_dir(&self) -> PathBuf {
        self.root.join("objects").join("packs")
    }

    /// The file that holds loose object `id`.
    pub fn object_path(&self, id: &ObjectId) -> PathBuf {
        let hex = hex::encode(id.digest());
        // Digests are at least 48 bytes, so the split always succeeds.
        let (dir, file) = hex.split_at_checked(2).unwrap_or(("", &hex));
        self.root
            .join("objects")
            .join(id.alg().name())
            .join(dir)
            .join(file)
    }

    /// Returns whether `id` is stored in any published packfile.
    pub fn pack_contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.pack_cache.contains(id)
    }

    /// Returns a validated in-memory snapshot of all published pack indexes
    /// for repeated membership checks without per-object filesystem metadata calls.
    pub fn pack_index_snapshot(&self) -> Result<PackIndexSnapshot, KernelError> {
        self.pack_cache.snapshot()
    }

    #[cfg(test)]
    fn pack_cache(&self) -> &PackCache {
        &self.pack_cache
    }

    /// Lists all loose objects currently stored under `<root>/objects/<alg>/`,
    /// returning each `(ObjectId, file_size_bytes)` in deterministic order.
    pub fn list_loose_objects(&self) -> Result<Vec<(ObjectId, u64)>, KernelError> {
        let mut out = Vec::new();
        for alg in HashAlgorithm::ALL {
            let alg_dir = self.root.join("objects").join(alg.name());
            let shards = match fs::read_dir(&alg_dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for shard in shards {
                let shard = shard?;
                let shard_name = shard.file_name();
                let Some(prefix) = shard_name.to_str() else {
                    continue;
                };
                if prefix.len() != 2
                    || !prefix
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    || !shard.file_type()?.is_dir()
                {
                    continue;
                }
                for entry in fs::read_dir(shard.path())? {
                    let entry = entry?;
                    let name = entry.file_name();
                    let Some(rest) = name.to_str() else {
                        continue;
                    };
                    if rest.starts_with(TEMP_PREFIX) || !entry.file_type()?.is_file() {
                        continue;
                    }
                    let full_hex = format!("{prefix}{rest}");
                    if full_hex.len() != alg.len().saturating_mul(2)
                        || !full_hex
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        continue;
                    }
                    let Ok(digest) = hex::decode(&full_hex) else {
                        continue;
                    };
                    if let Ok(id) = ObjectId::from_digest(alg, &digest) {
                        let len = entry.metadata()?.len();
                        out.push((id, len));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.digest().cmp(b.0.digest()));
        Ok(out)
    }

    /// Lists orphaned `.tmp-*` staging files under `<root>/objects/` and
    /// unpublished `.pack` files lacking a sibling `.idx` under `objects/packs/`.
    pub fn list_temp_files(&self) -> Result<Vec<(PathBuf, u64)>, KernelError> {
        let mut out = Vec::new();
        for alg in HashAlgorithm::ALL {
            let alg_dir = self.root.join("objects").join(alg.name());
            let shards = match fs::read_dir(&alg_dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for shard in shards {
                let shard = shard?;
                if !shard.file_type()?.is_dir() {
                    continue;
                }
                for entry in fs::read_dir(shard.path())? {
                    let entry = entry?;
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with(TEMP_PREFIX))
                        && entry.file_type()?.is_file()
                    {
                        out.push((entry.path(), entry.metadata()?.len()));
                    }
                }
            }
        }

        let packs_dir = self.packs_dir();
        if let Ok(entries) = fs::read_dir(&packs_dir) {
            for entry in entries {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(TEMP_PREFIX))
                    && entry.file_type()?.is_file()
                {
                    out.push((entry.path(), entry.metadata()?.len()));
                }
            }
        }
        out.extend(pack::list_orphaned_packs(&packs_dir)?);
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Packs the specified objects into a new compressed packfile and sorted
    /// index under `objects/packs/`, publishing both atomically with fsync.
    ///
    /// Each object is read and verified against its [`ObjectId`] before being
    /// written to the packfile. Loose files are NOT deleted by this method;
    /// callers may unlink superseded loose copies via [`remove_loose_objects`](Self::remove_loose_objects)
    /// only after this method returns `Ok`.
    pub fn pack_objects(&self, ids: &[ObjectId]) -> Result<PackSummary, KernelError> {
        let id_refs: Vec<&ObjectId> = ids.iter().collect();
        let payloads = self.get_batch(&id_refs)?;
        let loaded: Vec<(ObjectId, Vec<u8>)> = ids.iter().cloned().zip(payloads).collect();
        let summary = pack::write_pack(&self.packs_dir(), self.alg, loaded)?;
        self.pack_cache.notify_pack_published();
        Ok(summary)
    }

    /// Removes the loose object files for `ids` and prunes any shard
    /// directories that become empty.
    ///
    /// Callers must ensure that every reachable object in `ids` has already
    /// been durably published in a packfile before calling this method.
    pub fn remove_loose_objects(&self, ids: &[ObjectId]) -> Result<CleanupStats, KernelError> {
        let mut stats = CleanupStats::default();
        let mut touched_dirs = HashSet::new();
        for id in ids {
            let path = self.object_path(id);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            fs::remove_file(&path)?;
            stats.files_removed = stats.files_removed.saturating_add(1);
            stats.bytes_removed = stats.bytes_removed.saturating_add(len);
            if let Some(parent) = path.parent() {
                touched_dirs.insert(parent.to_path_buf());
            }
        }
        for dir in touched_dirs {
            let _ = fs::remove_dir(&dir);
        }
        Ok(stats)
    }

    /// Removes the given regular files (such as stale `.tmp-*` staging files or
    /// orphaned `.pack` files), returning counts of removed files and bytes.
    pub fn remove_files(&self, paths: &[PathBuf]) -> Result<CleanupStats, KernelError> {
        let mut stats = CleanupStats::default();
        let packs_dir = self.packs_dir();
        let mut touched_packs = false;
        for path in paths {
            let meta = match fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            fs::remove_file(path)?;
            if path.starts_with(&packs_dir) {
                touched_packs = true;
            }
            stats.files_removed = stats.files_removed.saturating_add(1);
            stats.bytes_removed = stats.bytes_removed.saturating_add(len);
        }
        if touched_packs {
            self.pack_cache.notify_pack_published();
        }
        Ok(stats)
    }

    /// Starts a write batch that defers directory flushes until
    /// [`FsStoreBatch::finish`].
    ///
    /// [`FsStoreBatch`] implements [`ObjectStore`], so callers can pass it to
    /// [`crate::chunk::store_file`] or call [`ObjectStore::put`] for many
    /// objects and then call [`FsStoreBatch::finish`] once before the commit
    /// point (for example `OpLogFile::append`).
    pub fn batch(&self) -> FsStoreBatch<'_> {
        FsStoreBatch {
            store: self,
            state: Mutex::new(BatchState::default()),
        }
    }
}

/// Maximum number of temporary files held open per staging chunk on non-Linux
/// platforms.
///
/// Keeps open file descriptors well below common OS limits (such as `ulimit -n`
/// of 256 or 1024) even when a batch writes tens of thousands of objects.
#[cfg(any(test, not(target_os = "linux")))]
const BATCH_CHUNK_SIZE: usize = 64;

/// Maximum number of concurrent sync workers used for per-file `sync_data`
/// and targeted `sync_dir` calls.
const MAX_SYNC_WORKERS: usize = 8;

/// Minimum number of staged objects on Linux before [`FsStoreBatch::finish`]
/// switches from parallel per-file [`File::sync_data`] + targeted `sync_dir`
/// to two-phase `syncfs(2)`.
///
/// Small batches (1 to 31 objects, such as single-file `ord save` and
/// `scan_revision` runs) avoid stalling on unrelated dirty writes across the
/// mount, while larger batches retain two-phase `syncfs(2)` throughput and
/// hold zero open per-object file descriptors.
#[cfg(target_os = "linux")]
const LINUX_SYNCFS_THRESHOLD: usize = 32;

/// A staged temporary file waiting to be flushed and renamed into place.
struct StagedWrite {
    #[cfg(not(target_os = "linux"))]
    id: ObjectId,
    temp: PathBuf,
    target: PathBuf,
    dir: PathBuf,
    #[cfg(target_os = "linux")]
    file: Option<File>,
    #[cfg(not(target_os = "linux"))]
    file: File,
}

#[derive(Default)]
struct BatchState {
    staged: Vec<StagedWrite>,
    staged_paths: HashMap<ObjectId, PathBuf>,
    known_dirs: HashSet<PathBuf>,
    touched_dirs: HashSet<PathBuf>,
    created_parents: HashSet<PathBuf>,
    pack_snapshot: Option<PackIndexSnapshot>,
}

/// A batched writer for [`FsStore`] that defers durability barriers until
/// [`finish`](Self::finish) before the commit point.
///
/// On Linux, batches with fewer than `LINUX_SYNCFS_THRESHOLD` staged objects
/// retain open file handles and flush each file with [`File::sync_data`]
/// before renaming and syncing touched shard directories and newly created
/// parent directories deepest-first. Once a batch reaches
/// `LINUX_SYNCFS_THRESHOLD`, all retained file handles are dropped immediately
/// and [`finish`](Self::finish) executes a two-phase `syncfs` protocol on the
/// store's `objects` directory descriptor: one `syncfs` before renaming any
/// staged file (making all payloads durable before publication) and one
/// `syncfs` after all renames (making all directory entries and lazily created
/// parent directories durable).
///
/// On non-Linux platforms (non-Linux Unix and Windows), each staged object is
/// flushed with [`File::sync_data`] using bounded parallel workers before
/// rename; on non-Linux Unix, touched directories are also synced with bounded
/// parallel workers.
///
/// Dropping a batch without calling [`finish`](Self::finish) removes any
/// uncommitted temporary files still in the staging buffer.
#[must_use = "call finish() to flush staged objects before the commit point"]
pub struct FsStoreBatch<'a> {
    store: &'a FsStore,
    state: Mutex<BatchState>,
}

impl fmt::Debug for FsStoreBatch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("FsStoreBatch")
            .field("store", self.store)
            .field("staged", &state.staged.len())
            .field("touched_dirs", &state.touched_dirs.len())
            .finish()
    }
}

impl FsStoreBatch<'_> {
    /// Flushes any remaining staged objects and makes all renamed entries and
    /// lazily created parent directories durable.
    ///
    /// Call this before appending the commit-point operation that references
    /// the stored objects.
    #[cfg(target_os = "linux")]
    pub fn finish(self) -> Result<(), KernelError> {
        let (staged, mut touched_dirs, mut parents) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged.is_empty() {
                return Ok(());
            }
            state.staged_paths.clear();
            (
                std::mem::take(&mut state.staged),
                std::mem::take(&mut state.touched_dirs),
                state.created_parents.drain().collect::<Vec<_>>(),
            )
        };

        if staged.len() < LINUX_SYNCFS_THRESHOLD {
            // Phase 1: make all staged file payloads durable in parallel before
            // publishing any content-addressed entry via rename.
            let sync_res = run_bounded_parallel(&staged, |item| match item.file.as_ref() {
                Some(file) => sync_staged_file(file),
                None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
            });
            if let Err(e) = sync_res {
                cleanup_staged(staged);
                return Err(e.into());
            }

            // Phase 2: publish all staged files, then sync each unique touched
            // shard directory in parallel and any newly created parent
            // directories deepest-first.
            let mut iter = staged.into_iter();
            while let Some(item) = iter.next() {
                let StagedWrite {
                    temp,
                    target,
                    dir,
                    file,
                } = item;
                drop(file);
                if let Err(e) = publish_immutable_object(&temp, &target) {
                    cleanup_staged(iter);
                    return Err(e.into());
                }
                touched_dirs.insert(dir);
            }
            let dirs: Vec<PathBuf> = touched_dirs.into_iter().collect();

            sync_dirs(&dirs)?;
            parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
            for parent in &parents {
                sync_dir(parent)?;
            }
            return Ok(());
        }

        drop(touched_dirs);
        drop(parents);

        let objects_dir = match File::open(self.store.root.join("objects")) {
            Ok(dir) => dir,
            Err(e) => {
                cleanup_staged(staged);
                return Err(e.into());
            }
        };

        // Phase 1: make all staged file payloads durable before publishing any
        // content-addressed entry via rename.
        if let Err(e) = syncfs_dir(&objects_dir) {
            cleanup_staged(staged);
            return Err(e.into());
        }

        // Phase 2: publish all staged files and make all renamed entries and
        // lazily created parent directories durable in a second syncfs barrier.
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedWrite {
                temp,
                target,
                dir: _,
                file,
            } = item;
            drop(file);
            if let Err(e) = publish_immutable_object(&temp, &target) {
                cleanup_staged(iter);
                return Err(e.into());
            }
        }

        syncfs_dir(&objects_dir)?;
        Ok(())
    }

    /// Flushes any remaining staged objects (`sync_data` + `rename`) and syncs
    /// each touched 2-hex shard directory once, along with any parent
    /// directories whose entries were lazily created during the batch.
    ///
    /// Call this before appending the commit-point operation that references
    /// the stored objects.
    #[cfg(not(target_os = "linux"))]
    pub fn finish(self) -> Result<(), KernelError> {
        self.flush_staged()?;
        let (dirs, mut parents) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            (
                state.touched_dirs.drain().collect::<Vec<_>>(),
                state.created_parents.drain().collect::<Vec<_>>(),
            )
        };

        sync_dirs(&dirs)?;
        // Sync lazily created directory parents deepest-first so each new
        // subdirectory entry is durable in its parent after its own entries.
        parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        for parent in &parents {
            sync_dir(parent)?;
        }
        Ok(())
    }
}

impl Drop for FsStoreBatch<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.staged_paths.clear();
        for item in state.staged.drain(..) {
            drop(item.file);
            let _ = fs::remove_file(&item.temp);
        }
    }
}

#[cfg(test)]
mod batch_get_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    pub(super) fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn run() {
        let hook = HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[cfg(test)]
mod stage_write_hook {
    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    pub(super) fn set(f: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
    }

    pub(super) fn run() {
        let hook = HOOK.with(|hook| hook.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }
}

impl FsStoreBatch<'_> {
    fn stage_prepared(
        &self,
        id: ObjectId,
        target: PathBuf,
        encoded: &[u8],
    ) -> Result<ObjectId, KernelError> {
        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();

        let (known_dir, cached_snapshot) = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged_paths.contains_key(&id) {
                return Ok(id);
            }
            (state.known_dirs.contains(&dir), state.pack_snapshot.clone())
        };

        let mut created_parents = HashSet::new();
        let dir_existed = if known_dir {
            true
        } else {
            let existed = dir.try_exists()?;
            if !existed {
                record_missing_parents(&dir, &mut created_parents)?;
                fs::create_dir_all(&dir)?;
            }
            existed
        };
        if dir_existed && target.try_exists()? {
            if !known_dir {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.known_dirs.insert(dir);
            }
            return Ok(id);
        }

        let (pack_snapshot, loaded_snapshot) = match cached_snapshot {
            Some(snapshot) => (snapshot, false),
            None => (self.store.pack_index_snapshot()?, true),
        };
        if pack_snapshot.contains(&id)? {
            if loaded_snapshot || !known_dir || !created_parents.is_empty() {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.known_dirs.insert(dir);
                state.created_parents.extend(created_parents);
            }
            return Ok(id);
        }

        let (temp, mut file) = create_temp(&dir)?;
        #[cfg(test)]
        stage_write_hook::run();
        if let Err(e) = file.write_all(encoded) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(e.into());
        }

        #[cfg(target_os = "linux")]
        {
            let mut files_to_drop = Vec::new();
            let mut duplicate_temp: Option<PathBuf> = None;
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if loaded_snapshot && state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if state.staged_paths.contains_key(&id) {
                    files_to_drop.push(file);
                    duplicate_temp = Some(temp);
                } else {
                    let next_len = state.staged.len().saturating_add(1);
                    let retained_file = if next_len < LINUX_SYNCFS_THRESHOLD {
                        Some(file)
                    } else {
                        files_to_drop.push(file);
                        if next_len == LINUX_SYNCFS_THRESHOLD {
                            for item in &mut state.staged {
                                if let Some(retained) = item.file.take() {
                                    files_to_drop.push(retained);
                                }
                            }
                        }
                        None
                    };
                    state.staged_paths.insert(id.clone(), temp.clone());
                    state.staged.push(StagedWrite {
                        temp,
                        target,
                        dir,
                        file: retained_file,
                    });
                }
            }
            drop(files_to_drop);
            if let Some(dup) = duplicate_temp {
                let _ = fs::remove_file(&dup);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut duplicate: Option<(File, PathBuf)> = None;
            let should_flush = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if loaded_snapshot && state.pack_snapshot.is_none() {
                    state.pack_snapshot = Some(pack_snapshot);
                }
                state.known_dirs.insert(dir.clone());
                state.created_parents.extend(created_parents);
                if state.staged_paths.contains_key(&id) {
                    duplicate = Some((file, temp));
                    false
                } else {
                    state.staged_paths.insert(id.clone(), temp.clone());
                    state.staged.push(StagedWrite {
                        id: id.clone(),
                        temp,
                        target,
                        dir,
                        file,
                    });
                    state.staged.len() >= BATCH_CHUNK_SIZE
                }
            };
            if let Some((dup_file, dup_temp)) = duplicate {
                drop(dup_file);
                let _ = fs::remove_file(&dup_temp);
            } else if should_flush {
                self.flush_staged()?;
            }
        }
        Ok(id)
    }

    #[cfg(not(target_os = "linux"))]
    fn flush_staged(&self) -> io::Result<()> {
        let staged = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.staged.is_empty() {
                return Ok(());
            }
            std::mem::take(&mut state.staged)
        };

        let sync_result = run_bounded_parallel(&staged, |item| item.file.sync_data());

        if let Err(e) = sync_result {
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                for item in &staged {
                    if state.staged_paths.get(&item.id) == Some(&item.temp) {
                        state.staged_paths.remove(&item.id);
                    }
                }
            }
            for item in staged {
                drop(item.file);
                let _ = fs::remove_file(&item.temp);
            }
            return Err(e);
        }

        let mut touched_dirs = Vec::with_capacity(staged.len());
        let mut flushed_keys = Vec::with_capacity(staged.len());
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedWrite {
                id,
                temp,
                target,
                dir,
                file,
            } = item;
            drop(file);
            if let Err(e) = publish_immutable_object(&temp, &target) {
                flushed_keys.push((id, temp));
                let mut remaining_files = Vec::new();
                for rest in iter {
                    flushed_keys.push((rest.id, rest.temp.clone()));
                    remaining_files.push((rest.file, rest.temp));
                }
                {
                    let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    state.touched_dirs.extend(touched_dirs);
                    for (flushed_id, flushed_temp) in &flushed_keys {
                        if state.staged_paths.get(flushed_id) == Some(flushed_temp) {
                            state.staged_paths.remove(flushed_id);
                        }
                    }
                }
                for (rest_file, rest_temp) in remaining_files {
                    drop(rest_file);
                    let _ = fs::remove_file(&rest_temp);
                }
                return Err(e);
            }
            flushed_keys.push((id, temp));
            touched_dirs.push(dir);
        }

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.touched_dirs.extend(touched_dirs);
        for (flushed_id, flushed_temp) in &flushed_keys {
            if state.staged_paths.get(flushed_id) == Some(flushed_temp) {
                state.staged_paths.remove(flushed_id);
            }
        }
        Ok(())
    }

    fn read_staged_or_store(
        &self,
        id: &ObjectId,
        staged_path: Option<&Path>,
    ) -> Result<Vec<u8>, KernelError> {
        if let Some(temp) = staged_path {
            #[cfg(test)]
            batch_get_hook::run();
            let bytes = match read_object(temp) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return self.store.get(id),
                Err(e) => return Err(e.into()),
            };
            return verified(id, bytes);
        }
        self.store.get(id)
    }
}

impl ObjectStore for FsStoreBatch<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.store.alg, encoded);
        let target = self.store.object_path(&id);

        self.stage_prepared(id, target, encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let staged_path = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .staged_paths
            .get(id)
            .cloned();
        self.read_staged_or_store(id, staged_path.as_deref())
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .staged_paths
            .contains_key(id)
        {
            return Ok(true);
        }
        self.store.contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        match encoded {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.put(single)?]),
            _ => {}
        }
        let prepared = try_map_parallel(encoded, |bytes| {
            check_object_len(u64::try_from(bytes.len()).map_err(|_| object_too_large())?)?;
            check_object(bytes)?;
            let id = ObjectId::of_encoded(self.store.alg, bytes);
            let target = self.store.object_path(&id);
            Ok((id, target))
        })?;

        let mut ids = Vec::with_capacity(prepared.len());
        for ((id, target), bytes) in prepared.into_iter().zip(encoded.iter()) {
            ids.push(self.stage_prepared(id, target, bytes)?);
        }
        Ok(ids)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }
        for obj in &objects {
            if obj.id().alg() != self.store.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
            check_object_len(u64::try_from(obj.as_bytes().len()).map_err(|_| object_too_large())?)?;
        }
        let mut ids = Vec::with_capacity(objects.len());
        for obj in objects {
            let (id, bytes) = obj.into_parts();
            let target = self.store.object_path(&id);
            ids.push(self.stage_prepared(id, target, &bytes)?);
        }
        Ok(ids)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }
        let lookups: Vec<(&ObjectId, Option<PathBuf>)> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            ids.iter()
                .map(|id| (*id, state.staged_paths.get(*id).cloned()))
                .collect()
        };
        try_map_parallel(&lookups, |(id, staged_path)| {
            self.read_staged_or_store(id, staged_path.as_deref())
        })
    }
}

#[cfg(target_os = "linux")]
fn cleanup_staged(staged: impl IntoIterator<Item = StagedWrite>) {
    for item in staged {
        drop(item.file);
        let _ = fs::remove_file(&item.temp);
    }
}

#[cfg(target_os = "linux")]
fn sync_staged_file(file: &File) -> io::Result<()> {
    #[cfg(test)]
    sync_data_hook::before_call()?;
    file.sync_data()
}

#[cfg(all(test, target_os = "linux"))]
mod sync_data_hook {
    use std::cell::RefCell;
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Default)]
    pub(super) struct State {
        calls: usize,
        fail_on_call: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<Arc<Mutex<State>>> =
            RefCell::new(Arc::new(Mutex::new(State::default())));
    }

    pub(super) fn current() -> Arc<Mutex<State>> {
        STATE.with(|s| Arc::clone(&s.borrow()))
    }

    pub(super) fn set_current(ctx: Arc<Mutex<State>>) {
        STATE.with(|s| *s.borrow_mut() = ctx);
    }

    pub(super) fn reset() {
        STATE.with(|s| {
            *s.borrow().lock().unwrap_or_else(PoisonError::into_inner) = State::default();
        });
    }

    pub(super) fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    pub(super) fn take_count() -> usize {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            calls
        })
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if state.fail_on_call == Some(current) {
                state.fail_on_call = None;
                return Err(io::Error::other("injected sync_data failure"));
            }
            Ok(())
        })
    }
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(test)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(all(test, target_os = "linux"))]
mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub(super) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(super) fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    pub(super) fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            calls
        })
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if state.fail_on_call == Some(current) {
                state.fail_on_call = None;
                return Err(io::Error::other("injected syncfs failure"));
            }
            Ok(())
        })
    }
}

/// Records every parent directory that will receive a new subdirectory entry
/// when `dir` is created via [`fs::create_dir_all`], walking up to the first
/// already-existing ancestor.
fn record_missing_parents(dir: &Path, parents: &mut HashSet<PathBuf>) -> io::Result<()> {
    let mut cur = dir;
    while let Some(parent) = cur.parent() {
        if parent.as_os_str().is_empty() {
            break;
        }
        parents.insert(parent.to_path_buf());
        if parent.try_exists()? {
            break;
        }
        cur = parent;
    }
    Ok(())
}

fn run_bounded_parallel<T: Sync>(
    items: &[T],
    f: impl Fn(&T) -> io::Result<()> + Sync,
) -> io::Result<()> {
    if items.len() <= 1 {
        for item in items {
            f(item)?;
        }
        return Ok(());
    }
    let worker_count = items.len().min(MAX_SYNC_WORKERS);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    #[cfg(test)]
    let synced_ctx = synced::current();
    #[cfg(all(test, target_os = "linux"))]
    let sync_data_ctx = sync_data_hook::current();
    let (next, failed, f) = (&next, &failed, &f);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            #[cfg(test)]
            let synced_ctx = Arc::clone(&synced_ctx);
            #[cfg(all(test, target_os = "linux"))]
            let sync_data_ctx = Arc::clone(&sync_data_ctx);
            handles.push(scope.spawn(move || -> io::Result<()> {
                #[cfg(test)]
                synced::set_current(synced_ctx);
                #[cfg(all(test, target_os = "linux"))]
                sync_data_hook::set_current(sync_data_ctx);
                while !failed.load(Ordering::Relaxed) {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    if let Err(e) = f(item) {
                        failed.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                }
                Ok(())
            }));
        }
        let mut first_err: Option<io::Error> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(io::Error::other("sync worker panicked"));
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })
}

#[cfg(unix)]
fn sync_dirs(dirs: &[PathBuf]) -> io::Result<()> {
    run_bounded_parallel(dirs, |dir| sync_dir(dir))
}

#[cfg(not(unix))]
fn sync_dirs(_dirs: &[PathBuf]) -> io::Result<()> {
    Ok(())
}

/// Creates a new, uniquely named temporary file in `dir`.
pub(super) fn create_temp(dir: &Path) -> io::Result<(PathBuf, File)> {
    create_temp_with(dir, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    })
}

fn create_temp_with(
    dir: &Path,
    open: impl Fn(&Path) -> io::Result<File>,
) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let mut attempts: u32 = 0;
    loop {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{TEMP_PREFIX}{pid}-{n}"));
        attempts = attempts.saturating_add(1);
        match open(&path) {
            // Left over from an earlier process with the same pid: try the next name.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_TEMP_ATTEMPTS => {}
            Ok(f) => return Ok((path, f)),
            Err(e) => return Err(e),
        }
    }
}

const MAX_TEMP_ATTEMPTS: u32 = 1_000;

/// Publishes a staged temporary file `temp` to its immutable content-addressed
/// `target`, retrying transient busy errors. If publication still fails but
/// `target` already exists as a regular file (published concurrently by another
/// writer), removes `temp` and succeeds. On any other failure, removes `temp`
/// before returning the error.
fn publish_immutable_object(temp: &Path, target: &Path) -> io::Result<()> {
    publish_immutable_object_with(
        temp,
        target,
        atomic_rename::rename_with_retry,
        is_existing_regular_file,
    )
}

fn is_existing_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

fn publish_immutable_object_with(
    temp: &Path,
    target: &Path,
    rename_op: impl FnOnce(&Path, &Path) -> io::Result<()>,
    target_is_regular_file: impl FnOnce(&Path) -> bool,
) -> io::Result<()> {
    match rename_op(temp, target) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(temp);
            if target_is_regular_file(target) {
                Ok(())
            } else {
                Err(err)
            }
        }
    }
}

/// Writes `bytes` to `target` through a fsynced temporary file and a rename.
fn write_atomically(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = target
        .parent()
        .ok_or_else(|| io::Error::other("object path has no parent directory"))?;
    create_dirs_durably(dir)?;
    let (temp, mut file) = create_temp(dir)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    drop(file);
    publish_immutable_object(&temp, target)?;
    sync_dir(dir)
}

/// Creates `dir` and any missing parents, top down, syncing the parent of
/// each directory it creates so the new entry survives a power cut. A
/// directory another process created first is synced the same way, since its
/// entry may not be durable yet.
pub(super) fn create_dirs_durably(dir: &Path) -> io::Result<()> {
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|d| !d.as_os_str().is_empty() && !d.is_dir())
        .collect();
    for d in missing.into_iter().rev() {
        match fs::create_dir(d) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && d.is_dir() => {}
            Err(e) => return Err(e),
        }
        if let Some(parent) = d.parent() {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            sync_dir(parent)?;
        }
    }
    Ok(())
}

/// Makes a new directory entry durable. Windows offers no portable way to
/// fsync a directory, so there it does nothing.
pub(super) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    synced::record(dir);
    #[cfg(unix)]
    return File::open(dir)?.sync_all();
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Test hook: the directories this thread (and any scoped sync workers it
/// spawns) passed to [`sync_dir`].
#[cfg(test)]
mod synced {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    thread_local! {
        static SYNCED: RefCell<Arc<Mutex<Vec<PathBuf>>>> =
            RefCell::new(Arc::new(Mutex::new(Vec::new())));
    }

    pub(super) fn current() -> Arc<Mutex<Vec<PathBuf>>> {
        SYNCED.with(|s| Arc::clone(&s.borrow()))
    }

    pub(super) fn set_current(ctx: Arc<Mutex<Vec<PathBuf>>>) {
        SYNCED.with(|s| *s.borrow_mut() = ctx);
    }

    pub(super) fn record(dir: &Path) {
        SYNCED.with(|s| {
            s.borrow()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(dir.to_path_buf());
        });
    }

    /// Returns and clears the list.
    pub(super) fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| {
            let ctx = s.borrow();
            let mut guard = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *guard)
        })
    }
}

impl ObjectStore for FsStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.alg, encoded);
        let path = self.object_path(&id);
        if !path.try_exists()? && !self.pack_contains(&id)? {
            // Two writers racing on the same new object both rename identical
            // bytes into place, so the result is the same either way.
            write_atomically(&path, encoded)?;
        }
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match read_object(&self.object_path(id)) {
            Ok(bytes) => verified(id, bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match self.pack_cache.get(id)? {
                Some(bytes) => Ok(bytes),
                None => Err(KernelError::NotFound(id.clone())),
            },
            Err(e) => Err(e.into()),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.object_path(id).try_exists()? {
            return Ok(true);
        }
        self.pack_contains(id)
    }

    fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        match encoded {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.put(single)?]),
            _ => {}
        }
        let prepared = try_map_parallel(encoded, |bytes| {
            check_object_len(u64::try_from(bytes.len()).map_err(|_| object_too_large())?)?;
            check_object(bytes)?;
            let id = ObjectId::of_encoded(self.alg, bytes);
            let path = self.object_path(&id);
            Ok((id, path))
        })?;
        let pack_snapshot = self.pack_index_snapshot()?;
        let mut ids = Vec::with_capacity(prepared.len());
        for ((id, path), bytes) in prepared.into_iter().zip(encoded.iter()) {
            if !path.try_exists()? && !pack_snapshot.contains(&id)? {
                write_atomically(&path, bytes)?;
            }
            ids.push(id);
        }
        Ok(ids)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }
        for obj in &objects {
            if obj.id().alg() != self.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                ));
            }
            check_object_len(u64::try_from(obj.as_bytes().len()).map_err(|_| object_too_large())?)?;
        }
        let pack_snapshot = self.pack_index_snapshot()?;
        let mut ids = Vec::with_capacity(objects.len());
        for obj in objects {
            let (id, bytes) = obj.into_parts();
            let path = self.object_path(&id);
            if !path.try_exists()? && !pack_snapshot.contains(&id)? {
                write_atomically(&path, &bytes)?;
            }
            ids.push(id);
        }
        Ok(ids)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        match ids {
            [] => return Ok(Vec::new()),
            [single] => return Ok(vec![self.get(single)?]),
            _ => {}
        }
        try_map_parallel(ids, |id| self.get(id))
    }
}

#[cfg(test)]
mod tests;
