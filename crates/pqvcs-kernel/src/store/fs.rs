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
#[cfg(any(test, not(target_os = "linux")))]
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use super::{try_map_parallel, verified, ObjectStore};
use crate::atomic_rename;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::check_object;
use crate::regular_file;

// Store chunks are at most 16 MiB; metadata can describe much larger trees.
const MAX_OBJECT_LEN: u64 = 256 << 20;

fn object_too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB")
}

fn check_object_len(len: u64) -> io::Result<()> {
    if len > MAX_OBJECT_LEN {
        return Err(object_too_large());
    }
    Ok(())
}

// Extra spare capacity so `read_to_end` can probe for EOF without a trailing reallocation.
const READ_EOF_HEADROOM: u64 = 32;

fn read_object(path: &Path) -> io::Result<Vec<u8>> {
    let file = regular_file::open(path, false)?;
    let len = file.metadata()?.len();
    read_object_from(file, len)
}

fn read_object_from(reader: impl Read, hinted_len: u64) -> io::Result<Vec<u8>> {
    check_object_len(hinted_len)?;
    let capacity = usize::try_from(hinted_len.saturating_add(READ_EOF_HEADROOM)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "object length exceeds addressable memory",
        )
    })?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    reader
        .take(MAX_OBJECT_LEN.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_OBJECT_LEN) {
        return Err(object_too_large());
    }
    Ok(bytes)
}

/// Temporary file names start with this; object file names are pure hex, so they never collide.
const TEMP_PREFIX: &str = ".tmp-";

/// Distinguishes temporary files made by one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// An object store in a directory tree. IDs are computed with the store's hash algorithm.
#[derive(Debug, Clone)]
pub struct FsStore {
    root: PathBuf,
    alg: HashAlgorithm,
}

impl FsStore {
    /// A store rooted at `root`, naming new objects with `alg`.
    ///
    /// Directories are created as objects are written.
    pub fn new(root: impl Into<PathBuf>, alg: HashAlgorithm) -> Self {
        Self {
            root: root.into(),
            alg,
        }
    }

    /// The hash algorithm used for new Object_IDs.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The file that holds object `id`.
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

/// Maximum number of concurrent sync workers used on non-Linux platforms.
#[cfg(any(test, not(target_os = "linux")))]
const MAX_SYNC_WORKERS: usize = 8;

/// A staged temporary file waiting to be flushed and renamed into place.
struct StagedWrite {
    temp: PathBuf,
    target: PathBuf,
    dir: PathBuf,
    #[cfg(not(target_os = "linux"))]
    file: File,
}

#[derive(Default)]
struct BatchState {
    staged: Vec<StagedWrite>,
    staged_paths: HashMap<ObjectId, PathBuf>,
    known_dirs: HashSet<PathBuf>,
    touched_dirs: HashSet<PathBuf>,
    #[cfg(not(target_os = "linux"))]
    created_parents: HashSet<PathBuf>,
}

/// A batched writer for [`FsStore`] that defers durability barriers until
/// [`finish`](Self::finish) before the commit point.
///
/// On Linux, staged files are written and closed immediately, and
/// [`finish`](Self::finish) executes a two-phase `syncfs` protocol on the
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
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.staged.is_empty() {
            return Ok(());
        }
        let staged = std::mem::take(&mut state.staged);
        state.staged_paths.clear();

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
            let StagedWrite { temp, target, dir } = item;
            if let Err(e) = publish_immutable_object(&temp, &target) {
                cleanup_staged(iter);
                return Err(e.into());
            }
            state.touched_dirs.insert(dir);
        }
        drop(state);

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
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        flush_staged(&mut state)?;
        let dirs: Vec<PathBuf> = state.touched_dirs.drain().collect();
        let mut parents: Vec<PathBuf> = state.created_parents.drain().collect();
        drop(state);

        sync_dirs(&dirs)?;
        // Sync lazily created directory parents deepest-first so each new
        // subdirectory entry is durable in its parent after its own entries.
        parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
        sync_dirs(&parents)?;
        Ok(())
    }
}

impl Drop for FsStoreBatch<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.staged_paths.clear();
        for item in state.staged.drain(..) {
            #[cfg(not(target_os = "linux"))]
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

impl FsStoreBatch<'_> {
    fn stage_prepared(
        &self,
        state: &mut BatchState,
        id: ObjectId,
        target: PathBuf,
        encoded: &[u8],
    ) -> Result<ObjectId, KernelError> {
        if state.staged_paths.contains_key(&id) {
            return Ok(id);
        }

        let dir = target
            .parent()
            .ok_or_else(|| io::Error::other("object path has no parent directory"))?
            .to_path_buf();
        let dir_existed = if state.known_dirs.contains(&dir) {
            true
        } else {
            let existed = dir.try_exists()?;
            if !existed {
                #[cfg(not(target_os = "linux"))]
                record_missing_parents(&dir, &mut state.created_parents)?;
                fs::create_dir_all(&dir)?;
            }
            state.known_dirs.insert(dir.clone());
            existed
        };
        if dir_existed && target.try_exists()? {
            return Ok(id);
        }

        let (temp, mut file) = create_temp(&dir)?;
        if let Err(e) = file.write_all(encoded) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(e.into());
        }

        #[cfg(target_os = "linux")]
        {
            drop(file);
            state.staged_paths.insert(id.clone(), temp.clone());
            state.staged.push(StagedWrite { temp, target, dir });
        }
        #[cfg(not(target_os = "linux"))]
        {
            state.staged_paths.insert(id.clone(), temp.clone());
            state.staged.push(StagedWrite {
                temp,
                target,
                dir,
                file,
            });
            if state.staged.len() >= BATCH_CHUNK_SIZE {
                flush_staged(state)?;
            }
        }
        Ok(id)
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

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.stage_prepared(&mut state, id, target, encoded)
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

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut ids = Vec::with_capacity(prepared.len());
        for ((id, target), bytes) in prepared.into_iter().zip(encoded.iter()) {
            ids.push(self.stage_prepared(&mut state, id, target, bytes)?);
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
        let _ = fs::remove_file(&item.temp);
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
#[cfg(any(test, not(target_os = "linux")))]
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

#[cfg(any(test, not(target_os = "linux")))]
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
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| -> io::Result<()> {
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

#[cfg(not(target_os = "linux"))]
fn flush_staged(state: &mut BatchState) -> io::Result<()> {
    if state.staged.is_empty() {
        return Ok(());
    }
    let staged = std::mem::take(&mut state.staged);
    state.staged_paths.clear();

    let sync_result = run_bounded_parallel(&staged, |item| item.file.sync_data());

    if let Err(e) = sync_result {
        for item in staged {
            drop(item.file);
            let _ = fs::remove_file(&item.temp);
        }
        return Err(e);
    }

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
            for rest in iter {
                drop(rest.file);
                let _ = fs::remove_file(&rest.temp);
            }
            return Err(e);
        }
        state.touched_dirs.insert(dir);
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn sync_dirs(dirs: &[PathBuf]) -> io::Result<()> {
    run_bounded_parallel(dirs, |dir| sync_dir(dir))
}

#[cfg(not(unix))]
fn sync_dirs(_dirs: &[PathBuf]) -> io::Result<()> {
    Ok(())
}

/// Creates a new, uniquely named temporary file in `dir`.
fn create_temp(dir: &Path) -> io::Result<(PathBuf, File)> {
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
fn create_dirs_durably(dir: &Path) -> io::Result<()> {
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
fn sync_dir(dir: &Path) -> io::Result<()> {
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

/// Test hook: the directories this thread passed to [`sync_dir`].
#[cfg(test)]
mod synced {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(dir: &Path) {
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
    }

    /// Returns and clears the list.
    pub(super) fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }
}

impl ObjectStore for FsStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.alg, encoded);
        let path = self.object_path(&id);
        if !path.try_exists()? {
            // Two writers racing on the same new object both rename identical
            // bytes into place, so the result is the same either way.
            write_atomically(&path, encoded)?;
        }
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match read_object(&self.object_path(id)) {
            Ok(bytes) => verified(id, bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(KernelError::NotFound(id.clone())),
            Err(e) => Err(e.into()),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.object_path(id).try_exists()?)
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
        let mut ids = Vec::with_capacity(prepared.len());
        for ((id, path), bytes) in prepared.into_iter().zip(encoded.iter()) {
            if !path.try_exists()? {
                write_atomically(&path, bytes)?;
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
