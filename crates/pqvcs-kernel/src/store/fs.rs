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
#[cfg(any(test, all(unix, not(target_os = "linux"))))]
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use super::{verified, ObjectStore};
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

/// Maximum number of concurrent sync workers used on non-Linux Unix platforms.
#[cfg(any(test, all(unix, not(target_os = "linux"))))]
const MAX_SYNC_WORKERS: usize = 8;

/// Minimum number of staged objects on Linux before [`FsStoreBatch::finish`]
/// switches from per-file [`File::sync_data`] + targeted `sync_dir` to
/// two-phase `syncfs(2)`.
///
/// Small batches (1 to 3 objects, such as `ord save` or single-file edits)
/// avoid stalling on unrelated dirty writes across the mount, while larger
/// batches retain two-phase `syncfs(2)` throughput and hold zero open
/// per-object file descriptors.
#[cfg(target_os = "linux")]
const LINUX_SYNCFS_THRESHOLD: usize = 4;

/// A staged temporary file waiting to be flushed and renamed into place.
struct StagedWrite {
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
/// On non-Linux Unix platforms, each staged object is flushed with
/// [`File::sync_data`] before rename and touched directories are synced with
/// bounded parallel workers. On Windows, staged objects are flushed with
/// [`File::sync_data`] before rename.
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

        if staged.len() < LINUX_SYNCFS_THRESHOLD {
            // Phase 1: make all staged file payloads durable before publishing
            // any content-addressed entry via rename.
            for item in &staged {
                let sync_res = match item.file.as_ref() {
                    Some(file) => sync_staged_file(file),
                    None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
                };
                if let Err(e) = sync_res {
                    cleanup_staged(staged);
                    return Err(e.into());
                }
            }

            // Phase 2: publish all staged files, then sync each unique touched
            // shard directory and any newly created parent directories
            // deepest-first.
            let mut iter = staged.into_iter();
            while let Some(item) = iter.next() {
                let StagedWrite {
                    temp,
                    target,
                    dir,
                    file,
                } = item;
                drop(file);
                if let Err(e) = fs::rename(&temp, &target) {
                    let _ = fs::remove_file(&temp);
                    cleanup_staged(iter);
                    return Err(e.into());
                }
                state.touched_dirs.insert(dir);
            }
            let dirs: Vec<PathBuf> = state.touched_dirs.drain().collect();
            let mut parents: Vec<PathBuf> = state.created_parents.drain().collect();
            drop(state);

            for dir in &dirs {
                sync_dir(dir)?;
            }
            parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
            for parent in &parents {
                sync_dir(parent)?;
            }
            return Ok(());
        }

        state.created_parents.clear();
        drop(state);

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
            if let Err(e) = fs::rename(&temp, &target) {
                let _ = fs::remove_file(&temp);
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

impl ObjectStore for FsStoreBatch<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        check_object_len(u64::try_from(encoded.len()).map_err(|_| object_too_large())?)?;
        check_object(encoded)?;
        let id = ObjectId::of_encoded(self.store.alg, encoded);
        let target = self.store.object_path(&id);

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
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
            let next_len = state.staged.len().saturating_add(1);
            let file = if next_len < LINUX_SYNCFS_THRESHOLD {
                Some(file)
            } else {
                drop(file);
                if next_len == LINUX_SYNCFS_THRESHOLD {
                    for item in &mut state.staged {
                        item.file = None;
                    }
                }
                None
            };
            state.staged_paths.insert(id.clone(), temp.clone());
            state.staged.push(StagedWrite {
                temp,
                target,
                dir,
                file,
            });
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
                flush_staged(&mut state)?;
            }
        }
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let staged_path = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .staged_paths
            .get(id)
            .cloned();
        if let Some(temp) = staged_path {
            #[cfg(test)]
            batch_get_hook::run();
            let bytes = match read_object(&temp) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return self.store.get(id),
                Err(e) => return Err(e.into()),
            };
            return verified(id, bytes);
        }
        self.store.get(id)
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

#[cfg(any(test, all(unix, not(target_os = "linux"))))]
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

    #[cfg(unix)]
    let sync_result = run_bounded_parallel(&staged, |item| item.file.sync_data());
    #[cfg(not(unix))]
    let sync_result = staged.iter().try_for_each(|item| item.file.sync_data());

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
        if let Err(e) = fs::rename(&temp, &target) {
            let _ = fs::remove_file(&temp);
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

/// Writes `bytes` to `target` through a fsynced temporary file and a rename.
fn write_atomically(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = target
        .parent()
        .ok_or_else(|| io::Error::other("object path has no parent directory"))?;
    create_dirs_durably(dir)?;
    let (temp, mut file) = create_temp(dir)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&temp, target)
        });
    if let Err(e) = written {
        // Best effort: the temporary file is useless now.
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::test_dir::TestDir;
    use std::cell::RefCell;

    static CWD_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn get_rejects_oversized_object() {
        let dir = TestDir::new("oversized-object");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"object");
        let path = store.object_path(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        File::create(&path)
            .unwrap()
            .set_len(MAX_OBJECT_LEN + 1)
            .unwrap();
        assert!(matches!(
            store.get(&id),
            Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }

    struct CountingReader<R> {
        inner: R,
        reads: usize,
    }

    impl<R> CountingReader<R> {
        fn new(inner: R) -> Self {
            Self { inner, reads: 0 }
        }
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            self.inner.read(buf)
        }
    }

    #[test]
    fn read_object_from_preallocates_for_typical_object() {
        let payload = vec![0x5Au8; 4_114];
        let mut reader = CountingReader::new(payload.as_slice());

        let bytes = read_object_from(&mut reader, payload.len() as u64).unwrap();

        assert_eq!(bytes, payload);
        assert!(
            reader.reads <= 2,
            "expected at most 2 read() calls, got {}",
            reader.reads
        );
    }

    #[test]
    fn read_object_from_handles_empty_object() {
        let mut reader = CountingReader::new([].as_slice());

        let bytes = read_object_from(&mut reader, 0).unwrap();

        assert!(bytes.is_empty());
        assert!(
            reader.reads <= 2,
            "expected at most 2 read() calls, got {}",
            reader.reads
        );
    }

    #[test]
    fn read_object_from_handles_toctou_shrink() {
        let payload = vec![0xA5u8; 128];
        let mut reader = CountingReader::new(payload.as_slice());

        let bytes = read_object_from(&mut reader, 4_114).unwrap();

        assert_eq!(bytes, payload);
        assert!(
            reader.reads <= 2,
            "expected at most 2 read() calls, got {}",
            reader.reads
        );
    }

    #[test]
    fn read_object_from_rejects_toctou_growth_past_max_object_len() {
        let mut reader = CountingReader::new(io::repeat(0xAB));

        let err = read_object_from(&mut reader, 64).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_object_from_rejects_oversized_hint_before_reading() {
        let mut reader = CountingReader::new(io::repeat(0xAB));

        let err = read_object_from(&mut reader, MAX_OBJECT_LEN + 1).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(reader.reads, 0);
    }

    #[cfg(unix)]
    #[test]
    fn get_refuses_object_symlinks_and_fifos() {
        use std::os::unix::fs::symlink;

        let dir = TestDir::new("not-regular-object");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let target = dir.path().join("object");
        fs::write(&target, b"object").unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"object");
        let path = store.object_path(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(store.get(&id), Err(KernelError::Io(_))));
        #[cfg(target_os = "linux")]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};

            fs::remove_file(&path).unwrap();
            mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                store.get(&id),
                Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::InvalidData
            ));
        }
    }

    struct CwdGuard(PathBuf);

    impl CwdGuard {
        fn enter(path: &Path) -> Self {
            let original = std::env::current_dir().unwrap();
            std::env::set_current_dir(path).unwrap();
            Self(original)
        }
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            std::env::set_current_dir(&self.0).unwrap();
        }
    }

    #[test]
    fn put_accepts_a_relative_store_root_when_its_top_directory_is_missing() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = TestDir::new("fs-relative-root");
        let _cwd = CwdGuard::enter(dir.path());
        let store = FsStore::new("store", HashAlgorithm::Sha384);
        let encoded = encoded_blob(b"relative-root");

        let id = store.put(&encoded).unwrap();

        assert_eq!(store.get(&id).unwrap(), encoded);
        assert!(Path::new("store").is_dir());
    }

    #[test]
    fn put_syncs_the_parent_of_every_directory_it_creates() {
        let dir = TestDir::new("fs-dir-sync");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let objects = dir.path().join("objects");
        let blob = crate::object::Blob { content: vec![1] };
        let encoded = crate::encoding::Canonical::encode(&blob).unwrap();
        synced::take();
        let id = store.put(&encoded).unwrap();
        let shard = store.object_path(&id).parent().unwrap().to_path_buf();
        let alg_dir = objects.join("sha384");
        // objects/ and objects/sha384/ and the shard were all new: each
        // one's parent is synced when it is created, top down, then the shard
        // after the rename.
        assert_eq!(
            synced::take(),
            vec![
                dir.path().to_path_buf(),
                objects.clone(),
                alg_dir.clone(),
                shard.clone()
            ]
        );

        // A second object in a new shard: only that shard is new.
        let other = (2u8..)
            .map(|n| {
                crate::encoding::Canonical::encode(&crate::object::Blob { content: vec![n] })
                    .unwrap()
            })
            .find(|e| {
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, e);
                store.object_path(&id).parent().unwrap() != shard
            })
            .unwrap();
        let id2 = store.put(&other).unwrap();
        let shard2 = store.object_path(&id2).parent().unwrap().to_path_buf();
        assert_eq!(synced::take(), vec![alg_dir.clone(), shard2.clone()]);

        // Into an existing shard: just the shard, after the rename.
        let same_shard = (1000u32..)
            .map(|n| {
                crate::encoding::Canonical::encode(&crate::object::Blob {
                    content: n.to_be_bytes().to_vec(),
                })
                .unwrap()
            })
            .find(|e| {
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, e);
                store.object_path(&id).parent().unwrap() == shard2
            })
            .unwrap();
        store.put(&same_shard).unwrap();
        assert_eq!(synced::take(), vec![shard2]);

        // An object already stored writes and syncs nothing.
        store.put(&encoded).unwrap();
        assert!(synced::take().is_empty());
    }

    #[test]
    fn create_temp_retries_a_taken_name_and_only_that() {
        let dir = TestDir::new("fs-create-temp");
        let tried = RefCell::new(Vec::new());
        let (path, file) = create_temp_with(dir.path(), |p| {
            tried.borrow_mut().push(p.to_path_buf());
            if tried.borrow().len() <= 3 {
                std::fs::write(p, b"theirs")?;
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            OpenOptions::new().write(true).create_new(true).open(p)
        })
        .unwrap();
        drop(file);
        let tried = tried.into_inner();
        assert_eq!(tried.len(), 4);
        assert_eq!(tried.last(), Some(&path));
        let unique: std::collections::HashSet<_> = tried.iter().collect();
        assert_eq!(unique.len(), 4, "{tried:?}");
        let prefix = format!("{TEMP_PREFIX}{}-", std::process::id());
        for p in &tried {
            let name = p.file_name().unwrap().to_str().unwrap();
            assert!(name.starts_with(&prefix), "{name}");
        }
        for p in &tried[..3] {
            assert_eq!(std::fs::read(p).unwrap(), b"theirs");
        }

        let calls = RefCell::new(0u32);
        let err = create_temp_with(dir.path(), |_| {
            *calls.borrow_mut() += 1;
            Err(io::ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.into_inner(), 1);
    }

    #[test]
    fn create_temp_stops_after_a_thousand_taken_names() {
        let dir = TestDir::new("fs-create-temp-cap");
        let tried = RefCell::new(Vec::new());
        let err = create_temp_with(dir.path(), |p| {
            tried.borrow_mut().push(p.to_path_buf());
            Err(io::ErrorKind::AlreadyExists.into())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let tried = tried.into_inner();
        assert_eq!(tried.len(), 1_000);
        let unique: std::collections::HashSet<_> = tried.iter().collect();
        assert_eq!(unique.len(), 1_000, "{tried:?}");

        let (path, file) = create_temp(dir.path()).unwrap();
        drop(file);
        assert!(path.exists());
    }

    fn encoded_blob(payload: &[u8]) -> Vec<u8> {
        use crate::encoding::Canonical;
        crate::object::Blob {
            content: payload.to_vec(),
        }
        .encode()
        .unwrap()
    }

    fn assert_no_temp_files(root: &Path) {
        let objects = root.join("objects");
        if !objects.exists() {
            return;
        }
        let mut stack = vec![objects];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    assert!(
                        !name.starts_with(TEMP_PREFIX),
                        "leftover temp file: {}",
                        path.display()
                    );
                }
            }
        }
    }

    #[test]
    fn batch_round_trip_across_chunks_and_no_temp_files_left() {
        let dir = TestDir::new("fs-batch-roundtrip");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();

        let count = BATCH_CHUNK_SIZE * 2 + 17;
        let mut expected = Vec::with_capacity(count);
        for i in 0..count {
            let bytes = encoded_blob(format!("object-{i}").as_bytes());
            let id = batch.put(&bytes).unwrap();
            assert!(batch.contains(&id).unwrap());
            assert_eq!(batch.get(&id).unwrap(), bytes);
            expected.push((id, bytes));
        }
        assert!(format!("{batch:?}").contains("FsStoreBatch"));

        batch.finish().unwrap();
        assert_no_temp_files(dir.path());

        for (id, bytes) in &expected {
            assert!(store.contains(id).unwrap());
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    }

    #[test]
    fn batch_get_reads_an_object_flushed_between_staged_lookup_and_read() {
        let dir = TestDir::new("fs-batch-get-flush");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let encoded = encoded_blob(b"flushed-before-read");
        let id = batch.put(&encoded).unwrap();

        let item = {
            let mut state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.staged.pop().unwrap()
        };
        let temp = item.temp.clone();
        let target = item.target.clone();
        batch_get_hook::set(move || {
            drop(item.file);
            fs::rename(&temp, &target).unwrap();
        });

        assert_eq!(batch.get(&id).unwrap(), encoded);
    }

    #[test]
    fn batch_deduplicates_and_never_overwrites_existing() {
        let dir = TestDir::new("fs-batch-dedup");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

        let existing = encoded_blob(b"already-there");
        let existing_id = store.put(&existing).unwrap();
        let existing_path = store.object_path(&existing_id);
        let mut corrupt = existing.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&existing_path, &corrupt).unwrap();

        let dup = encoded_blob(b"duplicate-in-batch");
        let batch = store.batch();
        assert_eq!(batch.put(&existing).unwrap(), existing_id);
        let id1 = batch.put(&dup).unwrap();
        let id2 = batch.put(&dup).unwrap();
        assert_eq!(id1, id2);

        // Force a chunk flush, then put the same object again across chunks.
        for i in 0..BATCH_CHUNK_SIZE {
            batch
                .put(&encoded_blob(format!("filler-{i}").as_bytes()))
                .unwrap();
        }
        assert_eq!(batch.put(&dup).unwrap(), id1);
        batch.finish().unwrap();

        assert_no_temp_files(dir.path());
        assert_eq!(store.get(&id1).unwrap(), dup);
        assert_eq!(fs::read(&existing_path).unwrap(), corrupt);
    }

    #[test]
    fn batch_drop_without_finish_removes_uncommitted_temp_files() {
        let dir = TestDir::new("fs-batch-drop");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let mut ids = Vec::new();
        {
            let batch = store.batch();
            for i in 0..5 {
                let bytes = encoded_blob(format!("uncommitted-{i}").as_bytes());
                let id = batch.put(&bytes).unwrap();
                assert!(batch.contains(&id).unwrap());
                assert!(!store.contains(&id).unwrap());
                ids.push(id);
            }
        }
        for id in &ids {
            assert!(!store.contains(id).unwrap());
        }
        assert_no_temp_files(dir.path());
    }

    #[test]
    fn batch_rejects_invalid_objects_and_works_with_store_file() {
        let dir = TestDir::new("fs-batch-store-file");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();

        assert!(matches!(
            batch.put(b"not an object"),
            Err(KernelError::Decode(_))
        ));

        let data: Vec<u8> = (0u8..=255).cycle().take(1_500_000).collect();
        let params = crate::chunk::ChunkerParams::default();
        let id = crate::chunk::store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
        batch.finish().unwrap();

        assert_no_temp_files(dir.path());
        assert_eq!(crate::chunk::read_file(&store, &id).unwrap(), data);
    }

    #[test]
    fn batch_empty_finish_is_ok() {
        let dir = TestDir::new("fs-batch-empty");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        store.batch().finish().unwrap();
        assert!(!dir.path().join("objects").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_finish_sync_failure_removes_every_staged_temp_file() {
        let dir = TestDir::new("fs-batch-sync-failure");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut ids = Vec::new();
        for i in 0..5 {
            ids.push(
                batch
                    .put(&encoded_blob(format!("sync-failure-{i}").as_bytes()))
                    .unwrap(),
            );
        }

        // Inject a failure on Phase 1 syncfs (call index 0), before any rename.
        syncfs_hook::fail_on_call(0);
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_no_temp_files(dir.path());
        for id in &ids {
            assert!(!store.contains(id).unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_finish_small_batches_use_targeted_sync_and_large_batches_use_syncfs() {
        let dir = TestDir::new("fs-batch-syncfs-threshold");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let objects = dir.path().join("objects");
        let alg_dir = objects.join("sha384");

        // Empty batch skips both syncfs and sync_dir calls.
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        store.batch().finish().unwrap();
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());

        // Small batches (1, 2, 3 objects) use per-file sync_data + targeted
        // sync_dir and zero syncfs calls.
        let mut first_small_bytes = None;
        for count in 1..LINUX_SYNCFS_THRESHOLD {
            synced::take();
            syncfs_hook::reset();
            sync_data_hook::reset();
            let batch = store.batch();
            let mut ids = Vec::with_capacity(count);
            let mut expected_shards = HashSet::new();
            let mut expected_parents = HashSet::new();
            for i in 0..count {
                let bytes = encoded_blob(format!("small-batch-{count}-{i}").as_bytes());
                let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
                let shard = store.object_path(&id).parent().unwrap().to_path_buf();
                if !shard.exists() {
                    record_missing_parents(&shard, &mut expected_parents).unwrap();
                }
                expected_shards.insert(shard);
                let put_id = batch.put(&bytes).unwrap();
                assert_eq!(put_id, id);
                if first_small_bytes.is_none() {
                    first_small_bytes = Some(bytes.clone());
                }
                ids.push((id, bytes));
            }
            {
                let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
                assert_eq!(state.staged.len(), count);
                assert!(
                    state.staged.iter().all(|item| item.file.is_some()),
                    "count={count} should retain open file handles below threshold"
                );
            }
            batch.finish().unwrap();

            assert_eq!(syncfs_hook::take_count(), 0, "count={count}");
            assert_eq!(sync_data_hook::take_count(), count, "count={count}");

            let synced_dirs = synced::take();
            assert_eq!(
                synced_dirs.len(),
                expected_shards.len() + expected_parents.len(),
                "count={count}: {synced_dirs:?}"
            );
            let actual_shards: HashSet<PathBuf> = synced_dirs[..expected_shards.len()]
                .iter()
                .cloned()
                .collect();
            assert_eq!(actual_shards, expected_shards, "count={count}");

            let mut expected_parents_ordered: Vec<PathBuf> = expected_parents.into_iter().collect();
            expected_parents_ordered.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
            if count == 1 {
                // First batch on an empty store creates objects/, objects/sha384/,
                // and the shard, so parents are synced deepest-first:
                // alg_dir -> objects -> root.
                assert_eq!(
                    expected_parents_ordered,
                    vec![alg_dir.clone(), objects.clone(), dir.path().to_path_buf()]
                );
            }
            assert_eq!(
                &synced_dirs[expected_shards.len()..],
                expected_parents_ordered.as_slice(),
                "count={count}"
            );
            assert_no_temp_files(dir.path());
            for (id, bytes) in &ids {
                assert_eq!(store.get(id).unwrap(), *bytes);
            }
        }

        // Two objects landing in the same existing shard sync that shard only once.
        let same_shard_first = encoded_blob(b"same-shard-seed");
        let seed_id = store.put(&same_shard_first).unwrap();
        let target_shard = store.object_path(&seed_id).parent().unwrap().to_path_buf();
        let mut same_shard_objs = Vec::new();
        for n in 0u32.. {
            let bytes = encoded_blob(format!("same-shard-pair-{n}").as_bytes());
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            if store.object_path(&id).parent().unwrap() == target_shard {
                same_shard_objs.push((id, bytes));
                if same_shard_objs.len() == 2 {
                    break;
                }
            }
        }
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let batch = store.batch();
        for (_, bytes) in &same_shard_objs {
            batch.put(bytes).unwrap();
        }
        batch.finish().unwrap();
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 2);
        assert_eq!(synced::take(), vec![target_shard]);
        assert_no_temp_files(dir.path());

        // Batches at or above LINUX_SYNCFS_THRESHOLD drop retained handles and
        // use exactly 2 syncfs barriers and zero sync_dir / sync_data calls.
        for count in [LINUX_SYNCFS_THRESHOLD, 5, BATCH_CHUNK_SIZE * 2 + 17] {
            synced::take();
            syncfs_hook::reset();
            sync_data_hook::reset();
            let batch = store.batch();
            let mut ids = Vec::with_capacity(count);
            for i in 0..count {
                let bytes = encoded_blob(format!("syncfs-count-{count}-{i}").as_bytes());
                ids.push((batch.put(&bytes).unwrap(), bytes));
            }
            {
                let state = batch.state.lock().unwrap_or_else(PoisonError::into_inner);
                assert_eq!(state.staged.len(), count);
                assert!(
                    state.staged.iter().all(|item| item.file.is_none()),
                    "count={count} should drop all retained file handles at/above threshold"
                );
            }
            batch.finish().unwrap();
            assert_eq!(syncfs_hook::take_count(), 2, "count={count}");
            assert_eq!(sync_data_hook::take_count(), 0, "count={count}");
            assert!(synced::take().is_empty(), "count={count}");
            assert_no_temp_files(dir.path());
            for (id, bytes) in &ids {
                assert_eq!(store.get(id).unwrap(), *bytes);
            }
        }

        // Batch containing only already-existing objects skips syncfs, sync_data, and sync_dir.
        synced::take();
        syncfs_hook::reset();
        sync_data_hook::reset();
        let batch = store.batch();
        batch.put(first_small_bytes.as_ref().unwrap()).unwrap();
        batch.finish().unwrap();
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 0);
        assert!(synced::take().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_finish_small_sync_data_failure_removes_every_staged_temp_file() {
        let dir = TestDir::new("fs-batch-small-sync-data-failure");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut ids = Vec::new();
        for i in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
            ids.push(
                batch
                    .put(&encoded_blob(format!("small-sync-failure-{i}").as_bytes()))
                    .unwrap(),
            );
        }

        synced::take();
        syncfs_hook::reset();
        // Inject failure on the second staged file's sync_data call (index 1).
        sync_data_hook::fail_on_call(1);
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_eq!(syncfs_hook::take_count(), 0);
        assert_eq!(sync_data_hook::take_count(), 2);
        assert!(synced::take().is_empty());
        assert_no_temp_files(dir.path());
        for id in &ids {
            assert!(!store.contains(id).unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_finish_small_rename_failure_cleans_every_unrenamed_temp_file() {
        for failing in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
            let dir = TestDir::new(&format!("fs-batch-small-rename-failure-{failing}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch();
            let mut objects = Vec::new();
            for i in 0..(LINUX_SYNCFS_THRESHOLD - 1) {
                let encoded = encoded_blob(format!("small-rename-failure-{i}").as_bytes());
                let id = batch.put(&encoded).unwrap();
                objects.push((id, encoded));
            }

            fs::create_dir(store.object_path(&objects[failing].0)).unwrap();
            synced::take();
            syncfs_hook::reset();
            sync_data_hook::reset();
            let err = batch.finish().unwrap_err();
            assert!(matches!(err, KernelError::Io(_)), "{err:?}");
            assert_eq!(syncfs_hook::take_count(), 0);
            assert_eq!(sync_data_hook::take_count(), objects.len());
            assert!(synced::take().is_empty());
            assert_no_temp_files(dir.path());

            for (i, (id, encoded)) in objects.iter().enumerate() {
                let path = store.object_path(id);
                if i < failing {
                    assert_eq!(fs::read(&path).unwrap(), *encoded);
                } else if i == failing {
                    assert!(path.is_dir(), "{} is not the blocking dir", path.display());
                } else {
                    assert!(
                        !path.exists(),
                        "{} was renamed after the failure",
                        path.display()
                    );
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_finish_large_rename_failure_cleans_every_unrenamed_temp_file() {
        let dir = TestDir::new("fs-batch-large-rename-failure");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut first = None;
        for i in 0..BATCH_CHUNK_SIZE + 5 {
            let encoded = encoded_blob(format!("large-rename-failure-{i}").as_bytes());
            let id = batch.put(&encoded).unwrap();
            first.get_or_insert(id);
        }
        fs::create_dir(store.object_path(first.as_ref().unwrap())).unwrap();

        syncfs_hook::reset();
        let err = batch.finish().unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        // Phase 1 syncfs ran, rename failed on the first item, Phase 2 skipped.
        assert_eq!(syncfs_hook::take_count(), 1);
        assert_no_temp_files(dir.path());
    }

    #[test]
    fn run_bounded_parallel_processes_all_items_and_propagates_errors() {
        run_bounded_parallel::<usize>(&[], |_| Ok(())).unwrap();
        let single = AtomicUsize::new(0);
        run_bounded_parallel(&[1usize], |v| {
            single.fetch_add(*v, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        assert_eq!(single.load(Ordering::Relaxed), 1);

        let items: Vec<usize> = (1..=32).collect();
        let sum = AtomicUsize::new(0);
        run_bounded_parallel(&items, |v| {
            sum.fetch_add(*v, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        assert_eq!(sum.load(Ordering::Relaxed), 32 * 33 / 2);

        let err = run_bounded_parallel(&items, |v| {
            if *v == 17 {
                return Err(io::Error::other("boom"));
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn batch_finish_rename_failure_cleans_the_current_and_remaining_temp_files() {
        for failing in [0, 2, 4] {
            let dir = TestDir::new(&format!("fs-batch-rename-failure-{failing}"));
            let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
            let batch = store.batch();
            let mut objects = Vec::new();
            for i in 0..5 {
                let encoded = encoded_blob(format!("rename-failure-{i}").as_bytes());
                let id = batch.put(&encoded).unwrap();
                objects.push((id, encoded));
            }

            fs::create_dir(store.object_path(&objects[failing].0)).unwrap();
            let err = batch.finish().unwrap_err();
            assert!(matches!(err, KernelError::Io(_)), "{err:?}");
            assert_no_temp_files(dir.path());

            for (i, (id, encoded)) in objects.iter().enumerate() {
                let path = store.object_path(id);
                if i < failing {
                    assert_eq!(fs::read(&path).unwrap(), *encoded);
                } else if i == failing {
                    assert!(
                        path.is_dir(),
                        "{} is not the blocking directory",
                        path.display()
                    );
                } else {
                    assert!(
                        !path.exists(),
                        "{} was renamed after the failure",
                        path.display()
                    );
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn batch_put_chunk_flush_rename_failure_cleans_every_temp_file() {
        let dir = TestDir::new("fs-batch-put-flush-rename-failure");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let batch = store.batch();
        let mut first = None;
        for i in 0..BATCH_CHUNK_SIZE - 1 {
            let encoded = encoded_blob(format!("chunk-failure-{i}").as_bytes());
            let id = batch.put(&encoded).unwrap();
            first.get_or_insert(id);
        }
        fs::create_dir(store.object_path(first.as_ref().unwrap())).unwrap();

        let err = batch.put(&encoded_blob(b"chunk-failure-last")).unwrap_err();
        assert!(matches!(err, KernelError::Io(_)), "{err:?}");
        assert_no_temp_files(dir.path());
    }

    #[test]
    fn write_atomically_rename_failure_removes_the_temp_file() {
        let dir = TestDir::new("fs-write-atomically-rename-failure");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let encoded = encoded_blob(b"write-atomically-rename-failure");
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
        let target = store.object_path(&id);
        fs::create_dir_all(&target).unwrap();

        write_atomically(&target, &encoded).unwrap_err();
        assert!(target.is_dir());
        assert_no_temp_files(dir.path());
    }

    #[test]
    fn record_missing_parents_walks_up_to_first_existing_ancestor() {
        let dir = TestDir::new("fs-batch-parents");
        let root = dir.path();
        let objects = root.join("objects");
        let alg = objects.join("sha384");
        let shard = alg.join("ab");

        // Empty root: shard, alg, and objects will all be created, so parents
        // needing sync are alg, objects, and root.
        let mut parents = HashSet::new();
        record_missing_parents(&shard, &mut parents).unwrap();
        assert_eq!(
            parents,
            HashSet::from([alg.clone(), objects.clone(), root.to_path_buf()])
        );

        // Once objects/ exists (as after `ord init`), only alg and objects need sync.
        fs::create_dir_all(&objects).unwrap();
        parents.clear();
        record_missing_parents(&shard, &mut parents).unwrap();
        assert_eq!(parents, HashSet::from([alg.clone(), objects.clone()]));

        // Once objects/<alg>/ exists, only alg needs sync for a new shard.
        fs::create_dir_all(&alg).unwrap();
        parents.clear();
        record_missing_parents(&shard, &mut parents).unwrap();
        assert_eq!(parents, HashSet::from([alg]));
    }
}
