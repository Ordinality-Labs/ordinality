//! Batched and immediate loose Git object writer with crash-safe durability.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};

use pqvcs_cli_core::repo::flush_dir;
#[cfg(unix)]
use pqvcs_cli_core::repo::flush_dir_raw;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

use super::zlib::{
    read_loose_zlib, read_stored_zlib, write_stored_zlib_with_buf,
    MAX_LOOSE_INFLATE_COMPRESSED_BYTES, MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES,
};

/// Maximum number of temporary files held open per staging chunk on non-Linux
/// platforms.
#[cfg(not(target_os = "linux"))]
const BATCH_CHUNK_SIZE: usize = 64;

/// Maximum number of concurrent sync workers used for parallel targeted file
/// and directory flushes.
const MAX_SYNC_WORKERS: usize = 8;

/// Minimum number of staged objects on Linux before [`LooseWriter::flush`]
/// switches from per-file [`File::sync_data`] + targeted [`flush_dir`] to
/// a single post-publish `syncfs(2)` barrier on `.git/objects`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_THRESHOLD: usize = 2;

#[derive(Debug)]
struct StagedObject {
    temp: PathBuf,
    target: PathBuf,
    dir: PathBuf,
    replace_existing: bool,
    #[cfg(target_os = "linux")]
    file: Option<File>,
    #[cfg(not(target_os = "linux"))]
    file: File,
}

#[derive(Debug)]
struct StagedMeta {
    ty: GitObjectType,
    temp: PathBuf,
}

#[derive(Debug, Default)]
struct WriterState {
    staged: Vec<StagedObject>,
    staged_objects: HashMap<GitId, StagedMeta>,
    known_dirs: HashSet<PathBuf>,
    /// Object shard directories whose entries this writer has published or
    /// relied on. Flushed in one batch by [`LooseWriter::flush`].
    touched_dirs: BTreeSet<PathBuf>,
    /// Parent directories that received new subdirectory entries when a shard
    /// directory was lazily created; flushed deepest-first.
    created_parents: BTreeSet<PathBuf>,
    /// Target paths published by [`LooseWriter::publish_without_sync`] awaiting
    /// confirmation of the caller's `syncfs(2)` barrier on Linux.
    #[cfg(target_os = "linux")]
    published_for_fallback: Vec<PathBuf>,
    /// Reusable scratch buffer for small stored-zlib objects.
    zlib_buf: Vec<u8>,
}

/// A writer of loose Git objects for one object format.
///
/// Objects written with [`write`](Self::write) are staged in temporary
/// `tmp_obj_*` files and durably published in two phases by
/// [`flush`](Self::flush). Uncommitted temporary files are removed on
/// [`Drop`].
#[derive(Debug)]
pub struct LooseWriter {
    objects_dir: PathBuf,
    format: ObjectFormat,
    state: RefCell<WriterState>,
}

impl LooseWriter {
    /// Creates a writer for the Git object directory (usually `.git/objects`).
    pub fn new(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            state: RefCell::new(WriterState::default()),
        }
    }

    /// Returns the object type if `id` is currently staged in this writer and
    /// not yet published to its final loose path.
    #[doc(hidden)]
    pub fn contains_staged(&self, id: &GitId) -> Option<GitObjectType> {
        self.state
            .borrow()
            .staged_objects
            .get(id)
            .map(|meta| meta.ty)
    }

    #[cfg(all(debug_assertions, target_os = "linux"))]
    #[doc(hidden)]
    pub fn all_staged_handles_released(&self) -> bool {
        self.state
            .borrow()
            .staged
            .iter()
            .all(|item| item.file.is_none())
    }

    /// Reads a staged object's type and uncompressed body from its temporary
    /// file before [`flush`](Self::flush), returning `Ok(None)` if `id` is not
    /// currently staged.
    #[doc(hidden)]
    pub fn read_staged(&self, id: &GitId) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let temp = {
            let state = self.state.borrow();
            state.staged_objects.get(id).map(|meta| meta.temp.clone())
        };
        let Some(temp) = temp else {
            return Ok(None);
        };
        match read_stored_zlib(&temp) {
            Ok(decoded) => Ok(Some(decoded)),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(CliError::io(&temp, source)),
        }
    }

    /// Writes an object and returns its ID without replacing a valid existing
    /// object (zero-length or corrupt colliding files are atomically replaced).
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        let mut state = self.state.borrow_mut();
        if state.staged_objects.contains_key(&id) {
            return Ok(id);
        }

        let hex = hex::encode(id.bytes());
        let (shard, name) = hex
            .split_at_checked(2)
            .ok_or(CliError::GitData("object ID"))?;
        let dir = self.objects_dir.join(shard);
        let target = dir.join(name);

        let dir_existed = if state.known_dirs.contains(&dir) {
            true
        } else {
            let existed = dir
                .try_exists()
                .map_err(|source| CliError::io(&dir, source))?;
            if !existed {
                record_missing_parents(&dir, &mut state.created_parents)
                    .map_err(|source| CliError::io(&dir, source))?;
                fs::create_dir_all(&dir).map_err(|source| CliError::io(&dir, source))?;
            }
            state.known_dirs.insert(dir.clone());
            existed
        };

        let mut replace_existing = false;
        if dir_existed
            && target
                .try_exists()
                .map_err(|source| CliError::io(&target, source))?
        {
            if existing_loose_object_is_valid(&target, self.format, &id, body.len())
                .map_err(|source| CliError::io(&target, source))?
            {
                // The bytes were made durable by whoever published this object;
                // what this writer must still confirm before depending on it is
                // the directory entry. That barrier is deferred to `flush`.
                state.touched_dirs.insert(dir);
                return Ok(id);
            }
            replace_existing = true;
        }

        let (temp, mut file) = create_temp(&dir)?;
        let header = format!("{} {}\0", ty.as_str(), body.len());
        if let Err(source) =
            write_stored_zlib_with_buf(&mut file, header.as_bytes(), body, &mut state.zlib_buf)
        {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(&temp, source));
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
            state.staged_objects.insert(
                id.clone(),
                StagedMeta {
                    ty,
                    temp: temp.clone(),
                },
            );
            state.staged.push(StagedObject {
                temp,
                target,
                dir,
                replace_existing,
                file,
            });
        }
        #[cfg(not(target_os = "linux"))]
        {
            state.staged_objects.insert(
                id.clone(),
                StagedMeta {
                    ty,
                    temp: temp.clone(),
                },
            );
            state.staged.push(StagedObject {
                temp,
                target,
                dir,
                replace_existing,
                file,
            });
            if state.staged.len() >= BATCH_CHUNK_SIZE {
                flush_staged_chunk(&mut state)?;
            }
        }
        Ok(id)
    }

    /// Returns whether this writer has any staged objects or pending directory
    /// flushes awaiting publication.
    #[cfg(target_os = "linux")]
    pub(crate) fn has_pending_work(&self) -> bool {
        let state = self.state.borrow();
        !state.staged.is_empty()
            || !state.touched_dirs.is_empty()
            || !state.created_parents.is_empty()
    }

    /// Publishes staged loose objects without issuing its own `syncfs(2)`
    /// barriers. The caller MUST issue `syncfs(2)` on the same filesystem mount
    /// afterward and then call either [`mark_published_durable`](Self::mark_published_durable)
    /// (if `syncfs` succeeded) or [`sync_published_fallback`](Self::sync_published_fallback)
    /// (if `syncfs` returned `ENOSYS`/`EPERM`).
    #[cfg(target_os = "linux")]
    pub(crate) fn publish_without_sync(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();
        let staged = std::mem::take(&mut state.staged);
        state.staged_objects.clear();
        let published: Vec<PathBuf> = staged.iter().map(|item| item.target.clone()).collect();
        publish_staged_objects(staged, &mut state.touched_dirs)?;
        state.published_for_fallback.extend(published);
        Ok(())
    }

    /// Clears pending fallback tracking after the caller's `syncfs(2)` barrier
    /// succeeded.
    #[cfg(target_os = "linux")]
    pub(crate) fn mark_published_durable(&self) {
        let mut state = self.state.borrow_mut();
        state.published_for_fallback.clear();
        state.touched_dirs.clear();
        state.created_parents.clear();
    }

    /// Targeted fallback sync for objects already published via
    /// [`publish_without_sync`](Self::publish_without_sync) when the caller's
    /// `syncfs(2)` returned `ENOSYS` or `EPERM`.
    #[cfg(target_os = "linux")]
    pub(crate) fn sync_published_fallback(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();
        sync_published_files_linux(&state.published_for_fallback)?;
        state.published_for_fallback.clear();
        flush_pending_dirs_linux(&mut state)
    }

    /// Flushes any staged objects and makes all directory entries durable.
    ///
    /// At or above [`LINUX_SYNCFS_THRESHOLD`], staged objects are published
    /// first and flushed with a single post-publish `syncfs(2)` barrier,
    /// falling back to parallel targeted `sync_data` + `flush_dir_raw` on
    /// `ENOSYS`/`EPERM`. On directory-flush error in targeted mode, any
    /// remaining pending directories are retained so a retry still performs
    /// the complete barrier.
    #[cfg(target_os = "linux")]
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();
        let staged = std::mem::take(&mut state.staged);
        state.staged_objects.clear();

        if staged.len() >= LINUX_SYNCFS_THRESHOLD {
            let objects_dir = match File::open(&self.objects_dir) {
                Ok(dir) => dir,
                Err(source) => {
                    cleanup_staged(staged);
                    return Err(CliError::io(&self.objects_dir, source));
                }
            };

            let published: Vec<PathBuf> = staged.iter().map(|item| item.target.clone()).collect();
            publish_staged_objects(staged, &mut state.touched_dirs)?;

            return match syncfs_dir(&objects_dir) {
                Ok(()) => {
                    state.touched_dirs.clear();
                    state.created_parents.clear();
                    Ok(())
                }
                Err(source) if is_syncfs_unsupported(&source) => {
                    sync_published_files_linux(&published)?;
                    flush_pending_dirs_linux(&mut state)
                }
                Err(source) => Err(CliError::io(&self.objects_dir, source)),
            };
        }

        sync_and_publish_staged_linux(staged, &mut state.touched_dirs)?;
        flush_pending_dirs_linux(&mut state)
    }

    /// Flushes any staged objects in two durability phases and makes all
    /// directory entries durable.
    #[cfg(not(target_os = "linux"))]
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();
        flush_staged_chunk(&mut state)?;
        flush_pending_dirs_non_linux(&mut state)
    }
}

impl Drop for LooseWriter {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        state.staged_objects.clear();
        for item in state.staged.drain(..) {
            drop(item.file);
            let _ = fs::remove_file(&item.temp);
        }
    }
}

/// Returns `Ok(true)` if `path` exists as a regular loose object file whose
/// bytes verify against `expected_id` (or exceed the in-process inflate size
/// limit and are preserved without treating size limits as corruption).
/// Returns `Ok(false)` if the file vanished, is empty, or fails decoding/hash
/// verification so the caller can atomically replace it.
fn existing_loose_object_is_valid(
    path: &Path,
    format: ObjectFormat,
    expected_id: &GitId,
    expected_body_len: usize,
) -> io::Result<bool> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(source),
    };
    if !meta.is_file() || meta.len() == 0 {
        return Ok(false);
    }
    if meta.len() > MAX_LOOSE_INFLATE_COMPRESSED_BYTES
        || expected_body_len > MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES
    {
        return Ok(true);
    }
    match read_loose_zlib(path) {
        Ok((ty, body)) => Ok(git_object_id(format, ty, &body) == *expected_id),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source)
            if matches!(
                source.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(false)
        }
        Err(source) => Err(source),
    }
}

fn publish_loose_object(
    temp: &Path,
    target: &Path,
    replace_existing: bool,
) -> Result<(), CliError> {
    if replace_existing {
        return rename_with_retry(temp, target).map_err(|source| CliError::io(target, source));
    }
    match fs::hard_link(temp, target) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(source) => Err(CliError::io(target, source)),
    }
}

fn cleanup_staged(staged: impl IntoIterator<Item = StagedObject>) {
    for item in staged {
        drop(item.file);
        let _ = fs::remove_file(&item.temp);
    }
}

/// Records every parent directory that will receive a new subdirectory entry
/// when `dir` is created via [`fs::create_dir_all`], walking up to the first
/// already-existing ancestor.
fn record_missing_parents(dir: &Path, parents: &mut BTreeSet<PathBuf>) -> io::Result<()> {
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

#[cfg(target_os = "linux")]
fn sync_published_files_linux(published: &[PathBuf]) -> Result<(), CliError> {
    run_bounded_parallel(published, |target| {
        let file = File::open(target).map_err(|source| CliError::io(target, source))?;
        sync_staged_file(&file).map_err(|source| CliError::io(target, source))
    })
}

#[cfg(target_os = "linux")]
fn sync_and_publish_staged_linux(
    staged: Vec<StagedObject>,
    touched_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    let sync_res = run_bounded_parallel(&staged, |item| {
        let res = match item.file.as_ref() {
            Some(file) => sync_staged_file(file),
            None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
        };
        res.map_err(|source| CliError::io(&item.temp, source))
    });
    if let Err(err) = sync_res {
        cleanup_staged(staged);
        return Err(err);
    }
    publish_staged_objects(staged, touched_dirs)
}

fn publish_staged_objects(
    staged: Vec<StagedObject>,
    touched_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedObject {
            temp,
            target,
            dir,
            replace_existing,
            file,
        } = item;
        drop(file);
        let published = publish_loose_object(&temp, &target, replace_existing);
        if !replace_existing || published.is_err() {
            let _ = fs::remove_file(&temp);
        }
        if let Err(err) = published {
            cleanup_staged(iter);
            return Err(err);
        }
        touched_dirs.insert(dir);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn flush_pending_dirs_linux(state: &mut WriterState) -> Result<(), CliError> {
    let dirs: Vec<PathBuf> = state.touched_dirs.iter().cloned().collect();
    #[cfg(debug_assertions)]
    for dir in &dirs {
        pqvcs_cli_core::repo::dir_flush_log::record(dir);
    }
    run_bounded_parallel(&dirs, |dir| flush_dir_raw(dir))?;
    for dir in &dirs {
        state.touched_dirs.remove(dir);
        state.created_parents.remove(dir);
    }
    let mut parents: Vec<PathBuf> = state.created_parents.iter().cloned().collect();
    parents.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for parent in &parents {
        flush_dir(parent)?;
        state.created_parents.remove(parent);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn flush_staged_chunk(state: &mut WriterState) -> Result<(), CliError> {
    if state.staged.is_empty() {
        return Ok(());
    }
    let staged = std::mem::take(&mut state.staged);
    state.staged_objects.clear();

    let sync_result = run_bounded_parallel(&staged, |item| {
        sync_staged_file(&item.file).map_err(|source| CliError::io(&item.temp, source))
    });
    if let Err(err) = sync_result {
        cleanup_staged(staged);
        return Err(err);
    }

    publish_staged_objects(staged, &mut state.touched_dirs)
}

#[cfg(not(target_os = "linux"))]
fn flush_pending_dirs_non_linux(state: &mut WriterState) -> Result<(), CliError> {
    let dirs: Vec<PathBuf> = state.touched_dirs.iter().cloned().collect();
    let mut parents: Vec<PathBuf> = state
        .created_parents
        .iter()
        .filter(|p| !state.touched_dirs.contains(*p))
        .cloned()
        .collect();
    parents.sort_by_key(|p| std::cmp::Reverse(p.components().count()));

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        #[cfg(debug_assertions)]
        for dir in &dirs {
            pqvcs_cli_core::repo::dir_flush_log::record(dir);
        }
        run_bounded_parallel(&dirs, |dir| flush_dir_raw(dir))?;
        state.touched_dirs.clear();
        for parent in &parents {
            flush_dir(parent)?;
            state.created_parents.remove(parent);
        }
        state.created_parents.clear();
    }
    #[cfg(not(unix))]
    {
        for dir in &dirs {
            flush_dir(dir)?;
        }
        state.touched_dirs.clear();
        for parent in &parents {
            flush_dir(parent)?;
        }
        state.created_parents.clear();
    }
    Ok(())
}

#[doc(hidden)]
pub fn run_bounded_parallel<T: Sync, E: Send>(
    items: &[T],
    f: impl Fn(&T) -> Result<(), E> + Sync,
) -> Result<(), E> {
    if items.len() <= 1 {
        for item in items {
            f(item)?;
        }
        return Ok(());
    }
    let worker_count = items.len().min(MAX_SYNC_WORKERS);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    #[cfg(debug_assertions)]
    let sync_data_ctx = sync_data_hook::current();
    let (next, failed, f) = (&next, &failed, &f);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            #[cfg(debug_assertions)]
            let sync_data_ctx = sync_data_ctx.clone();
            handles.push(scope.spawn(move || -> Result<(), E> {
                #[cfg(debug_assertions)]
                sync_data_hook::set_current(sync_data_ctx);
                while !failed.load(Ordering::Relaxed) {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    if let Err(err) = f(item) {
                        failed.store(true, Ordering::Relaxed);
                        return Err(err);
                    }
                }
                Ok(())
            }));
        }
        let mut first_err: Option<E> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(payload) => {
                    std::panic::resume_unwind(payload);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    })
}

fn sync_staged_file(file: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    sync_data_hook::before_call()?;
    file.sync_data()
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(target_os = "linux")]
fn is_syncfs_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
    )
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_temp_file(dir, |suffix| format!("tmp_obj_{suffix}"))
        .map_err(|(path, source)| CliError::io(path, source))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod sync_data_hook {
    use std::cell::RefCell;
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<Arc<Mutex<State>>> =
            RefCell::new(Arc::new(Mutex::new(State::default())));
    }

    #[derive(Clone)]
    pub(super) struct Context(Arc<Mutex<State>>);

    pub(super) fn current() -> Context {
        STATE.with(|s| Context(Arc::clone(&s.borrow())))
    }

    pub(super) fn set_current(ctx: Context) {
        STATE.with(|s| *s.borrow_mut() = ctx.0);
    }

    pub fn reset() {
        STATE.with(|s| {
            *s.borrow().lock().unwrap_or_else(PoisonError::into_inner) = State::default();
        });
    }

    #[cfg(target_os = "linux")]
    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let ctx = s.borrow();
            let mut state = ctx.lock().unwrap_or_else(PoisonError::into_inner);
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    pub fn take_count() -> usize {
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

#[cfg(all(debug_assertions, target_os = "linux"))]
#[doc(hidden)]
pub mod syncfs_hook {
    use std::cell::RefCell;
    use std::io;

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<usize>,
        fail_errno: Option<i32>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
            state.fail_errno = None;
        });
    }

    pub fn fail_with_errno(errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = None;
            state.fail_errno = Some(errno);
        });
    }

    pub fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_on_call = None;
            state.fail_errno = None;
            calls
        })
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let current = state.calls;
            state.calls = state.calls.saturating_add(1);
            if let Some(errno) = state.fail_errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            if state.fail_on_call == Some(current) {
                state.fail_on_call = None;
                return Err(io::Error::other("injected syncfs failure"));
            }
            Ok(())
        })
    }
}
