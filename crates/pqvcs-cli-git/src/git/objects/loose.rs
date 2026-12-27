//! Batched and immediate loose Git object writer with two-phase durability.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
#[cfg(any(debug_assertions, not(target_os = "linux")))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};

use pqvcs_cli_core::repo::flush_dir;
#[cfg(all(unix, not(target_os = "linux")))]
use pqvcs_cli_core::repo::flush_dir_raw;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

use super::zlib::{read_stored_zlib, write_stored_zlib_with_buf};

mod batch;
pub(crate) use batch::ExportedTreeCache;
use batch::{
    ensure_shard_dir, hash_objects_parallel, merge_stage_outcomes, stage_work_parallel, StageWork,
    MAX_STAGE_WORKERS, PARALLEL_STAGE_THRESHOLD,
};

/// Maximum number of temporary files held open per staging chunk on non-Linux
/// platforms.
#[cfg(not(target_os = "linux"))]
const BATCH_CHUNK_SIZE: usize = 64;

/// Maximum number of concurrent sync workers used on non-Linux platforms.
#[cfg(any(debug_assertions, not(target_os = "linux")))]
const MAX_SYNC_WORKERS: usize = 8;

/// Minimum number of staged objects on Linux before [`LooseWriter::flush`]
/// switches from per-file [`File::sync_data`] + targeted [`flush_dir`] to
/// two-phase `syncfs(2)` on `.git/objects`.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_THRESHOLD: usize = 2;

#[derive(Debug)]
struct StagedObject {
    temp: PathBuf,
    target: PathBuf,
    dir: PathBuf,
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
    /// Reusable scratch buffer for small stored-zlib objects.
    zlib_buf: Vec<u8>,
    /// Optional bounded cache of exported tree bodies and commit->tree IDs
    /// for in-memory reuse during post-export index updates.
    exported_trees: Option<ExportedTreeCache>,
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
    state: Mutex<WriterState>,
}

impl LooseWriter {
    /// Creates a writer for the Git object directory (usually `.git/objects`).
    pub fn new(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            state: Mutex::new(WriterState::default()),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, WriterState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enables bounded in-memory caching of written Git tree bodies and
    /// commit-to-tree mappings for reuse during post-export index updates.
    pub(crate) fn enable_export_tree_cache(&self) {
        let mut state = self.lock_state();
        if state.exported_trees.is_none() {
            state.exported_trees = Some(ExportedTreeCache::default());
        }
    }

    /// Records the root tree ID of an exported commit when tree caching is
    /// enabled.
    pub(crate) fn record_commit_tree(&self, commit_id: &GitId, tree_id: &GitId) {
        let mut state = self.lock_state();
        if let Some(cache) = state.exported_trees.as_mut() {
            cache.insert_commit_tree(commit_id.clone(), tree_id.clone());
        }
    }

    /// Takes the accumulated exported tree cache, if enabled.
    pub(crate) fn take_exported_tree_cache(&self) -> Option<ExportedTreeCache> {
        self.lock_state().exported_trees.take()
    }

    /// Returns the object type if `id` is currently staged in this writer and
    /// not yet published to its final loose path.
    #[doc(hidden)]
    pub fn contains_staged(&self, id: &GitId) -> Option<GitObjectType> {
        self.lock_state().staged_objects.get(id).map(|meta| meta.ty)
    }

    #[cfg(all(debug_assertions, target_os = "linux"))]
    #[doc(hidden)]
    pub fn all_staged_handles_released(&self) -> bool {
        self.lock_state()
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
            let state = self.lock_state();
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

    /// Writes an object and returns its ID without replacing an existing object.
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        let mut state = self.lock_state();
        if ty == GitObjectType::Tree
            && let Some(cache) = state.exported_trees.as_mut()
        {
            cache.insert_tree(id.clone(), body);
        }
        if state.staged_objects.contains_key(&id) {
            return Ok(id);
        }

        let hex = hex::encode(id.bytes());
        let (shard, name) = hex
            .split_at_checked(2)
            .ok_or(CliError::GitData("object ID"))?;
        let dir = self.objects_dir.join(shard);
        let target = dir.join(name);

        let dir_existed = ensure_shard_dir(&mut state, &dir)?;

        if dir_existed
            && target
                .try_exists()
                .map_err(|source| CliError::io(&target, source))?
        {
            // The bytes were made durable by whoever published this object;
            // what this writer must still confirm before depending on it is
            // the directory entry. That barrier is deferred to `flush`.
            state.touched_dirs.insert(dir);
            return Ok(id);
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
                file,
            });
            if state.staged.len() >= BATCH_CHUNK_SIZE {
                flush_staged_chunk(&mut state)?;
            }
        }
        Ok(id)
    }

    /// Writes a batch of objects, hashing, stored-zlib encoding, and staging
    /// temporary files in parallel across a bounded worker pool when beneficial.
    /// Returns the object IDs in input order without replacing existing objects.
    pub fn write_batch(&self, items: &[(GitObjectType, &[u8])]) -> Result<Vec<GitId>, CliError> {
        match items {
            [] => return Ok(Vec::new()),
            [(ty, body)] => return Ok(vec![self.write(*ty, body)?]),
            _ => {}
        }

        let max_workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .min(MAX_STAGE_WORKERS);
        if items.len() < PARALLEL_STAGE_THRESHOLD || max_workers <= 1 {
            let mut ids = Vec::with_capacity(items.len());
            for &(ty, body) in items {
                ids.push(self.write(ty, body)?);
            }
            return Ok(ids);
        }

        let ids = hash_objects_parallel(self.format, items, max_workers);

        let (work, existing_staged) = {
            let mut state = self.lock_state();
            let mut seen = HashSet::with_capacity(ids.len());
            let mut work = Vec::with_capacity(ids.len());
            for (id, &(ty, body)) in ids.iter().zip(items.iter()) {
                if ty == GitObjectType::Tree
                    && let Some(cache) = state.exported_trees.as_mut()
                {
                    cache.insert_tree(id.clone(), body);
                }
                if state.staged_objects.contains_key(id) || !seen.insert(id.clone()) {
                    continue;
                }
                let hex = hex::encode(id.bytes());
                let (shard, name) = hex
                    .split_at_checked(2)
                    .ok_or(CliError::GitData("object ID"))?;
                let dir = self.objects_dir.join(shard);
                let target = dir.join(name);
                let dir_existed = ensure_shard_dir(&mut state, &dir)?;
                work.push(StageWork {
                    id: id.clone(),
                    ty,
                    body,
                    dir,
                    target,
                    dir_existed,
                });
            }
            (work, state.staged.len())
        };

        if work.is_empty() {
            return Ok(ids);
        }

        #[cfg(target_os = "linux")]
        {
            let release_handles =
                existing_staged.saturating_add(work.len()) >= LINUX_SYNCFS_THRESHOLD;
            let outcomes = stage_work_parallel(&work, max_workers, release_handles)?;
            let mut state = self.lock_state();
            merge_stage_outcomes(&mut state, outcomes);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = existing_staged;
            for chunk in work.chunks(BATCH_CHUNK_SIZE) {
                let outcomes = stage_work_parallel(chunk, max_workers)?;
                let mut state = self.lock_state();
                merge_stage_outcomes(&mut state, outcomes);
                if state.staged.len() >= BATCH_CHUNK_SIZE {
                    flush_staged_chunk(&mut state)?;
                }
            }
        }

        Ok(ids)
    }

    /// Returns whether this writer has any staged objects or pending directory
    /// flushes awaiting publication.
    #[cfg(target_os = "linux")]
    pub(crate) fn has_pending_work(&self) -> bool {
        let state = self.lock_state();
        !state.staged.is_empty()
            || !state.touched_dirs.is_empty()
            || !state.created_parents.is_empty()
    }

    /// Publishes staged loose objects without issuing its own `syncfs(2)`
    /// barriers. The caller MUST have already issued Phase 1 `syncfs(2)` on
    /// the same filesystem mount before calling this and MUST issue Phase 2
    /// `syncfs(2)` afterward.
    #[cfg(target_os = "linux")]
    pub(crate) fn publish_without_sync(&self) -> Result<(), CliError> {
        let mut state = self.lock_state();
        let staged = std::mem::take(&mut state.staged);
        state.staged_objects.clear();
        publish_staged_objects(staged, &mut state.touched_dirs)?;
        state.touched_dirs.clear();
        state.created_parents.clear();
        Ok(())
    }

    /// Flushes any staged objects in two durability phases and makes all
    /// directory entries durable. On directory-flush error in targeted mode,
    /// any remaining pending directories are retained so a retry still
    /// performs the complete barrier.
    #[cfg(target_os = "linux")]
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.lock_state();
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

            // Phase 1: make all staged file payloads durable before publishing
            // any content-addressed entry via hard_link.
            match syncfs_dir(&objects_dir) {
                Ok(()) => {}
                Err(source) if is_syncfs_unsupported(&source) => {
                    sync_and_publish_staged_linux(staged, &mut state.touched_dirs)?;
                    return flush_pending_dirs_sequential(&mut state);
                }
                Err(source) => {
                    cleanup_staged(staged);
                    return Err(CliError::io(&self.objects_dir, source));
                }
            }

            // Phase 2: publish all staged files and make all directory entries
            // and lazily created parent directories durable in a second syncfs.
            publish_staged_objects(staged, &mut state.touched_dirs)?;

            return match syncfs_dir(&objects_dir) {
                Ok(()) => {
                    state.touched_dirs.clear();
                    state.created_parents.clear();
                    Ok(())
                }
                Err(source) if is_syncfs_unsupported(&source) => {
                    flush_pending_dirs_sequential(&mut state)
                }
                Err(source) => Err(CliError::io(&self.objects_dir, source)),
            };
        }

        sync_and_publish_staged_linux(staged, &mut state.touched_dirs)?;
        flush_pending_dirs_sequential(&mut state)
    }

    /// Flushes any staged objects in two durability phases and makes all
    /// directory entries durable.
    #[cfg(not(target_os = "linux"))]
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.lock_state();
        flush_staged_chunk(&mut state)?;
        flush_pending_dirs_non_linux(&mut state)
    }
}

impl Drop for LooseWriter {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        state.staged_objects.clear();
        for item in state.staged.drain(..) {
            drop(item.file);
            let _ = fs::remove_file(&item.temp);
        }
    }
}

fn publish_loose_object(temp: &Path, target: &Path) -> Result<(), CliError> {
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
fn sync_and_publish_staged_linux(
    staged: Vec<StagedObject>,
    touched_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    for item in &staged {
        let sync_res = match item.file.as_ref() {
            Some(file) => sync_staged_file(file),
            None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
        };
        if let Err(source) = sync_res {
            let err_path = item.temp.clone();
            cleanup_staged(staged);
            return Err(CliError::io(&err_path, source));
        }
    }
    publish_staged_objects(staged, touched_dirs)
}

fn publish_staged_objects(
    staged: Vec<StagedObject>,
    touched_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    batch::publish_staged_parallel(staged, touched_dirs)
}

#[cfg(target_os = "linux")]
fn flush_pending_dirs_sequential(state: &mut WriterState) -> Result<(), CliError> {
    let dirs: Vec<PathBuf> = state.touched_dirs.iter().cloned().collect();
    for dir in &dirs {
        flush_dir(dir)?;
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

#[cfg(any(debug_assertions, not(target_os = "linux")))]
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
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| -> Result<(), E> {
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

    #[derive(Default)]
    struct State {
        calls: usize,
        fail_on_call: Option<usize>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    #[cfg(target_os = "linux")]
    pub fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    pub fn take_count() -> usize {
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
