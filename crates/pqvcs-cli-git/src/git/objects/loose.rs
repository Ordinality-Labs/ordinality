//! Batched and immediate loose Git object writer with two-phase durability.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
#[cfg(any(test, not(target_os = "linux")))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};

use pqvcs_cli_core::repo::flush_dir;
#[cfg(all(unix, not(target_os = "linux")))]
use pqvcs_cli_core::repo::flush_dir_raw;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

use super::zlib::{read_stored_zlib, write_stored_zlib_with_buf};

/// Maximum number of temporary files held open per staging chunk on non-Linux
/// platforms.
#[cfg(not(target_os = "linux"))]
const BATCH_CHUNK_SIZE: usize = 64;

/// Maximum number of concurrent sync workers used on non-Linux platforms.
#[cfg(any(test, not(target_os = "linux")))]
const MAX_SYNC_WORKERS: usize = 8;

/// Minimum number of staged objects on Linux before [`LooseWriter::flush`]
/// switches from per-file [`File::sync_data`] + targeted [`flush_dir`] to
/// two-phase `syncfs(2)` on `.git/objects`.
#[cfg(target_os = "linux")]
pub(super) const LINUX_SYNCFS_THRESHOLD: usize = 4;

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
}

/// A writer of loose Git objects for one object format.
#[derive(Debug)]
pub struct LooseWriter {
    objects_dir: PathBuf,
    format: ObjectFormat,
    batched: bool,
    state: RefCell<WriterState>,
}

impl LooseWriter {
    /// Creates an immediate-publish writer for the Git object directory
    /// (usually `.git/objects`).
    ///
    /// Each [`write`](Self::write) syncs and hard-links the object immediately,
    /// while deferring directory entry barriers until [`flush`](Self::flush).
    pub fn new(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            batched: false,
            state: RefCell::new(WriterState::default()),
        }
    }

    /// Creates a staged batched writer for the Git object directory (usually
    /// `.git/objects`).
    ///
    /// Objects are staged in temporary `tmp_obj_*` files during
    /// [`write`](Self::write) and durably published in two phases by
    /// [`flush`](Self::flush). Uncommitted temporary files are removed on
    /// [`Drop`].
    pub fn new_batched(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            batched: true,
            state: RefCell::new(WriterState::default()),
        }
    }

    /// Returns the object type if `id` is currently staged in this writer and
    /// not yet published to its final loose path.
    pub(crate) fn staged_type(&self, id: &GitId) -> Option<GitObjectType> {
        self.state
            .borrow()
            .staged_objects
            .get(id)
            .map(|meta| meta.ty)
    }

    /// Reads a staged object's type and uncompressed body from its temporary
    /// file before [`flush`](Self::flush), returning `Ok(None)` if `id` is not
    /// currently staged.
    pub(crate) fn read_staged(
        &self,
        id: &GitId,
    ) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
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
            Err(source) => Err(io_error(&temp, source)),
        }
    }

    /// Writes an object and returns its ID without replacing an existing object.
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        let mut state = self.state.borrow_mut();
        if self.batched && state.staged_objects.contains_key(&id) {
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
            let existed = dir.try_exists().map_err(|source| io_error(&dir, source))?;
            if !existed {
                record_missing_parents(&dir, &mut state.created_parents)
                    .map_err(|source| io_error(&dir, source))?;
                fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
            }
            state.known_dirs.insert(dir.clone());
            existed
        };

        if dir_existed
            && target
                .try_exists()
                .map_err(|source| io_error(&target, source))?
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
            return Err(io_error(&temp, source));
        }

        if !self.batched {
            let synced = file.sync_data().map_err(|source| io_error(&temp, source));
            drop(file);
            let published = synced.and_then(|()| publish_loose_object(&temp, &target));
            let _ = fs::remove_file(&temp);
            published?;
            state.touched_dirs.insert(dir);
            return Ok(id);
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

    /// Flushes any staged objects in two durability phases and makes all
    /// directory entries durable. On directory-flush error in targeted mode,
    /// any remaining pending directories are retained so a retry still
    /// performs the complete barrier.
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
                    return Err(io_error(&self.objects_dir, source));
                }
            };

            // Phase 1: make all staged file payloads durable before publishing
            // any content-addressed entry via hard_link.
            if let Err(source) = syncfs_dir(&objects_dir) {
                cleanup_staged(staged);
                return Err(io_error(&self.objects_dir, source));
            }

            // Phase 2: publish all staged files and make all directory entries
            // and lazily created parent directories durable in a second syncfs.
            let mut iter = staged.into_iter();
            while let Some(item) = iter.next() {
                let StagedObject {
                    temp,
                    target,
                    dir,
                    file,
                } = item;
                drop(file);
                if let Err(err) = publish_loose_object(&temp, &target) {
                    let _ = fs::remove_file(&temp);
                    cleanup_staged(iter);
                    return Err(err);
                }
                let _ = fs::remove_file(&temp);
                state.touched_dirs.insert(dir);
            }

            syncfs_dir(&objects_dir).map_err(|source| io_error(&self.objects_dir, source))?;

            #[cfg(any(test, debug_assertions))]
            {
                pqvcs_cli_core::repo::dir_flush_log::record(&self.objects_dir);
                for dir in &state.touched_dirs {
                    pqvcs_cli_core::repo::dir_flush_log::record(dir);
                }
                for parent in &state.created_parents {
                    pqvcs_cli_core::repo::dir_flush_log::record(parent);
                }
            }
            state.touched_dirs.clear();
            state.created_parents.clear();
            return Ok(());
        }

        // Below threshold (or immediate mode): Phase 1 sync_data on retained
        // handles before any hard_link publication.
        for item in &staged {
            let sync_res = match item.file.as_ref() {
                Some(file) => sync_staged_file(file),
                None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
            };
            if let Err(source) = sync_res {
                let err_path = item.temp.clone();
                cleanup_staged(staged);
                return Err(io_error(&err_path, source));
            }
        }

        // Phase 2: publish staged files, then flush touched shard directories
        // and newly created parent directories deepest-first.
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedObject {
                temp,
                target,
                dir,
                file,
            } = item;
            drop(file);
            if let Err(err) = publish_loose_object(&temp, &target) {
                let _ = fs::remove_file(&temp);
                cleanup_staged(iter);
                return Err(err);
            }
            let _ = fs::remove_file(&temp);
            state.touched_dirs.insert(dir);
        }

        flush_pending_dirs_sequential(&mut state)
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

fn publish_loose_object(temp: &Path, target: &Path) -> Result<(), CliError> {
    match fs::hard_link(temp, target) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(source) => Err(io_error(target, source)),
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
        item.file
            .sync_data()
            .map_err(|source| io_error(&item.temp, source))
    });
    if let Err(err) = sync_result {
        cleanup_staged(staged);
        return Err(err);
    }

    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedObject {
            temp,
            target,
            dir,
            file,
        } = item;
        drop(file);
        if let Err(err) = publish_loose_object(&temp, &target) {
            let _ = fs::remove_file(&temp);
            cleanup_staged(iter);
            return Err(err);
        }
        let _ = fs::remove_file(&temp);
        state.touched_dirs.insert(dir);
    }
    Ok(())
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
        #[cfg(any(test, debug_assertions))]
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

#[cfg(any(test, not(target_os = "linux")))]
pub(super) fn run_bounded_parallel<T: Sync, E: Send>(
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

#[cfg(target_os = "linux")]
fn sync_staged_file(file: &File) -> io::Result<()> {
    #[cfg(test)]
    sync_data_hook::before_call()?;
    file.sync_data()
}

#[cfg(target_os = "linux")]
fn syncfs_dir(dir: &File) -> io::Result<()> {
    #[cfg(test)]
    syncfs_hook::before_call()?;
    rustix::fs::syncfs(dir).map_err(io::Error::from)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) mod sync_data_hook {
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

    pub(in crate::git::objects) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(in crate::git::objects) fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    pub(in crate::git::objects) fn take_count() -> usize {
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

#[cfg(all(test, target_os = "linux"))]
pub(super) mod syncfs_hook {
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

    pub(in crate::git::objects) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(in crate::git::objects) fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
        });
    }

    pub(in crate::git::objects) fn take_count() -> usize {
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

fn io_error(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_temp_file(dir, |suffix| format!("tmp_obj_{suffix}"))
        .map_err(|(path, source)| io_error(&path, source))
}
