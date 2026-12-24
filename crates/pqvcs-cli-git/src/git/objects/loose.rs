//! Batched loose Git object writer with deflate compression and two-phase durability.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, not(target_os = "linux")))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};

use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

use super::{CAT_FILE_HEADER_LIMIT, CAT_FILE_OBJECT_LIMIT};

/// Maximum number of temporary files held open per staging chunk on non-Linux
/// platforms. Keeps open file descriptors well below common OS limits.
#[cfg(not(target_os = "linux"))]
const BATCH_CHUNK_SIZE: usize = 64;

/// Maximum number of concurrent sync workers used on non-Linux platforms.
#[cfg(any(test, not(target_os = "linux")))]
const MAX_SYNC_WORKERS: usize = 8;

/// Minimum number of staged objects on Linux before [`LooseWriter::flush`]
/// switches from per-file [`File::sync_data`] + targeted [`flush_dir`] to
/// two-phase `syncfs(2)`.
#[cfg(target_os = "linux")]
const LINUX_SYNCFS_THRESHOLD: usize = 4;

#[derive(Debug)]
struct StagedWrite {
    id: GitId,
    temp: PathBuf,
    target: PathBuf,
    dir: PathBuf,
    file: Option<File>,
}

#[derive(Debug, Clone)]
struct StagedEntry {
    path: PathBuf,
    ty: GitObjectType,
}

#[derive(Debug, Default)]
struct LooseState {
    staged: Vec<StagedWrite>,
    staged_paths: HashMap<GitId, StagedEntry>,
    known_dirs: HashSet<PathBuf>,
    pending_dirs: BTreeSet<PathBuf>,
    created_parents: HashSet<PathBuf>,
    #[cfg(target_os = "linux")]
    needs_post_publish_syncfs: bool,
}

/// A batched writer of loose Git objects for one object format.
///
/// Objects written via [`write`](Self::write) are compressed with RFC 1950 zlib
/// deflate (level 1) into `tmp_obj_*` staging files and are published atomically
/// with a two-phase durability barrier when [`flush`](Self::flush) is called.
/// Dropping a writer without a successful [`flush`](Self::flush) removes any
/// uncommitted temporary staging files.
#[derive(Debug)]
pub struct LooseWriter {
    objects_dir: PathBuf,
    format: ObjectFormat,
    state: RefCell<LooseState>,
}

impl LooseWriter {
    /// Creates a writer for the Git object directory (usually `.git/objects`).
    pub fn new(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            state: RefCell::new(LooseState::default()),
        }
    }

    /// Stages a loose object compressed with level-1 zlib deflate and returns
    /// its ID without replacing an existing object.
    ///
    /// Call [`flush`](Self::flush) to make staged payloads durable and publish
    /// them to their final shard paths.
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        let mut state = self.state.borrow_mut();
        if state.staged_paths.contains_key(&id) {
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

        if dir_existed
            && target
                .try_exists()
                .map_err(|source| CliError::io(&target, source))?
        {
            // The bytes were made durable by whoever published this object;
            // what this writer must still confirm before depending on it is
            // the directory entry. That barrier is deferred to `flush`.
            state.pending_dirs.insert(dir);
            return Ok(id);
        }

        let (temp, mut file) = create_temp(&dir)?;
        let header = format!("{} {}\0", ty.as_str(), body.len());
        if let Err(source) = write_zlib(&mut file, header.as_bytes(), body) {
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
            state.staged_paths.insert(
                id.clone(),
                StagedEntry {
                    path: temp.clone(),
                    ty,
                },
            );
            state.staged.push(StagedWrite {
                id: id.clone(),
                temp,
                target,
                dir,
                file,
            });
        }

        #[cfg(not(target_os = "linux"))]
        {
            state.staged_paths.insert(
                id.clone(),
                StagedEntry {
                    path: temp.clone(),
                    ty,
                },
            );
            state.staged.push(StagedWrite {
                id: id.clone(),
                temp,
                target,
                dir,
                file: Some(file),
            });
            if state.staged.len() >= BATCH_CHUNK_SIZE {
                flush_staged(&mut state)?;
            }
        }

        Ok(id)
    }

    /// Returns the object type if `id` is currently staged in this writer.
    pub(crate) fn staged_type(&self, id: &GitId) -> Option<GitObjectType> {
        self.state
            .borrow()
            .staged_paths
            .get(id)
            .map(|entry| entry.ty)
    }

    /// Reads and decompresses an object staged in this writer before `flush`.
    pub(crate) fn read_staged(
        &self,
        id: &GitId,
    ) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let entry = self.state.borrow().staged_paths.get(id).cloned();
        let Some(entry) = entry else {
            return Ok(None);
        };
        let file = File::open(&entry.path).map_err(|source| CliError::io(&entry.path, source))?;
        let (kind, body) = read_loose_zlib(file)?;
        if kind != entry.ty {
            return Err(CliError::GitData("staged Git object type mismatch"));
        }
        Ok(Some((kind, body)))
    }

    /// Makes all staged object payloads durable, publishes them without
    /// replacing existing objects, removes temporary files, and flushes the
    /// directory entries of every object published or relied on since the last
    /// successful flush.
    ///
    /// On error, pending state is retained so a retry still performs the
    /// complete barrier, and dropping the writer cleans up any uncommitted
    /// temporary files.
    #[cfg(target_os = "linux")]
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();

        if state.staged.is_empty() {
            if state.needs_post_publish_syncfs {
                let objects_dir = File::open(&self.objects_dir)
                    .map_err(|source| CliError::io(&self.objects_dir, source))?;
                match syncfs_dir(&objects_dir) {
                    Ok(()) => {
                        state.needs_post_publish_syncfs = false;
                        state.pending_dirs.clear();
                        state.created_parents.clear();
                        return Ok(());
                    }
                    Err(source) if is_syncfs_unsupported(&source) => {
                        state.needs_post_publish_syncfs = false;
                        return flush_pending_dirs(&mut state);
                    }
                    Err(source) => return Err(CliError::io(&self.objects_dir, source)),
                }
            }
            return flush_pending_dirs(&mut state);
        }

        if state.staged.len() < LINUX_SYNCFS_THRESHOLD {
            // Phase 1: make all staged file payloads durable before publishing
            // any content-addressed entry via hard_link.
            sync_staged_files(&state.staged)?;

            // Phase 2: publish all staged files, then flush touched shard
            // directories and newly created parent directories deepest-first
            // (or complete a pending post-publish syncfs if an earlier large
            // batch failed on phase 2).
            publish_staged(&mut state, false)?;
            if state.needs_post_publish_syncfs {
                let objects_dir = File::open(&self.objects_dir)
                    .map_err(|source| CliError::io(&self.objects_dir, source))?;
                match syncfs_dir(&objects_dir) {
                    Ok(()) => {
                        state.needs_post_publish_syncfs = false;
                        state.pending_dirs.clear();
                        state.created_parents.clear();
                        return Ok(());
                    }
                    Err(source) if is_syncfs_unsupported(&source) => {
                        state.needs_post_publish_syncfs = false;
                        return flush_pending_dirs(&mut state);
                    }
                    Err(source) => return Err(CliError::io(&self.objects_dir, source)),
                }
            }
            return flush_pending_dirs(&mut state);
        }

        // Large batch (>= LINUX_SYNCFS_THRESHOLD): close any remaining handles,
        // execute two-phase syncfs on `.git/objects`.
        for item in &mut state.staged {
            item.file = None;
        }
        let objects_dir = File::open(&self.objects_dir)
            .map_err(|source| CliError::io(&self.objects_dir, source))?;

        // Phase 1: make all staged file payloads durable before publication.
        match syncfs_dir(&objects_dir) {
            Ok(()) => {}
            Err(source) if is_syncfs_unsupported(&source) => {
                sync_staged_files(&state.staged)?;
                publish_staged(&mut state, false)?;
                state.needs_post_publish_syncfs = false;
                return flush_pending_dirs(&mut state);
            }
            Err(source) => return Err(CliError::io(&self.objects_dir, source)),
        }

        // Phase 2: publish all staged files with no-replace hard_link, remove
        // temporary files, and make all published entries and newly created
        // directories durable in a second syncfs barrier.
        publish_staged(&mut state, true)?;
        match syncfs_dir(&objects_dir) {
            Ok(()) => {
                state.needs_post_publish_syncfs = false;
                state.pending_dirs.clear();
                state.created_parents.clear();
                Ok(())
            }
            Err(source) if is_syncfs_unsupported(&source) => {
                state.needs_post_publish_syncfs = false;
                flush_pending_dirs(&mut state)
            }
            Err(source) => Err(CliError::io(&self.objects_dir, source)),
        }
    }

    /// Makes all staged object payloads durable, publishes them without
    /// replacing existing objects, removes temporary files, and flushes touched
    /// directories on Unix using bounded parallel workers.
    ///
    /// On error, pending state is retained so a retry still performs the
    /// complete barrier, and dropping the writer cleans up any uncommitted
    /// temporary files.
    #[cfg(not(target_os = "linux"))]
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();
        flush_staged(&mut state)?;
        flush_pending_dirs(&mut state)
    }
}

impl Drop for LooseWriter {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        state.staged_paths.clear();
        for item in state.staged.drain(..) {
            drop(item.file);
            let _ = fs::remove_file(&item.temp);
        }
    }
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_temp_file(dir, |suffix| format!("tmp_obj_{suffix}"))
        .map_err(|(path, source)| CliError::io(path, source))
}

fn write_zlib(file: &mut File, header: &[u8], body: &[u8]) -> io::Result<()> {
    let mut encoder = ZlibEncoder::new(BufWriter::new(file), Compression::fast());
    encoder.write_all(header)?;
    encoder.write_all(body)?;
    let mut writer = encoder.finish()?;
    writer.flush()
}

fn read_loose_zlib(file: File) -> Result<(GitObjectType, Vec<u8>), CliError> {
    let decoder = ZlibDecoder::new(BufReader::new(file));
    let mut reader = BufReader::new(decoder);

    let mut header = Vec::with_capacity(CAT_FILE_HEADER_LIMIT);
    let read = Read::take(&mut reader, CAT_FILE_HEADER_LIMIT as u64)
        .read_until(0, &mut header)
        .map_err(|_| CliError::GitData("corrupt staged loose object header"))?;
    if header.last() != Some(&0) {
        if read == CAT_FILE_HEADER_LIMIT {
            return Err(CliError::GitData(
                "staged loose object header exceeds limit",
            ));
        }
        return Err(CliError::GitData("incomplete staged loose object header"));
    }
    header.pop();

    let space = header
        .iter()
        .position(|&byte| byte == b' ')
        .ok_or(CliError::GitData("malformed staged loose object header"))?;
    let (ty_bytes, size_rest) = header
        .split_at_checked(space)
        .ok_or(CliError::GitData("malformed staged loose object header"))?;
    let size_bytes = size_rest
        .get(1..)
        .ok_or(CliError::GitData("malformed staged loose object header"))?;

    let ty = match ty_bytes {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => return Err(CliError::GitData("unknown staged loose object type")),
    };
    let size = std::str::from_utf8(size_bytes)
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(CliError::GitData("invalid staged loose object size"))?;
    if size > CAT_FILE_OBJECT_LIMIT {
        return Err(CliError::GitData("oversized staged loose object"));
    }
    let capacity =
        usize::try_from(size).map_err(|_| CliError::GitData("oversized staged loose object"))?;

    let mut body = Vec::with_capacity(capacity);
    let mut contents = Read::take(&mut reader, size);
    contents
        .read_to_end(&mut body)
        .map_err(|_| CliError::GitData("corrupt staged loose object body"))?;
    if contents.limit() != 0 {
        return Err(CliError::GitData("truncated staged loose object body"));
    }
    let mut trailing = [0u8; 1];
    match reader.read(&mut trailing) {
        Ok(0) => Ok((ty, body)),
        Ok(_) => Err(CliError::GitData("trailing bytes in staged loose object")),
        Err(_) => Err(CliError::GitData("corrupt staged loose object trailer")),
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

fn publish_staged(state: &mut LooseState, mark_syncfs: bool) -> Result<(), CliError> {
    let mut published_count = 0usize;
    let mut first_err: Option<CliError> = None;
    for item in &mut state.staged {
        item.file = None;
        match fs::hard_link(&item.temp, &item.target) {
            Ok(()) => {}
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                first_err = Some(CliError::io(&item.target, source));
                break;
            }
        }
        // Temporary-file cleanup is best effort: it does not change whether
        // publication happened, and a stale temporary object is not armed.
        let _ = fs::remove_file(&item.temp);
        state.staged_paths.remove(&item.id);
        state.pending_dirs.insert(item.dir.clone());
        #[cfg(target_os = "linux")]
        if mark_syncfs {
            state.needs_post_publish_syncfs = true;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = mark_syncfs;
        published_count = published_count.saturating_add(1);
    }
    if published_count > 0 {
        state.staged.drain(..published_count);
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn flush_pending_dirs(state: &mut LooseState) -> Result<(), CliError> {
    for dir in &state.pending_dirs {
        flush_dir(dir)?;
    }
    let mut parents: Vec<PathBuf> = state
        .created_parents
        .iter()
        .filter(|parent| !state.pending_dirs.contains(*parent))
        .cloned()
        .collect();
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    for parent in &parents {
        flush_dir(parent)?;
    }
    state.pending_dirs.clear();
    state.created_parents.clear();
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn flush_staged(state: &mut LooseState) -> Result<(), CliError> {
    if state.staged.is_empty() {
        return Ok(());
    }
    run_bounded_parallel(&state.staged, |item| {
        let sync_res = match item.file.as_ref() {
            Some(file) => file.sync_data(),
            None => File::open(&item.temp).and_then(|file| file.sync_data()),
        };
        sync_res.map_err(|source| CliError::io(&item.temp, source))
    })?;
    publish_staged(state, false)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn flush_pending_dirs(state: &mut LooseState) -> Result<(), CliError> {
    let dirs: Vec<PathBuf> = state.pending_dirs.iter().cloned().collect();
    run_bounded_parallel(&dirs, |dir| flush_dir(dir))?;

    let mut parents: Vec<PathBuf> = state
        .created_parents
        .iter()
        .filter(|parent| !state.pending_dirs.contains(*parent))
        .cloned()
        .collect();
    parents.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    let mut start = 0;
    while start < parents.len() {
        let depth = parents[start].components().count();
        let mut end = start.saturating_add(1);
        while end < parents.len() && parents[end].components().count() == depth {
            end = end.saturating_add(1);
        }
        run_bounded_parallel(&parents[start..end], |dir| flush_dir(dir))?;
        start = end;
    }
    state.pending_dirs.clear();
    state.created_parents.clear();
    Ok(())
}

#[cfg(not(unix))]
fn flush_pending_dirs(state: &mut LooseState) -> Result<(), CliError> {
    for dir in &state.pending_dirs {
        flush_dir(dir)?;
    }
    for parent in &state.created_parents {
        if !state.pending_dirs.contains(parent) {
            flush_dir(parent)?;
        }
    }
    state.pending_dirs.clear();
    state.created_parents.clear();
    Ok(())
}

#[cfg(any(test, not(target_os = "linux")))]
fn run_bounded_parallel<T: Sync>(
    items: &[T],
    f: impl Fn(&T) -> Result<(), CliError> + Sync,
) -> Result<(), CliError> {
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
            handles.push(scope.spawn(|| -> Result<(), CliError> {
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
        let mut first_err: Option<CliError> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(CliError::io(
                            Path::new("."),
                            io::Error::other("sync worker panicked"),
                        ));
                    }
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
fn sync_staged_files(staged: &[StagedWrite]) -> Result<(), CliError> {
    for item in staged {
        let sync_res = match item.file.as_ref() {
            Some(file) => sync_staged_file(file),
            None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
        };
        sync_res.map_err(|source| CliError::io(&item.temp, source))?;
    }
    Ok(())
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

#[cfg(target_os = "linux")]
fn is_syncfs_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
    )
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

#[cfg(all(test, target_os = "linux"))]
mod syncfs_hook {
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

    pub(super) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(super) fn fail_on_call(call_index: usize) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some(call_index);
            state.fail_errno = None;
        });
    }

    pub(super) fn fail_with_errno(errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = None;
            state.fail_errno = Some(errno);
        });
    }

    pub(super) fn take_count() -> usize {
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

#[cfg(test)]
mod tests;
