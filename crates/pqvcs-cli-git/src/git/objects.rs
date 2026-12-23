//! Git loose object writes, batch reads and object body formats.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::ObjectStore;

use super::binary::{Batch, Git};
#[cfg(unix)]
use pqvcs_cli_core::repo::flush_dir_raw;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

/// Maximum concurrent workers for per-file `sync_data` and per-directory
/// `flush_dir_raw` barriers on non-Linux platforms and Linux `syncfs` fallback.
const MAX_SYNC_WORKERS: usize = 8;

/// Fast RFC 1950 zlib compression level (level 1: `BestSpeed`).
const ZLIB_FAST_LEVEL: u8 = 1;

#[derive(Debug)]
struct StagedObject {
    temp: PathBuf,
    target: PathBuf,
}

#[derive(Debug, Default)]
struct LooseWriterState {
    staged: Vec<StagedObject>,
    staged_ids: HashMap<GitId, (GitObjectType, PathBuf)>,
    known_dirs: HashSet<PathBuf>,
    touched_dirs: BTreeSet<PathBuf>,
    created_parents: BTreeSet<PathBuf>,
}

/// A batched writer of loose Git objects for one object format.
///
/// New objects are compressed with fast zlib (level 1) into temporary files
/// under `.git/objects/XX` without per-object `fsync`, deduplicated in memory,
/// and published with a two-phase durability barrier in [`flush`](Self::flush)
/// before refs or crash markers may reference them.
///
/// Dropping an unflushed writer removes any uncommitted temporary files.
#[must_use = "call flush() to publish and make staged loose objects durable"]
#[derive(Debug)]
pub struct LooseWriter {
    objects_dir: PathBuf,
    format: ObjectFormat,
    state: RefCell<LooseWriterState>,
}

impl LooseWriter {
    /// Creates a writer for the Git object directory (usually `.git/objects`).
    pub fn new(objects_dir: PathBuf, format: ObjectFormat) -> Self {
        Self {
            objects_dir,
            format,
            state: RefCell::new(LooseWriterState::default()),
        }
    }

    /// Stages an object and returns its ID without replacing an existing object.
    ///
    /// Call [`flush`](Self::flush) to make staged objects durable and visible
    /// at their final `.git/objects/XX/<rest>` paths.
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        if self.state.borrow().staged_ids.contains_key(&id) {
            return Ok(id);
        }

        let hex = hex::encode(id.bytes());
        let (shard, name) = hex
            .split_at_checked(2)
            .ok_or(CliError::GitData("object ID"))?;
        let dir = self.objects_dir.join(shard);
        let target = dir.join(name);
        if target
            .try_exists()
            .map_err(|source| io_error(&target, source))?
        {
            // Prior publication already made this immutable object durable.
            return Ok(id);
        }

        let mut state = self.state.borrow_mut();
        if !state.known_dirs.contains(&dir) {
            let existed = dir.try_exists().map_err(|source| io_error(&dir, source))?;
            if !existed {
                record_missing_parents(&dir, &mut state.created_parents)
                    .map_err(|source| io_error(&dir, source))?;
                fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
            }
            state.known_dirs.insert(dir.clone());
        }

        let (temp, mut file) = create_temp(&dir)?;
        let header = format!("{} {}\0", ty.as_str(), body.len());
        if let Err(source) = write_zlib_object(&mut file, header.as_bytes(), body) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(io_error(&temp, source));
        }
        drop(file);

        state.touched_dirs.insert(dir);
        state.staged_ids.insert(id.clone(), (ty, temp.clone()));
        state.staged.push(StagedObject { temp, target });
        Ok(id)
    }

    /// Returns `Ok(true)` if `id` is staged with type `expected`, `Ok(false)` if not staged,
    /// or `Err(CliError::GitData)` if staged with a different object type.
    pub(crate) fn staged_exists(
        &self,
        id: &GitId,
        expected: GitObjectType,
    ) -> Result<bool, CliError> {
        match self.state.borrow().staged_ids.get(id).map(|(ty, _)| *ty) {
            Some(kind) if kind == expected => Ok(true),
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during export",
            )),
            None => Ok(false),
        }
    }

    /// Reads and decompresses a staged object if `id` is awaiting [`flush`](Self::flush).
    pub(crate) fn read_staged(
        &self,
        id: &GitId,
        expected: GitObjectType,
    ) -> Result<Option<Vec<u8>>, CliError> {
        let Some((ty, temp)) = self.state.borrow().staged_ids.get(id).cloned() else {
            return Ok(None);
        };
        if ty != expected {
            return Err(CliError::GitData(
                "unexpected Git object type during export",
            ));
        }
        let compressed = fs::read(&temp).map_err(|source| io_error(&temp, source))?;
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib(&compressed)
            .map_err(|_| CliError::GitData("corrupt staged loose Git object"))?;
        let nul = raw
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(CliError::GitData(
                "missing header in staged loose Git object",
            ))?;
        let body = raw
            .get(nul.saturating_add(1)..)
            .ok_or(CliError::GitData("truncated staged loose Git object"))?
            .to_vec();
        Ok(Some(body))
    }

    /// Publishes all staged objects and executes a two-phase durability barrier
    /// so payloads and directory entries are durable before refs or crash
    /// markers reference them.
    pub fn flush(&self) -> Result<(), CliError> {
        let (staged, touched_dirs, created_parents) = {
            let mut state = self.state.borrow_mut();
            let staged = std::mem::take(&mut state.staged);
            state.staged_ids.clear();
            let touched_dirs = std::mem::take(&mut state.touched_dirs);
            let created_parents = std::mem::take(&mut state.created_parents);
            (staged, touched_dirs, created_parents)
        };

        if staged.is_empty() && touched_dirs.is_empty() && created_parents.is_empty() {
            return Ok(());
        }

        #[cfg(any(test, debug_assertions))]
        for dir in touched_dirs.iter().chain(created_parents.iter()) {
            pqvcs_cli_core::repo::dir_flush_log::record(dir);
        }

        #[cfg(target_os = "linux")]
        {
            let objects_handle = match File::open(&self.objects_dir) {
                Ok(handle) => handle,
                Err(source) => {
                    cleanup_staged(staged);
                    return Err(io_error(&self.objects_dir, source));
                }
            };

            // Phase 1: make all staged payloads durable before publishing.
            match syncfs_dir(&objects_handle) {
                Ok(()) => {
                    // Phase 2: publish all staged files, then sync directory entries.
                    publish_staged(staged)?;
                    match syncfs_dir(&objects_handle) {
                        Ok(()) => Ok(()),
                        Err(err) if is_syncfs_unsupported(&err) => {
                            flush_dirs_fallback(&touched_dirs, &created_parents)
                        }
                        Err(err) => Err(io_error(&self.objects_dir, err)),
                    }
                }
                Err(err) if is_syncfs_unsupported(&err) => {
                    if let Err(sync_err) = sync_files_parallel(&staged) {
                        cleanup_staged(staged);
                        return Err(sync_err);
                    }
                    publish_staged(staged)?;
                    flush_dirs_fallback(&touched_dirs, &created_parents)
                }
                Err(err) => {
                    cleanup_staged(staged);
                    Err(io_error(&self.objects_dir, err))
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            if let Err(sync_err) = sync_files_parallel(&staged) {
                cleanup_staged(staged);
                return Err(sync_err);
            }
            publish_staged(staged)?;
            flush_dirs_fallback(&touched_dirs, &created_parents)
        }
    }
}

impl Drop for LooseWriter {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        state.staged_ids.clear();
        for item in state.staged.drain(..) {
            let _ = fs::remove_file(&item.temp);
        }
    }
}

fn cleanup_staged(staged: impl IntoIterator<Item = StagedObject>) {
    for item in staged {
        let _ = fs::remove_file(&item.temp);
    }
}

fn publish_staged(staged: Vec<StagedObject>) -> Result<(), CliError> {
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let published = match fs::hard_link(&item.temp, &item.target) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(source) => Err(io_error(&item.target, source)),
        };
        // Temporary-file cleanup is best effort: it does not change whether
        // publication happened, and a stale temporary object is not armed.
        let _ = fs::remove_file(&item.temp);
        if let Err(err) = published {
            cleanup_staged(iter);
            return Err(err);
        }
    }
    Ok(())
}

fn sync_staged_file(path: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    let res = File::open(path).and_then(|file| file.sync_data());
    #[cfg(windows)]
    let res = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.sync_data());
    res.map_err(|source| io_error(path, source))
}

fn sync_files_parallel(staged: &[StagedObject]) -> Result<(), CliError> {
    if staged.len() <= 1 {
        for item in staged {
            sync_staged_file(&item.temp)?;
        }
        return Ok(());
    }
    let workers = staged.len().min(MAX_SYNC_WORKERS);
    let next = AtomicUsize::new(0);
    let first_err: Mutex<Option<CliError>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if first_err
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_some()
                {
                    break;
                }
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = staged.get(idx) else {
                    break;
                };
                if let Err(err) = sync_staged_file(&item.temp) {
                    let mut guard = first_err
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(err);
                    }
                    break;
                }
            });
        }
    });
    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn flush_dirs_parallel(dirs: &[&Path]) -> Result<(), CliError> {
    if dirs.len() <= 1 {
        for &dir in dirs {
            flush_dir_raw(dir)?;
        }
        return Ok(());
    }
    let workers = dirs.len().min(MAX_SYNC_WORKERS);
    let next = AtomicUsize::new(0);
    let first_err: Mutex<Option<CliError>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if first_err
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_some()
                {
                    break;
                }
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(&dir) = dirs.get(idx) else {
                    break;
                };
                if let Err(err) = flush_dir_raw(dir) {
                    let mut guard = first_err
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.is_none() {
                        *guard = Some(err);
                    }
                    break;
                }
            });
        }
    });
    if let Some(err) = first_err
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(err);
    }
    Ok(())
}

#[cfg(unix)]
fn flush_dirs_fallback(
    touched_dirs: &BTreeSet<PathBuf>,
    created_parents: &BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    let touched: Vec<&Path> = touched_dirs.iter().map(PathBuf::as_path).collect();
    flush_dirs_parallel(&touched)?;

    // Flush lazily created parent directories deepest-first so each newly
    // created subdirectory entry is durable in its parent after its own entries.
    let mut parents: Vec<&Path> = created_parents.iter().map(PathBuf::as_path).collect();
    parents.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    let mut idx = 0;
    while let Some(&first) = parents.get(idx) {
        let depth = first.components().count();
        let mut end = idx.saturating_add(1);
        while parents
            .get(end)
            .is_some_and(|dir| dir.components().count() == depth)
        {
            end = end.saturating_add(1);
        }
        if let Some(level) = parents.get(idx..end) {
            flush_dirs_parallel(level)?;
        }
        idx = end;
    }
    Ok(())
}

#[cfg(not(unix))]
fn flush_dirs_fallback(
    _touched_dirs: &BTreeSet<PathBuf>,
    _created_parents: &BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    Ok(())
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
        fail_on_call: Option<(usize, i32)>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    pub(super) fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    pub(super) fn fail_on_call_with_errno(call_index: usize, errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_on_call = Some((call_index, errno));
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
            if let Some((target, errno)) = state.fail_on_call {
                if target == current {
                    state.fail_on_call = None;
                    return Err(io::Error::from_raw_os_error(errno));
                }
            }
            Ok(())
        })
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

fn write_zlib_object(out: &mut impl Write, header: &[u8], body: &[u8]) -> io::Result<()> {
    let mut raw = Vec::with_capacity(header.len().saturating_add(body.len()));
    raw.extend_from_slice(header);
    raw.extend_from_slice(body);
    let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&raw, ZLIB_FAST_LEVEL);
    out.write_all(&compressed)
}

/// Reads the complete stored file (including all manifest chunks) for clean conversion.
pub fn read_blob_source(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, CliError> {
    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    Ok(read_file(store, id)?)
}

const CAT_FILE_HEADER_LIMIT: usize = 128;
const CAT_FILE_OBJECT_LIMIT: u64 = 256 * 1024 * 1024;

#[cfg(test)]
std::thread_local! {
    static CAT_FILE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_BLOB_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_cat_file_read(kind: GitObjectType) {
    match kind {
        GitObjectType::Tree => {
            CAT_FILE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
        }
        GitObjectType::Blob => {
            CAT_FILE_BLOB_READS.with(|count| count.set(count.get().saturating_add(1)));
        }
        _ => {}
    }
}

/// Resets and returns `(tree_reads, blob_reads)` recorded by [`CatFile::read`]
/// on the current thread.
#[cfg(test)]
pub(in crate::git) fn take_cat_file_read_counts() -> (usize, usize) {
    let trees = CAT_FILE_TREE_READS.with(|count| count.replace(0));
    let blobs = CAT_FILE_BLOB_READS.with(|count| count.replace(0));
    (trees, blobs)
}

/// A reader backed by a single Git cat-file batch process.
#[derive(Debug)]
pub struct CatFile {
    batch: Batch,
}

impl CatFile {
    /// Starts one Git child for all reads through this reader.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])?;
        Ok(Self { batch })
    }

    pub(crate) fn start_without_replacements(git: &Git) -> Result<Self, CliError> {
        let batch = git.batch(&[
            OsStr::new("--no-replace-objects"),
            OsStr::new("cat-file"),
            OsStr::new("--batch"),
        ])?;
        Ok(Self { batch })
    }

    /// Reads an object's type and body, or returns `None` if it is missing.
    ///
    /// Drop this reader after an error, since the batch stream may not be aligned.
    pub fn read(&mut self, id: &GitId) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let hex = hex::encode(id.bytes());
        writeln!(self.batch, "{hex}")
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send cat-file request"))?;
        let response = read_cat_file_response(&mut self.batch, hex.as_bytes())?;
        #[cfg(test)]
        if let Some((kind, _)) = &response {
            record_cat_file_read(*kind);
        }
        Ok(response)
    }
}

/// Whether `id` is present as a loose object file, without starting `git cat-file`.
/// Packed objects return `false` here and are checked through Git.
pub(crate) fn loose_object_exists(git: &Git, id: &GitId) -> bool {
    let hex = hex::encode(id.bytes());
    let Some((shard, name)) = hex.split_at_checked(2) else {
        return false;
    };
    fs::metadata(git.git_dir().join("objects").join(shard).join(name)).is_ok()
}

/// An object-existence checker backed by a single Git `cat-file --batch-check` process.
#[derive(Debug)]
pub struct CatFileCheck {
    batch: Batch,
}

impl CatFileCheck {
    /// Starts one Git child for all existence checks through this checker.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch-check")])?;
        Ok(Self { batch })
    }

    /// Returns an object's type if it exists in Git, or `None` if it is missing.
    ///
    /// Drop this checker after an error, since the batch stream may not be aligned.
    pub fn check(&mut self, id: &GitId) -> Result<Option<GitObjectType>, CliError> {
        let hex = hex::encode(id.bytes());
        writeln!(self.batch, "{hex}")
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send cat-file request"))?;
        read_cat_file_check_response(&mut self.batch, hex.as_bytes())
    }
}

fn read_cat_file_header(input: &mut impl BufRead) -> Result<Vec<u8>, CliError> {
    let mut header = Vec::with_capacity(CAT_FILE_HEADER_LIMIT);
    let read = Read::take(&mut *input, CAT_FILE_HEADER_LIMIT as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| CliError::GitData("incomplete cat-file header"))?;
    if header.last() == Some(&b'\n') {
        header.pop();
        return Ok(header);
    }
    if read == CAT_FILE_HEADER_LIMIT {
        return Err(CliError::GitData("cat-file header exceeds size limit"));
    }
    Err(CliError::GitData("incomplete cat-file header"))
}

fn parse_cat_file_header(
    header: &[u8],
    requested_hex: &[u8],
) -> Result<Option<(GitObjectType, u64)>, CliError> {
    let (hex, rest) =
        split_field(header, b' ').ok_or(CliError::GitData("malformed cat-file header"))?;
    if hex != requested_hex {
        return Err(CliError::GitData(
            "cat-file object ID did not match request",
        ));
    }
    if rest == b"missing" {
        return Ok(None);
    }
    let (ty, size) =
        split_field(rest, b' ').ok_or(CliError::GitData("malformed cat-file header"))?;
    let ty = match ty {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => return Err(CliError::GitData("unknown cat-file object type")),
    };
    let size = std::str::from_utf8(size)
        .ok()
        .filter(|size| size.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|size| size.parse::<u64>().ok())
        .ok_or(CliError::GitData(
            "invalid or oversized cat-file object size",
        ))?;
    Ok(Some((ty, size)))
}

fn read_cat_file_check_response(
    input: &mut impl BufRead,
    requested_hex: &[u8],
) -> Result<Option<GitObjectType>, CliError> {
    let header = read_cat_file_header(input)?;
    Ok(parse_cat_file_header(&header, requested_hex)?.map(|(ty, _)| ty))
}

fn read_cat_file_response(
    input: &mut impl BufRead,
    requested_hex: &[u8],
) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
    let header = read_cat_file_header(input)?;
    let Some((ty, size)) = parse_cat_file_header(&header, requested_hex)? else {
        return Ok(None);
    };
    if size > CAT_FILE_OBJECT_LIMIT {
        return Err(CliError::GitData(
            "invalid or oversized cat-file object size",
        ));
    }
    let capacity = usize::try_from(size)
        .map_err(|_| CliError::GitData("invalid or oversized cat-file object size"))?;

    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    let mut body = Vec::with_capacity(capacity);
    let mut contents = Read::take(&mut *input, size);
    contents
        .read_to_end(&mut body)
        .map_err(|_| CliError::GitData("could not read cat-file object body"))?;
    if contents.limit() != 0 {
        return Err(CliError::GitData("truncated cat-file object body"));
    }
    let mut terminator = [0];
    input
        .read_exact(&mut terminator)
        .map_err(|_| CliError::GitData("missing cat-file object terminator"))?;
    if terminator != *b"\n" {
        return Err(CliError::GitData("invalid cat-file object terminator"));
    }
    Ok(Some((ty, body)))
}

/// An entry in a Git tree.
#[derive(Debug, Clone)]
pub struct GitTreeEntry {
    /// The entry's Git mode.
    pub mode: u64,
    /// The entry name as raw bytes.
    pub name: Vec<u8>,
    /// The object named by the entry.
    pub id: GitId,
}

/// Inputs to a newly exported Git commit.
#[derive(Debug)]
pub struct NewCommit {
    /// The root Git tree.
    pub tree: GitId,
    /// Parent commits in Revision parent order.
    pub parents: Vec<GitId>,
    /// The resolved author and committer name (configured or fallback).
    pub name: Vec<u8>,
    /// The resolved author and committer email (configured or fallback).
    pub email: Vec<u8>,
    /// The Change's UTC time in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// The Change_ID to render in the `ord-change` header.
    pub change_id: ChangeId,
    /// The Change description, copied verbatim as the commit message.
    pub message: Vec<u8>,
    /// Optional signer Key_ID to append as an advisory `Ord-Signer` Git trailer.
    pub ord_signer: Option<KeyId>,
    /// Optional agent run ID to append as an advisory `Ord-Agent-Run` Git trailer.
    pub ord_agent_run: Option<Vec<u8>>,
}

impl GitTreeEntry {
    fn sort_name(&self) -> impl Iterator<Item = u8> + '_ {
        let directory = self.mode & 0o170000 == 0o040000;
        self.name.iter().copied().chain(directory.then_some(b'/'))
    }
}

fn valid_tree_name(name: &[u8]) -> bool {
    !name.is_empty() && !name.contains(&b'/') && !name.contains(&0)
}

/// Encodes a tree body in Git tree order without changing the input slice.
pub fn tree_body(entries: &[GitTreeEntry]) -> Result<Vec<u8>, CliError> {
    let format = entries.first().map(|entry| entry.id.format());
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_by(|left, right| left.sort_name().cmp(right.sort_name()));
    let mut body = Vec::new();
    for entry in sorted {
        if !valid_tree_name(&entry.name) {
            return Err(CliError::GitData("tree entry name"));
        }
        if Some(entry.id.format()) != format {
            return Err(CliError::GitData("tree entry object format"));
        }
        if entry.mode > u64::from(u32::MAX) {
            return Err(CliError::GitData("tree entry mode"));
        }
        body.extend_from_slice(format!("{:o} ", entry.mode).as_bytes());
        body.extend_from_slice(&entry.name);
        body.push(0);
        body.extend_from_slice(entry.id.bytes());
    }
    Ok(body)
}

fn split_field(input: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let position = input.iter().position(|&byte| byte == delimiter)?;
    let (field, rest) = input.split_at_checked(position)?;
    Some((field, rest.get(1..)?))
}

/// Parses the tree body without applying Ordinality's mode or name policy.
pub fn parse_tree(format: ObjectFormat, mut body: &[u8]) -> Result<Vec<GitTreeEntry>, CliError> {
    let mut entries = Vec::new();
    while !body.is_empty() {
        let (mode, rest) = split_field(body, b' ').ok_or(CliError::GitData("tree entry mode"))?;
        if !mode.iter().all(|&byte| matches!(byte, b'0'..=b'7')) {
            return Err(CliError::GitData("tree entry mode"));
        }
        let mode = std::str::from_utf8(mode)
            .ok()
            .and_then(|mode| u32::from_str_radix(mode, 8).ok())
            .ok_or(CliError::GitData("tree entry mode"))?;
        let (name, rest) = split_field(rest, 0).ok_or(CliError::GitData("tree entry name"))?;
        if !valid_tree_name(name) {
            return Err(CliError::GitData("tree entry name"));
        }
        let (raw_id, tail) = rest
            .split_at_checked(format.digest_len())
            .ok_or(CliError::GitData("truncated tree entry object ID"))?;
        let id =
            GitId::new(format, raw_id).map_err(|_| CliError::GitData("tree entry object ID"))?;
        entries.push(GitTreeEntry {
            mode: u64::from(mode),
            name: name.to_vec(),
            id,
        });
        body = tail;
    }
    Ok(entries)
}

fn valid_identity_field(field: &[u8]) -> bool {
    !field.is_empty()
        && !field
            .iter()
            .any(|&byte| matches!(byte, 0 | b'\n' | b'\r' | b'<' | b'>'))
}

/// Builds a commit body with a `ord-change` header and the exact message bytes.
pub fn commit_body(commit: &NewCommit) -> Result<Vec<u8>, CliError> {
    if !valid_identity_field(&commit.name) || !valid_identity_field(&commit.email) {
        return Err(CliError::GitData("commit identity"));
    }
    let mut body = format!("tree {}\n", hex::encode(commit.tree.bytes())).into_bytes();
    for parent in &commit.parents {
        if parent.format() != commit.tree.format() {
            return Err(CliError::GitData("commit parent object format"));
        }
        body.extend_from_slice(format!("parent {}\n", hex::encode(parent.bytes())).as_bytes());
    }

    let seconds = Duration::from_millis(commit.time_ms).as_secs();
    let date = format!("> {seconds} +0000\n");
    for role in ["author ", "committer "] {
        body.extend_from_slice(role.as_bytes());
        body.extend_from_slice(&commit.name);
        body.extend_from_slice(b" <");
        body.extend_from_slice(&commit.email);
        body.extend_from_slice(date.as_bytes());
    }
    body.extend_from_slice(format!("ord-change {}\n\n", commit.change_id.render()).as_bytes());
    append_message_with_trailers(
        &mut body,
        &commit.message,
        commit.ord_signer,
        commit.ord_agent_run.as_deref(),
    );
    Ok(body)
}

/// Returns whether `line` (without trailing newline) has the syntax of a Git
/// trailer (`Token: value`, where `Token` is ASCII alphanumeric or `-`).
fn is_git_trailer_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let Some(token) = line.get(..colon) else {
        return false;
    };
    let Some(rest) = line.get(colon.saturating_add(1)..) else {
        return false;
    };
    !token.is_empty()
        && token
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && rest.starts_with(b" ")
}

/// Appends `message` to `body`, adding advisory `Ord-Signer` and
/// `Ord-Agent-Run` Git trailers when present using standard Git trailer
/// spacing without duplicating trailers already present in a trailing block.
///
/// When both `ord_signer` and `ord_agent_run` are `None`, `message` is copied
/// byte-for-byte unchanged.
fn append_message_with_trailers(
    body: &mut Vec<u8>,
    message: &[u8],
    ord_signer: Option<KeyId>,
    ord_agent_run: Option<&[u8]>,
) {
    let mut wanted: Vec<Vec<u8>> = Vec::new();
    if let Some(signer) = ord_signer {
        wanted.push(format!("Ord-Signer: {}", hex::encode(signer.as_bytes())).into_bytes());
    }
    if let Some(run) = ord_agent_run {
        wanted.push(format!("Ord-Agent-Run: {}", hex::encode(run)).into_bytes());
    }
    if wanted.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    // Strip trailing LF/CR bytes only to inspect the final paragraph.
    let trimmed_end = message
        .iter()
        .rposition(|&b| b != b'\n' && b != b'\r')
        .map_or(0, |idx| idx.saturating_add(1));
    let trimmed = message.get(..trimmed_end).unwrap_or(&[]);

    if trimmed.is_empty() {
        for trailer in &wanted {
            body.extend_from_slice(trailer);
            body.push(b'\n');
        }
        return;
    }

    // Find the last paragraph (lines after the last blank line).
    let last_para_start = trimmed
        .windows(2)
        .rposition(|w| w == b"\n\n")
        .map_or(0, |pos| pos.saturating_add(2));
    let last_para = trimmed.get(last_para_start..).unwrap_or(trimmed);
    let para_lines: Vec<&[u8]> = last_para
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect();
    let ends_with_trailers =
        !para_lines.is_empty() && para_lines.iter().all(|line| is_git_trailer_line(line));

    let missing: Vec<&[u8]> = if ends_with_trailers {
        wanted
            .iter()
            .map(Vec::as_slice)
            .filter(|trailer| !para_lines.contains(trailer))
            .collect()
    } else {
        wanted.iter().map(Vec::as_slice).collect()
    };

    if missing.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    body.extend_from_slice(trimmed);
    if ends_with_trailers {
        body.push(b'\n');
    } else {
        body.extend_from_slice(b"\n\n");
    }
    for trailer in missing {
        body.extend_from_slice(trailer);
        body.push(b'\n');
    }
}

#[cfg(test)]
mod tests;
