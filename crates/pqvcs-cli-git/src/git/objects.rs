//! Git loose object writes, batch reads and object body formats.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::ObjectStore;

use super::binary::{Batch, Git};
use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

/// Minimum number of staged loose objects on Linux before [`LooseWriter::flush`]
/// switches from per-file [`File::sync_data`] + targeted [`flush_dir`] to
/// two-phase `syncfs(2)`. Matches [`pqvcs_kernel::store::fs`].
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub const LINUX_SYNCFS_THRESHOLD: usize = 4;

/// Maximum number of staged loose objects held open before flushing a chunk on
/// non-Linux platforms, keeping open file descriptors well below OS limits.
#[cfg(not(target_os = "linux"))]
const BATCH_CHUNK_SIZE: usize = 64;

#[derive(Debug)]
struct StagedObject {
    ty: GitObjectType,
    temp: PathBuf,
    target: PathBuf,
    file: Option<File>,
}

#[derive(Debug, Default)]
struct WriterState {
    staged: Vec<StagedObject>,
    staged_by_id: HashMap<GitId, usize>,
    known_dirs: HashSet<PathBuf>,
    /// Object shard directories (and their parents when a shard is new) whose
    /// entries this writer has published or relied on. They are flushed in
    /// one batch by [`LooseWriter::flush`], before refs or a crash marker may
    /// depend on the objects.
    pending_dirs: BTreeSet<PathBuf>,
}

/// A writer of loose Git objects for one object format.
///
/// Objects written with [`write`](Self::write) are staged in temporary files
/// until [`flush`](Self::flush) syncs and publishes them in a single batch.
/// Dropping a writer with uncommitted staged objects deletes their temporary
/// files.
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

    /// Returns `true` when every staged object has released its retained file handle.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn all_staged_files_released(&self) -> bool {
        self.state
            .borrow()
            .staged
            .iter()
            .all(|item| item.file.is_none())
    }

    /// Stages an object in a temporary file and returns its ID without
    /// replacing an existing object. Call [`flush`](Self::flush) to sync and
    /// publish staged objects before refs or crash markers depend on them.
    pub fn write(&self, ty: GitObjectType, body: &[u8]) -> Result<GitId, CliError> {
        let id = git_object_id(self.format, ty, body);
        let mut state = self.state.borrow_mut();
        if state.staged_by_id.contains_key(&id) {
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
            .map_err(|source| CliError::io(target.as_path(), source))?
        {
            // The bytes were made durable by whoever published this object;
            // what this writer must still confirm before depending on it is
            // the directory entry. That barrier is deferred to `flush`.
            state.pending_dirs.insert(dir);
            return Ok(id);
        }

        if !state.known_dirs.contains(&dir) {
            let objects_existed = self.objects_dir.is_dir();
            let shard_existed = dir.is_dir();
            fs::create_dir_all(&dir).map_err(|source| CliError::io(dir.as_path(), source))?;
            if !objects_existed {
                if let Some(parent) = self.objects_dir.parent() {
                    state.pending_dirs.insert(parent.to_path_buf());
                }
                state.pending_dirs.insert(self.objects_dir.clone());
            } else if !shard_existed {
                state.pending_dirs.insert(self.objects_dir.clone());
            }
            state.known_dirs.insert(dir.clone());
        }

        let (temp, mut file) = create_temp(&dir)?;
        let header = format!("{} {}\0", ty.as_str(), body.len());
        if let Err(source) = write_stored_zlib(&mut file, header.as_bytes(), body) {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(temp.as_path(), source));
        }

        state.pending_dirs.insert(dir);

        #[cfg(target_os = "linux")]
        {
            let next_len = state.staged.len().saturating_add(1);
            let retained = if next_len < LINUX_SYNCFS_THRESHOLD {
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
            let idx = state.staged.len();
            state.staged_by_id.insert(id.clone(), idx);
            state.staged.push(StagedObject {
                ty,
                temp,
                target,
                file: retained,
            });
        }
        #[cfg(not(target_os = "linux"))]
        {
            let idx = state.staged.len();
            state.staged_by_id.insert(id.clone(), idx);
            state.staged.push(StagedObject {
                ty,
                temp,
                target,
                file: Some(file),
            });
            if state.staged.len() >= BATCH_CHUNK_SIZE {
                let staged = std::mem::take(&mut state.staged);
                state.staged_by_id.clear();
                sync_and_publish_staged(staged)?;
            }
        }
        Ok(id)
    }

    /// Returns the object type if `id` is currently staged in this writer.
    pub(crate) fn contains_staged(&self, id: &GitId) -> Option<GitObjectType> {
        let state = self.state.borrow();
        let &idx = state.staged_by_id.get(id)?;
        state.staged.get(idx).map(|item| item.ty)
    }

    /// Reads an object's type and uncompressed body if `id` is currently staged
    /// in this writer (not yet published to its final loose path).
    pub(crate) fn read_staged(
        &self,
        id: &GitId,
    ) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let (ty, temp) = {
            let state = self.state.borrow();
            let Some(&idx) = state.staged_by_id.get(id) else {
                return Ok(None);
            };
            let Some(item) = state.staged.get(idx) else {
                return Ok(None);
            };
            (item.ty, item.temp.clone())
        };
        let raw = fs::read(&temp).map_err(|source| CliError::io(temp.as_path(), source))?;
        let (decoded_ty, body) = decode_stored_zlib_object(&raw)?;
        if decoded_ty != ty {
            return Err(CliError::GitData("staged loose object type mismatch"));
        }
        Ok(Some((decoded_ty, body)))
    }

    /// Syncs and publishes all staged objects and flushes the directory entries
    /// of every object this writer published or relied on since the last
    /// successful flush. On error the pending directory set is retained, so a
    /// retry still performs the complete barrier.
    pub fn flush(&self) -> Result<(), CliError> {
        let mut state = self.state.borrow_mut();
        if state.staged.is_empty() && state.pending_dirs.is_empty() {
            return Ok(());
        }
        let staged = std::mem::take(&mut state.staged);
        state.staged_by_id.clear();

        #[cfg(target_os = "linux")]
        if staged.len() >= LINUX_SYNCFS_THRESHOLD {
            let objects_dir = match File::open(&self.objects_dir) {
                Ok(dir) => dir,
                Err(source) => {
                    cleanup_staged(staged);
                    return Err(CliError::io(self.objects_dir.as_path(), source));
                }
            };
            match syncfs_objects_dir(&objects_dir) {
                Ok(()) => {}
                Err(source) if is_syncfs_unsupported(&source) => {
                    sync_and_publish_staged(staged)?;
                    return flush_pending_dirs(&mut state.pending_dirs);
                }
                Err(source) => {
                    cleanup_staged(staged);
                    return Err(CliError::io(self.objects_dir.as_path(), source));
                }
            }
            publish_staged_objects(staged)?;
            return match syncfs_objects_dir(&objects_dir) {
                Ok(()) => {
                    state.pending_dirs.clear();
                    Ok(())
                }
                Err(source) if is_syncfs_unsupported(&source) => {
                    flush_pending_dirs(&mut state.pending_dirs)
                }
                Err(source) => Err(CliError::io(self.objects_dir.as_path(), source)),
            };
        }

        sync_and_publish_staged(staged)?;
        flush_pending_dirs(&mut state.pending_dirs)
    }
}

impl Drop for LooseWriter {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        state.staged_by_id.clear();
        cleanup_staged(state.staged.drain(..));
    }
}

fn cleanup_staged(items: impl IntoIterator<Item = StagedObject>) {
    for item in items {
        drop(item.file);
        let _ = fs::remove_file(&item.temp);
    }
}

fn sync_staged_file(file: &File) -> io::Result<()> {
    #[cfg(debug_assertions)]
    sync_data_hook::before_call()?;
    file.sync_data()
}

fn sync_and_publish_staged(staged: Vec<StagedObject>) -> Result<(), CliError> {
    if staged.is_empty() {
        return Ok(());
    }
    for item in &staged {
        let sync_res = match item.file.as_ref() {
            Some(file) => sync_staged_file(file),
            None => File::open(&item.temp).and_then(|file| sync_staged_file(&file)),
        };
        if let Err(source) = sync_res {
            let temp = item.temp.clone();
            cleanup_staged(staged);
            return Err(CliError::io(temp, source));
        }
    }
    publish_staged_objects(staged)
}

fn publish_staged_objects(staged: Vec<StagedObject>) -> Result<(), CliError> {
    let mut iter = staged.into_iter();
    while let Some(item) = iter.next() {
        let StagedObject {
            temp, target, file, ..
        } = item;
        drop(file);
        let published = match fs::hard_link(&temp, &target) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(source) => Err(CliError::io(target.as_path(), source)),
        };
        // Temporary-file cleanup is best effort: it does not change whether
        // publication happened, and a stale temporary object is not armed.
        let _ = fs::remove_file(&temp);
        if let Err(err) = published {
            cleanup_staged(iter);
            return Err(err);
        }
    }
    Ok(())
}

fn flush_pending_dirs(pending_dirs: &mut BTreeSet<PathBuf>) -> Result<(), CliError> {
    let mut dirs: Vec<PathBuf> = pending_dirs.iter().cloned().collect();
    dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
    for dir in &dirs {
        flush_dir(dir)?;
    }
    pending_dirs.clear();
    Ok(())
}

#[cfg(target_os = "linux")]
fn syncfs_objects_dir(dir: &File) -> io::Result<()> {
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

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod sync_data_hook {
    use std::cell::Cell;
    use std::io;

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[doc(hidden)]
    pub fn reset() {
        CALLS.with(|c| c.set(0));
    }

    #[doc(hidden)]
    pub fn take_count() -> usize {
        CALLS.with(|c| c.replace(0))
    }

    pub(super) fn before_call() -> io::Result<()> {
        CALLS.with(|c| c.set(c.get().saturating_add(1)));
        Ok(())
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
        fail_errno: Option<i32>,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    #[doc(hidden)]
    pub fn reset() {
        STATE.with(|s| *s.borrow_mut() = State::default());
    }

    #[doc(hidden)]
    pub fn fail_with_errno(errno: i32) {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = 0;
            state.fail_errno = Some(errno);
        });
    }

    #[doc(hidden)]
    pub fn take_count() -> usize {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            let calls = state.calls;
            state.calls = 0;
            state.fail_errno = None;
            calls
        })
    }

    pub(super) fn before_call() -> io::Result<()> {
        STATE.with(|s| {
            let mut state = s.borrow_mut();
            state.calls = state.calls.saturating_add(1);
            if let Some(errno) = state.fail_errno {
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok(())
        })
    }
}

fn decode_stored_zlib_object(raw: &[u8]) -> Result<(GitObjectType, Vec<u8>), CliError> {
    let mut rest = raw
        .strip_prefix(&[0x78, 0x01])
        .ok_or(CliError::GitData("invalid staged zlib header"))?;
    let mut inflated = Vec::new();
    loop {
        let Some((&[flag, len_lo, len_hi, nlen_lo, nlen_hi], tail)) = rest.split_first_chunk::<5>()
        else {
            return Err(CliError::GitData("truncated staged zlib block"));
        };
        if flag > 1 {
            return Err(CliError::GitData("invalid staged zlib block flag"));
        }
        let len = u16::from_le_bytes([len_lo, len_hi]);
        if u16::from_le_bytes([nlen_lo, nlen_hi]) != !len {
            return Err(CliError::GitData("corrupt staged zlib block length"));
        }
        let Some((block, next)) = tail.split_at_checked(usize::from(len)) else {
            return Err(CliError::GitData("truncated staged zlib payload"));
        };
        inflated.extend_from_slice(block);
        rest = next;
        if flag == 1 {
            break;
        }
    }
    if rest.len() != 4 {
        return Err(CliError::GitData("invalid staged zlib trailer"));
    }
    let (header, body) =
        split_field(&inflated, 0).ok_or(CliError::GitData("malformed staged object header"))?;
    let (ty_bytes, size_bytes) =
        split_field(header, b' ').ok_or(CliError::GitData("malformed staged object header"))?;
    let ty = match ty_bytes {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => return Err(CliError::GitData("unknown staged object type")),
    };
    let size = std::str::from_utf8(size_bytes)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or(CliError::GitData("malformed staged object size"))?;
    if body.len() != size {
        return Err(CliError::GitData("staged object size mismatch"));
    }
    Ok((ty, body.to_vec()))
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), CliError> {
    temp_name::create_temp_file(dir, |suffix| format!("tmp_obj_{suffix}"))
        .map_err(|(path, source)| CliError::io(path, source))
}

fn write_stored_zlib(out: &mut impl Write, header: &[u8], body: &[u8]) -> io::Result<()> {
    const ADLER_MODULUS: u32 = 65_521;

    // shortcut: objects are stored uncompressed until Git repacks them; add real deflate if loose objects' size matters before gc.
    out.write_all(&[0x78, 0x01])?;
    let mut blocks = std::iter::once(header)
        .chain(body.chunks(usize::from(u16::MAX)))
        .peekable();
    let mut first = 1u32;
    let mut second = 0u32;
    while let Some(block) = blocks.next() {
        let length = u16::try_from(block.len()).map_err(io::Error::other)?;
        let [len_lo, len_hi] = length.to_le_bytes();
        let [nlen_lo, nlen_hi] = (!length).to_le_bytes();
        out.write_all(&[
            u8::from(blocks.peek().is_none()),
            len_lo,
            len_hi,
            nlen_lo,
            nlen_hi,
        ])?;
        out.write_all(block)?;
        for &byte in block {
            first = first
                .wrapping_add(u32::from(byte))
                .wrapping_rem(ADLER_MODULUS);
            second = second.wrapping_add(first).wrapping_rem(ADLER_MODULUS);
        }
    }
    out.write_all(&((second << 16) | first).to_be_bytes())
}

/// Reads the complete stored file (including all manifest chunks) for clean conversion.
pub fn read_blob_source(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, CliError> {
    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    Ok(read_file(store, id)?)
}

#[doc(hidden)]
pub const CAT_FILE_HEADER_LIMIT: usize = 128;
#[doc(hidden)]
pub const CAT_FILE_OBJECT_LIMIT: u64 = 256 * 1024 * 1024;

#[cfg(debug_assertions)]
std::thread_local! {
    static CAT_FILE_STARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_BLOB_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_cat_file_start() {
    CAT_FILE_STARTS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of `CatFile` processes started on the current
/// thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_cat_file_starts() -> usize {
    CAT_FILE_STARTS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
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
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_cat_file_read_counts() -> (usize, usize) {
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
        #[cfg(debug_assertions)]
        record_cat_file_start();
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])?;
        Ok(Self { batch })
    }

    #[doc(hidden)]
    pub fn start_without_replacements(git: &Git) -> Result<Self, CliError> {
        #[cfg(debug_assertions)]
        record_cat_file_start();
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
        #[cfg(debug_assertions)]
        if let Some((kind, _)) = &response {
            record_cat_file_read(*kind);
        }
        Ok(response)
    }
}

/// Whether `id` is present as a loose object file, without starting `git cat-file`.
/// Packed objects return `false` here and are checked through Git.
#[doc(hidden)]
pub fn loose_object_exists(git: &Git, id: &GitId) -> bool {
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

#[doc(hidden)]
pub fn read_cat_file_header(input: &mut impl BufRead) -> Result<Vec<u8>, CliError> {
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

#[doc(hidden)]
pub fn read_cat_file_response(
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
