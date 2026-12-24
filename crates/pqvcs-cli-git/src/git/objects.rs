//! Git loose object writes, batch reads and object body formats.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, not(target_os = "linux")))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::ObjectStore;

use super::binary::{Batch, Git};
use pqvcs_cli_core::repo::flush_dir;
#[cfg(all(unix, not(target_os = "linux")))]
use pqvcs_cli_core::repo::flush_dir_raw;
use pqvcs_cli_core::temp_name;
use pqvcs_cli_core::CliError;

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
const LINUX_SYNCFS_THRESHOLD: usize = 4;

/// Maximum encoded size written through the reusable in-memory scratch buffer
/// before streaming through a `BufWriter` of the same capacity.
const ZLIB_BUFFER_CAP: usize = 64 * 1024;

const ADLER_MODULUS: u32 = 65_521;

/// Largest number of bytes that can be accumulated into `u32` Adler-32 state
/// before a modulo reduction is needed without overflowing (RFC 1950 `NMAX`).
const ADLER_NMAX: usize = 5_552;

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
fn run_bounded_parallel<T: Sync, E: Send>(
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

fn adler32_update(mut first: u32, mut second: u32, data: &[u8]) -> (u32, u32) {
    for chunk in data.chunks(ADLER_NMAX) {
        for &byte in chunk {
            first = first.wrapping_add(u32::from(byte));
            second = second.wrapping_add(first);
        }
        first = first.wrapping_rem(ADLER_MODULUS);
        second = second.wrapping_rem(ADLER_MODULUS);
    }
    (first, second)
}

fn stored_zlib_encoded_len(header_len: usize, body_len: usize) -> usize {
    let body_blocks = body_len.div_ceil(usize::from(u16::MAX));
    let total_blocks = body_blocks.saturating_add(1);
    2usize
        .saturating_add(total_blocks.saturating_mul(5))
        .saturating_add(header_len)
        .saturating_add(body_len)
        .saturating_add(4)
}

fn write_stored_zlib_unbuffered(
    out: &mut impl Write,
    header: &[u8],
    body: &[u8],
) -> io::Result<()> {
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
        (first, second) = adler32_update(first, second, block);
    }
    out.write_all(&((second << 16) | first).to_be_bytes())
}

fn write_stored_zlib_with_buf(
    out: &mut impl Write,
    header: &[u8],
    body: &[u8],
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    let encoded_len = stored_zlib_encoded_len(header.len(), body.len());
    if encoded_len <= ZLIB_BUFFER_CAP {
        scratch.clear();
        if scratch.capacity() < encoded_len {
            scratch.reserve(encoded_len.saturating_sub(scratch.len()));
        }
        write_stored_zlib_unbuffered(scratch, header, body)?;
        return out.write_all(scratch);
    }
    let mut writer = BufWriter::with_capacity(ZLIB_BUFFER_CAP, out);
    write_stored_zlib_unbuffered(&mut writer, header, body)?;
    writer.flush()
}

fn read_stored_zlib(path: &Path) -> io::Result<(GitObjectType, Vec<u8>)> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut zlib_header = [0u8; 2];
    reader.read_exact(&mut zlib_header)?;
    if zlib_header != [0x78, 0x01] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected stored zlib header",
        ));
    }
    let mut raw = Vec::new();
    let mut first = 1u32;
    let mut second = 0u32;
    loop {
        let mut block_header = [0u8; 5];
        reader.read_exact(&mut block_header)?;
        let [bfinal, len_lo, len_hi, nlen_lo, nlen_hi] = block_header;
        if bfinal > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored deflate block header",
            ));
        }
        let len = u16::from_le_bytes([len_lo, len_hi]);
        let nlen = u16::from_le_bytes([nlen_lo, nlen_hi]);
        if nlen != !len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt stored deflate block length",
            ));
        }
        let start = raw.len();
        let new_len = start.saturating_add(usize::from(len));
        raw.resize(new_len, 0);
        if let Some(slice) = raw.get_mut(start..new_len) {
            reader.read_exact(slice)?;
            (first, second) = adler32_update(first, second, slice);
        }
        if bfinal == 1 {
            break;
        }
    }
    let mut trailer = [0u8; 4];
    reader.read_exact(&mut trailer)?;
    let expected_adler = ((second << 16) | first).to_be_bytes();
    if trailer != expected_adler {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stored zlib adler32 mismatch",
        ));
    }
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let header_bytes = raw
        .get(..nul)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing git object header"))?;
    let (ty_bytes, size_bytes) = split_field(header_bytes, b' ')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed git object header"))?;
    let ty = match ty_bytes {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown git object type",
            ));
        }
    };
    let expected_size = std::str::from_utf8(size_bytes)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid git object size"))?;
    let body_start = nul.saturating_add(1);
    let body = raw.split_off(body_start);
    if body.len() != expected_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git object size mismatch",
        ));
    }
    Ok((ty, body))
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
mod tests {
    use super::*;

    impl Scratch {
        fn new() -> Self {
            let random = hex::encode(ChangeId::random().unwrap().0);
            let path =
                pqvcs_cli_core::test_tmp::temp_root().join(format!("sor-git-objects-{random}"));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    struct Scratch(PathBuf);

    #[test]
    fn cat_file_rejects_malformed_and_truncated_output() {
        let id = "1234567890abcdef1234567890abcdef12345678";
        for output in [
            String::new(),
            "x".repeat(CAT_FILE_HEADER_LIMIT),
            format!("{id} missing"),
            format!("{id}\n"),
            format!("{id} missing extra\n"),
            format!("{} missing\n", "0".repeat(id.len())),
            format!("{id} unknown 0\n\n"),
            format!("{id} blob +1\nx\n"),
            format!("{id} blob 1 extra\nx\n"),
            format!("{id} blob 18446744073709551616\n"),
            format!("{id} blob 5\nhi\n"),
            format!("{id} blob 2\nhi"),
            format!("{id} blob 1\nhi\n"),
        ] {
            assert!(
                matches!(
                    read_cat_file_response(&mut output.as_bytes(), id.as_bytes()),
                    Err(CliError::GitData(_))
                ),
                "accepted {output:?}"
            );
        }

        let oversized = format!("{id} blob {}\nbody", CAT_FILE_OBJECT_LIMIT + 1);
        let mut input = oversized.as_bytes();
        assert!(matches!(
            read_cat_file_response(&mut input, id.as_bytes()),
            Err(CliError::GitData(
                "invalid or oversized cat-file object size"
            ))
        ));
        assert_eq!(input, b"body");
    }

    #[test]
    fn cat_file_header_enforces_exact_boundary_limits_and_alignment() {
        let max_body = vec![b'a'; CAT_FILE_HEADER_LIMIT - 1];
        let mut at_limit = max_body.clone();
        at_limit.push(b'\n');
        at_limit.extend_from_slice(b"next");
        let mut input = at_limit.as_slice();
        assert_eq!(read_cat_file_header(&mut input).unwrap(), max_body);
        assert_eq!(input, b"next");

        let exact_limit_no_nl = vec![b'b'; CAT_FILE_HEADER_LIMIT];
        let mut input = exact_limit_no_nl.as_slice();
        assert!(matches!(
            read_cat_file_header(&mut input),
            Err(CliError::GitData("cat-file header exceeds size limit"))
        ));

        let mut over_limit_with_nl = vec![b'c'; CAT_FILE_HEADER_LIMIT];
        over_limit_with_nl.push(b'\n');
        let mut input = over_limit_with_nl.as_slice();
        assert!(matches!(
            read_cat_file_header(&mut input),
            Err(CliError::GitData("cat-file header exceeds size limit"))
        ));

        for truncated in [
            Vec::new(),
            b"truncated".to_vec(),
            vec![b'd'; CAT_FILE_HEADER_LIMIT - 1],
        ] {
            let mut input = truncated.as_slice();
            assert!(
                matches!(
                    read_cat_file_header(&mut input),
                    Err(CliError::GitData("incomplete cat-file header"))
                ),
                "unexpected result for truncated header of len {}",
                truncated.len()
            );
        }
    }

    #[test]
    fn cat_file_does_not_consume_the_next_response() {
        let id = "1234567890abcdef1234567890abcdef12345678";
        let next = format!("{id} missing\n");
        let mut output = format!("{id} tag 3\n").into_bytes();
        output.extend_from_slice(b"\0\n\xff\n");
        output.extend_from_slice(next.as_bytes());
        let mut input = output.as_slice();
        assert_eq!(
            read_cat_file_response(&mut input, id.as_bytes()).unwrap(),
            Some((GitObjectType::Tag, b"\0\n\xff".to_vec()))
        );
        assert_eq!(input, next.as_bytes());
        assert_eq!(
            read_cat_file_response(&mut input, id.as_bytes()).unwrap(),
            None
        );
        assert!(input.is_empty());
    }

    #[test]
    fn loose_object_directory_entries_are_flushed_in_one_batch() {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new(objects.clone(), ObjectFormat::Sha1);
        let body = b"batched object";
        writer.write(GitObjectType::Blob, body).unwrap();
        assert!(
            pqvcs_cli_core::repo::dir_flush_log::take().is_empty(),
            "object publication must defer its directory barrier"
        );

        writer.flush().unwrap();

        let hex = hex::encode(git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, body).bytes());
        let shard = objects.join(&hex[..2]);
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        assert!(
            flushed.contains(&objects),
            "new shard entry was not flushed in {flushed:?}"
        );
        assert!(
            flushed.contains(&shard),
            "object entry was not flushed in {flushed:?}"
        );
    }

    #[test]
    fn cat_file_response_presizes_body_buffer() {
        let id = "1234567890abcdef1234567890abcdef12345678";

        let empty_payload = format!("{id} blob 0\n\n");
        let mut empty_input = empty_payload.as_bytes();
        let (ty, empty_body) = read_cat_file_response(&mut empty_input, id.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(ty, GitObjectType::Blob);
        assert!(empty_body.is_empty());
        assert!(empty_input.is_empty());

        let data = vec![b'z'; 65_536];
        let mut payload = format!("{id} blob {}\n", data.len()).into_bytes();
        payload.extend_from_slice(&data);
        payload.push(b'\n');
        let mut input = payload.as_slice();
        let (ty, body) = read_cat_file_response(&mut input, id.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(ty, GitObjectType::Blob);
        assert_eq!(body, data);
        assert!(body.capacity() >= data.len());
        assert!(input.is_empty());
    }

    fn reference_adler32(data: &[u8]) -> u32 {
        let mut first = 1u32;
        let mut second = 0u32;
        for &byte in data {
            first = first
                .wrapping_add(u32::from(byte))
                .wrapping_rem(ADLER_MODULUS);
            second = second.wrapping_add(first).wrapping_rem(ADLER_MODULUS);
        }
        (second << 16) | first
    }

    fn count_tmp_files(objects_dir: &Path) -> usize {
        let mut count = 0usize;
        let Ok(shards) = fs::read_dir(objects_dir) else {
            return 0;
        };
        for shard in shards.flatten() {
            if !shard.path().is_dir() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(shard.path()) {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("tmp_obj_"))
                    {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    fn loose_path(objects_dir: &Path, id: &GitId) -> PathBuf {
        let hex = hex::encode(id.bytes());
        let (shard, name) = hex.split_at(2);
        objects_dir.join(shard).join(name)
    }

    #[test]
    fn chunked_adler32_matches_reference_across_boundaries() {
        let sizes = [
            0usize,
            1,
            2,
            ADLER_NMAX - 1,
            ADLER_NMAX,
            ADLER_NMAX + 1,
            ADLER_NMAX * 2,
            ADLER_NMAX * 2 + 7,
            usize::from(u16::MAX),
            usize::from(u16::MAX) + 1,
            150_000,
        ];
        for size in sizes {
            // Worst-case all-0xff bytes to exercise the RFC 1950 NMAX overflow boundary.
            let max_payload = vec![0xffu8; size];
            let (first, second) = adler32_update(1, 0, &max_payload);
            assert_eq!(
                (second << 16) | first,
                reference_adler32(&max_payload),
                "0xff mismatch at len {size}"
            );

            // Non-uniform payload.
            let varied: Vec<u8> = (0..size).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
            let (first, second) = adler32_update(1, 0, &varied);
            assert_eq!(
                (second << 16) | first,
                reference_adler32(&varied),
                "varied mismatch at len {size}"
            );
        }
    }

    #[test]
    fn buffered_stored_zlib_uses_single_write_for_small_objects_and_matches_unbuffered() {
        struct CountingWriter {
            writes: usize,
            bytes: Vec<u8>,
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut scratch = Vec::new();
        for body in [
            Vec::new(),
            b"a".to_vec(),
            vec![0xffu8; ADLER_NMAX],
            vec![b'x'; 16 * 1024],
            (0..140_000usize).map(|i| (i & 0xff) as u8).collect(),
        ] {
            let header = format!("blob {}\0", body.len());
            let mut expected = Vec::new();
            write_stored_zlib_unbuffered(&mut expected, header.as_bytes(), &body).unwrap();

            let mut counting = CountingWriter {
                writes: 0,
                bytes: Vec::new(),
            };
            write_stored_zlib_with_buf(&mut counting, header.as_bytes(), &body, &mut scratch)
                .unwrap();
            assert_eq!(counting.bytes, expected);
            if expected.len() <= ZLIB_BUFFER_CAP {
                assert_eq!(
                    counting.writes,
                    1,
                    "small object of len {} should complete in 1 write",
                    body.len()
                );
            }
        }
    }

    #[test]
    fn batched_writer_supports_staged_reads_before_flush_in_both_formats() {
        let large: Vec<u8> = (0..140_000usize).map(|i| (i % 251) as u8).collect();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let scratch = Scratch::new();
            let objects = scratch.0.join("objects");
            let writer = LooseWriter::new_batched(objects.clone(), format);

            let small_id = writer.write(GitObjectType::Blob, b"hello staged").unwrap();
            let large_id = writer.write(GitObjectType::Blob, &large).unwrap();
            let tree_bytes = tree_body(&[GitTreeEntry {
                mode: 0o100644,
                name: b"file.txt".to_vec(),
                id: small_id.clone(),
            }])
            .unwrap();
            let tree_id = writer.write(GitObjectType::Tree, &tree_bytes).unwrap();

            // Writing the same object twice while staged is a no-op.
            assert_eq!(
                writer.write(GitObjectType::Blob, b"hello staged").unwrap(),
                small_id
            );

            // Staged objects are not yet published to their final paths.
            assert!(!loose_path(&objects, &small_id).exists());
            assert!(!loose_path(&objects, &large_id).exists());
            assert!(!loose_path(&objects, &tree_id).exists());

            // Read-your-own-writes works before flush.
            assert_eq!(writer.staged_type(&small_id), Some(GitObjectType::Blob));
            assert_eq!(writer.staged_type(&tree_id), Some(GitObjectType::Tree));
            assert_eq!(
                writer.read_staged(&small_id).unwrap(),
                Some((GitObjectType::Blob, b"hello staged".to_vec()))
            );
            assert_eq!(
                writer.read_staged(&large_id).unwrap(),
                Some((GitObjectType::Blob, large.clone()))
            );
            assert_eq!(
                writer.read_staged(&tree_id).unwrap(),
                Some((GitObjectType::Tree, tree_bytes.clone()))
            );

            writer.flush().unwrap();

            // After flush, objects are published and no temp files remain.
            assert!(loose_path(&objects, &small_id).exists());
            assert!(loose_path(&objects, &large_id).exists());
            assert!(loose_path(&objects, &tree_id).exists());
            assert_eq!(count_tmp_files(&objects), 0);
            assert_eq!(writer.staged_type(&small_id), None);
            assert_eq!(writer.read_staged(&small_id).unwrap(), None);
        }
    }

    #[test]
    fn batched_writer_drop_cleans_up_uncommitted_temp_files() {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let ids: Vec<GitId> = {
            let writer = LooseWriter::new_batched(objects.clone(), ObjectFormat::Sha1);
            (0..6u32)
                .map(|i| {
                    writer
                        .write(GitObjectType::Blob, format!("aborted-{i}").as_bytes())
                        .unwrap()
                })
                .collect()
        };

        assert_eq!(count_tmp_files(&objects), 0);
        for id in &ids {
            assert!(!loose_path(&objects, id).exists());
        }
    }

    #[test]
    fn batched_writer_already_exists_during_hard_link_is_idempotent() {
        let scratch = Scratch::new();
        let objects = scratch.0.join("objects");
        let writer = LooseWriter::new_batched(objects.clone(), ObjectFormat::Sha1);

        let body = b"concurrent object";
        let id = writer.write(GitObjectType::Blob, body).unwrap();
        let target = loose_path(&objects, &id);
        assert!(!target.exists());

        // Simulate a concurrent writer publishing the final path before flush().
        fs::write(&target, b"existing-sentinel").unwrap();

        writer.flush().unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"existing-sentinel");
        assert_eq!(count_tmp_files(&objects), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_phase1_sync_failure_prevents_publication_below_and_at_threshold() {
        // Below threshold: sync_data failure on second staged file prevents publishing any file.
        {
            let scratch = Scratch::new();
            let objects = scratch.0.join("objects");
            let writer = LooseWriter::new_batched(objects.clone(), ObjectFormat::Sha1);
            let id1 = writer.write(GitObjectType::Blob, b"below-1").unwrap();
            let id2 = writer.write(GitObjectType::Blob, b"below-2").unwrap();

            sync_data_hook::fail_on_call(1);
            let err = writer.flush().unwrap_err();
            assert!(matches!(err, CliError::Io { .. }));
            sync_data_hook::reset();

            assert!(!loose_path(&objects, &id1).exists());
            assert!(!loose_path(&objects, &id2).exists());
            assert_eq!(count_tmp_files(&objects), 0);
        }

        // At/above threshold: Phase 1 syncfs failure prevents publishing any file.
        {
            let scratch = Scratch::new();
            let objects = scratch.0.join("objects");
            let writer = LooseWriter::new_batched(objects.clone(), ObjectFormat::Sha1);
            let ids: Vec<GitId> = (0..LINUX_SYNCFS_THRESHOLD)
                .map(|i| {
                    writer
                        .write(GitObjectType::Blob, format!("above-{i}").as_bytes())
                        .unwrap()
                })
                .collect();

            syncfs_hook::fail_on_call(0);
            let err = writer.flush().unwrap_err();
            assert!(matches!(err, CliError::Io { .. }));
            syncfs_hook::reset();

            for id in &ids {
                assert!(!loose_path(&objects, id).exists());
            }
            assert_eq!(count_tmp_files(&objects), 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_batched_flush_uses_sync_data_below_threshold_and_two_syncfs_at_threshold() {
        // Below threshold: uses sync_data, 0 syncfs calls.
        {
            let scratch = Scratch::new();
            let objects = scratch.0.join("objects");
            let writer = LooseWriter::new_batched(objects.clone(), ObjectFormat::Sha1);
            let count = LINUX_SYNCFS_THRESHOLD - 1;
            for i in 0..count {
                writer
                    .write(GitObjectType::Blob, format!("small-batch-{i}").as_bytes())
                    .unwrap();
            }
            sync_data_hook::reset();
            syncfs_hook::reset();
            writer.flush().unwrap();
            assert_eq!(sync_data_hook::take_count(), count);
            assert_eq!(syncfs_hook::take_count(), 0);
            assert_eq!(count_tmp_files(&objects), 0);
        }

        // At/above threshold: uses 2 syncfs calls and 0 sync_data calls.
        {
            let scratch = Scratch::new();
            let objects = scratch.0.join("objects");
            let writer = LooseWriter::new_batched(objects.clone(), ObjectFormat::Sha1);
            for i in 0..(LINUX_SYNCFS_THRESHOLD + 4) {
                writer
                    .write(GitObjectType::Blob, format!("large-batch-{i}").as_bytes())
                    .unwrap();
            }
            sync_data_hook::reset();
            syncfs_hook::reset();
            writer.flush().unwrap();
            assert_eq!(sync_data_hook::take_count(), 0);
            assert_eq!(syncfs_hook::take_count(), 2);
            assert_eq!(count_tmp_files(&objects), 0);
        }
    }

    #[test]
    fn run_bounded_parallel_processes_all_items_and_propagates_errors() {
        let items: Vec<usize> = (0..32).collect();
        let sum = AtomicUsize::new(0);
        run_bounded_parallel(&items, |&n| -> Result<(), &'static str> {
            sum.fetch_add(n, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        assert_eq!(sum.load(Ordering::Relaxed), (0..32).sum::<usize>());

        let err = run_bounded_parallel(&items, |&n| -> Result<(), usize> {
            if n == 7 {
                return Err(7);
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err, 7);
    }
}
