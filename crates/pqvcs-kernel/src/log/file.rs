//! File-backed append-only log storage (Requirements 9.7, 9.8).
//!
//! One file. Each entry is one frame:
//!
//! ```text
//! u32 BE length || STORED_ENTRY canonical bytes || u32 BE CRC32C of those bytes
//! ```
//!
//! The frame code is shared with M2's Operation_Log in [`super::frames`]
//! (M2 Requirement 4.7). `FileLogStorage` grows files in pre-zeroed extents
//! (starting at 1 MiB and doubling up to [`DEFAULT_EXTENT_SIZE`] = 8 MiB, or
//! fixed via [`FileLogStorage::open_with_extent_size`]) and opens every log
//! with [`TailRule::M1Preallocated`].
//!
//! [`append`](LogStorage::append) writes the frame inside a pre-zeroed extent
//! and calls `sync_data` before it returns, so an acknowledged entry is on
//! stable storage.
//!
//! **Recovery.** [`FileLogStorage::open`] reads the frames in order. Under
//! [`TailRule::M1Preallocated`]:
//!
//! - Trailing all-zero bytes after the last good frame are clean pre-allocated
//!   space: zero discarded bytes, no sidecar, and no truncation.
//! - An incomplete frame or a complete final frame that fails its CRC,
//!   followed only by zero bytes to EOF, is an *unacknowledged tail*.
//!
//! **`open` never deletes non-zero bytes without a copy.** Before clearing an
//! unacknowledged tail, it copies only the non-zero prefix (from the end of
//! the last good frame through the last non-zero byte of the torn frame) to a
//! sidecar file next to the log, named
//! `<log file name>.discarded-<unix-ms>-<offset>` (`offset` is where the tail
//! started; if that name is taken, the time is moved on by a millisecond until
//! it is free). It syncs the sidecar and its directory, and only then
//! overwrites that torn span in place with zero bytes and calls `sync_data`
//! without shrinking the file. If the sidecar can't be written, `open` returns
//! the I/O error and leaves the log untouched. The tail is reported in
//! [`OpenReport`]. On Windows there is no portable way to sync a directory, so
//! only the sidecar file itself is synced there.
//!
//! A frame that fails its CRC but has non-zero bytes after it, or doesn't
//! decode and isn't followed only by zero bytes, is damage rather than a torn
//! write. `open` returns [`KernelError::Corrupt`] with the frame's index and
//! changes nothing: no zero-overwrite, no truncation, and no sidecar.
//!
//! CRC32C detects torn writes only. Integrity comes from the hash chain. A
//! length prefix damaged in a non-final frame so that it points past the end
//! of the file can't be told apart from a torn final frame, so it takes the
//! tail path: its non-zero bytes are copied to the sidecar and zeroed in place
//! without shrinking the file. (M2's Operation_Log uses [`TailRule::Strict`],
//! which rejects such tails and truncates accepted tails; see
//! [`super::frames`].)
use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use super::frames::{self, frame_index, AppendIo, AppendState, Frame, OpenReport, TailRule};
use super::{index_out_of_range, LogReader, LogStorage, StoredEntry, StoredEntryRef};
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::regular_file;

/// Initial pre-zeroed extent size for progressive [`FileLogStorage`] growth (1 MiB).
const INITIAL_EXTENT_SIZE: u64 = 1024 * 1024;

/// Default maximum pre-zeroed extent size for [`FileLogStorage`] (8 MiB).
pub(crate) const DEFAULT_EXTENT_SIZE: u64 = 8 * 1024 * 1024;

/// Policy for sizing pre-zeroed extents when growing a [`FileLogStorage`] file.
#[derive(Debug, Clone, Copy)]
enum ExtentSizing {
    /// Grow in fixed-size extents (used by [`FileLogStorage::open_with_extent_size`]).
    Fixed(u64),
    /// Start at `initial` and double as `allocated_len` grows, capped at `max`.
    Progressive { initial: u64, max: u64 },
}

impl ExtentSizing {
    const DEFAULT_PROGRESSIVE: Self = Self::Progressive {
        initial: INITIAL_EXTENT_SIZE,
        max: DEFAULT_EXTENT_SIZE,
    };

    fn chunk_size_for(self, allocated_len: u64) -> u64 {
        match self {
            Self::Fixed(size) => size.max(1),
            Self::Progressive { initial, max } => {
                let mut chunk = initial.max(1);
                let cap = max.max(chunk);
                while chunk < cap && allocated_len >= chunk {
                    chunk = chunk.saturating_mul(2).min(cap);
                }
                chunk
            }
        }
    }
}

fn frames_lock_poisoned() -> KernelError {
    KernelError::InvalidParams("file log storage frame lock poisoned")
}

/// Copies the committed [`Frame`] at `index` under a brief read lock.
fn lookup_frame(frames: &RwLock<Vec<Frame>>, index: u64) -> Result<Frame, KernelError> {
    let guard = frames.read().map_err(|_| frames_lock_poisoned())?;
    usize::try_from(index)
        .ok()
        .and_then(|i| guard.get(i).copied())
        .ok_or_else(index_out_of_range)
}

/// Reads and decodes a committed frame by opening `path` read-only and seeking
/// to `frame.offset`. Used on non-Unix platforms (and directly testable on Unix).
fn read_frame_from_path(path: &Path, frame: Frame, index: u64) -> Result<StoredEntry, KernelError> {
    let mut buf = Vec::new();
    let mut file = regular_file::open(path, false)?;
    file.seek(SeekFrom::Start(frame.offset))?;
    let body = frames::read_frame_into(&mut file, &mut buf, index, frame.len)?;
    StoredEntry::decode(body).map_err(|_| KernelError::Corrupt { index })
}

#[cfg(unix)]
fn read_frame_from_file(file: &File, frame: Frame, index: u64) -> Result<StoredEntry, KernelError> {
    let mut buf = Vec::new();
    let body = frames::read_frame_at_into(file, &mut buf, frame.offset, index, frame.len)?;
    StoredEntry::decode(body).map_err(|_| KernelError::Corrupt { index })
}

/// Concurrent reader handle for committed frames in a [`FileLogStorage`].
#[derive(Debug)]
struct FileLogReader {
    #[cfg(unix)]
    file: Arc<File>,
    #[cfg(not(unix))]
    path: PathBuf,
    frames: Arc<RwLock<Vec<Frame>>>,
}

impl LogReader for FileLogReader {
    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        let frame = lookup_frame(&self.frames, index)?;
        #[cfg(unix)]
        {
            read_frame_from_file(&self.file, frame, index)
        }
        #[cfg(not(unix))]
        {
            read_frame_from_path(&self.path, frame, index)
        }
    }
}

struct CustomSyncFile<'a, F> {
    file: &'a File,
    sync_fn: F,
    rolling_back: bool,
}

impl<F: FnMut(&File) -> io::Result<()>> AppendIo for CustomSyncFile<'_, F> {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.file.write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        if self.rolling_back {
            crate::sync_policy::sync_file_data(self.file)
        } else {
            (self.sync_fn)(self.file)
        }
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.rolling_back = true;
        self.file.set_len(len)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> io::Result<()> {
        self.rolling_back = true;
        frames::zero_range_file(self.file, offset, len)
    }

    fn extend_zeroed(&mut self, current_len: u64, grow_bytes: u64) -> io::Result<()> {
        frames::zero_range_file(self.file, current_len, grow_bytes)?;
        crate::sync_policy::sync_file_data(self.file)
    }
}

/// A log in one append-only file grown in pre-zeroed extents.
#[derive(Debug)]
pub struct FileLogStorage {
    path: PathBuf,
    file: Arc<File>,
    frames: Arc<RwLock<Vec<Frame>>>,
    /// Where the next frame goes: the end of the last acknowledged frame.
    #[doc(hidden)]
    pub end: u64,
    /// Current pre-allocated file length on disk (`allocated_len >= end`).
    allocated_len: u64,
    /// Policy used when growing the file with pre-zeroed extents.
    extent_sizing: ExtentSizing,
    append_state: AppendState,
}

impl FileLogStorage {
    /// Opens the log at `path`, creating an empty file if there is none,
    /// using progressive pre-zeroed extent growth starting at 1 MiB and
    /// doubling up to [`DEFAULT_EXTENT_SIZE`] (8 MiB).
    ///
    /// Trailing all-zero preallocated space is left intact with zero discarded
    /// bytes and no sidecar. A torn or damaged unacknowledged tail is copied
    /// (non-zero bytes only) to a sidecar file, then zero-overwritten and
    /// synced without shrinking the file. Nothing is deleted without a copy.
    ///
    /// - [`KernelError::Corrupt`] with the index of the first damaged frame
    ///   that is not part of an unacknowledged tail. The file is left as it
    ///   was and no sidecar is made.
    /// - [`KernelError::Io`] if the file can't be opened, read or synced,
    ///   or the sidecar can't be written. If the sidecar can't be written the
    ///   log file is left as it was.
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, OpenReport), KernelError> {
        Self::open_with_sizing(path, ExtentSizing::DEFAULT_PROGRESSIVE)
    }

    /// Opens the log at `path` with a custom fixed pre-zeroed extent size in bytes.
    ///
    /// Returns [`KernelError::InvalidParams`] if `extent_size == 0`.
    pub fn open_with_extent_size(
        path: impl AsRef<Path>,
        extent_size: u64,
    ) -> Result<(Self, OpenReport), KernelError> {
        if extent_size == 0 {
            return Err(KernelError::InvalidParams("extent size must be non-zero"));
        }
        Self::open_with_sizing(path, ExtentSizing::Fixed(extent_size))
    }

    fn open_with_sizing(
        path: impl AsRef<Path>,
        extent_sizing: ExtentSizing,
    ) -> Result<(Self, OpenReport), KernelError> {
        let path = path.as_ref().to_path_buf();
        let opened = frames::open_parallel(&path, TailRule::M1Preallocated, |body| {
            StoredEntry::decode_ref(body).ok().map(|_| ())
        })?;
        Ok((
            Self {
                path,
                file: Arc::new(opened.file),
                frames: Arc::new(RwLock::new(opened.frames)),
                end: opened.end,
                allocated_len: opened.allocated_len,
                extent_sizing,
                append_state: AppendState::default(),
            },
            opened.report,
        ))
    }

    /// Returns the current pre-allocated file length on disk in bytes.
    pub fn allocated_len(&self) -> u64 {
        self.allocated_len
    }

    /// Opens the log at `path` and streams verified frames in bounded batches
    /// without retaining a full-log `Vec<StoredEntry>` in memory.
    ///
    /// `process_entry` runs per frame (in parallel for large batches) on a
    /// zero-copy [`StoredEntryRef`], and `fold_entry` runs sequentially in
    /// exact index order. Torn-tail sidecar creation, zero-overwrite, and
    /// `sync_data` run only after all batches scan and fold cleanly.
    pub(crate) fn open_streaming<T: Send + Sync>(
        path: impl AsRef<Path>,
        max_batch_entries: usize,
        max_batch_bytes: usize,
        process_entry: impl Fn(u64, StoredEntryRef<'_>) -> Result<T, KernelError> + Sync,
        mut fold_entry: impl FnMut(u64, StoredEntryRef<'_>, T) -> Result<(), KernelError>,
    ) -> Result<(Self, OpenReport), KernelError> {
        let path = path.as_ref().to_path_buf();
        let opened = frames::open_verified_chunked(
            &path,
            TailRule::M1Preallocated,
            max_batch_entries,
            max_batch_bytes,
            |_, _| Ok(()),
            |index, body| match StoredEntry::decode_ref(body) {
                Ok(entry) => process_entry(index, entry).map(Some),
                Err(_) => Ok(None),
            },
            |index, body, processed| {
                let entry =
                    StoredEntry::decode_ref(body).map_err(|_| KernelError::Corrupt { index })?;
                fold_entry(index, entry, processed)
            },
        )?;
        Ok((
            Self {
                path,
                file: Arc::new(opened.file),
                frames: Arc::new(RwLock::new(opened.frames)),
                end: opened.end,
                allocated_len: opened.allocated_len,
                extent_sizing: ExtentSizing::DEFAULT_PROGRESSIVE,
                append_state: AppendState::default(),
            },
            opened.report,
        ))
    }

    /// [`open`](Self::open), also returning each accepted frame's decoded
    /// [`StoredEntry`] in log order.
    ///
    /// Entries are decoded once while the frames are scanned and checked, so
    /// replaying callers such as [`ActionLog::open_file`](super::ActionLog::open_file)
    /// do not reopen the file or re-check CRC32C a second time. Recovery and
    /// corruption behavior is identical to [`open`](Self::open).
    pub fn open_with_entries(
        path: impl AsRef<Path>,
    ) -> Result<(Self, OpenReport, Vec<StoredEntry>), KernelError> {
        let path = path.as_ref().to_path_buf();
        let frames::Opened {
            file,
            frames,
            end,
            allocated_len,
            bodies,
            report,
        } = frames::open_parallel(&path, TailRule::M1Preallocated, |body| {
            StoredEntry::decode(body).ok()
        })?;
        Ok((
            Self {
                path,
                file: Arc::new(file),
                frames: Arc::new(RwLock::new(frames)),
                end,
                allocated_len,
                extent_sizing: ExtentSizing::DEFAULT_PROGRESSIVE,
                append_state: AppendState::default(),
            },
            report,
            bodies,
        ))
    }

    /// Appends `entries` using a custom [`AppendIo`] backend, publishing the
    /// committed frame metadata into the shared `RwLock` only after `sync_data`
    /// succeeds.
    #[doc(hidden)]
    pub fn append_batch_with_io(
        &mut self,
        io: &mut impl AppendIo,
        entries: &[StoredEntry],
    ) -> Result<(), KernelError> {
        let extent_size = self.extent_sizing.chunk_size_for(self.allocated_len);
        let (pending_frames, new_end) = frames::write_batch_preallocated_with(
            io,
            self.end,
            &mut self.allocated_len,
            extent_size,
            &mut self.append_state,
            entries,
            StoredEntry::encoded_len_hint,
            StoredEntry::encode_into,
        )?;
        if !pending_frames.is_empty() {
            let mut frames = self.frames.write().map_err(|_| frames_lock_poisoned())?;
            frames.extend(pending_frames);
            self.end = new_end;
        }
        Ok(())
    }

    /// Like [`LogStorage::append_batch`], but replaces the forward `sync_data`
    /// call with `sync_fn`. Rollback syncs on failure still use `File::sync_data`.
    #[doc(hidden)]
    pub fn append_batch_with_sync<F>(
        &mut self,
        entries: &[StoredEntry],
        sync_fn: F,
    ) -> Result<(), KernelError>
    where
        F: FnMut(&File) -> io::Result<()>,
    {
        let file = Arc::clone(&self.file);
        let mut custom = CustomSyncFile {
            file: &file,
            sync_fn,
            rolling_back: false,
        };
        self.append_batch_with_io(&mut custom, entries)
    }

    /// Reads a committed entry via the non-Unix read-only reopen path.
    #[doc(hidden)]
    pub fn get_via_path(&self, index: u64) -> Result<StoredEntry, KernelError> {
        let frame = lookup_frame(&self.frames, index)?;
        read_frame_from_path(&self.path, frame, index)
    }
}
impl LogStorage for FileLogStorage {
    /// Writes the frame into the pre-allocated extent and `sync_data`s it
    /// before returning. If the write or the sync fails, the written span is
    /// overwritten with zeros and synced without shrinking the file (`i_size`).
    /// If rollback cannot re-establish a clean zero tail, the error is
    /// [`KernelError::AppendRollbackUncertain`], the in-memory log is
    /// unchanged, and further appends are refused with
    /// [`KernelError::AppendStateUncertain`] until the log is reopened.
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
        self.append_batch(std::slice::from_ref(stored))
    }

    fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
        let file = Arc::clone(&self.file);
        let mut io_ref = &*file;
        self.append_batch_with_io(&mut io_ref, entries)
    }

    fn len(&self) -> u64 {
        let frames = self
            .frames
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        frame_index(&frames)
    }

    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        let frame = lookup_frame(&self.frames, index)?;
        #[cfg(unix)]
        {
            read_frame_from_file(&self.file, frame, index)
        }
        #[cfg(not(unix))]
        {
            read_frame_from_path(&self.path, frame, index)
        }
    }

    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
        // Frames are contiguous from the start of the file.
        let mut reader = match regular_file::open(&self.path, false) {
            Ok(f) => BufReader::with_capacity(frames::SCAN_READ_BUF_CAPACITY, f),
            Err(e) => return Box::new(std::iter::once(Err(e.into()))),
        };
        let frames = match self.frames.read() {
            Ok(guard) => guard.clone(),
            Err(_) => return Box::new(std::iter::once(Err(frames_lock_poisoned()))),
        };
        let mut scratch = Vec::new();
        let mut failed = false;
        Box::new(frames.into_iter().enumerate().map_while(move |(i, frame)| {
            if failed {
                return None;
            }
            let index = u64::try_from(i).unwrap_or(u64::MAX);
            let entry = frames::read_frame_into(&mut reader, &mut scratch, index, frame.len)
                .and_then(|body| {
                    StoredEntry::decode(body).map_err(|_| KernelError::Corrupt { index })
                });
            failed = entry.is_err();
            Some(entry)
        }))
    }

    fn concurrent_reader(&self) -> Option<Arc<dyn LogReader>> {
        Some(Arc::new(FileLogReader {
            #[cfg(unix)]
            file: Arc::clone(&self.file),
            #[cfg(not(unix))]
            path: self.path.clone(),
            frames: Arc::clone(&self.frames),
        }))
    }
}
