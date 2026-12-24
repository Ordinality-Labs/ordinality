//! Bounded small-file blob batching and streamed file fallback for [`Scan`].

use std::fs::{File, Metadata};
use std::io::{self, BufReader, Read as _};
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::chunk::{
    read_blob_from_reader, read_small_file_blob, store_file_reader, SmallFileBlob, CHUNK_THRESHOLD,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::KernelError;

use crate::wc::state::{PathState, WcFingerprint};

use super::Scan;

/// Captures a platform file fingerprint when the bytes read match `meta.len()`.
pub(super) fn file_fingerprint(
    abs: &Path,
    meta: &Metadata,
    size: u64,
    mtime: u64,
) -> Option<WcFingerprint> {
    if size != meta.len() {
        return None;
    }
    #[cfg(windows)]
    {
        let _ = meta;
        pqvcs_cli_core::windows_file_info::regular_file_info_for_path(abs)
            .ok()
            .flatten()
            .filter(|info| info.size == size && info.mtime_ns == mtime)
            .map(|info| info.wc_fingerprint())
    }
    #[cfg(not(windows))]
    {
        let _ = (abs, mtime);
        crate::wc::state::fingerprint_of_metadata(meta)
    }
}

/// Maximum number of small-file blobs accumulated before flushing via `put_batch`.
pub(super) const SMALL_BATCH_MAX_FILES: usize = 64;

/// Soft byte cap on encoded small-file blob buffers held in RAM before flushing.
pub(super) const SMALL_BATCH_MAX_BYTES: usize = 16 << 20;

/// Metadata needed to record a scanned file once its `ObjectId` is known.
pub(super) struct FileOutcome<'a> {
    pub(super) path: Vec<u8>,
    pub(super) size: u64,
    pub(super) mtime: u64,
    pub(super) fingerprint: Option<WcFingerprint>,
    pub(super) kind: EntryKind,
    pub(super) git_link_target: Option<ObjectId>,
    pub(super) old_state: Option<&'a PathState>,
}

/// One small file already read into a canonical pre-prefixed `Blob` buffer,
/// waiting to be staged in `ObjectStore::put_batch`.
pub(super) struct PendingSmallFile<'a> {
    pub(super) encoded: Vec<u8>,
    pub(super) outcome: FileOutcome<'a>,
}

/// What reading a file gave.
pub(super) enum Read {
    /// Stored, with the number of bytes read.
    Stored(ObjectId, u64),
    /// It vanished after it was listed.
    Gone,
    /// It couldn't be read; already recorded as unreadable.
    Failed,
}

impl<'a> Scan<'a> {
    /// Streams a regular file (either `>= CHUNK_THRESHOLD` directly, or a
    /// small file that grew to `>= CHUNK_THRESHOLD` during reading) through
    /// `store_file_reader`.
    pub(super) fn store_streamed_file<R: io::Read>(
        &mut self,
        path: &[u8],
        prefix: Option<Vec<u8>>,
        file: R,
    ) -> Result<Read, CliError> {
        struct SourceReader<R> {
            inner: R,
            read_err: Option<io::Error>,
        }

        impl<R: io::Read> io::Read for SourceReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.inner.read(buf) {
                    Ok(n) => Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
                    Err(e) => {
                        let kind = e.kind();
                        let msg = e.to_string();
                        self.read_err = Some(e);
                        Err(io::Error::new(kind, msg))
                    }
                }
            }
        }

        let mut reader = SourceReader {
            inner: BufReader::with_capacity(256 << 10, file),
            read_err: None,
        };
        let res = match prefix {
            Some(prefix) => {
                let mut chained = io::Cursor::new(prefix).chain(&mut reader);
                store_file_reader(self.batch, self.alg, &mut chained, &self.params)
            }
            None => store_file_reader(self.batch, self.alg, &mut reader, &self.params),
        };
        match res {
            Ok((id, len)) => Ok(Read::Stored(id, len)),
            Err(err) => {
                if let Some(read_err) = reader.read_err {
                    if read_err.kind() == io::ErrorKind::NotFound {
                        self.seen.remove(path);
                        return Ok(Read::Gone);
                    }
                    self.unreadable(path, &read_err);
                    return Ok(Read::Failed);
                }
                Err(err.into())
            }
        }
    }

    pub(super) fn enqueue_small_file(
        &mut self,
        encoded: Vec<u8>,
        outcome: FileOutcome<'a>,
    ) -> Result<(), CliError> {
        let encoded_len = encoded.len();
        if !self.small_batch.is_empty()
            && (self.small_batch.len() >= SMALL_BATCH_MAX_FILES
                || self.small_batch_bytes.saturating_add(encoded_len) > SMALL_BATCH_MAX_BYTES)
        {
            self.flush_small_batch()?;
        }
        self.small_batch_bytes = self.small_batch_bytes.saturating_add(encoded_len);
        self.small_batch.push(PendingSmallFile { encoded, outcome });
        if self.small_batch.len() >= SMALL_BATCH_MAX_FILES
            || self.small_batch_bytes >= SMALL_BATCH_MAX_BYTES
        {
            self.flush_small_batch()?;
        }
        Ok(())
    }

    pub(super) fn flush_small_batch(&mut self) -> Result<(), CliError> {
        if self.small_batch.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(&mut self.small_batch);
        self.small_batch_bytes = 0;
        let refs: Vec<&[u8]> = items.iter().map(|item| item.encoded.as_slice()).collect();
        let ids = self.batch.put_batch(&refs)?;
        if ids.len() != items.len() {
            return Err(KernelError::InvalidParams(
                "the store returned a different number of object IDs than requested",
            )
            .into());
        }
        for id in &ids {
            if id.alg() != self.alg {
                return Err(KernelError::InvalidParams(
                    "the store's hash algorithm differs from the one requested",
                )
                .into());
            }
        }
        for (item, id) in items.into_iter().zip(ids) {
            self.apply_file_outcome(item.outcome, id);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn store_open_file(
        &mut self,
        mut file: File,
        abs: &Path,
        meta: &Metadata,
        path: Vec<u8>,
        mtime: u64,
        kind: EntryKind,
        git_link_target: Option<ObjectId>,
        state: Option<&'a PathState>,
    ) -> Result<(), CliError> {
        // A link target is always one blob, whatever its size (Requirement 8.4).
        let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
        if link {
            let (encoded, size) = match read_blob_from_reader(&mut file, meta.len()) {
                Ok(pair) => pair,
                Err(KernelError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                    self.seen.remove(&path);
                    return Ok(());
                }
                Err(KernelError::Io(e)) => {
                    self.unreadable(&path, &e);
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            };
            let fp = file_fingerprint(abs, meta, size, mtime);
            return self.enqueue_small_file(
                encoded,
                FileOutcome {
                    path,
                    size,
                    mtime,
                    fingerprint: fp,
                    kind,
                    git_link_target,
                    old_state: state,
                },
            );
        }
        if meta.len() < CHUNK_THRESHOLD {
            match read_small_file_blob(&mut file, meta.len()) {
                Ok(SmallFileBlob::Blob { encoded, len: size }) => {
                    let fp = file_fingerprint(abs, meta, size, mtime);
                    return self.enqueue_small_file(
                        encoded,
                        FileOutcome {
                            path,
                            size,
                            mtime,
                            fingerprint: fp,
                            kind,
                            git_link_target,
                            old_state: state,
                        },
                    );
                }
                Ok(SmallFileBlob::ReachedThreshold { prefix }) => {
                    let (id, size) = match self.store_streamed_file(&path, Some(prefix), file)? {
                        Read::Stored(id, size) => (id, size),
                        Read::Gone | Read::Failed => return Ok(()),
                    };
                    let fp = file_fingerprint(abs, meta, size, mtime);
                    self.apply_file_outcome(
                        FileOutcome {
                            path,
                            size,
                            mtime,
                            fingerprint: fp,
                            kind,
                            git_link_target,
                            old_state: state,
                        },
                        id,
                    );
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.seen.remove(&path);
                    return Ok(());
                }
                Err(e) => {
                    self.unreadable(&path, &e);
                    return Ok(());
                }
            }
        }
        let (id, size) = match self.store_streamed_file(&path, None, file)? {
            Read::Stored(id, size) => (id, size),
            Read::Gone | Read::Failed => return Ok(()),
        };
        let fp = file_fingerprint(abs, meta, size, mtime);
        self.apply_file_outcome(
            FileOutcome {
                path,
                size,
                mtime,
                fingerprint: fp,
                kind,
                git_link_target,
                old_state: state,
            },
            id,
        );
        Ok(())
    }
}
