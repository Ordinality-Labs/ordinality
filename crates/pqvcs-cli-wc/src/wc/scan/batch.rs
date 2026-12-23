//! Bounded parallel file reading, encoding, and racy-clean hashing for
//! working-copy scans.

use std::io::{self, Read as _};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use pqvcs_kernel::chunk::CHUNK_THRESHOLD;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::regular_file::open_read_only;
use pqvcs_kernel::KernelError;

use crate::wc::state::WcFingerprint;
use pqvcs_cli_core::error::CliError;

use super::{encode_blob, Read, Scan};

/// Maximum number of non-fresh files queued in one parallel hashing batch.
pub(super) const MAX_PENDING_FILES: usize = 64;

/// Soft byte cap per parallel hashing batch to keep peak memory bounded.
pub(super) const MAX_PENDING_BYTES: u64 = 32 << 20;

/// Upper bound on worker threads used for parallel working-copy file hashing.
const MAX_SCAN_WORKERS: usize = 16;

/// A non-fresh regular file (under `CHUNK_THRESHOLD`) or `SymlinkAsFile` queued
/// for parallel reading, encoding, and hashing.
pub(super) struct PendingFile {
    pub(super) abs: PathBuf,
    pub(super) path: Vec<u8>,
    pub(super) meta_len: u64,
    pub(super) mtime: u64,
    pub(super) fingerprint: Option<WcFingerprint>,
    pub(super) kind: EntryKind,
    pub(super) git_link_target: Option<ObjectId>,
    pub(super) link: bool,
    pub(super) known_id: Option<ObjectId>,
}

/// Result of reading and encoding one [`PendingFile`] on a worker thread.
enum PendingOutcome {
    /// File bytes hashed to `known_id`; skip `ObjectStore::put`.
    Unchanged { id: ObjectId, size: u64 },
    /// Encoded `Blob` ready to stage via `ObjectStore::put_batch`.
    Modified { encoded: Vec<u8>, size: u64 },
    /// Non-link file grew to `>= CHUNK_THRESHOLD` before reading; stream on main thread.
    GrewToChunked,
    /// File vanished after it was listed.
    Gone,
    /// File could not be opened or read safely.
    Unreadable(String),
    /// Non-I/O encoding/parameter failure.
    Fatal(CliError),
}

/// Reads and encodes a queued file on a worker thread, hashing it only when
/// `known_id` is present so unchanged racy-clean files skip `ObjectStore::put`.
fn read_pending_file(item: &PendingFile, alg: HashAlgorithm) -> PendingOutcome {
    let mut file = match open_read_only(&item.abs) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return PendingOutcome::Gone,
        Err(e) => return PendingOutcome::Unreadable(e.to_string()),
    };
    let mut data = Vec::new();
    if item.link {
        if let Ok(cap) = usize::try_from(item.meta_len) {
            let _ = data.try_reserve(cap.saturating_add(1).min(64 << 10));
        }
        if let Err(e) = file.read_to_end(&mut data) {
            if e.kind() == io::ErrorKind::NotFound {
                return PendingOutcome::Gone;
            }
            return PendingOutcome::Unreadable(e.to_string());
        }
    } else {
        let threshold = match usize::try_from(CHUNK_THRESHOLD) {
            Ok(t) => t,
            Err(_) => {
                return PendingOutcome::Fatal(
                    KernelError::InvalidParams("chunk threshold does not fit in usize").into(),
                );
            }
        };
        if let Ok(cap) = usize::try_from(item.meta_len) {
            let _ = data.try_reserve(cap.saturating_add(1).min(threshold));
        }
        if let Err(e) = file.take(CHUNK_THRESHOLD).read_to_end(&mut data) {
            if e.kind() == io::ErrorKind::NotFound {
                return PendingOutcome::Gone;
            }
            return PendingOutcome::Unreadable(e.to_string());
        }
        if data.len() >= threshold {
            return PendingOutcome::GrewToChunked;
        }
    }
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let encoded = match encode_blob(&data) {
        Ok(bytes) => bytes,
        Err(err) => return PendingOutcome::Fatal(err.into()),
    };
    if let Some(known) = &item.known_id {
        let id = ObjectId::of_encoded(alg, &encoded);
        if id == *known {
            return PendingOutcome::Unchanged { id, size };
        }
    }
    PendingOutcome::Modified { encoded, size }
}

impl Scan<'_> {
    /// Reads, encodes, and hashes all queued [`PendingFile`]s across bounded
    /// worker threads, skips `ObjectStore::put` for unchanged racy-clean files,
    /// stages modified blobs in one `put_batch` call, and applies results in
    /// enqueue order.
    pub(super) fn flush_pending_files(&mut self) -> Result<(), CliError> {
        if self.pending_files.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending_files);
        self.pending_bytes = 0;
        let alg = self.alg;

        let worker_count = pending.len().min(
            std::thread::available_parallelism()
                .map(NonZeroUsize::get)
                .unwrap_or(1)
                .min(MAX_SCAN_WORKERS),
        );

        let outcomes: Vec<PendingOutcome> = if worker_count <= 1 {
            pending
                .iter()
                .map(|item| read_pending_file(item, alg))
                .collect()
        } else {
            let next = AtomicUsize::new(0);
            let pending_ref = pending.as_slice();
            let all = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                for _ in 0..worker_count {
                    handles.push(scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, AtomicOrdering::Relaxed);
                            let Some(item) = pending_ref.get(idx) else {
                                break;
                            };
                            local.push((idx, read_pending_file(item, alg)));
                        }
                        local
                    }));
                }

                let mut collected = Vec::with_capacity(worker_count);
                let mut panicked = false;
                for handle in handles {
                    match handle.join() {
                        Ok(local) => collected.push(local),
                        Err(_) => panicked = true,
                    }
                }
                if panicked {
                    return Err(CliError::from(KernelError::Io(io::Error::other(
                        "parallel scan worker thread panicked",
                    ))));
                }
                Ok(collected)
            })?;

            let mut slots: Vec<Option<PendingOutcome>> = (0..pending.len()).map(|_| None).collect();
            for local in all {
                for (idx, outcome) in local {
                    if let Some(slot) = slots.get_mut(idx) {
                        *slot = Some(outcome);
                    }
                }
            }
            let mut ordered = Vec::with_capacity(pending.len());
            for slot in slots {
                ordered.push(slot.ok_or_else(|| {
                    KernelError::Io(io::Error::other("missing parallel scan worker output"))
                })?);
            }
            ordered
        };

        // Surface the lowest-indexed fatal error before staging any blobs.
        let mut to_put: Vec<&[u8]> = Vec::new();
        for outcome in &outcomes {
            match outcome {
                PendingOutcome::Modified { encoded, .. } => to_put.push(encoded.as_slice()),
                PendingOutcome::Fatal(_) => break,
                PendingOutcome::Unchanged { .. }
                | PendingOutcome::GrewToChunked
                | PendingOutcome::Gone
                | PendingOutcome::Unreadable(_) => {}
            }
        }
        let has_fatal = outcomes
            .iter()
            .any(|outcome| matches!(outcome, PendingOutcome::Fatal(_)));
        let stored_ids = if has_fatal || to_put.is_empty() {
            Vec::new()
        } else {
            let ids = self.batch.put_batch(&to_put)?;
            if ids.len() != to_put.len() {
                return Err(KernelError::InvalidParams(
                    "the store returned a different number of object IDs than requested",
                )
                .into());
            }
            ids
        };
        let mut stored_iter = stored_ids.into_iter();

        for (item, outcome) in pending.into_iter().zip(outcomes) {
            match outcome {
                PendingOutcome::Unchanged { id, size } => {
                    self.finish_file(
                        item.path,
                        item.kind,
                        item.git_link_target,
                        item.meta_len,
                        item.mtime,
                        item.fingerprint,
                        id,
                        size,
                    );
                }
                PendingOutcome::Modified { size, .. } => {
                    let id = stored_iter.next().ok_or(KernelError::InvalidParams(
                        "the store returned a different number of object IDs than requested",
                    ))?;
                    self.finish_file(
                        item.path,
                        item.kind,
                        item.git_link_target,
                        item.meta_len,
                        item.mtime,
                        item.fingerprint,
                        id,
                        size,
                    );
                }
                PendingOutcome::GrewToChunked => {
                    if let Read::Stored(id, size) = self.read_chunked_file(&item.abs, &item.path)? {
                        self.finish_file(
                            item.path,
                            item.kind,
                            item.git_link_target,
                            item.meta_len,
                            item.mtime,
                            item.fingerprint,
                            id,
                            size,
                        );
                    }
                }
                PendingOutcome::Gone => {
                    self.seen.remove(&item.path);
                }
                PendingOutcome::Unreadable(err) => {
                    self.unreadable(&item.path, &err);
                }
                PendingOutcome::Fatal(err) => {
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}
