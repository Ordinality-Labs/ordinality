//! Bounded small-file blob batching and streamed file fallback for [`Scan`].

use std::io;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::chunk::{read_file, store_file_reader_with_prefix};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::check_object;
use pqvcs_kernel::store::{
    check_object_len, object_too_large, try_map_parallel_with_bytes, PreparedObject,
};
use pqvcs_kernel::KernelError;

use crate::wc::conflict;
use crate::wc::state::{Entry, PathState, WcFingerprint, WcRecord, WcRecords};

use super::helpers::{ReusableBufReader, READ_BUF_CAPACITY};
use super::parallel::{DirResult, WalkEvent};
use super::Scan;

/// Maximum number of small-file blobs accumulated before flushing via
/// `put_prepared_batch`.
pub(super) const SMALL_BATCH_MAX_FILES: usize = 64;

/// Soft byte cap on encoded small-file blob buffers held in RAM before flushing.
pub(super) const SMALL_BATCH_MAX_BYTES: usize = 16 << 20;

/// Counts dirty regular files and symlinks (plus total raw file bytes) in a
/// completed [`DirResult`] tree so [`Scan`] can hint the expected batch size
/// before staging its first object.
///
/// Paths whose size and mtime still match their record are re-read only to
/// recheck content that is normally already stored, so they are not counted.
fn count_dirty_candidates(root: &DirResult, records: &WcRecords) -> (u64, u64) {
    let changed = |rec_idx: Option<usize>, size: u64, mtime: u64| {
        rec_idx
            .and_then(|i| records.get_index(i))
            .is_none_or(|(_, r)| r.size != size || r.mtime_ns != mtime || mtime == 0)
    };
    let mut count: u64 = 0;
    let mut bytes: u64 = 0;
    let mut stack: Vec<&DirResult> = vec![root];
    while let Some(dir) = stack.pop() {
        for event in &dir.events {
            match event {
                WalkEvent::Subtree(slot) => {
                    if let Some(child) = slot.get() {
                        stack.push(child);
                    }
                }
                WalkEvent::PreReadFile {
                    size,
                    mtime,
                    rec_idx,
                    ..
                } if changed(*rec_idx, *size, *mtime) => {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(*size);
                }
                WalkEvent::PreReadSymlink {
                    path, size, mtime, ..
                } if changed(records.index_of(path), *size, *mtime) => {
                    count = count.saturating_add(1);
                }
                WalkEvent::DirtyFile { meta, rec_idx, .. }
                    if changed(*rec_idx, meta.len(), meta.mtime_ns()) =>
                {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(meta.len());
                }
                WalkEvent::DirtySymlink { meta, rec_idx, .. }
                    if changed(*rec_idx, meta.len(), meta.mtime_ns()) =>
                {
                    count = count.saturating_add(1);
                }
                WalkEvent::PreReadFile { .. }
                | WalkEvent::PreReadSymlink { .. }
                | WalkEvent::DirtyFile { .. }
                | WalkEvent::DirtySymlink { .. }
                | WalkEvent::FreshUnchanged { .. }
                | WalkEvent::FreshFile { .. }
                | WalkEvent::FreshSymlink { .. }
                | WalkEvent::MarkSeen(_)
                | WalkEvent::UnmarkSeen(_)
                | WalkEvent::Kept(_)
                | WalkEvent::TooLarge(_, _)
                | WalkEvent::Warning(_) => {}
            }
        }
    }
    (count, bytes)
}

impl Scan<'_> {
    /// Hints the batch with `root`'s dirty candidates, then replays it.
    pub(super) fn apply_dir_result_with_size_hint(
        &mut self,
        root: DirResult,
    ) -> Result<(), CliError> {
        let (count, bytes) = count_dirty_candidates(&root, &self.input.old_state.records);
        if count > 0 {
            self.batch.hint_expected_size(count, bytes);
        }
        self.apply_dir_result(root)
    }
}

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
/// waiting to be hashed and staged in `ObjectStore::put_prepared_batch`.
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
        if self.read_buf.len() != READ_BUF_CAPACITY {
            self.read_buf.resize(READ_BUF_CAPACITY, 0);
        }
        let mut reader = ReusableBufReader::new(file, &mut self.read_buf);
        let res = store_file_reader_with_prefix(
            self.batch,
            self.alg,
            prefix.unwrap_or_default(),
            &mut reader,
            &self.params,
        );
        let read_err = reader.read_err.take();
        drop(reader);
        match res {
            Ok((id, len)) => Ok(Read::Stored(id, len)),
            Err(err) => {
                if let Some(read_err) = read_err {
                    if read_err.kind() == io::ErrorKind::NotFound {
                        self.unmark_seen(path);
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
        let total_bytes = std::mem::take(&mut self.small_batch_bytes);
        let alg = self.alg;
        let computed_ids = try_map_parallel_with_bytes(&items, total_bytes, |item| {
            let bytes = item.encoded.as_slice();
            let len = u64::try_from(bytes.len()).map_err(|_| object_too_large())?;
            check_object_len(len)?;
            check_object(bytes)?;
            Ok(ObjectId::of_encoded(alg, bytes))
        })?;
        let mut prepared = Vec::with_capacity(items.len());
        let mut outcomes = Vec::with_capacity(items.len());
        for (item, id) in items.into_iter().zip(computed_ids) {
            prepared.push(PreparedObject::new_validated(id, item.encoded));
            outcomes.push(item.outcome);
        }
        let ids = self.batch.put_prepared_batch(prepared)?;
        if ids.len() != outcomes.len() {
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
        for (outcome, id) in outcomes.into_iter().zip(ids) {
            self.apply_file_outcome(outcome, id)?;
        }
        Ok(())
    }

    pub(super) fn apply_file_outcome(
        &mut self,
        outcome: FileOutcome<'a>,
        id: ObjectId,
    ) -> Result<(), CliError> {
        let FileOutcome {
            path,
            size,
            mtime,
            fingerprint: fp,
            kind,
            git_link_target,
            old_state: state,
        } = outcome;
        // On Windows, or when Git checks symlinks out as plain files, a file
        // holding exactly the symlink target is still that symlink
        // (Requirement 11.1).
        if git_link_target.as_ref() == Some(&id) {
            let entry = Entry {
                kind: EntryKind::Symlink,
                target: id,
            };
            // Unlike a symlink Checkout itself had to write as a file, this
            // is only Git's placeholder while the platform rule applies. A
            // normal record makes a later ordinary file read as a file again
            // when `core.symlinks` is enabled.
            self.record(
                path,
                PathState::Normal(entry.clone()),
                entry,
                size,
                mtime,
                None,
            );
            return Ok(());
        }
        match state {
            // Unchanged since Checkout couldn't replace it: keep what it wanted
            // (Requirement 8.12).
            Some(PathState::Pending {
                wanted,
                disk,
                reason,
            }) if *disk == id => {
                let carried = PathState::Pending {
                    wanted: wanted.clone(),
                    disk: disk.clone(),
                    reason: reason.clone(),
                };
                self.record_state_only(
                    &path,
                    WcRecord {
                        state: carried,
                        size,
                        mtime_ns: mtime,
                        fingerprint: fp,
                    },
                );
                if let Some(w) = wanted {
                    self.set_logical_entry(path, w.clone());
                }
            }
            // Untouched since Checkout wrote it (Requirement 8.10).
            Some(PathState::ConflictWritten { conflict, written })
                if written.as_ref() == Some(&id) =>
            {
                let entry = Entry {
                    kind: EntryKind::Conflict,
                    target: conflict.clone(),
                };
                let carried = PathState::ConflictWritten {
                    conflict: conflict.clone(),
                    written: written.clone(),
                };
                self.record(path, carried, entry, size, mtime, fp);
            }
            // Partially edited conflict file that still contains conflict
            // markers: keep EntryKind::Conflict and ConflictWritten so
            // unresolved diff3 markers are never promoted to PathState::Normal.
            Some(PathState::ConflictWritten { conflict, written }) => {
                let bytes = read_file(self.batch, &id)?;
                if conflict::contains_markers(&bytes) {
                    let entry = Entry {
                        kind: EntryKind::Conflict,
                        target: conflict.clone(),
                    };
                    let carried = PathState::ConflictWritten {
                        conflict: conflict.clone(),
                        written: written.clone(),
                    };
                    self.record(path, carried, entry, 0, 0, None);
                } else {
                    let entry = Entry { kind, target: id };
                    self.record(
                        path,
                        PathState::Normal(entry.clone()),
                        entry,
                        size,
                        mtime,
                        fp,
                    );
                }
            }
            // A link written as a plain file reads back as the link (Requirement 10.5).
            Some(PathState::SymlinkAsFile { .. }) => {
                let entry = Entry {
                    kind: EntryKind::Symlink,
                    target: id.clone(),
                };
                self.record(
                    path,
                    PathState::SymlinkAsFile { target: id },
                    entry,
                    size,
                    mtime,
                    fp,
                );
            }
            _ => {
                let entry = Entry { kind, target: id };
                self.record(
                    path,
                    PathState::Normal(entry.clone()),
                    entry,
                    size,
                    mtime,
                    fp,
                );
            }
        }
        Ok(())
    }
}
