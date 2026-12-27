//! Bounded blob and bottom-up tree batching helpers for [`super::TreeBuilder`].

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use super::super::attributes::PathAttrs;
use super::super::config::GitConfig;
use super::super::convert::{self, Cleaned};
use super::super::objects::{tree_body, GitTreeEntry, LooseWriter};
use super::{mode, read_blob_source, DeferredEntry};

/// Maximum number of blobs buffered before dispatching a parallel read +
/// [`LooseWriter::write_batch`] pass.
const BLOB_BATCH_MAX_COUNT: usize = 2048;

/// Maximum aggregate inline blob payload size buffered in memory before
/// dispatching a parallel [`LooseWriter::write_batch`] call (16 MiB).
const BLOB_BATCH_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of concurrent workers used to load and clean deferred
/// Ordinality blobs before handing them to [`LooseWriter::write_batch`].
const MAX_READ_WORKERS: usize = 8;

/// Minimum number of deferred store reads before spawning worker threads.
const PARALLEL_READ_THRESHOLD: usize = 4;

enum PendingBlobSource {
    Inline(Vec<u8>),
    StoreRaw(ObjectId),
    StoreFile { target: ObjectId, attrs: PathAttrs },
}

/// Bounded buffer of un-staged blobs (either inline bytes or deferred
/// Ordinality store reads) that flushes into a [`LooseWriter`] in parallel
/// batches while preserving stable indices for deferred tree entries.
#[derive(Default)]
pub(super) struct PendingBlobBatch {
    pending: Vec<(usize, PendingBlobSource)>,
    pending_bytes: usize,
    resolved: Vec<Option<GitId>>,
}

impl PendingBlobBatch {
    /// Queues inline `body` for batched loose-object staging and returns its
    /// stable index, flushing when either the count or byte budget is reached.
    pub(super) fn push(
        &mut self,
        store: &(dyn ObjectStore + Sync),
        cfg: &GitConfig,
        writer: &LooseWriter,
        body: Vec<u8>,
    ) -> Result<usize, CliError> {
        let index = self.resolved.len();
        self.resolved.push(None);
        self.pending_bytes = self.pending_bytes.saturating_add(body.len());
        self.pending.push((index, PendingBlobSource::Inline(body)));
        if self.pending.len() >= BLOB_BATCH_MAX_COUNT || self.pending_bytes >= BLOB_BATCH_MAX_BYTES
        {
            self.flush(store, cfg, writer)?;
        }
        Ok(index)
    }

    /// Queues an Ordinality regular/executable blob that requires no parent
    /// blob or external Git clean filter for parallel read + clean + staging.
    pub(super) fn push_store_file(
        &mut self,
        store: &(dyn ObjectStore + Sync),
        cfg: &GitConfig,
        writer: &LooseWriter,
        target: ObjectId,
        attrs: PathAttrs,
    ) -> Result<usize, CliError> {
        let index = self.resolved.len();
        self.resolved.push(None);
        self.pending
            .push((index, PendingBlobSource::StoreFile { target, attrs }));
        if self.pending.len() >= BLOB_BATCH_MAX_COUNT {
            self.flush(store, cfg, writer)?;
        }
        Ok(index)
    }

    /// Queues a raw Ordinality blob (such as a symlink target) for parallel
    /// read + staging.
    pub(super) fn push_store_raw(
        &mut self,
        store: &(dyn ObjectStore + Sync),
        cfg: &GitConfig,
        writer: &LooseWriter,
        target: ObjectId,
    ) -> Result<usize, CliError> {
        let index = self.resolved.len();
        self.resolved.push(None);
        self.pending
            .push((index, PendingBlobSource::StoreRaw(target)));
        if self.pending.len() >= BLOB_BATCH_MAX_COUNT {
            self.flush(store, cfg, writer)?;
        }
        Ok(index)
    }

    /// Flushes any buffered blobs by loading deferred store objects in parallel
    /// and staging all loose Git blobs through [`LooseWriter::write_batch`].
    pub(super) fn flush(
        &mut self,
        store: &(dyn ObjectStore + Sync),
        cfg: &GitConfig,
        writer: &LooseWriter,
    ) -> Result<(), CliError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        let bodies = materialize_blob_bodies(store, cfg, pending)?;
        let items: Vec<(GitObjectType, &[u8])> = bodies
            .iter()
            .map(|(_, body)| (GitObjectType::Blob, body.as_slice()))
            .collect();
        let ids = writer.write_batch(&items)?;
        for ((index, _), id) in bodies.into_iter().zip(ids) {
            let slot = self
                .resolved
                .get_mut(index)
                .ok_or(CliError::GitData("missing staged blob slot"))?;
            *slot = Some(id);
        }
        Ok(())
    }

    /// Returns the resolved [`GitId`] for a previously queued blob index.
    pub(super) fn get(&self, index: usize) -> Result<GitId, CliError> {
        self.resolved
            .get(index)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(CliError::GitData("missing staged blob ID"))
    }
}

fn materialize_one_blob(
    store: &(dyn ObjectStore + Sync),
    cfg: &GitConfig,
    source: PendingBlobSource,
) -> Result<Vec<u8>, CliError> {
    match source {
        PendingBlobSource::Inline(body) => Ok(body),
        PendingBlobSource::StoreRaw(target) => read_blob_source(store, &target),
        PendingBlobSource::StoreFile { target, attrs } => {
            let bytes = read_blob_source(store, &target)?;
            match convert::clean(&attrs, cfg, &bytes, None)? {
                Cleaned::Bytes(body) => Ok(body),
                Cleaned::AskGit => Err(CliError::GitData(
                    "unexpected delegated clean filter in direct blob batch",
                )),
            }
        }
    }
}

fn materialize_blob_bodies(
    store: &(dyn ObjectStore + Sync),
    cfg: &GitConfig,
    pending: Vec<(usize, PendingBlobSource)>,
) -> Result<Vec<(usize, Vec<u8>)>, CliError> {
    let store_reads = pending
        .iter()
        .filter(|(_, src)| !matches!(src, PendingBlobSource::Inline(_)))
        .count();
    let max_workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_READ_WORKERS);
    if store_reads < PARALLEL_READ_THRESHOLD || max_workers <= 1 {
        let mut out = Vec::with_capacity(pending.len());
        for (index, source) in pending {
            out.push((index, materialize_one_blob(store, cfg, source)?));
        }
        return Ok(out);
    }

    let worker_count = pending.len().min(max_workers);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let pending_ref = &pending;
    let resolved: Vec<Option<(usize, Vec<u8>)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut local: Vec<(usize, usize, Vec<u8>)> = Vec::new();
                while !failed.load(Ordering::Relaxed) {
                    let pos = next.fetch_add(1, Ordering::Relaxed);
                    let Some((index, source)) = pending_ref.get(pos) else {
                        break;
                    };
                    let body = match source {
                        PendingBlobSource::Inline(body) => Ok(body.clone()),
                        PendingBlobSource::StoreRaw(target) => read_blob_source(store, target),
                        PendingBlobSource::StoreFile { target, attrs } => read_blob_source(
                            store, target,
                        )
                        .and_then(|bytes| match convert::clean(attrs, cfg, &bytes, None)? {
                            Cleaned::Bytes(body) => Ok(body),
                            Cleaned::AskGit => Err(CliError::GitData(
                                "unexpected delegated clean filter in direct blob batch",
                            )),
                        }),
                    };
                    match body {
                        Ok(body) => local.push((pos, *index, body)),
                        Err(err) => {
                            failed.store(true, Ordering::Relaxed);
                            return Err(err);
                        }
                    }
                }
                Ok(local)
            }));
        }

        let mut slots: Vec<Option<(usize, Vec<u8>)>> = vec![None; pending_ref.len()];
        let mut first_err: Option<CliError> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(local)) => {
                    for (pos, index, body) in local {
                        if let Some(slot) = slots.get_mut(pos) {
                            *slot = Some((index, body));
                        }
                    }
                }
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(slots)
    })?;

    resolved
        .into_iter()
        .map(|slot| slot.ok_or(CliError::GitData("missing materialized blob body")))
        .collect()
}

/// Resolves deferred trees in post-order height waves so independent trees at
/// the same height are hashed, stored-zlib encoded, and staged in parallel.
pub(super) fn finish_deferred_trees(
    writer: &LooseWriter,
    pending_trees: Vec<Vec<DeferredEntry>>,
    blobs: &PendingBlobBatch,
    cleaned_ids: &[GitId],
) -> Result<GitId, CliError> {
    if pending_trees.is_empty() {
        return Err(CliError::GitData("missing root resolved tree ID"));
    }

    let mut heights: Vec<usize> = Vec::with_capacity(pending_trees.len());
    let mut max_height = 0usize;
    for deferred_entries in &pending_trees {
        let mut height = 0usize;
        for entry in deferred_entries {
            if let DeferredEntry::PendingDir { tree_index, .. } = entry {
                let child_height = *heights
                    .get(*tree_index)
                    .ok_or(CliError::GitData("missing child tree height"))?;
                height = height.max(child_height.saturating_add(1));
            }
        }
        max_height = max_height.max(height);
        heights.push(height);
    }

    let mut waves: Vec<Vec<usize>> = vec![Vec::new(); max_height.saturating_add(1)];
    for (tree_index, &height) in heights.iter().enumerate() {
        if let Some(wave) = waves.get_mut(height) {
            wave.push(tree_index);
        }
    }

    let mut pending_slots: Vec<Option<Vec<DeferredEntry>>> =
        pending_trees.into_iter().map(Some).collect();
    let mut resolved_trees: Vec<Option<GitId>> = vec![None; pending_slots.len()];

    for wave in waves {
        if wave.is_empty() {
            continue;
        }
        let mut bodies: Vec<(usize, Vec<u8>)> = Vec::with_capacity(wave.len());
        for tree_index in wave {
            let deferred_entries = pending_slots
                .get_mut(tree_index)
                .and_then(Option::take)
                .ok_or(CliError::GitData("missing pending tree entries"))?;
            let mut entries = Vec::with_capacity(deferred_entries.len());
            for entry in deferred_entries {
                match entry {
                    DeferredEntry::Ready(entry) => entries.push(entry),
                    DeferredEntry::PendingBlob {
                        mode,
                        name,
                        blob_index,
                    } => {
                        let id = blobs.get(blob_index)?;
                        entries.push(GitTreeEntry { mode, name, id });
                    }
                    DeferredEntry::PendingClean {
                        mode,
                        name,
                        clean_index,
                    } => {
                        let id = cleaned_ids
                            .get(clean_index)
                            .ok_or(CliError::GitData("missing cleaned blob ID"))?
                            .clone();
                        entries.push(GitTreeEntry { mode, name, id });
                    }
                    DeferredEntry::PendingDir { name, tree_index } => {
                        let id = resolved_trees
                            .get(tree_index)
                            .and_then(Option::as_ref)
                            .ok_or(CliError::GitData("missing resolved child tree ID"))?
                            .clone();
                        entries.push(GitTreeEntry {
                            mode: mode(EntryKind::Directory),
                            name,
                            id,
                        });
                    }
                }
            }
            bodies.push((tree_index, tree_body(&entries)?));
        }

        let items: Vec<(GitObjectType, &[u8])> = bodies
            .iter()
            .map(|(_, body)| (GitObjectType::Tree, body.as_slice()))
            .collect();
        let ids = writer.write_batch(&items)?;
        for ((tree_index, _), id) in bodies.into_iter().zip(ids) {
            let slot = resolved_trees
                .get_mut(tree_index)
                .ok_or(CliError::GitData("missing resolved tree slot"))?;
            *slot = Some(id);
        }
    }

    resolved_trees
        .pop()
        .flatten()
        .ok_or(CliError::GitData("missing root resolved tree ID"))
}
