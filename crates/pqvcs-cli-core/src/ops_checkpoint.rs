//! Derived, offset-keyed checkpoint cache for [`crate::ops::OpIndex`] at
//! `.ord/opindex.cache`.
//!
//! This file is strictly a derived cache with no format stability guarantee:
//! it may be deleted at any time without data loss, and any version,
//! repository, hash-algorithm, oplog-length, provenance-stamp,
//! prefix-boundary, or checksum mismatch falls back transparently to streaming
//! `.ord/oplog` from byte 0.
//!
//! Silent storage bit-rot that leaves OS file timestamps and identity
//! unchanged is detected by `ord doctor` and `ord verify` (via
//! [`OpIndex::open_read_only_uncached`]) rather than warm-cache writes.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::{OpLogFile, OpenReport, ReadReport};
use pqvcs_kernel::record::{op_type, StoredRecord};
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::ops::git_sync_cache::PartialGitSyncCache;
use crate::ops::{IndexData, IndexedOp, OpIndex};
pub(crate) use crate::ops_checkpoint_codec::{
    read_checkpoint, read_checkpoint_header, write_checkpoint,
};
pub(crate) use crate::ops_checkpoint_guard::{
    advance_chain_after_append, advance_chain_from_file, chain_state_from_digest,
    compute_chain_digest_from_file, compute_chain_state, current_time_ns, is_settled, stat_matches,
    stat_matches_and_settled, verify_unsettled_tail_from_file, ChainDigestState,
    OplogStatFingerprint,
};
use crate::ops_lazy::{build_streamed_tail_op, FullIndex, LazyReadOnlyIndex, OpIndexState};
use crate::repo::{LockMode, Repo};

/// Controls whether [`crate::ops::record_batch_coalesced`] writes
/// `.ord/opindex.cache` immediately after the operation log sync barrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointPolicy {
    /// Write `.ord/opindex.cache` immediately after applying the batch.
    Write,
    /// Defer writing `.ord/opindex.cache` because a subsequent operation batch
    /// or post-append durability step (such as targeted loose-object syncing)
    /// in the same command will write the final checkpoint.
    Defer,
}

/// Removes the derived `.ord/opindex.cache` file if present so subsequent opens
/// rebuild from the compacted `.ord/oplog`.
pub fn invalidate_checkpoint_cache(repo: &Repo) -> Result<(), CliError> {
    let path = repo
        .dir()
        .join(crate::ops_checkpoint_codec::CHECKPOINT_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Signed operation ready to be applied to [`OpIndex`] after oplog append.
type PreparedOp = (
    ObjectId,
    pqvcs_kernel::record::LocalOperationRecord,
    Option<(ObjectId, GitSyncRecord)>,
);

impl OpIndex {
    /// Returns `true` if `id` names either a surviving operation in this index
    /// or a pruned operation explicitly carried across the leading `CHECKPOINT`
    /// boundary (active stash, open agent run, or referenced pruned operation).
    pub(crate) fn knows_second_input(&self, id: &ObjectId) -> bool {
        if self.by_id(id).is_some() {
            return true;
        }
        let Ok(Some(ckpt)) = self.checkpoint_state() else {
            return false;
        };
        ckpt.active_stashes.iter().any(|s| &s.push_op_id == id)
            || ckpt.open_agent_runs.iter().any(|r| &r.start_op_id == id)
            || ckpt.referenced_pruned_ops.iter().any(|p| &p.op_id == id)
    }

    /// Returns `true` if `start` names an open agent run carried across the
    /// leading `CHECKPOINT` boundary that has not yet been ended or closed in
    /// the surviving log.
    pub(crate) fn checkpoint_run_is_open(&self, start: &ObjectId) -> bool {
        let Ok(Some(ckpt)) = self.checkpoint_state() else {
            return false;
        };
        let Some(entry) = ckpt
            .open_agent_runs
            .iter()
            .find(|r| &r.start_op_id == start)
        else {
            return false;
        };
        !self.ops().iter().any(|op| {
            (op.op_type == op_type::RUN_END && op.run.as_deref() == Some(entry.run_id.as_slice()))
                || (op.op_type == op_type::RUN_CLOSED && op.second_input.as_ref() == Some(start))
        })
    }

    /// Persists `.ord/opindex.cache` for the current eager index state and
    /// clears `needs_settle` on the chain digest state.
    pub fn write_checkpoint(&mut self, repo: &Repo) {
        let OpIndexState::Eager(full) = &self.state else {
            return;
        };
        write_checkpoint(repo, &full.log, &full.index, self.chain_state.as_ref());
        if let Some(state) = self.chain_state.as_mut() {
            state.needs_settle = false;
        }
    }

    /// Appends `stored_records` to the oplog, applies `prepared` records to
    /// `self`, updates `log_file_len` and `chain_state`, and persists
    /// `.ord/opindex.cache` and `.ord/commit-graph.cache` when
    /// `checkpoint == Write`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_prepared_batch(
        &mut self,
        repo: &Repo,
        store: &dyn ObjectStore,
        prepared: Vec<PreparedOp>,
        stored_records: &[StoredRecord],
        previous_view: Option<&ObjectId>,
        any_view_change: bool,
        pre_sync: Option<crate::ops::PreSyncHook<'_>>,
        force_syncfs: bool,
        checkpoint: CheckpointPolicy,
        final_view: Option<&pqvcs_kernel::history::View>,
    ) -> Result<(Vec<ObjectId>, bool), CliError> {
        let pre_append_offset = self.eager_mut()?.log.end_offset();
        let op_ids: Vec<ObjectId> = prepared.iter().map(|(id, _, _)| id.clone()).collect();
        let syncfs_used = crate::ops_rebase::append_and_sync_oplog_batch(
            repo,
            &mut self.eager_mut()?.log,
            store,
            stored_records,
            &op_ids,
            previous_view,
            any_view_change,
            pre_sync,
            force_syncfs,
        )?;
        for (id, op, git_sync) in prepared {
            self.apply(id, op, git_sync);
        }
        self.finish_append(repo, pre_append_offset, stored_records, checkpoint);
        if checkpoint == CheckpointPolicy::Write
            && any_view_change
            && let Some(view) = final_view
        {
            crate::commit_graph::CommitGraphCache::persist_view(repo, store, view);
        }
        Ok((op_ids, syncfs_used))
    }

    /// Updates `self.log_file_len` and `self.chain_state` after `stored_records`
    /// are appended, and persists `.ord/opindex.cache` when `checkpoint == Write`.
    pub(crate) fn finish_append(
        &mut self,
        repo: &Repo,
        pre_append_offset: u64,
        stored_records: &[StoredRecord],
        checkpoint: CheckpointPolicy,
    ) {
        let OpIndexState::Eager(full) = &self.state else {
            return;
        };
        self.log_file_len = full.log.end_offset();
        advance_chain_after_append(
            repo.config().hash,
            &mut self.chain_state,
            pre_append_offset,
            self.log_file_len,
            stored_records,
        );
        if checkpoint == CheckpointPolicy::Write {
            self.write_checkpoint(repo);
        }
    }

    /// Persists `.ord/opindex.cache` when [`OpIndex::open`] verified an
    /// unsettled (racy-stat) checkpoint and `.ord/oplog` has now settled past
    /// the racy-stat window.
    ///
    /// Deferred out of [`OpIndex::open`] so commands that refuse before
    /// mutating never rewrite `.ord/opindex.cache` as a side effect of opening
    /// the index.
    pub fn settle_checkpoint_if_needed(&mut self, repo: &Repo) {
        let OpIndexState::Eager(full) = &self.state else {
            return;
        };
        let Some(state) = self.chain_state.as_ref() else {
            return;
        };
        if !state.needs_settle {
            return;
        }
        let settled = full
            .log
            .file
            .as_ref()
            .and_then(|file| {
                let meta = file.metadata().ok()?;
                OplogStatFingerprint::from_file(file, &meta)
            })
            .is_some_and(|stat| is_settled(stat, current_time_ns()));
        if settled {
            if let Some(state) = self.chain_state.as_mut() {
                state.settled_prefix_offset = state.oplog_offset;
                state.settled_prefix_digest = state.digest.clone();
            }
            write_checkpoint(repo, &full.log, &full.index, self.chain_state.as_ref());
            if let Some(state) = self.chain_state.as_mut() {
                state.needs_settle = false;
            }
        }
    }
}

/// Lazily hydrated revision/creator tables built on demand when an [`OpIndex`]
/// contains deferred `GitSyncRecord` entries.
#[derive(Debug)]
pub(crate) struct HydratedGitSyncs {
    pub(crate) ops: Vec<IndexedOp>,
    pub(crate) revisions: Vec<ObjectId>,
    pub(crate) revision_creator: HashMap<ObjectId, usize>,
    pub(crate) error: Option<u64>,
}

impl IndexData {
    /// Reconstructs secondary lookup tables from verified checkpoint state.
    pub(crate) fn from_checkpoint(
        ops: Vec<IndexedOp>,
        git_sync_entries: Vec<(u64, ObjectId)>,
        unhydrated_git_syncs: Vec<(usize, ObjectId)>,
        marks_set_by: HashMap<usize, Vec<usize>>,
    ) -> Self {
        let mut heads = HashMap::new();
        let mut positions = HashMap::with_capacity(ops.len());
        let mut revision_creator = HashMap::new();
        let mut revisions = Vec::new();
        for op in &ops {
            heads.insert(op.signer, op.op_id.digest().to_vec());
            positions.insert(op.op_id.clone(), op.position);
            for rev in &op.created {
                if !revision_creator.contains_key(rev) {
                    revision_creator.insert(rev.clone(), op.position);
                    revisions.push(rev.clone());
                }
            }
        }
        let git_syncs = git_sync_entries
            .iter()
            .map(|(_, sync_id)| sync_id.clone())
            .collect();
        let mut marked_by = vec![Vec::new(); ops.len()];
        let mut sorted_marks: Vec<(usize, &Vec<usize>)> =
            marks_set_by.iter().map(|(&u, v)| (u, v)).collect();
        sorted_marks.sort_unstable_by_key(|(u, _)| *u);
        for (undo_pos, targets) in sorted_marks {
            for &target_pos in targets {
                if let Some(marks) = marked_by.get_mut(target_pos) {
                    marks.push(undo_pos);
                }
            }
        }
        let mut unhydrated_git_syncs = unhydrated_git_syncs;
        unhydrated_git_syncs.retain(|(pos, _)| {
            ops.get(*pos)
                .is_some_and(|op| op.op_type == op_type::GIT_IMPORT)
        });
        if !unhydrated_git_syncs.is_sorted_by_key(|(pos, _)| *pos) {
            unhydrated_git_syncs.sort_unstable_by_key(|(pos, _)| *pos);
        }
        Self {
            ops,
            heads,
            revision_creator,
            revisions,
            git_syncs,
            git_sync_entries,
            unhydrated_git_syncs,
            positions,
            marked_by,
            marks_set_by,
        }
    }

    pub(crate) fn is_unhydrated_git_import(&self, position: usize) -> bool {
        self.unhydrated_git_syncs
            .binary_search_by_key(&position, |(pos, _)| *pos)
            .is_ok()
    }
}

pub(crate) fn map_oplog_io(path: &std::path::Path, err: KernelError) -> CliError {
    match err {
        KernelError::Io(source) => {
            #[cfg(unix)]
            let source = if matches!(
                source.raw_os_error(),
                Some(code)
                    if code == rustix::io::Errno::LOOP.raw_os_error()
                        || code == rustix::io::Errno::ISDIR.raw_os_error()
            ) {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file")
            } else {
                source
            };
            #[cfg(windows)]
            let source = if source.kind() == std::io::ErrorKind::PermissionDenied
                && std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file())
            {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "expected a regular file")
            } else {
                source
            };
            CliError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
        other => other.into(),
    }
}

impl OpIndex {
    /// Opens `.ord/oplog` (Requirement 4 recovery rules) and replays it in one streaming pass,
    /// resuming from `.ord/opindex.cache` in O(1) when the open file handle matches the
    /// settled v4 provenance stamp and boundary frame. When the provenance stamp matches
    /// inside the racy-stat window, only the unsettled tail frames after
    /// `settled_prefix_offset` are hashed. Any external modification, replacement,
    /// or unavailable file identity falls back to full byte-0 verification before appending.
    ///
    /// Silent storage bit-rot leaving OS file timestamps and identity unchanged is detected
    /// by `ord doctor` and `ord verify` via [`Self::open_read_only_uncached`] rather than
    /// warm-cache writes.
    /// Records with undecodable payloads or no output View fail with [`KernelError::Corrupt`].
    /// `GitSyncRecord` objects are hydrated lazily on demand.
    pub fn open(repo: &Repo) -> Result<(Self, OpenReport), CliError> {
        #[cfg(any(test, debug_assertions))]
        crate::ops_lazy::record_thread_write_open();
        if repo.lock_mode() != LockMode::Write {
            return Err(KernelError::InvalidParams(
                "opening the operation log for writing requires LockMode::Write",
            )
            .into());
        }
        let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| map_oplog_io(&path, e);

        if let Some(ckpt) = read_checkpoint(repo)
            && ckpt.oplog_offset > 0
        {
            let ckpt_op_count = ckpt.index.ops.len();
            let mut index = ckpt.index;
            let expected_last = ckpt.last_op_id;
            let expected_chain_digest = ckpt.chain_digest;
            let expected_settled_offset = ckpt.settled_prefix_offset;
            let expected_settled_digest = ckpt.settled_prefix_digest;
            let ckpt_stat = ckpt.stat;
            let ckpt_written_ns = ckpt.written_ns;
            let verify_frames = ckpt.frames.clone();
            let prefix_matches = std::cell::Cell::new(false);
            let verified_racy_or_stale = std::cell::Cell::new(false);
            let prefix_now_settled = std::cell::Cell::new(false);
            let verified_via_tail = std::cell::Cell::new(false);
            let mut streamed_tail = false;
            if let Some((mut log, mut report, replay_err)) =
                OpLogFile::open_from_offset_and_stream_verified(
                    &path,
                    ckpt.oplog_offset,
                    ckpt.frames,
                    |file, metadata| {
                        repo.verify_opened_oplog_owner(&path, file, metadata)?;
                        if metadata.len() < ckpt.oplog_offset {
                            prefix_matches.set(false);
                        } else if stat_matches_and_settled(
                            ckpt_stat,
                            ckpt_written_ns,
                            file,
                            metadata,
                        ) {
                            prefix_matches.set(true);
                            prefix_now_settled.set(true);
                        } else if stat_matches(ckpt_stat, file, metadata) {
                            verified_racy_or_stale.set(true);
                            verified_via_tail.set(true);
                            let ok = verify_unsettled_tail_from_file(
                                file,
                                alg,
                                ckpt.oplog_offset,
                                expected_settled_offset,
                                &expected_settled_digest,
                                &expected_chain_digest,
                                &verify_frames,
                            );
                            prefix_matches.set(ok);
                            if ok && is_settled(ckpt_stat, current_time_ns()) {
                                prefix_now_settled.set(true);
                            }
                        } else {
                            verified_racy_or_stale.set(true);
                            let ok = compute_chain_digest_from_file(file, alg, &verify_frames)
                                .is_some_and(|digest| digest == expected_chain_digest);
                            prefix_matches.set(ok);
                            if ok
                                && OplogStatFingerprint::from_file(file, metadata)
                                    .is_some_and(|stat| is_settled(stat, current_time_ns()))
                            {
                                prefix_now_settled.set(true);
                            }
                        }
                        Ok(())
                    },
                    |payload| {
                        prefix_matches.get()
                            && expected_last.as_ref().is_some_and(|expected| {
                                ObjectId::of_encoded(alg, payload) == *expected
                            })
                    },
                    |position, payload, op| {
                        streamed_tail = true;
                        crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
                    },
                )
                .map_err(map_io)?
            {
                if let Some(err) = replay_err {
                    return Err(err);
                }
                let recovered = if streamed_tail {
                    crate::ops_recovery::recover_incomplete_trailing_snapshots(
                        repo,
                        &mut log,
                        &mut index,
                        &mut report,
                        ckpt_op_count,
                    )?
                } else {
                    false
                };
                let log_file_len = log.end_offset();
                let wrote_checkpoint =
                    streamed_tail || recovered || report.discarded_tail_bytes > 0;
                let needs_settle = verified_racy_or_stale.get() && !wrote_checkpoint;
                let (settled_prefix_offset, settled_prefix_digest) = if prefix_now_settled.get() {
                    (ckpt.oplog_offset, expected_chain_digest.clone())
                } else if verified_via_tail.get() {
                    (expected_settled_offset, expected_settled_digest)
                } else {
                    (0, alg.zero())
                };
                let chain_state = if let Some(tail_frames) = log.frames().get(ckpt_op_count..)
                    && !tail_frames.is_empty()
                {
                    log.file
                        .as_ref()
                        .and_then(|file| {
                            advance_chain_from_file(file, alg, expected_chain_digest, tail_frames)
                        })
                        .map(|digest| ChainDigestState {
                            oplog_offset: log_file_len,
                            digest,
                            settled_prefix_offset,
                            settled_prefix_digest,
                            needs_settle: false,
                        })
                } else if log_file_len == ckpt.oplog_offset {
                    Some(ChainDigestState {
                        oplog_offset: log_file_len,
                        digest: expected_chain_digest,
                        settled_prefix_offset,
                        settled_prefix_digest,
                        needs_settle,
                    })
                } else {
                    compute_chain_state(alg, &log)
                };
                if wrote_checkpoint {
                    write_checkpoint(repo, &log, &index, chain_state.as_ref());
                }
                return Ok((
                    Self {
                        state: OpIndexState::Eager(Box::new(FullIndex { log, index })),
                        store: repo.store().clone(),
                        hydrated: OnceLock::new(),
                        partial_git_syncs: Mutex::new(PartialGitSyncCache::default()),
                        log_file_len,
                        chain_state,
                        git_recovery_interference: false,
                    },
                    report,
                ));
            }
        }

        let mut index = IndexData::default();
        let (mut log, mut report, chain_digest, replay_err) =
            OpLogFile::open_and_stream_verified_with_chain(
                &path,
                alg,
                |file, metadata| repo.verify_opened_oplog_owner(&path, file, metadata),
                |position, payload, op| {
                    crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
                },
            )
            .map_err(map_io)?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        let recovered = crate::ops_recovery::recover_incomplete_trailing_snapshots(
            repo,
            &mut log,
            &mut index,
            &mut report,
            0,
        )?;
        let log_file_len = log.end_offset();
        let chain_state = if recovered {
            compute_chain_state(alg, &log)
        } else {
            chain_state_from_digest(alg, &log, chain_digest)
        };
        write_checkpoint(repo, &log, &index, chain_state.as_ref());
        Ok((
            Self {
                state: OpIndexState::Eager(Box::new(FullIndex { log, index })),
                store: repo.store().clone(),
                hydrated: OnceLock::new(),
                partial_git_syncs: Mutex::new(PartialGitSyncCache::default()),
                log_file_len,
                chain_state,
                git_recovery_interference: false,
            },
            report,
        ))
    }

    /// Replays `.ord/oplog` without changing it, for readers holding the shared lock: the same
    /// Operations [`open`](Self::open) would give, but a torn tail is left in place and reported,
    /// a missing log is [`CliError::Io`], and [`crate::ops::record`] on the result fails without
    /// writing.
    ///
    /// When a valid v3 `.ord/opindex.cache` header is present and the single
    /// boundary frame in `.ord/oplog` matches, only the header and any trailing
    /// frames after `oplog_offset` are read; the full checkpoint body and lookup
    /// tables are loaded lazily on first full-history access.
    pub fn open_read_only(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        #[cfg(any(test, debug_assertions))]
        crate::ops_lazy::record_thread_read_only_open();
        let _oplog_lock = repo.lock_oplog(LockMode::Read)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| map_oplog_io(&path, e);

        if let Some((ckpt_file, header)) = read_checkpoint_header(repo) {
            let expected_last = header.last_op_id.clone();
            let mut tail_ops = Vec::new();
            let mut oplog_stat = None;
            if let Some((oplog_file, tail_frames, report, replay_err)) =
                OpLogFile::open_read_only_from_boundary_and_stream_verified(
                    &path,
                    header.oplog_offset,
                    header.op_count,
                    header.last_frame,
                    |file, metadata| {
                        repo.verify_opened_oplog_owner(&path, file, metadata)?;
                        oplog_stat = OplogStatFingerprint::from_file(file, metadata);
                        Ok(())
                    },
                    |payload| ObjectId::of_encoded(alg, payload) == expected_last,
                    |position, payload, op| {
                        let tail = build_streamed_tail_op(alg, position, payload, op)?;
                        tail_ops.push(tail);
                        Ok(())
                    },
                )
                .map_err(map_io)?
            {
                if let Some(err) = replay_err {
                    return Err(err);
                }
                let oplog_end = report.unrecovered_tail_offset;
                let log_file_len = oplog_end.saturating_add(report.unrecovered_tail_bytes);
                let has_tail_undo = tail_ops
                    .iter()
                    .any(|tail| tail.indexed.op_type == op_type::UNDO);
                let has_tail_run_start = tail_ops
                    .iter()
                    .any(|tail| tail.indexed.op_type == op_type::RUN_START);
                let has_rescue_ops = header.rescue_count > 0
                    || tail_ops
                        .iter()
                        .any(|tail| tail.indexed.op_type == op_type::RESCUE);
                let current_view = tail_ops
                    .last()
                    .map(|tail| tail.indexed.output_view.clone())
                    .or_else(|| Some(header.last_output_view.clone()));
                let last_git_sync = tail_ops
                    .iter()
                    .rev()
                    .find_map(|tail| tail.git_sync.clone())
                    .or_else(|| header.last_git_sync.clone());
                let tail_git_sync_count = tail_ops
                    .iter()
                    .filter(|tail| tail.git_sync.is_some())
                    .count();
                let git_sync_count = usize::try_from(header.git_sync_count)
                    .unwrap_or(usize::MAX)
                    .saturating_add(tail_git_sync_count);
                let total_op_count = header.op_count.saturating_add(tail_ops.len());
                return Ok((
                    Self {
                        state: OpIndexState::Lazy(Box::new(LazyReadOnlyIndex {
                            header,
                            ckpt_file,
                            oplog_path: path,
                            oplog_file,
                            oplog_end,
                            oplog_stat,
                            alg,
                            tail_frames,
                            tail_ops,
                            has_tail_undo,
                            has_tail_run_start,
                            has_rescue_ops,
                            current_view,
                            last_git_sync,
                            git_sync_count,
                            total_op_count,
                            recent_window: OnceLock::new(),
                            full: OnceLock::new(),
                        })),
                        store: repo.store().clone(),
                        hydrated: OnceLock::new(),
                        partial_git_syncs: Mutex::new(PartialGitSyncCache::default()),
                        log_file_len,
                        chain_state: None,
                        git_recovery_interference: false,
                    },
                    report,
                ));
            }
        }

        Self::open_read_only_from_byte_zero(repo, &path, alg, map_io)
    }

    /// Replays `.ord/oplog` from byte 0 without consulting `.ord/opindex.cache`
    /// and without mutating `.ord/oplog` or `.ord/opindex.cache`.
    ///
    /// Intended for read-only repository diagnostics (such as `ord doctor`)
    /// that must scan every frame in `.ord/oplog` rather than trusting a cached
    /// checkpoint prefix.
    pub fn open_read_only_uncached(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        let _oplog_lock = repo.lock_oplog(LockMode::Read)?;
        let path = repo.dir().join("oplog");
        let alg = repo.config().hash;
        let map_io = |e: KernelError| map_oplog_io(&path, e);
        Self::open_read_only_from_byte_zero(repo, &path, alg, map_io)
    }

    fn open_read_only_from_byte_zero(
        repo: &Repo,
        path: &std::path::Path,
        alg: HashAlgorithm,
        map_io: impl FnOnce(KernelError) -> CliError,
    ) -> Result<(Self, ReadReport), CliError> {
        let mut index = IndexData::default();
        let (log, report, replay_err) = OpLogFile::open_read_only_and_stream_verified(
            path,
            |file, metadata| repo.verify_opened_oplog_owner(path, file, metadata),
            |position, payload, op| {
                crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
            },
        )
        .map_err(map_io)?;
        if let Some(err) = replay_err {
            return Err(err);
        }
        let log_file_len = report
            .unrecovered_tail_offset
            .saturating_add(report.unrecovered_tail_bytes);
        Ok((
            Self {
                state: OpIndexState::Eager(Box::new(FullIndex { log, index })),
                store: repo.store().clone(),
                hydrated: OnceLock::new(),
                partial_git_syncs: Mutex::new(PartialGitSyncCache::default()),
                log_file_len,
                chain_state: None,
                git_recovery_interference: false,
            },
            report,
        ))
    }

    pub(crate) fn get_or_hydrate(&self) -> &HydratedGitSyncs {
        self.hydrated.get_or_init(|| {
            let index = self.index_data();
            let mut ops = index.ops.clone();
            let mut first_error: Option<u64> = None;
            for (pos, sync_id) in &index.unhydrated_git_syncs {
                let decoded = self
                    .store
                    .get(sync_id)
                    .and_then(|bytes| GitSyncRecord::decode(&bytes).map_err(KernelError::from));
                match decoded {
                    Ok(sync) => {
                        if let Some(op) = ops.get_mut(*pos) {
                            op.created = sync.revisions;
                        }
                    }
                    Err(_) => {
                        if first_error.is_none() {
                            first_error = Some(u64::try_from(*pos).unwrap_or(u64::MAX));
                        }
                    }
                }
            }
            let mut revisions = Vec::new();
            let mut revision_creator = HashMap::new();
            for op in &ops {
                for rev in &op.created {
                    if !revision_creator.contains_key(rev) {
                        revision_creator.insert(rev.clone(), op.position);
                        revisions.push(rev.clone());
                    }
                }
            }
            HydratedGitSyncs {
                ops,
                revisions,
                revision_creator,
                error: first_error,
            }
        })
    }

    /// Hydrates any deferred `GitSyncRecord` objects and returns
    /// [`KernelError::Corrupt`] at the first operation position whose
    /// `GitSyncRecord` is missing, unreadable, hash-mismatched, or undecodable.
    pub fn ensure_git_syncs_hydrated(&self) -> Result<(), CliError> {
        self.ensure_full_index_loaded()?;
        if self.index_data().unhydrated_git_syncs.is_empty() {
            return Ok(());
        }
        if let Some(index) = self.get_or_hydrate().error {
            return Err(KernelError::Corrupt { index }.into());
        }
        Ok(())
    }
}
