//! Lazy full-body loading state and fast-path accessors for read-only
//! [`crate::ops::OpIndex`].

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::frames::Frame;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::ops::{GitSyncApply, IndexData, IndexedOp, OpIndex};
use crate::ops_checkpoint_codec::{decode_checkpoint_body, CheckpointHeader};
use crate::ops_checkpoint_tail::decode_checkpoint_tail_ops;

/// Fully hydrated operation log and in-memory index tables.
#[derive(Debug)]
pub(crate) struct FullIndex {
    pub(crate) log: OpLogFile,
    pub(crate) index: IndexData,
}

/// One trailing operation streamed from `.ord/oplog` after `header.oplog_offset`
/// during lazy read-only open.
#[derive(Debug)]
pub(crate) struct StreamedTailOp {
    pub(crate) id: ObjectId,
    pub(crate) op: LocalOperationRecord,
    pub(crate) git_sync: Option<ObjectId>,
    pub(crate) indexed: IndexedOp,
}

/// Cloneable error captured if both checkpoint body verification and deferred
/// byte-0 `.ord/oplog` replay fail.
#[derive(Debug, Clone)]
pub(crate) enum LazyLoadError {
    Corrupt {
        index: u64,
    },
    Io {
        path: PathBuf,
        kind: io::ErrorKind,
        message: String,
    },
    Message(&'static str),
}

impl LazyLoadError {
    fn from_cli_error(err: CliError) -> Self {
        match err {
            CliError::Kernel(KernelError::Corrupt { index }) => Self::Corrupt { index },
            CliError::Io { path, source } => Self::Io {
                path,
                kind: source.kind(),
                message: source.to_string(),
            },
            CliError::Kernel(KernelError::Io(source)) => Self::Io {
                path: PathBuf::new(),
                kind: source.kind(),
                message: source.to_string(),
            },
            CliError::Kernel(KernelError::InvalidParams(msg)) => Self::Message(msg),
            _ => Self::Message("failed to load operation log"),
        }
    }

    fn to_cli_error(&self) -> CliError {
        match self {
            Self::Corrupt { index } => KernelError::Corrupt { index: *index }.into(),
            Self::Io {
                path,
                kind,
                message,
            } => CliError::Io {
                path: path.clone(),
                source: io::Error::new(*kind, message.clone()),
            },
            Self::Message(msg) => KernelError::InvalidParams(msg).into(),
        }
    }

    fn to_kernel_error(&self) -> KernelError {
        match self {
            Self::Corrupt { index } => KernelError::Corrupt { index: *index },
            Self::Io { kind, message, .. } => {
                KernelError::Io(io::Error::new(*kind, message.clone()))
            }
            Self::Message(msg) => KernelError::InvalidParams(msg),
        }
    }
}

/// Deferred read-only state backed by a verified v3 checkpoint header and an
/// already-opened, owner-verified `.ord/oplog` file handle.
#[derive(Debug)]
pub(crate) struct LazyReadOnlyIndex {
    pub(crate) header: CheckpointHeader,
    pub(crate) ckpt_file: File,
    pub(crate) oplog_path: PathBuf,
    pub(crate) oplog_file: File,
    pub(crate) oplog_end: u64,
    pub(crate) oplog_stat: Option<crate::ops_checkpoint_guard::OplogStatFingerprint>,
    pub(crate) alg: HashAlgorithm,
    pub(crate) tail_frames: Vec<Frame>,
    pub(crate) tail_ops: Vec<StreamedTailOp>,
    pub(crate) has_tail_undo: bool,
    pub(crate) has_tail_run_start: bool,
    pub(crate) has_rescue_ops: bool,
    pub(crate) current_view: Option<ObjectId>,
    pub(crate) last_git_sync: Option<ObjectId>,
    pub(crate) git_sync_count: usize,
    pub(crate) total_op_count: usize,
    pub(crate) recent_window: OnceLock<Option<Vec<IndexedOp>>>,
    pub(crate) full: OnceLock<Result<FullIndex, LazyLoadError>>,
}

/// Backing storage of [`OpIndex`]: either eagerly loaded (write path, uncached
/// read-only, or immediate byte-0 fallback) or lazily backed by a verified
/// checkpoint header.
#[derive(Debug)]
pub(crate) enum OpIndexState {
    Eager(Box<FullIndex>),
    Lazy(Box<LazyReadOnlyIndex>),
}

/// Builds a [`StreamedTailOp`] from a validated trailing frame without
/// constructing full [`IndexData`] lookup tables.
pub(crate) fn build_streamed_tail_op(
    alg: HashAlgorithm,
    position: usize,
    payload: &[u8],
    op: LocalOperationRecord,
) -> Result<StreamedTailOp, CliError> {
    let corrupt = || KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    };
    let Some(output_view) = op.outputs.first().cloned() else {
        return Err(corrupt().into());
    };
    let id = ObjectId::of_encoded(alg, payload);
    let git_sync = crate::ops::validate_git_sync_shape(&op).map_err(|e| match e {
        KernelError::Decode(_)
        | KernelError::NotFound(_)
        | KernelError::Integrity(_)
        | KernelError::InvalidParams(_) => corrupt(),
        other => other,
    })?;
    let created = if git_sync.is_some() || op.operation_type == op_type::CHECKPOINT {
        Vec::new()
    } else {
        op.outputs.get(1..).unwrap_or(&[]).to_vec()
    };
    let (input_view, second_input) =
        if matches!(op.operation_type, op_type::INIT | op_type::CHECKPOINT) {
            (None, None)
        } else {
            (op.inputs.first().cloned(), op.inputs.get(1).cloned())
        };
    let indexed = IndexedOp {
        position,
        op_id: id.clone(),
        signer: op.signer,
        op_type: op.operation_type,
        run: op.agent_run.clone(),
        input_view,
        second_input,
        output_view,
        created,
        client_time: op.client_time,
        undone: false,
    };
    Ok(StreamedTailOp {
        id,
        op,
        git_sync,
        indexed,
    })
}

/// O(1) summary fields stored in the v7 checkpoint header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeaderSummary {
    pub(crate) git_sync_count: u64,
    pub(crate) rescue_count: u64,
    pub(crate) recent_window_unique_mask: u32,
    pub(crate) has_open_agent_run: bool,
}

/// Returns whether `ops` contains any open agent run (`RUN_START` without a
/// matching `RUN_END` or `RUN_CLOSED`).
fn ops_have_open_agent_run(ops: &[IndexedOp]) -> bool {
    if !ops.iter().any(|op| op.op_type == op_type::RUN_START) {
        return false;
    }
    let mut ended_runs: HashSet<Option<&[u8]>> = HashSet::new();
    let mut closed_starts: HashSet<&ObjectId> = HashSet::new();
    for op in ops {
        if op.op_type == op_type::RUN_END {
            ended_runs.insert(op.run.as_deref());
        } else if op.op_type == op_type::RUN_CLOSED
            && let Some(start_id) = op.second_input.as_ref()
        {
            closed_starts.insert(start_id);
        }
    }
    ops.iter().any(|op| {
        op.op_type == op_type::RUN_START
            && !ended_runs.contains(&op.run.as_deref())
            && !closed_starts.contains(&op.op_id)
    })
}

/// Computes `(git_sync_count, rescue_count, recent_window_unique_mask, has_open_agent_run)`
/// for the v7 checkpoint header so encoder and lazy reader share the exact same
/// summary rules.
pub(crate) fn compute_header_summary(
    index: &IndexData,
    recent_window_count: usize,
) -> Option<HeaderSummary> {
    let git_sync_count = u64::try_from(index.git_sync_entries.len()).ok()?;
    let rescue_count = u64::try_from(
        index
            .ops
            .iter()
            .filter(|op| op.op_type == op_type::RESCUE)
            .count(),
    )
    .ok()?;
    let window_start = index.ops.len().checked_sub(recent_window_count)?;
    let window = index.ops.get(window_start..)?;
    let mut recent_window_unique_mask = 0u32;
    for (i, op) in window.iter().enumerate() {
        if !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT)
            && !op.created.is_empty()
            && op
                .created
                .iter()
                .all(|rev| index.revision_creator.get(rev) == Some(&op.position))
            && let Ok(bit) = u32::try_from(i)
            && let Some(flag) = 1u32.checked_shl(bit)
        {
            recent_window_unique_mask |= flag;
        }
    }
    // Compacted logs starting with `op_type::CHECKPOINT` may carry open agent
    // runs in the checkpoint blob, so mark `has_open_agent_run = true` to force
    // exact verification rather than ever returning a false negative.
    let has_open_agent_run = index
        .ops
        .first()
        .is_some_and(|op| op.op_type == op_type::CHECKPOINT)
        || ops_have_open_agent_run(&index.ops);
    Some(HeaderSummary {
        git_sync_count,
        rescue_count,
        recent_window_unique_mask,
        has_open_agent_run,
    })
}

impl LazyReadOnlyIndex {
    fn get_or_load_full(&self) -> Result<&FullIndex, &LazyLoadError> {
        self.full.get_or_init(|| self.load_full()).as_ref()
    }

    fn load_full(&self) -> Result<FullIndex, LazyLoadError> {
        #[cfg(any(test, debug_assertions))]
        THREAD_FULL_INDEX_LOADS.with(|c| c.set(c.get().saturating_add(1)));

        // 1. Try verifying and decoding the checkpoint body from the held file handle.
        if let Some((mut frames, mut index)) =
            decode_checkpoint_body(self.alg, &self.header, &self.ckpt_file)
            && let Ok(log_file) = self.oplog_file.try_clone()
        {
            frames.extend_from_slice(&self.tail_frames);
            for tail in &self.tail_ops {
                let sync_apply = match &tail.git_sync {
                    Some(sync_id) => GitSyncApply::Deferred(sync_id.clone()),
                    None => GitSyncApply::None,
                };
                index.apply(tail.id.clone(), tail.op.clone(), sync_apply);
            }
            let log = OpLogFile::from_read_only_parts(
                self.oplog_path.clone(),
                log_file,
                frames,
                self.oplog_end,
            );
            return Ok(FullIndex { log, index });
        }

        // 2. Fallback: replay `.ord/oplog` from byte 0 using the already-opened
        //    owner-verified file handle without reopening the path.
        let log_file = self.oplog_file.try_clone().map_err(|source| {
            LazyLoadError::from_cli_error(CliError::Io {
                path: self.oplog_path.clone(),
                source,
            })
        })?;
        let alg = self.alg;
        let mut index = IndexData::default();
        let (log, _report, replay_err) = OpLogFile::read_only_from_file_and_stream(
            self.oplog_path.clone(),
            log_file,
            |position, payload, op| {
                crate::ops_rebase::apply_streamed_op(alg, &mut index, position, payload, op)
            },
        )
        .map_err(|err| {
            LazyLoadError::from_cli_error(crate::ops_checkpoint::map_oplog_io(
                &self.oplog_path,
                err,
            ))
        })?;
        if let Some(err) = replay_err {
            return Err(LazyLoadError::from_cli_error(err));
        }
        Ok(FullIndex { log, index })
    }

    /// Checks whether `revision` was uniquely created by an operation in the
    /// checkpoint's recent-ops tail window without hydrating the full body.
    pub(crate) fn fast_last_op_creator(&self, revision: &ObjectId) -> Option<&IndexedOp> {
        if self.full.get().is_some()
            || self.has_tail_undo
            || self.header.recent_window_unique_mask == 0
        {
            return None;
        }
        let window = self
            .recent_window
            .get_or_init(|| {
                decode_checkpoint_tail_ops(
                    &self.header,
                    &self.ckpt_file,
                    self.header.recent_window_count,
                )
            })
            .as_ref()?;
        for (i, op) in window.iter().enumerate().rev() {
            if let Ok(bit) = u32::try_from(i)
                && let Some(flag) = 1u32.checked_shl(bit)
                && (self.header.recent_window_unique_mask & flag) != 0
                && !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT)
                && op.created.contains(revision)
            {
                return Some(op);
            }
        }
        None
    }

    fn recent_ops(&self, limit: usize) -> Vec<IndexedOp> {
        if limit == 0 {
            return Vec::new();
        }
        if self.full.get().is_some() || self.has_tail_undo {
            return self
                .get_or_load_full()
                .map(|full| full.index.ops.iter().rev().take(limit).cloned().collect())
                .unwrap_or_default();
        }
        let mut out = Vec::with_capacity(limit.min(self.total_op_count));
        for tail in self.tail_ops.iter().rev().take(limit) {
            out.push(tail.indexed.clone());
        }
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            if let Some(ckpt_tail) =
                decode_checkpoint_tail_ops(&self.header, &self.ckpt_file, remaining)
            {
                out.extend(ckpt_tail.into_iter().rev());
            } else {
                // Checkpoint tail read/decode failed: fall back to full body load
                // (which verifies body digest and replays `.ord/oplog` from byte 0).
                return self
                    .get_or_load_full()
                    .map(|full| full.index.ops.iter().rev().take(limit).cloned().collect())
                    .unwrap_or_default();
            }
        }
        out
    }
}

static EMPTY_INDEX: OnceLock<IndexData> = OnceLock::new();

#[cfg(any(test, debug_assertions))]
thread_local! {
    static THREAD_FULL_INDEX_LOADS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static THREAD_WRITE_OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static THREAD_READ_ONLY_OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn record_thread_write_open() {
    THREAD_WRITE_OPENS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn record_thread_read_only_open() {
    THREAD_READ_ONLY_OPENS.with(|c| c.set(c.get().saturating_add(1)));
}

impl OpIndex {
    pub(crate) fn index_data(&self) -> &IndexData {
        match &self.state {
            OpIndexState::Eager(full) => &full.index,
            OpIndexState::Lazy(lazy) => match lazy.get_or_load_full() {
                Ok(full) => &full.index,
                Err(_) => EMPTY_INDEX.get_or_init(IndexData::default),
            },
        }
    }

    pub(crate) fn log_file(&self) -> Result<&OpLogFile, KernelError> {
        match &self.state {
            OpIndexState::Eager(full) => Ok(&full.log),
            OpIndexState::Lazy(lazy) => lazy
                .get_or_load_full()
                .map(|full| &full.log)
                .map_err(LazyLoadError::to_kernel_error),
        }
    }

    pub(crate) fn eager_mut(&mut self) -> Result<&mut FullIndex, KernelError> {
        match &mut self.state {
            OpIndexState::Eager(full) => Ok(full),
            OpIndexState::Lazy(_) => Err(KernelError::InvalidParams(
                "operation log is open read-only",
            )),
        }
    }

    /// Returns the position of the first operation that created `revision`
    /// among already-indexed operations without hydrating deferred
    /// `GitSyncRecord` entries.
    pub fn first_indexed_creator_position(&self, revision: &ObjectId) -> Option<usize> {
        if let Some(hydrated) = self.hydrated.get() {
            return hydrated.revision_creator.get(revision).copied();
        }
        self.index_data().revision_creator.get(revision).copied()
    }

    /// The Operation that created `revision`.
    pub fn creator(&self, revision: &ObjectId) -> Option<&IndexedOp> {
        if let OpIndexState::Lazy(lazy) = &self.state
            && let Some(op) = lazy.fast_last_op_creator(revision)
        {
            return Some(op);
        }
        if let Some(hydrated) = self.hydrated.get() {
            return hydrated
                .revision_creator
                .get(revision)
                .and_then(|&p| hydrated.ops.get(p));
        }
        let index = self.index_data();
        if index.unhydrated_git_syncs.is_empty() {
            index
                .revision_creator
                .get(revision)
                .and_then(|&p| index.ops.get(p))
        } else {
            self.selective_git_sync_creator(index, revision)
        }
    }

    /// The current View: the last Operation's output View, without hydrating
    /// the full checkpoint body on read-only opens.
    pub fn current_view(&self) -> Option<&ObjectId> {
        match &self.state {
            OpIndexState::Eager(full) => full.index.ops.last().map(|op| &op.output_view),
            OpIndexState::Lazy(lazy) => lazy.current_view.as_ref(),
        }
    }

    /// Total number of operations in the operation log, answered in O(1)
    /// from the checkpoint header + tail overlay without hydrating the full
    /// checkpoint body on read-only opens.
    pub fn op_count(&self) -> usize {
        match &self.state {
            OpIndexState::Eager(full) => full.index.ops.len(),
            OpIndexState::Lazy(lazy) => lazy.total_op_count,
        }
    }

    /// The latest `Git_Sync_Record` ID recorded in the operation log, without
    /// hydrating the full checkpoint body on read-only opens.
    pub fn last_git_sync(&self) -> Option<&ObjectId> {
        match &self.state {
            OpIndexState::Eager(full) => full.index.git_syncs.last(),
            OpIndexState::Lazy(lazy) => lazy.last_git_sync.as_ref(),
        }
    }

    /// Total number of `Git_Sync_Record` entries recorded in the operation log,
    /// answered in O(1) from the checkpoint header + tail overlay without
    /// hydrating the full checkpoint body on read-only opens.
    pub fn git_sync_count(&self) -> usize {
        match &self.state {
            OpIndexState::Eager(full) => full.index.git_sync_entries.len(),
            OpIndexState::Lazy(lazy) => lazy.git_sync_count,
        }
    }

    /// Whether the operation log contains any `op_type::RESCUE` operation,
    /// answered in O(1) from the checkpoint header + tail overlay without
    /// hydrating the full checkpoint body on read-only opens.
    pub fn has_rescue_ops(&self) -> bool {
        match &self.state {
            OpIndexState::Eager(full) => full
                .index
                .ops
                .iter()
                .any(|op| op.op_type == op_type::RESCUE),
            OpIndexState::Lazy(lazy) => lazy.has_rescue_ops,
        }
    }

    /// Whether the operation log contains any open agent run (`RUN_START`
    /// without a matching `RUN_END` or `RUN_CLOSED`), including runs carried
    /// across a leading `op_type::CHECKPOINT` boundary.
    ///
    /// On a lazy read-only index whose checkpoint header reports no open agent
    /// runs and whose streamed tail contains no `RUN_START`, this returns
    /// `false` in O(1) without hydrating the full checkpoint body.
    pub fn has_open_agent_runs(&self) -> bool {
        if let OpIndexState::Lazy(lazy) = &self.state
            && !lazy.header.has_open_agent_run
            && !lazy.has_tail_run_start
        {
            return false;
        }
        let ops = self.ops();
        if ops_have_open_agent_run(ops) {
            return true;
        }
        if ops
            .first()
            .is_some_and(|op| op.op_type == op_type::CHECKPOINT)
        {
            let Ok(Some(ckpt)) = self.checkpoint_state() else {
                // Fail conservatively if the leading CHECKPOINT state cannot be decoded.
                return true;
            };
            if ckpt.open_agent_runs.is_empty() {
                return false;
            }
            return ckpt
                .open_agent_runs
                .iter()
                .any(|entry| self.checkpoint_run_is_open(&entry.start_op_id));
        }
        false
    }

    /// Returns whether this read-only index observed operations beyond the
    /// persisted `.ord/opindex.cache` checkpoint (or replayed from byte 0
    /// because no matching checkpoint was present).
    ///
    /// Write-capable fast paths (such as optimistic read-only `ord status`)
    /// must escalate to [`OpIndex::open`] when this returns `true` so
    /// crash-recovery validation for uncheckpointed trailing `SNAPSHOT` frames
    /// and checkpoint persistence run under `LockMode::Write`.
    pub fn has_uncheckpointed_ops(&self) -> bool {
        match &self.state {
            OpIndexState::Lazy(lazy) => !lazy.tail_ops.is_empty(),
            OpIndexState::Eager(_) => true,
        }
    }

    /// Returns up to `limit` most recent operations in newest-first order.
    ///
    /// On a lazy read-only index with no trailing `UNDO` operations, this
    /// decodes at most `limit` trailing operations using the v3 operation
    /// offset table plus any streamed tail frames without hydrating the full
    /// checkpoint body.
    pub fn recent_ops(&self, limit: usize) -> Vec<IndexedOp> {
        match &self.state {
            OpIndexState::Eager(full) => full.index.ops.iter().rev().take(limit).cloned().collect(),
            OpIndexState::Lazy(lazy) => lazy.recent_ops(limit),
        }
    }

    /// Eagerly verifies and loads the full checkpoint body (falling back to
    /// byte-0 replay on the already-opened `.ord/oplog` handle if body
    /// verification fails), returning any replay or I/O error to the caller.
    pub fn ensure_full_index_loaded(&self) -> Result<(), CliError> {
        match &self.state {
            OpIndexState::Eager(_) => Ok(()),
            OpIndexState::Lazy(lazy) => lazy
                .get_or_load_full()
                .map(|_| ())
                .map_err(LazyLoadError::to_cli_error),
        }
    }

    /// Decodes the [`OpCheckpointState`](pqvcs_kernel::record::OpCheckpointState)
    /// when this operation log starts with `op_type::CHECKPOINT`, or returns
    /// `Ok(None)` for uncompacted logs starting with `op_type::INIT`.
    pub fn checkpoint_state(
        &self,
    ) -> Result<Option<pqvcs_kernel::record::OpCheckpointState>, CliError> {
        let Some(first) = self.ops().first() else {
            return Ok(None);
        };
        if first.op_type != op_type::CHECKPOINT {
            return Ok(None);
        }
        let op = self.log_file()?.get_operation(0)?;
        let Some(blob_id) = op.outputs.get(1) else {
            return Ok(None);
        };
        let bytes = pqvcs_kernel::store::ObjectStore::get(&self.store, blob_id)?;
        let state = pqvcs_kernel::record::OpCheckpointState::decode_stored_blob(&bytes)
            .map_err(KernelError::from)?;
        Ok(Some(state))
    }

    /// Returns whether the full [`IndexData`] and frame table are currently
    /// loaded in memory.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn is_full_index_loaded(&self) -> bool {
        match &self.state {
            OpIndexState::Eager(_) => true,
            OpIndexState::Lazy(lazy) => lazy.full.get().is_some(),
        }
    }

    /// Returns the number of times [`LazyReadOnlyIndex::load_full`] has been
    /// invoked on the current thread. Used by integration tests to assert that
    /// read-only commands stay on the lazy checkpoint fast path.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn thread_full_index_load_count() -> u64 {
        THREAD_FULL_INDEX_LOADS.with(std::cell::Cell::get)
    }

    /// Returns the number of times [`OpIndex::open`] has been invoked on the
    /// current thread. Used by tests to verify that dirty `ord status` reuses
    /// the read-mode [`OpIndex`] across lock escalation when `.ord/oplog` is
    /// unchanged.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn thread_write_open_count() -> u64 {
        THREAD_WRITE_OPENS.with(std::cell::Cell::get)
    }

    /// Returns the number of times [`OpIndex::open_read_only`] has been invoked
    /// on the current thread.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn thread_read_only_open_count() -> u64 {
        THREAD_READ_ONLY_OPENS.with(std::cell::Cell::get)
    }

    /// Attempts to upgrade a read-only [`OpIndex`] to a writable [`OpIndex`]
    /// in place under [`crate::repo::LockMode::Write`] without re-reading
    /// `.ord/opindex.cache` from disk or re-parsing `.ord/oplog` from byte 0.
    ///
    /// Returns `Ok(Some((idx, report)))` when the index came from a matching
    /// checkpoint with no unrecovered tail bytes and no uncheckpointed tail
    /// operations, and `.ord/oplog`'s file identity and length are unchanged
    /// after acquiring the write lock. Returns `Ok(None)` whenever `.ord/oplog`
    /// changed concurrently or the index cannot be upgraded in place, signaling
    /// the caller to fall back to [`Self::open`].
    pub fn try_upgrade_to_write(
        self,
        repo: &crate::repo::Repo,
    ) -> Result<Option<(Self, pqvcs_kernel::log::OpenReport)>, CliError> {
        use crate::ops_checkpoint_guard::{
            current_time_ns, is_settled, stat_matches, stat_matches_and_settled,
            verify_unsettled_tail_from_file, ChainDigestState,
        };
        use crate::repo::LockMode;

        if repo.lock_mode() != LockMode::Write {
            return Err(KernelError::InvalidParams(
                "upgrading the operation log for writing requires LockMode::Write",
            )
            .into());
        }
        let OpIndexState::Lazy(lazy) = self.state else {
            return Ok(None);
        };
        let LazyReadOnlyIndex {
            header,
            ckpt_file,
            oplog_path,
            oplog_end,
            oplog_stat,
            alg,
            tail_frames,
            tail_ops,
            full,
            ..
        } = *lazy;
        if !tail_ops.is_empty()
            || !tail_frames.is_empty()
            || header.oplog_offset == 0
            || oplog_end != header.oplog_offset
            || self.log_file_len != header.oplog_offset
        {
            return Ok(None);
        }
        let Some(pre_stat) = oplog_stat else {
            return Ok(None);
        };

        let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
        let Ok((file, metadata)) =
            pqvcs_kernel::regular_file::open_with_metadata(&oplog_path, true)
        else {
            return Ok(None);
        };
        if repo
            .verify_opened_oplog_owner(&oplog_path, &file, &metadata)
            .is_err()
        {
            return Ok(None);
        }
        if metadata.len() != header.oplog_offset || !stat_matches(pre_stat, &file, &metadata) {
            return Ok(None);
        }

        let (frames, index) = match full.into_inner() {
            Some(Ok(loaded)) => (loaded.log.frames().to_vec(), loaded.index),
            Some(Err(_)) => return Ok(None),
            None => {
                let Some(decoded) = decode_checkpoint_body(alg, &header, &ckpt_file) else {
                    return Ok(None);
                };
                decoded
            }
        };

        let (settled_prefix_offset, settled_prefix_digest, needs_settle) =
            if stat_matches_and_settled(header.stat, header.written_ns, &file, &metadata) {
                (header.oplog_offset, header.chain_digest.clone(), false)
            } else if stat_matches(header.stat, &file, &metadata) {
                if !verify_unsettled_tail_from_file(
                    &file,
                    alg,
                    header.oplog_offset,
                    header.settled_prefix_offset,
                    &header.settled_prefix_digest,
                    &header.chain_digest,
                    &frames,
                ) {
                    return Ok(None);
                }
                if is_settled(header.stat, current_time_ns()) {
                    (header.oplog_offset, header.chain_digest.clone(), true)
                } else {
                    (
                        header.settled_prefix_offset,
                        header.settled_prefix_digest,
                        true,
                    )
                }
            } else {
                return Ok(None);
            };

        let log = OpLogFile::from_writable_parts(oplog_path, file, frames, header.oplog_offset);
        let chain_state = Some(ChainDigestState {
            oplog_offset: header.oplog_offset,
            digest: header.chain_digest,
            settled_prefix_offset,
            settled_prefix_digest,
            needs_settle,
        });
        let report = pqvcs_kernel::log::OpenReport {
            discarded_tail_bytes: 0,
            discarded_tail_offset: header.oplog_offset,
            sidecar: None,
        };
        Ok(Some((
            Self {
                state: OpIndexState::Eager(Box::new(FullIndex { log, index })),
                store: self.store,
                hydrated: OnceLock::new(),
                partial_git_syncs: std::sync::Mutex::new(Default::default()),
                log_file_len: header.oplog_offset,
                chain_state,
                git_recovery_interference: self.git_recovery_interference,
            },
            report,
        )))
    }
}
