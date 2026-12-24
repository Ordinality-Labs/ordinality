//! Operations, the operation index and undo targets (Requirements 5, 12).
//!
//! - [`OpIndex`] opens `.ord/oplog` and replays it: every Operation's
//!   position, Op_ID, signer, type, Views, created Revisions and undone
//!   flag; each signer's Op_Log_Head_Hash; and which Operation created each
//!   Revision. Writers open it with [`OpIndex::open`] under the exclusive
//!   lock, which recovers a torn tail; readers under the shared lock use
//!   [`OpIndex::open_read_only`], which changes nothing.
//! - [`record`] appends one Operation in the design's three steps: the
//!   objects it references are stored first, then the signer file, then the
//!   signed Operation is appended durably (Requirements 5.1, 5.3 to 5.9).
//! - [`OpIndex::undo_target`] is the Operation a plain `ord undo` takes back
//!   (Requirement 12).
//!
//! Op_IDs and head hashes are hashes of signed payloads only, never of
//! signature bytes (Requirement 5.7; E1).

use std::collections::HashMap;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::{OpLogFile, OpenReport, ReadReport};
use pqvcs_kernel::record::{op_id, op_type, LocalOperationRecord, SignedRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::keys::{ensure_signer_file, Signer};
use crate::repo::{LockMode, Repo};

/// One Operation as the index keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedOp {
    /// Position in the Operation_Log, from 0.
    pub position: usize,
    /// The Op_ID.
    pub op_id: ObjectId,
    /// The signer's Key_ID.
    pub signer: KeyId,
    /// The Operation type (Requirement 5.2).
    pub op_type: u64,
    /// The agent run ID, for Agent_Key Operations.
    pub run: Option<Vec<u8>>,
    /// The View before, `None` for init.
    pub input_view: Option<ObjectId>,
    /// The second input: the undone Operation, or the run's start Operation.
    pub second_input: Option<ObjectId>,
    /// The View after.
    pub output_view: ObjectId,
    /// The Revisions it created.
    pub created: Vec<ObjectId>,
    /// Whether it is already undone (Requirement 12.4).
    pub undone: bool,
}

/// The index built by replaying Operations, before the open log that owns
/// their stored bytes is attached.
#[derive(Debug, Default)]
struct IndexData {
    ops: Vec<IndexedOp>,
    /// Op_Log_Head_Hash per signer.
    heads: HashMap<KeyId, Vec<u8>>,
    /// Which Operation created each Revision.
    revision_creator: HashMap<ObjectId, usize>,
    /// Every created Revision, in the order created.
    revisions: Vec<ObjectId>,
    /// Git_Sync_Record outputs, in log order (including undone imports).
    git_syncs: Vec<ObjectId>,
    /// `(operation_type, Git_Sync_Record Object_ID)` pairs, in log order.
    git_sync_entries: Vec<(u64, ObjectId)>,
    /// Position of each Op_ID.
    positions: HashMap<ObjectId, usize>,
    /// For each Operation, the undo Operations whose marks make it undone.
    marked_by: Vec<Vec<usize>>,
}

/// The replayed Operation_Log, and the open log that [`record`] appends to.
///
/// shortcut: O(n) per command, add a cached index if logs grow past ~100k operations.
#[derive(Debug)]
pub struct OpIndex {
    log: OpLogFile,
    index: IndexData,
    /// Byte length of `.ord/oplog` when this index was last synced.
    log_file_len: u64,
    /// Process-local notice that export recovery just preserved Git-side
    /// interference. Never persisted; a crash or a new command clears it.
    git_recovery_interference: bool,
}

impl IndexData {
    /// Adds the next Operation to the index, using its decoded Git_Sync_Record
    /// for the created Revisions of a git import or git export.
    fn apply(
        &mut self,
        id: ObjectId,
        op: LocalOperationRecord,
        git_sync: Option<(ObjectId, GitSyncRecord)>,
    ) {
        let position = self.ops.len();
        let mut outputs = op.outputs.into_iter();
        let Some(output_view) = outputs.next() else {
            return;
        };
        let created = if let Some((sync_id, sync)) = git_sync {
            self.git_sync_entries
                .push((op.operation_type, sync_id.clone()));
            self.git_syncs.push(sync_id);
            sync.revisions
        } else {
            outputs.collect()
        };
        let mut inputs = op.inputs.into_iter();
        let (input_view, second_input) = if op.operation_type == op_type::INIT {
            (None, None)
        } else {
            (inputs.next(), inputs.next())
        };
        for rev in &created {
            if !self.revision_creator.contains_key(rev) {
                self.revision_creator.insert(rev.clone(), position);
                self.revisions.push(rev.clone());
            }
        }
        self.heads.insert(op.signer, id.digest().to_vec());
        self.positions.insert(id.clone(), position);
        self.marked_by.push(Vec::new());
        if op.operation_type == op_type::UNDO {
            self.mark(position, second_input.as_ref());
        }
        self.ops.push(IndexedOp {
            position,
            op_id: id,
            signer: op.signer,
            op_type: op.operation_type,
            run: op.agent_run,
            input_view,
            second_input,
            output_view,
            created,
            undone: false,
        });
    }

    /// The marks of the undo Operation at `u` naming `target` (design.md,
    /// "Undo targets"): naming a non-undo Operation at `x` marks every
    /// non-undo Operation at `x..u`; naming an earlier undo `v` (a redo)
    /// clears every mark `v` set. A name that matches no earlier Operation
    /// marks nothing; `ord verify` reports it.
    fn mark(&mut self, u: usize, target: Option<&ObjectId>) {
        let Some(&x) = target.and_then(|t| self.positions.get(t)) else {
            return;
        };
        if x >= u {
            return;
        }
        let names_undo = self
            .ops
            .get(x)
            .is_some_and(|op| op.op_type == op_type::UNDO);
        if names_undo {
            for (op, marks) in self.ops.iter_mut().zip(&mut self.marked_by) {
                marks.retain(|&by| by != x);
                op.undone = !marks.is_empty();
            }
            return;
        }
        let range = self.ops.get(x..u).unwrap_or_default();
        let marked: Vec<usize> = range
            .iter()
            .filter(|op| op.op_type != op_type::UNDO)
            .map(|op| op.position)
            .collect();
        for p in marked {
            if let (Some(marks), Some(op)) = (self.marked_by.get_mut(p), self.ops.get_mut(p)) {
                marks.push(u);
                op.undone = true;
            }
        }
    }
}

impl OpIndex {
    /// Opens `.ord/oplog` (the Requirement 4 recovery rules apply) and
    /// replays it. A record whose payload doesn't decode, or that has no
    /// output View, is [`KernelError::Corrupt`] at its position. Git sync
    /// Operations must also name a decodable Git_Sync_Record.
    pub fn open(repo: &Repo) -> Result<(Self, OpenReport), CliError> {
        if repo.lock_mode() != LockMode::Write {
            return Err(KernelError::InvalidParams(
                "opening the operation log for writing requires LockMode::Write",
            )
            .into());
        }
        let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
        let path = repo.dir().join("oplog");
        let (log, report, operations) = OpLogFile::open_with_operations(&path)?;
        let log_file_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok((Self::replay(repo, log, operations, log_file_len)?, report))
    }

    /// Replays `.ord/oplog` without changing it, for readers holding the
    /// shared lock: the same Operations [`open`](Self::open) would give, but a
    /// torn tail is left in place and reported, a missing log is
    /// [`CliError::Io`], and [`record`] on the result fails without writing.
    pub fn open_read_only(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        let _oplog_lock = repo.lock_oplog(LockMode::Read)?;
        let path = repo.dir().join("oplog");
        let (log, report, operations) =
            OpLogFile::open_read_only_with_operations(&path).map_err(|e| match e {
                KernelError::Io(source) => CliError::Io {
                    path: path.clone(),
                    source,
                },
                other => other.into(),
            })?;
        let log_file_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok((Self::replay(repo, log, operations, log_file_len)?, report))
    }

    /// Refreshes this index from `.ord/oplog` if another workspace appended
    /// operations since it was opened. Caller must hold `repo.lock_oplog(LockMode::Write)`.
    fn refresh_under_lock(&mut self, repo: &Repo) -> Result<bool, CliError> {
        let path = repo.dir().join("oplog");
        let current_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if current_len == self.log_file_len {
            return Ok(false);
        }
        let (log, _report, operations) = OpLogFile::open_with_operations(&path)?;
        let refreshed = Self::replay(repo, log, operations, current_len)?;
        self.log = refreshed.log;
        self.index = refreshed.index;
        self.log_file_len = current_len;
        Ok(true)
    }

    /// Notes that export recovery preserved Git-side interference in this
    /// process. The flag is transient command state, not log state.
    pub fn note_git_recovery_interference(&mut self) {
        self.git_recovery_interference = true;
    }

    /// Takes the one-command recovery-interference notice.
    pub fn take_git_recovery_interference(&mut self) -> bool {
        std::mem::take(&mut self.git_recovery_interference)
    }

    /// Builds the index from the already decoded Operations of `log`, then
    /// attaches the log that owns their stored records.
    fn replay(
        repo: &Repo,
        log: OpLogFile,
        operations: Vec<LocalOperationRecord>,
        log_file_len: u64,
    ) -> Result<Self, CliError> {
        let mut index = IndexData::default();
        let alg = repo.config().hash;
        for (position, (stored, op)) in log.records().iter().zip(operations).enumerate() {
            let corrupt = || KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            };
            if op.outputs.is_empty() {
                return Err(corrupt().into());
            }
            let id = ObjectId::of_encoded(alg, &stored.payload);
            let git_sync = read_git_sync(repo, &op).map_err(|e| match e {
                KernelError::Decode(_)
                | KernelError::NotFound(_)
                | KernelError::Integrity(_)
                | KernelError::InvalidParams(_) => corrupt(),
                other => other,
            })?;
            index.apply(id, op, git_sync);
        }
        Ok(Self {
            log,
            index,
            log_file_len,
            git_recovery_interference: false,
        })
    }

    /// Adds the next Operation to the index, using its decoded Git_Sync_Record
    /// for the created Revisions of a git import or git export.
    fn apply(
        &mut self,
        id: ObjectId,
        op: LocalOperationRecord,
        git_sync: Option<(ObjectId, GitSyncRecord)>,
    ) {
        self.index.apply(id, op, git_sync);
    }

    /// Every Operation's Stored_Record, in log order.
    pub fn records(&self) -> &[StoredRecord] {
        self.log.records()
    }

    /// Every Operation, in log order.
    pub fn ops(&self) -> &[IndexedOp] {
        &self.index.ops
    }

    /// The Operation with this Op_ID.
    pub fn by_id(&self, id: &ObjectId) -> Option<&IndexedOp> {
        self.index
            .positions
            .get(id)
            .and_then(|&p| self.index.ops.get(p))
    }

    /// The signer's Op_Log_Head_Hash, or `None` before its first Operation.
    pub fn head(&self, signer: &KeyId) -> Option<&[u8]> {
        self.index.heads.get(signer).map(Vec::as_slice)
    }

    /// The Operation that created `revision`.
    pub fn creator(&self, revision: &ObjectId) -> Option<&IndexedOp> {
        self.index
            .revision_creator
            .get(revision)
            .and_then(|&p| self.index.ops.get(p))
    }

    /// Every Revision the Operation_Log names as created, Rescue_Revisions
    /// included, in the order created.
    pub fn revisions(&self) -> &[ObjectId] {
        &self.index.revisions
    }

    /// Git_Sync_Record IDs named by git import and git export Operations.
    pub fn git_syncs(&self) -> &[ObjectId] {
        &self.index.git_syncs
    }

    /// `(operation_type, Git_Sync_Record ID)` pairs named by git import and
    /// git export Operations, in log order.
    pub fn git_sync_entries(&self) -> &[(u64, ObjectId)] {
        &self.index.git_sync_entries
    }

    /// Whether `start` is an agent run start Operation whose run has no end
    /// Operation and no run closed Operation yet.
    pub fn run_is_open(&self, start: &ObjectId) -> bool {
        let Some(start_op) = self.by_id(start) else {
            return false;
        };
        if start_op.op_type != op_type::RUN_START {
            return false;
        }
        !self.index.ops.iter().any(|op| {
            (op.op_type == op_type::RUN_END && op.run == start_op.run)
                || (op.op_type == op_type::RUN_CLOSED && op.second_input.as_ref() == Some(start))
        })
    }

    /// The current View: the last Operation's output View.
    pub fn current_view(&self) -> Option<&ObjectId> {
        self.index.ops.last().map(|op| &op.output_view)
    }

    /// The Operation a plain `ord undo` takes back: the latest snapshot,
    /// save, restore, undo-by-agent-run or View-changing git import Operation
    /// that isn't undone (Requirements 12.1, 12.2). Git export is never a target.
    pub fn undo_target(&self) -> Option<&IndexedOp> {
        self.index
            .ops
            .iter()
            .rev()
            .find(|op| !op.undone && is_undoable_op(op))
    }

    /// The active `op_type::UNDO` Operation that `ord redo` reverses: the
    /// latest `UNDO` that still has active marks in `IndexData` and has not
    /// been superseded by a newer view-changing non-undo Operation.
    pub fn redo_target(&self) -> Option<&IndexedOp> {
        for op in self.index.ops.iter().rev() {
            if op.op_type == op_type::UNDO {
                let has_active_marks = self
                    .index
                    .marked_by
                    .iter()
                    .any(|marks| marks.contains(&op.position));
                if has_active_marks && op.input_view.is_some() {
                    return Some(op);
                }
                continue;
            }
            if is_undoable_op(op) {
                return None;
            }
        }
        None
    }
}

/// Whether `op` is a view-changing non-undo Operation that `ord undo` can
/// target and that supersedes earlier undos for `ord redo`.
fn is_undoable_op(op: &IndexedOp) -> bool {
    match op.op_type {
        op_type::SNAPSHOT
        | op_type::SAVE
        | op_type::RESTORE
        | op_type::UNDO_RUN
        | op_type::REBASE
        | op_type::MERGE
        | op_type::DUPLICATE
        | op_type::TAG
        | op_type::WORKSPACE => true,
        op_type::GIT_IMPORT => op.input_view.as_ref() != Some(&op.output_view),
        _ => false,
    }
}

/// Reads a Git sync output before applying the Operation or appending it.
fn read_git_sync(
    repo: &Repo,
    op: &LocalOperationRecord,
) -> Result<Option<(ObjectId, GitSyncRecord)>, KernelError> {
    if !matches!(op.operation_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
        return Ok(None);
    }
    let inputs_and_outputs = (op.inputs.as_slice(), op.outputs.as_slice());
    let ([input_view], [output_view, sync_id]) = inputs_and_outputs else {
        return Err(KernelError::InvalidParams(
            "Git sync operations require one input and two outputs",
        ));
    };
    if op.operation_type == op_type::GIT_EXPORT && input_view != output_view {
        return Err(KernelError::InvalidParams(
            "this operation type keeps the view unchanged",
        ));
    }
    let sync = GitSyncRecord::decode(&repo.store().get(sync_id)?)?;
    Ok(Some((sync_id.clone(), sync)))
}

/// Allowed number of outputs after the View.
enum OutputCount {
    Exact(&'static [usize]),
    AtLeast(usize),
}

impl OutputCount {
    fn allows(&self, count: usize) -> bool {
        match self {
            Self::Exact(allowed) => allowed.contains(&count),
            Self::AtLeast(min) => count >= *min,
        }
    }
}

/// What an Operation type takes and gives (design.md, Data Models, "Operation").
struct Shape {
    /// Allowed numbers of outputs after the View.
    extra_outputs: OutputCount,
    /// Whether it has a second input.
    second: bool,
    /// Whether its View equals the current View.
    same_view: bool,
    /// Who may sign it: `Some(true)` only an Agent_Key, `Some(false)` only a Device_Key.
    agent: Option<bool>,
}

fn shape(t: u64) -> Option<Shape> {
    let s = |extra_outputs, second, same_view, agent| Shape {
        extra_outputs,
        second,
        same_view,
        agent,
    };
    Some(match t {
        op_type::INIT => s(OutputCount::Exact(&[1]), false, false, Some(false)),
        op_type::SNAPSHOT | op_type::RESTORE => s(OutputCount::Exact(&[1]), false, false, None),
        op_type::SAVE => s(OutputCount::Exact(&[2]), false, false, None),
        op_type::UNDO => s(OutputCount::Exact(&[0]), true, false, None),
        op_type::RUN_START | op_type::RUN_END => {
            s(OutputCount::Exact(&[0]), false, true, Some(true))
        }
        op_type::UNDO_RUN => s(OutputCount::Exact(&[1]), true, false, None),
        op_type::RESCUE => s(OutputCount::Exact(&[1]), false, true, None),
        op_type::RUN_CLOSED => s(OutputCount::Exact(&[0, 1]), true, false, Some(false)),
        op_type::GIT_IMPORT => s(OutputCount::Exact(&[1]), false, false, None),
        op_type::GIT_EXPORT => s(OutputCount::Exact(&[1]), false, true, None),
        op_type::REBASE | op_type::MERGE | op_type::DUPLICATE => {
            s(OutputCount::AtLeast(1), false, false, None)
        }
        op_type::TAG => s(OutputCount::Exact(&[0]), false, false, None),
        op_type::WORKSPACE => s(OutputCount::Exact(&[0, 1]), false, false, None),
        _ => return None,
    })
}

/// One operation specification passed to [`record_batch`].
#[derive(Debug)]
pub struct PendingOp<'a> {
    /// Operation type (`op_type::*`).
    pub op_type: u64,
    /// Output [`View`] of the operation.
    pub view: &'a View,
    /// Additional outputs after the view (revisions or a `Git_Sync_Record`).
    pub created: &'a [ObjectId],
    /// Optional second input (for undo, undo-by-agent-run, or run closed).
    pub second_input: Option<&'a ObjectId>,
}

/// Records one Operation of type `t` whose View is `view`, with additional
/// outputs `created` (Revisions, or one Git_Sync_Record for git import/export).
/// For undo, undo-by-agent-run and run closed, also takes `second_input`
/// (Requirements 5.1, 5.3 to 5.9). Returns its Op_ID.
///
/// 1. Stores `view` and checks that the objects named by the View and the
///    additional outputs are already stored, including those the sync record
///    names (the caller stores these objects first, flushed).
/// 2. Builds the record: the config's repository ID, the signer's head hash,
///    `[previous View]` (none for init) plus `second_input`, and
///    `[view] + created`.
/// 3. Writes the signer file, signs, and appends durably.
///
/// [`KernelError::InvalidParams`] when the arguments don't fit the type's
/// row of the Data Models table, with nothing written. For an Agent signer,
/// [`CliError::AgentWindow`] when the exact `client_time` it would sign is
/// outside its Delegation's `not_before..expiry` (Property 16), with nothing
/// appended.
pub fn record(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    t: u64,
    view: &View,
    created: &[ObjectId],
    second_input: Option<&ObjectId>,
) -> Result<ObjectId, CliError> {
    let op = PendingOp {
        op_type: t,
        view,
        created,
        second_input,
    };
    let mut ids = record_batch(repo, idx, signer, std::slice::from_ref(&op))?;
    ids.pop()
        .ok_or_else(|| KernelError::InvalidParams("record_batch returned no op id").into())
}

/// Records one or more chained Operations in a single durable operation-log
/// append (`OpLogFile::append_batch`).
///
/// All operations in `ops` are validated before the signer file is written or
/// any frame is appended. Each operation's `inputs[0]` chains to the previous
/// operation's output `View` and its `previous` head hash chains to the
/// previous operation's `Op_ID` digest. For an Agent signer, delegation expiry
/// is verified against `SystemClock.now()` at signing time for every operation
/// in the batch.
pub fn record_batch(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    ops: &[PendingOp<'_>],
) -> Result<Vec<ObjectId>, CliError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    let _oplog_lock = repo.lock_oplog(LockMode::Write)?;
    let stale_base_view_id = idx.current_view().cloned();
    let refreshed = idx.refresh_under_lock(repo)?;

    let bad = |m| CliError::Kernel(KernelError::InvalidParams(m));
    let config = repo.config();
    let store = repo.store();
    let is_agent = matches!(signer, Signer::Agent { .. });
    let key = signer.key();
    let (delegation_id, agent_run) = match signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            delegation_id, run, ..
        } => (Some(delegation_id.clone()), Some(run.to_vec())),
    };
    let agent_window = match signer {
        Signer::Device(_) => None,
        Signer::Agent { delegation, .. } => {
            let window = delegation.decode_record().map_err(KernelError::from)?;
            Some((window.not_before, window.expiry))
        }
    };

    // If another workspace appended to the shared oplog while this workspace
    // was scanning, rebase each pending operation's View delta onto the latest
    // View so concurrent workspaces never clobber each other or break the
    // View chain.
    let rebased_views: Option<Vec<View>> = if refreshed {
        let old_base = stale_base_view_id
            .as_ref()
            .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
            .transpose()?;
        let latest_id = idx.current_view().cloned();
        let latest_base = latest_id
            .as_ref()
            .map(|id| View::decode(&store.get(id)?).map_err(KernelError::from))
            .transpose()?;
        if let (Some(mut prev_old), Some(mut cur_latest)) = (old_base, latest_base) {
            let mut merged = Vec::with_capacity(ops.len());
            for spec in ops {
                let s = shape(spec.op_type).ok_or(bad("unknown operation type"))?;
                let next_latest = if s.same_view {
                    cur_latest.clone()
                } else {
                    rebase_view_delta(&prev_old, spec.view, &cur_latest)?
                };
                prev_old = spec.view.clone();
                cur_latest = next_latest.clone();
                merged.push(next_latest);
            }
            Some(merged)
        } else {
            None
        }
    } else {
        None
    };

    struct ValidatedOp {
        op_type: u64,
        inputs: Vec<ObjectId>,
        outputs: Vec<ObjectId>,
        git_sync: Option<(ObjectId, GitSyncRecord)>,
    }

    // Step 1: validate every operation and ensure all referenced objects exist.
    let mut previous_view = idx.current_view().cloned();
    let mut validated = Vec::with_capacity(ops.len());
    let mut unstored_views: Vec<Vec<u8>> = Vec::new();
    for (i, spec) in ops.iter().enumerate() {
        let effective_view = rebased_views
            .as_ref()
            .and_then(|v| v.get(i))
            .unwrap_or(spec.view);
        let shape = shape(spec.op_type).ok_or(bad("unknown operation type"))?;
        if !shape.extra_outputs.allows(spec.created.len()) {
            return Err(bad("wrong number of outputs for the operation type"));
        }
        if shape.second != spec.second_input.is_some() {
            return Err(bad("second input doesn't fit the operation type"));
        }
        if shape.agent.is_some_and(|a| a != is_agent) {
            return Err(bad("this operation type can't be signed by this signer"));
        }
        if (spec.op_type == op_type::INIT) != previous_view.is_none() {
            return Err(bad("init must be the first operation, and only init"));
        }
        if let Some(second) = spec.second_input {
            if idx.by_id(second).is_none() {
                return Err(bad("second input names no earlier operation"));
            }
            // Only a run with no end and no closure can be closed (Requirement
            // 13.10; design.md, "verify" step 5).
            if spec.op_type == op_type::RUN_CLOSED && !idx.run_is_open(second) {
                return Err(bad(
                    "run closed must name the start of a run that is still open",
                ));
            }
        }

        let encoded_view = effective_view.encode()?;
        let view_id = ObjectId::of_encoded(config.hash, &encoded_view);
        if shape.same_view && previous_view.as_ref() != Some(&view_id) {
            return Err(bad("this operation type keeps the view unchanged"));
        }
        let named = std::iter::once(&effective_view.working_copy)
            .chain(effective_view.branches().iter().map(|(_, id)| id))
            .chain(effective_view.tags().iter().map(|(_, id)| id))
            .chain(effective_view.workspaces().iter().map(|(_, id)| id))
            .chain(spec.created);
        for id in named {
            if !store.contains(id)? {
                return Err(KernelError::NotFound(id.clone()).into());
            }
        }
        if !store.contains(&view_id)? {
            unstored_views.push(encoded_view);
        }

        let inputs: Vec<ObjectId> = previous_view
            .into_iter()
            .chain(spec.second_input.cloned())
            .collect();
        let outputs: Vec<ObjectId> = std::iter::once(view_id.clone())
            .chain(spec.created.iter().cloned())
            .collect();

        let probe_op = LocalOperationRecord {
            operation_type: spec.op_type,
            repository: config.repository.to_vec(),
            signer: key.key_id(),
            delegation: delegation_id.clone(),
            agent_run: agent_run.clone(),
            previous: Vec::new(),
            inputs: inputs.clone(),
            outputs: outputs.clone(),
            client_time: 0,
        };
        let git_sync = read_git_sync(repo, &probe_op)?;
        if let Some((_, sync)) = &git_sync {
            for id in sync.commits.iter().chain(&sync.revisions) {
                if !store.contains(id)? {
                    return Err(KernelError::NotFound(id.clone()).into());
                }
            }
        }

        previous_view = Some(view_id);
        validated.push(ValidatedOp {
            op_type: spec.op_type,
            inputs,
            outputs,
            git_sync,
        });
    }

    // Check delegation window before persisting any view or signer file.
    if let Some((not_before, expiry)) = agent_window {
        let now = SystemClock.now();
        if now < not_before || now >= expiry {
            return Err(CliError::AgentWindow);
        }
    }

    // Store any views that were not already flushed by the caller's batch.
    for encoded_view in &unstored_views {
        store.put(encoded_view)?;
    }

    // Step 2: signer file, sign chained records, and append durably in one batch.
    ensure_signer_file(repo, key.public())?;
    let mut previous_head = idx
        .head(&key.key_id())
        .map_or_else(|| config.hash.zero(), <[u8]>::to_vec);
    let mut prepared = Vec::with_capacity(validated.len());
    let mut stored_records = Vec::with_capacity(validated.len());
    for item in validated {
        let client_time = SystemClock.now();
        if let Some((not_before, expiry)) = agent_window {
            if client_time < not_before || client_time >= expiry {
                return Err(CliError::AgentWindow);
            }
        }
        let op = LocalOperationRecord {
            operation_type: item.op_type,
            repository: config.repository.to_vec(),
            signer: key.key_id(),
            delegation: delegation_id.clone(),
            agent_run: agent_run.clone(),
            previous: previous_head,
            inputs: item.inputs,
            outputs: item.outputs,
            client_time,
        };
        let signed = SignedRecord::sign(&op, key, config.profile)?;
        let id = op_id(&signed, config.hash);
        previous_head = id.digest().to_vec();
        stored_records.push(StoredRecord::from_signed(&signed));
        prepared.push((id, op, item.git_sync));
    }

    idx.log.append_batch(&stored_records)?;
    idx.log_file_len = std::fs::metadata(repo.dir().join("oplog"))
        .map(|m| m.len())
        .unwrap_or(idx.log_file_len);
    let mut ids = Vec::with_capacity(prepared.len());
    for (id, op, git_sync) in prepared {
        idx.apply(id.clone(), op, git_sync);
        ids.push(id);
    }
    if let Some(last_view_id) = idx.current_view() {
        if let Ok(bytes) = store.get(last_view_id) {
            if let Ok(view) = View::decode(&bytes) {
                if let Ok(ws_rev) = repo.workspace_working_copy(&view) {
                    let _ = repo.write_wc_rev(ws_rev);
                }
            }
        }
    }
    Ok(ids)
}

/// Applies the delta between `old_base` and `proposed` onto `latest` so
/// concurrent workspace operations compose without losing updates from other
/// workspaces.
fn rebase_view_delta(old_base: &View, proposed: &View, latest: &View) -> Result<View, CliError> {
    use std::collections::BTreeMap;

    let working_copy = if proposed.working_copy != old_base.working_copy {
        proposed.working_copy.clone()
    } else {
        latest.working_copy.clone()
    };

    let mut branches: BTreeMap<Vec<u8>, ObjectId> = latest.branches().iter().cloned().collect();
    let old_branches: BTreeMap<&[u8], &ObjectId> = old_base
        .branches()
        .iter()
        .map(|(k, v)| (k.as_slice(), v))
        .collect();
    let prop_branches: BTreeMap<&[u8], &ObjectId> = proposed
        .branches()
        .iter()
        .map(|(k, v)| (k.as_slice(), v))
        .collect();
    for (k, v) in &prop_branches {
        if old_branches.get(k) != Some(v) {
            branches.insert((*k).to_vec(), (*v).clone());
        }
    }
    for k in old_branches.keys() {
        if !prop_branches.contains_key(k) {
            branches.remove(*k);
        }
    }

    let mut tags: BTreeMap<Vec<u8>, ObjectId> = latest.tags().iter().cloned().collect();
    let old_tags: BTreeMap<&[u8], &ObjectId> = old_base
        .tags()
        .iter()
        .map(|(k, v)| (k.as_slice(), v))
        .collect();
    let prop_tags: BTreeMap<&[u8], &ObjectId> = proposed
        .tags()
        .iter()
        .map(|(k, v)| (k.as_slice(), v))
        .collect();
    for (k, v) in &prop_tags {
        if old_tags.get(k) != Some(v) {
            tags.insert((*k).to_vec(), (*v).clone());
        }
    }
    for k in old_tags.keys() {
        if !prop_tags.contains_key(k) {
            tags.remove(*k);
        }
    }

    let mut workspaces: BTreeMap<Vec<u8>, ObjectId> = latest.workspaces().iter().cloned().collect();
    let old_ws: BTreeMap<&[u8], &ObjectId> = old_base
        .workspaces()
        .iter()
        .map(|(k, v)| (k.as_slice(), v))
        .collect();
    let prop_ws: BTreeMap<&[u8], &ObjectId> = proposed
        .workspaces()
        .iter()
        .map(|(k, v)| (k.as_slice(), v))
        .collect();
    for (k, v) in &prop_ws {
        if old_ws.get(k) != Some(v) {
            workspaces.insert((*k).to_vec(), (*v).clone());
        }
    }
    for k in old_ws.keys() {
        if !prop_ws.contains_key(k) {
            workspaces.remove(*k);
        }
    }

    Ok(View::new_with_workspaces(
        working_copy,
        branches.into_iter().collect(),
        tags.into_iter().collect(),
        workspaces.into_iter().collect(),
    )?)
}

/// Replays the operation log without modifying it, for commands holding
/// `LockMode::Read`. A missing or unreadable log is an error, and a torn tail
/// is left in place for the next writing command to recover, with a warning on
/// stderr.
pub fn open_index_read_only(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open_read_only(repo)?;
    if report.unrecovered_tail_bytes > 0 {
        eprintln!(
            "ord: warning: the operation log ends in {} bytes of an unfinished operation, not shown; \
             the next command that writes moves them to a sidecar",
            report.unrecovered_tail_bytes
        );
    }
    Ok(idx)
}

/// Opens the operation log under `LockMode::Write`, recovering any torn tail
/// into a sidecar file and printing a warning on stderr when recovery
/// occurred.
pub fn open_index_write(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open(repo)?;
    if report.discarded_tail_bytes > 0 {
        eprintln!(
            "ord: warning: discarded {} bytes of an unacknowledged operation log tail into a sidecar file",
            report.discarded_tail_bytes
        );
    }
    Ok(idx)
}

/// Finds the run start Operation whose 16-byte Run_ID matches a hex prefix.
/// Repeating a start for the same Run_ID is the malformed-log case, not an
/// ambiguity; different matching Run_IDs are.
pub fn resolve_run<'a>(idx: &'a OpIndex, prefix: &str) -> Result<&'a IndexedOp, CliError> {
    let valid =
        !prefix.is_empty() && prefix.len() <= 32 && prefix.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(CliError::UnknownRun(prefix.to_owned()));
    }
    let needle = prefix.to_ascii_lowercase();
    let mut first = None;
    let mut runs = std::collections::BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op.op_type == pqvcs_kernel::record::op_type::RUN_START)
    {
        let Some(run) = op.run.as_deref() else {
            continue;
        };
        if !hex::encode(run).starts_with(&needle) {
            continue;
        }
        if first.is_none() {
            first = Some(op);
        }
        runs.insert(run.to_vec());
    }
    match runs.len() {
        0 => Err(CliError::UnknownRun(prefix.to_owned())),
        1 => first.ok_or_else(|| CliError::UnknownRun(prefix.to_owned())),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous agent run prefix; use more Run_ID digits",
        ))),
    }
}

/// The Operation whose output View is the run's after-Tree: its end or run
/// closed Operation, or the run's last Operation when it has neither
/// (Requirement 14.3).
pub fn run_end<'a>(idx: &'a OpIndex, start: &'a IndexedOp) -> &'a IndexedOp {
    if let Some(end) = idx.ops().iter().find(|op| {
        op.position > start.position
            && ((op.op_type == pqvcs_kernel::record::op_type::RUN_END && op.run == start.run)
                || (op.op_type == pqvcs_kernel::record::op_type::RUN_CLOSED
                    && op.second_input.as_ref() == Some(&start.op_id)))
    }) {
        return end;
    }
    idx.ops()
        .iter()
        .rev()
        .find(|op| op.run == start.run)
        .unwrap_or(start)
}

#[cfg(any(test, debug_assertions))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    missing_docs,
    missing_debug_implementations
)]
pub mod test_support {
    //! A repository with stored Revisions, for unit tests across `pqvcs-cli*`.

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{Change, ChangeId, Tree};

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temporary directory, removed on drop (no `tempfile` crate is pinned).
    pub struct TestDir(pub PathBuf);

    impl TestDir {
        #[allow(clippy::new_without_default)]
        pub fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = crate::test_tmp::temp_root().join(format!(
                "sor-ops-test-{}-{n}-{}",
                std::process::id(),
                hex::encode(ChangeId::random().unwrap().0)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Default for TestDir {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub struct Fixture {
        pub _dir: TestDir,
        pub repo: Repo,
        pub idx: OpIndex,
        pub device: Signer,
    }

    pub fn fixture() -> Fixture {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
        Fixture {
            _dir: dir,
            repo,
            idx,
            device,
        }
    }

    /// Stores a Revision of `id` with `parent` and an empty Tree.
    pub fn revision(
        repo: &Repo,
        id: ChangeId,
        parent: Option<&ObjectId>,
        description: &[u8],
    ) -> ObjectId {
        let store = repo.store();
        let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
        let change = Change {
            id,
            parents: parent.into_iter().cloned().collect(),
            predecessors: vec![],
            tree,
            description: description.to_vec(),
            time: 0,
        };
        store.put(&change.encode().unwrap()).unwrap()
    }

    /// A View with the Working_Copy_Change at `wc` and `main` at `main`.
    pub fn view(wc: &ObjectId, main: Option<&ObjectId>) -> View {
        let branches = main.map(|m| (b"main".to_vec(), m.clone())).into_iter();
        View::new(wc.clone(), branches.collect()).unwrap()
    }

    /// Records init with one Revision, as `ord init` would. Returns it.
    pub fn init(f: &mut Fixture) -> ObjectId {
        let rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::INIT,
            &view(&rev, None),
            std::slice::from_ref(&rev),
            None,
        )
        .unwrap();
        rev
    }

    /// Records a snapshot that gives a new Revision of `change`. Returns (Op_ID, Revision).
    pub fn snapshot(f: &mut Fixture, change: ChangeId, tag: &[u8]) -> (ObjectId, ObjectId) {
        let rev = revision(&f.repo, change, None, tag);
        let op = record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view(&rev, None),
            std::slice::from_ref(&rev),
            None,
        )
        .unwrap();
        (op, rev)
    }

    /// Records an undo naming `target`, with the View before `target`.
    pub fn undo(f: &mut Fixture, target: &ObjectId) -> ObjectId {
        let before = f.idx.by_id(target).unwrap().input_view.clone().unwrap();
        let bytes = f.repo.store().get(&before).unwrap();
        let v = View::decode(&bytes).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::UNDO,
            &v,
            &[],
            Some(target),
        )
        .unwrap()
    }

    #[test]
    fn record_batch_chains_snapshot_and_save_in_single_append() {
        let mut f = fixture();
        let init_rev = init(&mut f);
        let init_op_id = f.idx.ops()[0].op_id.clone();

        let snap_rev = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"");
        let snap_view = view(&snap_rev, None);
        let described_rev = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&init_rev),
            b"saved msg",
        );
        let next_rev = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&described_rev),
            b"",
        );
        let save_view = view(&next_rev, Some(&described_rev));

        let batch = f.repo.store().batch();
        let snap_view_id = batch.put(&snap_view.encode().unwrap()).unwrap();
        batch.put(&save_view.encode().unwrap()).unwrap();
        batch.finish().unwrap();

        let save_created = [described_rev, next_rev];
        let ids = record_batch(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[
                PendingOp {
                    op_type: op_type::SNAPSHOT,
                    view: &snap_view,
                    created: std::slice::from_ref(&snap_rev),
                    second_input: None,
                },
                PendingOp {
                    op_type: op_type::SAVE,
                    view: &save_view,
                    created: &save_created,
                    second_input: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(ids.len(), 2);
        assert_eq!(f.idx.ops().len(), 3);
        assert_eq!(f.idx.ops()[1].op_type, op_type::SNAPSHOT);
        assert_eq!(f.idx.ops()[2].op_type, op_type::SAVE);
        assert_eq!(f.idx.ops()[2].input_view.as_ref(), Some(&snap_view_id));

        // Verify SAVE.previous chains to op_id(SNAPSHOT).digest() and
        // SNAPSHOT.previous chains to op_id(INIT).digest().
        let snap_record = f.idx.records()[1]
            .decode_signed_payload::<LocalOperationRecord>()
            .unwrap()
            .record;
        let save_record = f.idx.records()[2]
            .decode_signed_payload::<LocalOperationRecord>()
            .unwrap()
            .record;
        assert_eq!(snap_record.previous, init_op_id.digest());
        assert_eq!(save_record.previous, ids[0].digest());

        // Validation error on second op leaves index and oplog untouched.
        let before_len = f.idx.ops().len();
        let bad_rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
        let bad_view = view(&bad_rev, None);
        let err = record_batch(
            &f.repo,
            &mut f.idx,
            &f.device,
            &[
                PendingOp {
                    op_type: op_type::SNAPSHOT,
                    view: &bad_view,
                    created: std::slice::from_ref(&bad_rev),
                    second_input: None,
                },
                PendingOp {
                    op_type: op_type::SAVE,
                    view: &bad_view,
                    created: &[], // SAVE requires 2 created revisions
                    second_input: None,
                },
            ],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CliError::Kernel(KernelError::InvalidParams(_))
        ));
        assert_eq!(f.idx.ops().len(), before_len);
    }
}
