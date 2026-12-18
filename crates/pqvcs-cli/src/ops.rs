//! Operations, the operation index and undo targets (Requirements 5, 12).
//!
//! - [`OpIndex`] opens `.sor/oplog` and replays it: every Operation's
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
use crate::repo::Repo;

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
    /// Position of each Op_ID.
    positions: HashMap<ObjectId, usize>,
    /// For each Operation, the undo Operations whose marks make it undone.
    marked_by: Vec<Vec<usize>>,
    /// Active undo Operations (log positions) available for `ord redo`.
    undo_stack: Vec<usize>,
}

/// The replayed Operation_Log, and the open log that [`record`] appends to.
///
/// shortcut: O(n) per command, add a cached index if logs grow past ~100k operations.
#[derive(Debug)]
pub struct OpIndex {
    log: OpLogFile,
    index: IndexData,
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
        } else if input_view.as_ref() != Some(&output_view) {
            self.undo_stack.clear();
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
            self.undo_stack.retain(|&pos| pos != x);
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
        self.undo_stack.push(u);
    }
}

impl OpIndex {
    /// Opens `.sor/oplog` (the Requirement 4 recovery rules apply) and
    /// replays it. A record whose payload doesn't decode, or that has no
    /// output View, is [`KernelError::Corrupt`] at its position. Git sync
    /// Operations must also name a decodable Git_Sync_Record.
    pub fn open(repo: &Repo) -> Result<(Self, OpenReport), CliError> {
        let (log, report, operations) = OpLogFile::open_with_operations(repo.dir().join("oplog"))?;
        Ok((Self::replay(repo, log, operations)?, report))
    }

    /// Replays `.sor/oplog` without changing it, for readers holding the
    /// shared lock: the same Operations [`open`](Self::open) would give, but a
    /// torn tail is left in place and reported, a missing log is
    /// [`CliError::Io`], and [`record`] on the result fails without writing.
    pub fn open_read_only(repo: &Repo) -> Result<(Self, ReadReport), CliError> {
        let path = repo.dir().join("oplog");
        let (log, report, operations) =
            OpLogFile::open_read_only_with_operations(&path).map_err(|e| match e {
                KernelError::Io(source) => CliError::Io { path, source },
                other => other.into(),
            })?;
        Ok((Self::replay(repo, log, operations)?, report))
    }

    /// Notes that export recovery preserved Git-side interference in this
    /// process. The flag is transient command state, not log state.
    pub(crate) fn note_git_recovery_interference(&mut self) {
        self.git_recovery_interference = true;
    }

    /// Takes the one-command recovery-interference notice.
    pub(crate) fn take_git_recovery_interference(&mut self) -> bool {
        std::mem::take(&mut self.git_recovery_interference)
    }

    /// Builds the index from the already decoded Operations of `log`, then
    /// attaches the log that owns their stored records.
    fn replay(
        repo: &Repo,
        log: OpLogFile,
        operations: Vec<LocalOperationRecord>,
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
    pub(crate) fn git_syncs(&self) -> &[ObjectId] {
        &self.index.git_syncs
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
        self.index.ops.iter().rev().find(|op| {
            if op.undone {
                return false;
            }
            match op.op_type {
                op_type::SNAPSHOT | op_type::SAVE | op_type::RESTORE | op_type::UNDO_RUN => true,
                op_type::GIT_IMPORT => op.input_view.as_ref() != Some(&op.output_view),
                _ => false,
            }
        })
    }

    /// The latest active undo Operation that `ord redo` can reapply.
    pub fn redo_target(&self) -> Option<&IndexedOp> {
        self.index
            .undo_stack
            .last()
            .and_then(|&pos| self.index.ops.get(pos))
    }

    /// If `target` is a `SAVE` Operation immediately preceded in the log by an
    /// un-undone `SNAPSHOT` from the same signer, returns that `SNAPSHOT`.
    pub fn paired_snapshot(&self, target: &IndexedOp) -> Option<&IndexedOp> {
        if target.op_type != op_type::SAVE {
            return None;
        }
        let prev_pos = target.position.checked_sub(1)?;
        let prev = self.index.ops.get(prev_pos)?;
        if prev.op_type == op_type::SNAPSHOT && !prev.undone && prev.signer == target.signer {
            Some(prev)
        } else {
            None
        }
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

/// What an Operation type takes and gives (design.md, Data Models, "Operation").
struct Shape {
    /// Allowed numbers of outputs after the View.
    extra_outputs: &'static [usize],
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
        op_type::INIT => s(&[1], false, false, Some(false)),
        op_type::SNAPSHOT | op_type::RESTORE => s(&[1], false, false, None),
        op_type::SAVE => s(&[2], false, false, None),
        op_type::UNDO => s(&[0], true, false, None),
        op_type::RUN_START | op_type::RUN_END => s(&[0], false, true, Some(true)),
        op_type::UNDO_RUN => s(&[1], true, false, None),
        op_type::RESCUE => s(&[1], false, true, None),
        op_type::RUN_CLOSED => s(&[0, 1], true, false, Some(false)),
        op_type::GIT_IMPORT => s(&[1], false, false, None),
        op_type::GIT_EXPORT => s(&[1], false, true, None),
        _ => return None,
    })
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
    let bad = |m| CliError::Kernel(KernelError::InvalidParams(m));
    let shape = shape(t).ok_or(bad("unknown operation type"))?;
    if !shape.extra_outputs.contains(&created.len()) {
        return Err(bad("wrong number of outputs for the operation type"));
    }
    if shape.second != second_input.is_some() {
        return Err(bad("second input doesn't fit the operation type"));
    }
    let is_agent = matches!(signer, Signer::Agent { .. });
    if shape.agent.is_some_and(|a| a != is_agent) {
        return Err(bad("this operation type can't be signed by this signer"));
    }
    let previous_view = idx.current_view().cloned();
    if (t == op_type::INIT) != previous_view.is_none() {
        return Err(bad("init must be the first operation, and only init"));
    }
    if let Some(second) = second_input {
        if idx.by_id(second).is_none() {
            return Err(bad("second input names no earlier operation"));
        }
        // Only a run with no end and no closure can be closed (Requirement
        // 13.10; design.md, "verify" step 5).
        if t == op_type::RUN_CLOSED && !idx.run_is_open(second) {
            return Err(bad(
                "run closed must name the start of a run that is still open",
            ));
        }
    }

    // Step 1: objects first (Requirement 5.8).
    let config = repo.config();
    let store = repo.store();
    let encoded_view = view.encode()?;
    if shape.same_view
        && previous_view.as_ref() != Some(&ObjectId::of_encoded(config.hash, &encoded_view))
    {
        return Err(bad("this operation type keeps the view unchanged"));
    }
    let view_id = store.put(&encoded_view)?;
    let named = std::iter::once(&view.working_copy)
        .chain(view.branches().iter().map(|(_, id)| id))
        .chain(created);
    for id in named {
        if !store.contains(id)? {
            return Err(KernelError::NotFound(id.clone()).into());
        }
    }

    // Step 2: the record.
    let key = signer.key();
    let (delegation, agent_run) = match signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            delegation_id, run, ..
        } => (Some(delegation_id.clone()), Some(run.to_vec())),
    };
    let previous = idx
        .head(&key.key_id())
        .map_or_else(|| config.hash.zero(), <[u8]>::to_vec);
    let inputs = previous_view
        .into_iter()
        .chain(second_input.cloned())
        .collect();
    let outputs = std::iter::once(view_id)
        .chain(created.iter().cloned())
        .collect();
    let client_time = SystemClock.now();
    if let Signer::Agent { delegation, .. } = signer {
        let window = delegation.decode_record().map_err(KernelError::from)?;
        if client_time < window.not_before || client_time >= window.expiry {
            return Err(CliError::AgentWindow);
        }
    }
    let op = LocalOperationRecord {
        operation_type: t,
        repository: config.repository.to_vec(),
        signer: key.key_id(),
        delegation,
        agent_run,
        previous,
        inputs,
        outputs,
        client_time,
    };

    let git_sync = read_git_sync(repo, &op)?;
    if let Some((_, sync)) = &git_sync {
        for id in sync.commits.iter().chain(&sync.revisions) {
            if !store.contains(id)? {
                return Err(KernelError::NotFound(id.clone()).into());
            }
        }
    }

    // Step 3: signer file, signature, durable append.
    ensure_signer_file(repo, key.public())?;
    let signed = SignedRecord::sign(&op, key, config.profile)?;
    idx.log.append(&StoredRecord::from_signed(&signed))?;
    let id = op_id(&signed, config.hash);
    idx.apply(id.clone(), op, git_sync);
    Ok(id)
}

#[cfg(test)]
pub(crate) mod test_support {
    //! A repository with stored Revisions, for this module's and revset's tests.

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{Change, ChangeId, Tree};

    use super::*;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temporary directory, removed on drop (no `tempfile` crate is pinned).
    pub(crate) struct TestDir(pub(crate) PathBuf);

    impl TestDir {
        pub(crate) fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "sor-ops-test-{}-{n}-{}",
                std::process::id(),
                hex::encode(ChangeId::random().unwrap().0)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) struct Fixture {
        pub(crate) _dir: TestDir,
        pub(crate) repo: Repo,
        pub(crate) idx: OpIndex,
        pub(crate) device: Signer,
    }

    pub(crate) fn fixture() -> Fixture {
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
    pub(crate) fn revision(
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
    pub(crate) fn view(wc: &ObjectId, main: Option<&ObjectId>) -> View {
        let branches = main.map(|m| (b"main".to_vec(), m.clone())).into_iter();
        View::new(wc.clone(), branches.collect()).unwrap()
    }

    /// Records init with one Revision, as `ord init` would. Returns it.
    pub(crate) fn init(f: &mut Fixture) -> ObjectId {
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
    pub(crate) fn snapshot(f: &mut Fixture, change: ChangeId, tag: &[u8]) -> (ObjectId, ObjectId) {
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
    pub(crate) fn undo(f: &mut Fixture, target: &ObjectId) -> ObjectId {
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
}

/// Signature-dependent tests: they sign and verify Operations, so they run
/// in both builds (the `backend_tests` marker of issue #20).
#[cfg(test)]
mod backend_tests {
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::record::{DelegationRecord, DelegationScope};

    use super::test_support::*;
    use super::*;

    /// An Agent signer for run `[3; 16]`.
    fn agent(f: &Fixture) -> Signer {
        agent_for(f, [3; 16])
    }

    /// An Agent signer for `run`, with a Delegation that is always valid.
    fn agent_for(f: &Fixture, run: [u8; 16]) -> Signer {
        agent_within(f, run, 0, u64::MAX)
    }

    /// An Agent signer for `run` whose Delegation covers `not_before..expiry`.
    fn agent_within(f: &Fixture, run: [u8; 16], not_before: u64, expiry: u64) -> Signer {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let record = DelegationRecord {
            delegator: f.device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:agent".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![pqvcs_kernel::record::ActionType::Land],
            }],
            not_before,
            expiry,
        };
        let delegation = SignedRecord::sign(&record, f.device.key(), Profile::Default).unwrap();
        let delegation_id = delegation.entry_id(f.repo.config().hash);
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    }

    #[test]
    fn agent_operations_outside_the_delegation_window_are_refused() {
        let mut f = fixture();
        let rev = init(&mut f);
        let v0 = view(&rev, None);
        let now = SystemClock.now();
        // Expired, expiring by now, and not yet valid.
        for (not_before, expiry) in [(0, 1), (0, now), (u64::MAX - 1, u64::MAX)] {
            let agent = agent_within(&f, [6; 16], not_before, expiry);
            let before = f.idx.log.records().len();
            let err = record(
                &f.repo,
                &mut f.idx,
                &agent,
                op_type::RUN_START,
                &v0,
                &[],
                None,
            )
            .unwrap_err();
            assert!(matches!(err, CliError::AgentWindow), "{err}");
            assert_eq!(f.idx.log.records().len(), before, "nothing appended");
            assert!(
                !crate::keys::signer_path(&f.repo, &agent.key().key_id()).exists(),
                "no signer file for a refused operation"
            );
        }
        // Accepted from not_before on; the stored time is the one checked.
        let agent = agent_within(&f, [6; 16], now, u64::MAX);
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();
        let (_, op) = last(&f);
        assert!(op.client_time >= now);
    }

    /// The last Operation as stored, decoded.
    fn last(f: &Fixture) -> (SignedRecord<LocalOperationRecord>, LocalOperationRecord) {
        let stored = f.idx.log.records().last().unwrap();
        let signed = stored.to_signed::<LocalOperationRecord>().unwrap();
        let op = signed.decode_record().unwrap();
        (signed, op)
    }

    fn view_id(f: &Fixture, v: &View) -> ObjectId {
        ObjectId::of(f.repo.config().hash, v).unwrap()
    }

    #[test]
    fn every_operation_type_has_the_data_models_inputs_and_outputs() {
        let mut f = fixture();
        let agent = agent(&f);
        let change = ChangeId::random().unwrap();
        let mut ops: Vec<(u64, ObjectId)> = Vec::new();
        // Checks the last record against the table, then remembers its Op_ID.
        let mut check = |f: &Fixture,
                         t: u64,
                         input: Option<ObjectId>,
                         second: Option<&ObjectId>,
                         v: &View,
                         created: &[ObjectId],
                         signer: &Signer| {
            let (signed, op) = last(f);
            assert_eq!(op.operation_type, t);
            let expected_inputs: Vec<ObjectId> = input.into_iter().chain(second.cloned()).collect();
            assert_eq!(op.inputs, expected_inputs, "type {t} inputs");
            let mut expected_outputs = vec![view_id(f, v)];
            expected_outputs.extend_from_slice(created);
            assert_eq!(op.outputs, expected_outputs, "type {t} outputs");
            assert_eq!(op.signer, signer.key().key_id());
            assert_eq!(op.repository, f.repo.config().repository.to_vec());
            match signer {
                Signer::Device(_) => {
                    assert_eq!((op.delegation, op.agent_run), (None, None));
                }
                Signer::Agent {
                    delegation_id, run, ..
                } => {
                    assert_eq!(op.delegation.as_ref(), Some(delegation_id));
                    assert_eq!(op.agent_run.as_deref(), Some(&run[..]));
                }
            }
            signed
                .verify(f.repo.config().profile, signer.key().public())
                .unwrap();
            let id = op_id(&signed, f.repo.config().hash);
            ops.push((t, id.clone()));
            id
        };

        // 1 init: no inputs, [View, first Revision].
        let r0 = revision(&f.repo, change, None, b"0");
        let v0 = view(&r0, None);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::INIT,
            &v0,
            std::slice::from_ref(&r0),
            None,
        )
        .unwrap();
        check(
            &f,
            op_type::INIT,
            None,
            None,
            &v0,
            std::slice::from_ref(&r0),
            &f.device,
        );

        // 2 snapshot: [previous View], [View, new Revision].
        let r1 = revision(&f.repo, change, None, b"1");
        let v1 = view(&r1, None);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v1,
            std::slice::from_ref(&r1),
            None,
        )
        .unwrap();
        let snap = check(
            &f,
            op_type::SNAPSHOT,
            Some(view_id(&f, &v0)),
            None,
            &v1,
            std::slice::from_ref(&r1),
            &f.device,
        );

        // 3 save: [View, described Revision, new Working_Copy_Change Revision].
        let described = revision(&f.repo, change, None, b"saved");
        let next = revision(&f.repo, ChangeId::random().unwrap(), Some(&described), b"");
        let v2 = view(&next, Some(&described));
        let created = [described.clone(), next.clone()];
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v2,
            &created,
            None,
        )
        .unwrap();
        check(
            &f,
            op_type::SAVE,
            Some(view_id(&f, &v1)),
            None,
            &v2,
            &created,
            &f.device,
        );

        // 4 undo: [previous View, undone Op_ID], [View].
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::UNDO,
            &v0,
            &[],
            Some(&snap),
        )
        .unwrap();
        check(
            &f,
            op_type::UNDO,
            Some(view_id(&f, &v2)),
            Some(&snap),
            &v0,
            &[],
            &f.device,
        );

        // 5 restore: [View, new Revision].
        let r5 = revision(&f.repo, change, None, b"5");
        let v5 = view(&r5, None);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESTORE,
            &v5,
            std::slice::from_ref(&r5),
            None,
        )
        .unwrap();
        check(
            &f,
            op_type::RESTORE,
            Some(view_id(&f, &v0)),
            None,
            &v5,
            std::slice::from_ref(&r5),
            &f.device,
        );

        // 6 agent run start: [View] unchanged, Agent-signed.
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &v5,
            &[],
            None,
        )
        .unwrap();
        let start = check(
            &f,
            op_type::RUN_START,
            Some(view_id(&f, &v5)),
            None,
            &v5,
            &[],
            &agent,
        );

        // 2 snapshot by the Agent_Key: its own chain starts at the zero hash.
        let r6 = revision(&f.repo, change, None, b"6");
        let v6 = view(&r6, None);
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::SNAPSHOT,
            &v6,
            std::slice::from_ref(&r6),
            None,
        )
        .unwrap();
        let (_, op) = last(&f);
        assert_eq!(
            op.previous,
            f.repo.config().hash.digest(&last_payload_of(&f, &start))
        );
        check(
            &f,
            op_type::SNAPSHOT,
            Some(view_id(&f, &v5)),
            None,
            &v6,
            std::slice::from_ref(&r6),
            &agent,
        );

        // 7 agent run end: [View] unchanged.
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_END,
            &v6,
            &[],
            None,
        )
        .unwrap();
        check(
            &f,
            op_type::RUN_END,
            Some(view_id(&f, &v6)),
            None,
            &v6,
            &[],
            &agent,
        );

        // 8 undo by agent run: [previous View, run start Op_ID], [View, new Revision].
        let r8 = revision(&f.repo, change, None, b"8");
        let v8 = view(&r8, None);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::UNDO_RUN,
            &v8,
            std::slice::from_ref(&r8),
            Some(&start),
        )
        .unwrap();
        check(
            &f,
            op_type::UNDO_RUN,
            Some(view_id(&f, &v6)),
            Some(&start),
            &v8,
            std::slice::from_ref(&r8),
            &f.device,
        );

        // 9 rescue: [current View], [current View unchanged, Rescue_Revision].
        let rescue = revision(&f.repo, ChangeId::random().unwrap(), Some(&r8), b"rescued");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &v8,
            std::slice::from_ref(&rescue),
            None,
        )
        .unwrap();
        check(
            &f,
            op_type::RESCUE,
            Some(view_id(&f, &v8)),
            None,
            &v8,
            std::slice::from_ref(&rescue),
            &f.device,
        );

        // 10 run closed: [previous View, run start Op_ID], [View] or [View,
        // new Revision], each closing its own still-open run.
        let open_a = agent_for(&f, [4; 16]);
        record(
            &f.repo,
            &mut f.idx,
            &open_a,
            op_type::RUN_START,
            &v8,
            &[],
            None,
        )
        .unwrap();
        let start_a = check(
            &f,
            op_type::RUN_START,
            Some(view_id(&f, &v8)),
            None,
            &v8,
            &[],
            &open_a,
        );
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RUN_CLOSED,
            &v8,
            &[],
            Some(&start_a),
        )
        .unwrap();
        check(
            &f,
            op_type::RUN_CLOSED,
            Some(view_id(&f, &v8)),
            Some(&start_a),
            &v8,
            &[],
            &f.device,
        );
        let open_b = agent_for(&f, [5; 16]);
        record(
            &f.repo,
            &mut f.idx,
            &open_b,
            op_type::RUN_START,
            &v8,
            &[],
            None,
        )
        .unwrap();
        let start_b = check(
            &f,
            op_type::RUN_START,
            Some(view_id(&f, &v8)),
            None,
            &v8,
            &[],
            &open_b,
        );
        let r10 = revision(&f.repo, change, None, b"10");
        let v10 = view(&r10, None);
        let created = std::slice::from_ref(&r10);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RUN_CLOSED,
            &v10,
            created,
            Some(&start_b),
        )
        .unwrap();
        check(
            &f,
            op_type::RUN_CLOSED,
            Some(view_id(&f, &v8)),
            Some(&start_b),
            &v10,
            created,
            &f.device,
        );

        assert_eq!(ops.len(), 14);
        // Each signer's chain: previous = H(its previous payload), zero first.
        let reopened = OpIndex::open(&f.repo).unwrap().0;
        assert_eq!(reopened.ops(), f.idx.ops());
        assert_eq!(reopened.revisions(), f.idx.revisions());
        assert_eq!(reopened.creator(&rescue).unwrap().op_type, op_type::RESCUE);
        assert_eq!(reopened.creator(&described).unwrap().op_type, op_type::SAVE);
        let device_last = ops.last().unwrap().1.clone();
        assert_eq!(
            reopened.head(&f.device.key().key_id()),
            Some(device_last.digest())
        );
    }

    fn last_payload_of(f: &Fixture, id: &ObjectId) -> Vec<u8> {
        let p = f.idx.by_id(id).unwrap().position;
        f.idx.log.records()[p].payload.clone()
    }

    #[test]
    fn first_operation_of_a_signer_has_the_zero_hash_and_later_ones_chain() {
        let mut f = fixture();
        init(&mut f);
        let (_, first) = last(&f);
        assert_eq!(first.previous, f.repo.config().hash.zero());
        let (s1, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"a");
        let (_, op) = last(&f);
        let init_payload = &f.idx.log.records()[0].payload;
        assert_eq!(op.previous, f.repo.config().hash.digest(init_payload));
        // An Op_ID is the payload's hash, not the stored record's.
        let stored = f.idx.log.records()[1].encode().unwrap();
        assert_ne!(s1, ObjectId::of_encoded(f.repo.config().hash, &stored));
        assert_eq!(
            s1,
            ObjectId::of_encoded(f.repo.config().hash, &f.idx.log.records()[1].payload)
        );
    }

    #[test]
    fn repository_ids_come_from_config() {
        let mut f = fixture();
        init(&mut f);
        snapshot(&mut f, ChangeId::random().unwrap(), b"a");
        let config_id = f.repo.config().repository;
        for stored in f.idx.log.records() {
            let op = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            // The 16 bytes themselves, not their hex text.
            assert_eq!(op.repository, config_id.to_vec());
        }
    }

    #[test]
    fn undo_of_an_undo_is_a_redo_and_the_next_undo_targets_the_redone_operation() {
        let mut f = fixture();
        init(&mut f);
        let c = ChangeId::random().unwrap();
        let (s1, _) = snapshot(&mut f, c, b"1");
        let (s2, _) = snapshot(&mut f, c, b"2");
        assert_eq!(f.idx.undo_target().unwrap().op_id, s2);

        let u1 = undo(&mut f, &s2);
        assert!(f.idx.by_id(&s2).unwrap().undone);
        assert_eq!(f.idx.undo_target().unwrap().op_id, s1);

        // `undo --op <u1>`: a redo, which clears u1's marks.
        let redo = undo(&mut f, &u1);
        assert!(!f.idx.by_id(&s2).unwrap().undone);
        assert_eq!(f.idx.undo_target().unwrap().op_id, s2);
        assert!(f.idx.by_id(&redo).is_some());

        // The same after replaying the log.
        let reopened = OpIndex::open(&f.repo).unwrap().0;
        assert_eq!(reopened.undo_target().unwrap().op_id, s2);
    }

    #[test]
    fn redo_target_tracks_multi_step_undo_stack_and_clears_on_view_change() {
        let mut f = fixture();
        let r0 = init(&mut f);
        assert!(f.idx.redo_target().is_none());

        let c = ChangeId::random().unwrap();
        let (s1, _) = snapshot(&mut f, c, b"1");
        let (s2, _) = snapshot(&mut f, c, b"2");
        assert!(f.idx.redo_target().is_none());

        let u1 = undo(&mut f, &s2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);

        let u2 = undo(&mut f, &s1);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // View-unchanging RESCUE does not clear the redo stack.
        let v_cur =
            View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let rescue_rev = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"rescue");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &v_cur,
            &[rescue_rev],
            None,
        )
        .unwrap();
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Replaying the log reproduces the exact same redo stack.
        let reopened = OpIndex::open(&f.repo).unwrap().0;
        assert_eq!(reopened.redo_target().unwrap().op_id, u2);

        // Redoing u2 pops u2 and exposes u1.
        undo(&mut f, &u2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);

        // A new view-changing snapshot clears the remaining redo stack.
        snapshot(&mut f, c, b"3");
        assert!(f.idx.redo_target().is_none());
        let reopened = OpIndex::open(&f.repo).unwrap().0;
        assert!(reopened.redo_target().is_none());
    }

    #[test]
    fn paired_snapshot_matches_only_immediately_preceding_un_undone_snapshot_by_same_signer() {
        let mut f = fixture();
        init(&mut f);
        let c = ChangeId::random().unwrap();
        let (s1, r1) = snapshot(&mut f, c, b"1");
        let r2 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r1), b"next");
        let v_save = view(&r2, Some(&r1));
        let sv1 = record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v_save,
            &[r1.clone(), r2.clone()],
            None,
        )
        .unwrap();

        let sv1_op = f.idx.by_id(&sv1).unwrap().clone();
        assert_eq!(f.idx.paired_snapshot(&sv1_op).unwrap().op_id, s1);

        // A snapshot itself has no paired snapshot.
        let s1_op = f.idx.by_id(&s1).unwrap().clone();
        assert!(f.idx.paired_snapshot(&s1_op).is_none());

        // A SAVE preceded by a SAVE has no paired snapshot.
        let r3 = revision(&f.repo, ChangeId::random().unwrap(), Some(&r2), b"empty");
        let v_save2 = view(&r3, Some(&r2));
        let sv2 = record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &v_save2,
            &[r2, r3],
            None,
        )
        .unwrap();
        let sv2_op = f.idx.by_id(&sv2).unwrap().clone();
        assert!(f.idx.paired_snapshot(&sv2_op).is_none());

        // A SAVE by a different signer (agent) after a device SNAPSHOT is not paired.
        let (_s2, r4) = snapshot(&mut f, c, b"2");
        let agent_signer = agent(&f);
        let r5 = revision(
            &f.repo,
            ChangeId::random().unwrap(),
            Some(&r4),
            b"agent-save",
        );
        let v_agent = view(&r5, Some(&r4));
        let sv_agent = record(
            &f.repo,
            &mut f.idx,
            &agent_signer,
            op_type::SAVE,
            &v_agent,
            &[r4, r5],
            None,
        )
        .unwrap();
        let sv_agent_op = f.idx.by_id(&sv_agent).unwrap().clone();
        assert!(f.idx.paired_snapshot(&sv_agent_op).is_none());
    }

    #[test]
    fn undo_op_of_an_earlier_operation_marks_everything_after_it() {
        let mut f = fixture();
        init(&mut f);
        let c = ChangeId::random().unwrap();
        let (s1, _) = snapshot(&mut f, c, b"1");
        let (s2, _) = snapshot(&mut f, c, b"2");
        let (s3, _) = snapshot(&mut f, c, b"3");
        // `undo --op <s2>` takes back s2 and everything after it.
        let u = undo(&mut f, &s2);
        for id in [&s2, &s3] {
            assert!(f.idx.by_id(id).unwrap().undone);
        }
        assert_eq!(f.idx.undo_target().unwrap().op_id, s1);
        // A second, separate undo keeps its own marks when the first is redone.
        let u2 = undo(&mut f, &s1);
        undo(&mut f, &u);
        assert!(f.idx.by_id(&s1).unwrap().undone, "u2's marks stay");
        assert!(f.idx.by_id(&s2).unwrap().undone, "u2 marked s2 too");
        undo(&mut f, &u2);
        assert_eq!(f.idx.undo_target().unwrap().op_id, s3);
    }

    #[test]
    fn rescue_run_closed_and_run_operations_are_never_plain_undo_targets() {
        let mut f = fixture();
        let r0 = init(&mut f);
        assert!(f.idx.undo_target().is_none(), "init is never a target");
        let agent = agent(&f);
        let v0 = view(&r0, None);
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_END,
            &v0,
            &[],
            None,
        )
        .unwrap();
        let rescue = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"rescued");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESCUE,
            &v0,
            &[rescue],
            None,
        )
        .unwrap();
        // A second run, left open, then closed.
        let dead = agent_for(&f, [9; 16]);
        let start = record(
            &f.repo,
            &mut f.idx,
            &dead,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();
        let r1 = revision(&f.repo, ChangeId::random().unwrap(), None, b"closed");
        let v1 = view(&r1, None);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RUN_CLOSED,
            &v1,
            &[r1],
            Some(&start),
        )
        .unwrap();
        assert!(f.idx.undo_target().is_none());

        let (s, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"s");
        assert_eq!(f.idx.undo_target().unwrap().op_id, s);
        undo(&mut f, &s);
        assert!(
            f.idx.undo_target().is_none(),
            "only rescue and run ops remain"
        );
    }

    #[test]
    fn run_closed_is_refused_for_an_ended_or_already_closed_run_or_a_non_start() {
        let mut f = fixture();
        let r0 = init(&mut f);
        let v0 = view(&r0, None);
        let refused = |f: &mut Fixture, second: &ObjectId| {
            let before = f.idx.log.records().len();
            let err = record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::RUN_CLOSED,
                &v0,
                &[],
                Some(second),
            )
            .unwrap_err();
            assert!(
                matches!(err, CliError::Kernel(KernelError::InvalidParams(m)) if m.contains("still open")),
                "{err}"
            );
            assert_eq!(f.idx.log.records().len(), before, "nothing appended");
        };

        // A run that ended.
        let ended = agent_for(&f, [1; 16]);
        let ended_start = record(
            &f.repo,
            &mut f.idx,
            &ended,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();
        assert!(f.idx.run_is_open(&ended_start));
        record(
            &f.repo,
            &mut f.idx,
            &ended,
            op_type::RUN_END,
            &v0,
            &[],
            None,
        )
        .unwrap();
        assert!(!f.idx.run_is_open(&ended_start));
        refused(&mut f, &ended_start);

        // A run already closed once.
        let dead = agent_for(&f, [2; 16]);
        let dead_start = record(
            &f.repo,
            &mut f.idx,
            &dead,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RUN_CLOSED,
            &v0,
            &[],
            Some(&dead_start),
        )
        .unwrap();
        assert!(!f.idx.run_is_open(&dead_start));
        refused(&mut f, &dead_start);

        // An Operation that isn't a run start.
        let (snap, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"s");
        let v = f.idx.current_view().cloned().unwrap();
        assert_ne!(v, view_id(&f, &v0));
        let before = f.idx.log.records().len();
        let err = record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RUN_CLOSED,
            &v0,
            &[],
            Some(&snap),
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
            "{err}"
        );
        assert_eq!(f.idx.log.records().len(), before);

        // The same holds after replaying the log.
        let reopened = OpIndex::open(&f.repo).unwrap().0;
        assert!(!reopened.run_is_open(&ended_start));
        assert!(!reopened.run_is_open(&dead_start));
    }

    #[test]
    fn arguments_that_dont_fit_the_type_are_refused_and_nothing_is_written() {
        let mut f = fixture();
        let r0 = init(&mut f);
        let v0 = view(&r0, None);
        let agent = agent(&f);
        let (s, r1) = snapshot(&mut f, ChangeId::random().unwrap(), b"s");
        let v1 = view(&r1, None);
        let before = f.idx.log.records().len();
        let unknown = ObjectId::of_encoded(f.repo.config().hash, b"nothing");
        // Signer, type, View, created Revisions, second input.
        type Case<'a> = (
            &'a Signer,
            u64,
            &'a View,
            Vec<ObjectId>,
            Option<&'a ObjectId>,
        );
        let cases: Vec<Case<'_>> = vec![
            (&f.device, 99, &v1, vec![], None),
            (&f.device, op_type::INIT, &v1, vec![r1.clone()], None),
            (&f.device, op_type::SNAPSHOT, &v1, vec![], None),
            (&f.device, op_type::SAVE, &v1, vec![r1.clone()], None),
            (&f.device, op_type::UNDO, &v0, vec![], None),
            (&f.device, op_type::UNDO, &v0, vec![], Some(&unknown)),
            (&f.device, op_type::RUN_START, &v1, vec![], None),
            (&agent, op_type::RUN_START, &v0, vec![], None),
            (&agent, op_type::RUN_CLOSED, &v1, vec![], Some(&s)),
            (&f.device, op_type::RESCUE, &v0, vec![r1.clone()], None),
            (
                &f.device,
                op_type::SNAPSHOT,
                &v1,
                vec![unknown.clone()],
                None,
            ),
        ];
        for (signer, t, v, created, second) in cases {
            let err = record(&f.repo, &mut f.idx, signer, t, v, &created, second).unwrap_err();
            assert!(
                matches!(
                    err,
                    CliError::Kernel(KernelError::InvalidParams(_) | KernelError::NotFound(_))
                ),
                "type {t}: {err}"
            );
            assert_eq!(f.idx.log.records().len(), before, "type {t} wrote");
        }
    }

    #[test]
    fn record_writes_the_signer_file_before_the_first_operation() {
        let mut f = fixture();
        let path = crate::keys::signer_path(&f.repo, &f.device.key().key_id());
        assert!(!path.exists());
        init(&mut f);
        assert!(path.is_file());
    }
}

#[cfg(test)]
mod tests {
    mod git_tests {
        use pqvcs_kernel::git::{HeadState, ObjectFormat};
        use pqvcs_kernel::history::ChangeId;

        use crate::ops::test_support::*;
        use crate::ops::*;
        use crate::revset;

        fn sync_record(f: &Fixture, revisions: Vec<ObjectId>) -> ObjectId {
            let sync = GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Unborn(b"refs/heads/main".to_vec()),
                vec![],
                vec![],
                revisions,
            )
            .unwrap();
            f.repo.store().put(&sync.encode().unwrap()).unwrap()
        }

        #[test]
        fn replay_reports_a_missing_git_sync_object_at_the_operation_position() {
            let mut f = fixture();
            let wc = init(&mut f);
            let imported_revision = revision(&f.repo, ChangeId([6; 16]), None, b"import");
            let imported_view = view(&wc, Some(&imported_revision));
            let sync = sync_record(&f, vec![imported_revision]);
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_IMPORT,
                &imported_view,
                std::slice::from_ref(&sync),
                None,
            )
            .unwrap();
            std::fs::remove_file(f.repo.store().object_path(&sync)).unwrap();
            let error = OpIndex::open_read_only(&f.repo).unwrap_err();
            assert!(
                matches!(error, CliError::Kernel(KernelError::Corrupt { index: 1 })),
                "{error}"
            );
        }

        #[test]
        fn replay_reports_a_damaged_git_sync_object_at_the_operation_position() {
            let mut f = fixture();
            let wc = init(&mut f);
            let imported_revision = revision(&f.repo, ChangeId([7; 16]), None, b"import");
            let imported_view = view(&wc, Some(&imported_revision));
            let sync = sync_record(&f, vec![imported_revision]);
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_IMPORT,
                &imported_view,
                std::slice::from_ref(&sync),
                None,
            )
            .unwrap();
            let path = f.repo.store().object_path(&sync);
            let mut bytes = std::fs::read(&path).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            std::fs::write(&path, &bytes).unwrap();
            let error = OpIndex::open_read_only(&f.repo).unwrap_err();
            assert!(
                matches!(error, CliError::Kernel(KernelError::Corrupt { index: 1 })),
                "{error}"
            );
        }

        #[test]
        fn git_export_refuses_a_changed_view() {
            let mut f = fixture();
            let wc = init(&mut f);
            let changed = view(&wc, Some(&wc));
            let changed_id = ObjectId::of(f.repo.config().hash, &changed).unwrap();
            let sync = sync_record(&f, vec![]);
            let before = f.idx.current_view().cloned();
            let error = record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_EXPORT,
                &changed,
                &[sync],
                None,
            )
            .unwrap_err();
            assert!(matches!(
                error,
                CliError::Kernel(KernelError::InvalidParams(
                    "this operation type keeps the view unchanged"
                ))
            ));
            assert_eq!(f.idx.records().len(), 1);
            assert_eq!(f.idx.current_view(), before.as_ref());
            assert!(!f.repo.store().contains(&changed_id).unwrap());
        }

        #[test]
        fn git_import_registers_revisions_for_revset_and_creator() {
            let mut f = fixture();
            let wc = init(&mut f);
            let first_change = ChangeId([1; 16]);
            let second_change = ChangeId([2; 16]);
            let first = revision(&f.repo, first_change, None, b"first import");
            let second = revision(&f.repo, second_change, Some(&first), b"second import");
            let sync = sync_record(&f, vec![first.clone(), second.clone()]);
            let input = f.idx.current_view().unwrap().clone();
            let imported_view = view(&wc, Some(&second));
            let imported = record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_IMPORT,
                &imported_view,
                std::slice::from_ref(&sync),
                None,
            )
            .unwrap();
            let op = f
                .idx
                .records()
                .last()
                .unwrap()
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            assert_eq!(op.inputs, [input]);
            let output = ObjectId::of(f.repo.config().hash, &imported_view).unwrap();
            assert_eq!(op.outputs, [output, sync]);

            let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
            for idx in [&f.idx, &replayed] {
                assert_eq!(
                    idx.revisions(),
                    &[wc.clone(), first.clone(), second.clone()]
                );
                for (change, rev) in [(first_change, &first), (second_change, &second)] {
                    assert_eq!(idx.creator(rev).unwrap().op_id, imported);
                    assert_eq!(&revset::resolve(&f.repo, idx, &rev.render()).unwrap(), rev);
                    assert_eq!(
                        &revset::resolve(&f.repo, idx, &change.render()).unwrap(),
                        rev
                    );
                }
            }
        }

        #[test]
        fn plain_undo_takes_changed_imports_and_skips_exports_and_unchanged_imports() {
            let mut f = fixture();
            init(&mut f);
            let (snapshot_op, wc) = snapshot(&mut f, ChangeId([3; 16]), b"snapshot");
            let imported_revision = revision(&f.repo, ChangeId([4; 16]), None, b"import");
            let imported_view = view(&wc, Some(&imported_revision));
            let sync = sync_record(&f, vec![imported_revision]);
            let imported = record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_IMPORT,
                &imported_view,
                &[sync],
                None,
            )
            .unwrap();
            assert_eq!(f.idx.undo_target().unwrap().op_id, imported);

            let export_revision = revision(&f.repo, ChangeId([5; 16]), None, b"export");
            let sync = sync_record(&f, vec![export_revision.clone()]);
            let exported = record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_EXPORT,
                &imported_view,
                &[sync],
                None,
            )
            .unwrap();
            assert_eq!(f.idx.undo_target().unwrap().op_id, imported);

            let sync = sync_record(&f, vec![]);
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::GIT_IMPORT,
                &imported_view,
                &[sync],
                None,
            )
            .unwrap();
            let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
            assert_eq!(replayed.creator(&export_revision).unwrap().op_id, exported);
            assert_eq!(replayed.undo_target().unwrap().op_id, imported);
            undo(&mut f, &imported);
            assert_eq!(f.idx.undo_target().unwrap().op_id, snapshot_op);
        }
    }
}
