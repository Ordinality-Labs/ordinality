//! `ord agent [--name N] [--hours H] -- CMD...` and closing dead runs
//! (Requirement 13).
//!
//! The wrapper delegates to an Agent_Key that exists only in memory, passes it
//! to the child in `ORD_AGENT_KEY`, and records the run's start and end under
//! that key. A run whose wrapper died is closed by the next writing command
//! that can use an existing Device_Key as a Device-signed run closed Operation;
//! agent-mode commands otherwise fail closed rather than creating or using a
//! substitute device identity or attributing the dead run's files to the wrong
//! run inside a scoped environment.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::process::{Child, Command};

use clap::{Args, Subcommand, ValueEnum};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::object::{check_object, Blob, FileManifest, ObjectKind};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::{
    device_signer, existing_device_signer, publish_delegation, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR,
};
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::wc;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{TreeCache, TreeDiffEntry};

/// Lifecycle status of an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RunStatus {
    /// The run is open in the log and its active lock is currently held.
    Active,
    /// The run ended normally with a `run end` operation.
    Ended,
    /// The run was closed as dead by a later writing command.
    Closed,
    /// The run is open in the log, but its active lock is not held.
    Dead,
}

impl RunStatus {
    /// The stable lowercase status name used in text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Ended => "ended",
            Self::Closed => "closed",
            Self::Dead => "dead",
        }
    }
}

/// Inspection subcommands of `ord agent`.
#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// List recorded agent runs.
    List(AgentListArgs),
    /// Show metadata and changed files for one agent run.
    Show(AgentShowArgs),
}

/// Arguments of `ord agent list`.
#[derive(Debug, Args)]
pub struct AgentListArgs {
    /// Show at most this many agent runs.
    #[arg(short = 'n', value_name = "N")]
    pub count: Option<u64>,
    /// Filter by run status.
    #[arg(long, value_enum)]
    pub status: Option<RunStatus>,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord agent show`.
#[derive(Debug, Args)]
pub struct AgentShowArgs {
    /// The agent run to inspect (a Run_ID hex prefix).
    #[arg(value_name = "PREFIX")]
    pub run: String,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord agent`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct AgentArgs {
    /// Optional inspection subcommand (`list` or `show`).
    #[command(subcommand)]
    pub subcommand: Option<AgentCommand>,
    /// The agent's name, recorded as the workload ID `local:<name>`.
    #[arg(long, default_value = "agent")]
    pub name: String,
    /// How long the agent's delegation lasts, 1 to 168 hours.
    #[arg(long, default_value_t = 8)]
    pub hours: u64,
    /// The command to run, after `--`.
    #[arg(last = true, required = true)]
    pub command: Vec<OsString>,
}

/// Runs a command under its own key (Requirement 13.1), or dispatches to
/// read-only agent run inspection (`list` / `show`). The child's exit
/// status becomes this process's exit status; a signal is status 1
/// (Requirement 13.8).
pub fn agent(args: &AgentArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(subcommand) = &args.subcommand {
        return match subcommand {
            AgentCommand::List(list_args) => agent_list(list_args, ctx),
            AgentCommand::Show(show_args) => agent_show(show_args, ctx),
        };
    }
    let status = run_agent(args, ctx)?;
    if status == 0 {
        Ok(())
    } else {
        // Every key-holding value and the active lock were dropped when
        // `run_agent` returned. Exit directly so the exact child status is
        // preserved; `main` would otherwise map every error to 1.
        std::process::exit(status)
    }
}

/// The implementation, returning the child's exit status.
fn run_agent(args: &AgentArgs, ctx: &RunContext) -> Result<i32, CliError> {
    check_args(args)?;
    if [AGENT_RUN_VAR, AGENT_KEY_VAR]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        return Err(CliError::BadAgentArgs(
            "ord agent cannot start inside an agent run",
        ));
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let mut stderr = io::stderr();
    let device = device_signer(&repo, &key_store, &mut stderr)?;
    let Signer::Device(device_key) = &device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };

    // Step 1 of the design: the automatic Device_Key Snapshot. Recovery work
    // is invoked whenever its state is present; when there is none, skipping
    // those two no-op calls keeps the required order and result.
    prepare_start(&repo, &mut idx, &device, &key_store)?;

    // Step 2: the Agent_Key exists in memory only. `secret` is exportable so
    // it can be passed to the child; both it and the text are zeroizing types.
    let profile = repo.config().profile;
    let (agent_key, secret) = pqvcs_kernel::crypto::KeyPair::generate_exportable(profile)?;
    let run = ChangeId::random()?.0;

    // Step 3: the Delegation, its durable file, and the run's active lock.
    let now = SystemClock.now();
    let milliseconds_per_hour = 3_600_000u64;
    let length = args
        .hours
        .checked_mul(milliseconds_per_hour)
        .ok_or(CliError::BadAgentArgs("the delegation length overflows"))?;
    let expiry = now
        .checked_add(length)
        .ok_or(CliError::BadAgentArgs("the delegation expiry overflows"))?;
    let mut workload = b"local:".to_vec();
    workload.extend_from_slice(args.name.as_bytes());
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload,
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry,
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile)?;
    publish_delegation(&repo, &run, &signed, device_key.public())?;
    let active = create_locked_active(&repo, &run)?;

    // Step 4: the start Operation, signed by the Agent_Key.
    let agent = Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    };
    let view = current_view(&repo, &idx)?;
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )?;

    // Step 5. The repository lock is held through the spawn attempt, so a
    // command that never started can end its run before any other writer
    // sees it open, and is dropped while the child runs; `active` and the
    // Agent_Key stay held here.
    let (program, operands) = args
        .command
        .split_first()
        .ok_or(CliError::BadAgentArgs("the command is empty"))?;
    drop(device);

    // shortcut: the Agent_Key sits in the environment of every process the agent starts, readable by the same OS user; upgrade to a local signing socket if agents start sharing machines with other users.
    let mut child = match spawn_child(program, operands, &run, secret, ctx.child_dir()) {
        Ok(child) => child,
        Err(launch) => {
            if SystemClock.now() < expiry {
                match end_unlaunched_run(&repo, &mut idx, &agent) {
                    Ok(()) => {}
                    Err(CliError::AgentWindow) => delegation_expired(),
                    Err(e) => eprintln!("ord: warning: could not end the agent run: {e}"),
                }
            } else {
                delegation_expired();
            }
            drop(agent);
            drop(active);
            return Err(launch);
        }
    };
    drop(idx);
    drop(repo);
    let status = child.wait().map_err(|e| io_err(Path::new(program), e))?;

    // Step 6: reopen the repository, take the end Snapshot and record the
    // end Operation, both as the Agent_Key. When the Delegation expired while
    // the child ran, nothing more is recorded and the next writing command
    // closes the run as dead.
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    if SystemClock.now() < expiry {
        end_run(&repo, &mut idx, &agent)?;
    } else {
        delegation_expired();
    }

    // The key is dropped before the lock is released and before a nonzero
    // status exits the process.
    drop(agent);
    drop(active);
    drop(idx);
    drop(repo);
    Ok(status.code().unwrap_or(1))
}

/// Checks `ord agent`'s arguments before touching the repository
/// (Requirement 13.3; design.md, "CLI: agent runs").
fn check_args(args: &AgentArgs) -> Result<(), CliError> {
    if !(1..=168).contains(&args.hours) {
        return Err(CliError::BadAgentArgs("--hours must be from 1 to 168"));
    }
    if args.name.is_empty()
        || args.name.len() > 64
        || !args.name.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(CliError::BadAgentArgs(
            "--name must be 1 to 64 printable ASCII bytes",
        ));
    }
    if args.command.is_empty() {
        return Err(CliError::BadAgentArgs("the command is empty"));
    }
    Ok(())
}

/// The writing-command preparation needed at `ord agent` start. Pending and
/// interrupted Checkouts are recovered first when their state exists; dead
/// runs are closed; the Device_Key Snapshot comes last. Without colocation
/// or recovery state, only the last two steps are needed.
fn prepare_start(
    repo: &Repo,
    idx: &mut OpIndex,
    device: &Signer,
    key_store: &KeyStore,
) -> Result<(), CliError> {
    if super::has_colocated_git(repo) || recovery_needed(repo)? {
        super::prepare(repo, idx, device, key_store, &[])?;
    } else {
        close_dead_runs(repo, idx, key_store, device)?;
        wc::scan::snapshot(repo, idx, device)?;
    }
    Ok(())
}

/// Whether a Pending_Path or an interrupted Checkout exists. The check is a
/// no-op test only: the real recovery stays in `wc::checkout` and is reached
/// through `commands::prepare`.
fn recovery_needed(repo: &Repo) -> Result<bool, CliError> {
    let marker = repo.dir().join("checkout-pending");
    match fs::symlink_metadata(&marker) {
        Ok(_) => return Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(io_err(&marker, source)),
    }
    let state = WcState::load(repo)?;
    Ok(state
        .records
        .values()
        .any(|r| matches!(r.state, PathState::Pending { .. })))
}

fn import_git_before_end_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
) -> Result<(), CliError> {
    if super::has_colocated_git(repo) {
        crate::git::import::import(repo, idx, agent)?;
    }
    Ok(())
}

/// Step 6's end Snapshot and run end Operation, both as the Agent_Key.
/// [`record`] refuses any agent-signed Operation whose time is outside the
/// Delegation; then nothing more is recorded, WC_State is left unsaved if the
/// Snapshot was refused, and the next writing command closes the run as dead.
fn end_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> Result<(), CliError> {
    let ended = import_git_before_end_snapshot(repo, idx, agent)
        .and_then(|()| wc::scan::snapshot(repo, idx, agent))
        .and_then(|_| {
            let view = current_view(repo, idx)?;
            record(repo, idx, agent, op_type::RUN_END, &view, &[], None)
        });
    match ended {
        Ok(op) => super::finish(repo, idx, agent).map_err(|source| CliError::RecordedThenFailed {
            op: super::save::id_prefix(&op),
            source: Box::new(source),
        }),
        Err(CliError::AgentWindow) => {
            delegation_expired();
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Creates `.sor/runs/<Run_ID hex>/active` and holds its exclusive lock in
/// the returned open file (Requirement 13.9).
fn create_locked_active(repo: &Repo, run: &[u8; 16]) -> Result<File, CliError> {
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| io_err(&path, e));
    let file = file?;
    let ready = file.sync_all().and_then(|()| flush_dir_for_file(&path));
    if let Err(source) = ready {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(io_err(&path, source));
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(io_err(
                &path,
                io::Error::new(io::ErrorKind::WouldBlock, "the run active lock is held"),
            ))
        }
        Err(TryLockError::Error(source)) => {
            drop(file);
            let _ = fs::remove_file(&path);
            Err(io_err(&path, source))
        }
    }
}

/// Flushes the parent directory of a file just created in it.
fn flush_dir_for_file(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) => flush_dir_io(dir),
        None => Ok(()),
    }
}

/// `flush_dir` as an `io::Result`, for use inside standard I/O operations.
fn flush_dir_io(dir: &Path) -> io::Result<()> {
    flush_dir(dir).map_err(|e| match e {
        CliError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    })
}

/// Spawns the child with the run's two environment variables. `secret`, its
/// text and the `Command` copy all drop when this function returns, whether
/// the spawn succeeds or fails; the child's own environment is the only copy
/// that remains (Requirement 13.5).
fn spawn_child(
    program: &OsString,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    child_dir: Option<&Path>,
) -> Result<Child, CliError> {
    let secret_text = secret.to_text()?;
    let mut command = Command::new(program);
    command
        .args(operands)
        .env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret_text.as_str());
    if let Some(dir) = child_dir {
        command.current_dir(dir);
    }
    command.spawn().map_err(|e| io_err(Path::new(program), e))
}

/// The current View object named by the index.
fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let id = idx.current_view().ok_or(KernelError::InvalidParams(
        "the repository has no init operation",
    ))?;
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

/// Records the run end Operation for a run whose command could not be
/// started. No Snapshot is taken: nothing ran, so no working-copy change
/// belongs to the run, and a later writing command never closes it as dead.
fn end_unlaunched_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> Result<(), CliError> {
    let view = current_view(repo, idx)?;
    record(repo, idx, agent, op_type::RUN_END, &view, &[], None)?;
    Ok(())
}

/// Says why step 6 recorded nothing.
fn delegation_expired() {
    eprintln!("ord: the agent run's delegation expired; recording no end operation");
}

/// Records a run closed Operation, signed by the Device_Key from
/// `key_store`, for each Agent_Run whose wrapper died (Requirement 13.10).
///
/// A run counts as dead when it has a start Operation, no end or run closed
/// Operation, and this process can take the exclusive lock on its `active`
/// file. A live run's lock is held by its wrapper, so it is left alone.
/// Agent-mode commands use the run's delegating Device_Key when it already
/// exists in the key store, but otherwise leave recovery to a device-mode
/// command: an agent-accessible key-store location must not mint or plant a
/// substitute device identity.
pub fn close_dead_runs(
    repo: &Repo,
    idx: &mut OpIndex,
    key_store: &KeyStore,
    current_signer: &Signer,
) -> Result<(), CliError> {
    // shortcut: std can't catch Ctrl-C; if a signal-handling crate is ever pinned, the wrapper can close its own runs instead.
    struct OpenRun {
        start: ObjectId,
        _active: File,
    }

    let mut open = Vec::new();
    for op in idx.ops() {
        if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
            continue;
        }
        let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
            continue;
        };
        let path = repo
            .dir()
            .join("runs")
            .join(hex::encode(run))
            .join("active");
        let file = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => return Err(io_err(&path, source)),
        };
        match file.try_lock() {
            Ok(()) => open.push(OpenRun {
                start: op.op_id.clone(),
                _active: file,
            }),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(source)) => return Err(io_err(&path, source)),
        }
    }
    if open.is_empty() {
        return Ok(());
    }

    let existing_device;
    let device = match current_signer {
        Signer::Device(_) => current_signer,
        Signer::Agent { delegation, .. } => {
            let delegator = delegation
                .decode_record()
                .map_err(KernelError::from)?
                .delegator;
            let Some(signer) = existing_device_signer(repo, key_store)? else {
                return Err(CliError::DeadRunRecovery);
            };
            if signer.key().key_id() != delegator {
                return Err(CliError::DeadRunRecovery);
            }
            existing_device = signer;
            &existing_device
        }
    };
    for run in open {
        let scan = wc::scan::scan_revision(repo, idx, &[])?;
        for warning in &scan.report.warnings {
            eprintln!("ord: warning: {warning}");
        }
        let (view, created) = match scan.changed {
            Some((view, rev)) => (view, vec![rev]),
            None => (current_view(repo, idx)?, Vec::new()),
        };
        record(
            repo,
            idx,
            device,
            op_type::RUN_CLOSED,
            &view,
            &created,
            Some(&run.start),
        )?;
        // WC_State describes the Operation_Log only once the run closed
        // Operation naming its Revision is durable.
        scan.state.save(repo)?;
    }
    Ok(())
}

/// Maximum file size (in bytes) for computing line-level diffstats in `agent show`.
const MAX_DIFFSTAT_BYTES: u64 = 1 << 20;

/// Metadata summary for one recorded agent run.
#[derive(Debug, PartialEq, Eq)]
struct RunSummary {
    run_id: String,
    workload: Option<Vec<u8>>,
    status: RunStatus,
    started_at: u64,
    ended_at: Option<u64>,
    duration_secs: Option<u64>,
    start_op: ObjectId,
    end_op: Option<ObjectId>,
    operations: u64,
    undone: bool,
}

/// Net file-level action for a path touched during an agent run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileAction {
    Added,
    Modified,
    Deleted,
}

impl FileAction {
    fn code(self) -> &'static str {
        match self {
            Self::Added => "A",
            Self::Modified => "M",
            Self::Deleted => "D",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

/// Line diffstat classification for one changed path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffStat {
    /// Regular UTF-8 text file diffstat.
    Lines { added: u64, removed: u64 },
    /// Binary or non-UTF-8 regular file.
    Binary,
    /// Non-regular entry (symlink, directory, submodule, conflict) or oversized blob.
    Unavailable,
}

/// Aggregated per-file change summary for `ord agent show`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileChangeSummary {
    path: Vec<u8>,
    action: FileAction,
    stat: DiffStat,
}

/// One chronological operation entry in `ord agent show`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TimelineEntry {
    op_id: ObjectId,
    op_type: u64,
    time: u64,
    revision: Option<ObjectId>,
    description: Option<Vec<u8>>,
}

/// First `RUN_START` and first closing marker after start for one `run` ID.
struct RunListEntry<'a> {
    start: &'a IndexedOp,
    closing_end: Option<&'a IndexedOp>,
}

/// Single-pass index over `OpIndex::ops()` for `agent_list`.
struct RunListIndex<'a> {
    /// First `RUN_START` per `run` ID in log order (ascending `position`).
    entries: Vec<RunListEntry<'a>>,
    /// Last operation in the log for each `run` ID.
    last_op_by_run: HashMap<&'a [u8], &'a IndexedOp>,
    /// All `run` IDs that have a `RUN_END` operation anywhere in the log.
    ended_runs: HashSet<&'a [u8]>,
    /// All `start.op_id` targets named by a `RUN_CLOSED` operation anywhere in the log.
    closed_starts: HashSet<&'a ObjectId>,
    /// All `start.op_id` targets named by an active (non-undone) `UNDO_RUN` operation.
    undone_starts: HashSet<&'a ObjectId>,
    /// Ascending operation positions for each signer.
    ops_by_signer: HashMap<&'a KeyId, Vec<usize>>,
    /// Ascending positions of `RUN_CLOSED` operations after their target `RUN_START`
    /// whose signer differs from `start.signer` (to avoid double-counting).
    extra_closed_ops_by_start: HashMap<&'a ObjectId, Vec<usize>>,
}

impl<'a> RunListIndex<'a> {
    fn build(idx: &'a OpIndex) -> Self {
        let mut entries: Vec<RunListEntry<'a>> = Vec::new();
        let mut run_index_by_run: HashMap<&'a [u8], usize> = HashMap::new();
        let mut run_index_by_start_op: HashMap<&'a ObjectId, usize> = HashMap::new();
        let mut last_op_by_run: HashMap<&'a [u8], &'a IndexedOp> = HashMap::new();
        let mut ended_runs: HashSet<&'a [u8]> = HashSet::new();
        let mut closed_starts: HashSet<&'a ObjectId> = HashSet::new();
        let mut undone_starts: HashSet<&'a ObjectId> = HashSet::new();
        let mut ops_by_signer: HashMap<&'a KeyId, Vec<usize>> = HashMap::new();
        let mut extra_closed_ops_by_start: HashMap<&'a ObjectId, Vec<usize>> = HashMap::new();

        for op in idx.ops() {
            ops_by_signer
                .entry(&op.signer)
                .or_default()
                .push(op.position);

            if let Some(run) = op.run.as_deref() {
                last_op_by_run.insert(run, op);
            }

            match op.op_type {
                op_type::RUN_START => {
                    let Some(run) = op.run.as_deref() else {
                        continue;
                    };
                    if !run_index_by_run.contains_key(run) {
                        let entry_idx = entries.len();
                        entries.push(RunListEntry {
                            start: op,
                            closing_end: None,
                        });
                        run_index_by_run.insert(run, entry_idx);
                        run_index_by_start_op.insert(&op.op_id, entry_idx);
                    }
                }
                op_type::RUN_END => {
                    if let Some(run) = op.run.as_deref() {
                        ended_runs.insert(run);
                        if let Some(entry) = run_index_by_run
                            .get(run)
                            .and_then(|&entry_idx| entries.get_mut(entry_idx))
                        {
                            if entry.closing_end.is_none() {
                                entry.closing_end = Some(op);
                            }
                        }
                    }
                }
                op_type::RUN_CLOSED => {
                    if let Some(target) = op.second_input.as_ref() {
                        closed_starts.insert(target);
                        if let Some(entry) = run_index_by_start_op
                            .get(target)
                            .and_then(|&entry_idx| entries.get_mut(entry_idx))
                        {
                            if entry.closing_end.is_none() {
                                entry.closing_end = Some(op);
                            }
                            if op.signer != entry.start.signer {
                                extra_closed_ops_by_start
                                    .entry(target)
                                    .or_default()
                                    .push(op.position);
                            }
                        }
                    }
                }
                op_type::UNDO_RUN if !op.undone => {
                    if let Some(target) = op.second_input.as_ref() {
                        undone_starts.insert(target);
                    }
                }
                _ => {}
            }
        }

        Self {
            entries,
            last_op_by_run,
            ended_runs,
            closed_starts,
            undone_starts,
            ops_by_signer,
            extra_closed_ops_by_start,
        }
    }

    fn iter_newest_first(&self) -> impl Iterator<Item = &RunListEntry<'a>> {
        self.entries.iter().rev()
    }

    fn end_of(&self, entry: &RunListEntry<'a>) -> &'a IndexedOp {
        entry.closing_end.unwrap_or_else(|| {
            entry
                .start
                .run
                .as_deref()
                .and_then(|run| self.last_op_by_run.get(run).copied())
                .unwrap_or(entry.start)
        })
    }

    fn is_open(&self, start: &IndexedOp) -> bool {
        let Some(run) = start.run.as_deref() else {
            return false;
        };
        !self.ended_runs.contains(run) && !self.closed_starts.contains(&start.op_id)
    }

    fn is_undone(&self, start: &IndexedOp) -> bool {
        self.undone_starts.contains(&start.op_id)
    }

    fn operation_count(&self, start: &IndexedOp, end: &IndexedOp) -> u64 {
        let by_signer = self
            .ops_by_signer
            .get(&start.signer)
            .map_or(0, |positions| {
                count_in_range(positions, start.position, end.position)
            });
        let extra_closed = self
            .extra_closed_ops_by_start
            .get(&start.op_id)
            .map_or(0, |positions| {
                count_in_range(positions, start.position, end.position)
            });
        u64::try_from(by_signer.saturating_add(extra_closed)).unwrap_or(u64::MAX)
    }
}

fn count_in_range(positions: &[usize], start: usize, end: usize) -> usize {
    let lo = positions.partition_point(|&pos| pos < start);
    positions
        .get(lo..)
        .map_or(0, |tail| tail.partition_point(|&pos| pos <= end))
}

/// Formats an elapsed duration in whole seconds as `12s`, `3m 45s`, `1h 02m`,
/// or `-` for open runs.
fn format_duration(secs: Option<u64>) -> String {
    let Some(s) = secs else {
        return "-".to_owned();
    };
    if s < 60 {
        return format!("{s}s");
    }
    if s < 3_600 {
        let mins = s.checked_div(60).unwrap_or(0);
        let rem_secs = s.checked_rem(60).unwrap_or(0);
        return format!("{mins}m {rem_secs:02}s");
    }
    let hours = s.checked_div(3_600).unwrap_or(0);
    let mins = s
        .checked_rem(3_600)
        .unwrap_or(0)
        .checked_div(60)
        .unwrap_or(0);
    format!("{hours}h {mins:02}m")
}

/// Lists recorded agent runs under a shared read lock without mutating state.
fn agent_list(args: &AgentListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;

    let run_index = RunListIndex::build(&idx);

    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut runs = Vec::new();
    for entry in run_index.iter_newest_first() {
        if runs.len() >= limit {
            break;
        }
        let end = run_index.end_of(entry);
        let is_open = run_index.is_open(entry.start);
        let operations = run_index.operation_count(entry.start, end);
        let undone = run_index.is_undone(entry.start);
        let summary = summarize_run_with_precomputed(
            &repo,
            &idx,
            entry.start,
            end,
            is_open,
            operations,
            undone,
        )?;
        if args.status.is_some_and(|want| summary.status != want) {
            continue;
        }
        runs.push(summary);
    }

    if args.json {
        let items = runs
            .iter()
            .map(|summary| Json::Object(run_summary_fields(summary)))
            .collect();
        return super::log::print(&json::success(
            "agent list",
            Json::Object(vec![("runs", Json::Array(items))]),
        ));
    }

    let mut out = String::new();
    for run in &runs {
        let prefix = super::log::prefix(&run.run_id, super::log::RUN_PREFIX);
        let workload = run
            .workload
            .as_deref()
            .map_or_else(|| "(workload unknown)".to_owned(), escape);
        let started = super::log::format_time(run.started_at);
        let ended = run
            .ended_at
            .map_or_else(|| "-".to_owned(), super::log::format_time);
        let duration = format_duration(run.duration_secs);
        let ops_word = if run.operations == 1 { "op" } else { "ops" };
        let undone = if run.undone { "  [undone]" } else { "" };
        let _ = writeln!(
            out,
            "{prefix}  {:<6}  {started}  {ended:<20}  {duration:<7}  {} {ops_word}  {workload}{undone}",
            run.status.as_str(),
            run.operations,
        );
    }
    super::log::print(&out)
}

/// Shows metadata, changed files with diffstats, and operation timeline for one
/// agent run under a shared read lock.
fn agent_show(args: &AgentShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let summary = summarize_run(&repo, &idx, start, end)?;
    let changes = changed_summary_by_run(&repo, &idx, start, end)?;
    let timeline = run_timeline(&repo, &idx, start, end)?;

    if args.json {
        let mut members = run_summary_fields(&summary);
        let paths = changes
            .iter()
            .map(|change| Json::text(escape(&change.path)))
            .collect();
        members.push(("changed_paths", Json::Array(paths)));
        let change_items = changes
            .iter()
            .map(|change| {
                let (added_lines, removed_lines, binary) = match change.stat {
                    DiffStat::Lines { added, removed } => (
                        Json::Number(added),
                        Json::Number(removed),
                        Json::Bool(false),
                    ),
                    DiffStat::Binary => (Json::Null, Json::Null, Json::Bool(true)),
                    DiffStat::Unavailable => (Json::Null, Json::Null, Json::Bool(false)),
                };
                Json::Object(vec![
                    ("path", Json::text(escape(&change.path))),
                    ("action", Json::text(change.action.as_str())),
                    ("added_lines", added_lines),
                    ("removed_lines", removed_lines),
                    ("binary", binary),
                ])
            })
            .collect();
        members.push(("changes", Json::Array(change_items)));
        let timeline_items = timeline
            .iter()
            .map(|entry| {
                Json::Object(vec![
                    ("op_id", Json::text(entry.op_id.render())),
                    ("op_type", Json::text(super::log::type_name(entry.op_type))),
                    ("time", Json::text(super::log::format_time(entry.time))),
                    (
                        "revision",
                        entry
                            .revision
                            .as_ref()
                            .map_or(Json::Null, |id| Json::text(id.render())),
                    ),
                    (
                        "description",
                        entry
                            .description
                            .as_deref()
                            .map_or(Json::Null, |d| Json::text(escape(d))),
                    ),
                ])
            })
            .collect();
        members.push(("timeline", Json::Array(timeline_items)));
        return super::log::print(&json::success("agent show", Json::Object(members)));
    }

    let mut out = String::new();
    let workload = summary
        .workload
        .as_deref()
        .map_or_else(|| "(workload unknown)".to_owned(), escape);
    let _ = writeln!(out, "run:        {}", summary.run_id);
    let _ = writeln!(out, "workload:   {workload}");
    let undone_suffix = if summary.undone { " [undone]" } else { "" };
    let _ = writeln!(
        out,
        "status:     {}{undone_suffix}",
        summary.status.as_str()
    );
    let _ = writeln!(
        out,
        "started:    {}  {}",
        super::log::format_time(summary.started_at),
        super::log::hex_prefix(summary.start_op.digest(), super::log::HEX_PREFIX),
    );
    if let (Some(ended_at), Some(end_op)) = (summary.ended_at, summary.end_op.as_ref()) {
        let _ = writeln!(
            out,
            "ended:      {}  {}",
            super::log::format_time(ended_at),
            super::log::hex_prefix(end_op.digest(), super::log::HEX_PREFIX),
        );
    }
    if summary.duration_secs.is_some() {
        let _ = writeln!(
            out,
            "duration:   {}",
            format_duration(summary.duration_secs)
        );
    }
    let _ = writeln!(out, "operations: {}", summary.operations);
    if changes.is_empty() {
        let _ = writeln!(out, "changed:    (none)");
    } else {
        let _ = writeln!(out, "changed ({}):", changes.len());
        for change in &changes {
            let escaped = escape(&change.path);
            let code = change.action.code();
            match change.stat {
                DiffStat::Lines { added, removed } => {
                    let _ = writeln!(out, "  {code}  {escaped}  (+{added}/-{removed})");
                }
                DiffStat::Binary => {
                    let _ = writeln!(out, "  {code}  {escaped}  (binary)");
                }
                DiffStat::Unavailable => {
                    let _ = writeln!(out, "  {code}  {escaped}");
                }
            }
        }
    }
    let _ = writeln!(out, "timeline ({}):", timeline.len());
    for entry in &timeline {
        let time = super::log::format_time(entry.time);
        let op_prefix = super::log::hex_prefix(entry.op_id.digest(), super::log::HEX_PREFIX);
        let kind = super::log::type_name(entry.op_type);
        match (entry.revision.as_ref(), entry.description.as_deref()) {
            (Some(rev), Some(desc)) => {
                let rev_prefix = super::log::hex_prefix(rev.digest(), super::log::HEX_PREFIX);
                let _ = writeln!(
                    out,
                    "  {time}  {op_prefix}  {kind:<10}  {rev_prefix}  {}",
                    escape(desc)
                );
            }
            (Some(rev), None) => {
                let rev_prefix = super::log::hex_prefix(rev.digest(), super::log::HEX_PREFIX);
                let _ = writeln!(out, "  {time}  {op_prefix}  {kind:<10}  {rev_prefix}");
            }
            (None, _) => {
                let _ = writeln!(out, "  {time}  {op_prefix}  {kind}");
            }
        }
    }
    super::log::print(&out)
}

fn run_summary_fields(summary: &RunSummary) -> Vec<(&'static str, Json)> {
    vec![
        ("run_id", Json::text(summary.run_id.clone())),
        (
            "workload",
            summary
                .workload
                .as_deref()
                .map_or(Json::Null, |w| Json::text(escape(w))),
        ),
        ("status", Json::text(summary.status.as_str())),
        (
            "started_at",
            Json::text(super::log::format_time(summary.started_at)),
        ),
        (
            "ended_at",
            summary
                .ended_at
                .map_or(Json::Null, |t| Json::text(super::log::format_time(t))),
        ),
        ("start_op", Json::text(summary.start_op.render())),
        (
            "end_op",
            summary
                .end_op
                .as_ref()
                .map_or(Json::Null, |id| Json::text(id.render())),
        ),
        ("operations", Json::Number(summary.operations)),
        ("undone", Json::Bool(summary.undone)),
        (
            "duration_secs",
            summary.duration_secs.map_or(Json::Null, Json::Number),
        ),
    ]
}

fn run_is_undone(idx: &OpIndex, start_op: &ObjectId) -> bool {
    idx.ops().iter().any(|op| {
        op.op_type == op_type::UNDO_RUN && !op.undone && op.second_input.as_ref() == Some(start_op)
    })
}

fn op_belongs_to_run(op: &IndexedOp, start: &IndexedOp, end: &IndexedOp) -> bool {
    op.position >= start.position
        && op.position <= end.position
        && (op.signer == start.signer
            || (op.op_type == op_type::RUN_CLOSED
                && op.second_input.as_ref() == Some(&start.op_id)))
}

fn summarize_run(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<RunSummary, CliError> {
    let is_open = idx.run_is_open(&start.op_id);
    let operations = u64::try_from(
        idx.ops()
            .iter()
            .filter(|op| op_belongs_to_run(op, start, end))
            .count(),
    )
    .unwrap_or(u64::MAX);
    let undone = run_is_undone(idx, &start.op_id);
    summarize_run_with_precomputed(repo, idx, start, end, is_open, operations, undone)
}

fn summarize_run_with_precomputed(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    is_open: bool,
    operations: u64,
    undone: bool,
) -> Result<RunSummary, CliError> {
    let run = start
        .run
        .as_deref()
        .ok_or_else(|| corrupt(start.position))?;
    let status = classify_run_status_with_open(repo, start, end, is_open)?;
    let start_record = decode_record(idx, start.position)?;
    let workload = start_record
        .delegation
        .as_deref()
        .and_then(|named| super::log::read_workload(repo, run, named));
    let closed = matches!(status, RunStatus::Ended | RunStatus::Closed);
    let ended_at = if closed {
        Some(decode_record(idx, end.position)?.client_time)
    } else {
        None
    };
    let duration_secs = ended_at.map(|end_time| {
        end_time
            .saturating_sub(start_record.client_time)
            .checked_div(1_000)
            .unwrap_or(0)
    });
    let end_op = closed.then(|| end.op_id.clone());
    Ok(RunSummary {
        run_id: hex::encode(run),
        workload,
        status,
        started_at: start_record.client_time,
        ended_at,
        duration_secs,
        start_op: start.op_id.clone(),
        end_op,
        operations,
        undone,
    })
}

/// Classifies an agent run using [`OpIndex::run_is_open`] and a non-mutating
/// shared lock probe on `.sor/runs/<run>/active`.
#[cfg_attr(not(test), allow(dead_code))]
fn classify_run_status(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<RunStatus, CliError> {
    classify_run_status_with_open(repo, start, end, idx.run_is_open(&start.op_id))
}

fn classify_run_status_with_open(
    repo: &Repo,
    start: &IndexedOp,
    end: &IndexedOp,
    is_open: bool,
) -> Result<RunStatus, CliError> {
    if !is_open {
        return Ok(if end.op_type == op_type::RUN_END {
            RunStatus::Ended
        } else {
            RunStatus::Closed
        });
    }
    let Some(run) = start
        .run
        .as_deref()
        .and_then(|r| <[u8; 16]>::try_from(r).ok())
    else {
        return Ok(RunStatus::Dead);
    };
    let path = repo
        .dir()
        .join("runs")
        .join(hex::encode(run))
        .join("active");
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(RunStatus::Dead),
        Err(source) => return Err(io_err(&path, source)),
    };
    match file.try_lock_shared() {
        Ok(()) => {
            drop(file);
            Ok(RunStatus::Dead)
        }
        Err(TryLockError::WouldBlock) => Ok(RunStatus::Active),
        Err(TryLockError::Error(source)) => Err(io_err(&path, source)),
    }
}

fn decode_record(idx: &OpIndex, position: usize) -> Result<LocalOperationRecord, CliError> {
    let stored = idx
        .records()
        .get(position)
        .ok_or_else(|| corrupt(position))?;
    let signed = stored
        .to_signed::<LocalOperationRecord>()
        .map_err(|_| corrupt(position))?;
    signed.decode_record().map_err(|_| corrupt(position))
}

/// Finds the run start Operation whose 16-byte Run_ID matches a hex prefix.
/// Repeating a start for the same Run_ID is the malformed-log case, not an
/// ambiguity; different matching Run_IDs are.
pub(crate) fn resolve_run<'a>(idx: &'a OpIndex, prefix: &str) -> Result<&'a IndexedOp, CliError> {
    let valid =
        !prefix.is_empty() && prefix.len() <= 32 && prefix.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(CliError::UnknownRun(prefix.to_owned()));
    }
    let needle = prefix.to_ascii_lowercase();
    let mut first = None;
    let mut runs = BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RUN_START)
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
pub(crate) fn run_end<'a>(idx: &'a OpIndex, start: &'a IndexedOp) -> &'a IndexedOp {
    if let Some(end) = idx.ops().iter().find(|op| {
        op.position > start.position
            && ((op.op_type == op_type::RUN_END && op.run == start.run)
                || (op.op_type == op_type::RUN_CLOSED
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

/// Every path changed by an Operation signed with the run's Agent_Key, or by
/// the run closed Operation, between the start and end inclusive.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn changed_by_run(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut tree_cache = TreeCache::new(repo.store());
    changed_by_run_with_cache(repo.store(), idx, start, end, &mut tree_cache)
}

/// Structural implementation of [`changed_by_run`] that reuses a shared
/// [`TreeCache`] across operations and callers.
pub(crate) fn changed_by_run_with_cache(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    tree_cache: &mut TreeCache<'_>,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut view_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut paths = BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_root_tree_cached(store, input, &mut view_trees)?;
        let after_tree = view_root_tree_cached(store, &op.output_view, &mut view_trees)?;
        tree_cache.diff_paths_into(&before_tree, &after_tree, &mut paths)?;
    }
    Ok(paths)
}

/// Aggregates net per-file actions (`A`/`M`/`D`) and line diffstats across all
/// operations belonging to an agent run.
fn changed_summary_by_run(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<Vec<FileChangeSummary>, CliError> {
    let store = repo.store();
    let mut tree_cache = TreeCache::new(store);
    let mut view_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut aggregated: BTreeMap<Vec<u8>, TreeDiffEntry> = BTreeMap::new();

    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_root_tree_cached(store, input, &mut view_trees)?;
        let after_tree = view_root_tree_cached(store, &op.output_view, &mut view_trees)?;
        tree_cache.diff_entries_into(&before_tree, &after_tree, &mut |path, diff| {
            aggregated
                .entry(path)
                .and_modify(|existing| {
                    existing.new = diff.new.clone();
                })
                .or_insert(diff);
        })?;
    }

    let mut summaries = Vec::with_capacity(aggregated.len());
    for (path, diff) in aggregated {
        let (action, stat) = classify_and_stat_change(store, &diff)?;
        summaries.push(FileChangeSummary { path, action, stat });
    }
    Ok(summaries)
}

fn classify_and_stat_change(
    store: &dyn ObjectStore,
    diff: &TreeDiffEntry,
) -> Result<(FileAction, DiffStat), CliError> {
    match (&diff.old, &diff.new) {
        (None, Some(new_entry)) => {
            let stat = if is_regular_file(new_entry) {
                compute_line_diffstat(store, None, Some(&new_entry.target))?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Added, stat))
        }
        (Some(old_entry), None) => {
            let stat = if is_regular_file(old_entry) {
                compute_line_diffstat(store, Some(&old_entry.target), None)?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Deleted, stat))
        }
        (Some(old_entry), Some(new_entry)) => {
            let stat = if is_regular_file(old_entry) && is_regular_file(new_entry) {
                compute_line_diffstat(store, Some(&old_entry.target), Some(&new_entry.target))?
            } else {
                DiffStat::Unavailable
            };
            Ok((FileAction::Modified, stat))
        }
        (None, None) => Ok((
            FileAction::Deleted,
            DiffStat::Lines {
                added: 0,
                removed: 0,
            },
        )),
    }
}

fn is_regular_file(entry: &Entry) -> bool {
    matches!(entry.kind, EntryKind::File | EntryKind::Executable)
}

fn compute_line_diffstat(
    store: &dyn ObjectStore,
    old_id: Option<&ObjectId>,
    new_id: Option<&ObjectId>,
) -> Result<DiffStat, CliError> {
    let old_bytes = match old_id {
        Some(id) => match read_blob_for_diffstat(store, id)? {
            Some(bytes) => Some(bytes),
            None => return Ok(DiffStat::Unavailable),
        },
        None => None,
    };
    let new_bytes = match new_id {
        Some(id) => match read_blob_for_diffstat(store, id)? {
            Some(bytes) => Some(bytes),
            None => return Ok(DiffStat::Unavailable),
        },
        None => None,
    };

    if old_bytes.as_deref().is_some_and(is_binary_or_non_utf8)
        || new_bytes.as_deref().is_some_and(is_binary_or_non_utf8)
    {
        return Ok(DiffStat::Binary);
    }

    let old_lines = old_bytes.as_deref().map_or_else(Vec::new, split_lines);
    let new_lines = new_bytes.as_deref().map_or_else(Vec::new, split_lines);
    let matched = if old_lines.is_empty() || new_lines.is_empty() {
        0
    } else {
        super::file_diff::match_lines(&old_lines, &new_lines).len()
    };
    let added = u64::try_from(new_lines.len().saturating_sub(matched)).unwrap_or(u64::MAX);
    let removed = u64::try_from(old_lines.len().saturating_sub(matched)).unwrap_or(u64::MAX);
    Ok(DiffStat::Lines { added, removed })
}

fn read_blob_for_diffstat(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let encoded = store.get(id)?;
    match check_object(&encoded).map_err(KernelError::from)? {
        ObjectKind::Blob => {
            let blob = Blob::decode(&encoded).map_err(KernelError::from)?;
            if u64::try_from(blob.content.len()).unwrap_or(u64::MAX) > MAX_DIFFSTAT_BYTES {
                return Ok(None);
            }
            Ok(Some(blob.content))
        }
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded).map_err(KernelError::from)?;
            if manifest.total_length > MAX_DIFFSTAT_BYTES {
                return Ok(None);
            }
            let bytes = read_file(store, id)?;
            Ok(Some(bytes))
        }
        _ => Ok(None),
    }
}

fn is_binary_or_non_utf8(bytes: &[u8]) -> bool {
    super::file_search::is_binary_content(bytes) || std::str::from_utf8(bytes).is_err()
}

fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

/// Collects chronological operations belonging to an agent run for `ord agent show`.
fn run_timeline(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
) -> Result<Vec<TimelineEntry>, CliError> {
    let store = repo.store();
    let mut entries = Vec::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let time = decode_record(idx, op.position)?.client_time;
        let revision = op.created.first().cloned();
        let description = match revision.as_ref() {
            Some(rev) => store
                .get(rev)
                .ok()
                .and_then(|bytes| Change::decode(&bytes).ok())
                .and_then(|change| {
                    if change.description.is_empty() {
                        None
                    } else {
                        Some(change.description)
                    }
                }),
            None => None,
        };
        entries.push(TimelineEntry {
            op_id: op.op_id.clone(),
            op_type: op.op_type,
            time,
            revision,
            description,
        });
    }
    Ok(entries)
}

fn view_root_tree_cached(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
    cache: &mut HashMap<ObjectId, ObjectId>,
) -> Result<ObjectId, CliError> {
    if let Some(tree_id) = cache.get(view_id) {
        return Ok(tree_id.clone());
    }
    let view = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
    let change = Change::decode(&store.get(&view.working_copy)?).map_err(KernelError::from)?;
    cache.insert(view_id.clone(), change.tree.clone());
    Ok(change.tree)
}

fn corrupt(position: usize) -> CliError {
    KernelError::Corrupt {
        index: u64::try_from(position).unwrap_or(u64::MAX),
    }
    .into()
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod backend_tests {
    use pqvcs_kernel::crypto::{KeyPair, Profile};

    use super::*;
    use crate::ops::test_support::*;

    /// An Agent signer for `run` whose Delegation, signed by the fixture's
    /// device key, covers `not_before..expiry`.
    fn agent_within(f: &Fixture, run: [u8; 16], not_before: u64, expiry: u64) -> Signer {
        agent_delegated_by(f, &f.device, run, not_before, expiry)
    }

    /// An Agent signer for `run` whose Delegation `device` signs.
    fn agent_delegated_by(
        f: &Fixture,
        device: &Signer,
        run: [u8; 16],
        not_before: u64,
        expiry: u64,
    ) -> Signer {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let record = DelegationRecord {
            delegator: device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:agent".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before,
            expiry,
        };
        let delegation = SignedRecord::sign(&record, device.key(), Profile::Default).unwrap();
        let delegation_id = delegation.entry_id(f.repo.config().hash);
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    }

    #[test]
    fn a_run_whose_command_never_started_ends_without_claiming_later_edits() {
        let mut f = fixture();
        init(&mut f);
        let run = [7; 16];
        let agent = agent_within(&f, run, 0, u64::MAX);
        let view = current_view(&f.repo, &f.idx).unwrap();
        let start = record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        // The wrapper's run directory, with `active` unlocked as it is once
        // the wrapper has returned the launch error.
        let dir = f.repo.dir().join("runs").join(hex::encode(run));
        fs::create_dir_all(&dir).unwrap();
        File::create(dir.join("active")).unwrap();

        end_unlaunched_run(&f.repo, &mut f.idx, &agent).unwrap();
        assert!(!f.idx.run_is_open(&start));
        let end = f.idx.ops().last().unwrap();
        assert_eq!(end.op_type, op_type::RUN_END);
        assert_eq!(end.run.as_deref(), Some(&run[..]));
        assert_eq!(f.idx.current_view(), end.input_view.as_ref());

        // The user edits a file; the next writing command's dead-run check
        // leaves the ended run alone instead of recording the edit as its.
        fs::write(f.repo.root().join("README.md"), b"edited later").unwrap();
        let before = f.idx.ops().len();
        let key_store = KeyStore::file(f.repo.root().join("device-keys"));
        close_dead_runs(&f.repo, &mut f.idx, &key_store, &f.device).unwrap();
        assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
        assert!(f
            .idx
            .ops()
            .iter()
            .all(|op| op.op_type != op_type::RUN_CLOSED));
    }

    /// Records `run` as started by `agent` and leaves its `active` file
    /// unlocked, as wrapper death does.
    fn record_dead_run(f: &mut Fixture, agent: &Signer, run: [u8; 16]) {
        let view = current_view(&f.repo, &f.idx).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            agent,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        let dir = f.repo.dir().join("runs").join(hex::encode(run));
        fs::create_dir_all(&dir).unwrap();
        File::create(dir.join("active")).unwrap();
    }

    fn start_dead_run(f: &mut Fixture, run: [u8; 16]) -> Signer {
        let agent = agent_within(f, run, 0, u64::MAX);
        record_dead_run(f, &agent, run);
        agent
    }

    #[test]
    fn agent_mode_dead_run_recovery_errors_without_creating_a_device_key() {
        let mut f = fixture();
        init(&mut f);
        let agent = start_dead_run(&mut f, [9; 16]);

        let before = f.idx.ops().len();
        let key_home = TestDir::new();
        let key_store = KeyStore::file(key_home.0.join("keys"));
        let error = close_dead_runs(&f.repo, &mut f.idx, &key_store, &agent).unwrap_err();

        assert!(matches!(error, CliError::DeadRunRecovery));
        assert!(error.to_string().contains("device-mode writing command"));
        assert!(error.to_string().contains("outside the agent"));
        assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
        assert!(f
            .idx
            .ops()
            .iter()
            .all(|op| op.op_type != op_type::RUN_CLOSED));
        assert!(
            !key_store.dir().exists(),
            "agent-mode recovery created a device key store"
        );
    }

    #[test]
    fn agent_mode_dead_run_recovery_uses_an_existing_device_key() {
        let mut f = fixture();
        init(&mut f);
        let key_home = TestDir::new();
        let key_store = KeyStore::file(key_home.0.join("keys"));
        let mut notice = Vec::new();
        let device = device_signer(&f.repo, &key_store, &mut notice).unwrap();
        let agent = agent_delegated_by(&f, &device, [10; 16], 0, u64::MAX);
        record_dead_run(&mut f, &agent, [10; 16]);

        let before = f.idx.ops().len();
        close_dead_runs(&f.repo, &mut f.idx, &key_store, &agent).unwrap();

        assert_eq!(f.idx.ops().len(), before.saturating_add(1));
        let closed = f.idx.ops().last().unwrap();
        assert_eq!(closed.op_type, op_type::RUN_CLOSED);
        assert!(closed.run.is_none(), "run closed is Device-signed");
    }

    #[test]
    fn agent_mode_dead_run_recovery_errors_for_a_non_delegating_device_key() {
        let mut f = fixture();
        init(&mut f);
        let agent = start_dead_run(&mut f, [11; 16]);
        let key_home = TestDir::new();
        let key_store = KeyStore::file(key_home.0.join("keys"));
        let mut notice = Vec::new();
        device_signer(&f.repo, &key_store, &mut notice).unwrap();

        let before = f.idx.ops().len();
        let error = close_dead_runs(&f.repo, &mut f.idx, &key_store, &agent).unwrap_err();

        assert!(matches!(error, CliError::DeadRunRecovery));
        assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
        assert!(f
            .idx
            .ops()
            .iter()
            .all(|op| op.op_type != op_type::RUN_CLOSED));
    }

    #[test]
    fn spawning_a_missing_program_is_an_io_error() {
        let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
        let program = OsString::from("sor-test-no-such-program-7f3a");
        let err = spawn_child(&program, &[], &[7; 16], secret, None).unwrap_err();
        assert!(
            matches!(&err, CliError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound),
            "{err}"
        );
    }

    #[test]
    fn a_run_ending_after_expiry_records_nothing_and_keeps_wc_state() {
        let mut f = fixture();
        init(&mut f);
        let agent = agent_within(&f, [8; 16], 0, 1);
        fs::write(f.repo.root().join("README.md"), b"edited by the agent").unwrap();
        let state = WcState::load(&f.repo).unwrap();
        let before = f.idx.ops().len();

        end_run(&f.repo, &mut f.idx, &agent).unwrap();
        assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
        assert_eq!(WcState::load(&f.repo).unwrap(), state, "WC_State unsaved");
    }

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: std::cell::RefCell<Vec<ObjectId>>,
    }

    impl<'a> CountingStore<'a> {
        fn new(inner: &'a dyn ObjectStore) -> Self {
            Self {
                inner,
                gets: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn read_ids(&self) -> Vec<ObjectId> {
            self.gets.borrow().clone()
        }
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    #[test]
    fn changed_by_run_skips_untouched_sibling_directories() {
        let mut f = fixture();
        fs::create_dir_all(f.repo.root().join("touched")).unwrap();
        fs::create_dir_all(f.repo.root().join("untouched_a")).unwrap();
        fs::create_dir_all(f.repo.root().join("untouched_b/nested")).unwrap();
        fs::write(f.repo.root().join("touched/target.txt"), b"v0\n").unwrap();
        fs::write(f.repo.root().join("untouched_a/a.txt"), b"a\n").unwrap();
        fs::write(f.repo.root().join("untouched_b/nested/b.txt"), b"b\n").unwrap();
        init(&mut f);
        wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();

        let root_view =
            View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let root_change =
            Change::decode(&f.repo.store().get(&root_view.working_copy).unwrap()).unwrap();
        let root_tree =
            pqvcs_kernel::history::Tree::decode(&f.repo.store().get(&root_change.tree).unwrap())
                .unwrap();
        let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
        let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

        let agent = agent_within(&f, [42; 16], 0, u64::MAX);
        let view = current_view(&f.repo, &f.idx).unwrap();
        let start_op_id = record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        for i in 1..=3 {
            fs::write(f.repo.root().join("touched/target.txt"), format!("v{i}\n")).unwrap();
            wc::scan::snapshot(&f.repo, &mut f.idx, &agent).unwrap();
        }
        end_run(&f.repo, &mut f.idx, &agent).unwrap();

        let start = f
            .idx
            .ops()
            .iter()
            .find(|op| op.op_id == start_op_id)
            .unwrap();
        let end = run_end(&f.idx, start);

        let counting = CountingStore::new(f.repo.store());
        let mut cache = TreeCache::new(&counting);
        let changed = changed_by_run_with_cache(&counting, &f.idx, start, end, &mut cache).unwrap();

        assert_eq!(changed, BTreeSet::from([b"touched/target.txt".to_vec()]));
        let reads = counting.read_ids();
        assert!(
            !reads.contains(&untouched_a_id),
            "untouched_a directory tree must not be read"
        );
        assert!(
            !reads.contains(&untouched_b_id),
            "untouched_b directory tree must not be read"
        );
    }

    fn assert_run_index_parity(repo: &Repo, idx: &OpIndex) {
        let run_index = RunListIndex::build(idx);

        let mut seen = BTreeSet::new();
        let mut legacy_starts = Vec::new();
        for op in idx
            .ops()
            .iter()
            .filter(|op| op.op_type == op_type::RUN_START)
        {
            let Some(run) = op.run.as_deref() else {
                continue;
            };
            if seen.insert(run.to_vec()) {
                legacy_starts.push(op);
            }
        }
        legacy_starts.reverse();

        let indexed_entries: Vec<&RunListEntry<'_>> = run_index.iter_newest_first().collect();
        assert_eq!(indexed_entries.len(), legacy_starts.len());

        for (entry, legacy_start) in indexed_entries.into_iter().zip(legacy_starts) {
            assert_eq!(entry.start, legacy_start);
            let indexed_end = run_index.end_of(entry);
            let legacy_end = run_end(idx, legacy_start);
            assert_eq!(indexed_end, legacy_end);

            let indexed_open = run_index.is_open(entry.start);
            let legacy_open = idx.run_is_open(&legacy_start.op_id);
            assert_eq!(indexed_open, legacy_open);

            let indexed_status =
                classify_run_status_with_open(repo, entry.start, indexed_end, indexed_open)
                    .unwrap();
            let legacy_status = classify_run_status(repo, idx, legacy_start, legacy_end).unwrap();
            assert_eq!(indexed_status, legacy_status);

            let indexed_ops = run_index.operation_count(entry.start, indexed_end);
            let indexed_undone = run_index.is_undone(entry.start);
            let legacy_undone = run_is_undone(idx, &legacy_start.op_id);
            assert_eq!(indexed_undone, legacy_undone);
            let indexed_summary = summarize_run_with_precomputed(
                repo,
                idx,
                entry.start,
                indexed_end,
                indexed_open,
                indexed_ops,
                indexed_undone,
            )
            .unwrap();
            let legacy_summary = summarize_run(repo, idx, legacy_start, legacy_end).unwrap();
            assert_eq!(indexed_summary, legacy_summary);
        }
    }

    fn append_raw_op(
        repo: &Repo,
        signer: &Signer,
        operation_type: u64,
        agent_run: Option<[u8; 16]>,
        inputs: Vec<ObjectId>,
        outputs: Vec<ObjectId>,
    ) -> ObjectId {
        use pqvcs_kernel::log::OpLogFile;
        use pqvcs_kernel::record::{op_id, StoredRecord};

        let config = repo.config();
        let key = signer.key();
        let delegation = match signer {
            Signer::Device(_) => None,
            Signer::Agent { delegation_id, .. } => Some(delegation_id.clone()),
        };
        let op = LocalOperationRecord {
            operation_type,
            repository: config.repository.to_vec(),
            signer: key.key_id(),
            delegation,
            agent_run: agent_run.map(|r| r.to_vec()),
            previous: config.hash.zero(),
            inputs,
            outputs,
            client_time: SystemClock.now(),
        };
        let signed = SignedRecord::sign(&op, key, config.profile).unwrap();
        let id = op_id(&signed, config.hash);
        let (mut log, _) = OpLogFile::open(repo.dir().join("oplog")).unwrap();
        log.append(&StoredRecord::from_signed(&signed)).unwrap();
        id
    }

    #[test]
    fn run_list_index_matches_legacy_helpers_across_statuses_and_interleaved_ops() {
        let mut f = fixture();
        let wc = init(&mut f);
        let v0 = current_view(&f.repo, &f.idx).unwrap();

        let ended_run = [0x01; 16];
        let closed_run = [0x02; 16];
        let dead_run = [0x03; 16];
        let active_run = [0x04; 16];

        let a_ended = agent_within(&f, ended_run, 0, u64::MAX);
        let a_closed = agent_within(&f, closed_run, 0, u64::MAX);
        let a_dead = agent_within(&f, dead_run, 0, u64::MAX);
        let a_active = agent_within(&f, active_run, 0, u64::MAX);

        // Start ended_run and interleaved closed_run.
        record(
            &f.repo,
            &mut f.idx,
            &a_ended,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();
        let closed_start = record(
            &f.repo,
            &mut f.idx,
            &a_closed,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap();

        // Interleaved snapshots from a_ended, device, and a_closed.
        let r1 = revision(&f.repo, ChangeId([1; 16]), Some(&wc), b"ended edit");
        let v1 = view(&r1, None);
        record(
            &f.repo,
            &mut f.idx,
            &a_ended,
            op_type::SNAPSHOT,
            &v1,
            std::slice::from_ref(&r1),
            None,
        )
        .unwrap();

        let r2 = revision(&f.repo, ChangeId([2; 16]), Some(&r1), b"device edit");
        let v2 = view(&r2, None);
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v2,
            std::slice::from_ref(&r2),
            None,
        )
        .unwrap();

        let r3 = revision(&f.repo, ChangeId([3; 16]), Some(&r2), b"closed edit");
        let v3 = view(&r3, None);
        record(
            &f.repo,
            &mut f.idx,
            &a_closed,
            op_type::SNAPSHOT,
            &v3,
            std::slice::from_ref(&r3),
            None,
        )
        .unwrap();

        // End ended_run normally and close closed_run via device RUN_CLOSED.
        record(
            &f.repo,
            &mut f.idx,
            &a_ended,
            op_type::RUN_END,
            &v3,
            &[],
            None,
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RUN_CLOSED,
            &v3,
            &[],
            Some(&closed_start),
        )
        .unwrap();

        // Dead run: open with a post-start snapshot (tests fallback to last op for run)
        // and an unlocked active file.
        record_dead_run(&mut f, &a_dead, dead_run);
        let r4 = revision(&f.repo, ChangeId([4; 16]), Some(&r3), b"dead edit");
        let v4 = view(&r4, None);
        record(
            &f.repo,
            &mut f.idx,
            &a_dead,
            op_type::SNAPSHOT,
            &v4,
            std::slice::from_ref(&r4),
            None,
        )
        .unwrap();

        // Active run: open with a held exclusive lock on active file.
        record(
            &f.repo,
            &mut f.idx,
            &a_active,
            op_type::RUN_START,
            &v4,
            &[],
            None,
        )
        .unwrap();
        let active_dir = f.repo.dir().join("runs").join(hex::encode(active_run));
        fs::create_dir_all(&active_dir).unwrap();
        let active_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(active_dir.join("active"))
            .unwrap();
        active_file.try_lock().unwrap();

        assert_run_index_parity(&f.repo, &f.idx);
        let run_index = RunListIndex::build(&f.idx);
        let entries: Vec<&RunListEntry<'_>> = run_index.iter_newest_first().collect();
        let statuses: Vec<RunStatus> = entries
            .iter()
            .map(|entry| {
                let end = run_index.end_of(entry);
                classify_run_status_with_open(
                    &f.repo,
                    entry.start,
                    end,
                    run_index.is_open(entry.start),
                )
                .unwrap()
            })
            .collect();
        assert_eq!(
            statuses,
            vec![
                RunStatus::Active,
                RunStatus::Dead,
                RunStatus::Closed,
                RunStatus::Ended,
            ]
        );
        // Verify operation counts: active=1, dead=2, closed=3 (start + snapshot + RUN_CLOSED), ended=3.
        let counts: Vec<u64> = entries
            .iter()
            .map(|entry| run_index.operation_count(entry.start, run_index.end_of(entry)))
            .collect();
        assert_eq!(counts, vec![1, 2, 3, 3]);
    }

    #[test]
    fn run_list_index_matches_legacy_helpers_on_malformed_logs() {
        let mut f = fixture();
        init(&mut f);
        let view_id = f.idx.current_view().unwrap().clone();

        let dup_run = [0x11; 16];
        let ooo_end_run = [0x12; 16];
        let same_signer_closed_run = [0x13; 16];
        let double_close_run = [0x14; 16];

        let a_dup = agent_within(&f, dup_run, 0, u64::MAX);
        let a_ooo = agent_within(&f, ooo_end_run, 0, u64::MAX);
        let a_same = agent_within(&f, same_signer_closed_run, 0, u64::MAX);
        let a_double = agent_within(&f, double_close_run, 0, u64::MAX);

        // 1. Out-of-order RUN_END before RUN_START for ooo_end_run.
        append_raw_op(
            &f.repo,
            &a_ooo,
            op_type::RUN_END,
            Some(ooo_end_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );
        append_raw_op(
            &f.repo,
            &a_ooo,
            op_type::RUN_START,
            Some(ooo_end_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );

        // 2. Duplicate RUN_START records for dup_run, then RUN_END.
        append_raw_op(
            &f.repo,
            &a_dup,
            op_type::RUN_START,
            Some(dup_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );
        append_raw_op(
            &f.repo,
            &a_dup,
            op_type::RUN_START,
            Some(dup_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );
        append_raw_op(
            &f.repo,
            &a_dup,
            op_type::RUN_END,
            Some(dup_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );

        // 3. Malformed RUN_CLOSED signed by start.signer (must not double-count).
        let same_start = append_raw_op(
            &f.repo,
            &a_same,
            op_type::RUN_START,
            Some(same_signer_closed_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );
        append_raw_op(
            &f.repo,
            &a_same,
            op_type::RUN_CLOSED,
            Some(same_signer_closed_run),
            vec![view_id.clone(), same_start],
            vec![view_id.clone()],
        );

        // 4. Both RUN_END and a later RUN_CLOSED targeting the same start.
        let double_start = append_raw_op(
            &f.repo,
            &a_double,
            op_type::RUN_START,
            Some(double_close_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );
        append_raw_op(
            &f.repo,
            &a_double,
            op_type::RUN_END,
            Some(double_close_run),
            vec![view_id.clone()],
            vec![view_id.clone()],
        );
        append_raw_op(
            &f.repo,
            &f.device,
            op_type::RUN_CLOSED,
            None,
            vec![view_id.clone(), double_start],
            vec![view_id],
        );

        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_run_index_parity(&f.repo, &replayed);

        // Specifically verify same_signer_closed_run has count 2 (not 3 from double-counting).
        let run_index = RunListIndex::build(&replayed);
        let same_entry = run_index
            .entries
            .iter()
            .find(|e| e.start.run.as_deref() == Some(&same_signer_closed_run[..]))
            .unwrap();
        let same_end = run_index.end_of(same_entry);
        assert_eq!(run_index.operation_count(same_entry.start, same_end), 2);
    }

    #[test]
    fn format_duration_handles_open_seconds_minutes_and_hours() {
        assert_eq!(format_duration(None), "-");
        assert_eq!(format_duration(Some(0)), "0s");
        assert_eq!(format_duration(Some(12)), "12s");
        assert_eq!(format_duration(Some(59)), "59s");
        assert_eq!(format_duration(Some(60)), "1m 00s");
        assert_eq!(format_duration(Some(225)), "3m 45s");
        assert_eq!(format_duration(Some(3_599)), "59m 59s");
        assert_eq!(format_duration(Some(3_600)), "1h 00m");
        assert_eq!(format_duration(Some(3_720)), "1h 02m");
        assert_eq!(format_duration(Some(90_000)), "25h 00m");
    }

    #[test]
    fn run_list_index_tracks_undo_run_and_clears_when_undo_run_is_undone() {
        let mut f = fixture();
        let wc = init(&mut f);
        let v0 = current_view(&f.repo, &f.idx).unwrap();
        let run = [0x61; 16];
        let agent = agent_within(&f, run, 0, u64::MAX);

        let start_id = record(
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

        assert_run_index_parity(&f.repo, &f.idx);
        assert!(!run_is_undone(&f.idx, &start_id));

        // Record UNDO_RUN targeting start_id.
        let undo_run_id = record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::UNDO_RUN,
            &v0,
            std::slice::from_ref(&wc),
            Some(&start_id),
        )
        .unwrap();
        assert_run_index_parity(&f.repo, &f.idx);
        assert!(run_is_undone(&f.idx, &start_id));

        // Plain UNDO targeting the UNDO_RUN marks the UNDO_RUN undone, so the run is no longer undone.
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::UNDO,
            &v0,
            &[],
            Some(&undo_run_id),
        )
        .unwrap();
        assert_run_index_parity(&f.repo, &f.idx);
        assert!(!run_is_undone(&f.idx, &start_id));
    }

    #[test]
    fn changed_summary_by_run_aggregates_multi_step_binary_symlink_and_oversized() {
        use pqvcs_kernel::chunk::{store_file, ChunkerParams};
        use pqvcs_kernel::history::{Tree, TreeEntry};

        let mut f = fixture();
        let wc = init(&mut f);
        let params = ChunkerParams::default();
        let hash = f.repo.config().hash;

        let make_blob = |bytes: &[u8]| store_file(f.repo.store(), hash, bytes, &params).unwrap();
        let store_tree = |entries: Vec<TreeEntry>| {
            let tree = Tree::new(entries).unwrap();
            f.repo.store().put(&tree.encode().unwrap()).unwrap()
        };
        let make_view = |tree_id: ObjectId, parent: &ObjectId, desc: &[u8]| {
            let change = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![parent.clone()],
                predecessors: vec![],
                tree: tree_id,
                description: desc.to_vec(),
                time: SystemClock.now(),
            };
            let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
            (View::new(rev.clone(), vec![]).unwrap(), rev)
        };

        // Initial tree with mod.txt, del.txt, revert.txt.
        let base_mod = make_blob(b"line1\nline2\n");
        let base_del = make_blob(b"old1\nold2\nold3\n");
        let base_rev = make_blob(b"same\n");
        let t0 = store_tree(vec![
            TreeEntry {
                name: b"del.txt".to_vec(),
                kind: EntryKind::File,
                target: base_del.clone(),
            },
            TreeEntry {
                name: b"mod.txt".to_vec(),
                kind: EntryKind::File,
                target: base_mod.clone(),
            },
            TreeEntry {
                name: b"revert.txt".to_vec(),
                kind: EntryKind::File,
                target: base_rev.clone(),
            },
        ]);
        let (v0, r0) = make_view(t0, &wc, b"base");
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &v0,
            std::slice::from_ref(&r0),
            None,
        )
        .unwrap();

        let run = [0x62; 16];
        let agent = agent_within(&f, run, 0, u64::MAX);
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

        // Step 1: add add.txt, ephemeral.txt, bin.dat, invalid_utf8.dat, link.sym, big.txt; modify mod.txt & revert.txt; delete del.txt.
        let add1 = make_blob(b"a1\n");
        let eph = make_blob(b"temp\n");
        let bin = make_blob(b"\x89PNG\x00\x01");
        let invalid_utf8 = make_blob(b"hello \xff\xfe world\n");
        let sym = make_blob(b"target");
        let big = make_blob(&vec![b'a'; (MAX_DIFFSTAT_BYTES as usize) + 64]);
        let mod1 = make_blob(b"line1\nchanged\n");
        let rev1 = make_blob(b"different\n");
        let t1 = store_tree(vec![
            TreeEntry {
                name: b"add.txt".to_vec(),
                kind: EntryKind::File,
                target: add1,
            },
            TreeEntry {
                name: b"big.txt".to_vec(),
                kind: EntryKind::File,
                target: big.clone(),
            },
            TreeEntry {
                name: b"bin.dat".to_vec(),
                kind: EntryKind::File,
                target: bin.clone(),
            },
            TreeEntry {
                name: b"ephemeral.txt".to_vec(),
                kind: EntryKind::File,
                target: eph,
            },
            TreeEntry {
                name: b"invalid_utf8.dat".to_vec(),
                kind: EntryKind::File,
                target: invalid_utf8.clone(),
            },
            TreeEntry {
                name: b"link.sym".to_vec(),
                kind: EntryKind::Symlink,
                target: sym.clone(),
            },
            TreeEntry {
                name: b"mod.txt".to_vec(),
                kind: EntryKind::File,
                target: mod1,
            },
            TreeEntry {
                name: b"revert.txt".to_vec(),
                kind: EntryKind::File,
                target: rev1,
            },
        ]);
        let (v1, r1) = make_view(t1, &r0, b"step one");
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::SNAPSHOT,
            &v1,
            std::slice::from_ref(&r1),
            None,
        )
        .unwrap();

        // Step 2: update add.txt (2 lines), update mod.txt (add line3, keep line1, drop line2),
        // delete ephemeral.txt, revert revert.txt back to base_rev.
        let add2 = make_blob(b"a1\na2\n");
        let mod2 = make_blob(b"line1\nline2_new\nline3\n");
        let t2 = store_tree(vec![
            TreeEntry {
                name: b"add.txt".to_vec(),
                kind: EntryKind::File,
                target: add2,
            },
            TreeEntry {
                name: b"big.txt".to_vec(),
                kind: EntryKind::File,
                target: big,
            },
            TreeEntry {
                name: b"bin.dat".to_vec(),
                kind: EntryKind::File,
                target: bin,
            },
            TreeEntry {
                name: b"invalid_utf8.dat".to_vec(),
                kind: EntryKind::File,
                target: invalid_utf8,
            },
            TreeEntry {
                name: b"link.sym".to_vec(),
                kind: EntryKind::Symlink,
                target: sym,
            },
            TreeEntry {
                name: b"mod.txt".to_vec(),
                kind: EntryKind::File,
                target: mod2,
            },
            TreeEntry {
                name: b"revert.txt".to_vec(),
                kind: EntryKind::File,
                target: base_rev,
            },
        ]);
        let (v2, r2) = make_view(t2, &r1, b"step two");
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::SNAPSHOT,
            &v2,
            std::slice::from_ref(&r2),
            None,
        )
        .unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_END,
            &v2,
            &[],
            None,
        )
        .unwrap();

        let start = resolve_run(&f.idx, &hex::encode(run)).unwrap();
        let end = run_end(&f.idx, start);
        let summary = changed_summary_by_run(&f.repo, &f.idx, start, end).unwrap();
        let legacy_paths = changed_by_run(&f.repo, &f.idx, start, end).unwrap();
        let summary_paths: BTreeSet<Vec<u8>> = summary.iter().map(|s| s.path.clone()).collect();
        assert_eq!(summary_paths, legacy_paths);

        let by_path: HashMap<&[u8], &FileChangeSummary> =
            summary.iter().map(|s| (s.path.as_slice(), s)).collect();
        assert_eq!(
            by_path[b"add.txt".as_slice()],
            &FileChangeSummary {
                path: b"add.txt".to_vec(),
                action: FileAction::Added,
                stat: DiffStat::Lines {
                    added: 2,
                    removed: 0
                },
            }
        );
        assert_eq!(
            by_path[b"mod.txt".as_slice()],
            &FileChangeSummary {
                path: b"mod.txt".to_vec(),
                action: FileAction::Modified,
                stat: DiffStat::Lines {
                    added: 2,
                    removed: 1
                },
            }
        );
        assert_eq!(
            by_path[b"del.txt".as_slice()],
            &FileChangeSummary {
                path: b"del.txt".to_vec(),
                action: FileAction::Deleted,
                stat: DiffStat::Lines {
                    added: 0,
                    removed: 3
                },
            }
        );
        assert_eq!(by_path[b"bin.dat".as_slice()].stat, DiffStat::Binary);
        assert_eq!(
            by_path[b"invalid_utf8.dat".as_slice()].stat,
            DiffStat::Binary
        );
        assert_eq!(by_path[b"link.sym".as_slice()].stat, DiffStat::Unavailable);
        assert_eq!(by_path[b"big.txt".as_slice()].stat, DiffStat::Unavailable);
        assert_eq!(
            by_path[b"revert.txt".as_slice()],
            &FileChangeSummary {
                path: b"revert.txt".to_vec(),
                action: FileAction::Modified,
                stat: DiffStat::Lines {
                    added: 0,
                    removed: 0
                },
            }
        );
        assert_eq!(
            by_path[b"ephemeral.txt".as_slice()],
            &FileChangeSummary {
                path: b"ephemeral.txt".to_vec(),
                action: FileAction::Deleted,
                stat: DiffStat::Lines {
                    added: 0,
                    removed: 0
                },
            }
        );

        let timeline = run_timeline(&f.repo, &f.idx, start, end).unwrap();
        assert_eq!(timeline.len(), 4);
        assert_eq!(timeline[0].op_type, op_type::RUN_START);
        assert_eq!(timeline[1].op_type, op_type::SNAPSHOT);
        assert_eq!(
            timeline[1].description.as_deref(),
            Some(b"step one".as_slice())
        );
        assert_eq!(timeline[2].op_type, op_type::SNAPSHOT);
        assert_eq!(
            timeline[2].description.as_deref(),
            Some(b"step two".as_slice())
        );
        assert_eq!(timeline[3].op_type, op_type::RUN_END);
    }
}
