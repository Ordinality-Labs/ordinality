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
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use clap::{Args, Subcommand, ValueEnum};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::file_diff::{diff_text_lines, DEFAULT_CONTEXT_LINES};
use super::save::paths_for_repo;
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
use crate::wc::merge::is_utf8_text;
use crate::wc::portable::fold_key;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::TreeCache;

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
    /// Show unified diffs or file stats for one agent run.
    Diff(AgentDiffArgs),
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
    /// Include per-file change kinds and line counts.
    #[arg(long)]
    pub stat: bool,
    /// Include unified patch diffs for changed files.
    #[arg(long)]
    pub patch: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord agent diff`.
#[derive(Debug, Args)]
pub struct AgentDiffArgs {
    /// The agent run to inspect (a Run_ID hex prefix).
    #[arg(value_name = "PREFIX")]
    pub run: String,
    /// Show per-file change kinds and line counts instead of unified hunks.
    #[arg(long)]
    pub stat: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub json: bool,
    /// Limit diff output to these file or directory paths.
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Arguments of `ord agent`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct AgentArgs {
    /// Optional inspection subcommand (`list`, `show`, or `diff`).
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
/// read-only agent run inspection (`list` / `show` / `diff`). The child's exit
/// status becomes this process's exit status; a signal is status 1
/// (Requirement 13.8).
pub fn agent(args: &AgentArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(subcommand) = &args.subcommand {
        return match subcommand {
            AgentCommand::List(list_args) => agent_list(list_args, ctx),
            AgentCommand::Show(show_args) => agent_show(show_args, ctx),
            AgentCommand::Diff(diff_args) => agent_diff(diff_args, ctx),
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

/// Metadata summary for one recorded agent run.
#[derive(Debug, PartialEq, Eq)]
struct RunSummary {
    run_id: String,
    workload: Option<Vec<u8>>,
    status: RunStatus,
    started_at: u64,
    ended_at: Option<u64>,
    start_op: ObjectId,
    end_op: Option<ObjectId>,
    operations: u64,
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
                _ => {}
            }
        }

        Self {
            entries,
            last_op_by_run,
            ended_runs,
            closed_starts,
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
        let summary =
            summarize_run_with_precomputed(&repo, &idx, entry.start, end, is_open, operations)?;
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
        let ops_word = if run.operations == 1 { "op" } else { "ops" };
        let _ = writeln!(
            out,
            "{prefix}  {:<6}  {started}  {ended:<20}  {} {ops_word}  {workload}",
            run.status.as_str(),
            run.operations,
        );
    }
    super::log::print(&out)
}

/// Shows metadata and changed files for one agent run under a shared read lock.
fn agent_show(args: &AgentShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let summary = summarize_run(&repo, &idx, start, end)?;
    let mut tree_cache = TreeCache::new(repo.store());
    let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
    let diffs = if args.stat || args.patch {
        Some(compute_run_diffs(
            repo.store(),
            start,
            end,
            &changed,
            &mut tree_cache,
            args.patch,
        )?)
    } else {
        None
    };

    if args.json {
        let mut members = run_summary_fields(&summary);
        let paths = changed
            .iter()
            .map(|path| Json::text(escape(path)))
            .collect();
        members.push(("changed_paths", Json::Array(paths)));
        if let Some(diffs) = &diffs {
            members.push(("files", diff_files_json(diffs, args.patch)));
            members.push(("summary", diff_summary_json(diffs)));
        }
        return super::log::print(&json::success("agent show", Json::Object(members)));
    }

    let mut out = String::new();
    let workload = summary
        .workload
        .as_deref()
        .map_or_else(|| "(workload unknown)".to_owned(), escape);
    let _ = writeln!(out, "run:        {}", summary.run_id);
    let _ = writeln!(out, "workload:   {workload}");
    let _ = writeln!(out, "status:     {}", summary.status.as_str());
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
    let _ = writeln!(out, "operations: {}", summary.operations);
    if changed.is_empty() {
        let _ = writeln!(out, "changed:    (none)");
    } else if let Some(diffs) = &diffs {
        if args.stat {
            let _ = writeln!(out, "changed ({}):", diffs.len());
            render_stat_entries(&mut out, diffs, "  ");
            render_stat_summary(&mut out, diffs);
        } else {
            let _ = writeln!(out, "changed ({}):", changed.len());
            for path in &changed {
                let _ = writeln!(out, "  {}", escape(path));
            }
        }
        if args.patch && !diffs.is_empty() {
            out.push('\n');
            render_patches(&mut out, diffs);
        }
    } else {
        let _ = writeln!(out, "changed ({}):", changed.len());
        for path in &changed {
            let _ = writeln!(out, "  {}", escape(path));
        }
    }
    super::log::print(&out)
}

/// Shows unified diffs or file stats for one agent run under a shared read lock.
fn agent_diff(args: &AgentDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::log::open_index(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let run_id = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| args.run.clone());
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let mut tree_cache = TreeCache::new(repo.store());
    let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
    let selected = filter_changed_paths(
        &changed,
        &include,
        &[],
        repo.config().case_insensitive,
        &args.run,
    )?;

    let include_patch = !args.stat;
    let diffs = compute_run_diffs(
        repo.store(),
        start,
        end,
        &selected,
        &mut tree_cache,
        include_patch,
    )?;

    if args.json {
        return super::log::print(&json::success(
            "agent diff",
            Json::Object(vec![
                ("run_id", Json::text(run_id)),
                ("files", diff_files_json(&diffs, include_patch)),
                ("summary", diff_summary_json(&diffs)),
            ]),
        ));
    }

    let mut out = String::new();
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries(&mut out, &diffs, "");
            render_stat_summary(&mut out, &diffs);
        }
    } else {
        render_patches(&mut out, &diffs);
    }
    super::log::print(&out)
}

/// High-level change classification for one path between before-run and after-run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffChangeKind {
    Added,
    Deleted,
    Modified,
}

impl DiffChangeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
        }
    }

    fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Deleted => 'D',
            Self::Modified => 'M',
        }
    }
}

/// Computed stat and optional unified patch for one path changed by an agent run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileDiff {
    path: Vec<u8>,
    change: DiffChangeKind,
    before_kind: Option<EntryKind>,
    after_kind: Option<EntryKind>,
    binary: bool,
    insertions: Option<usize>,
    deletions: Option<usize>,
    patch: Option<String>,
}

fn entry_kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn entry_mode_str(kind: EntryKind) -> Option<&'static str> {
    match kind {
        EntryKind::File => Some("100644"),
        EntryKind::Executable => Some("100755"),
        EntryKind::Symlink => Some("120000"),
        EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => None,
    }
}

fn is_regular_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

fn compute_run_diffs(
    store: &dyn ObjectStore,
    start: &IndexedOp,
    end: &IndexedOp,
    paths: &BTreeSet<Vec<u8>>,
    tree_cache: &mut TreeCache<'_>,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let mut view_trees = HashMap::new();
    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_tree = view_root_tree_cached(store, before_view, &mut view_trees)?;
    let after_tree = view_root_tree_cached(store, &end.output_view, &mut view_trees)?;

    let mut out = Vec::new();
    for path in paths {
        let before = tree_cache.flat_entry_at(&before_tree, path)?;
        let after = tree_cache.flat_entry_at(&after_tree, path)?;
        if before == after {
            continue;
        }
        out.push(diff_path_entries(
            store,
            path,
            before.as_ref(),
            after.as_ref(),
            include_patch,
        )?);
    }
    Ok(out)
}

fn diff_path_entries(
    store: &dyn ObjectStore,
    path: &[u8],
    before: Option<&Entry>,
    after: Option<&Entry>,
    include_patch: bool,
) -> Result<FileDiff, CliError> {
    let change = match (before, after) {
        (None, Some(_)) => DiffChangeKind::Added,
        (Some(_), None) => DiffChangeKind::Deleted,
        _ => DiffChangeKind::Modified,
    };
    let before_kind = before.map(|entry| entry.kind);
    let after_kind = after.map(|entry| entry.kind);
    let escaped = escape(path);

    let both_regular = before.is_none_or(|entry| is_regular_file(entry.kind))
        && after.is_none_or(|entry| is_regular_file(entry.kind));

    if both_regular {
        let before_bytes = match before {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let after_bytes = match after {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let is_text = before_bytes.as_deref().is_none_or(is_utf8_text)
            && after_bytes.as_deref().is_none_or(is_utf8_text);

        if is_text {
            let old_slice = before_bytes.as_deref().unwrap_or(&[]);
            let new_slice = after_bytes.as_deref().unwrap_or(&[]);
            let text_diff = diff_text_lines(old_slice, new_slice, DEFAULT_CONTEXT_LINES);
            let patch = if include_patch {
                let mut text = String::new();
                let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
                write_mode_headers(&mut text, before_kind, after_kind);
                if old_slice != new_slice || before.is_none() || after.is_none() {
                    if before.is_none() {
                        let _ = writeln!(text, "--- /dev/null");
                    } else {
                        let _ = writeln!(text, "--- a/{escaped}");
                    }
                    if after.is_none() {
                        let _ = writeln!(text, "+++ /dev/null");
                    } else {
                        let _ = writeln!(text, "+++ b/{escaped}");
                    }
                    text.push_str(&text_diff.hunks);
                }
                Some(text)
            } else {
                None
            };
            return Ok(FileDiff {
                path: path.to_vec(),
                change,
                before_kind,
                after_kind,
                binary: false,
                insertions: Some(text_diff.insertions),
                deletions: Some(text_diff.deletions),
                patch,
            });
        }

        let patch = if include_patch {
            let mut text = String::new();
            let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
            write_mode_headers(&mut text, before_kind, after_kind);
            let old_label = if before.is_none() {
                "/dev/null".to_owned()
            } else {
                format!("a/{escaped}")
            };
            let new_label = if after.is_none() {
                "/dev/null".to_owned()
            } else {
                format!("b/{escaped}")
            };
            let _ = writeln!(text, "Binary files {old_label} and {new_label} differ");
            Some(text)
        } else {
            None
        };
        return Ok(FileDiff {
            path: path.to_vec(),
            change,
            before_kind,
            after_kind,
            binary: true,
            insertions: None,
            deletions: None,
            patch,
        });
    }

    let patch = if include_patch {
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
        match (before, after) {
            (None, Some(entry)) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "new file mode 120000");
                let _ = writeln!(text, "symlink added: -> {}", escape(&target));
            }
            (Some(entry), None) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "deleted file mode 120000");
                let _ = writeln!(text, "symlink deleted: -> {}", escape(&target));
            }
            (Some(old_entry), Some(new_entry))
                if old_entry.kind == EntryKind::Symlink && new_entry.kind == EntryKind::Symlink =>
            {
                let old_target = read_file(store, &old_entry.target)?;
                let new_target = read_file(store, &new_entry.target)?;
                let _ = writeln!(
                    text,
                    "symlink changed: {} -> {}",
                    escape(&old_target),
                    escape(&new_target),
                );
            }
            (old_opt, new_opt)
                if old_opt.is_some_and(|e| e.kind == EntryKind::Conflict)
                    || new_opt.is_some_and(|e| e.kind == EntryKind::Conflict) =>
            {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "conflict entry: {before_label} -> {after_label}");
            }
            _ => {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "type changed: {before_label} -> {after_label}");
                if let Some(entry) = before.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "old symlink target: {}", escape(&target));
                }
                if let Some(entry) = after.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "new symlink target: {}", escape(&target));
                }
            }
        }
        Some(text)
    } else {
        None
    };

    Ok(FileDiff {
        path: path.to_vec(),
        change,
        before_kind,
        after_kind,
        binary: false,
        insertions: None,
        deletions: None,
        patch,
    })
}

fn write_mode_headers(
    out: &mut String,
    before_kind: Option<EntryKind>,
    after_kind: Option<EntryKind>,
) {
    match (before_kind, after_kind) {
        (None, Some(after)) => {
            if let Some(mode) = entry_mode_str(after) {
                let _ = writeln!(out, "new file mode {mode}");
            }
        }
        (Some(before), None) => {
            if let Some(mode) = entry_mode_str(before) {
                let _ = writeln!(out, "deleted file mode {mode}");
            }
        }
        (Some(before), Some(after)) if before != after => {
            if let (Some(old_mode), Some(new_mode)) =
                (entry_mode_str(before), entry_mode_str(after))
            {
                let _ = writeln!(out, "old mode {old_mode}");
                let _ = writeln!(out, "new mode {new_mode}");
            }
        }
        _ => {}
    }
}

fn stat_markers(entry: &FileDiff) -> Vec<String> {
    let mut markers = Vec::new();
    if entry.binary {
        markers.push("binary".to_owned());
    }
    match (entry.before_kind, entry.after_kind) {
        (Some(EntryKind::File), Some(EntryKind::Executable)) => {
            markers.push("mode 100644 -> 100755".to_owned());
        }
        (Some(EntryKind::Executable), Some(EntryKind::File)) => {
            markers.push("mode 100755 -> 100644".to_owned());
        }
        (None, Some(EntryKind::Executable)) | (Some(EntryKind::Executable), None) => {
            markers.push("executable".to_owned());
        }
        _ => {}
    }
    if entry.before_kind == Some(EntryKind::Symlink) || entry.after_kind == Some(EntryKind::Symlink)
    {
        markers.push("symlink".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Conflict)
        || entry.after_kind == Some(EntryKind::Conflict)
    {
        markers.push("conflict".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Directory)
        || entry.after_kind == Some(EntryKind::Directory)
    {
        markers.push("directory".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Submodule)
        || entry.after_kind == Some(EntryKind::Submodule)
    {
        markers.push("submodule".to_owned());
    }
    markers
}

fn render_stat_entries(out: &mut String, diffs: &[FileDiff], indent: &str) {
    for entry in diffs {
        let mut details = Vec::new();
        if let (Some(ins), Some(del)) = (entry.insertions, entry.deletions) {
            details.push(format!("+{ins} -{del}"));
        }
        for marker in stat_markers(entry) {
            details.push(format!("[{marker}]"));
        }
        if details.is_empty() {
            let _ = writeln!(
                out,
                "{indent}{} {}",
                entry.change.code(),
                escape(&entry.path)
            );
        } else {
            let _ = writeln!(
                out,
                "{indent}{} {}  {}",
                entry.change.code(),
                escape(&entry.path),
                details.join(" "),
            );
        }
    }
}

fn render_stat_summary(out: &mut String, diffs: &[FileDiff]) {
    let files = diffs.len();
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    let file_word = if files == 1 { "file" } else { "files" };
    let ins_word = if total_ins == 1 {
        "insertion"
    } else {
        "insertions"
    };
    let del_word = if total_del == 1 {
        "deletion"
    } else {
        "deletions"
    };
    let _ = writeln!(
        out,
        "{files} {file_word} changed, {total_ins} {ins_word}(+), {total_del} {del_word}(-)",
    );
}

fn render_patches(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        if let Some(patch) = &entry.patch {
            out.push_str(patch);
        }
    }
}

fn diff_files_json(diffs: &[FileDiff], include_patch: bool) -> Json {
    let items = diffs
        .iter()
        .map(|entry| {
            let mut fields = vec![
                ("path", Json::text(escape(&entry.path))),
                ("change", Json::text(entry.change.as_str())),
                (
                    "before_kind",
                    entry
                        .before_kind
                        .map_or(Json::Null, |kind| Json::text(entry_kind_str(kind))),
                ),
                (
                    "after_kind",
                    entry
                        .after_kind
                        .map_or(Json::Null, |kind| Json::text(entry_kind_str(kind))),
                ),
                ("binary", Json::Bool(entry.binary)),
                (
                    "insertions",
                    entry.insertions.map_or(Json::Null, |n| {
                        Json::Number(u64::try_from(n).unwrap_or(u64::MAX))
                    }),
                ),
                (
                    "deletions",
                    entry.deletions.map_or(Json::Null, |n| {
                        Json::Number(u64::try_from(n).unwrap_or(u64::MAX))
                    }),
                ),
            ];
            if include_patch {
                fields.push((
                    "patch",
                    entry
                        .patch
                        .as_ref()
                        .map_or(Json::Null, |patch| Json::text(patch.clone())),
                ));
            }
            Json::Object(fields)
        })
        .collect();
    Json::Array(items)
}

fn diff_summary_json(diffs: &[FileDiff]) -> Json {
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    Json::Object(vec![
        (
            "files",
            Json::Number(u64::try_from(diffs.len()).unwrap_or(u64::MAX)),
        ),
        (
            "insertions",
            Json::Number(u64::try_from(total_ins).unwrap_or(u64::MAX)),
        ),
        (
            "deletions",
            Json::Number(u64::try_from(total_del).unwrap_or(u64::MAX)),
        ),
    ])
}

/// Filters `changed` (the paths touched by an agent run) by optional `include`
/// and `exclude` repository-relative path prefixes, matching both files and
/// directories and respecting `case_insensitive` repositories consistently
/// with `ord restore`.
pub(crate) fn filter_changed_paths(
    changed: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
    run_label: &str,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() && exclude.is_empty() {
        return Ok(changed.clone());
    }

    let mut selected = if include.is_empty() {
        changed.clone()
    } else {
        let mut matched = BTreeSet::new();
        for filter in include {
            let resolved = resolve_changed_filter(changed, filter, case_insensitive)?;
            let Some(prefix) = resolved else {
                return Err(CliError::PathNotChangedByRun {
                    path: filter.clone(),
                    run: run_label.to_owned(),
                });
            };
            collect_matching_paths(changed, &prefix, &mut matched);
        }
        matched
    };

    for filter in exclude {
        if let Some(prefix) = resolve_changed_filter(changed, filter, case_insensitive)? {
            let mut to_remove = BTreeSet::new();
            collect_matching_paths(&selected, &prefix, &mut to_remove);
            for path in to_remove {
                selected.remove(&path);
            }
        }
    }

    Ok(selected)
}

fn collect_matching_paths(changed: &BTreeSet<Vec<u8>>, prefix: &[u8], out: &mut BTreeSet<Vec<u8>>) {
    if prefix.is_empty() {
        out.extend(changed.iter().cloned());
        return;
    }
    for path in changed {
        if path_matches_prefix(path, prefix) {
            out.insert(path.clone());
        }
    }
}

fn path_matches_prefix(path: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
}

enum PathComponentMatcher {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl PathComponentMatcher {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Resolves a user-supplied filter path against `changed`, preferring exact
/// matches and falling back to unambiguous case-folded matches when
/// `case_insensitive` is enabled.
fn resolve_changed_filter(
    changed: &BTreeSet<Vec<u8>>,
    filter: &[u8],
    case_insensitive: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    if filter.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if changed.iter().any(|path| path_matches_prefix(path, filter)) {
        return Ok(Some(filter.to_vec()));
    }
    if !case_insensitive {
        return Ok(None);
    }

    let wanted = build_changed_matchers(changed, filter);
    let mut spellings = BTreeSet::new();
    for path in changed {
        if let Some(spelling) = folded_changed_prefix(path, &wanted) {
            spellings.insert(spelling.to_vec());
        }
    }
    match spellings.len() {
        0 => Ok(None),
        1 => Ok(spellings.into_iter().next()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn build_changed_matchers(changed: &BTreeSet<Vec<u8>>, filter: &[u8]) -> Vec<PathComponentMatcher> {
    let mut out = Vec::new();
    for comp in filter.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_changed_sibling_case_variant(changed, &out, comp, &key);
        out.push(if pinned {
            PathComponentMatcher::Exact(comp.to_vec())
        } else {
            PathComponentMatcher::Folded(key)
        });
    }
    out
}

fn has_changed_sibling_case_variant(
    changed: &BTreeSet<Vec<u8>>,
    parents: &[PathComponentMatcher],
    comp: &[u8],
    key: &[u8],
) -> bool {
    let mut seen: BTreeMap<&[u8], (bool, bool)> = BTreeMap::new();
    for path in changed {
        let Some((prefix, found)) = changed_component_after(path, parents) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && fold_key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

fn changed_component_after<'a>(
    path: &'a [u8],
    parents: &[PathComponentMatcher],
) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn folded_changed_prefix<'a>(path: &'a [u8], wanted: &[PathComponentMatcher]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = path.get(start..end)?;
        if !want.matches(comp) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return path.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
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
    ]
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
            .filter(|op| {
                op.position >= start.position
                    && op.position <= end.position
                    && (op.signer == start.signer
                        || (op.op_type == op_type::RUN_CLOSED
                            && op.second_input.as_ref() == Some(&start.op_id)))
            })
            .count(),
    )
    .unwrap_or(u64::MAX);
    summarize_run_with_precomputed(repo, idx, start, end, is_open, operations)
}

fn summarize_run_with_precomputed(
    repo: &Repo,
    idx: &OpIndex,
    start: &IndexedOp,
    end: &IndexedOp,
    is_open: bool,
    operations: u64,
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
    let end_op = closed.then(|| end.op_id.clone());
    Ok(RunSummary {
        run_id: hex::encode(run),
        workload,
        status,
        started_at: start_record.client_time,
        ended_at,
        start_op: start.op_id.clone(),
        end_op,
        operations,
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
/// the run closed Operation, between the start and end inclusive, reusing a
/// shared [`TreeCache`] across operations and callers.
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
        .filter(|op| op.position >= start.position && op.position <= end.position)
    {
        let counts = op.signer == start.signer
            || (op.op_type == op_type::RUN_CLOSED
                && op.second_input.as_ref() == Some(&start.op_id));
        if !counts {
            continue;
        }
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_tree = view_root_tree_cached(store, input, &mut view_trees)?;
        let after_tree = view_root_tree_cached(store, &op.output_view, &mut view_trees)?;
        tree_cache.diff_paths_into(&before_tree, &after_tree, &mut paths)?;
    }
    Ok(paths)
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
            let indexed_summary = summarize_run_with_precomputed(
                repo,
                idx,
                entry.start,
                indexed_end,
                indexed_open,
                indexed_ops,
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
    fn filter_changed_paths_handles_files_dirs_excludes_and_case_sensitivity() {
        let changed: BTreeSet<Vec<u8>> = [
            b"src/app.rs".to_vec(),
            b"src/lib.rs".to_vec(),
            b"Docs/Guide.md".to_vec(),
            b"config.toml".to_vec(),
        ]
        .into_iter()
        .collect();

        // Directory prefix + exclude.
        let filtered = filter_changed_paths(
            &changed,
            &[b"src".to_vec()],
            &[b"src/lib.rs".to_vec()],
            false,
            "abcd",
        )
        .unwrap();
        assert_eq!(filtered, BTreeSet::from([b"src/app.rs".to_vec()]));

        // Empty include (`.`) matches all, minus exclude.
        let filtered =
            filter_changed_paths(&changed, &[Vec::new()], &[b"src".to_vec()], false, "abcd")
                .unwrap();
        assert_eq!(
            filtered,
            BTreeSet::from([b"Docs/Guide.md".to_vec(), b"config.toml".to_vec()])
        );

        // Requested path not changed by run errors clearly.
        let err = filter_changed_paths(&changed, &[b"missing.rs".to_vec()], &[], false, "abcd")
            .unwrap_err();
        assert!(matches!(
            err,
            CliError::PathNotChangedByRun { ref path, ref run }
                if path == b"missing.rs" && run == "abcd"
        ));

        // Case-sensitive rejects wrong case; case-insensitive resolves unambiguously.
        assert!(
            filter_changed_paths(&changed, &[b"docs/guide.md".to_vec()], &[], false, "abcd",)
                .is_err()
        );
        let ci = filter_changed_paths(&changed, &[b"docs/guide.md".to_vec()], &[], true, "abcd")
            .unwrap();
        assert_eq!(ci, BTreeSet::from([b"Docs/Guide.md".to_vec()]));

        // Case-insensitive rejects ambiguous spellings.
        let ambiguous_changed: BTreeSet<Vec<u8>> = [b"Notes.txt".to_vec(), b"notes.txt".to_vec()]
            .into_iter()
            .collect();
        let err = filter_changed_paths(
            &ambiguous_changed,
            &[b"NOTES.TXT".to_vec()],
            &[],
            true,
            "abcd",
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }
}
