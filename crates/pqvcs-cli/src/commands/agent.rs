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
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Child;

use clap::{Args, Subcommand, ValueEnum};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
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
use crate::helpers::corrupt;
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
    /// Run the agent in a temporary isolated linked workspace outside this repository.
    #[arg(long)]
    pub isolated: bool,
    /// Keep the temporary isolated workspace after the agent exits (requires `--isolated`).
    #[arg(long, requires = "isolated")]
    pub keep_workspace: bool,
    /// The command to run, after `--`.
    #[arg(last = true, required = true)]
    pub command: Vec<OsString>,
}

/// Returns true when the current process environment indicates an active agent shell.
pub(crate) fn in_agent_shell() -> bool {
    [AGENT_RUN_VAR, AGENT_KEY_VAR]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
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
    if in_agent_shell() {
        return Err(CliError::BadAgentArgs(
            "ord agent cannot start inside an agent run",
        ));
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let (program, operands) = args
        .command
        .split_first()
        .ok_or(CliError::BadAgentArgs("the command is empty"))?;
    let resolved = crate::executable::resolve_executable_or_error(program, ctx.child_dir())
        .map_err(|e| io_err(Path::new(program), e))?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let mut stderr = io::stderr();
    let device = device_signer(&repo, &key_store, &mut stderr)?;
    let Signer::Device(device_key) = &device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };

    let run = ChangeId::random()?.0;

    // For non-isolated runs, acquire the per-workspace active-run lock BEFORE
    // snapshotting so a conflicting run fails immediately without touching
    // the active agent's working-copy files.
    let (ws_repo_owned, isolated_workspace, workspace_lock) = if args.isolated {
        // Prepare the current workspace only if no other agent owns it.
        if active_run_in_workspace(&repo)?.is_none() {
            prepare_start(&repo, &mut idx, &device, &key_store)?;
        } else {
            close_dead_runs(&repo, &mut idx, &key_store, &device)?;
        }
        let iso_name = format!("agent-{}", super::log::hex_prefix(&run, 12));
        let iso_base = std::env::temp_dir().join("ord-workspaces");
        fs::create_dir_all(&iso_base).map_err(|e| io_err(&iso_base, e))?;
        let iso_path = iso_base.join(&iso_name);
        let added = super::workspace::add_workspace_internal(
            &repo,
            &mut idx,
            &device,
            &iso_path,
            Some(&iso_name),
            None,
        )?;
        let ws_repo = repo.for_workspace(
            added.name.clone(),
            added.root.clone(),
            added.root.join(crate::repo::REPO_DIR),
        );
        let ws_lock = acquire_workspace_active_lock(&ws_repo, &run)?;
        (Some(ws_repo), Some(added), ws_lock)
    } else {
        let ws_lock = acquire_workspace_active_lock(&repo, &run)?;
        // Step 1 of the design: the automatic Device_Key Snapshot. Recovery work
        // is invoked whenever its state is present; when there is none, skipping
        // those two no-op calls keeps the required order and result.
        prepare_start(&repo, &mut idx, &device, &key_store)?;
        (None, None, ws_lock)
    };
    let active_repo: &Repo = ws_repo_owned.as_ref().unwrap_or(&repo);

    // Step 2: the Agent_Key exists in memory only. `secret` is exportable so
    // it can be passed to the child; both it and the text are zeroizing types.
    let profile = active_repo.config().profile;
    let (agent_key, secret) = pqvcs_kernel::crypto::KeyPair::generate_exportable(profile)?;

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
            repository: active_repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry,
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile)?;
    publish_delegation(active_repo, &run, &signed, device_key.public())?;
    let active = create_locked_active(active_repo, &run)?;
    write_run_workspace(active_repo, &run, active_repo.workspace())?;

    // Step 4: the start Operation, signed by the Agent_Key.
    let agent = Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(active_repo.config().hash),
        delegation: signed,
        run,
    };
    let view = current_view(active_repo, &idx)?;
    record(
        active_repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )?;

    // Step 5. The repository lock is held through the spawn attempt, so a
    // command that never started can end its run before any other writer
    // sees it open, and is dropped while the child runs; `active`,
    // `workspace_lock`, and the Agent_Key stay held here.
    let spawn_dir = isolated_workspace
        .as_ref()
        .map(|ws| ws.root.as_path())
        .or_else(|| ctx.child_dir());

    // shortcut: the Agent_Key sits in the environment of every process the agent starts, readable by the same OS user; upgrade to a local signing socket if agents start sharing machines with other users.
    let mut child = match spawn_child(&resolved, operands, &run, secret, spawn_dir) {
        Ok(child) => child,
        Err(launch) => {
            if SystemClock.now() < expiry {
                match end_unlaunched_run(active_repo, &mut idx, &agent) {
                    Ok(()) => {}
                    Err(CliError::AgentWindow) => delegation_expired(),
                    Err(e) => eprintln!("ord: warning: could not end the agent run: {e}"),
                }
            } else {
                delegation_expired();
            }
            drop(agent);
            drop(active);
            drop(workspace_lock);
            if let Some(added) = &isolated_workspace {
                if !args.keep_workspace {
                    let _ = super::workspace::forget_workspace_internal(
                        &repo,
                        &mut idx,
                        &device,
                        &added.name,
                    );
                    let _ = fs::remove_dir_all(&added.root);
                }
            }
            drop(device);
            return Err(launch);
        }
    };
    drop(device);
    drop(ws_repo_owned);
    drop(idx);
    drop(repo);
    let status = child.wait().map_err(|e| io_err(Path::new(program), e))?;

    // Step 6: reopen the repository (or isolated workspace), take the end
    // Snapshot and record the end Operation, both as the Agent_Key. When the
    // Delegation expired while the child ran, nothing more is recorded and
    // the next writing command closes the run as dead.
    let reopen_dir = isolated_workspace
        .as_ref()
        .map_or_else(|| ctx.repo_dir(), |ws| ws.root.as_path());
    let repo = Repo::open(reopen_dir, LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    if SystemClock.now() < expiry {
        end_run(&repo, &mut idx, &agent)?;
    } else {
        delegation_expired();
    }

    // The key and active locks are dropped before cleanup and before a nonzero
    // status exits the process.
    drop(agent);
    drop(active);
    drop(workspace_lock);

    if let Some(added) = isolated_workspace {
        if args.keep_workspace {
            eprintln!(
                "ord: kept isolated workspace '{}' at {}",
                added.name,
                escape(added.root.to_string_lossy().as_bytes())
            );
        } else {
            let mut cleanup_stderr = io::stderr();
            let cleanup_device = device_signer(&repo, &key_store, &mut cleanup_stderr)?;
            let forget_result = super::workspace::forget_workspace_internal(
                &repo,
                &mut idx,
                &cleanup_device,
                &added.name,
            );
            drop((idx, repo));
            let _ = fs::remove_dir_all(&added.root);
            forget_result?;
        }
    }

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
    let marker = wc::checkout::marker_path(repo);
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

mod workspace_lock;
use workspace_lock::{acquire_workspace_active_lock, read_run_workspace, write_run_workspace};
pub(crate) use workspace_lock::{active_run_in_workspace, active_run_in_workspace_name};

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
    program: impl AsRef<OsStr>,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    child_dir: Option<&Path>,
) -> Result<Child, CliError> {
    let program = program.as_ref();
    let secret_text = secret.to_text()?;
    crate::executable::command_for(program, child_dir)
        .args(operands)
        .env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret_text.as_str())
        .spawn()
        .map_err(|e| io_err(Path::new(program), e))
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
        run_bytes: [u8; 16],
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
                run_bytes: run,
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
        let run_workspace = read_run_workspace(repo, &run.run_bytes)
            .unwrap_or_else(|| View::DEFAULT_WORKSPACE.to_owned());
        if run_workspace == repo.workspace() {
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
        } else {
            let view = current_view(repo, idx)?;
            record(
                repo,
                idx,
                device,
                op_type::RUN_CLOSED,
                &view,
                &[],
                Some(&run.start),
            )?;
        }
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
    workspace: Option<String>,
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
    let idx = super::open_index_read_only(&repo)?;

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

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();
    let run_unique = crate::term::shortest_unique_prefixes(
        runs.iter().map(|r| r.run_id.as_str()),
        crate::term::MIN_UNIQUE_PREFIX,
    );
    let started_strings: Vec<String> = runs
        .iter()
        .map(|run| crate::term::format_timestamp(run.started_at, presentation.time, now_ms))
        .collect();
    let ended_strings: Vec<String> = runs
        .iter()
        .map(|run| {
            run.ended_at.map_or_else(
                || "-".to_owned(),
                |t| crate::term::format_timestamp(t, presentation.time, now_ms),
            )
        })
        .collect();
    let started_w = started_strings.iter().map(String::len).max().unwrap_or(0);
    let ended_w = ended_strings
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max(20);

    let mut out = String::new();
    for ((run, started_plain), ended_plain) in runs.iter().zip(&started_strings).zip(&ended_strings)
    {
        let displayed = super::log::prefix(&run.run_id, super::log::RUN_PREFIX);
        let unique_len = run_unique
            .get(&run.run_id)
            .copied()
            .unwrap_or(crate::term::MIN_UNIQUE_PREFIX);
        let prefix_styled =
            style.format_unique_prefix(displayed, unique_len, crate::term::Style::change_id_unique);
        let status_padded = format!("{:<6}", run.status.as_str());
        let status_styled = style_run_status(run.status, &status_padded, style);
        let started_padded = format!("{started_plain:<started_w$}");
        let started_styled = style.timestamp(&started_padded);
        let ended_padded = format!("{ended_plain:<ended_w$}");
        let ended_styled = if run.ended_at.is_some() {
            style.timestamp(&ended_padded)
        } else {
            style.dim(&ended_padded)
        };
        let workload = run
            .workload
            .as_deref()
            .map_or_else(|| style.dim("(workload unknown)"), escape);
        let duration_padded = format!("{:<7}", format_duration(run.duration_secs));
        let duration_styled = style.dim(&duration_padded);
        let ops_word = if run.operations == 1 { "op" } else { "ops" };
        let undone = if run.undone {
            format!("  {}", style.warning("[undone]"))
        } else {
            String::new()
        };
        let workspace = match run
            .workspace
            .as_deref()
            .filter(|w| *w != View::DEFAULT_WORKSPACE)
        {
            Some(ws) => format!("  {}", style.dim(&format!("[{}]", escape(ws.as_bytes())))),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "{prefix_styled}  {status_styled}  {started_styled}  {ended_styled}  {duration_styled}  {} {ops_word}  {workload}{undone}{workspace}",
            run.operations,
        );
    }
    super::log::print_paged(&out, ctx)
}

fn style_run_status(status: RunStatus, text: &str, style: crate::term::Style) -> String {
    match status {
        RunStatus::Active => style.branch_badge(text),
        RunStatus::Ended => style.ok(text),
        RunStatus::Closed => style.warning(text),
        RunStatus::Dead => style.conflict(text),
    }
}

/// Shows metadata, changed files with diffstats, and operation timeline for one
/// agent run under a shared read lock.
fn agent_show(args: &AgentShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let summary = summarize_run(&repo, &idx, start, end)?;
    let changes = changed_summary_by_run(&repo, &idx, start, end)?;
    let timeline = run_timeline(&repo, &idx, start, end)?;
    let diffs = if args.stat || args.patch {
        let mut tree_cache = TreeCache::new(repo.store());
        let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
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
        if let Some(diffs) = &diffs {
            members.push(("files", diff_files_json(diffs, args.patch)));
            members.push(("summary", diff_summary_json(diffs)));
        }
        return super::log::print(&json::success("agent show", Json::Object(members)));
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    let workload = summary
        .workload
        .as_deref()
        .map_or_else(|| style.dim("(workload unknown)"), escape);
    let _ = writeln!(
        out,
        "{}        {}",
        style.header("run:"),
        style.change_id_unique(&summary.run_id)
    );
    let _ = writeln!(out, "{}   {workload}", style.header("workload:"));
    if let Some(ws) = summary.workspace.as_deref() {
        let _ = writeln!(
            out,
            "{}  {}",
            style.header("workspace:"),
            escape(ws.as_bytes())
        );
    }
    let undone_suffix = if summary.undone {
        format!(" {}", style.warning("[undone]"))
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{}     {}{undone_suffix}",
        style.header("status:"),
        style_run_status(summary.status, summary.status.as_str(), style)
    );
    let _ = writeln!(
        out,
        "{}    {}  {}",
        style.header("started:"),
        style.timestamp(&crate::term::format_timestamp(
            summary.started_at,
            presentation.time,
            now_ms,
        )),
        style.revision_id_unique(&super::log::hex_prefix(
            summary.start_op.digest(),
            super::log::HEX_PREFIX,
        )),
    );
    if let (Some(ended_at), Some(end_op)) = (summary.ended_at, summary.end_op.as_ref()) {
        let _ = writeln!(
            out,
            "{}      {}  {}",
            style.header("ended:"),
            style.timestamp(&crate::term::format_timestamp(
                ended_at,
                presentation.time,
                now_ms,
            )),
            style.revision_id_unique(&super::log::hex_prefix(
                end_op.digest(),
                super::log::HEX_PREFIX,
            )),
        );
    }
    if summary.duration_secs.is_some() {
        let _ = writeln!(
            out,
            "{}   {}",
            style.header("duration:"),
            style.dim(&format_duration(summary.duration_secs))
        );
    }
    let _ = writeln!(
        out,
        "{} {}",
        style.header("operations:"),
        summary.operations
    );
    if changes.is_empty() {
        let _ = writeln!(
            out,
            "{}    {}",
            style.header("changed:"),
            style.dim("(none)")
        );
    } else if args.stat {
        if let Some(diffs) = &diffs {
            let _ = writeln!(
                out,
                "{}",
                style.header(&format!("changed ({}):", diffs.len()))
            );
            render_stat_entries(&mut out, diffs, "  ");
            render_stat_summary(&mut out, diffs);
        }
    } else {
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!("changed ({}):", changes.len()))
        );
        for change in &changes {
            let escaped = escape(&change.path);
            let code = style_file_action(change.action, style);
            match change.stat {
                DiffStat::Lines { added, removed } => {
                    let stat = format!(
                        "({}/{})",
                        style.added(&format!("+{added}")),
                        style.deleted(&format!("-{removed}"))
                    );
                    let _ = writeln!(out, "  {code}  {escaped}  {stat}");
                }
                DiffStat::Binary => {
                    let _ = writeln!(out, "  {code}  {escaped}  {}", style.dim("(binary)"));
                }
                DiffStat::Unavailable => {
                    let _ = writeln!(out, "  {code}  {escaped}");
                }
            }
        }
    }
    if args.patch {
        if let Some(diffs) = &diffs {
            if !diffs.is_empty() {
                out.push('\n');
                render_patches(&mut out, diffs);
            }
        }
    }
    let _ = writeln!(
        out,
        "{}",
        style.header(&format!("timeline ({}):", timeline.len()))
    );
    for entry in &timeline {
        let time = style.timestamp(&crate::term::format_timestamp(
            entry.time,
            presentation.time,
            now_ms,
        ));
        let op_prefix = style.revision_id_unique(&super::log::hex_prefix(
            entry.op_id.digest(),
            super::log::HEX_PREFIX,
        ));
        let kind = super::log::type_name(entry.op_type);
        match (entry.revision.as_ref(), entry.description.as_deref()) {
            (Some(rev), Some(desc)) => {
                let rev_prefix = style.revision_id_unique(&super::log::hex_prefix(
                    rev.digest(),
                    super::log::HEX_PREFIX,
                ));
                let _ = writeln!(
                    out,
                    "  {time}  {op_prefix}  {kind:<10}  {rev_prefix}  {}",
                    escape(desc)
                );
            }
            (Some(rev), None) => {
                let rev_prefix = style.revision_id_unique(&super::log::hex_prefix(
                    rev.digest(),
                    super::log::HEX_PREFIX,
                ));
                let _ = writeln!(out, "  {time}  {op_prefix}  {kind:<10}  {rev_prefix}");
            }
            (None, _) => {
                let _ = writeln!(out, "  {time}  {op_prefix}  {kind}");
            }
        }
    }
    super::log::print(&out)
}

#[path = "agent_diff.rs"]
mod diff;
pub(crate) use diff::filter_changed_paths;
use diff::{
    agent_diff, compute_run_diffs, diff_files_json, diff_summary_json, render_patches,
    render_stat_entries, render_stat_summary,
};

fn style_file_action(action: FileAction, style: crate::term::Style) -> String {
    match action {
        FileAction::Added => style.added(action.code()),
        FileAction::Modified => style.modified(action.code()),
        FileAction::Deleted => style.deleted(action.code()),
    }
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
        (
            "workspace",
            summary
                .workspace
                .as_deref()
                .map_or(Json::Null, |w| Json::text(escape(w.as_bytes()))),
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
    let workspace = read_run_workspace(repo, run);
    Ok(RunSummary {
        run_id: hex::encode(run),
        workload,
        workspace,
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
    let mut views: HashMap<ObjectId, View> = HashMap::new();
    let mut change_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut paths = BTreeSet::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_view = view_cached(store, input, &mut views)?;
        let after_view = view_cached(store, &op.output_view, &mut views)?;
        for (ws_name, after_rev) in after_view.workspaces() {
            let Some(before_rev) = before_view.workspace(ws_name) else {
                continue;
            };
            if before_rev == after_rev {
                continue;
            }
            let before_tree = change_tree_cached(store, before_rev, &mut change_trees)?;
            let after_tree = change_tree_cached(store, after_rev, &mut change_trees)?;
            tree_cache.diff_paths_into(&before_tree, &after_tree, &mut paths)?;
        }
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
    let mut views: HashMap<ObjectId, View> = HashMap::new();
    let mut change_trees: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut aggregated: BTreeMap<Vec<u8>, TreeDiffEntry> = BTreeMap::new();

    for op in idx
        .ops()
        .iter()
        .filter(|op| op_belongs_to_run(op, start, end))
    {
        let input = op.input_view.as_ref().ok_or_else(|| corrupt(op.position))?;
        let before_view = view_cached(store, input, &mut views)?;
        let after_view = view_cached(store, &op.output_view, &mut views)?;
        for (ws_name, after_rev) in after_view.workspaces() {
            let Some(before_rev) = before_view.workspace(ws_name) else {
                continue;
            };
            if before_rev == after_rev {
                continue;
            }
            let before_tree = change_tree_cached(store, before_rev, &mut change_trees)?;
            let after_tree = change_tree_cached(store, after_rev, &mut change_trees)?;
            tree_cache.diff_entries_into(&before_tree, &after_tree, &mut |path, diff| {
                aggregated
                    .entry(path)
                    .and_modify(|existing| {
                        existing.new = diff.new.clone();
                    })
                    .or_insert(diff);
            })?;
        }
    }

    let mut summaries = Vec::with_capacity(aggregated.len());
    for (path, diff) in aggregated {
        let (action, stat) = classify_and_stat_change(store, &diff)?;
        summaries.push(FileChangeSummary { path, action, stat });
    }
    Ok(summaries)
}

mod diffstat;
use diffstat::classify_and_stat_change;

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

fn view_cached(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
    cache: &mut HashMap<ObjectId, View>,
) -> Result<View, CliError> {
    if let Some(view) = cache.get(view_id) {
        return Ok(view.clone());
    }
    let view = View::decode(&store.get(view_id)?).map_err(KernelError::from)?;
    cache.insert(view_id.clone(), view.clone());
    Ok(view)
}

fn change_tree_cached(
    store: &dyn ObjectStore,
    change_id: &ObjectId,
    cache: &mut HashMap<ObjectId, ObjectId>,
) -> Result<ObjectId, CliError> {
    if let Some(tree_id) = cache.get(change_id) {
        return Ok(tree_id.clone());
    }
    let change = Change::decode(&store.get(change_id)?).map_err(KernelError::from)?;
    cache.insert(change_id.clone(), change.tree.clone());
    Ok(change.tree)
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod backend_tests;
