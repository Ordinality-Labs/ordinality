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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::process::{Child, Command};

use clap::{Args, Subcommand, ValueEnum};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::identity::{
    delegation_covers, scope_covers_path, split_scope_patterns, DENY_PATTERN_PREFIX,
};
use pqvcs_kernel::record::{
    op_type, ActionRecord, ActionScope, ActionType, DelegationRecord, DelegationScope,
    LocalOperationRecord, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DelegationError, KernelError};
use pqvcs_keystore::KeyStore;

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
use crate::wc::state::{PathState, WcState};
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
    /// Allowed repository-relative path glob(s) (repeatable; defaults to `**`).
    #[arg(long = "scope", value_name = "GLOB")]
    pub scope: Vec<String>,
    /// Denied repository-relative path glob(s) overriding `--scope` (repeatable).
    #[arg(long = "deny-path", value_name = "GLOB")]
    pub deny_path: Vec<String>,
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
    let patterns = build_delegation_patterns(&args.scope, &args.deny_path)?;
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload,
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns,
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
    for pattern in &args.scope {
        normalize_scope_pattern(pattern)?;
    }
    for pattern in &args.deny_path {
        normalize_scope_pattern(pattern)?;
    }
    Ok(())
}

/// Validates and normalizes a repository-relative path glob passed to `--scope`
/// or `--deny-path`. Rejects empty patterns, NUL bytes, leading `!`, absolute
/// paths, backslashes, empty segments, and `..` segments.
fn normalize_scope_pattern(raw: &str) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not contain NUL bytes",
        ));
    }
    if raw.starts_with('!') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not start with '!' (use --deny-path instead)",
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || has_windows_drive_prefix(raw) {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must be repository-relative, not absolute",
        ));
    }
    if raw.contains('\\') {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must use '/' separators",
        ));
    }
    let mut normalized = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain empty segments or trailing '/'",
            ));
        }
        if segment == ".." {
            return Err(CliError::BadAgentArgs(
                "path scope pattern must not contain '..'",
            ));
        }
        if segment == "." {
            continue;
        }
        normalized.push(segment);
    }
    if normalized.is_empty() {
        return Err(CliError::BadAgentArgs(
            "path scope pattern must not be empty",
        ));
    }
    Ok(normalized.join("/").into_bytes())
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [first, b':', ..] if first.is_ascii_alphabetic())
}

/// Builds the signed `DelegationScope.patterns` list from validated `--scope`
/// and `--deny-path` arguments. Defaults to `**` only when `--scope` is omitted.
fn build_delegation_patterns(
    scopes: &[String],
    deny_paths: &[String],
) -> Result<Vec<Vec<u8>>, CliError> {
    let mut patterns = Vec::new();
    if scopes.is_empty() {
        patterns.push(b"**".to_vec());
    } else {
        for raw in scopes {
            let pat = normalize_scope_pattern(raw)?;
            if !patterns.contains(&pat) {
                patterns.push(pat);
            }
        }
    }
    for raw in deny_paths {
        let pat = normalize_scope_pattern(raw)?;
        let mut deny = Vec::with_capacity(pat.len().saturating_add(1));
        deny.push(DENY_PATTERN_PREFIX);
        deny.extend_from_slice(&pat);
        if !patterns.contains(&deny) {
            patterns.push(deny);
        }
    }
    Ok(patterns)
}

/// Collects escaped `(allow_patterns, deny_patterns)` for `repository` from a
/// [`DelegationRecord`], preserving order without duplicates.
pub(crate) fn delegation_scope_patterns(
    delegation: &DelegationRecord,
    repository: &[u8],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    for scope in delegation
        .scopes
        .iter()
        .filter(|s| s.repository == repository)
    {
        let (a, d) = split_scope_patterns(&scope.patterns);
        for pat in a {
            let owned = pat.to_vec();
            if !allow.contains(&owned) {
                allow.push(owned);
            }
        }
        for pat in d {
            let owned = pat.to_vec();
            if !deny.contains(&owned) {
                deny.push(owned);
            }
        }
    }
    (allow, deny)
}

/// Returns the paths in `paths` that are not covered by any scope in
/// `delegation` for `repository` permitting `action_type`.
pub(crate) fn uncovered_paths(
    delegation: &DelegationRecord,
    repository: &[u8],
    action_type: ActionType,
    paths: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let matching_scopes: Vec<_> = delegation
        .scopes
        .iter()
        .filter(|s| s.repository == repository && s.actions.contains(&action_type))
        .collect();
    paths
        .iter()
        .filter(|path| !matching_scopes.iter().any(|s| scope_covers_path(s, path)))
        .cloned()
        .collect()
}

/// Enforces `pqvcs_kernel::identity::delegation_covers` for an agent signer
/// before minting a warrant or recording a snapshot. Fails closed with
/// [`CliError::AgentScopeViolation`] when any path is outside scope.
pub(crate) fn enforce_agent_scope(
    repo: &Repo,
    signer: &Signer,
    paths: &[Vec<u8>],
    now: u64,
) -> Result<(), CliError> {
    let Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Ok(());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let action = ActionRecord {
        action_type: ActionType::Land,
        actor: key.key_id(),
        device: delegation_record.workload.clone(),
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        scope: ActionScope {
            repository: repo.config().repository.to_vec(),
            paths: paths.to_vec(),
        },
        base: None,
        inputs: Vec::new(),
        outputs: Vec::new(),
        intent: None,
        client_time: now,
    };
    match delegation_covers(&delegation_record, &action, now) {
        Ok(()) => Ok(()),
        Err(DelegationError::OutsideWindow) => Err(CliError::AgentWindow),
        Err(DelegationError::NotCovered { reason: "paths" }) => {
            let rejected = uncovered_paths(
                &delegation_record,
                &repo.config().repository,
                ActionType::Land,
                paths,
            );
            let (allow, deny) =
                delegation_scope_patterns(&delegation_record, &repo.config().repository);
            Err(CliError::AgentScopeViolation {
                paths: rejected.iter().map(|p| escape(p)).collect(),
                allow_patterns: allow.iter().map(|p| escape(p)).collect(),
                deny_patterns: deny.iter().map(|p| escape(p)).collect(),
            })
        }
        Err(err) => Err(KernelError::Delegation(err).into()),
    }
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
        .and_then(|()| {
            let scan = wc::scan::scan_revision(repo, idx, &[])?;
            if let Some((ref new_view, _)) = scan.changed {
                let mut changed_paths = BTreeSet::new();
                if let Some(before_view_id) = idx.current_view() {
                    let before_view = View::decode(&repo.store().get(before_view_id)?)
                        .map_err(KernelError::from)?;
                    let before_change =
                        Change::decode(&repo.store().get(&before_view.working_copy)?)
                            .map_err(KernelError::from)?;
                    let after_change = Change::decode(&repo.store().get(&new_view.working_copy)?)
                        .map_err(KernelError::from)?;
                    let mut tree_cache = TreeCache::new(repo.store());
                    tree_cache.diff_paths_into(
                        &before_change.tree,
                        &after_change.tree,
                        &mut changed_paths,
                    )?;
                }
                let paths: Vec<Vec<u8>> = changed_paths.into_iter().collect();
                enforce_agent_scope(repo, agent, &paths, SystemClock.now())?;
            }
            let report = wc::scan::record_scan(repo, idx, agent, scan)?;
            for warning in &report.warnings {
                eprintln!("ord: warning: {warning}");
            }
            Ok(report.op)
        })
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
    let changed = changed_by_run(&repo, &idx, start, end)?;
    let start_record = decode_record(&idx, start.position)?;
    let scope_patterns = start
        .run
        .as_deref()
        .zip(start_record.delegation.as_deref())
        .and_then(|(run, named)| super::log::read_delegation_record(&repo, run, named))
        .map(|record| delegation_scope_patterns(&record, &repo.config().repository));

    if args.json {
        let mut members = run_summary_fields(&summary);
        let (allow_json, deny_json) = match &scope_patterns {
            Some((allow, deny)) => (
                allow.iter().map(|p| Json::text(escape(p))).collect(),
                deny.iter().map(|p| Json::text(escape(p))).collect(),
            ),
            None => (Vec::new(), Vec::new()),
        };
        members.push(("scope", Json::Array(allow_json)));
        members.push(("deny_paths", Json::Array(deny_json)));
        let paths = changed
            .iter()
            .map(|path| Json::text(escape(path)))
            .collect();
        members.push(("changed_paths", Json::Array(paths)));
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
    match &scope_patterns {
        Some((allow, deny)) => {
            let allow_text = if allow.is_empty() {
                "(none)".to_owned()
            } else {
                allow
                    .iter()
                    .map(|p| escape(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let deny_text = if deny.is_empty() {
                "(none)".to_owned()
            } else {
                deny.iter()
                    .map(|p| escape(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(out, "scope:      {allow_text}");
            let _ = writeln!(out, "deny:       {deny_text}");
        }
        None => {
            let _ = writeln!(out, "scope:      (scope unknown)");
        }
    }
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
    } else {
        let _ = writeln!(out, "changed ({}):", changed.len());
        for path in &changed {
            let _ = writeln!(out, "  {}", escape(path));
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
/// the run closed Operation, between the start and end inclusive.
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

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
#[path = "agent_tests.rs"]
mod backend_tests;
