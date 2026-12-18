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

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::process::{Child, Command};

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::SecretKey;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::error::CliError;
use crate::keys::{
    device_signer, existing_device_signer, publish_delegation, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR,
};
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::wc;
use crate::wc::state::{PathState, WcState};

/// Arguments of `ord agent`.
#[derive(Debug, Args)]
pub struct AgentArgs {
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

/// Runs a command under its own key (Requirement 13.1). The child's exit
/// status becomes this process's exit status; a signal is status 1
/// (Requirement 13.8).
pub fn agent(args: &AgentArgs) -> Result<(), CliError> {
    let status = run_agent(args)?;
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
fn run_agent(args: &AgentArgs) -> Result<i32, CliError> {
    check_args(args)?;
    if [AGENT_RUN_VAR, AGENT_KEY_VAR]
        .iter()
        .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        return Err(CliError::BadAgentArgs(
            "ord agent cannot start inside an agent run",
        ));
    }
    let cwd = std::env::current_dir().map_err(|e| io_err(Path::new("."), e))?;
    let repo = Repo::open(&cwd, LockMode::Write)?;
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
    let mut child = match spawn_child(program, operands, &run, secret) {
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
    let repo = Repo::open(&cwd, LockMode::Write)?;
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
) -> Result<Child, CliError> {
    let secret_text = secret.to_text()?;
    let mut command = Command::new(program);
    command
        .args(operands)
        .env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret_text.as_str());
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
    close_dead_runs_opt(repo, idx, Some(key_store), current_signer)
}

/// Like [`close_dead_runs`], but when `key_store` is `None` (agent-mode saves
/// that must never open a device key store), any dead run fails closed with
/// [`CliError::DeadRunRecovery`].
pub fn close_dead_runs_opt(
    repo: &Repo,
    idx: &mut OpIndex,
    key_store: Option<&KeyStore>,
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
            let Some(key_store) = key_store else {
                return Err(CliError::DeadRunRecovery);
            };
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
        let err = spawn_child(&program, &[], &[7; 16], secret).unwrap_err();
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
}
