//! Closing dead agent runs (`close_dead_runs` and `ord agent close`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, IsTerminal, Write as _};
use std::path::PathBuf;

use clap::Args;
use pqvcs_cli_core::keys::{
    device_signer_verified, ensure_key_store_outside_repo, existing_device_signer_verified,
    KeyStoreProvider,
};
use pqvcs_cli_engine::commands::diff_core::{diff_path_entries, render_stat_entries_styled};
use pqvcs_cli_engine::commands::file_diff::DEFAULT_CONTEXT_LINES;
use pqvcs_cli_engine::commands::restore_paths::apply_restore_paths;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{op_type, ActionType};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
#[cfg(test)]
use pqvcs_keystore::KeyStore;

use super::metadata::{write_run_metadata, RunMetadata};
use super::scope::{enforce_view_diff_scope, take_reported_scope_violation, uncovered_paths};
use super::{current_view, resolve_run};
use crate::commands::{self, BridgeContext, RunContext};
use crate::error::{CliError, ScopeViolationDisposition};
use crate::helpers::corrupt;
use crate::json;
#[cfg(test)]
use crate::keys::existing_device_signer;
use crate::keys::{device_signer, Signer, SignerProvider};
use crate::ops::{record, OpIndex};
use crate::prefs::ScopeViolationAction;
use crate::repo::{LockMode, Repo};
use crate::wc;
use crate::wc::state::WcState;
use crate::wc::tree::TreeCache;

/// Arguments of `ord agent close`.
#[derive(Debug, Args)]
pub struct AgentCloseArgs {
    /// The dead agent run to close (a Run_ID hex prefix).
    #[arg(
        value_name = "PREFIX",
        conflicts_with = "all",
        required_unless_present = "all"
    )]
    pub run: Option<String>,
    /// Close all dead agent runs.
    #[arg(long, conflicts_with = "run")]
    pub all: bool,
    /// Snapshot the current working copy into `RUN_CLOSED` instead of recording a zero-revision close.
    #[arg(long)]
    pub snapshot: bool,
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
#[cfg(test)]
pub(crate) fn close_dead_runs(
    repo: &Repo,
    idx: &mut OpIndex,
    key_store: &KeyStore,
    current_signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    close_dead_runs_with(repo, idx, current_signer, || {
        existing_device_signer(repo, key_store)
    })
}

/// Like [`close_dead_runs`], verifying the key store lazily through
/// `key_store` only after finding at least one unlocked open dead agent run
/// that requires device-key recovery.
pub(crate) fn close_dead_runs_verified(
    repo: &Repo,
    idx: &mut OpIndex,
    key_store: &(impl KeyStoreProvider + ?Sized),
    current_signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    close_dead_runs_with(repo, idx, current_signer, || {
        let verified = key_store.verify_for_repo(repo.root())?;
        existing_device_signer_verified(repo, &verified)
    })
}

fn close_dead_runs_with(
    repo: &Repo,
    idx: &mut OpIndex,
    current_signer: &(impl SignerProvider + ?Sized),
    load_existing_device: impl FnOnce() -> Result<Option<Signer>, CliError>,
) -> Result<(), CliError> {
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
            Err(source) => return Err(CliError::io(path.as_path(), source)),
        };
        match file.try_lock() {
            Ok(()) => open.push(OpenRun {
                start: op.op_id.clone(),
                _active: file,
            }),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(source)) => return Err(CliError::io(path.as_path(), source)),
        }
    }
    if open.is_empty() {
        return Ok(());
    }

    let current_signer = current_signer.resolve()?;
    let existing_device;
    let device = match current_signer {
        Signer::Device(_) => current_signer,
        Signer::Agent { delegation, .. } => {
            let delegator = delegation
                .decode_record()
                .map_err(KernelError::from)?
                .delegator;
            let Some(signer) = load_existing_device()? else {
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
        let mut scan = wc::scan::scan_revision(repo, idx, &[])?;
        for warning in &scan.report.warnings {
            crate::helpers::write_warning(&warning.to_string());
        }
        let did_change = scan.changed.is_some();
        let (view, created) = match scan.changed.take() {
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
        if did_change || scan.save_state() {
            scan.persist_state(repo)?;
        }
    }
    Ok(())
}

/// Explicitly closes one dead agent run (by Run_ID prefix) or all dead runs
/// (`--all`) with a Device-signed `RUN_CLOSED` operation.
///
/// By default, records a zero-revision `RUN_CLOSED` operation so uncommitted
/// working-copy edits remain outside the dead run. Passing `--snapshot` opts
/// into snapshotting the current working copy into `RUN_CLOSED`.
pub(super) fn agent_close(args: &AgentCloseArgs, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if ctx.in_agent_run() {
        return Err(CliError::BadAgentArgs(
            "ord agent close must be run outside an agent run",
        ));
    }

    struct DeadRunTarget {
        run_id: String,
        start: ObjectId,
        _active: Option<File>,
    }

    struct ClosedRunRecord {
        run_id: String,
        op_id: ObjectId,
        revision: Option<ObjectId>,
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let mut stderr = ctx.stderr_writer();
    let device = device_signer(&repo, &key_store, &mut stderr)?;

    let mut targets: Vec<DeadRunTarget> = Vec::new();
    if args.all {
        for op in idx.ops() {
            if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
                continue;
            }
            let Some(run) = op.run.as_deref().and_then(|r| <[u8; 16]>::try_from(r).ok()) else {
                continue;
            };
            let run_id = hex::encode(run);
            let path = repo.dir().join("runs").join(&run_id).join("active");
            let active = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(file) => match file.try_lock() {
                    Ok(()) => Some(file),
                    Err(TryLockError::WouldBlock) => continue,
                    Err(TryLockError::Error(source)) => {
                        return Err(CliError::io(path.as_path(), source))
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(source) => return Err(CliError::io(path.as_path(), source)),
            };
            targets.push(DeadRunTarget {
                run_id,
                start: op.op_id.clone(),
                _active: active,
            });
        }
    } else if let Some(prefix) = args.run.as_deref() {
        let start = resolve_run(&idx, prefix)?;
        let start_op_id = start.op_id.clone();
        let run = start
            .run
            .as_deref()
            .and_then(|r| <[u8; 16]>::try_from(r).ok())
            .ok_or_else(|| corrupt(start.position))?;
        if !idx.run_is_open(&start_op_id) {
            return Err(CliError::BadAgentArgs("agent run is already closed"));
        }
        let run_id = hex::encode(run);
        let path = repo.dir().join("runs").join(&run_id).join("active");
        let active = match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file) => match file.try_lock() {
                Ok(()) => Some(file),
                Err(TryLockError::WouldBlock) => {
                    return Err(CliError::BadAgentArgs(
                        "agent run is still active; stop the agent before closing it",
                    ));
                }
                Err(TryLockError::Error(source)) => {
                    return Err(CliError::io(path.as_path(), source))
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(source) => return Err(CliError::io(path.as_path(), source)),
        };
        targets.push(DeadRunTarget {
            run_id,
            start: start_op_id,
            _active: active,
        });
    } else {
        return Err(CliError::BadAgentArgs(
            "provide a run prefix or pass --all to close dead runs",
        ));
    }

    let mut bridge = crate::commands::BridgeContext::default();
    let mut closed: Vec<ClosedRunRecord> = Vec::with_capacity(targets.len());
    for target in targets {
        if args.snapshot {
            let mut scan = wc::scan::scan_revision_with_store_and_context(
                &repo,
                &idx,
                &[],
                repo.store(),
                Some(&mut bridge),
            )?;
            for warning in &scan.report.warnings {
                ctx.write_warning(&warning.to_string());
            }
            let (view, created) = match scan.changed.take() {
                Some((view, rev)) => (view, vec![rev]),
                None => (current_view(&repo, &idx)?, Vec::new()),
            };
            let op_id = record(
                &repo,
                &mut idx,
                &device,
                op_type::RUN_CLOSED,
                &view,
                &created,
                Some(&target.start),
            )?;
            if scan.state_delta().is_some() {
                scan.persist_state(&repo)?;
            } else if scan.save_state() {
                scan.state.save(&repo)?;
            }
            bridge.set_wc_state(scan.state);
            closed.push(ClosedRunRecord {
                run_id: target.run_id,
                op_id,
                revision: created.into_iter().next(),
            });
        } else {
            let view = current_view(&repo, &idx)?;
            let op_id = record(
                &repo,
                &mut idx,
                &device,
                op_type::RUN_CLOSED,
                &view,
                &[],
                Some(&target.start),
            )?;
            closed.push(ClosedRunRecord {
                run_id: target.run_id,
                op_id,
                revision: None,
            });
        }
    }

    if let Some(last) = closed.last() {
        crate::commands::finish_with_context(&repo, &mut idx, &device, Some(&mut bridge)).map_err(
            |source| CliError::RecordedThenFailed {
                op: crate::commands::save::id_prefix(&last.op_id),
                source: Box::new(source),
            },
        )?;
    }

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent close", |w| {
            w.object(|obj| {
                obj.field_array("closed", |arr| {
                    for entry in &closed {
                        let op_id = entry.op_id.render();
                        let rev = entry.revision.as_ref().map(|id| id.render());
                        arr.object(|item| {
                            item.field_str("run_id", &entry.run_id);
                            item.field_str("op_id", &op_id);
                            item.field_bool("snapshot", entry.revision.is_some());
                            item.field_opt_str("revision", rev.as_deref());
                        });
                    }
                });
            });
        });
    }

    let mut out = String::new();
    if closed.is_empty() {
        let _ = writeln!(out, "no dead agent runs");
    } else {
        for entry in &closed {
            let run_prefix =
                crate::commands::log::prefix(&entry.run_id, crate::commands::log::RUN_PREFIX);
            let op_prefix = crate::commands::save::id_prefix(&entry.op_id);
            if entry.revision.is_some() {
                let _ = writeln!(out, "closed agent run {run_prefix} ({op_prefix}, snapshot)");
            } else {
                let _ = writeln!(out, "closed agent run {run_prefix} ({op_prefix})");
            }
        }
    }
    crate::commands::log::print(&out, ctx)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_after_child_exit(
    repo: &Repo,
    run: &[u8; 16],
    run_metadata: &mut RunMetadata,
    agent: &Signer,
    expiry: u64,
    now: u64,
    child_exit_code: i32,
    on_scope_violation: ScopeViolationAction,
) -> Result<(), CliError> {
    finalize_after_child_exit_with_context(
        repo,
        run,
        run_metadata,
        agent,
        expiry,
        now,
        child_exit_code,
        on_scope_violation,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_after_child_exit_with_context(
    repo: &Repo,
    run: &[u8; 16],
    run_metadata: &mut RunMetadata,
    agent: &Signer,
    expiry: u64,
    now: u64,
    child_exit_code: i32,
    on_scope_violation: ScopeViolationAction,
    ctx: Option<&RunContext>,
) -> Result<(), CliError> {
    run_metadata.exit_code = Some(child_exit_code);
    write_run_metadata(repo, run, run_metadata)?;
    let mut idx = crate::commands::open_index_write(repo)?;
    if now < expiry {
        end_run_with_context(
            repo,
            &mut idx,
            agent,
            child_exit_code != 0,
            on_scope_violation,
            ctx,
        )
    } else {
        Err(CliError::AgentWindow)
    }
}

pub(super) fn resolve_child_exit_after_end(
    end_result: Result<(), CliError>,
    child_exit_code: i32,
    exit_status: i32,
    allow_expired_exit: bool,
    timeout_error: Option<CliError>,
) -> Result<i32, CliError> {
    match end_result {
        Ok(()) => match timeout_error {
            Some(err) => Err(err),
            None => Ok(exit_status),
        },
        Err(CliError::AgentWindow) => {
            delegation_expired(Some(child_exit_code));
            if allow_expired_exit {
                Ok(exit_status)
            } else {
                Err(CliError::AgentWindow)
            }
        }
        Err(error) => Err(error),
    }
}

fn import_git_before_end_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    bridge: &mut BridgeContext,
) -> Result<(), CliError> {
    if commands::has_colocated_git(repo) {
        crate::git::sync::import_before_snapshot_with_context(repo, idx, agent, bridge)?;
    }
    Ok(())
}

/// Reverts only the out-of-scope paths in `new_view` back to the pre-run tree
/// on disk using `apply_restore_paths` and `wc::checkout::checkout_with_state`.
/// Returns `Ok(true)` when every rejected path was cleanly reverted on disk.
fn revert_rejected_scope_paths(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    new_view: &View,
    scan_state: WcState,
    bridge: &mut BridgeContext,
) -> Result<bool, CliError> {
    let Signer::Agent { delegation, .. } = agent else {
        return Ok(false);
    };
    let Some(before_view_id) = idx.current_view() else {
        return Ok(false);
    };
    let before_view =
        View::decode(&repo.store().get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc = repo.workspace_working_copy(&before_view)?;
    let after_wc = repo.workspace_working_copy(new_view)?;
    let before_change = Change::decode(&repo.store().get(before_wc)?).map_err(KernelError::from)?;
    let after_change = Change::decode(&repo.store().get(after_wc)?).map_err(KernelError::from)?;

    let mut changed_paths = BTreeSet::new();
    let mut tree_cache = TreeCache::new(repo.store());
    tree_cache.load_local_stats(repo);
    tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    let all_changed: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let rejected_raw = uncovered_paths(
        &delegation_record,
        &repo.config().repository,
        ActionType::Land,
        &all_changed,
    );
    if rejected_raw.is_empty() {
        return Ok(false);
    }

    let reverted_tree = apply_restore_paths(
        &mut tree_cache,
        &after_change.tree,
        &before_change.tree,
        &rejected_raw,
    )?;
    let (report, wc_state, cached_trees) = wc::checkout::checkout_with_state(
        repo,
        idx,
        agent,
        &after_change.tree,
        &reverted_tree,
        Some(scan_state),
        bridge.take_cached_trees(),
    )?;
    bridge.set_wc_state(wc_state);
    bridge.set_cached_trees(cached_trees);
    tree_cache.persist_local_stats(repo);
    Ok(report.pending.is_empty() && report.unmaterialized.is_empty() && report.left.is_empty())
}

/// Step 6's end Snapshot and run end Operation, both as the Agent_Key.
/// [`record`] refuses any agent-signed Operation whose time is outside the
/// Delegation; then nothing more is recorded, WC_State is left unsaved if the
/// Snapshot was refused, and the next writing command closes the run as dead.
///
/// When the working-copy diff violates the delegation's path scope, the
/// rejected snapshot is not recorded, rejected paths are automatically reverted
/// on disk to the pre-run tree unless `on_scope_violation` is
/// [`ScopeViolationAction::Keep`], `RUN_END` is still recorded at the last
/// valid view so the run is not left dead, and [`CliError::AgentScopeViolation`]
/// is returned.
/// Outcome of prompting the operator on an out-of-scope edit at run close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopePromptDecision {
    ApproveWithDeviceKey,
    Revert,
    Keep,
}

fn format_scope_violation_diffstat(
    repo: &Repo,
    idx: &OpIndex,
    agent: &Signer,
    new_view: &View,
    ctx: &RunContext,
) -> Result<String, CliError> {
    let Signer::Agent { delegation, .. } = agent else {
        return Ok(String::new());
    };
    let Some(before_view_id) = idx.current_view() else {
        return Ok(String::new());
    };
    let before_view =
        View::decode(&repo.store().get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc = repo.workspace_working_copy(&before_view)?;
    let after_wc = repo.workspace_working_copy(new_view)?;
    let before_change = Change::decode(&repo.store().get(before_wc)?).map_err(KernelError::from)?;
    let after_change = Change::decode(&repo.store().get(after_wc)?).map_err(KernelError::from)?;

    let mut changed_paths = BTreeSet::new();
    let mut tree_cache = TreeCache::new(repo.store());
    tree_cache.diff_paths_into(&before_change.tree, &after_change.tree, &mut changed_paths)?;
    let all_changed: Vec<Vec<u8>> = changed_paths.into_iter().collect();
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let rejected = uncovered_paths(
        &delegation_record,
        &repo.config().repository,
        ActionType::Land,
        &all_changed,
    );
    let mut diffs = Vec::new();
    for path in &rejected {
        let before = tree_cache.flat_entry_at(&before_change.tree, path)?;
        let after = tree_cache.flat_entry_at(&after_change.tree, path)?;
        if before == after {
            continue;
        }
        diffs.push(diff_path_entries(
            repo.store(),
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            false,
        )?);
    }
    let mut out = String::new();
    render_stat_entries_styled(&mut out, &diffs, "  ", ctx.presentation().style());
    Ok(out)
}

fn prompt_scope_violation_with_io(
    paths: &[String],
    diffstat: &str,
    interactive: bool,
    input: &mut dyn BufRead,
    output: &mut dyn io::Write,
) -> Result<ScopePromptDecision, CliError> {
    if !interactive {
        return Ok(ScopePromptDecision::Revert);
    }
    let mut prompt = String::from("Agent run modified out-of-scope path(s):\n");
    if diffstat.is_empty() {
        for path in paths {
            let _ = writeln!(prompt, "  {path}");
        }
    } else {
        prompt.push_str(diffstat);
    }
    prompt.push_str("Approve under local device key, revert, or keep on disk? [a/R/k] ");
    output
        .write_all(prompt.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard error>"),
            source,
        })?;

    let mut answer = String::new();
    let bytes_read = input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    if bytes_read == 0 {
        return Ok(ScopePromptDecision::Revert);
    }
    match answer.trim().to_ascii_lowercase().as_str() {
        "a" | "approve" => Ok(ScopePromptDecision::ApproveWithDeviceKey),
        "k" | "keep" => Ok(ScopePromptDecision::Keep),
        _ => Ok(ScopePromptDecision::Revert),
    }
}

#[cfg(test)]
pub(super) fn end_run(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    child_failed: bool,
    on_scope_violation: ScopeViolationAction,
) -> Result<(), CliError> {
    end_run_with_context(repo, idx, agent, child_failed, on_scope_violation, None)
}

pub(super) fn end_run_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
    child_failed: bool,
    on_scope_violation: ScopeViolationAction,
    ctx: Option<&RunContext>,
) -> Result<(), CliError> {
    let mut bridge = BridgeContext::default();
    let reported_scope_paths = take_reported_scope_violation(repo, agent);
    let mut scope_violation = match import_git_before_end_snapshot(repo, idx, agent, &mut bridge) {
        Ok(()) => {
            let scan = wc::scan::scan_revision_with_store_and_context(
                repo,
                idx,
                &[],
                repo.store(),
                Some(&mut bridge),
            )?;
            let scope_check = if let Some((ref new_view, _)) = scan.changed {
                enforce_view_diff_scope(repo, idx, agent, new_view)
            } else {
                Ok(())
            };
            match scope_check {
                Ok(()) => match wc::scan::record_scan_returning_state(repo, idx, agent, scan) {
                    Ok((report, state)) => {
                        bridge.set_wc_state(state);
                        for warning in &report.warnings {
                            crate::helpers::write_warning(&warning.to_string());
                        }
                        None
                    }
                    Err(scope_err @ CliError::AgentScopeViolation { .. }) => Some(scope_err),
                    Err(error) => return Err(error),
                },
                Err(mut scope_err @ CliError::AgentScopeViolation { .. }) => {
                    let decision = match on_scope_violation {
                        ScopeViolationAction::Revert => ScopePromptDecision::Revert,
                        ScopeViolationAction::Keep => ScopePromptDecision::Keep,
                        ScopeViolationAction::Prompt => {
                            let interactive = ctx.is_some_and(|c| {
                                !c.is_json() && c.is_interactive(io::stdin().is_terminal())
                            });
                            if let (true, Some(run_ctx), Some((new_view, _))) =
                                (interactive, ctx, &scan.changed)
                            {
                                let paths = match &scope_err {
                                    CliError::AgentScopeViolation { paths, .. } => paths.as_slice(),
                                    _ => &[],
                                };
                                let diffstat = format_scope_violation_diffstat(
                                    repo, idx, agent, new_view, run_ctx,
                                )
                                .unwrap_or_default();
                                let stdin = io::stdin();
                                let mut input = stdin.lock();
                                let mut output = run_ctx.stderr_writer();
                                prompt_scope_violation_with_io(
                                    paths,
                                    &diffstat,
                                    true,
                                    &mut input,
                                    &mut output,
                                )?
                            } else {
                                ScopePromptDecision::Revert
                            }
                        }
                    };
                    match decision {
                        ScopePromptDecision::ApproveWithDeviceKey => {
                            let run_ctx = ctx.ok_or(CliError::BadAgentArgs(
                                "missing run context for device approval",
                            ))?;
                            let key_store = run_ctx.key_store()?;
                            let verified_key_store =
                                ensure_key_store_outside_repo(repo.root(), &key_store)?;
                            let mut stderr = run_ctx.stderr_writer();
                            let device =
                                device_signer_verified(repo, &verified_key_store, &mut stderr)?;
                            let (report, state) =
                                wc::scan::record_scan_returning_state(repo, idx, &device, scan)?;
                            bridge.set_wc_state(state);
                            for warning in &report.warnings {
                                crate::helpers::write_warning(&warning.to_string());
                            }
                            None
                        }
                        ScopePromptDecision::Revert => {
                            if let Some((ref new_view, _)) = scan.changed {
                                match revert_rejected_scope_paths(
                                    repo,
                                    idx,
                                    agent,
                                    new_view,
                                    scan.state,
                                    &mut bridge,
                                ) {
                                    Ok(true) => {
                                        if let CliError::AgentScopeViolation {
                                            ref mut disposition,
                                            ..
                                        } = scope_err
                                        {
                                            *disposition = ScopeViolationDisposition::Reverted;
                                        }
                                    }
                                    Ok(false) => {
                                        crate::helpers::write_warning(
                                            "could not automatically revert all out-of-scope paths; run 'ord restore' to clean remaining files",
                                        );
                                    }
                                    Err(err) => {
                                        crate::helpers::write_warning(&format!(
                                            "could not automatically revert out-of-scope paths: {err}"
                                        ));
                                    }
                                }
                            }
                            Some(scope_err)
                        }
                        ScopePromptDecision::Keep => Some(scope_err),
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Err(scope_err @ CliError::AgentScopeViolation { .. }) => Some(scope_err),
        Err(error) => return Err(error),
    };

    if child_failed
        && let (
            Some(reported),
            Some(CliError::AgentScopeViolation {
                paths, disposition, ..
            }),
        ) = (&reported_scope_paths, &scope_violation)
    {
        let current_rejected: BTreeSet<String> = paths.iter().cloned().collect();
        if *reported == current_rejected {
            if *disposition == ScopeViolationDisposition::Reverted {
                let line = format!(
                    "ord: automatically reverted out-of-scope path(s): {}",
                    paths.join(", ")
                );
                if let Some(run_ctx) = ctx {
                    let _ = writeln!(run_ctx.stderr_writer(), "{line}");
                } else {
                    pqvcs_cli_core::stderr::write_line(&line);
                }
            }
            scope_violation = None;
        }
    }

    let view = current_view(repo, idx)?;
    match record(repo, idx, agent, op_type::RUN_END, &view, &[], None) {
        Ok(op) => {
            if let Some(scope_err) = scope_violation {
                if let Err(source) =
                    commands::finish_with_context(repo, idx, agent, Some(&mut bridge))
                {
                    crate::helpers::write_warning(&format!(
                        "recorded run end {}; post-command sync failed: {source}",
                        commands::save::id_prefix(&op)
                    ));
                }
                Err(scope_err)
            } else {
                commands::finish_with_context(repo, idx, agent, Some(&mut bridge)).map_err(
                    |source| CliError::RecordedThenFailed {
                        op: commands::save::id_prefix(&op),
                        source: Box::new(source),
                    },
                )
            }
        }
        Err(CliError::AgentWindow) => {
            if let Some(scope_err) = scope_violation {
                delegation_expired(None);
                Err(scope_err)
            } else {
                Err(CliError::AgentWindow)
            }
        }
        Err(error) => {
            if let Some(scope_err) = scope_violation {
                crate::helpers::write_warning(&format!(
                    "could not record run end after scope violation: {error}"
                ));
                Err(scope_err)
            } else {
                Err(error)
            }
        }
    }
}

/// Records the run end Operation for a run whose command could not be
/// started. No Snapshot is taken: nothing ran, so no working-copy change
/// belongs to the run, and a later writing command never closes it as dead.
pub(super) fn end_unlaunched_run(
    repo: &Repo,
    idx: &mut OpIndex,
    agent: &Signer,
) -> Result<(), CliError> {
    let view = current_view(repo, idx)?;
    record(repo, idx, agent, op_type::RUN_END, &view, &[], None)?;
    Ok(())
}

/// Says why step 6 recorded nothing.
pub(super) fn delegation_expired(child_exit: Option<i32>) {
    match child_exit {
        Some(code) => eprintln!(
            "ord: the agent run's delegation expired (child exited {code}); recording no end operation"
        ),
        None => eprintln!("ord: the agent run's delegation expired; recording no end operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::{close_dead_runs_with, current_view, op_type, record, wc, Signer};
    use crate::ops::test_support::{fixture, init};
    use pqvcs_cli_core::wc::state::{self, WcState};
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};
    use std::fs;

    #[test]
    fn close_dead_runs_with_appends_journal_delta_instead_of_rewriting_base() {
        let mut f = fixture();
        for i in 0..60usize {
            let p = f.repo.root().join(format!("f{i:03}.txt"));
            fs::write(p, format!("body-{i:03}\n")).unwrap();
        }
        init(&mut f);
        wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();
        WcState::load(&f.repo).unwrap().save(&f.repo).unwrap();

        let base_path = state::path(&f.repo);
        let jpath = state::journal_path(&f.repo);
        let base_bytes = fs::read(&base_path).unwrap();
        assert!(!jpath.exists());

        // Start a dead agent run (unlocked `active` file).
        let run = [0x42u8; 16];
        let agent_key = KeyPair::generate(Profile::Default).unwrap();
        let now = SystemClock.now();
        let del_rec = DelegationRecord {
            delegator: f.device.key().key_id(),
            agent_public_key: agent_key.public().clone(),
            workload: b"local:agent".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: now.saturating_sub(1_000),
            expiry: now.saturating_add(3_600_000),
        };
        let delegation = SignedRecord::sign(&del_rec, f.device.key(), Profile::Default).unwrap();
        let delegation_id = delegation.entry_id(f.repo.config().hash);
        let agent = Signer::Agent {
            key: agent_key,
            delegation,
            delegation_id,
            run,
        };
        let view = current_view(&f.repo, &f.idx).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &view,
            &[],
            None,
        )
        .unwrap();
        let active_dir = f.repo.dir().join("runs").join(hex::encode(run));
        fs::create_dir_all(&active_dir).unwrap();
        fs::write(active_dir.join("active"), b"").unwrap();

        // Edit one file while the dead run is open.
        fs::write(f.repo.root().join("f000.txt"), b"edited-in-dead-run\n").unwrap();

        close_dead_runs_with(&f.repo, &mut f.idx, &f.device, || Ok(None)).unwrap();

        assert_eq!(
            fs::read(&base_path).unwrap(),
            base_bytes,
            "close_dead_runs_with must append journal delta instead of rewriting base"
        );
        assert!(
            jpath.exists(),
            "close_dead_runs_with must create .ord/wc-state.journal"
        );
        let loaded = WcState::load(&f.repo).unwrap();
        assert_eq!(
            loaded.records.get(b"f000.txt".as_slice()).unwrap().size,
            b"edited-in-dead-run\n".len() as u64
        );
    }
}

#[cfg(test)]
mod prompt_tests;
