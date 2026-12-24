//! Unified `ord workspace forget`: refuses when unsaved/orphan working-copy
//! state exists unless a human passes `--force` (which records a `RESCUE`
//! snapshot and recovery journal first), removes the workspace from
//! `View.workspaces` (`pqvcs/view/v3`) and `workspace:<name>` branch, and
//! removes `<ws>/.ord/workspace-link` + `<shared>/.ord/workspaces/<id>`.

use std::fs::{self, OpenOptions, TryLockError};
use std::path::PathBuf;

use pqvcs_cli_core::keys::current_signer;
use pqvcs_cli_core::workspace::durability::write_atomic_b1_b3;
use pqvcs_cli_core::workspace::{
    discover_workspaces, workspace_branch_name, workspace_lock_path, workspace_state_dir,
    DiscoveredWorkspace, RecoveryJournal, WorkspaceState, RECOVERY_DIR, WORKSPACE_LINK_FILE,
};
use pqvcs_kernel::clock::{Clock as _, SystemClock};
use pqvcs_kernel::encoding::Canonical as _;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore as _;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::doctor::{diagnose_single_workspace, DoctorFinding};
use super::render::{render_forget_json, render_forget_text};
use super::{load_view, WorkspaceForgetArgs};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::{AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::wc::scan;

pub(super) fn forget(args: &WorkspaceForgetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == "primary" || args.name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "the primary workspace cannot be forgotten".to_owned(),
        ));
    }

    if args.force
        && [AGENT_RUN_VAR, AGENT_KEY_VAR]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
    {
        return Err(CliError::WorkspaceForgetRefused(
            "ord workspace forget --force is human-only and refused inside an agent run; exit the agent run and run 'ord workspace forget --force' as a human".to_owned(),
        ));
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    if repo.workspace_name() == args.name {
        return Err(CliError::Workspace(
            "cannot forget the currently open workspace; run 'ord workspace forget' from the primary workspace or another workspace".to_owned(),
        ));
    }
    if let Some(current_ws) = repo.workspace() {
        if current_ws.name == args.name || current_ws.id.to_hex() == args.name {
            return Err(CliError::Workspace(
                "cannot forget the currently open workspace; run 'ord workspace forget' from the primary workspace or another workspace".to_owned(),
            ));
        }
    }

    let mut found_state: Option<WorkspaceState> = None;
    for entry in discover_workspaces(repo.dir())? {
        if let DiscoveredWorkspace::Valid(ws) = entry {
            if ws.name == args.name || ws.id.to_hex() == args.name {
                found_state = Some(ws);
                break;
            }
        }
    }

    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    let Some(state) = found_state else {
        // Fallback for PR #1312 workspaces tracked only in View.workspaces without state files.
        let view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "workspace forget requires the init operation first",
            ))?;
        let view = load_view(&repo, &view_id)?;
        if view.workspace(args.name.as_bytes()).is_none() {
            return Err(CliError::Workspace(format!(
                "no linked workspace '{}' found",
                escape(args.name.as_bytes())
            )));
        }
        remove_workspace_from_view(&repo, &mut idx, &signer, &args.name)?;
        return emit_forget_output(args, &args.name, &args.name, None);
    };

    // Probe target workspace lock non-blockingly so we never forget an actively
    // writing workspace and never violate the single-workspace-lock rule.
    let target_lock_path = workspace_lock_path(repo.dir(), state.id);
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&target_lock_path)
    {
        if let Err(TryLockError::WouldBlock) = file.try_lock() {
            return Err(CliError::WorkspaceForgetRefused(format!(
                "refused to forget workspace '{}': workspace lock is held by another active process; kept workspace untouched; recovery: wait for the active command to finish and re-run 'ord workspace forget {}'",
                escape(state.name.as_bytes()),
                escape(state.name.as_bytes())
            )));
        }
    }

    let findings = diagnose_single_workspace(&repo, &idx, &state)?;
    let blocking: Vec<&DoctorFinding> = findings
        .iter()
        .filter(|f| {
            matches!(
                f.kind.as_str(),
                "unsaved_files" | "dead_agent_run" | "interrupted_checkout"
            )
        })
        .collect();

    if !blocking.is_empty() && !args.force {
        let first = blocking.first();
        let summary = first.map_or("orphan work detected", |f| f.summary.as_str());
        let recovery = first.map_or("ord workspace doctor", |f| f.recovery_command.as_str());
        return Err(CliError::WorkspaceForgetRefused(format!(
            "refused to forget workspace '{}': {summary}; kept all workspace files, state, and revisions intact; recovery: {recovery} (or pass '--force' as a human to record a RESCUE snapshot and forget)",
            escape(state.name.as_bytes())
        )));
    }

    let mut rescue_op_id: Option<String> = None;
    let journal_path = repo.dir().join(RECOVERY_DIR).join(state.id.to_hex());

    if args.force {
        let recovery_dir = repo.dir().join(RECOVERY_DIR);
        fs::create_dir_all(&recovery_dir).map_err(|source| CliError::Io {
            path: recovery_dir.clone(),
            source,
        })?;
        let mut journal = RecoveryJournal {
            workspace_id: state.id,
            action: "forget-force".to_owned(),
            rescue_recorded: false,
            rescue_op_id: None,
            branch_removed: false,
            created_ms: SystemClock.now(),
        };
        write_atomic_b1_b3(&journal_path, journal.render()?.as_bytes())?;

        let has_unsaved = blocking.iter().any(|f| f.kind == "unsaved_files");
        if has_unsaved {
            let ws_root = PathBuf::from(&state.root);
            drop(idx);
            drop(repo);

            if let Ok(ws_repo) = Repo::open(&ws_root, LockMode::Write) {
                let mut ws_idx = super::super::open_index_write(&ws_repo)?;
                let scan_res = scan::scan_revision(&ws_repo, &ws_idx, &[])?;
                if let Some((_rescue_view, rescue_rev)) = scan_res.changed {
                    let cur_view_id = ws_idx
                        .current_view()
                        .cloned()
                        .ok_or(KernelError::InvalidParams("missing current view"))?;
                    let cur_view = View::decode(&ws_repo.store().get(&cur_view_id)?)
                        .map_err(KernelError::from)?;
                    let op = record(
                        &ws_repo,
                        &mut ws_idx,
                        &signer,
                        op_type::RESCUE,
                        &cur_view,
                        std::slice::from_ref(&rescue_rev),
                        None,
                    )?;
                    rescue_op_id = Some(op.render());
                    journal.rescue_recorded = true;
                    journal.rescue_op_id = rescue_op_id.clone();
                    write_atomic_b1_b3(&journal_path, journal.render()?.as_bytes())?;
                }
            }

            let repo2 = ctx.open_repo(LockMode::Write)?;
            let mut idx2 = super::super::open_index_write(&repo2)?;
            remove_workspace_from_view(&repo2, &mut idx2, &signer, &state.name)?;
            journal.branch_removed = true;
            write_atomic_b1_b3(&journal_path, journal.render()?.as_bytes())?;
            cleanup_workspace_files(&repo2, &state, args.delete_root)?;
            let _ = fs::remove_file(&journal_path);
            return emit_forget_output(
                args,
                &state.name,
                &state.id.to_hex(),
                rescue_op_id.as_deref(),
            );
        }

        remove_workspace_from_view(&repo, &mut idx, &signer, &state.name)?;
        journal.branch_removed = true;
        write_atomic_b1_b3(&journal_path, journal.render()?.as_bytes())?;
        cleanup_workspace_files(&repo, &state, args.delete_root)?;
        let _ = fs::remove_file(&journal_path);
    } else {
        remove_workspace_from_view(&repo, &mut idx, &signer, &state.name)?;
        cleanup_workspace_files(&repo, &state, args.delete_root)?;
    }

    emit_forget_output(
        args,
        &state.name,
        &state.id.to_hex(),
        rescue_op_id.as_deref(),
    )
}

fn emit_forget_output(
    args: &WorkspaceForgetArgs,
    name: &str,
    id: &str,
    rescue_op_id: Option<&str>,
) -> Result<(), CliError> {
    if args.json {
        crate::commands::log::print(&render_forget_json(
            name,
            id,
            args.force,
            rescue_op_id,
            args.delete_root,
        ))
    } else {
        crate::commands::log::print(&render_forget_text(
            name,
            id,
            args.force,
            rescue_op_id,
            args.delete_root,
        ))
    }
}

fn remove_workspace_from_view(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    ws_name: &str,
) -> Result<(), CliError> {
    let Some(view_id) = idx.current_view().cloned() else {
        return Ok(());
    };
    let view = load_view(repo, &view_id)?;
    let branch_name = workspace_branch_name(ws_name);
    let has_branch = view.branch(branch_name.as_bytes()).is_some();
    let has_ws = view.workspace(ws_name.as_bytes()).is_some();
    if !has_branch && !has_ws {
        return Ok(());
    }
    let mut branches = view.branches().to_vec();
    branches.retain(|(name, _)| name.as_slice() != branch_name.as_bytes());
    let mut workspaces = view.workspaces().to_vec();
    workspaces.retain(|(name, _)| name.as_slice() != ws_name.as_bytes());
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        branches,
        view.tags().to_vec(),
        workspaces,
    )?;
    let _ = record(repo, idx, signer, op_type::WORKSPACE, &next_view, &[], None)?;
    Ok(())
}

fn cleanup_workspace_files(
    repo: &Repo,
    state: &WorkspaceState,
    delete_root: bool,
) -> Result<(), CliError> {
    let ws_root = PathBuf::from(&state.root);
    let link_path = ws_root.join(".ord").join(WORKSPACE_LINK_FILE);
    if link_path.exists() {
        let _ = fs::remove_file(&link_path);
        if let Some(parent) = link_path.parent() {
            let _ = flush_dir(parent);
        }
    }
    let state_dir = workspace_state_dir(repo.dir(), state.id);
    if state_dir.exists() {
        let _ = fs::remove_dir_all(&state_dir);
    }
    if delete_root && ws_root.exists() {
        let _ = fs::remove_dir_all(&ws_root);
    }
    Ok(())
}
