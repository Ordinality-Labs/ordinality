//! Native local-only workspace management (`ord workspace`).
//!
//! Subcommands:
//! - `ord workspace add <name> <path>` — create a linked workspace sharing
//!   `.ord/objects` and `.ord/oplog` with its own lock, `wc-state`, and
//!   `workspace:<name>` branch.
//! - `ord workspace list` — list the primary and all linked workspaces.
//! - `ord workspace show [name]` — show details for the current or named workspace.
//! - `ord workspace relink <name> <path>` — update a moved workspace's root path
//!   while preserving its 16-byte durable ID.
//! - `ord workspace forget <name>` — forget a linked workspace, refusing when
//!   orphan work exists unless a human passes `--force` (which records a
//!   `RESCUE` snapshot and recovery journal first).
//! - `ord workspace doctor` — strictly read-only orphan-work and workspace
//!   health diagnosis (`pqvcs/orphan-report/v1`).

mod doctor;
mod doctor_helpers;
mod render;

use std::fs::{self, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use pqvcs_kernel::clock::{Clock as _, SystemClock};
use pqvcs_kernel::encoding::Canonical as _;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore as _;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::keys::{device_signer, AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::scan;
use pqvcs_cli_core::workspace::durability::{cleanup_stale_temps, write_atomic_b1_b3};
use pqvcs_cli_core::workspace::{
    default_owner, discover_workspaces, validate_workspace_name, workspace_branch_name,
    workspace_lock_path, workspace_state_dir, workspace_state_path, DiscoveredWorkspace,
    RecoveryJournal, WorkspaceId, WorkspaceLink, WorkspaceRole, WorkspaceState, RECOVERY_DIR,
    WORKSPACES_DIR, WORKSPACE_LINK_FILE, WORKSPACE_STATE_FILE,
};

use doctor::{diagnose_single_workspace, run_doctor};
use render::{
    render_add_json, render_add_text, render_doctor_json, render_doctor_text, render_forget_json,
    render_forget_text, render_list_json, render_list_text, render_relink_json, render_relink_text,
    render_show_json, render_show_text, WorkspaceView,
};

/// Subcommands of `ord workspace`.
#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceCommand {
    /// Create a new linked local workspace sharing this repository's history.
    Add(WorkspaceAddArgs),
    /// List the primary workspace and all linked workspaces.
    List(WorkspaceListArgs),
    /// Show details for the current or a named workspace.
    Show(WorkspaceShowArgs),
    /// Relink a moved workspace to a new root directory, preserving its ID.
    Relink(WorkspaceRelinkArgs),
    /// Forget a linked workspace (refuses when orphan work exists unless `--force`).
    Forget(WorkspaceForgetArgs),
    /// Run strictly read-only diagnostics for orphan work and workspace health.
    Doctor(WorkspaceDoctorArgs),
}

/// Arguments of `ord workspace add`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceAddArgs {
    /// Unique workspace name (cannot be `"primary"` or start with `"workspace:"`).
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Directory path for the new linked workspace root.
    #[arg(value_name = "PATH")]
    pub(crate) path: PathBuf,
    /// Revision or revset to base the new workspace on (defaults to current `@`).
    #[arg(short = 'r', long = "rev", value_name = "REV")]
    pub(crate) rev: Option<String>,
    /// Owner label for this workspace (defaults to current OS user).
    #[arg(long = "owner", value_name = "OWNER")]
    pub(crate) owner: Option<String>,
    /// Integration target branch name (defaults to `"main"`).
    #[arg(long = "target", value_name = "BRANCH")]
    pub(crate) target: Option<String>,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace list`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceListArgs {
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace show`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceShowArgs {
    /// Optional workspace name or ID (defaults to the current workspace).
    #[arg(value_name = "NAME")]
    pub(crate) name: Option<String>,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace relink`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceRelinkArgs {
    /// Workspace name or 32-hex ID to relink.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// New root directory path for the workspace.
    #[arg(value_name = "PATH")]
    pub(crate) path: PathBuf,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace forget`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceForgetArgs {
    /// Linked workspace name or 32-hex ID to forget.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Human-only override: record a RESCUE snapshot first and force removal.
    #[arg(long)]
    pub(crate) force: bool,
    /// Also delete the linked workspace's root directory from disk.
    #[arg(long = "delete-root")]
    pub(crate) delete_root: bool,
    /// Write the stable JSON envelope instead of human-readable text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace doctor`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceDoctorArgs {
    /// Write the `pqvcs/orphan-report/v1` JSON envelope instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Dispatches `ord workspace <subcommand>`.
pub(crate) fn workspace(command: &WorkspaceCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        WorkspaceCommand::Add(args) => add(args, ctx),
        WorkspaceCommand::List(args) => list(args, ctx),
        WorkspaceCommand::Show(args) => show(args, ctx),
        WorkspaceCommand::Relink(args) => relink(args, ctx),
        WorkspaceCommand::Forget(args) => forget(args, ctx),
        WorkspaceCommand::Doctor(args) => doctor_cmd(args, ctx),
    }
}

fn add(args: &WorkspaceAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_workspace_name(&args.name)?;

    let target_raw = if args.path.is_absolute() {
        args.path.clone()
    } else {
        ctx.work_dir().join(&args.path)
    };

    if target_raw.join(".ord").exists() {
        return Err(CliError::Workspace(format!(
            "cannot create linked workspace at {}: directory already contains .ord",
            escape(target_raw.as_os_str().as_encoded_bytes())
        )));
    }
    if target_raw.exists() && !target_raw.is_dir() {
        return Err(CliError::Workspace(format!(
            "cannot create linked workspace at {}: path exists and is not a directory",
            escape(target_raw.as_os_str().as_encoded_bytes())
        )));
    }
    if target_raw.exists() {
        let mut entries = fs::read_dir(&target_raw).map_err(|source| CliError::Io {
            path: target_raw.clone(),
            source,
        })?;
        if entries.next().is_some() {
            return Err(CliError::Workspace(format!(
                "cannot create linked workspace at {}: directory is not empty",
                escape(target_raw.as_os_str().as_encoded_bytes())
            )));
        }
    } else {
        fs::create_dir_all(&target_raw).map_err(|source| CliError::Io {
            path: target_raw.clone(),
            source,
        })?;
    }

    let target_root = fs::canonicalize(&target_raw).map_err(|source| CliError::Io {
        path: target_raw.clone(),
        source,
    })?;

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let shared_ord_dir = fs::canonicalize(repo.dir()).map_err(|source| CliError::Io {
        path: repo.dir().to_path_buf(),
        source,
    })?;
    let primary_root = fs::canonicalize(repo.primary_root()).map_err(|source| CliError::Io {
        path: repo.primary_root().to_path_buf(),
        source,
    })?;

    if target_root == primary_root {
        return Err(CliError::Workspace(
            "cannot create a linked workspace at the primary repository root".to_owned(),
        ));
    }

    // Check name and root uniqueness across existing workspaces.
    for entry in discover_workspaces(repo.dir())? {
        if let DiscoveredWorkspace::Valid(existing) = entry {
            if existing.name == args.name {
                return Err(CliError::Workspace(format!(
                    "a workspace named '{}' already exists (id {})",
                    escape(args.name.as_bytes()),
                    existing.id.to_hex()
                )));
            }
            if Path::new(&existing.root) == target_root {
                return Err(CliError::Workspace(format!(
                    "workspace '{}' is already registered at {}",
                    escape(existing.name.as_bytes()),
                    escape(target_root.as_os_str().as_encoded_bytes())
                )));
            }
        }
    }

    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let mut stderr = io::stderr();
    let signer = device_signer(&repo, &key_store, &mut stderr)?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "repository has no init operation",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;

    let base_rev = if let Some(expr) = args.rev.as_deref() {
        revset::resolve(&repo, &idx, expr)?
    } else {
        repo.workspace_revision(&view)?.clone()
    };
    let base_change = Change::decode(&repo.store().get(&base_rev)?).map_err(KernelError::from)?;
    let target_tree = base_change.tree.clone();

    let id = WorkspaceId::random()?;
    let now = SystemClock.now();
    let owner = args.owner.clone().unwrap_or_else(default_owner);
    let integration_target = args.target.clone().unwrap_or_else(|| "main".to_owned());

    let branch_name = workspace_branch_name(&args.name);
    let ws_state = WorkspaceState {
        id,
        name: args.name.clone(),
        role: WorkspaceRole::Linked,
        owner: owner.clone(),
        root: target_root.to_string_lossy().into_owned(),
        branch: Some(branch_name.clone()),
        integration_target: integration_target.clone(),
        created_ms: now,
    };

    // Create `<shared>/.ord/workspaces/<id-hex>/state` atomically (B1–B3).
    let state_dir = workspace_state_dir(repo.dir(), ws_state.id);
    fs::create_dir_all(&state_dir).map_err(|source| CliError::Io {
        path: state_dir.clone(),
        source,
    })?;
    let state_json = ws_state.render()?;
    write_atomic_b1_b3(
        &workspace_state_path(repo.dir(), ws_state.id),
        state_json.as_bytes(),
    )?;
    let ws_lock = workspace_lock_path(repo.dir(), ws_state.id);
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&ws_lock)
        .map_err(|source| CliError::Io {
            path: ws_lock,
            source,
        })?;
    flush_dir(&state_dir)?;
    cleanup_stale_temps(&state_dir, WORKSPACE_STATE_FILE);

    // Create initial working-copy Change for the new workspace and record it
    // under `workspace:<name>` in the current View.
    let new_wc_change = Change {
        id: ChangeId::random()?,
        parents: vec![base_rev],
        tree: target_tree.clone(),
        description: Vec::new(),
        time: now,
        predecessors: Vec::new(),
    };
    let encoded_change = new_wc_change.encode()?;
    let encoded_empty_tree = Tree::new(Vec::new())?.encode()?;
    let (new_wc_rev, empty_tree_id) = repo.with_store_batch(|batch| {
        let rev = batch.put(&encoded_change)?;
        let empty = batch.put(&encoded_empty_tree)?;
        Ok((rev, empty))
    })?;

    let mut branches = view.branches().to_vec();
    branches.retain(|(b, _)| b.as_slice() != branch_name.as_bytes());
    branches.push((branch_name.into_bytes(), new_wc_rev.clone()));
    let next_view = View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec())?;

    record(
        &repo,
        &mut idx,
        &signer,
        op_type::SNAPSHOT,
        &next_view,
        std::slice::from_ref(&new_wc_rev),
        None,
    )?;

    // Create `<target_root>/.ord/workspace-link` atomically (B1–B3).
    let local_ord = target_root.join(".ord");
    fs::create_dir_all(&local_ord).map_err(|source| CliError::Io {
        path: local_ord.clone(),
        source,
    })?;
    let link = WorkspaceLink {
        id,
        shared_dir: shared_ord_dir,
    };
    let link_json = link.render()?;
    write_atomic_b1_b3(&local_ord.join(WORKSPACE_LINK_FILE), link_json.as_bytes())?;
    flush_dir(&target_root)?;

    // Drop the primary/caller repo lock BEFORE opening the linked workspace,
    // strictly honoring the lock hierarchy (workspace lock -> .ord/lock).
    drop(idx);
    drop(repo);

    // Open the new linked workspace and materialize its working tree.
    let linked_repo = Repo::open(&target_root, LockMode::Write)?;
    let mut linked_idx = super::open_index_write(&linked_repo)?;
    let _report = checkout::checkout(
        &linked_repo,
        &mut linked_idx,
        &signer,
        &empty_tree_id,
        &target_tree,
    )?;

    let summary = WorkspaceView {
        id: id.to_hex(),
        name: ws_state.name,
        role: "linked".to_owned(),
        root: ws_state.root,
        owner: Some(owner),
        integration_target: Some(integration_target),
        created_ms: Some(now),
        revision: Some(new_wc_rev.render()),
        current: false,
        damaged: None,
    };

    if args.json {
        crate::commands::log::print(&render_add_json(&summary))
    } else {
        crate::commands::log::print(&render_add_text(&summary))
    }
}

fn list(args: &WorkspaceListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let workspaces = collect_workspace_views(&repo, &idx)?;
    if args.json {
        crate::commands::log::print(&render_list_json(&workspaces))
    } else {
        crate::commands::log::print(&render_list_text(&workspaces))
    }
}

fn show(args: &WorkspaceShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let workspaces = collect_workspace_views(&repo, &idx)?;

    let target = if let Some(query) = args.name.as_deref() {
        workspaces
            .into_iter()
            .find(|ws| ws.name == query || ws.id == query)
            .ok_or_else(|| {
                CliError::Workspace(format!(
                    "no workspace named '{}' found",
                    escape(query.as_bytes())
                ))
            })?
    } else {
        workspaces
            .into_iter()
            .find(|ws| ws.current)
            .ok_or_else(|| CliError::Workspace("current workspace not found".to_owned()))?
    };

    if args.json {
        crate::commands::log::print(&render_show_json(&target))
    } else {
        crate::commands::log::print(&render_show_text(&target))
    }
}

fn relink(args: &WorkspaceRelinkArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == "primary" {
        return Err(CliError::Workspace(
            "the primary workspace cannot be relinked".to_owned(),
        ));
    }

    let new_raw = if args.path.is_absolute() {
        args.path.clone()
    } else {
        ctx.work_dir().join(&args.path)
    };
    if !new_raw.is_dir() {
        return Err(CliError::Workspace(format!(
            "relink target {} does not exist or is not a directory",
            escape(new_raw.as_os_str().as_encoded_bytes())
        )));
    }
    let new_root = fs::canonicalize(&new_raw).map_err(|source| CliError::Io {
        path: new_raw.clone(),
        source,
    })?;

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    let shared_ord_dir = fs::canonicalize(repo.dir()).map_err(|source| CliError::Io {
        path: repo.dir().to_path_buf(),
        source,
    })?;
    let primary_root = fs::canonicalize(repo.primary_root()).map_err(|source| CliError::Io {
        path: repo.primary_root().to_path_buf(),
        source,
    })?;
    if new_root == primary_root {
        return Err(CliError::Workspace(
            "cannot relink a workspace to the primary repository root".to_owned(),
        ));
    }
    // Refuse relinking into a directory that has a primary `.ord/config`.
    if new_root.join(".ord").join("config").exists() {
        return Err(CliError::Workspace(format!(
            "cannot relink workspace to {}: directory already contains a primary .ord/config",
            escape(new_root.as_os_str().as_encoded_bytes())
        )));
    }

    let mut found: Option<WorkspaceState> = None;
    for entry in discover_workspaces(repo.dir())? {
        if let DiscoveredWorkspace::Valid(ws) = entry {
            if ws.name == args.name || ws.id.to_hex() == args.name {
                found = Some(ws);
            } else if Path::new(&ws.root) == new_root {
                return Err(CliError::Workspace(format!(
                    "another workspace '{}' is already registered at {}",
                    escape(ws.name.as_bytes()),
                    escape(new_root.as_os_str().as_encoded_bytes())
                )));
            }
        }
    }
    let mut state = found.ok_or_else(|| {
        CliError::Workspace(format!(
            "no linked workspace '{}' found",
            escape(args.name.as_bytes())
        ))
    })?;

    state.root = new_root.to_string_lossy().into_owned();
    let state_json = state.render()?;
    write_atomic_b1_b3(
        &workspace_state_path(repo.dir(), state.id),
        state_json.as_bytes(),
    )?;

    let local_ord = new_root.join(".ord");
    fs::create_dir_all(&local_ord).map_err(|source| CliError::Io {
        path: local_ord.clone(),
        source,
    })?;
    let link = WorkspaceLink {
        id: state.id,
        shared_dir: shared_ord_dir,
    };
    let link_json = link.render()?;
    write_atomic_b1_b3(&local_ord.join(WORKSPACE_LINK_FILE), link_json.as_bytes())?;

    let idx = super::open_index_read_only(&repo)?;
    let rev = idx.current_view().and_then(|vid| {
        let view = View::decode(&repo.store().get(vid).ok()?).ok()?;
        let branch = workspace_branch_name(&state.name);
        view.branch(branch.as_bytes()).map(ObjectId::render)
    });

    let summary = WorkspaceView {
        id: state.id.to_hex(),
        name: state.name,
        role: "linked".to_owned(),
        root: state.root,
        owner: Some(state.owner),
        integration_target: Some(state.integration_target),
        created_ms: Some(state.created_ms),
        revision: rev,
        current: false,
        damaged: None,
    };

    if args.json {
        crate::commands::log::print(&render_relink_json(&summary))
    } else {
        crate::commands::log::print(&render_relink_text(&summary))
    }
}

fn forget(args: &WorkspaceForgetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == "primary" {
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

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    if let Some(current_ws) = repo.workspace() {
        if current_ws.name == args.name || current_ws.id.to_hex() == args.name {
            return Err(CliError::Workspace(
                "cannot forget the currently open workspace; run 'ord workspace forget' from the primary workspace or another workspace".to_owned(),
            ));
        }
    }

    let mut found: Option<WorkspaceState> = None;
    for entry in discover_workspaces(repo.dir())? {
        if let DiscoveredWorkspace::Valid(ws) = entry {
            if ws.name == args.name || ws.id.to_hex() == args.name {
                found = Some(ws);
                break;
            }
        }
    }
    let state = found.ok_or_else(|| {
        CliError::Workspace(format!(
            "no linked workspace '{}' found",
            escape(args.name.as_bytes())
        ))
    })?;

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

    let mut idx = super::open_index_write(&repo)?;
    let findings = diagnose_single_workspace(&repo, &idx, &state)?;

    let blocking: Vec<&doctor::DoctorFinding> = findings
        .iter()
        .filter(|f| {
            matches!(
                f.kind.as_str(),
                "unsaved_files"
                    | "unpublished_revisions"
                    | "dead_agent_run"
                    | "interrupted_checkout"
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

    let key_store = KeyStore::device_default()?;
    let mut stderr = io::stderr();
    let signer = device_signer(&repo, &key_store, &mut stderr)?;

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
        let journal_json = journal.render()?;
        write_atomic_b1_b3(&journal_path, journal_json.as_bytes())?;

        // If the workspace root is accessible and has unsaved files, record a
        // RESCUE snapshot before removing anything.
        let has_unsaved = blocking.iter().any(|f| f.kind == "unsaved_files");
        if has_unsaved {
            let ws_root = PathBuf::from(&state.root);
            // Drop caller lock while opening the target workspace for rescue
            // scan so we never hold two workspace locks simultaneously.
            drop(idx);
            drop(repo);

            if let Ok(ws_repo) = Repo::open(&ws_root, LockMode::Write) {
                let mut ws_idx = super::open_index_write(&ws_repo)?;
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
                    let updated = journal.render()?;
                    write_atomic_b1_b3(&journal_path, updated.as_bytes())?;
                }
            }

            // Reopen caller repo to remove the branch and metadata.
            let repo2 = Repo::open(ctx.repo_dir(), LockMode::Write)?;
            let mut idx2 = super::open_index_write(&repo2)?;
            remove_workspace_branch(&repo2, &mut idx2, &signer, &state.name)?;
            journal.branch_removed = true;
            let updated = journal.render()?;
            write_atomic_b1_b3(&journal_path, updated.as_bytes())?;
            cleanup_workspace_files(&repo2, &state, args.delete_root)?;
            let _ = fs::remove_file(&journal_path);
            return emit_forget_output(
                args,
                &state.name,
                &state.id.to_hex(),
                rescue_op_id.as_deref(),
            );
        }

        remove_workspace_branch(&repo, &mut idx, &signer, &state.name)?;
        journal.branch_removed = true;
        let updated = journal.render()?;
        write_atomic_b1_b3(&journal_path, updated.as_bytes())?;
        cleanup_workspace_files(&repo, &state, args.delete_root)?;
        let _ = fs::remove_file(&journal_path);
    } else {
        remove_workspace_branch(&repo, &mut idx, &signer, &state.name)?;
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

fn remove_workspace_branch(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &crate::keys::Signer,
    ws_name: &str,
) -> Result<(), CliError> {
    let Some(view_id) = idx.current_view().cloned() else {
        return Ok(());
    };
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    let branch_name = workspace_branch_name(ws_name);
    let mut branches = view.branches().to_vec();
    let before = branches.len();
    branches.retain(|(b, _)| b.as_slice() != branch_name.as_bytes());
    if branches.len() == before {
        return Ok(());
    }
    let next_view = View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec())?;
    record(repo, idx, signer, op_type::TAG, &next_view, &[], None)?;
    Ok(())
}

fn cleanup_workspace_files(
    repo: &Repo,
    state: &WorkspaceState,
    delete_root: bool,
) -> Result<(), CliError> {
    // Remove `<shared>/.ord/workspaces/<id-hex>/`.
    let state_dir = repo.dir().join(WORKSPACES_DIR).join(state.id.to_hex());
    if state_dir.exists() {
        fs::remove_dir_all(&state_dir).map_err(|source| CliError::Io {
            path: state_dir.clone(),
            source,
        })?;
    }
    // Remove `<linked_root>/.ord/workspace-link` (and `.ord` if now empty).
    let root_path = PathBuf::from(&state.root);
    let local_ord = root_path.join(".ord");
    let link_path = local_ord.join(WORKSPACE_LINK_FILE);
    if link_path.exists() {
        let _ = fs::remove_file(&link_path);
    }
    if local_ord.is_dir() {
        let _ = fs::remove_dir(&local_ord);
    }
    if delete_root && root_path.is_dir() {
        fs::remove_dir_all(&root_path).map_err(|source| CliError::Io {
            path: root_path,
            source,
        })?;
    }
    Ok(())
}

fn doctor_cmd(args: &WorkspaceDoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let report = run_doctor(&repo, &idx)?;
    if args.json {
        crate::commands::log::print(&render_doctor_json(&report))
    } else {
        crate::commands::log::print(&render_doctor_text(&report))
    }
}

fn collect_workspace_views(repo: &Repo, idx: &OpIndex) -> Result<Vec<WorkspaceView>, CliError> {
    let view = match idx.current_view() {
        Some(vid) => Some(View::decode(&repo.store().get(vid)?).map_err(KernelError::from)?),
        None => None,
    };

    let mut out = Vec::new();
    let current_linked_id = repo.workspace().map(|w| w.id);

    out.push(WorkspaceView {
        id: "primary".to_owned(),
        name: "primary".to_owned(),
        role: "primary".to_owned(),
        root: repo.primary_root().to_string_lossy().into_owned(),
        owner: None,
        integration_target: None,
        created_ms: None,
        revision: view.as_ref().map(|v| v.working_copy.render()),
        current: current_linked_id.is_none(),
        damaged: None,
    });

    let mut linked = Vec::new();
    for entry in discover_workspaces(repo.dir())? {
        match entry {
            DiscoveredWorkspace::Valid(ws) => {
                let rev = view.as_ref().and_then(|v| {
                    let branch = workspace_branch_name(&ws.name);
                    v.branch(branch.as_bytes()).map(ObjectId::render)
                });
                linked.push(WorkspaceView {
                    id: ws.id.to_hex(),
                    name: ws.name,
                    role: "linked".to_owned(),
                    root: ws.root,
                    owner: Some(ws.owner),
                    integration_target: Some(ws.integration_target),
                    created_ms: Some(ws.created_ms),
                    revision: rev,
                    current: current_linked_id == Some(ws.id),
                    damaged: None,
                });
            }
            DiscoveredWorkspace::Damaged {
                dir_name,
                state_path: _,
                error,
            } => {
                linked.push(WorkspaceView {
                    id: dir_name.clone(),
                    name: dir_name,
                    role: "linked".to_owned(),
                    root: String::new(),
                    owner: None,
                    integration_target: None,
                    created_ms: None,
                    revision: None,
                    current: false,
                    damaged: Some(error),
                });
            }
        }
    }
    linked.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    out.extend(linked);
    Ok(out)
}
