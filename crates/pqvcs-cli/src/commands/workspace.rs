//! Native multi-workspace management, linked Git worktree colocation, and
//! read-only orphan-work diagnostics (`ord workspace`).
//!
//! Subcommands:
//! - `ord workspace add <PATH> [--name NAME]` or `ord workspace add <NAME> <PATH>`
//! - `ord workspace list`
//! - `ord workspace show [NAME]`
//! - `ord workspace relink <NAME> <PATH>`
//! - `ord workspace forget <NAME> [--force] [--delete-root]`
//! - `ord workspace update-stale`
//! - `ord workspace doctor`

mod add;
mod doctor;
mod doctor_helpers;
mod forget;
mod render;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_cli_core::keys::current_signer;
use pqvcs_cli_core::workspace::durability::{cleanup_stale_temps, write_atomic_b1_b3};
use pqvcs_cli_core::workspace::{
    discover_workspaces, workspace_branch_name, workspace_state_dir, workspace_state_path,
    DiscoveredWorkspace, WorkspaceLink, WorkspaceRole, WorkspaceState, WORKSPACE_LINK_FILE,
    WORKSPACE_STATE_FILE,
};
use pqvcs_kernel::clock::{Clock as _, SystemClock};
use pqvcs_kernel::encoding::Canonical as _;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore as _;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::scan::SnapshotReport;

use doctor::run_doctor;
use render::{
    render_doctor_json, render_doctor_text, render_list_json, render_list_text, render_relink_json,
    render_relink_text, render_show_json, render_show_text, WorkspaceView,
};

/// Subcommands of `ord workspace`.
#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceCommand {
    /// Add a new linked local workspace (and linked Git worktree when colocated).
    Add(WorkspaceAddArgs),
    /// List the primary workspace and all linked workspaces.
    List(WorkspaceListArgs),
    /// Show details for the current or a named workspace.
    Show(WorkspaceShowArgs),
    /// Relink a moved workspace to a new root directory, preserving its ID.
    Relink(WorkspaceRelinkArgs),
    /// Forget a linked workspace (refuses when orphan work exists unless `--force`).
    Forget(WorkspaceForgetArgs),
    /// Update a stale workspace working copy to match its current revision in the View.
    UpdateStale(WorkspaceUpdateStaleArgs),
    /// Run strictly read-only diagnostics for orphan work and workspace health.
    Doctor(WorkspaceDoctorArgs),
}

/// Arguments of `ord workspace add`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceAddArgs {
    /// Target directory path (or workspace name when passing `<NAME> <PATH>`).
    #[arg(value_name = "PATH")]
    pub(crate) first: String,
    /// Optional target directory path when passing `<NAME> <PATH>`.
    #[arg(value_name = "TARGET")]
    pub(crate) second: Option<PathBuf>,
    /// Name for the workspace (defaults to the directory basename).
    #[arg(long, value_name = "NAME")]
    pub(crate) name: Option<String>,
    /// Revision or revset to base the new workspace on (defaults to `@-`, or the initial root).
    #[arg(
        short = 'r',
        long = "revision",
        visible_alias = "rev",
        value_name = "REV"
    )]
    pub(crate) revision: Option<String>,
    /// Owner label for this workspace (defaults to current OS user).
    #[arg(long = "owner", value_name = "OWNER")]
    pub(crate) owner: Option<String>,
    /// Integration target branch name (defaults to `"main"`).
    #[arg(long = "target", value_name = "BRANCH")]
    pub(crate) target: Option<String>,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace list`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceListArgs {
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace show`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceShowArgs {
    /// Optional workspace name or ID (defaults to the current workspace).
    #[arg(value_name = "NAME")]
    pub(crate) name: Option<String>,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace relink`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceRelinkArgs {
    /// Workspace name or 32-hex ID to relink.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// New directory path for the moved workspace root.
    #[arg(value_name = "PATH")]
    pub(crate) path: PathBuf,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace forget`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceForgetArgs {
    /// Name or 32-hex ID of the linked workspace to forget.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Human-only override: record a `RESCUE` snapshot before forgetting orphan work.
    #[arg(long)]
    pub(crate) force: bool,
    /// Also delete the linked workspace root directory on disk after forgetting.
    #[arg(long = "delete-root")]
    pub(crate) delete_root: bool,
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace update-stale`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceUpdateStaleArgs {
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of text.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Arguments of `ord workspace doctor`.
#[derive(Debug, Args)]
pub(crate) struct WorkspaceDoctorArgs {
    /// Write the stable JSON envelope (`ordinality.cli.v1` / `pqvcs/orphan-report/v1`).
    #[arg(long)]
    pub(crate) json: bool,
}

/// Dispatches an `ord workspace` subcommand.
pub(crate) fn workspace(command: &WorkspaceCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        WorkspaceCommand::Add(args) => add::add(args, ctx),
        WorkspaceCommand::List(args) => list(args, ctx),
        WorkspaceCommand::Show(args) => show(args, ctx),
        WorkspaceCommand::Relink(args) => relink(args, ctx),
        WorkspaceCommand::Forget(args) => forget::forget(args, ctx),
        WorkspaceCommand::UpdateStale(args) => update_stale(args, ctx),
        WorkspaceCommand::Doctor(args) => doctor_cmd(args, ctx),
    }
}

fn list(args: &WorkspaceListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(id) => Some(load_view(&repo, id)?),
        None => None,
    };

    let rows = collect_workspace_views(&repo, view.as_ref())?;
    let out = if args.json {
        render_list_json(&rows)
    } else {
        render_list_text(&rows)
    };
    super::log::print(&out)
}

fn show(args: &WorkspaceShowArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let view = match idx.current_view() {
        Some(id) => Some(load_view(&repo, id)?),
        None => None,
    };

    let rows = collect_workspace_views(&repo, view.as_ref())?;
    let selected = match args.name.as_deref() {
        None => rows.into_iter().find(|r| r.current).ok_or_else(|| {
            CliError::Workspace("current workspace metadata not found".to_owned())
        })?,
        Some("primary" | "default") => rows
            .into_iter()
            .find(|r| r.role == "primary")
            .ok_or_else(|| CliError::Workspace("primary workspace not found".to_owned()))?,
        Some(query) => rows
            .into_iter()
            .find(|r| r.name == query || r.id == query)
            .ok_or_else(|| {
                CliError::Workspace(format!(
                    "no workspace matching '{}' found",
                    escape(query.as_bytes())
                ))
            })?,
    };

    let out = if args.json {
        render_show_json(&selected)
    } else {
        render_show_text(&selected)
    };
    super::log::print(&out)
}

fn relink(args: &WorkspaceRelinkArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == "primary" || args.name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot relink the primary workspace".to_owned(),
        ));
    }

    let raw_target = if args.path.is_absolute() {
        args.path.clone()
    } else {
        ctx.external_dir().join(&args.path)
    };
    if !raw_target.is_dir() {
        return Err(CliError::Workspace(format!(
            "relink target {} does not exist or is not a directory",
            escape(raw_target.as_os_str().as_encoded_bytes())
        )));
    }
    let target_root = fs::canonicalize(&raw_target).map_err(|source| CliError::Io {
        path: raw_target.clone(),
        source,
    })?;

    let repo = ctx.open_repo(LockMode::Write)?;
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
            "cannot relink a linked workspace onto the primary repository root".to_owned(),
        ));
    }

    let mut found: Option<WorkspaceState> = None;
    for entry in discover_workspaces(repo.dir())? {
        if let DiscoveredWorkspace::Valid(ws) = entry {
            if ws.name == args.name || ws.id.to_hex() == args.name {
                found = Some(ws);
            } else if std::path::Path::new(&ws.root) == target_root {
                return Err(CliError::Workspace(format!(
                    "another workspace '{}' is already registered at {}",
                    escape(ws.name.as_bytes()),
                    escape(target_root.as_os_str().as_encoded_bytes())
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
    state.root = target_root.to_string_lossy().into_owned();

    let state_path = workspace_state_path(repo.dir(), state.id);
    write_atomic_b1_b3(&state_path, state.render()?.as_bytes())?;
    cleanup_stale_temps(
        &workspace_state_dir(repo.dir(), state.id),
        WORKSPACE_STATE_FILE,
    );

    let ws_ord_dir = target_root.join(".ord");
    fs::create_dir_all(&ws_ord_dir).map_err(|source| CliError::Io {
        path: ws_ord_dir.clone(),
        source,
    })?;
    let link = WorkspaceLink {
        id: state.id,
        shared_dir: shared_ord_dir,
    };
    write_atomic_b1_b3(
        &ws_ord_dir.join(WORKSPACE_LINK_FILE),
        link.render()?.as_bytes(),
    )?;
    cleanup_stale_temps(&ws_ord_dir, WORKSPACE_LINK_FILE);

    if target_root.join(".git").is_file() {
        let _ = std::process::Command::new("git")
            .arg("-C")
            .arg(&primary_root)
            .args(["worktree", "repair"])
            .arg(&target_root)
            .output();
    }

    let idx = super::open_index_read_only(&repo)?;
    let rev = idx.current_view().and_then(|vid| {
        load_view(&repo, vid).ok().and_then(|v| {
            v.workspace(state.name.as_bytes())
                .cloned()
                .or_else(|| {
                    let b = workspace_branch_name(&state.name);
                    v.branch(b.as_bytes()).cloned()
                })
                .map(|r| r.render())
        })
    });

    let view_row = WorkspaceView {
        id: state.id.to_hex(),
        name: state.name,
        role: state.role.as_str().to_owned(),
        root: state.root,
        owner: Some(state.owner),
        integration_target: Some(state.integration_target),
        created_ms: Some(state.created_ms),
        revision: rev,
        current: repo.workspace().is_some_and(|w| w.id == state.id),
        git_worktree: target_root.join(".git").is_file(),
        damaged: None,
    };
    let out = if args.json {
        render_relink_json(&view_row)
    } else {
        render_relink_text(&view_row)
    };
    super::log::print(&out)
}

fn update_stale(args: &WorkspaceUpdateStaleArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace update-stale requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let target_rev = repo.workspace_working_copy(&view)?.clone();
    let recorded_rev = repo.read_wc_rev()?;
    let updated = recorded_rev.as_ref() != Some(&target_rev);

    if updated {
        let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
        let from_tree = match &recorded_rev {
            Some(old_rev) => load_change(&repo, old_rev)
                .map(|c| c.tree)
                .unwrap_or_else(|_| empty_tree.clone()),
            None => empty_tree,
        };
        let to_tree = load_change(&repo, &target_rev)?.tree;
        checkout::begin(&repo, &from_tree, &to_tree)?;
        checkout::checkout(&repo, &mut idx, &signer, &from_tree, &to_tree)?;
        repo.write_wc_rev(&target_rev)?;
    }

    let target_change = load_change(&repo, &target_rev)?;
    let output = if args.json {
        json::success(
            "workspace update-stale",
            Json::Object(vec![
                ("workspace", Json::text(repo.workspace_name().to_owned())),
                ("updated", Json::Bool(updated)),
                ("change_id", Json::text(target_change.id.render())),
                ("revision", Json::text(target_rev.render())),
            ]),
        )
    } else if updated {
        format!(
            "updated workspace {} to {} {}\n",
            repo.workspace_name(),
            prefix(&target_change.id.render(), CHANGE_PREFIX),
            hex_prefix(target_rev.digest(), HEX_PREFIX),
        )
    } else {
        format!(
            "workspace {} is already up to date\n",
            repo.workspace_name()
        )
    };
    super::log::print(&output)
}

fn doctor_cmd(args: &WorkspaceDoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let report = run_doctor(&repo, &idx)?;
    let out = if args.json {
        render_doctor_json(&report)
    } else {
        render_doctor_text(&report)
    };
    super::log::print(&out)
}

fn collect_workspace_views(
    repo: &Repo,
    view: Option<&View>,
) -> Result<Vec<WorkspaceView>, CliError> {
    let mut rows = Vec::new();
    let active_name = repo.workspace_name();
    let primary_root = repo.primary_root();
    rows.push(WorkspaceView {
        id: "primary".to_owned(),
        name: Repo::DEFAULT_WORKSPACE_NAME.to_owned(),
        role: WorkspaceRole::Primary.as_str().to_owned(),
        root: primary_root.to_string_lossy().into_owned(),
        owner: None,
        integration_target: None,
        created_ms: None,
        revision: view.map(|v| v.working_copy.render()),
        current: active_name == Repo::DEFAULT_WORKSPACE_NAME,
        git_worktree: false,
        damaged: None,
    });

    let mut seen_names = BTreeSet::new();
    seen_names.insert(Repo::DEFAULT_WORKSPACE_NAME.to_owned());

    let mut linked = discover_workspaces(repo.dir())?;
    linked.sort_by(|a, b| {
        let key = |d: &DiscoveredWorkspace| match d {
            DiscoveredWorkspace::Valid(s) => (s.name.clone(), s.id.to_hex()),
            DiscoveredWorkspace::Damaged { dir_name, .. } => (dir_name.clone(), dir_name.clone()),
        };
        key(a).cmp(&key(b))
    });

    for entry in linked {
        match entry {
            DiscoveredWorkspace::Valid(state) => {
                let rev = view.and_then(|v| {
                    v.workspace(state.name.as_bytes())
                        .cloned()
                        .or_else(|| {
                            let b = workspace_branch_name(&state.name);
                            v.branch(b.as_bytes()).cloned()
                        })
                        .map(|r| r.render())
                });
                let git_worktree = PathBuf::from(&state.root).join(".git").is_file();
                seen_names.insert(state.name.clone());
                rows.push(WorkspaceView {
                    id: state.id.to_hex(),
                    current: active_name == state.name,
                    name: state.name,
                    role: state.role.as_str().to_owned(),
                    root: state.root,
                    owner: Some(state.owner),
                    integration_target: Some(state.integration_target),
                    created_ms: Some(state.created_ms),
                    revision: rev,
                    git_worktree,
                    damaged: None,
                });
            }
            DiscoveredWorkspace::Damaged {
                dir_name,
                state_path,
                error,
            } => {
                rows.push(WorkspaceView {
                    id: dir_name.clone(),
                    name: dir_name,
                    role: WorkspaceRole::Linked.as_str().to_owned(),
                    root: state_path.to_string_lossy().into_owned(),
                    owner: None,
                    integration_target: None,
                    created_ms: None,
                    revision: None,
                    current: false,
                    git_worktree: false,
                    damaged: Some(error),
                });
            }
        }
    }

    if let Some(view) = view {
        for (name_bytes, rev) in view.workspaces() {
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            if seen_names.insert(name.clone()) {
                rows.push(WorkspaceView {
                    id: name.clone(),
                    current: active_name == name,
                    name,
                    role: WorkspaceRole::Linked.as_str().to_owned(),
                    root: String::new(),
                    owner: None,
                    integration_target: None,
                    created_ms: None,
                    revision: Some(rev.render()),
                    git_worktree: false,
                    damaged: None,
                });
            }
        }
    }

    Ok(rows)
}

pub(super) fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

pub(super) fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

pub(super) fn print_snapshot_warnings(report: &SnapshotReport) {
    for warning in &report.warnings {
        eprintln!("ord: warning: {warning}");
    }
}
