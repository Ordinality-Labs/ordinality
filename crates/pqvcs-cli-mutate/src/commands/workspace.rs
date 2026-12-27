//! `ord workspace {add, list, forget, update-stale}`: native multi-workspace
//! management and linked Git worktree colocation.

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, Subcommand};
use pqvcs_cli_engine::commands::workspace_lifecycle::{
    forget_secondary_workspace, provision_secondary_workspace, ForgottenWorkspace,
    ProvisionedWorkspace,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::worktree::{
    prepare_linked_worktree, remove_linked_worktree, LinkedWorktreeOutcome,
};
use crate::json::{self, Json};
use crate::repo::{LockMode, Repo};
use crate::term::{format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX};
use crate::wc::checkout;

/// Subcommands of `ord workspace`.
#[derive(Debug, Subcommand)]
pub enum WorkspaceCommand {
    /// Add a new secondary workspace (and linked Git worktree when colocated).
    Add(WorkspaceAddArgs),
    /// List workspaces tracked in the repository View.
    List(WorkspaceListArgs),
    /// Stop tracking a secondary workspace in the repository View.
    Forget(WorkspaceForgetArgs),
    /// Update a stale workspace working copy to match its current revision in the View.
    UpdateStale(WorkspaceUpdateStaleArgs),
}

/// Arguments of `ord workspace add`.
#[derive(Debug, Args)]
pub struct WorkspaceAddArgs {
    /// Directory path for the new workspace (or an existing linked Git worktree).
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Name for the workspace (defaults to the directory basename).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Revision to base the new workspace on (defaults to `@-`, or the initial root).
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
}

/// Arguments of `ord workspace list`.
#[derive(Debug, Args)]
pub struct WorkspaceListArgs {}

/// Arguments of `ord workspace forget`.
#[derive(Debug, Args)]
pub struct WorkspaceForgetArgs {
    /// Name of the secondary workspace to forget.
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Also delete the registered workspace directory and linked Git worktree on disk.
    #[arg(long)]
    pub delete: bool,
    /// Delete even if the secondary workspace has unsnapshotted working-copy edits.
    #[arg(long, requires = "delete")]
    pub force: bool,
}

/// Arguments of `ord workspace update-stale`.
#[derive(Debug, Args)]
pub struct WorkspaceUpdateStaleArgs {}

/// Dispatches an `ord workspace` subcommand.
pub fn workspace(command: &WorkspaceCommand, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match command {
        WorkspaceCommand::Add(args) => add(args, ctx),
        WorkspaceCommand::List(args) => list(args, ctx),
        WorkspaceCommand::Forget(args) => forget(args, ctx),
        WorkspaceCommand::UpdateStale(args) => update_stale(args, ctx),
    }
}

fn add(args: &WorkspaceAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    let ws_root = if args.path.is_absolute() {
        args.path.clone()
    } else {
        ctx.external_dir().join(&args.path)
    };
    let name = match &args.name {
        Some(n) => n.clone(),
        None => ws_root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                CliError::Workspace(
                    "could not infer a UTF-8 workspace name from the target path; pass --name"
                        .to_owned(),
                )
            })?
            .to_owned(),
    };
    Repo::validate_workspace_name(&name)?;

    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let provisioned: ProvisionedWorkspace = provision_secondary_workspace(
        &repo,
        &mut idx,
        &signer,
        &name,
        &ws_root,
        args.revision.as_deref(),
        |repo, idx, path, base_rev| {
            let LinkedWorktreeOutcome {
                attached_or_created,
                created_new,
            } = prepare_linked_worktree(repo, idx, path, base_rev)?;
            Ok((attached_or_created, created_new))
        },
        remove_linked_worktree,
    )?;

    let change_id = provisioned.change_id.render();
    let rev_hex = hex::encode(provisioned.revision.digest());
    let output = if ctx.is_json() {
        json::success(
            "workspace add",
            Json::Object(vec![
                ("name", Json::text(provisioned.name)),
                ("path", Json::text(provisioned.path.display().to_string())),
                ("change_id", Json::text(change_id)),
                (
                    "revision",
                    Json::text(format_object_id(&provisioned.revision)),
                ),
                ("git_worktree", Json::Bool(provisioned.git_worktree)),
                (
                    "operation",
                    Json::text(format_object_id(&provisioned.op_id)),
                ),
            ]),
        )
    } else {
        let style = ctx.presentation().style();
        format!(
            "{} workspace {} at {} ({} {})\n",
            style.ok("added"),
            style.branch_badge(&escape(provisioned.name.as_bytes())),
            style.path(&escape(provisioned.path.as_os_str().as_encoded_bytes())),
            style.format_unique_prefix(
                prefix(&change_id, CHANGE_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::change_id_unique,
            ),
            style.format_unique_prefix(
                prefix(&rev_hex, HEX_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::revision_id_unique,
            ),
        )
    };
    let write_res = if ctx.is_json() {
        ctx.write_stdout(&output)
    } else {
        ctx.print_human(&output)
    };
    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(provisioned.op_id.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn list(_args: &WorkspaceListArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = super::open_index_read_only(&repo)?;
    let Some(view_id) = idx.current_view() else {
        if ctx.is_json() {
            return ctx.write_stdout(&json::success(
                "workspace list",
                Json::Object(vec![("workspaces", Json::Array(Vec::new()))]),
            ));
        }
        return Ok(());
    };
    let view = load_view(&repo, view_id)?;
    let active_name = repo.workspace_name();

    let mut entries: Vec<(String, ObjectId, bool)> =
        Vec::with_capacity(1usize.saturating_add(view.workspaces().len()));
    entries.push((
        Repo::DEFAULT_WORKSPACE_NAME.to_owned(),
        view.working_copy.clone(),
        active_name == Repo::DEFAULT_WORKSPACE_NAME,
    ));
    for (name_bytes, rev) in view.workspaces() {
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let current = active_name.as_bytes() == name_bytes.as_slice();
        entries.push((name, rev.clone(), current));
    }

    if ctx.is_json() {
        let mut items = Vec::with_capacity(entries.len());
        for (name, rev, current) in &entries {
            let change = load_change(&repo, rev)?;
            items.push(Json::Object(vec![
                ("name", Json::text(name.clone())),
                ("current", Json::Bool(*current)),
                ("change_id", Json::text(change.id.render())),
                ("revision", Json::text(format_object_id(rev))),
                ("description", Json::text(escape(&change.description))),
            ]));
        }
        return ctx.write_stdout(&json::success(
            "workspace list",
            Json::Object(vec![("workspaces", Json::Array(items))]),
        ));
    }

    let mut rows = Vec::with_capacity(entries.len());
    for (name, rev, current) in &entries {
        let change = load_change(&repo, rev)?;
        let change_id = change.id.render();
        let rev_hex = hex::encode(rev.digest());
        rows.push((name, *current, change_id, rev_hex, change));
    }
    let change_unique = shortest_unique_prefixes(
        rows.iter().map(|(_, _, cid, _, _)| cid.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let rev_unique = shortest_unique_prefixes(
        rows.iter().map(|(_, _, _, rhex, _)| rhex.as_str()),
        MIN_UNIQUE_PREFIX,
    );
    let presentation = ctx.presentation();
    let style = presentation.style();
    let now_ms = SystemClock.now();

    let mut out = String::new();
    for (name, current, change_id, rev_hex, change) in &rows {
        let marker = if *current {
            style.working_copy("*")
        } else {
            " ".to_owned()
        };
        let change_u = change_unique
            .get(change_id)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let rev_u = rev_unique
            .get(rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let change_styled = style.format_unique_prefix(
            prefix(change_id, CHANGE_PREFIX),
            change_u,
            Style::change_id_unique,
        );
        let rev_styled = style.format_unique_prefix(
            prefix(rev_hex, HEX_PREFIX),
            rev_u,
            Style::revision_id_unique,
        );
        let time_styled =
            style.timestamp(&format_timestamp(change.time, presentation.time, now_ms));
        let desc = if change.description.is_empty() {
            style.dim("(no description)")
        } else {
            escape(&change.description)
        };
        let _ = writeln!(
            out,
            "{marker} {}: {change_styled} {rev_styled}  {time_styled}  {desc}",
            style.branch_badge(&escape(name.as_bytes())),
        );
    }
    ctx.print_paged(&out)
}

fn forget(args: &WorkspaceForgetArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot forget the default workspace".to_owned(),
        ));
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let forgotten: ForgottenWorkspace = forget_secondary_workspace(
        &repo,
        &mut idx,
        &signer,
        &args.name,
        args.delete,
        args.force,
        remove_linked_worktree,
    )?;

    let output = if ctx.is_json() {
        let mut fields = vec![
            ("name", Json::text(forgotten.name)),
            ("operation", Json::text(format_object_id(&forgotten.op_id))),
            ("deleted", Json::Bool(forgotten.deleted)),
        ];
        if let Some(path) = &forgotten.deleted_path {
            fields.push(("path", Json::text(path.display().to_string())));
        }
        json::success("workspace forget", Json::Object(fields))
    } else if let Some(path) = &forgotten.deleted_path {
        let style = ctx.presentation().style();
        format!(
            "{} workspace {} ({})\n",
            style.ok("forgot and deleted"),
            style.branch_badge(&escape(forgotten.name.as_bytes())),
            style.path(&escape(path.as_os_str().as_encoded_bytes())),
        )
    } else {
        let style = ctx.presentation().style();
        format!(
            "{} workspace {}\n",
            style.ok("forgot"),
            style.branch_badge(&escape(forgotten.name.as_bytes())),
        )
    };
    let write_res = if ctx.is_json() {
        ctx.write_stdout(&output)
    } else {
        ctx.print_human(&output)
    };
    write_res
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(forgotten.op_id.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
}

fn update_stale(_args: &WorkspaceUpdateStaleArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let mut notice = ctx.stderr_writer();
    let signer = pqvcs_cli_core::keys::current_signer_with_notice(
        &repo,
        &key_store,
        SystemClock.now(),
        &mut notice,
    )?;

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
    let output = if ctx.is_json() {
        json::success(
            "workspace update-stale",
            Json::Object(vec![
                ("workspace", Json::text(repo.workspace_name().to_owned())),
                ("updated", Json::Bool(updated)),
                ("change_id", Json::text(target_change.id.render())),
                ("revision", Json::text(format_object_id(&target_rev))),
            ]),
        )
    } else if updated {
        let style = ctx.presentation().style();
        let change_id = target_change.id.render();
        let rev_hex = hex::encode(target_rev.digest());
        format!(
            "{} workspace {} to {} {}\n",
            style.ok("updated"),
            style.branch_badge(&escape(repo.workspace_name().as_bytes())),
            style.format_unique_prefix(
                prefix(&change_id, CHANGE_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::change_id_unique,
            ),
            style.format_unique_prefix(
                prefix(&rev_hex, HEX_PREFIX),
                MIN_UNIQUE_PREFIX,
                Style::revision_id_unique,
            ),
        )
    } else {
        let style = ctx.presentation().style();
        format!(
            "workspace {} is {}\n",
            style.branch_badge(&escape(repo.workspace_name().as_bytes())),
            style.dim("already up to date"),
        )
    };
    if ctx.is_json() {
        ctx.write_stdout(&output)
    } else {
        ctx.print_human(&output)
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}
