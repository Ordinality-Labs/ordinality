//! `ord workspace {root, rename, remove, prune}` lifecycle subcommands.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::workspace_registry;
use pqvcs_cli_engine::commands::workspace::{
    preview_remove_workspace, primary_root, remove_workspace, RemoveWorkspaceOptions,
    WorkspaceRemovePreview,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, HEX_PREFIX};
use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::json;
use crate::ops::record;
use crate::repo::{LockMode, Repo};

/// Arguments of `ord workspace root`.
#[derive(Debug)]
pub struct WorkspaceRootArgs {
    /// Workspace name to query (defaults to the current workspace).
    pub name: Option<String>,
}

/// Arguments of `ord workspace rename`.
#[derive(Debug)]
pub struct WorkspaceRenameArgs {
    /// Current name of the secondary workspace to rename.
    pub old_name: String,
    /// New name for the secondary workspace.
    pub new_name: String,
}

/// Arguments of `ord workspace remove`.
#[derive(Debug)]
pub struct WorkspaceRemoveArgs {
    /// Name of the secondary workspace to remove.
    pub name: String,
    /// Remove even if the workspace has unsaved edits or an active bisect/rebase session.
    pub force: bool,
    /// Preview the workspace removal without modifying state or deleting files.
    pub dry_run: bool,
}

/// Arguments of `ord workspace prune`.
#[derive(Debug, Default)]
pub struct WorkspacePruneArgs {
    /// Preview stale workspaces that would be pruned without modifying state.
    pub dry_run: bool,
}

pub(super) fn root(args: &WorkspaceRootArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let (target_name, target_path) = match args.name.as_deref() {
        None => (repo.workspace_name().to_owned(), repo.root().to_path_buf()),
        Some(name) if name == Repo::DEFAULT_WORKSPACE_NAME => {
            let path = primary_root(&repo)?;
            (Repo::DEFAULT_WORKSPACE_NAME.to_owned(), path)
        }
        Some(name) => {
            Repo::validate_workspace_name(name)?;
            let idx = super::open_index_read_only(&repo)?;
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "workspace root requires the init operation first",
            ))?;
            let view = load_view(&repo, view_id)?;
            if view.workspace(name.as_bytes()).is_none() {
                return Err(CliError::entity_not_found(
                    crate::error::EntityKind::Workspace,
                    name.as_bytes(),
                    std::iter::once(Repo::DEFAULT_WORKSPACE_NAME.as_bytes())
                        .chain(view.workspaces().iter().map(|(k, _)| k.as_slice())),
                ));
            }
            let path = if name == repo.workspace_name() {
                repo.root().to_path_buf()
            } else {
                workspace_registry::read_workspace_root(repo.dir(), name)?.ok_or_else(|| {
                    CliError::Workspace(format!(
                        "root path for workspace '{name}' is not recorded in .ord/workspaces"
                    ))
                })?
            };
            (name.to_owned(), path)
        }
    };
    let target_path = workspace_registry::normalize_workspace_root(&target_path)?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "workspace root", |w| {
            w.object(|o| {
                o.field_str("name", &target_name);
                o.field_str("path", &target_path.display().to_string());
            });
        });
    }
    ctx.write_stdout(&format!("{}\n", target_path.display()))
}

pub(super) fn rename(args: &WorkspaceRenameArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.old_name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot rename the default workspace".to_owned(),
        ));
    }
    Repo::validate_workspace_name(&args.old_name)?;
    Repo::validate_workspace_name(&args.new_name)?;
    if args.old_name == args.new_name {
        return Err(CliError::Workspace(format!(
            "workspace is already named '{}'",
            args.new_name
        )));
    }

    let mut repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace rename requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let Some(existing_rev) = view.workspace(args.old_name.as_bytes()).cloned() else {
        return Err(CliError::entity_not_found(
            crate::error::EntityKind::Workspace,
            args.old_name.as_bytes(),
            view.workspaces().iter().map(|(k, _)| k.as_slice()),
        ));
    };
    if view.workspace(args.new_name.as_bytes()).is_some() {
        return Err(CliError::Workspace(format!(
            "workspace '{}' already exists",
            args.new_name
        )));
    }

    let renaming_active = repo.workspace_name() == args.old_name;
    let fallback_root = renaming_active.then(|| repo.root().to_path_buf());
    let recorded_root = workspace_registry::read_workspace_root(repo.dir(), &args.old_name)?
        .or_else(|| fallback_root.clone());

    let next_view = view
        .without_workspace(args.old_name.as_bytes())?
        .with_workspace_revision(args.new_name.as_bytes(), existing_rev)?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        &[],
        None,
    )?;
    let resolved_signer = signer.into_resolved()?;

    let post = (|| -> Result<(), CliError> {
        let updated_root = workspace_registry::rename_workspace_root(
            repo.dir(),
            &args.old_name,
            &args.new_name,
            fallback_root.as_deref(),
        )?;
        if renaming_active {
            repo.rename_active_workspace(&args.new_name)?;
        } else {
            let pointer_ws_dir = updated_root
                .as_deref()
                .or(recorded_root.as_deref())
                .map(|root| root.join(".ord"))
                .filter(|dir| dir.is_dir());
            if let Some(ws_ord_dir) = pointer_ws_dir {
                Repo::write_workspace_pointer(&ws_ord_dir, &args.new_name, repo.dir())?;
            }
        }
        if ctx.is_json() {
            let path_str = updated_root
                .as_deref()
                .or(recorded_root.as_deref())
                .map(|p| p.display().to_string());
            json::print_success_stream(ctx, "workspace rename", |w| {
                w.object(|o| {
                    o.field_str("old_name", &args.old_name);
                    o.field_str("new_name", &args.new_name);
                    o.field_opt_str("path", path_str.as_deref());
                    o.field_str("operation", &format_object_id(&op));
                });
            })?;
        } else {
            let style = ctx.presentation().style();
            let output = format!(
                "{} workspace {} to {}\n",
                style.ok("renamed"),
                style.branch_badge(&escape(args.old_name.as_bytes())),
                style.branch_badge(&escape(args.new_name.as_bytes())),
            );
            ctx.print_human(&output)?;
        }
        super::finish_with_context(&repo, &mut idx, &resolved_signer, Some(&mut bridge))
    })();

    post.map_err(|source| CliError::RecordedThenFailed {
        op: hex_prefix(op.digest(), HEX_PREFIX),
        source: Box::new(source),
    })
}

pub(super) fn remove(args: &WorkspaceRemoveArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot remove the default workspace".to_owned(),
        ));
    }
    Repo::validate_workspace_name(&args.name)?;

    if args.dry_run {
        let repo = ctx.open_repo(LockMode::Read)?;
        if repo.workspace_name() == args.name {
            return Err(CliError::Workspace(format!(
                "cannot remove the currently active workspace '{}'; run this command from another workspace",
                args.name
            )));
        }
        let idx = super::open_index_read_only(&repo)?;
        let WorkspaceRemovePreview {
            name,
            path,
            would_remove_directory,
            would_remove_git_worktree,
            corrupt_root_warning,
        } = preview_remove_workspace(
            &repo,
            &idx,
            &args.name,
            RemoveWorkspaceOptions {
                force: args.force,
                allow_unsaved_changes: false,
            },
        )?;
        if let Some(ref warning) = corrupt_root_warning
            && !ctx.is_json()
        {
            ctx.write_warning(warning);
        }
        return emit_remove_output(
            ctx,
            true,
            &name,
            path.as_deref(),
            would_remove_directory,
            would_remove_git_worktree,
            None,
        );
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    if repo.workspace_name() == args.name {
        return Err(CliError::Workspace(format!(
            "cannot remove the currently active workspace '{}'; run this command from another workspace",
            args.name
        )));
    }
    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let removed = remove_workspace(
        &repo,
        &mut idx,
        &signer,
        &args.name,
        RemoveWorkspaceOptions {
            force: args.force,
            allow_unsaved_changes: false,
        },
    )?;
    let op = removed.op;

    let post = (|| -> Result<(), CliError> {
        if let Some(ref warning) = removed.corrupt_root_warning
            && !ctx.is_json()
        {
            ctx.write_warning(warning);
        }
        emit_remove_output(
            ctx,
            false,
            &removed.name,
            removed.path.as_deref(),
            removed.removed_directory,
            removed.git_worktree_removed,
            Some(&op),
        )?;
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    })();

    post.map_err(|source| CliError::RecordedThenFailed {
        op: hex_prefix(op.digest(), HEX_PREFIX),
        source: Box::new(source),
    })
}

fn emit_remove_output(
    ctx: &RunContext,
    dry_run: bool,
    name: &str,
    path: Option<&Path>,
    removed_directory: bool,
    git_worktree_removed: bool,
    op: Option<&ObjectId>,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let path_str = path.map(|p| p.display().to_string());
        let op_str = op.map(format_object_id);
        json::print_success_stream(ctx, "workspace remove", |w| {
            w.object(|o| {
                o.field_bool("dry_run", dry_run);
                o.field_str("name", name);
                o.field_opt_str("path", path_str.as_deref());
                o.field_bool("removed_directory", removed_directory);
                o.field_bool("git_worktree_removed", git_worktree_removed);
                o.field_opt_str("operation", op_str.as_deref());
            });
        })
    } else {
        let style = ctx.presentation().style();
        let verb = if dry_run { "would remove" } else { "removed" };
        let output = format!(
            "{} workspace {}\n",
            style.ok(verb),
            style.branch_badge(&escape(name.as_bytes())),
        );
        ctx.print_human(&output)
    }
}

struct PruneCandidate {
    name: String,
    root: PathBuf,
    in_view: bool,
}

pub(super) fn prune(args: &WorkspacePruneArgs, ctx: &RunContext) -> Result<(), CliError> {
    let lock_mode = if args.dry_run {
        LockMode::Read
    } else {
        LockMode::Write
    };
    let repo = ctx.open_repo(lock_mode)?;

    if args.dry_run {
        let idx = super::open_index_read_only(&repo)?;
        let view = match idx.current_view() {
            Some(view_id) => Some(load_view(&repo, view_id)?),
            None => None,
        };
        let candidates = collect_prune_candidates(&repo, view.as_ref())?;
        return emit_prune_output(ctx, true, &candidates, None);
    }

    let mut idx = super::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) = super::prepare_for_recovery(&repo, &mut idx, &signer, &signer, &[])?;
    print_snapshot_warnings(ctx, &report);

    let view = match idx.current_view() {
        Some(view_id) => Some(load_view(&repo, view_id)?),
        None => None,
    };
    let candidates = collect_prune_candidates(&repo, view.as_ref())?;

    let mut recorded_op = None;
    if let Some(mut next_view) = view
        && candidates.iter().any(|c| c.in_view)
    {
        for candidate in &candidates {
            if candidate.in_view {
                next_view = next_view.without_workspace(candidate.name.as_bytes())?;
            }
        }
        let op = record(
            &repo,
            &mut idx,
            signer.resolve()?,
            op_type::WORKSPACE,
            &next_view,
            &[],
            None,
        )?;
        recorded_op = Some(op);
    }

    let post = (|| -> Result<(), CliError> {
        for candidate in &candidates {
            workspace_registry::remove_workspace_root(repo.dir(), &candidate.name)?;
        }
        if super::has_colocated_git(&repo) {
            let p_root = primary_root(&repo)?;
            run_git_worktree_prune(&p_root)?;
        }
        emit_prune_output(ctx, false, &candidates, recorded_op.as_ref())?;
        if recorded_op.is_some() {
            super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))?;
        }
        Ok(())
    })();

    if let Some(op) = recorded_op {
        post.map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), HEX_PREFIX),
            source: Box::new(source),
        })
    } else {
        post
    }
}

fn collect_prune_candidates(
    repo: &Repo,
    view: Option<&View>,
) -> Result<Vec<PruneCandidate>, CliError> {
    let active = repo.workspace_name();
    let scan = workspace_registry::inspect_workspace_roots(repo.dir())?;
    match scan.corrupt.as_slice() {
        [] => {}
        [only] => {
            return Err(CliError::corrupt_local_metadata(
                only.path.clone(),
                only.reason.clone(),
            ));
        }
        many => {
            let summary = many
                .iter()
                .map(|f| format!(".ord/workspaces/{}/root ({})", f.name, f.display))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(CliError::corrupt_local_metadata(repo.dir(), summary));
        }
    }
    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();

    for (name, root) in scan.valid {
        if name == Repo::DEFAULT_WORKSPACE_NAME || name == active {
            continue;
        }
        seen.insert(name.clone());
        if is_foreign_os_path(&root) {
            continue;
        }
        let in_view = view.is_some_and(|v| v.workspace(name.as_bytes()).is_some());
        let missing = !root.is_dir() || !root.join(".ord").is_dir();
        if missing || !in_view {
            candidates.push(PruneCandidate {
                name,
                root,
                in_view,
            });
        }
    }

    // Also include any view-tracked workspace whose registry entry exists but
    // was skipped above (none, since list_workspace_roots returns all valid entries).
    let _ = seen;
    candidates.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(candidates)
}

fn emit_prune_output(
    ctx: &RunContext,
    dry_run: bool,
    candidates: &[PruneCandidate],
    op: Option<&ObjectId>,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let op_str = op.map(format_object_id);
        return json::print_success_stream(ctx, "workspace prune", |w| {
            w.object(|o| {
                o.field_bool("dry_run", dry_run);
                o.field_array("pruned", |a| {
                    for c in candidates {
                        a.object(|item| {
                            item.field_str("name", &c.name);
                            item.field_str("path", &c.root.display().to_string());
                            item.field_bool("in_view", c.in_view);
                        });
                    }
                });
                o.field_opt_str("operation", op_str.as_deref());
            });
        });
    }

    let style = ctx.presentation().style();
    if candidates.is_empty() {
        return ctx.print_human(&format!("{}\n", style.dim("no stale workspaces to prune")));
    }
    let verb = if dry_run { "would prune" } else { "pruned" };
    let mut out = String::new();
    for candidate in candidates {
        let _ = writeln!(
            out,
            "{} workspace {} ({})",
            style.ok(verb),
            style.branch_badge(&escape(candidate.name.as_bytes())),
            style.path(&escape(candidate.root.as_os_str().as_encoded_bytes())),
        );
    }
    ctx.print_human(&out)
}

fn run_git_worktree_prune(primary_root: &Path) -> Result<(), CliError> {
    let git = Git::find(primary_root).map_err(|unavail| {
        CliError::Workspace(format!("git worktree prune failed: {}", unavail.0))
    })?;
    git.worktree_prune().map_err(|err| match err {
        CliError::Git { stderr, .. } => {
            CliError::Workspace(format!("git worktree prune failed: {}", stderr.trim()))
        }
        other => other,
    })
}

fn is_foreign_os_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if cfg!(windows) {
        raw.starts_with('/')
    } else {
        let bytes = raw.as_bytes();
        let has_drive = bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\' | b'/'));
        has_drive || raw.starts_with("\\\\")
    }
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

impl clap::Args for WorkspaceRootArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .value_name("NAME")
                .help("Workspace name to query (defaults to the current workspace)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceRootArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_opt(matches, "name")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspaceRenameArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("old_name")
                .required(true)
                .value_name("OLD")
                .help("Current name of the secondary workspace to rename"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("new_name")
                .required(true)
                .value_name("NEW")
                .help("New name for the secondary workspace"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceRenameArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            old_name: pqvcs_cli_runtime::cli_args::take_req(matches, "old_name")?,
            new_name: pqvcs_cli_runtime::cli_args::take_req(matches, "new_name")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspaceRemoveArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("name")
                .required(true)
                .value_name("NAME")
                .help("Name of the secondary workspace to remove"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Remove even if the workspace has unsaved edits or an active bisect/rebase session"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview the workspace removal without modifying state or deleting files"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspaceRemoveArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            name: pqvcs_cli_runtime::cli_args::take_req(matches, "name")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for WorkspacePruneArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Preview stale workspaces that would be pruned without modifying state"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for WorkspacePruneArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
