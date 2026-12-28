//! `ord workspace {root, rename, remove, prune}` lifecycle subcommands.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_cli_core::workspace_registry;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::log::{hex_prefix, HEX_PREFIX};
use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::colocate;
use crate::json::{self, Json};
use crate::ops::record;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

/// Arguments of `ord workspace root`.
#[derive(Debug, Args)]
pub struct WorkspaceRootArgs {
    /// Workspace name to query (defaults to the current workspace).
    #[arg(value_name = "NAME")]
    pub name: Option<String>,
}

/// Arguments of `ord workspace rename`.
#[derive(Debug, Args)]
pub struct WorkspaceRenameArgs {
    /// Current name of the secondary workspace to rename.
    #[arg(value_name = "OLD")]
    pub old_name: String,
    /// New name for the secondary workspace.
    #[arg(value_name = "NEW")]
    pub new_name: String,
}

/// Arguments of `ord workspace remove`.
#[derive(Debug, Args)]
pub struct WorkspaceRemoveArgs {
    /// Name of the secondary workspace to remove.
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Remove even if the workspace has unsaved edits or an active bisect/rebase session.
    #[arg(short = 'f', long)]
    pub force: bool,
}

/// Arguments of `ord workspace prune`.
#[derive(Debug, Default, Args)]
pub struct WorkspacePruneArgs {
    /// Preview stale workspaces that would be pruned without modifying state.
    #[arg(short = 'n', long)]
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
                return Err(CliError::Workspace(format!(
                    "workspace '{name}' does not exist"
                )));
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
        let out = json::success(
            "workspace root",
            Json::Object(vec![
                ("name", Json::text(target_name)),
                ("path", Json::text(target_path.display().to_string())),
            ]),
        );
        return ctx.write_stdout(&out);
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

    let repo = ctx.open_repo(LockMode::Write)?;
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
        return Err(CliError::Workspace(format!(
            "workspace '{}' does not exist",
            args.old_name
        )));
    };
    if view.workspace(args.new_name.as_bytes()).is_some() {
        return Err(CliError::Workspace(format!(
            "workspace '{}' already exists",
            args.new_name
        )));
    }

    let fallback_root = if repo.workspace_name() == args.old_name {
        Some(repo.root())
    } else {
        None
    };
    let recorded_root = workspace_registry::read_workspace_root(repo.dir(), &args.old_name)?
        .or_else(|| fallback_root.map(Path::to_path_buf));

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

    let post = (|| -> Result<(), CliError> {
        let updated_root = workspace_registry::rename_workspace_root(
            repo.dir(),
            &args.old_name,
            &args.new_name,
            fallback_root,
        )?;
        let pointer_ws_dir = if repo.workspace_name() == args.old_name {
            Some(repo.workspace_dir().to_path_buf())
        } else {
            updated_root
                .as_deref()
                .or(recorded_root.as_deref())
                .map(|root| root.join(".ord"))
                .filter(|dir| dir.is_dir())
        };
        if let Some(ws_ord_dir) = pointer_ws_dir {
            Repo::write_workspace_pointer(&ws_ord_dir, &args.new_name, repo.dir())?;
        }
        let output = if ctx.is_json() {
            let path_json = updated_root
                .as_deref()
                .or(recorded_root.as_deref())
                .map_or(Json::Null, |p| Json::text(p.display().to_string()));
            json::success(
                "workspace rename",
                Json::Object(vec![
                    ("old_name", Json::text(args.old_name.clone())),
                    ("new_name", Json::text(args.new_name.clone())),
                    ("path", path_json),
                    ("operation", Json::text(format_object_id(&op))),
                ]),
            )
        } else {
            let style = ctx.presentation().style();
            format!(
                "{} workspace {} to {}\n",
                style.ok("renamed"),
                style.branch_badge(&escape(args.old_name.as_bytes())),
                style.branch_badge(&escape(args.new_name.as_bytes())),
            )
        };
        if ctx.is_json() {
            ctx.write_stdout(&output)?;
        } else {
            ctx.print_human(&output)?;
        }
        if repo.workspace_name() == args.old_name {
            // Re-open with the updated workspace pointer name so bridge sync
            // records the renamed workspace cleanly.
            drop(idx);
            let renamed_repo = Repo::open(repo.root(), LockMode::Write)?;
            let mut renamed_idx = super::open_index_write(&renamed_repo)?;
            super::finish_with_context(&renamed_repo, &mut renamed_idx, &signer, Some(&mut bridge))
        } else {
            super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        }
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

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace remove requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    if view.workspace(args.name.as_bytes()).is_none() {
        return Err(CliError::Workspace(format!(
            "workspace '{}' does not exist",
            args.name
        )));
    }

    let mut corrupt_root_warning: Option<String> = None;
    let recorded_root = match workspace_registry::read_workspace_root(repo.dir(), &args.name) {
        Ok(root) => root,
        Err(err @ CliError::CorruptLocalMetadata { .. }) if args.force => {
            let escaped_name = escape(args.name.as_bytes());
            corrupt_root_warning = Some(format!(
                "workspace '{escaped_name}' root metadata is corrupt ({err}); removing workspace from view and deleting .ord/workspaces/{escaped_name}, but any working directory on disk was not removed and must be deleted manually"
            ));
            None
        }
        Err(err) => return Err(err),
    };
    if !args.force
        && let Some(ref ws_root) = recorded_root
        && ws_root.is_dir()
    {
        refuse_unsafe_workspace_remove(&args.name, ws_root)?;
    }

    let colocated = super::has_colocated_git(&repo);
    let mut removed_directory = false;
    let mut git_worktree_removed = false;

    if let Some(ref ws_root) = recorded_root {
        if colocated {
            let p_root = primary_root(&repo)?;
            if ws_root.exists() && is_linked_git_worktree_of(&p_root, ws_root) {
                run_git_worktree_remove(&p_root, ws_root)?;
                git_worktree_removed = true;
                if !ws_root.exists() {
                    removed_directory = true;
                }
            } else if !ws_root.exists() {
                let _ = run_git_worktree_prune(&p_root);
            }
        }
        if ws_root.exists() {
            fs::remove_dir_all(ws_root).map_err(|source| CliError::Io {
                path: ws_root.clone(),
                source,
            })?;
            removed_directory = true;
        }
    }

    let next_view = view.without_workspace(args.name.as_bytes())?;
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        &[],
        None,
    )?;

    let post = (|| -> Result<(), CliError> {
        workspace_registry::remove_workspace_root(repo.dir(), &args.name)?;
        if let Some(ref warning) = corrupt_root_warning
            && !ctx.is_json()
        {
            ctx.write_warning(warning);
        }
        let output = if ctx.is_json() {
            let path_json = recorded_root
                .as_deref()
                .map_or(Json::Null, |p| Json::text(p.display().to_string()));
            json::success(
                "workspace remove",
                Json::Object(vec![
                    ("name", Json::text(args.name.clone())),
                    ("path", path_json),
                    ("removed_directory", Json::Bool(removed_directory)),
                    ("git_worktree_removed", Json::Bool(git_worktree_removed)),
                    ("operation", Json::text(format_object_id(&op))),
                ]),
            )
        } else {
            let style = ctx.presentation().style();
            format!(
                "{} workspace {}\n",
                style.ok("removed"),
                style.branch_badge(&escape(args.name.as_bytes())),
            )
        };
        if ctx.is_json() {
            ctx.write_stdout(&output)?;
        } else {
            ctx.print_human(&output)?;
        }
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    })();

    post.map_err(|source| CliError::RecordedThenFailed {
        op: hex_prefix(op.digest(), HEX_PREFIX),
        source: Box::new(source),
    })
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
        let items = candidates
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("name", Json::text(c.name.clone())),
                    ("path", Json::text(c.root.display().to_string())),
                    ("in_view", Json::Bool(c.in_view)),
                ])
            })
            .collect();
        let op_json = op.map_or(Json::Null, |id| Json::text(format_object_id(id)));
        let out = json::success(
            "workspace prune",
            Json::Object(vec![
                ("dry_run", Json::Bool(dry_run)),
                ("pruned", Json::Array(items)),
                ("operation", op_json),
            ]),
        );
        return ctx.write_stdout(&out);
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

fn refuse_unsafe_workspace_remove(name: &str, ws_root: &Path) -> Result<(), CliError> {
    let ws_ord = ws_root.join(".ord");
    if ws_ord.join("bisect-state.json").exists() {
        return Err(CliError::Workspace(format!(
            "cannot remove workspace '{name}': bisect session is in progress; run 'ord bisect reset' in that workspace or pass '--force'"
        )));
    }
    if ws_ord.join("rebase-state").exists() {
        return Err(CliError::Workspace(format!(
            "cannot remove workspace '{name}': interactive rebase is in progress; run 'ord rebase --abort' in that workspace or pass '--force'"
        )));
    }
    if !ws_ord.is_dir() {
        return Ok(());
    }
    let ws_repo = Repo::open(ws_root, LockMode::Read)?;
    let ws_idx = super::open_index_read_only(&ws_repo)?;
    let Some(view_id) = ws_idx.current_view() else {
        return Ok(());
    };
    let overlay = ScanOverlayStore::new(ws_repo.store(), ws_repo.config().hash);
    let scan = scan_revision_with_store(&ws_repo, &ws_idx, &[], &overlay)?;
    let effective_view = match scan.changed {
        Some((view, _)) => view,
        None => View::decode(&overlay.get(view_id)?).map_err(KernelError::from)?,
    };
    let active_wc = ws_repo.workspace_working_copy(&effective_view)?;
    let current = Change::decode(&overlay.get(active_wc)?).map_err(KernelError::from)?;
    let parent_tree = match current.parents.first() {
        Some(parent) => {
            Change::decode(&overlay.get(parent)?)
                .map_err(KernelError::from)?
                .tree
        }
        None => ObjectId::of_encoded(ws_repo.config().hash, &Tree::empty().encode()?),
    };
    if current.tree != parent_tree {
        return Err(CliError::Workspace(format!(
            "cannot remove workspace '{name}': working copy has unsaved changes; save or discard them in that workspace or pass '--force'"
        )));
    }
    Ok(())
}

fn primary_root(repo: &Repo) -> Result<PathBuf, CliError> {
    repo.dir()
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| CliError::Workspace("cannot determine primary repository root".to_owned()))
}

fn is_linked_git_worktree_of(primary_root: &Path, ws_root: &Path) -> bool {
    let Ok(primary_git) = colocate::resolve_git_dirs(primary_root) else {
        return false;
    };
    let Ok(ws_git) = colocate::resolve_git_dirs(ws_root) else {
        return false;
    };
    let primary_common =
        fs::canonicalize(&primary_git.common_dir).unwrap_or(primary_git.common_dir);
    let ws_common = fs::canonicalize(&ws_git.common_dir).unwrap_or(ws_git.common_dir);
    ws_git.is_linked_worktree && ws_common == primary_common
}

fn run_git_worktree_remove(primary_root: &Path, ws_root: &Path) -> Result<(), CliError> {
    let git = Git::find(primary_root).map_err(|unavail| {
        CliError::Workspace(format!("git worktree remove failed: {}", unavail.0))
    })?;
    git.worktree_remove(ws_root).map_err(|err| match err {
        CliError::Git { stderr, .. } => {
            CliError::Workspace(format!("git worktree remove failed: {}", stderr.trim()))
        }
        other => other,
    })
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
