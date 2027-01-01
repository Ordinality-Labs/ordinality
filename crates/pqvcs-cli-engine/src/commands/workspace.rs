//! Shared secondary workspace creation, removal, and active-run lock checks
//! used by both `ord workspace` and `ord agent`.

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_bridge_api::{
    is_linked_git_worktree_of, prepare_linked_git_worktree, prune_linked_git_worktrees,
    remove_linked_git_worktree, GitWorktreeSetup,
};
use pqvcs_cli_core::workspace_registry;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::run_meta::{probe_active_run_lock, read_run_metadata};
use super::{has_colocated_git, open_index_read_only};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::remove_dir_tree_no_follow;
use crate::keys::SignerProvider;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

/// Subdirectory inside the primary `.ord/` directory holding managed ephemeral
/// workspaces created by `ord agent --isolated`.
const ISOLATED_WORKSPACES_DIR: &str = "agent-workspaces";

/// Options for creating a secondary workspace via [`create_workspace`].
#[derive(Debug, Clone)]
pub struct CreateWorkspaceOptions<'a> {
    /// Name of the secondary workspace (validated via [`Repo::validate_workspace_name`]).
    pub name: &'a str,
    /// Target directory path for the new workspace.
    pub root: &'a Path,
    /// Optional revset expression for the base revision (defaults to `@-`, or the initial root).
    pub revision: Option<&'a str>,
}

/// Summary of a newly created secondary workspace returned by [`create_workspace`].
#[derive(Debug, Clone)]
pub struct CreatedWorkspace {
    /// Workspace name recorded in the repository `View` and `.ord/workspaces/`.
    pub name: String,
    /// Workspace root directory path.
    pub root: PathBuf,
    /// Rendered `Change_ID` of the new workspace's initial working-copy change.
    pub change_id: String,
    /// Revision `Object_ID` of the new workspace's initial working-copy change.
    pub revision: ObjectId,
    /// Whether a linked Git worktree was attached or created for this workspace.
    pub git_worktree: bool,
    /// Recorded `op_type::WORKSPACE` operation ID.
    pub op: ObjectId,
}

/// Options controlling safety checks during [`remove_workspace`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RemoveWorkspaceOptions {
    /// Bypass unsaved-changes, active-bisect, active-rebase, and corrupt-root
    /// metadata checks. `default`, the caller's active workspace, and workspaces
    /// with active agent run locks are always refused even when `force` is true.
    pub force: bool,
    /// Allow removing a workspace whose working copy has unsaved edits (used
    /// when `ord agent promote` cleans up ephemeral isolated workspaces) while
    /// still refusing active bisect/rebase sessions, corrupt root metadata,
    /// `default`, the caller's active workspace, and active agent run locks.
    pub allow_unsaved_changes: bool,
}

/// Summary of a removed secondary workspace returned by [`remove_workspace`].
#[derive(Debug, Clone)]
pub struct RemovedWorkspace {
    /// Name of the removed workspace.
    pub name: String,
    /// Recorded workspace root path, if known.
    pub path: Option<PathBuf>,
    /// Whether the workspace directory on disk was removed.
    pub removed_directory: bool,
    /// Whether a linked Git worktree was removed via `git worktree remove`.
    pub git_worktree_removed: bool,
    /// Recorded `op_type::WORKSPACE` operation ID.
    pub op: ObjectId,
    /// Non-fatal warning when `--force` removed a workspace with corrupt root metadata.
    pub corrupt_root_warning: Option<String>,
}

/// Read-only preview of a secondary workspace removal returned by [`preview_remove_workspace`].
#[derive(Debug, Clone)]
pub struct WorkspaceRemovePreview {
    /// Name of the workspace that would be removed.
    pub name: String,
    /// Recorded workspace root path, if known.
    pub path: Option<PathBuf>,
    /// Whether the workspace directory on disk would be removed.
    pub would_remove_directory: bool,
    /// Whether a linked Git worktree would be removed via `git worktree remove`.
    pub would_remove_git_worktree: bool,
    /// Non-fatal warning when `--force` would remove a workspace with corrupt root metadata.
    pub corrupt_root_warning: Option<String>,
}

/// Returns the primary repository working-copy root directory for `repo`.
pub fn primary_root(repo: &Repo) -> Result<PathBuf, CliError> {
    repo.dir()
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| CliError::Workspace("cannot determine primary repository root".to_owned()))
}

/// Returns the deterministic managed directory path for an ephemeral isolated
/// agent workspace: `<primary>/.ord/agent-workspaces/<name>`.
pub fn isolated_workspace_root(primary_dir: &Path, name: &str) -> PathBuf {
    primary_dir.join(ISOLATED_WORKSPACES_DIR).join(name)
}

/// Returns the hex `Run_ID`s of all live agent runs (open in `idx` with an
/// active exclusive lock on `.ord/runs/<run_id>/active`) executing in
/// `workspace_name`.
fn active_runs_in_workspace(
    repo: &Repo,
    idx: &OpIndex,
    workspace_name: &str,
) -> Result<Vec<String>, CliError> {
    let mut active = Vec::new();
    for op in idx.ops().iter().rev() {
        if op.op_type != op_type::RUN_START || !idx.run_is_open(&op.op_id) {
            continue;
        }
        let Some(run_bytes) = op.run.as_deref() else {
            continue;
        };
        let Ok(run16) = <[u8; 16]>::try_from(run_bytes) else {
            continue;
        };
        if !probe_active_run_lock(repo, &run16)? {
            continue;
        }
        let meta = read_run_metadata(repo, run_bytes);
        let run_ws = meta
            .workspace_name
            .as_deref()
            .unwrap_or(Repo::DEFAULT_WORKSPACE_NAME);
        if run_ws == workspace_name {
            active.push(hex::encode(run16));
        }
    }
    Ok(active)
}

/// Refuses removal if `name` is `"default"`, equals `repo.workspace_name()`, or
/// has any active agent run holding `.ord/runs/<run_id>/active` in that workspace.
pub fn refuse_protected_workspace_removal(
    repo: &Repo,
    idx: &OpIndex,
    name: &str,
) -> Result<(), CliError> {
    if name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot remove the default workspace".to_owned(),
        ));
    }
    Repo::validate_workspace_name(name)?;
    if repo.workspace_name() == name {
        return Err(CliError::Workspace(format!(
            "cannot remove the currently active workspace '{name}'; run this command from another workspace"
        )));
    }
    let active_runs = active_runs_in_workspace(repo, idx, name)?;
    if !active_runs.is_empty() {
        let short_ids: Vec<&str> = active_runs
            .iter()
            .map(|id| id.get(..8).unwrap_or(id.as_str()))
            .collect();
        return Err(CliError::Workspace(format!(
            "cannot remove workspace '{name}': active agent run(s) still hold a lock in this workspace ({}); wait for the run(s) to finish before removing",
            short_ids.join(", ")
        )));
    }
    Ok(())
}

/// Provisions a linked secondary workspace (and linked Git worktree when
/// colocated), initializes `<ws_root>/.ord`, registers its root in
/// `.ord/workspaces/<name>/root`, checks out the base tree when needed, and
/// records the `op_type::WORKSPACE` operation. Rolls back filesystem and Git
/// worktree changes if setup fails.
pub fn create_workspace(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    options: &CreateWorkspaceOptions<'_>,
) -> Result<CreatedWorkspace, CliError> {
    let name = options.name;
    let ws_root = options.root;
    Repo::validate_workspace_name(name)?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace add requires the init operation first",
        ))?;
    let view = load_view(repo, &view_id)?;
    if view.workspace(name.as_bytes()).is_some() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' already exists"
        )));
    }
    if ws_root.join(".ord").exists() {
        return Err(CliError::Workspace(format!(
            "target path '{}' already contains a .ord directory",
            ws_root.display()
        )));
    }

    let (new_parents, new_tree) = match options.revision {
        Some(rev_expr) => {
            let base_rev = revset::resolve(repo, idx, rev_expr)?;
            let base_change = load_change(repo, &base_rev)?;
            (vec![base_rev], base_change.tree)
        }
        None => {
            let active_wc = repo.workspace_working_copy(&view)?;
            let active_change = load_change(repo, active_wc)?;
            match active_change.parents.first() {
                Some(parent_rev) => {
                    let parent_change = load_change(repo, parent_rev)?;
                    (vec![parent_rev.clone()], parent_change.tree)
                }
                None => (Vec::new(), active_change.tree),
            }
        }
    };

    let empty_tree = ObjectId::of_encoded(repo.config().hash, &Tree::empty().encode()?);
    let now = SystemClock.now();
    let new_change = Change {
        id: ChangeId::random()?,
        parents: new_parents.clone(),
        predecessors: Vec::new(),
        tree: new_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let new_rev = repo.store().put(&new_change.encode()?)?;
    let next_view = view.with_workspace_revision(name.as_bytes(), new_rev.clone())?;

    let colocated = has_colocated_git(repo);
    let p_root = primary_root(repo)?;
    let mut created_dir = false;
    let mut created_git_worktree = false;
    let mut initialized_ord = false;

    let setup_result: Result<bool, CliError> = (|| {
        let mut attached_or_created_git_wt = false;
        if colocated {
            match prepare_linked_git_worktree(repo, idx, ws_root, new_parents.first())? {
                GitWorktreeSetup::Attached => {
                    attached_or_created_git_wt = true;
                }
                GitWorktreeSetup::Created => {
                    created_git_worktree = true;
                    attached_or_created_git_wt = true;
                }
            }
        } else if !ws_root.exists() {
            fs::create_dir_all(ws_root).map_err(|source| CliError::Io {
                path: ws_root.to_path_buf(),
                source,
            })?;
            created_dir = true;
        } else if !ws_root.is_dir() {
            return Err(CliError::Workspace(format!(
                "target path '{}' exists and is not a directory",
                ws_root.display()
            )));
        }

        Repo::init_secondary_workspace(ws_root, name, repo.dir(), &new_rev)?;
        initialized_ord = true;
        workspace_registry::write_workspace_root(repo.dir(), name, ws_root)?;

        if !attached_or_created_git_wt && new_tree != empty_tree {
            let ws_repo = Repo::open(ws_root, LockMode::Write)?;
            checkout::begin(&ws_repo, &empty_tree, &new_tree)?;
            checkout::checkout(&ws_repo, idx, signer, &empty_tree, &new_tree)?;
            ws_repo.write_wc_rev(&new_rev)?;
        }
        Ok(attached_or_created_git_wt)
    })();

    let rollback = |initialized_ord: bool, created_git_worktree: bool, created_dir: bool| {
        if initialized_ord {
            let _ = workspace_registry::remove_workspace_root(repo.dir(), name);
            let _ = remove_dir_tree_no_follow(&ws_root.join(".ord"));
        }
        if created_git_worktree {
            let _ = remove_linked_git_worktree(&p_root, ws_root);
        } else if created_dir {
            let _ = remove_dir_tree_no_follow(ws_root);
        }
    };

    let git_worktree = match setup_result {
        Ok(wt) => wt,
        Err(err) => {
            rollback(initialized_ord, created_git_worktree, created_dir);
            return Err(err);
        }
    };

    let op = match record(
        repo,
        idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        std::slice::from_ref(&new_rev),
        None,
    ) {
        Ok(op) => op,
        Err(err) => {
            rollback(initialized_ord, created_git_worktree, created_dir);
            return Err(err);
        }
    };

    Ok(CreatedWorkspace {
        name: name.to_owned(),
        root: ws_root.to_path_buf(),
        change_id: new_change.id.render(),
        revision: new_rev,
        git_worktree,
        op,
    })
}

/// Previews removing a secondary workspace under a read lock without mutating
/// repository state, the workspace registry, or files on disk.
///
/// Enforces the exact same protection and safety checks as [`remove_workspace`].
pub fn preview_remove_workspace(
    repo: &Repo,
    idx: &OpIndex,
    name: &str,
    options: RemoveWorkspaceOptions,
) -> Result<WorkspaceRemovePreview, CliError> {
    refuse_protected_workspace_removal(repo, idx, name)?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace remove requires the init operation first",
        ))?;
    let view = load_view(repo, &view_id)?;
    if view.workspace(name.as_bytes()).is_none() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' does not exist"
        )));
    }

    let mut corrupt_root_warning: Option<String> = None;
    let recorded_root = match workspace_registry::read_workspace_root(repo.dir(), name) {
        Ok(root) => root,
        Err(err @ CliError::CorruptLocalMetadata { .. }) if options.force => {
            let escaped_name = escape(name.as_bytes());
            corrupt_root_warning = Some(format!(
                "workspace '{escaped_name}' root metadata is corrupt ({err}); removing workspace from view and deleting .ord/workspaces/{escaped_name}, but any working directory on disk was not removed and must be deleted manually"
            ));
            None
        }
        Err(err) => return Err(err),
    };
    if !options.force
        && let Some(ref ws_root) = recorded_root
        && ws_root.is_dir()
    {
        refuse_unsafe_workspace_remove(name, ws_root, options.allow_unsaved_changes)?;
    }

    let colocated = has_colocated_git(repo);
    let mut would_remove_directory = false;
    let mut would_remove_git_worktree = false;

    if let Some(ref ws_root) = recorded_root {
        if colocated {
            let p_root = primary_root(repo)?;
            if ws_root.exists() && is_linked_git_worktree_of(&p_root, ws_root) {
                would_remove_git_worktree = true;
                would_remove_directory = true;
            }
        }
        if ws_root.exists() {
            would_remove_directory = true;
        }
    }

    Ok(WorkspaceRemovePreview {
        name: name.to_owned(),
        path: recorded_root,
        would_remove_directory,
        would_remove_git_worktree,
        corrupt_root_warning,
    })
}

/// Removes a secondary workspace directory (and linked Git worktree when
/// colocated), removes its entry from the repository `View`, records
/// `op_type::WORKSPACE`, and removes `.ord/workspaces/<name>`.
///
/// Always refuses to remove `"default"`, the caller's active workspace, or any
/// workspace with an active agent run lock.
pub fn remove_workspace(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    name: &str,
    options: RemoveWorkspaceOptions,
) -> Result<RemovedWorkspace, CliError> {
    refuse_protected_workspace_removal(repo, idx, name)?;

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace remove requires the init operation first",
        ))?;
    let view = load_view(repo, &view_id)?;
    if view.workspace(name.as_bytes()).is_none() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' does not exist"
        )));
    }

    let mut corrupt_root_warning: Option<String> = None;
    let recorded_root = match workspace_registry::read_workspace_root(repo.dir(), name) {
        Ok(root) => root,
        Err(err @ CliError::CorruptLocalMetadata { .. }) if options.force => {
            let escaped_name = escape(name.as_bytes());
            corrupt_root_warning = Some(format!(
                "workspace '{escaped_name}' root metadata is corrupt ({err}); removing workspace from view and deleting .ord/workspaces/{escaped_name}, but any working directory on disk was not removed and must be deleted manually"
            ));
            None
        }
        Err(err) => return Err(err),
    };
    if !options.force
        && let Some(ref ws_root) = recorded_root
        && ws_root.is_dir()
    {
        refuse_unsafe_workspace_remove(name, ws_root, options.allow_unsaved_changes)?;
    }

    let colocated = has_colocated_git(repo);
    let mut removed_directory = false;
    let mut git_worktree_removed = false;

    if let Some(ref ws_root) = recorded_root {
        if colocated {
            let p_root = primary_root(repo)?;
            if ws_root.exists() && is_linked_git_worktree_of(&p_root, ws_root) {
                remove_linked_git_worktree(&p_root, ws_root)?;
                git_worktree_removed = true;
                if !ws_root.exists() {
                    removed_directory = true;
                }
            } else if !ws_root.exists() {
                let _ = prune_linked_git_worktrees(&p_root);
            }
        }
        if ws_root.exists() {
            remove_dir_tree_no_follow(ws_root)?;
            removed_directory = true;
        }
    }

    let next_view = view.without_workspace(name.as_bytes())?;
    let op = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        &[],
        None,
    )?;

    workspace_registry::remove_workspace_root(repo.dir(), name)?;

    Ok(RemovedWorkspace {
        name: name.to_owned(),
        path: recorded_root,
        removed_directory,
        git_worktree_removed,
        op,
        corrupt_root_warning,
    })
}

fn refuse_unsafe_workspace_remove(
    name: &str,
    ws_root: &Path,
    allow_unsaved_changes: bool,
) -> Result<(), CliError> {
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
    if allow_unsaved_changes || !ws_ord.is_dir() {
        return Ok(());
    }
    let ws_repo = Repo::open(ws_root, LockMode::Read)?;
    let ws_idx = open_index_read_only(&ws_repo)?;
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

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}
