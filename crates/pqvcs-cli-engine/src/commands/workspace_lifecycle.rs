//! Shared secondary workspace provisioning and safe teardown logic used by
//! `ord workspace {add, forget}` and `ord agent {--isolated, --ephemeral}`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::keys::SignerProvider;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;

/// Result of provisioning a new secondary workspace.
#[derive(Debug)]
pub struct ProvisionedWorkspace {
    /// Workspace name recorded in `View` and `.ord/workspaces`.
    pub name: String,
    /// Workspace root directory on disk.
    pub path: PathBuf,
    /// Change ID of the workspace's initial revision.
    pub change_id: ChangeId,
    /// Object ID of the workspace's initial revision.
    pub revision: ObjectId,
    /// Whether the workspace is backed by a linked Git worktree.
    pub git_worktree: bool,
    /// Operation ID of the signed `WORKSPACE` operation.
    pub op_id: ObjectId,
}

/// Result of forgetting (and optionally deleting) a secondary workspace.
#[derive(Debug)]
pub struct ForgottenWorkspace {
    /// Workspace name removed from `View`.
    pub name: String,
    /// Operation ID of the signed `WORKSPACE` operation.
    pub op_id: ObjectId,
    /// Whether the on-disk directory (and linked Git worktree) was deleted.
    pub deleted: bool,
    /// Canonical disk path that was deleted, if `deleted` is `true`.
    pub deleted_path: Option<PathBuf>,
}

/// Provisions a new secondary workspace at `ws_root`, registers its canonical
/// path in `.ord/workspaces`, and records the signed `WORKSPACE` operation.
#[allow(clippy::too_many_arguments)]
pub fn provision_secondary_workspace<FAdd, FRem>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    name: &str,
    ws_root: &Path,
    base_revision: Option<&str>,
    add_git_worktree: FAdd,
    remove_git_worktree: FRem,
) -> Result<ProvisionedWorkspace, CliError>
where
    FAdd: FnOnce(&Repo, &OpIndex, &Path, Option<&ObjectId>) -> Result<(bool, bool), CliError>,
    FRem: FnOnce(&Path, &Path) -> Result<(), CliError>,
{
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

    let (new_parents, new_tree) = match base_revision {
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

    let colocated = super::has_colocated_git(repo);
    let primary_root = repo.primary_root()?;
    let mut created_dir = false;
    let mut created_git_worktree = false;
    let mut initialized_ord = false;

    let setup_result: Result<bool, CliError> = (|| {
        let mut attached_or_created_git_wt = false;
        if colocated {
            let (attached_or_created, created_new) =
                add_git_worktree(repo, idx, ws_root, new_parents.first())?;
            attached_or_created_git_wt = attached_or_created;
            created_git_worktree = created_new;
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

        if !attached_or_created_git_wt && new_tree != empty_tree {
            let ws_repo = Repo::open(ws_root, LockMode::Write)?;
            checkout::begin(&ws_repo, &empty_tree, &new_tree)?;
            checkout::checkout(&ws_repo, idx, signer, &empty_tree, &new_tree)?;
            ws_repo.write_wc_rev(&new_rev)?;
        }
        Ok(attached_or_created_git_wt)
    })();

    let git_worktree = match setup_result {
        Ok(wt) => wt,
        Err(err) => {
            if initialized_ord {
                let _ = fs::remove_dir_all(ws_root.join(".ord"));
            }
            if created_git_worktree {
                let _ = remove_git_worktree(&primary_root, ws_root);
            } else if created_dir {
                let _ = fs::remove_dir_all(ws_root);
            }
            return Err(err);
        }
    };

    let op_id = match record(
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
            if initialized_ord {
                let _ = fs::remove_dir_all(ws_root.join(".ord"));
            }
            if created_git_worktree {
                let _ = remove_git_worktree(&primary_root, ws_root);
            } else if created_dir {
                let _ = fs::remove_dir_all(ws_root);
            }
            return Err(err);
        }
    };

    let _ = repo.register_workspace_path(name, ws_root);

    Ok(ProvisionedWorkspace {
        name: name.to_owned(),
        path: ws_root.to_path_buf(),
        change_id: new_change.id,
        revision: new_rev,
        git_worktree,
        op_id,
    })
}

/// Forgets secondary workspace `name` from the repository `View`, optionally
/// verifying and deleting its registered disk directory and linked Git worktree.
pub fn forget_secondary_workspace<FRem>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    name: &str,
    delete: bool,
    force: bool,
    remove_git_worktree: FRem,
) -> Result<ForgottenWorkspace, CliError>
where
    FRem: FnOnce(&Path, &Path) -> Result<(), CliError>,
{
    if name == Repo::DEFAULT_WORKSPACE_NAME {
        return Err(CliError::Workspace(
            "cannot forget the default workspace".to_owned(),
        ));
    }
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace forget requires the init operation first",
        ))?;
    let view = load_view(repo, &view_id)?;
    if view.workspace(name.as_bytes()).is_none() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' does not exist"
        )));
    }

    let delete_target = if delete {
        if repo.workspace_name() == name {
            return Err(CliError::Workspace(format!(
                "cannot delete the currently active workspace '{name}'; run from another workspace"
            )));
        }
        let registered = repo.lookup_workspace_path(name)?.ok_or_else(|| {
            CliError::Workspace(format!(
                "workspace '{name}' has no registered disk path; forget without --delete and remove the directory manually"
            ))
        })?;
        let canon_ws_root = repo.verify_registered_workspace_path(name, &registered)?;
        if repo.has_active_agent_run_in_workspace(idx, name)? {
            return Err(CliError::Workspace(format!(
                "workspace '{name}' has an active agent run; stop the agent before deleting"
            )));
        }
        let ws_repo = Repo::open_with_options(
            &canon_ws_root,
            LockMode::Write,
            Some(Duration::ZERO),
            Some("workspace forget --delete"),
        )?;
        if !force {
            let overlay = ScanOverlayStore::new(ws_repo.store(), ws_repo.config().hash);
            let scan = scan_revision_with_store(&ws_repo, idx, &[], &overlay)?;
            if scan.changed.is_some() {
                return Err(CliError::Workspace(format!(
                    "workspace '{name}' has unsnapshotted edits; pass --force to delete anyway"
                )));
            }
        }
        drop(ws_repo);
        Some(canon_ws_root)
    } else {
        None
    };

    let next_view = view.without_workspace(name.as_bytes())?;
    let op_id = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::WORKSPACE,
        &next_view,
        &[],
        None,
    )?;

    let _ = repo.unregister_workspace_path(name);

    let mut deleted_path = None;
    if let Some(canon_ws_root) = delete_target {
        let primary_root = repo.primary_root()?;
        if super::has_colocated_git(repo) && canon_ws_root.join(".git").exists() {
            let _ = remove_git_worktree(&primary_root, &canon_ws_root);
        }
        if canon_ws_root.exists() {
            fs::remove_dir_all(&canon_ws_root).map_err(|source| CliError::Io {
                path: canon_ws_root.clone(),
                source,
            })?;
        }
        deleted_path = Some(canon_ws_root);
    }

    Ok(ForgottenWorkspace {
        name: name.to_owned(),
        op_id,
        deleted: deleted_path.is_some(),
        deleted_path,
    })
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}
