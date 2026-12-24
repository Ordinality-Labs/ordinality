//! Unified `ord workspace add` supporting both `<PATH> [--name NAME]` and
//! `<NAME> <PATH>` forms, durable 16-byte workspace IDs, `pqvcs/view/v3`
//! multi-workspace tracking, and linked Git worktree colocation.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_cli_core::keys::current_signer;
use pqvcs_cli_core::workspace::durability::{cleanup_stale_temps, write_atomic_b1_b3};
use pqvcs_cli_core::workspace::{
    default_owner, discover_workspaces, validate_workspace_name, workspace_branch_name,
    workspace_lock_path, workspace_state_dir, workspace_state_path, DiscoveredWorkspace,
    WorkspaceId, WorkspaceLink, WorkspaceRole, WorkspaceState, WORKSPACE_LINK_FILE,
    WORKSPACE_STATE_FILE,
};
use pqvcs_kernel::clock::{Clock as _, SystemClock};
use pqvcs_kernel::encoding::Canonical as _;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore as _;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::render::{render_add_json, render_add_text, WorkspaceView};
use super::{load_change, load_view, print_snapshot_warnings, WorkspaceAddArgs};
use crate::commands::log::hex_prefix;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::{colocate, mapping};
use crate::ops::{record, OpIndex};
use crate::repo::{flush_dir, LockMode, Repo};
use crate::revset;
use crate::wc::checkout;

pub(super) fn add(args: &WorkspaceAddArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (name, raw_path) = resolve_add_name_and_path(args, ctx)?;
    validate_workspace_name(&name)?;
    Repo::validate_workspace_name(&name)?;

    if raw_path.join(".ord").exists() {
        return Err(CliError::Workspace(format!(
            "target path '{}' already contains a .ord directory",
            raw_path.display()
        )));
    }
    if raw_path.exists() && !raw_path.is_dir() {
        return Err(CliError::Workspace(format!(
            "target path '{}' exists and is not a directory",
            raw_path.display()
        )));
    }

    let repo = ctx.open_repo(LockMode::Write)?;
    let shared_ord_dir = fs::canonicalize(repo.dir()).map_err(|source| CliError::Io {
        path: repo.dir().to_path_buf(),
        source,
    })?;
    let primary_root = fs::canonicalize(repo.primary_root()).map_err(|source| CliError::Io {
        path: repo.primary_root().to_path_buf(),
        source,
    })?;

    let mut idx = super::super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let (report, mut bridge) =
        super::super::prepare_for_recovery(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "workspace add requires the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    if view.workspace(name.as_bytes()).is_some() {
        return Err(CliError::Workspace(format!(
            "workspace '{name}' already exists"
        )));
    }

    let existing_states = discover_workspaces(repo.dir())?;
    for entry in &existing_states {
        if let DiscoveredWorkspace::Valid(existing) = entry {
            if existing.name == name {
                return Err(CliError::Workspace(format!(
                    "a workspace named '{}' already exists (id {})",
                    escape(name.as_bytes()),
                    existing.id.to_hex()
                )));
            }
        }
    }

    let (new_parents, new_tree) = match args.revision.as_deref() {
        Some(rev_expr) => {
            let base_rev = revset::resolve(&repo, &idx, rev_expr)?;
            let base_change = load_change(&repo, &base_rev)?;
            (vec![base_rev], base_change.tree)
        }
        None => {
            let active_wc = repo.workspace_working_copy(&view)?;
            let active_change = load_change(&repo, active_wc)?;
            match active_change.parents.first() {
                Some(parent_rev) => {
                    let parent_change = load_change(&repo, parent_rev)?;
                    (vec![parent_rev.clone()], parent_change.tree)
                }
                None => (Vec::new(), active_change.tree),
            }
        }
    };

    let now = SystemClock.now();
    let new_change = Change {
        id: ChangeId::random()?,
        parents: new_parents.clone(),
        predecessors: Vec::new(),
        tree: new_tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let encoded_change = new_change.encode()?;
    let encoded_empty_tree = Tree::empty().encode()?;
    let (new_rev, empty_tree) = repo.with_store_batch(|batch| {
        let rev = batch.put(&encoded_change)?;
        let empty = batch.put(&encoded_empty_tree)?;
        Ok((rev, empty))
    })?;

    let branch_name = workspace_branch_name(&name);
    let mut branches = view.branches().to_vec();
    branches.retain(|(b, _)| b.as_slice() != branch_name.as_bytes());
    branches.push((branch_name.as_bytes().to_vec(), new_rev.clone()));
    let view_with_branch = View::new_with_workspaces(
        view.working_copy.clone(),
        branches,
        view.tags().to_vec(),
        view.workspaces().to_vec(),
    )?;
    let next_view = view_with_branch.with_workspace_revision(name.as_bytes(), new_rev.clone())?;

    let id = WorkspaceId::random()?;
    let owner = args.owner.clone().unwrap_or_else(default_owner);
    let integration_target = args.target.clone().unwrap_or_else(|| "main".to_owned());

    let colocated = super::super::has_colocated_git(&repo);
    let mut created_dir = false;
    let mut created_git_worktree = false;
    let mut initialized_ord = false;
    let state_dir = workspace_state_dir(repo.dir(), id);
    let mut created_state_dir = false;

    let setup_result: Result<(PathBuf, bool), CliError> = (|| {
        let mut attached_or_created_git_wt = false;
        if colocated {
            let primary_git = colocate::resolve_git_dirs(&primary_root)?;
            if raw_path.join(".git").exists() {
                let ws_git = colocate::resolve_git_dirs(&raw_path)?;
                if !ws_git.is_linked_worktree || ws_git.common_dir != primary_git.common_dir {
                    return Err(CliError::Workspace(format!(
                        "target '{}' has a .git entry that is not a linked Git worktree of this repository",
                        raw_path.display()
                    )));
                }
                colocate::add_exclude_for_root(&raw_path)?;
                attached_or_created_git_wt = true;
            } else {
                let commit_hex = resolve_git_commit_for_worktree(&repo, &idx, new_parents.first())?;
                run_git_worktree_add(&primary_root, &raw_path, &commit_hex)?;
                created_git_worktree = true;
                colocate::add_exclude_for_root(&raw_path)?;
                attached_or_created_git_wt = true;
            }
        } else if !raw_path.exists() {
            fs::create_dir_all(&raw_path).map_err(|source| CliError::Io {
                path: raw_path.clone(),
                source,
            })?;
            created_dir = true;
        } else {
            let mut entries = fs::read_dir(&raw_path).map_err(|source| CliError::Io {
                path: raw_path.clone(),
                source,
            })?;
            if entries.next().is_some() {
                return Err(CliError::Workspace(format!(
                    "cannot create linked workspace at {}: directory is not empty",
                    escape(raw_path.as_os_str().as_encoded_bytes())
                )));
            }
        }

        let target_root = fs::canonicalize(&raw_path).map_err(|source| CliError::Io {
            path: raw_path.clone(),
            source,
        })?;
        if target_root == primary_root {
            return Err(CliError::Workspace(
                "cannot create a linked workspace at the primary repository root".to_owned(),
            ));
        }
        for entry in &existing_states {
            if let DiscoveredWorkspace::Valid(existing) = entry {
                if Path::new(&existing.root) == target_root {
                    return Err(CliError::Workspace(format!(
                        "workspace '{}' is already registered at {}",
                        escape(existing.name.as_bytes()),
                        escape(target_root.as_os_str().as_encoded_bytes())
                    )));
                }
            }
        }

        // Write `<shared>/.ord/workspaces/<id-hex>/state` atomically (B1–B3).
        fs::create_dir_all(&state_dir).map_err(|source| CliError::Io {
            path: state_dir.clone(),
            source,
        })?;
        created_state_dir = true;
        let ws_state = WorkspaceState {
            id,
            name: name.clone(),
            role: WorkspaceRole::Linked,
            owner: owner.clone(),
            root: target_root.to_string_lossy().into_owned(),
            branch: Some(branch_name.clone()),
            integration_target: integration_target.clone(),
            created_ms: now,
        };
        write_atomic_b1_b3(
            &workspace_state_path(repo.dir(), id),
            ws_state.render()?.as_bytes(),
        )?;
        let ws_lock = workspace_lock_path(repo.dir(), id);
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

        // Initialize `<ws_root>/.ord/` with PR #1312 pointer (`workspace`, `lock`, `wc-rev`)
        // AND PR #1192 `workspace-link` (atomic B1–B3).
        let _ = Repo::init_secondary_workspace(&target_root, &name, &shared_ord_dir, &new_rev)?;
        initialized_ord = true;
        let link = WorkspaceLink {
            id,
            shared_dir: shared_ord_dir.clone(),
        };
        let ws_ord_dir = target_root.join(".ord");
        write_atomic_b1_b3(
            &ws_ord_dir.join(WORKSPACE_LINK_FILE),
            link.render()?.as_bytes(),
        )?;
        cleanup_stale_temps(&ws_ord_dir, WORKSPACE_LINK_FILE);

        let ws_repo = Repo::open(&target_root, LockMode::Write)?;
        ws_repo.write_wc_rev(&new_rev)?;
        if !attached_or_created_git_wt && new_tree != empty_tree {
            checkout::begin(&ws_repo, &empty_tree, &new_tree)?;
            checkout::checkout(&ws_repo, &mut idx, &signer, &empty_tree, &new_tree)?;
            ws_repo.write_wc_rev(&new_rev)?;
        }
        Ok((target_root, attached_or_created_git_wt))
    })();

    let (target_root, git_worktree) = match setup_result {
        Ok(res) => res,
        Err(err) => {
            if initialized_ord {
                let _ = fs::remove_dir_all(raw_path.join(".ord"));
            }
            if created_state_dir {
                let _ = fs::remove_dir_all(&state_dir);
            }
            if created_git_worktree {
                let _ = run_git_worktree_remove(&primary_root, &raw_path);
            } else if created_dir {
                let _ = fs::remove_dir_all(&raw_path);
            }
            return Err(err);
        }
    };

    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::WORKSPACE,
        &next_view,
        std::slice::from_ref(&new_rev),
        None,
    )?;

    let view_row = WorkspaceView {
        id: id.to_hex(),
        name,
        role: WorkspaceRole::Linked.as_str().to_owned(),
        root: target_root.to_string_lossy().into_owned(),
        owner: Some(owner),
        integration_target: Some(integration_target),
        created_ms: Some(now),
        revision: Some(new_rev.render()),
        current: false,
        git_worktree,
        damaged: None,
    };
    let output = if args.json {
        render_add_json(&view_row)
    } else {
        render_add_text(&view_row)
    };
    crate::commands::log::print(&output)
        .and_then(|()| {
            super::super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
        })
        .map_err(|source| CliError::RecordedThenFailed {
            op: hex_prefix(op.digest(), super::super::log::HEX_PREFIX),
            source: Box::new(source),
        })
}

fn resolve_add_name_and_path(
    args: &WorkspaceAddArgs,
    ctx: &RunContext,
) -> Result<(String, PathBuf), CliError> {
    if let Some(second_path) = &args.second {
        if args.name.is_some() {
            return Err(CliError::Workspace(
                "cannot specify --name together with positional <NAME> <PATH>".to_owned(),
            ));
        }
        let ws_root = if second_path.is_absolute() {
            second_path.clone()
        } else {
            ctx.external_dir().join(second_path)
        };
        Ok((args.first.clone(), ws_root))
    } else {
        let raw = PathBuf::from(&args.first);
        let ws_root = if raw.is_absolute() {
            raw
        } else {
            ctx.external_dir().join(raw)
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
        Ok((name, ws_root))
    }
}

fn resolve_git_commit_for_worktree(
    repo: &Repo,
    idx: &OpIndex,
    base_rev: Option<&ObjectId>,
) -> Result<String, CliError> {
    if let Some(rev) = base_rev {
        let mapping = mapping::load(repo, idx)?;
        if let Some(git_id) = mapping.git_for_revision(rev) {
            return Ok(hex::encode(git_id.bytes()));
        }
    }
    let output = Command::new("git")
        .arg("-C")
        .arg(repo.primary_root())
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .map_err(|source| CliError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    if !output.status.success() {
        return Err(CliError::Workspace(
            "cannot create a linked Git worktree before the first Git commit; run `ord save` first"
                .to_owned(),
        ));
    }
    let hex = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if hex.is_empty() {
        return Err(CliError::Workspace(
            "git rev-parse HEAD returned an empty commit ID".to_owned(),
        ));
    }
    Ok(hex)
}

fn run_git_worktree_add(
    primary_root: &Path,
    ws_root: &Path,
    commit_hex: &str,
) -> Result<(), CliError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(primary_root)
        .args(["worktree", "add", "--detach"])
        .arg(ws_root)
        .arg(commit_hex)
        .output()
        .map_err(|source| CliError::Io {
            path: PathBuf::from("git"),
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(CliError::Workspace(format!(
            "git worktree add failed: {stderr}"
        )));
    }
    Ok(())
}

fn run_git_worktree_remove(primary_root: &Path, ws_root: &Path) -> Result<(), CliError> {
    let _ = Command::new("git")
        .arg("-C")
        .arg(primary_root)
        .args(["worktree", "remove", "--force"])
        .arg(ws_root)
        .output();
    Ok(())
}
