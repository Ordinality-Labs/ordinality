//! Mutate (`ord init`, `ord workspace`) bridge implementations for
//! [`pqvcs_cli_bridge_api::BridgeProvider`].

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use pqvcs_cli_bridge_api::{
    BridgeContext, ColocateAfterInitOutcome, PreflightGitHandle, WorktreeSetupOutcome,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::{flatten, EmptyDirs};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::bridge_context::BridgeContextGitExt;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::{colocate, lfs, mapping, submodule};
use crate::hooks;

#[derive(Debug)]
struct PreflightAdapter(colocate::PreflightGit);

impl PreflightGitHandle for PreflightAdapter {
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

pub(super) fn preflight_init(root: &Path) -> Result<Option<Box<dyn PreflightGitHandle>>, CliError> {
    Ok(colocate::preflight_init(root)?
        .map(|p| Box::new(PreflightAdapter(p)) as Box<dyn PreflightGitHandle>))
}

pub(super) fn colocate_after_init(
    repo: &Repo,
    preflight: Option<Box<dyn PreflightGitHandle>>,
    ctx: &mut BridgeContext,
) -> Result<ColocateAfterInitOutcome, CliError> {
    let concrete_preflight = match preflight {
        Some(handle) => handle
            .into_any()
            .downcast::<PreflightAdapter>()
            .ok()
            .map(|boxed| boxed.0),
        None => None,
    };
    if concrete_preflight.is_none()
        && let Err(unavailable) = Git::find(repo.root())
    {
        return Ok(ColocateAfterInitOutcome::Unavailable(
            unavailable.0.to_owned(),
        ));
    }
    let (_, git, config) = colocate::colocate_with_preflight(repo, concrete_preflight)?;
    if let Some((git, config)) = git.zip(config) {
        let user_name = config.name.clone();
        let user_email = config.email.clone();
        ctx.set_git(git);
        ctx.set_config(config);
        Ok(ColocateAfterInitOutcome::Colocated {
            user_name,
            user_email,
        })
    } else {
        Ok(ColocateAfterInitOutcome::Skipped)
    }
}

/// Inspects a newly initialized or colocated repository for active Git hooks,
/// submodules, and Git LFS pointers, returning actionable opt-in guidance when
/// any are detected.
pub fn format_colocation_interop_notices_with_parts(
    repo: &Repo,
    idx: &OpIndex,
    common_dir: Option<&Path>,
    git_config: Option<&GitConfig>,
) -> Result<String, CliError> {
    let mut out = String::new();
    if !repo.config().git_hooks {
        let detected_hooks = match (common_dir, git_config) {
            (Some(common_dir), Some(config)) => {
                hooks::detect_git_hooks_in(repo.root(), common_dir, config.hooks_path.as_deref())
            }
            _ => hooks::detect_git_hooks(repo.root()),
        };
        if !detected_hooks.is_empty() {
            let _ = writeln!(
                out,
                "note: detected Git hooks ({}); run `ord config set git_hooks true` to enable them during `ord save` and `ord git push`",
                detected_hooks.join(", ")
            );
        }
    }

    let Some(view_id) = idx.current_view() else {
        return Ok(out);
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let tree = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(repo.store(), &tree, &mut entries, None, EmptyDirs::Omit)?;

    let submodules = submodule::report(repo.store(), repo.root(), &entries)?;
    if !submodules.is_empty() {
        let noun = if submodules.len() == 1 {
            "submodule"
        } else {
            "submodules"
        };
        let _ = writeln!(
            out,
            "note: detected {} Git {noun}; run `ord git submodule update --init` to manage them with automatic sync",
            submodules.len()
        );
    }

    let lfs_count = lfs::count_pointers(repo.store(), &entries);
    if lfs_count > 0 {
        let noun = if lfs_count == 1 {
            "pointer"
        } else {
            "pointers"
        };
        let _ = writeln!(
            out,
            "note: detected {lfs_count} Git LFS {noun}; run `ord git lfs pull` to fetch objects (and `ord config set git_hooks true` for `pre-push` uploads)"
        );
    }

    Ok(out)
}

pub(super) fn format_colocation_interop_notices(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &BridgeContext,
) -> Result<String, CliError> {
    format_colocation_interop_notices_with_parts(
        repo,
        idx,
        ctx.git().map(Git::common_dir),
        ctx.config(),
    )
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
    let git = Git::find(repo.root()).map_err(|unavail| {
        CliError::Workspace(format!(
            "cannot create a linked Git worktree: {}",
            unavail.0
        ))
    })?;
    let out = git
        .run(
            &[
                std::ffi::OsStr::new("rev-parse"),
                std::ffi::OsStr::new("--verify"),
                std::ffi::OsStr::new("HEAD"),
            ],
            b"",
        )
        .map_err(|e| {
            CliError::Workspace(format!("cannot resolve Git HEAD for linked worktree: {e}"))
        })?;
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

pub(super) fn attach_or_create_git_worktree(
    repo: &Repo,
    idx: &OpIndex,
    ws_root: &Path,
    base_rev: Option<&ObjectId>,
) -> Result<WorktreeSetupOutcome, CliError> {
    let primary_git = colocate::resolve_git_dirs(repo.root())?;
    if ws_root.join(".git").exists() {
        let ws_git = colocate::resolve_git_dirs(ws_root)?;
        let primary_common =
            fs::canonicalize(&primary_git.common_dir).unwrap_or(primary_git.common_dir);
        let ws_common = fs::canonicalize(&ws_git.common_dir).unwrap_or(ws_git.common_dir);
        if primary_common != ws_common {
            return Err(CliError::Workspace(format!(
                "target path '{}' is a different Git repository, not a linked worktree of this repository",
                ws_root.display()
            )));
        }
        colocate::add_exclude_for_root(ws_root)?;
        Ok(WorktreeSetupOutcome {
            created_git_worktree: false,
            attached_or_created: true,
        })
    } else {
        let commit_hex = resolve_git_commit_for_worktree(repo, idx, base_rev)?;
        let git = Git::find(repo.root()).map_err(|unavail| {
            CliError::Workspace(format!("git worktree add failed: {}", unavail.0))
        })?;
        git.worktree_add(ws_root, &commit_hex).map_err(|e| {
            CliError::Workspace(format!(
                "failed to create linked Git worktree at '{}': {e}",
                ws_root.display()
            ))
        })?;
        if let Err(err) = colocate::add_exclude_for_root(ws_root) {
            let _ = git.worktree_remove(ws_root);
            return Err(err);
        }
        Ok(WorktreeSetupOutcome {
            created_git_worktree: true,
            attached_or_created: true,
        })
    }
}

pub(super) fn remove_git_worktree(primary_root: &Path, ws_root: &Path) {
    if let Ok(git) = Git::find(primary_root) {
        let _ = git.worktree_remove(ws_root);
    }
}

pub(super) fn observe_branch_upstreams(
    repo: &Repo,
) -> std::collections::HashMap<Vec<u8>, pqvcs_cli_bridge_api::inspect::StatusUpstream> {
    if !colocate::is_colocated(repo) {
        return std::collections::HashMap::new();
    }
    if let Ok(dirs) = colocate::resolve_git_dirs(repo.root())
        && !crate::git::remotes::has_configured_branch_upstream(&dirs.common_dir)
    {
        return std::collections::HashMap::new();
    }
    match crate::git::config::find_and_read_read_only(repo) {
        Ok(crate::git::config::FoundGitConfig::Ready(git, _cfg)) => {
            crate::git::remotes::observe_all_upstreams(&git)
                .into_iter()
                .map(|(branch, up)| {
                    (
                        branch,
                        pqvcs_cli_bridge_api::inspect::StatusUpstream {
                            name: up.name,
                            ahead: up.ahead,
                            behind: up.behind,
                            gone: up.gone,
                        },
                    )
                })
                .collect()
        }
        _ => std::collections::HashMap::new(),
    }
}
