//! `ord pr` pre-push export and stack-sync Git helpers for
//! [`pqvcs_cli_bridge_api::BridgeProvider`].

use std::ffi::OsStr;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;

use crate::git::binary::Git;
use crate::git::remotes;

fn find_git_at(dir: &Path) -> Result<Git, CliError> {
    Git::find(dir).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })
}

pub(super) fn branches_needing_export(
    repo: &Repo,
    idx: &OpIndex,
    branches: &[String],
) -> Result<Vec<String>, CliError> {
    let git = find_git_at(repo.root())?;
    remotes::branches_needing_export(repo, idx, &git, branches)
}

pub(super) fn git_fetch_prune(
    repo_root: &Path,
    remote: &str,
    branch: &str,
) -> Result<(), CliError> {
    let git = find_git_at(repo_root)?;
    let _ = git.run(
        &[
            OsStr::new("fetch"),
            OsStr::new("--prune"),
            OsStr::new(remote),
            OsStr::new(branch),
        ],
        b"",
    )?;
    Ok(())
}

pub(super) fn git_fast_forward_local_trunk(repo_root: &Path, remote: &str, trunk: &str) {
    let Ok(git) = find_git_at(repo_root) else {
        return;
    };
    let remote_ref = format!("refs/remotes/{remote}/{trunk}");
    let local_ref = format!("refs/heads/{trunk}");
    let Ok(remote_out) = git.run(
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(remote_ref.as_str()),
        ],
        b"",
    ) else {
        return;
    };
    let Ok(remote_oid) = std::str::from_utf8(&remote_out) else {
        return;
    };
    let remote_oid = remote_oid.trim();
    if remote_oid.is_empty() {
        return;
    }

    if remotes::current_attached_branch(&git).as_deref() == Some(trunk) {
        return;
    }

    let local_exists = git
        .run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(local_ref.as_str()),
            ],
            b"",
        )
        .is_ok();
    let can_ff = !local_exists
        || git
            .run(
                &[
                    OsStr::new("merge-base"),
                    OsStr::new("--is-ancestor"),
                    OsStr::new(local_ref.as_str()),
                    OsStr::new(remote_ref.as_str()),
                ],
                b"",
            )
            .is_ok();
    if can_ff {
        let _ = git.run(
            &[
                OsStr::new("update-ref"),
                OsStr::new(local_ref.as_str()),
                OsStr::new(remote_oid),
            ],
            b"",
        );
    }
}
