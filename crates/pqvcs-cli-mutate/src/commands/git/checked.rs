//! Shared checked-Git discovery helpers for `ord git` commands.

use crate::git::binary::Git;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::repo::{LockMode, Repo};
use crate::CliError;

fn find_checked_git_inner(
    repo: &Repo,
    command: &str,
    refresh_cache_on_read: bool,
) -> Result<(Git, Box<GitConfig>), CliError> {
    if repo.lock_mode() == LockMode::Read {
        let found = if refresh_cache_on_read {
            config::find_and_read_best_effort(repo)?
        } else {
            config::find_and_read_read_only(repo)?
        };
        return match found {
            FoundGitConfig::Ready(git, cfg) => Ok((git, cfg)),
            FoundGitConfig::Unavailable(reason) => Err(CliError::Git {
                command: command.to_owned(),
                status: None,
                stderr: reason.0.to_owned(),
            }),
        };
    }
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: command.to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let cfg = config::read(&git, repo)?;
    Ok((git, Box::new(cfg)))
}

/// Discovers colocated Git and returns its effective config, refreshing stale
/// `.ord/git/config-cache` on a best-effort basis when holding `LockMode::Read`.
pub(super) fn find_checked_git_with_config(
    repo: &Repo,
    command: &str,
) -> Result<(Git, Box<GitConfig>), CliError> {
    find_checked_git_inner(repo, command, true)
}

/// Discovers colocated Git without mutating `.ord/git/config-cache` when
/// holding `LockMode::Read` (preserving strict immutability for `--dry-run`).
pub(super) fn find_checked_git(repo: &Repo, command: &str) -> Result<Git, CliError> {
    find_checked_git_inner(repo, command, false).map(|(git, _)| git)
}
