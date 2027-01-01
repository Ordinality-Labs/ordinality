//! Shared checked-Git discovery helpers for `ord git` commands.

use crate::git::binary::Git;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::repo::{LockMode, Repo};
use crate::CliError;

pub(super) fn find_checked_git_with_config(
    repo: &Repo,
    command: &str,
) -> Result<(Git, Box<GitConfig>), CliError> {
    if repo.lock_mode() == LockMode::Read {
        return match config::find_and_read_best_effort(repo)? {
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

pub(super) fn find_checked_git(repo: &Repo, command: &str) -> Result<Git, CliError> {
    find_checked_git_with_config(repo, command).map(|(git, _)| git)
}
