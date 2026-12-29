//! Shared current-branch pull/merge request resolver for single-PR subcommands.

use pqvcs_cli_git::git::remotes::current_attached_branch;

use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{validate_pr_number, ForgeAdapter, ForgeTarget};
use crate::git::binary::Git;
use crate::repo::LockMode;

/// Detects the current attached Git branch from a colocated Ordinality
/// repository under a brief `LockMode::Read` lock, releasing the lock before
/// returning.
pub(super) fn detect_status_branch(ctx: &RunContext) -> (Option<String>, Option<String>) {
    let repo = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => repo,
        Err(CliError::NoRepository) => return (None, None),
        Err(err) => {
            return (
                None,
                Some(format!(
                    "could not detect current branch from local Ordinality repository ({err}); showing status without current branch"
                )),
            );
        }
    };
    let result = if crate::git::colocate::is_colocated(&repo) {
        match Git::find(repo.root()) {
            Ok(git) => (current_attached_branch(&git), None),
            Err(reason) => (
                None,
                Some(format!(
                    "could not detect current branch because Git is unavailable ({}); showing status without current branch",
                    reason.0
                )),
            ),
        }
    } else {
        (None, None)
    };
    drop(repo);
    result
}

/// Resolves a pull/merge request number from an explicit positional argument or,
/// when omitted, by looking up the single open request for the current branch.
pub(super) fn resolve_pr_number(
    explicit: Option<u64>,
    ctx: &RunContext,
    adapter: &dyn ForgeAdapter,
    target: &ForgeTarget,
) -> Result<u64, CliError> {
    if let Some(number) = explicit {
        validate_pr_number(number)?;
        return Ok(number);
    }

    let (branch_opt, warning) = detect_status_branch(ctx);
    let Some(branch) = branch_opt else {
        let detail = warning.unwrap_or_else(|| {
            "HEAD is detached or repository is not colocated with Git".to_owned()
        });
        return Err(CliError::Forge(format!(
            "could not infer {} number from current branch ({detail}); pass an explicit <NUMBER>",
            target.kind.short_label()
        )));
    };

    let matches = adapter.find_by_head(target, &branch, "open")?;
    select_single_open_pr(&matches, target, &branch)
}

fn select_single_open_pr(
    matches: &[crate::forge::ChangeRequestSummary],
    target: &ForgeTarget,
    branch: &str,
) -> Result<u64, CliError> {
    let label = target.kind.short_label();
    match matches {
        [] => Err(CliError::Forge(format!(
            "no open {label} found for current branch '{}' in {}; pass an explicit <NUMBER>",
            escape(branch.as_bytes()),
            escape(target.repo_arg().as_bytes())
        ))),
        [single] => {
            validate_pr_number(single.number)?;
            Ok(single.number)
        }
        many => {
            let ids = many
                .iter()
                .map(|m| format!("#{}", m.number))
                .collect::<Vec<_>>()
                .join(", ");
            Err(CliError::Forge(format!(
                "multiple open {label}s found for current branch '{}' ({ids}); pass an explicit <NUMBER>",
                escape(branch.as_bytes())
            )))
        }
    }
}

#[cfg(test)]
#[path = "resolve_tests.rs"]
mod tests;
