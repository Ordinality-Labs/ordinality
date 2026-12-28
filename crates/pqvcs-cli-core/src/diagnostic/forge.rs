//! Targeted diagnostic classification for [`crate::error::CliError::Forge`].

use super::CliDiagnostic;

const FALLBACK_HINT: &str =
    "check your Git remote, forge CLI authentication (`gh`/`glab`), or pass `--forge`/`--repo` explicitly";

/// Formats a [`crate::error::CliError::Forge`] message into a [`CliDiagnostic`]
/// with a recovery hint tailored to the failure class.
pub(super) fn format_forge_diagnostic(msg: &str) -> CliDiagnostic {
    CliDiagnostic::with_hint(msg.to_owned(), classify_forge_hint(msg))
}

fn classify_forge_hint(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();

    if is_missing_binary(&lower) {
        return "install the forge CLI (`gh` for GitHub or `glab` for GitLab) and ensure it is on PATH, or set ORD_GH / ORD_GLAB";
    }
    if is_auth_failure(&lower) {
        return "authenticate your forge CLI (`gh auth login` or `glab auth login`) or check your token scopes and retry";
    }
    if is_rate_limit(&lower) {
        return "forge API rate limit reached; wait for the limit window to reset or check quota (`gh api rate_limit`) before retrying";
    }
    if is_merge_or_protection_failure(&lower) {
        return "resolve merge conflicts (`ord pr sync` / `ord resolve`) or satisfy branch protection and required check/review rules before retrying";
    }
    if is_not_found(&lower) {
        return "verify the request number, branch, and repository (`--repo` / `--forge`), then retry";
    }
    if is_invalid_usage(&lower) {
        return "check the command arguments and run 'ord pr --help' to see valid options";
    }
    FALLBACK_HINT
}

fn is_missing_binary(lower: &str) -> bool {
    lower.contains("could not be started")
        || lower.contains("program not found")
        || lower.contains("not found in path")
        || lower.contains("cannot find the file")
}

fn is_auth_failure(lower: &str) -> bool {
    lower.contains("not logged into")
        || lower.contains("authentication failed")
        || lower.contains("authentication required")
        || lower.contains("requires authentication")
        || lower.contains("could not authenticate")
        || lower.contains("please authenticate")
        || lower.contains("bad credentials")
        || lower.contains("gh auth login")
        || lower.contains("glab auth login")
        || lower.contains("http 401")
        || lower.contains("401 unauthorized")
        || lower.contains("token expired")
        || lower.contains("token is invalid")
        || lower.contains("invalid token")
        || lower.contains("missing required scope")
        || lower.contains("no token")
}

fn is_rate_limit(lower: &str) -> bool {
    lower.contains("rate limit")
        || lower.contains("too many requests")
        || lower.contains("http 429")
        || lower.contains("429 ")
        || lower.contains("abuse detection")
}

fn is_merge_or_protection_failure(lower: &str) -> bool {
    lower.contains("merge conflict")
        || lower.contains("not mergeable")
        || lower.contains("cannot be merged")
        || lower.contains("cannot merge")
        || lower.contains("conflicts that must be resolved")
        || lower.contains("protected branch")
        || lower.contains("branch protection")
        || lower.contains("required status check")
        || lower.contains("required approving review")
        || lower.contains("review is required")
        || lower.contains("pull request is a draft")
        || lower.contains("draft pull request")
        || lower.contains("draft merge request")
}

fn is_not_found(lower: &str) -> bool {
    lower.contains("not found")
        || lower.contains("http 404")
        || lower.contains("404 ")
        || lower.contains("could not resolve to a pullrequest")
        || lower.contains("no pull requests found")
        || lower.contains("no merge request")
        || lower.contains("does not exist")
        || lower.contains("unknown repository")
}

fn is_invalid_usage(lower: &str) -> bool {
    lower.contains("specify at least one of")
        || lower.contains("specify one of")
        || lower.contains("requires a non-empty")
        || lower.contains("must be > 0")
        || lower.contains("must not be empty")
        || lower.contains("invalid state")
        || lower.contains("unknown flag")
        || lower.contains("unknown command")
        || lower.contains("invalid argument")
        || lower.contains("cannot be used together")
        || lower.contains("not colocated with git")
}

#[cfg(test)]
#[path = "forge_tests.rs"]
mod tests;
