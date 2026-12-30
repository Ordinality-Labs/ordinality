//! Input validation and CLI failure formatting helpers for forge adapters.

use crate::display::escape;
use crate::error::CliError;
use crate::forge::ForgeKind;

/// Validates that a pull/merge request number is strictly positive.
pub fn validate_pr_number(number: u64) -> Result<(), CliError> {
    if number == 0 {
        return Err(CliError::Forge(
            "request number must be a positive integer".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a forge hostname (no leading `-`, no whitespace or slashes).
pub(crate) fn validate_host(host: &str) -> Result<(), CliError> {
    let ok = !host.is_empty()
        && !host.starts_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'));
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid forge host '{}'",
            escape(host.as_bytes())
        )))
    }
}

/// Validates a repository path for `kind` so the value cannot inject CLI flags.
///
/// - GitHub, Gitea, Forgejo, Bitbucket Cloud, and Bitbucket Data Center require two segments.
/// - GitLab accepts two or more segments (`group/project` or `group/subgroup/project`).
/// - Azure DevOps requires three segments (`org/project/repo`).
pub(crate) fn validate_repo_path(kind: ForgeKind, spec: &str) -> Result<(), CliError> {
    let segments: Vec<&str> = spec.split('/').collect();
    let valid_count = match kind {
        ForgeKind::GitHub
        | ForgeKind::Gitea
        | ForgeKind::Forgejo
        | ForgeKind::Bitbucket
        | ForgeKind::BitbucketDataCenter => segments.len() == 2,
        ForgeKind::GitLab => segments.len() >= 2,
        ForgeKind::AzureDevOps => segments.len() == 3,
    };
    let valid_segments = segments.iter().enumerate().all(|(idx, part)| {
        let allow_tilde = kind == ForgeKind::BitbucketDataCenter && idx == 0;
        !part.is_empty()
            && !part.starts_with('-')
            && *part != "."
            && *part != ".."
            && part.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'-' | b'_' | b'.')
                    || (allow_tilde && b == b'~')
            })
    });
    if valid_count && valid_segments {
        Ok(())
    } else {
        let expected = match kind {
            ForgeKind::GitHub | ForgeKind::Gitea | ForgeKind::Forgejo => "OWNER/REPO",
            ForgeKind::GitLab => "GROUP/[SUBGROUP/]PROJECT",
            ForgeKind::AzureDevOps => "ORG/PROJECT/REPO",
            ForgeKind::Bitbucket => "WORKSPACE/REPO",
            ForgeKind::BitbucketDataCenter => "PROJECT/REPO",
        };
        Err(CliError::Forge(format!(
            "invalid {} repository '{}': expected {expected}",
            kind.as_str(),
            escape(spec.as_bytes())
        )))
    }
}

/// Validates a Git branch name before passing it to a forge API or CLI.
pub(crate) fn validate_branch_name(branch: &str) -> Result<(), CliError> {
    let bad = branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        });
    if bad {
        return Err(CliError::Forge(format!(
            "invalid branch name '{}'",
            escape(branch.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a Git remote name before passing it to `git`.
pub(crate) fn validate_remote_name(remote: &str) -> Result<(), CliError> {
    let ok = !remote.is_empty()
        && !remote.starts_with('-')
        && !remote.contains("..")
        && remote.bytes().all(|b| {
            b > 0x20 && b != 0x7f && !matches!(b, b'\\' | b'?' | b'*' | b'[' | b'~' | b'^')
        });
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid remote name '{}'",
            escape(remote.as_bytes())
        )))
    }
}

/// Validates the request state filter for `list`.
pub(crate) fn validate_list_state(state: &str) -> Result<(), CliError> {
    if matches!(state, "open" | "closed" | "merged" | "all") {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid state '{}': expected open, closed, merged, or all",
            escape(state.as_bytes())
        )))
    }
}

/// Validates a repository-relative file path for an inline review comment
/// to prevent flag injection and path traversal.
pub(crate) fn validate_review_path(path: &str) -> Result<(), CliError> {
    let bad = path.is_empty()
        || path.starts_with('-')
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if bad {
        return Err(CliError::Forge(format!(
            "invalid review file path '{}'",
            escape(path.as_bytes())
        )));
    }
    Ok(())
}

/// Validates that an inline review line number is strictly positive.
pub(crate) fn validate_line_number(line: u64) -> Result<(), CliError> {
    if line == 0 {
        return Err(CliError::Forge(
            "review line number must be a positive integer".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a forge label name to prevent flag injection.
pub(crate) fn validate_label_name(label: &str) -> Result<(), CliError> {
    let bad =
        label.is_empty() || label.starts_with('-') || label.bytes().any(|b| b < 0x20 || b == 0x7f);
    if bad {
        return Err(CliError::Forge(format!(
            "invalid label name '{}'",
            escape(label.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a forge user/team handle (e.g. `alice`, `@alice`, `org/team`).
pub(crate) fn validate_handle(handle: &str, field: &str) -> Result<(), CliError> {
    let bad = handle.is_empty()
        || handle.starts_with('-')
        || handle
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'"' | b'\''));
    if bad {
        return Err(CliError::Forge(format!(
            "invalid {field} '{}'",
            escape(handle.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a milestone name or identifier.
pub(crate) fn validate_milestone(milestone: &str) -> Result<(), CliError> {
    let bad = milestone.is_empty()
        || milestone.starts_with('-')
        || milestone.bytes().any(|b| b < 0x20 || b == 0x7f);
    if bad {
        return Err(CliError::Forge(format!(
            "invalid milestone '{}'",
            escape(milestone.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a list search query string.
pub(crate) fn validate_search_query(query: &str) -> Result<(), CliError> {
    let bad = query.trim().is_empty()
        || query.starts_with('-')
        || query.bytes().any(|b| b < 0x20 || b == 0x7f);
    if bad {
        return Err(CliError::Forge(format!(
            "invalid search query '{}'",
            escape(query.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a forge review thread or discussion identifier to prevent CLI flag
/// or URL path injection.
pub(crate) fn validate_thread_id(id: &str) -> Result<(), CliError> {
    let ok = !id.is_empty()
        && id.len() <= 256
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'+' | b':'));
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid thread id '{}'",
            escape(id.as_bytes())
        )))
    }
}

/// Validates a positive numeric forge run or job identifier.
pub(crate) fn validate_numeric_id(kind: &str, id: &str) -> Result<(), CliError> {
    let ok = !id.is_empty()
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.bytes().any(|b| b != b'0');
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid {kind} id '{}'",
            escape(id.as_bytes())
        )))
    }
}

/// Maximum number of raw stderr bytes preserved from a failed forge CLI invocation.
pub(crate) const MAX_FORGE_STDERR_BYTES: usize = 4096;

/// Formats a failed external forge CLI invocation, preserving the exit status
/// and bounded, control-escaped multi-line stderr.
pub(crate) fn format_forge_command_failure(
    tool: &str,
    status: std::process::ExitStatus,
    stderr: &[u8],
) -> CliError {
    let exit_desc = match status.code() {
        Some(code) => format!("exit status {code}"),
        None => "terminated by signal".to_owned(),
    };
    let truncated = stderr.len() > MAX_FORGE_STDERR_BYTES;
    let slice = stderr.get(..MAX_FORGE_STDERR_BYTES).unwrap_or(stderr);
    let mut lines = Vec::new();
    for raw_line in slice.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let trimmed = trim_ascii_spaces(line);
        if !trimmed.is_empty() {
            lines.push(escape(trimmed));
        }
    }
    let detail = if lines.is_empty() {
        "no error output".to_owned()
    } else if truncated {
        format!("{} ... (stderr truncated)", lines.join(" | "))
    } else {
        lines.join(" | ")
    };
    CliError::Forge(format!("{tool} failed ({exit_desc}): {detail}"))
}

fn trim_ascii_spaces(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |idx| idx.saturating_add(1));
    bytes.get(start..end).unwrap_or(&[])
}
