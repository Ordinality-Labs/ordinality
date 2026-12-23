//! Opt-in listing of open GitHub pull requests through `gh`.
//!
//! Only `gh pr list` runs, and only when the caller passed `--github`. It
//! reads PR numbers and head object ids; nothing is fetched or written. When
//! `gh` is missing, offline or refused, the caller reports the PRs as
//! `unknown` instead of guessing.

use std::process::{Command, Stdio};

use crate::CliError;

/// Overrides the `gh` executable (tests and unusual installs).
const GH_ENV: &str = "ORD_GH";

/// One open pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PullRequest {
    /// The PR number.
    pub number: u64,
    /// The head commit id GitHub reports.
    pub head: String,
    /// The head branch name, for display.
    pub branch: String,
}

/// Accepts `owner/repo` with GitHub's name characters and nothing else, so
/// the value cannot act as a `gh` option.
pub(crate) fn validate_repo(spec: &str) -> Result<(), CliError> {
    let ok = spec.split_once('/').is_some_and(|(owner, repo)| {
        let name = |part: &str| {
            !part.is_empty()
                && !part.starts_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        name(owner) && name(repo)
    });
    if ok {
        Ok(())
    } else {
        Err(CliError::Rehearse(format!(
            "--github expects OWNER/REPO, got '{}'",
            crate::display::escape(spec.as_bytes())
        )))
    }
}

/// Lists up to `limit` open pull requests of `repo`, or says why it could not.
pub(crate) fn list(repo: &str, limit: usize) -> Result<Vec<PullRequest>, String> {
    let exe = crate::env::var_os(GH_ENV).unwrap_or_else(|| "gh".into());
    let mut command = Command::new(exe);
    command
        .args(["pr", "list", "--repo", repo, "--state", "open", "--limit"])
        .arg(limit.to_string())
        .args([
            "--json",
            "number,headRefOid,headRefName",
            "--jq",
            r#".[] | [.number, .headRefOid, .headRefName] | @tsv"#,
        ])
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("gh could not be started: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr.lines().next().unwrap_or("no message");
        return Err(format!("gh failed: {}", first.trim()));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut prs = Vec::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let mut fields = line.split('\t');
        let (Some(number), Some(head), Some(branch)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err("gh printed a line this version cannot read".to_owned());
        };
        let number = number
            .parse()
            .map_err(|_| "gh printed a PR number this version cannot read".to_owned())?;
        prs.push(PullRequest {
            number,
            head: head.to_ascii_lowercase(),
            branch: branch.to_owned(),
        });
    }
    Ok(prs)
}
