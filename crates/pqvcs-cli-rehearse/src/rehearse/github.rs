//! Opt-in read-only inspection of GitHub pull requests through `gh`.
//!
//! Only read-only `gh pr list`, `gh pr view`, and `gh pr diff` commands run,
//! and only when the caller explicitly passes `--github`. Nothing is fetched
//! or written to GitHub or `.ord/`.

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

/// Read-only metadata for a single GitHub pull request returned by `gh pr view`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PullRequestView {
    /// Pull request number.
    pub number: u64,
    /// Pull request title.
    pub title: String,
    /// Pull request state (`OPEN`, `CLOSED`, `MERGED`, ...).
    pub state: String,
    /// Author login handle (empty if unavailable).
    pub author: String,
    /// Base branch name.
    pub base_ref: String,
    /// Head branch name.
    pub head_ref: String,
    /// Head commit object id (lowercase hex).
    pub head_oid: String,
    /// Canonical web URL of the pull request.
    pub url: String,
    /// Pull request body text.
    pub body: String,
}

/// Validates that a pull request number is strictly positive.
pub(crate) fn validate_pr_number(number: u64) -> Result<(), CliError> {
    if number == 0 {
        return Err(CliError::Rehearse(
            "PR number must be a positive integer".to_owned(),
        ));
    }
    Ok(())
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

/// Fetches read-only metadata for pull request `number` in `repo` via `gh pr view`.
pub(crate) fn view(repo: &str, number: u64) -> Result<PullRequestView, CliError> {
    validate_repo(repo)?;
    validate_pr_number(number)?;

    let exe = crate::env::var_os(GH_ENV).unwrap_or_else(|| "gh".into());
    let mut command = Command::new(exe);
    command
        .args(["pr", "view"])
        .arg(number.to_string())
        .args([
            "--repo",
            repo,
            "--json",
            "number,title,state,author,baseRefName,headRefName,headRefOid,url,body",
            "--jq",
            r#"[.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // ""), (.body // "")] | @tsv"#,
        ])
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut command);

    let output = command
        .output()
        .map_err(|error| CliError::Rehearse(format!("gh could not be started: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr.lines().next().unwrap_or("no message");
        return Err(CliError::Rehearse(format!("gh failed: {}", first.trim())));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| !line.is_empty())
        .ok_or_else(|| CliError::Rehearse("gh returned empty output for pr view".to_owned()))?;
    parse_pr_view_tsv(line)
}

/// Fetches the read-only unified diff for pull request `number` in `repo` via `gh pr diff`.
pub(crate) fn diff(repo: &str, number: u64) -> Result<String, CliError> {
    validate_repo(repo)?;
    validate_pr_number(number)?;

    let exe = crate::env::var_os(GH_ENV).unwrap_or_else(|| "gh".into());
    let mut command = Command::new(exe);
    command
        .args(["pr", "diff"])
        .arg(number.to_string())
        .args(["--repo", repo])
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::env::apply_to_command(&mut command);

    let output = command
        .output()
        .map_err(|error| CliError::Rehearse(format!("gh could not be started: {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr.lines().next().unwrap_or("no message");
        return Err(CliError::Rehearse(format!("gh failed: {}", first.trim())));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_pr_view_tsv(line: &str) -> Result<PullRequestView, CliError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() < 9 {
        return Err(CliError::Rehearse(
            "gh printed a pr view line this version cannot read".to_owned(),
        ));
    }
    let number_raw = fields.first().copied().unwrap_or_default();
    let number = number_raw.parse::<u64>().map_err(|_| {
        CliError::Rehearse("gh printed a PR number this version cannot read".to_owned())
    })?;
    Ok(PullRequestView {
        number,
        title: unescape_tsv_field(fields.get(1).copied().unwrap_or_default()),
        state: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
        author: unescape_tsv_field(fields.get(3).copied().unwrap_or_default()),
        base_ref: unescape_tsv_field(fields.get(4).copied().unwrap_or_default()),
        head_ref: unescape_tsv_field(fields.get(5).copied().unwrap_or_default()),
        head_oid: unescape_tsv_field(fields.get(6).copied().unwrap_or_default())
            .to_ascii_lowercase(),
        url: unescape_tsv_field(fields.get(7).copied().unwrap_or_default()),
        body: unescape_tsv_field(fields.get(8).copied().unwrap_or_default()),
    })
}

fn unescape_tsv_field(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    let mut chars = field.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repo_and_pr_number() {
        assert!(validate_repo("Ordinality-Labs/ordinality").is_ok());
        assert!(validate_repo("--flag/repo").is_err());
        assert!(validate_repo("owner").is_err());
        assert!(validate_repo("owner/repo/extra").is_err());
        assert!(validate_pr_number(0).is_err());
        assert!(validate_pr_number(42).is_ok());
    }

    #[test]
    fn parses_tsv_pr_view_with_escaped_body() {
        let line = "42\tAdd native show\tOPEN\talice\tmain\tfeat/show\tABCDEF1234\thttps://github.com/o/r/pull/42\tLine 1\\nLine 2\\tindented\\\\slash";
        let view = parse_pr_view_tsv(line).unwrap();
        assert_eq!(view.number, 42);
        assert_eq!(view.title, "Add native show");
        assert_eq!(view.state, "OPEN");
        assert_eq!(view.author, "alice");
        assert_eq!(view.base_ref, "main");
        assert_eq!(view.head_ref, "feat/show");
        assert_eq!(view.head_oid, "abcdef1234");
        assert_eq!(view.url, "https://github.com/o/r/pull/42");
        assert_eq!(view.body, "Line 1\nLine 2\tindented\\slash");
    }
}
