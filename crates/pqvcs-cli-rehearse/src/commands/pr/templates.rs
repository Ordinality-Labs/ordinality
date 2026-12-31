//! Automatic PR/MR template loading and `--fill` body derivation for `ord pr create`.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use crate::forge::ForgeKind;
use crate::git::binary::Git;

const GITHUB_TEMPLATE_CANDIDATES: &[&str] = &[
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/pull_request_template.md",
    "docs/PULL_REQUEST_TEMPLATE.md",
    "PULL_REQUEST_TEMPLATE.md",
];

const GITLAB_TEMPLATE_CANDIDATES: &[&str] = &[
    ".gitlab/merge_request_templates/Default.md",
    ".gitlab/merge_request_templates/default.md",
];

/// Loads the repository's default PR/MR template for `kind`, if present.
pub(super) fn load_pr_template(repo_root: &Path, kind: ForgeKind) -> Option<String> {
    match kind {
        ForgeKind::GitLab => load_first_existing(repo_root, GITLAB_TEMPLATE_CANDIDATES)
            .or_else(|| load_first_md_in_dir(&repo_root.join(".gitlab/merge_request_templates"))),
        ForgeKind::GitHub
        | ForgeKind::Gitea
        | ForgeKind::Forgejo
        | ForgeKind::AzureDevOps
        | ForgeKind::Bitbucket
        | ForgeKind::BitbucketDataCenter => {
            load_first_existing(repo_root, GITHUB_TEMPLATE_CANDIDATES)
                .or_else(|| load_first_md_in_dir(&repo_root.join(".github/PULL_REQUEST_TEMPLATE")))
        }
    }
}

fn load_first_existing(repo_root: &Path, candidates: &[&str]) -> Option<String> {
    for rel in candidates {
        let path = repo_root.join(rel);
        if path.is_file()
            && let Ok(content) = fs::read_to_string(&path)
        {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(content.trim_end().to_owned());
            }
        }
    }
    None
}

fn load_first_md_in_dir(dir: &Path) -> Option<String> {
    let entries = fs::read_dir(dir).ok()?;
    let mut paths: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(OsStr::to_str)
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        })
        .collect();
    paths.sort();
    for path in paths {
        if let Ok(content) = fs::read_to_string(&path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(content.trim_end().to_owned());
            }
        }
    }
    None
}

/// Derives `(title, body)` from Git commit messages between `base` and `head`
/// when `--fill` is passed. Returns `None` if no commits are found.
pub(super) fn fill_from_git_commits(git: &Git, base: &str, head: &str) -> Option<(String, String)> {
    let range = format!("{base}..{head}");
    let out = git
        .run(
            &[
                OsStr::new("log"),
                OsStr::new("--reverse"),
                OsStr::new("--format=%s%n%b%x1e"),
                OsStr::new(range.as_str()),
            ],
            b"",
        )
        .ok()?;
    let text = std::str::from_utf8(&out).ok()?;
    let commits: Vec<&str> = text
        .split('\x1e')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();
    let first = *commits.first()?;
    let (title, first_body) = match first.split_once('\n') {
        Some((subject, rest)) => (subject.trim().to_owned(), rest.trim().to_owned()),
        None => (first.to_owned(), String::new()),
    };
    let body = if commits.len() == 1 {
        first_body
    } else {
        commits
            .iter()
            .filter_map(|c| c.lines().next())
            .map(|subject| format!("- {}", subject.trim()))
            .collect::<Vec<_>>()
            .join("\n")
    };
    Some((title, body))
}

/// Combines a derived body with an optional repository PR/MR template.
pub(super) fn merge_body_and_template(body: String, template: Option<&str>) -> String {
    match (body.trim().is_empty(), template) {
        (true, Some(tpl)) => tpl.to_owned(),
        (false, Some(tpl)) => format!("{}\n\n{tpl}", body.trim_end()),
        (_, None) => body,
    }
}
