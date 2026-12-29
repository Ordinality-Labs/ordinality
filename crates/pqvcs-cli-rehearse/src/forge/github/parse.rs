//! Output parsers for `gh` CLI JSON and TSV responses.

use std::collections::BTreeMap;

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::{
    derive_decision_from_reviews, parse_forge_json, ChangeRequestSummary, ChangeRequestView,
    CheckStatus, ForgeStatus, InlineComment, InlineThread, ReviewEntry, TopLevelComment,
};

pub(super) fn parse_pr_list(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let value = parse_forge_json(trimmed)?;
        let items = value
            .as_array()
            .ok_or_else(|| CliError::Forge("gh pr list JSON was not an array".to_owned()))?;
        let mut prs = Vec::with_capacity(items.len());
        for item in items {
            let obj = item.as_object().ok_or_else(|| {
                CliError::Forge("gh pr list element was not an object".to_owned())
            })?;
            let number = obj
                .get("number")
                .and_then(Value::as_u64)
                .ok_or_else(|| CliError::Forge("gh pr list item missing number".to_owned()))?;
            let author = obj
                .get("author")
                .and_then(Value::as_object)
                .and_then(|a| a.get("login"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            prs.push(ChangeRequestSummary {
                number,
                title: obj
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                state: obj
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("OPEN")
                    .to_owned(),
                author,
                base_ref: obj
                    .get("baseRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_ref: obj
                    .get("headRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                head_oid: obj
                    .get("headRefOid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                url: obj
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                body: obj.get("body").and_then(Value::as_str).map(str::to_owned),
            });
        }
        return Ok(prs);
    }

    let mut prs = Vec::new();
    for line in stdout.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 8 {
            let number_raw = fields.first().copied().unwrap_or_default();
            let number = number_raw.parse::<u64>().map_err(|_| {
                CliError::Forge("gh printed a PR number this version cannot read".to_owned())
            })?;
            let body = fields.get(8).copied().map(unescape_tsv_field);
            prs.push(ChangeRequestSummary {
                number,
                title: unescape_tsv_field(fields.get(1).copied().unwrap_or_default()),
                state: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
                author: unescape_tsv_field(fields.get(3).copied().unwrap_or_default()),
                base_ref: unescape_tsv_field(fields.get(4).copied().unwrap_or_default()),
                head_ref: unescape_tsv_field(fields.get(5).copied().unwrap_or_default()),
                head_oid: unescape_tsv_field(fields.get(6).copied().unwrap_or_default())
                    .to_ascii_lowercase(),
                url: unescape_tsv_field(fields.get(7).copied().unwrap_or_default()),
                body,
            });
        } else if fields.len() == 3 {
            // Backward-compatible 3-column TSV (`number`, `head_oid`, `head_ref`).
            let number_raw = fields.first().copied().unwrap_or_default();
            let number = number_raw.parse::<u64>().map_err(|_| {
                CliError::Forge("gh printed a PR number this version cannot read".to_owned())
            })?;
            prs.push(ChangeRequestSummary {
                number,
                title: String::new(),
                state: "OPEN".to_owned(),
                author: String::new(),
                base_ref: String::new(),
                head_ref: unescape_tsv_field(fields.get(2).copied().unwrap_or_default()),
                head_oid: unescape_tsv_field(fields.get(1).copied().unwrap_or_default())
                    .to_ascii_lowercase(),
                url: String::new(),
                body: None,
            });
        } else {
            return Err(CliError::Forge(
                "gh printed a line this version cannot read".to_owned(),
            ));
        }
    }
    Ok(prs)
}

pub(super) fn parse_pr_view(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "gh returned empty output for pr view".to_owned(),
        ));
    }
    if trimmed.starts_with('{') {
        return parse_pr_view_json(trimmed);
    }
    let line = stdout
        .lines()
        .find(|line| !line.is_empty())
        .ok_or_else(|| CliError::Forge("gh returned empty output for pr view".to_owned()))?;
    parse_pr_view_tsv(line)
}

pub(super) fn parse_pr_view_json(input: &str) -> Result<ChangeRequestView, CliError> {
    let value = parse_forge_json(input)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("gh pr view JSON was not an object".to_owned()))?;
    let number = obj
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("gh pr view JSON missing number".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        author,
        base_ref: obj
            .get("baseRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("headRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid: obj
            .get("headRefOid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase(),
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn parse_pr_view_tsv(line: &str) -> Result<ChangeRequestView, CliError> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() < 9 {
        return Err(CliError::Forge(
            "gh printed a pr view line this version cannot read".to_owned(),
        ));
    }
    let number_raw = fields.first().copied().unwrap_or_default();
    let number = number_raw.parse::<u64>().map_err(|_| {
        CliError::Forge("gh printed a PR number this version cannot read".to_owned())
    })?;
    let is_draft = fields
        .get(9)
        .copied()
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("true"));
    Ok(ChangeRequestView {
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
        is_draft,
    })
}

fn parse_summary_object(obj: &BTreeMap<String, Value>) -> Result<ChangeRequestSummary, CliError> {
    let number = obj
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("gh PR JSON item missing number".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(ChangeRequestSummary {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("OPEN")
            .to_owned(),
        author,
        base_ref: obj
            .get("baseRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("headRefName")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid: obj
            .get("headRefOid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase(),
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj.get("body").and_then(Value::as_str).map(str::to_owned),
    })
}

pub(crate) fn parse_pr_checks(stdout: &str) -> Result<Vec<CheckStatus>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        let value = parse_forge_json(trimmed)?;
        let items = value
            .as_array()
            .ok_or_else(|| CliError::Forge("gh pr checks JSON was not an array".to_owned()))?;
        let mut checks = Vec::with_capacity(items.len());
        for item in items {
            let obj = item.as_object().ok_or_else(|| {
                CliError::Forge("gh pr checks element was not an object".to_owned())
            })?;
            let state = obj
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_owned();
            let bucket = obj
                .get("bucket")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| normalize_check_bucket(&state));
            let url = obj
                .get("link")
                .or_else(|| obj.get("url"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let (url_run_id, url_job_id) = extract_github_actions_ids(&url);
            let run_id = extract_optional_id_keys(obj, &["runId", "run_id"]).or(url_run_id);
            let job_id = extract_optional_id_keys(obj, &["jobId", "job_id", "id"]).or(url_job_id);
            checks.push(CheckStatus {
                name: obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                state,
                bucket,
                url,
                job_id,
                run_id,
                required: obj
                    .get("required")
                    .or_else(|| obj.get("isRequired"))
                    .and_then(Value::as_bool),
            });
        }
        return Ok(checks);
    }

    let mut checks = Vec::new();
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 2 {
            let name = fields
                .first()
                .copied()
                .unwrap_or_default()
                .trim()
                .to_owned();
            let state = fields
                .get(1)
                .copied()
                .unwrap_or_default()
                .trim()
                .to_ascii_uppercase();
            let bucket = normalize_check_bucket(&state);
            let url = fields
                .get(3)
                .or_else(|| fields.get(2))
                .copied()
                .map(str::trim)
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                .unwrap_or_default()
                .to_owned();
            let (run_id, job_id) = extract_github_actions_ids(&url);
            checks.push(CheckStatus {
                name,
                state,
                bucket,
                url,
                job_id,
                run_id,
                required: None,
            });
        }
    }
    Ok(checks)
}

fn normalize_check_bucket(state: &str) -> String {
    match state.to_ascii_lowercase().as_str() {
        "pass" | "success" | "neutral" | "completed" => "pass".to_owned(),
        "fail" | "failure" | "error" | "timed_out" | "action_required" => "fail".to_owned(),
        "skipping" | "skipped" => "skipping".to_owned(),
        "cancel" | "cancelled" | "canceled" => "cancel".to_owned(),
        _ => "pending".to_owned(),
    }
}

pub(super) fn parse_pr_status_json(stdout: &str) -> Result<ForgeStatus, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(ForgeStatus::default());
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("gh pr status JSON was not an object".to_owned()))?;
    let current_branch = match obj.get("currentBranch") {
        Some(Value::Object(map)) => Some(parse_summary_object(map)?),
        _ => None,
    };
    let parse_list = |key: &str| -> Result<Vec<ChangeRequestSummary>, CliError> {
        let Some(arr) = obj.get(key).and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(map) = item.as_object() {
                out.push(parse_summary_object(map)?);
            }
        }
        Ok(out)
    };
    let created_by_you = parse_list("createdBy")?;
    let review_requested = if obj.contains_key("needsReview") {
        parse_list("needsReview")?
    } else {
        parse_list("reviewRequested")?
    };
    Ok(ForgeStatus {
        current_branch,
        created_by_you,
        review_requested,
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

pub(crate) type ParsedPrReviewsView = (Option<String>, Vec<ReviewEntry>, Vec<TopLevelComment>);

pub(crate) fn parse_pr_reviews_view_json(stdout: &str) -> Result<ParsedPrReviewsView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok((None, Vec::new(), Vec::new()));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("gh pr view reviews JSON was not an object".to_owned()))?;

    let mut reviews = Vec::new();
    if let Some(items) = obj.get("reviews").and_then(Value::as_array) {
        for item in items {
            let Some(rev_obj) = item.as_object() else {
                continue;
            };
            reviews.push(ReviewEntry {
                author: extract_github_author(rev_obj),
                state: rev_obj
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("COMMENTED")
                    .to_ascii_uppercase(),
                body: rev_obj
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                submitted_at: rev_obj
                    .get("submittedAt")
                    .or_else(|| rev_obj.get("submitted_at"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let mut comments = Vec::new();
    if let Some(items) = obj.get("comments").and_then(Value::as_array) {
        for item in items {
            let Some(comment_obj) = item.as_object() else {
                continue;
            };
            comments.push(TopLevelComment {
                author: extract_github_author(comment_obj),
                body: comment_obj
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                created_at: comment_obj
                    .get("createdAt")
                    .or_else(|| comment_obj.get("created_at"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let explicit_decision = obj
        .get("reviewDecision")
        .or_else(|| obj.get("review_decision"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let review_decision = explicit_decision.or_else(|| derive_decision_from_reviews(&reviews));

    Ok((review_decision, reviews, comments))
}

pub(crate) fn parse_pr_review_threads_json(stdout: &str) -> Result<Vec<InlineThread>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let mut threads = Vec::new();

    if let Some(nodes) = value
        .as_object()
        .and_then(|o| o.get("data"))
        .and_then(Value::as_object)
        .and_then(|o| o.get("repository"))
        .and_then(Value::as_object)
        .and_then(|o| o.get("pullRequest"))
        .and_then(Value::as_object)
        .and_then(|o| o.get("reviewThreads"))
        .and_then(Value::as_object)
        .and_then(|o| o.get("nodes"))
        .and_then(Value::as_array)
        .or_else(|| {
            value
                .as_object()
                .and_then(|o| o.get("reviewThreads"))
                .and_then(Value::as_array)
        })
    {
        for node in nodes {
            let Some(thread_obj) = node.as_object() else {
                continue;
            };
            let id = extract_optional_id_keys(thread_obj, &["id", "databaseId"]);
            let path = thread_obj
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let line = thread_obj
                .get("line")
                .and_then(Value::as_u64)
                .or_else(|| thread_obj.get("originalLine").and_then(Value::as_u64))
                .or_else(|| thread_obj.get("original_line").and_then(Value::as_u64));
            let is_resolved = thread_obj
                .get("isResolved")
                .or_else(|| thread_obj.get("is_resolved"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let comment_nodes = thread_obj
                .get("comments")
                .and_then(|c| {
                    c.as_array().or_else(|| {
                        c.as_object()
                            .and_then(|obj| obj.get("nodes"))
                            .and_then(Value::as_array)
                    })
                })
                .unwrap_or(&[]);
            let mut comments = Vec::with_capacity(comment_nodes.len());
            for c in comment_nodes {
                let Some(c_obj) = c.as_object() else {
                    continue;
                };
                comments.push(InlineComment {
                    id: extract_optional_id_keys(c_obj, &["id", "databaseId"]),
                    author: extract_github_author(c_obj),
                    body: c_obj
                        .get("body")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    created_at: c_obj
                        .get("createdAt")
                        .or_else(|| c_obj.get("created_at"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                });
            }
            threads.push(InlineThread {
                id,
                path,
                line,
                is_resolved,
                comments,
            });
        }
    } else if let Some(items) = value.as_array() {
        for item in items {
            let Some(c_obj) = item.as_object() else {
                continue;
            };
            let comment_id = extract_optional_id_keys(c_obj, &["id", "databaseId"]);
            let thread_id = extract_optional_id_keys(c_obj, &["thread_id", "threadId"])
                .or_else(|| comment_id.clone());
            let path = c_obj
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let line = c_obj
                .get("line")
                .and_then(Value::as_u64)
                .or_else(|| c_obj.get("original_line").and_then(Value::as_u64));
            let is_resolved = c_obj
                .get("is_resolved")
                .or_else(|| c_obj.get("isResolved"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            threads.push(InlineThread {
                id: thread_id,
                path,
                line,
                is_resolved,
                comments: vec![InlineComment {
                    id: comment_id,
                    author: extract_github_author(c_obj),
                    body: c_obj
                        .get("body")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    created_at: c_obj
                        .get("created_at")
                        .or_else(|| c_obj.get("createdAt"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                }],
            });
        }
    }

    threads.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
    });
    Ok(threads)
}

fn extract_github_author(obj: &BTreeMap<String, Value>) -> String {
    obj.get("author")
        .or_else(|| obj.get("user"))
        .and_then(Value::as_object)
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn extract_optional_id_keys(obj: &BTreeMap<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        let Some(val) = obj.get(key) else {
            continue;
        };
        if let Some(s) = val.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        } else if let Some(n) = val.as_u64() {
            return Some(n.to_string());
        }
    }
    None
}

/// Extracts `(run_id, job_id)` from a GitHub Actions web URL such as
/// `https://github.com/owner/repo/actions/runs/12345/job/67890` or
/// `https://github.com/owner/repo/actions/runs/12345`.
pub(crate) fn extract_github_actions_ids(url: &str) -> (Option<String>, Option<String>) {
    let trimmed = url.split(['?', '#']).next().unwrap_or(url);
    let segments: Vec<&str> = trimmed.split('/').collect();
    let mut run_id = None;
    let mut job_id = None;
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "runs"
            && let Some(candidate) = segments.get(idx.saturating_add(1))
            && is_positive_digits(candidate)
        {
            run_id = Some((*candidate).to_owned());
        } else if (*seg == "job" || *seg == "jobs")
            && let Some(candidate) = segments.get(idx.saturating_add(1))
            && is_positive_digits(candidate)
        {
            job_id = Some((*candidate).to_owned());
        }
    }
    (run_id, job_id)
}

fn is_positive_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.bytes().any(|b| b != b'0')
}
