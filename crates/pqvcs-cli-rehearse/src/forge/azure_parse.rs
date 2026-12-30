//! JSON parsers for Azure DevOps CLI (`az repos pr` and `az devops invoke`) responses.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pqvcs_kernel::json::JsonValue as Value;

use super::{
    derive_decision_from_reviews, parse_forge_json, ChangeRequestSummary, ChangeRequestView,
    CheckStatus, InlineComment, InlineThread, ReviewEntry, ReviewFeedback, TopLevelComment,
};
use crate::error::CliError;

fn extract_array_items<'a>(value: &'a Value, context: &str) -> Result<&'a [Value], CliError> {
    if let Some(arr) = value.as_array() {
        return Ok(arr);
    }
    if let Some(arr) = value
        .as_object()
        .and_then(|obj| obj.get("value"))
        .and_then(Value::as_array)
    {
        return Ok(arr);
    }
    Err(CliError::Forge(format!(
        "az {context} JSON was neither an array nor an object with a value array"
    )))
}

fn normalize_az_policy_status(raw: &str) -> (&'static str, &'static str) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "approved" | "succeeded" => ("PASS", "pass"),
        "rejected" | "broken" | "failed" | "error" => ("FAIL", "fail"),
        "notapplicable" | "not_applicable" => ("SKIPPED", "skipping"),
        "expired" | "canceled" | "cancelled" => ("CANCELLED", "cancel"),
        _ => ("PENDING", "pending"),
    }
}

pub(crate) fn extract_build_id_from_url(url: &str) -> Option<String> {
    let query = url.split('?').nth(1)?;
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next().unwrap_or_default();
        let val = kv
            .next()
            .unwrap_or_default()
            .split('#')
            .next()
            .unwrap_or("");
        if key.eq_ignore_ascii_case("buildId")
            && !val.is_empty()
            && val.bytes().all(|b| b.is_ascii_digit())
            && val.bytes().any(|b| b != b'0')
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn extract_id_string(value: &Value) -> Option<String> {
    if let Some(n) = value.as_u64() {
        return Some(n.to_string());
    }
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn parse_az_policy_checks_json(stdout: &str) -> Result<Vec<CheckStatus>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = extract_array_items(&value, "repos pr policy list")?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let config = obj.get("configuration").and_then(Value::as_object);
        let settings = config
            .and_then(|c| c.get("settings"))
            .and_then(Value::as_object);
        let name = settings
            .and_then(|s| s.get("displayName"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                config
                    .and_then(|c| c.get("type"))
                    .and_then(Value::as_object)
                    .and_then(|t| t.get("displayName"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| obj.get("evaluationId").and_then(Value::as_str))
            .unwrap_or("policy")
            .to_owned();
        let raw_status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("queued");
        let (state, bucket) = normalize_az_policy_status(raw_status);
        let required = config
            .and_then(|c| c.get("isBlocking"))
            .and_then(Value::as_bool);
        let url = obj
            .get("url")
            .or_else(|| config.and_then(|c| c.get("url")))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let build_id = obj
            .get("context")
            .and_then(Value::as_object)
            .and_then(|ctx| ctx.get("buildId"))
            .and_then(extract_id_string)
            .or_else(|| extract_build_id_from_url(&url));
        out.push(CheckStatus {
            name,
            state: state.to_owned(),
            bucket: bucket.to_owned(),
            url,
            job_id: build_id.clone(),
            run_id: build_id,
            required,
        });
    }
    Ok(out)
}

pub(crate) fn parse_az_pr_statuses_json(stdout: &str) -> Result<Vec<CheckStatus>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = extract_array_items(&value, "pullRequestStatuses")?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let ctx_obj = obj.get("context").and_then(Value::as_object);
        let genre = ctx_obj
            .and_then(|c| c.get("genre"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ctx_name = ctx_obj
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let name = match (genre.is_empty(), ctx_name.is_empty()) {
            (false, false) => format!("{genre}/{ctx_name}"),
            (true, false) => ctx_name.to_owned(),
            _ => obj
                .get("description")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("status")
                .to_owned(),
        };
        let raw_state = obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        let (state, bucket) = normalize_az_policy_status(raw_state);
        let url = obj
            .get("targetUrl")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let build_id = extract_build_id_from_url(&url);
        out.push(CheckStatus {
            name,
            state: state.to_owned(),
            bucket: bucket.to_owned(),
            url,
            job_id: build_id.clone(),
            run_id: build_id,
            required: None,
        });
    }
    Ok(out)
}

pub(crate) fn parse_az_reviewers_json(
    stdout: &str,
) -> Result<(Option<String>, Vec<ReviewEntry>), CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok((None, Vec::new()));
    }
    let value = parse_forge_json(trimmed)?;
    let items = extract_array_items(&value, "repos pr reviewer list")?;
    let mut reviews = Vec::new();
    let mut has_pending_required = false;

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let author = obj
            .get("uniqueName")
            .or_else(|| obj.get("displayName"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let vote = obj.get("vote").and_then(Value::as_i64).unwrap_or(0);
        let is_required = obj
            .get("isRequired")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let state = match vote {
            10 | 5 => "APPROVED",
            -10 | -5 => "CHANGES_REQUESTED",
            _ => {
                if is_required {
                    has_pending_required = true;
                }
                "PENDING"
            }
        };
        reviews.push(ReviewEntry {
            author,
            state: state.to_owned(),
            body: String::new(),
            submitted_at: String::new(),
        });
    }

    let decision = derive_decision_from_reviews(&reviews).or_else(|| {
        if has_pending_required {
            Some("REVIEW_REQUIRED".to_owned())
        } else {
            None
        }
    });

    Ok((decision, reviews))
}

fn is_az_system_comment(comment: &BTreeMap<String, Value>) -> bool {
    if comment
        .get("isDeleted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    match comment.get("commentType") {
        Some(val)
            if val
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("system")) =>
        {
            true
        }
        Some(val) if val.as_u64() == Some(2) => true,
        _ => false,
    }
}

fn is_az_thread_resolved(thread: &BTreeMap<String, Value>) -> bool {
    match thread.get("status") {
        Some(val) if val.as_str().is_some() => matches!(
            val.as_str()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "fixed" | "closed" | "wontfix" | "bydesign"
        ),
        Some(val) if val.as_u64().is_some() => {
            matches!(val.as_u64(), Some(2..=5))
        }
        _ => false,
    }
}

fn extract_az_comment_author(comment: &BTreeMap<String, Value>) -> String {
    comment
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("uniqueName").or_else(|| a.get("displayName")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub(crate) fn parse_az_threads_json(
    stdout: &str,
) -> Result<(Vec<TopLevelComment>, Vec<InlineThread>), CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let value = parse_forge_json(trimmed)?;
    let items = extract_array_items(&value, "pullRequestThreads")?;
    let mut comments = Vec::new();
    let mut threads = Vec::new();

    for item in items {
        let Some(thread_obj) = item.as_object() else {
            continue;
        };
        if thread_obj
            .get("isDeleted")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(raw_comments) = thread_obj.get("comments").and_then(Value::as_array) else {
            continue;
        };
        let visible: Vec<&BTreeMap<String, Value>> = raw_comments
            .iter()
            .filter_map(Value::as_object)
            .filter(|c| !is_az_system_comment(c))
            .collect();
        if visible.is_empty() {
            continue;
        }

        let thread_ctx = thread_obj.get("threadContext").and_then(Value::as_object);
        let file_path = thread_ctx
            .and_then(|ctx| ctx.get("filePath"))
            .and_then(Value::as_str)
            .map(|p| p.trim_start_matches('/').to_owned())
            .filter(|p| !p.is_empty());

        if let Some(path) = file_path {
            let line = thread_ctx
                .and_then(|ctx| {
                    ctx.get("rightFileStart")
                        .or_else(|| ctx.get("leftFileStart"))
                        .or_else(|| ctx.get("rightFileEnd"))
                        .or_else(|| ctx.get("leftFileEnd"))
                })
                .and_then(Value::as_object)
                .and_then(|pos| pos.get("line"))
                .and_then(Value::as_u64);
            let thread_id = thread_obj.get("id").and_then(extract_id_string);
            let is_resolved = is_az_thread_resolved(thread_obj);
            let inline_comments = visible
                .iter()
                .map(|c| InlineComment {
                    id: c.get("id").and_then(extract_id_string),
                    author: extract_az_comment_author(c),
                    body: c
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    created_at: c
                        .get("publishedDate")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                })
                .collect();
            threads.push(InlineThread {
                id: thread_id,
                path,
                line,
                is_resolved,
                comments: inline_comments,
            });
        } else {
            for c in visible {
                comments.push(TopLevelComment {
                    author: extract_az_comment_author(c),
                    body: c
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    created_at: c
                        .get("publishedDate")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                });
            }
        }
    }

    threads.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
    });

    Ok((comments, threads))
}

pub(crate) fn parse_az_reviews(
    reviewers_stdout: &str,
    threads_stdout: &str,
) -> Result<ReviewFeedback, CliError> {
    let (review_decision, reviews) = parse_az_reviewers_json(reviewers_stdout)?;
    let (comments, threads) = parse_az_threads_json(threads_stdout)?;
    Ok(ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads,
    })
}

pub(crate) fn parse_az_latest_iteration_id(stdout: &str) -> Result<u64, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "az pullRequestIterations returned empty output".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let items = extract_array_items(&value, "pullRequestIterations")?;
    items
        .iter()
        .filter_map(|item| item.as_object()?.get("id")?.as_u64())
        .max()
        .ok_or_else(|| {
            CliError::Forge("no pull request iterations found in Azure DevOps response".to_owned())
        })
}

pub(crate) fn parse_az_iteration_changes_to_diff(stdout: &str) -> Result<String, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with("diff --git") || trimmed.starts_with("--- ") {
        return Ok(stdout.to_owned());
    }
    let value = parse_forge_json(trimmed)?;
    let entries = value
        .as_object()
        .and_then(|obj| obj.get("changeEntries").or_else(|| obj.get("value")))
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .ok_or_else(|| {
            CliError::Forge("az pullRequestIterationChanges JSON missing changeEntries".to_owned())
        })?;

    let mut out = String::new();
    for entry in entries {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let path = obj
            .get("item")
            .and_then(Value::as_object)
            .and_then(|item| item.get("path"))
            .and_then(Value::as_str)
            .or_else(|| obj.get("originalPath").and_then(Value::as_str))
            .map(|p| p.trim_start_matches('/'))
            .unwrap_or_default();
        if path.is_empty() {
            continue;
        }
        let change_type = obj
            .get("changeType")
            .and_then(Value::as_str)
            .unwrap_or("edit")
            .to_ascii_lowercase();
        let _ = writeln!(out, "diff --git a/{path} b/{path}");
        match change_type.as_str() {
            "add" => {
                let _ = writeln!(out, "--- /dev/null");
                let _ = writeln!(out, "+++ b/{path}");
            }
            "delete" => {
                let _ = writeln!(out, "--- a/{path}");
                let _ = writeln!(out, "+++ /dev/null");
            }
            _ => {
                let _ = writeln!(out, "--- a/{path}");
                let _ = writeln!(out, "+++ b/{path}");
            }
        }
    }
    Ok(out)
}

pub(crate) fn parse_az_latest_build_log_id(stdout: &str) -> Result<u64, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "az build logs list returned empty output".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let items = extract_array_items(&value, "build logs")?;
    items
        .iter()
        .filter_map(|item| item.as_object()?.get("id")?.as_u64())
        .max()
        .ok_or_else(|| CliError::Forge("no build logs found in Azure DevOps response".to_owned()))
}

pub(crate) fn parse_az_build_log_content(stdout: &str) -> Result<String, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') && !trimmed.starts_with('"') {
        return Ok(stdout.to_owned());
    }
    let value = parse_forge_json(trimmed)?;
    if let Some(s) = value.as_str() {
        return Ok(s.to_owned());
    }
    let lines = extract_array_items(&value, "build log content")?;
    let mut out = String::new();
    for line in lines {
        if let Some(text) = line.as_str() {
            out.push_str(text);
            out.push('\n');
        }
    }
    Ok(out)
}

fn strip_heads_prefix(raw: &str) -> String {
    raw.strip_prefix("refs/heads/").unwrap_or(raw).to_owned()
}

fn normalize_az_status(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "active" => "OPEN".to_owned(),
        "completed" => "MERGED".to_owned(),
        "abandoned" => "CLOSED".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

pub(crate) fn parse_az_pr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("az repos pr list JSON was not an array".to_owned()))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("az repos pr list item was not an object".to_owned()))?;
        let number = obj
            .get("pullRequestId")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                CliError::Forge("az repos pr list item missing pullRequestId".to_owned())
            })?;
        let author = obj
            .get("createdBy")
            .and_then(Value::as_object)
            .and_then(|u| u.get("uniqueName").or_else(|| u.get("displayName")))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let head_oid = obj
            .get("lastMergeSourceCommit")
            .and_then(Value::as_object)
            .and_then(|c| c.get("commitId"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        out.push(ChangeRequestSummary {
            number,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state: normalize_az_status(
                obj.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("active"),
            ),
            author,
            base_ref: strip_heads_prefix(
                obj.get("targetRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            head_ref: strip_heads_prefix(
                obj.get("sourceRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            head_oid,
            url: obj
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body: obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok(out)
}

pub(crate) fn parse_az_pr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "az returned empty output for pull request view".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("az repos pr show JSON was not an object".to_owned()))?;
    let number = obj
        .get("pullRequestId")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("az repos pr show JSON missing pullRequestId".to_owned()))?;
    let author = obj
        .get("createdBy")
        .and_then(Value::as_object)
        .and_then(|u| u.get("uniqueName").or_else(|| u.get("displayName")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let head_oid = obj
        .get("lastMergeSourceCommit")
        .and_then(Value::as_object)
        .and_then(|c| c.get("commitId"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: normalize_az_status(
            obj.get("status")
                .and_then(Value::as_str)
                .unwrap_or("active"),
        ),
        author,
        base_ref: strip_heads_prefix(
            obj.get("targetRefName")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        head_ref: strip_heads_prefix(
            obj.get("sourceRefName")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        head_oid,
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
    })
}
