//! GitLab review/approval and discussion fetching and JSON parsing helpers.

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::{
    parse_forge_json, CheckStatus, ForgeTarget, InlineComment, InlineThread, ResolveThreadRequest,
    ReviewEntry, ReviewFeedback, ThreadReplyRequest, TopLevelComment,
};

pub(crate) fn build_approvals_api_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let encoded_repo = target.repo.replace('/', "%2F");
    args.push(format!(
        "projects/{encoded_repo}/merge_requests/{number}/approvals"
    ));
    args
}

pub(crate) fn build_discussions_api_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let encoded_repo = target.repo.replace('/', "%2F");
    args.push(format!(
        "projects/{encoded_repo}/merge_requests/{number}/discussions"
    ));
    args
}

pub(crate) fn build_reply_thread_args(
    target: &ForgeTarget,
    request: &ThreadReplyRequest,
) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let encoded_repo = target.repo.replace('/', "%2F");
    args.extend([
        format!(
            "projects/{encoded_repo}/merge_requests/{}/discussions/{}/notes",
            request.number, request.thread_id
        ),
        "--method".to_owned(),
        "POST".to_owned(),
        "-f".to_owned(),
        format!("body={}", request.body),
    ]);
    args
}

pub(crate) fn build_resolve_thread_args(
    target: &ForgeTarget,
    request: &ResolveThreadRequest,
) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let encoded_repo = target.repo.replace('/', "%2F");
    let resolved_value = if request.resolved { "true" } else { "false" };
    args.extend([
        format!(
            "projects/{encoded_repo}/merge_requests/{}/discussions/{}",
            request.number, request.thread_id
        ),
        "--method".to_owned(),
        "PUT".to_owned(),
        "-F".to_owned(),
        format!("resolved={resolved_value}"),
    ]);
    args
}

pub(crate) fn build_job_trace_args(target: &ForgeTarget, job_id: &str) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let encoded_repo = target.repo.replace('/', "%2F");
    args.push(format!("projects/{encoded_repo}/jobs/{job_id}/trace"));
    args
}

pub(crate) fn parse_gitlab_reviews(
    approvals_stdout: &str,
    discussions_stdout: &str,
) -> Result<ReviewFeedback, CliError> {
    let (review_decision, reviews) = parse_gitlab_approvals_json(approvals_stdout)?;
    let (comments, threads) = parse_gitlab_discussions_json(discussions_stdout)?;
    Ok(ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads,
    })
}

pub(crate) fn parse_gitlab_approvals_json(
    stdout: &str,
) -> Result<(Option<String>, Vec<ReviewEntry>), CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok((None, Vec::new()));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("glab api approvals JSON was not an object".to_owned()))?;

    let mut reviews = Vec::new();
    if let Some(approved_by) = obj.get("approved_by").and_then(Value::as_array) {
        for entry in approved_by {
            let Some(entry_obj) = entry.as_object() else {
                continue;
            };
            let user_obj = entry_obj
                .get("user")
                .and_then(Value::as_object)
                .unwrap_or(entry_obj);
            let author = user_obj
                .get("username")
                .or_else(|| user_obj.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            reviews.push(ReviewEntry {
                author,
                state: "APPROVED".to_owned(),
                body: String::new(),
                submitted_at: entry_obj
                    .get("created_at")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let approved_flag = obj.get("approved").and_then(Value::as_bool);
    let approvals_left = obj.get("approvals_left").and_then(Value::as_u64);
    let decision = match (approved_flag, approvals_left) {
        (Some(true), _) => Some("APPROVED".to_owned()),
        (Some(false), _) => Some("REVIEW_REQUIRED".to_owned()),
        (None, Some(0)) if !reviews.is_empty() => Some("APPROVED".to_owned()),
        (None, Some(n)) if n > 0 => Some("REVIEW_REQUIRED".to_owned()),
        _ if !reviews.is_empty() => Some("APPROVED".to_owned()),
        _ => None,
    };

    Ok((decision, reviews))
}

pub(crate) fn parse_gitlab_discussions_json(
    stdout: &str,
) -> Result<(Vec<TopLevelComment>, Vec<InlineThread>), CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let value = parse_forge_json(trimmed)?;
    let discussions = value
        .as_array()
        .ok_or_else(|| CliError::Forge("glab api discussions JSON was not an array".to_owned()))?;

    let mut comments = Vec::new();
    let mut threads = Vec::new();

    for discussion in discussions {
        let Some(disc_obj) = discussion.as_object() else {
            continue;
        };
        let Some(notes) = disc_obj.get("notes").and_then(Value::as_array) else {
            continue;
        };

        let non_system: Vec<&std::collections::BTreeMap<String, Value>> = notes
            .iter()
            .filter_map(Value::as_object)
            .filter(|note| !note.get("system").and_then(Value::as_bool).unwrap_or(false))
            .collect();
        if non_system.is_empty() {
            continue;
        }

        let position = non_system
            .iter()
            .find_map(|note| note.get("position").and_then(Value::as_object));
        if let Some(pos) = position {
            let path = pos
                .get("new_path")
                .or_else(|| pos.get("old_path"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let line = pos
                .get("new_line")
                .and_then(Value::as_u64)
                .or_else(|| pos.get("old_line").and_then(Value::as_u64));
            let resolvable_notes: Vec<&&std::collections::BTreeMap<String, Value>> = non_system
                .iter()
                .filter(|note| {
                    note.get("resolvable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
                .collect();
            let is_resolved = if !resolvable_notes.is_empty() {
                resolvable_notes.iter().all(|note| {
                    note.get("resolved")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
            } else {
                non_system
                    .first()
                    .and_then(|note| note.get("resolved").and_then(Value::as_bool))
                    .unwrap_or(false)
            };
            let discussion_id = extract_gitlab_id(disc_obj);
            let thread_comments = non_system
                .iter()
                .map(|note| InlineComment {
                    id: extract_gitlab_id(note),
                    author: extract_gitlab_author(note),
                    body: note
                        .get("body")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    created_at: note
                        .get("created_at")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                })
                .collect();
            threads.push(InlineThread {
                id: discussion_id,
                path,
                line,
                is_resolved,
                comments: thread_comments,
            });
        } else {
            for note in non_system {
                comments.push(TopLevelComment {
                    author: extract_gitlab_author(note),
                    body: note
                        .get("body")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    created_at: note
                        .get("created_at")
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

fn extract_gitlab_author(note: &std::collections::BTreeMap<String, Value>) -> String {
    note.get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("username").or_else(|| a.get("name")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub(crate) fn extract_gitlab_id(obj: &std::collections::BTreeMap<String, Value>) -> Option<String> {
    let val = obj.get("id")?;
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    } else if let Some(n) = val.as_u64() {
        return Some(n.to_string());
    }
    None
}

pub(crate) fn extract_gitlab_job_id_from_url(url: &str) -> Option<String> {
    let trimmed = url.split(['?', '#']).next().unwrap_or(url);
    let segments: Vec<&str> = trimmed.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "jobs"
            && let Some(candidate) = segments.get(idx.saturating_add(1))
            && !candidate.is_empty()
            && candidate.bytes().all(|b| b.is_ascii_digit())
            && candidate.bytes().any(|b| b != b'0')
        {
            return Some((*candidate).to_owned());
        }
    }
    None
}

fn normalize_gitlab_check_bucket(status: &str) -> String {
    match status.to_ascii_lowercase().as_str() {
        "success" | "passed" | "manual" => "pass".to_owned(),
        "failed" | "error" => "fail".to_owned(),
        "skipped" => "skipping".to_owned(),
        "canceled" | "cancelled" => "cancel".to_owned(),
        _ => "pending".to_owned(),
    }
}

pub(crate) fn parse_mr_checks_json(stdout: &str) -> Result<Vec<CheckStatus>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("glab mr view JSON was not an object".to_owned()))?;
    let pipeline = obj
        .get("head_pipeline")
        .or_else(|| obj.get("pipeline"))
        .and_then(Value::as_object);
    let Some(pipeline) = pipeline else {
        return Ok(Vec::new());
    };

    let pipeline_id = extract_gitlab_id(pipeline);
    if let Some(jobs) = pipeline.get("jobs").and_then(Value::as_array)
        && !jobs.is_empty()
    {
        let mut checks = Vec::with_capacity(jobs.len());
        for job in jobs {
            let Some(job_obj) = job.as_object() else {
                continue;
            };
            let raw_state = job_obj
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let url = job_obj
                .get("web_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let job_id =
                extract_gitlab_id(job_obj).or_else(|| extract_gitlab_job_id_from_url(&url));
            checks.push(CheckStatus {
                name: job_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("job")
                    .to_owned(),
                state: raw_state.to_ascii_uppercase(),
                bucket: normalize_gitlab_check_bucket(raw_state),
                url,
                job_id,
                run_id: pipeline_id.clone(),
            });
        }
        return Ok(checks);
    }

    let raw_state = pipeline
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let name = match pipeline.get("id").and_then(Value::as_u64) {
        Some(id) => format!("pipeline #{id}"),
        None => "pipeline".to_owned(),
    };
    Ok(vec![CheckStatus {
        name,
        state: raw_state.to_ascii_uppercase(),
        bucket: normalize_gitlab_check_bucket(raw_state),
        url: pipeline
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        job_id: None,
        run_id: pipeline_id,
    }])
}
