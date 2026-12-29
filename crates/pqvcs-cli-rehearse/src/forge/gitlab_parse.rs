//! JSON response parsers for `glab` CLI outputs.

use pqvcs_kernel::json::JsonValue as Value;

use super::gitlab_reviews::{extract_gitlab_id, extract_gitlab_job_id_from_url};
use super::{parse_forge_json, ChangeRequestSummary, ChangeRequestView, CheckStatus};
use crate::error::CliError;

pub(crate) fn normalize_gitlab_state(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "opened" | "open" => "OPEN".to_owned(),
        "closed" => "CLOSED".to_owned(),
        "merged" => "MERGED".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

pub(crate) fn parse_mr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("glab mr list JSON was not an array".to_owned()))?;
    let mut mrs = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("glab mr list element was not an object".to_owned()))?;
        let number = obj
            .get("iid")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Forge("glab mr list item missing iid".to_owned()))?;
        let author = obj
            .get("author")
            .and_then(Value::as_object)
            .and_then(|a| a.get("username"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let state =
            normalize_gitlab_state(obj.get("state").and_then(Value::as_str).unwrap_or("opened"));
        let head_oid = obj
            .get("sha")
            .and_then(Value::as_str)
            .or_else(|| {
                obj.get("diff_refs")
                    .and_then(Value::as_object)
                    .and_then(|d| d.get("head_sha"))
                    .and_then(Value::as_str)
            })
            .unwrap_or_default()
            .to_ascii_lowercase();
        mrs.push(ChangeRequestSummary {
            number,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state,
            author,
            base_ref: obj
                .get("target_branch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_ref: obj
                .get("source_branch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_oid,
            url: obj
                .get("web_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body: obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok(mrs)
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
                required: job_obj
                    .get("allow_failure")
                    .and_then(Value::as_bool)
                    .map(|allow_failure| !allow_failure),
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
        required: None,
    }])
}

pub(crate) fn parse_mr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "glab returned empty output for mr view".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("glab mr view JSON was not an object".to_owned()))?;
    let number = obj
        .get("iid")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("glab mr view JSON missing iid".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("username"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let state =
        normalize_gitlab_state(obj.get("state").and_then(Value::as_str).unwrap_or("opened"));
    let head_oid = obj
        .get("sha")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("diff_refs")
                .and_then(Value::as_object)
                .and_then(|d| d.get("head_sha"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_draft = obj
        .get("draft")
        .and_then(Value::as_bool)
        .or_else(|| obj.get("work_in_progress").and_then(Value::as_bool))
        .unwrap_or(false);
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state,
        author,
        base_ref: obj
            .get("target_branch")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("source_branch")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid,
        url: obj
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft,
    })
}
