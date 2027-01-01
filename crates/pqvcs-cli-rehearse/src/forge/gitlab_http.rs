//! Native REST v4 HTTP transport for GitLab and self-hosted GitLab instances.

use pqvcs_cli_runtime::RemoteActionApproval;
use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::gitlab_parse::{parse_mr_checks_json, parse_mr_list_json, parse_mr_view_json};
use crate::forge::gitlab_reviews::{
    extract_gitlab_id, extract_gitlab_job_id_from_url, parse_gitlab_approvals_json,
    parse_gitlab_discussions_json,
};
use crate::forge::http::{
    api_base_override, fetch_paginated_link_array, git_checkout_head_branch, json_escape,
    parse_next_page_header, set_query_param, url_encode, ForgeHttpClient, JsonExt, MAX_LIST_LIMIT,
    MAX_PAGINATION_PAGES,
};
use crate::forge::{
    validate_branch_name, validate_line_number, validate_list_state, validate_pr_number,
    validate_review_path, validate_thread_id, ChangeRequestSummary, ChangeRequestView, CheckStatus,
    CloseChangeRequest, CreateChangeRequest, EditChangeRequest, ForgeStatus, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeOutcome, MergeRequestOptions, ReadyChangeRequest,
    ReopenChangeRequest, ResolveThreadRequest, ReviewAction, ReviewFeedback, ReviewRequest,
    ThreadReplyRequest,
};

pub(crate) fn host_for(target: &ForgeTarget) -> &str {
    target.host.as_deref().unwrap_or("gitlab.com")
}

fn project_api_base(target: &ForgeTarget) -> String {
    let root =
        api_base_override().unwrap_or_else(|| format!("https://{}/api/v4", host_for(target)));
    format!("{root}/projects/{}", url_encode(&target.repo))
}

pub(crate) fn list(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    state: &str,
    limit: usize,
    filters: &ListChangeRequestFilters,
) -> Result<Vec<ChangeRequestSummary>, CliError> {
    target.validate()?;
    validate_list_state(state)?;
    filters.validate()?;
    let api_state = match state {
        "open" => "opened",
        "closed" => "closed",
        "merged" => "merged",
        _ => "all",
    };
    let per_page = limit.clamp(1, 100);
    let mut url = format!(
        "{}/merge_requests?state={api_state}&per_page={per_page}",
        project_api_base(target)
    );
    if let Some(base) = filters.base.as_deref() {
        url.push_str(&format!("&target_branch={}", url_encode(base)));
    }
    if let Some(head) = filters.head.as_deref() {
        url.push_str(&format!("&source_branch={}", url_encode(head)));
    }
    if let Some(author) = filters.author.as_deref() {
        url.push_str(&format!("&author_username={}", url_encode(author)));
    }
    if let Some(search) = filters.search.as_deref() {
        url.push_str(&format!("&search={}", url_encode(search)));
    }
    let mut items = Vec::new();
    let mut next_url = Some(url);
    let mut pages = 0usize;
    while let Some(page_url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES || items.len() >= limit {
            break;
        }
        pages = pages.saturating_add(1);
        let resp = ForgeHttpClient.request(
            "GET",
            &page_url,
            Some(auth),
            None,
            None,
            Some("application/json"),
            &[],
        )?;
        resp.ensure_success("gitlab")?;
        let page_items = parse_mr_list_json(&resp.body)?;
        items.extend(page_items);
        if items.len() >= limit {
            break;
        }
        if let Some(next_page) = parse_next_page_header(&resp.headers) {
            next_url = Some(set_query_param(&page_url, "page", &next_page.to_string()));
        }
    }
    items.truncate(limit);
    Ok(items)
}

pub(crate) fn view(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<ChangeRequestView, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let url = format!("{}/merge_requests/{number}", project_api_base(target));
    let resp = ForgeHttpClient.request(
        "GET",
        &url,
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("gitlab")?;
    parse_mr_view_json(&resp.body)
}

pub(crate) fn diff(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<String, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let url = format!(
        "{}/merge_requests/{number}/changes",
        project_api_base(target)
    );
    let val = ForgeHttpClient.get_json(&url, Some(auth), &[], "gitlab")?;
    let mut out = String::new();
    if let Some(changes) = val.get("changes").and_then(Value::as_array) {
        for ch in changes {
            let old_p = ch.get("old_path").and_then(Value::as_str).unwrap_or("");
            let new_p = ch.get("new_path").and_then(Value::as_str).unwrap_or(old_p);
            let patch = ch.get("diff").and_then(Value::as_str).unwrap_or("");
            out.push_str(&format!("diff --git a/{old_p} b/{new_p}\n{patch}"));
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    Ok(out)
}

pub(crate) fn checkout(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
    working_dir: Option<&std::path::Path>,
) -> Result<(), CliError> {
    let mr = view(target, auth, number)?;
    git_checkout_head_branch(&mr.head_ref, working_dir)
}

pub(crate) fn checks(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
    required_only: bool,
) -> Result<Vec<CheckStatus>, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let base = project_api_base(target);
    let url = format!("{base}/merge_requests/{number}");
    let resp = ForgeHttpClient.request(
        "GET",
        &url,
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("gitlab")?;
    let mut checks = if let Ok(mr_val) = crate::forge::parse_forge_json(&resp.body)
        && let Some(pipeline) = mr_val
            .get("head_pipeline")
            .or_else(|| mr_val.get("pipeline"))
            .and_then(Value::as_object)
        && pipeline
            .get("jobs")
            .and_then(Value::as_array)
            .is_none_or(<[Value]>::is_empty)
        && let Some(pipeline_id) = extract_gitlab_id(pipeline)
    {
        let jobs_url = format!("{base}/pipelines/{pipeline_id}/jobs?per_page=100");
        match fetch_paginated_link_array(
            &ForgeHttpClient,
            &jobs_url,
            Some(auth),
            &[],
            "gitlab",
            MAX_LIST_LIMIT,
        ) {
            Ok(jobs) if !jobs.is_empty() => parse_gitlab_job_values(&jobs, &pipeline_id),
            _ => parse_mr_checks_json(&resp.body)?,
        }
    } else {
        parse_mr_checks_json(&resp.body)?
    };
    if required_only {
        checks.retain(|c| c.required != Some(false));
    }
    Ok(checks)
}

pub(crate) fn create(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &CreateChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<ChangeRequestView, CliError> {
    target.validate()?;
    validate_branch_name(&request.base_ref)?;
    validate_branch_name(&request.head_ref)?;
    let title = if request.draft && !request.title.starts_with("Draft:") {
        format!("Draft: {}", request.title)
    } else {
        request.title.clone()
    };
    let payload = format!(
        r#"{{"source_branch":{},"target_branch":{},"title":{},"description":{}}}"#,
        json_escape(&request.head_ref),
        json_escape(&request.base_ref),
        json_escape(&title),
        json_escape(&request.body)
    );
    let url = format!("{}/merge_requests", project_api_base(target));
    let resp = ForgeHttpClient.request(
        "POST",
        &url,
        Some(auth),
        Some(&payload),
        Some("application/json"),
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("gitlab")?;
    parse_mr_view_json(&resp.body)
}

pub(crate) fn edit(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &EditChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<ChangeRequestView, CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    if let Some(base_ref) = request.base_ref.as_deref() {
        validate_branch_name(base_ref)?;
    }
    let mut fields = Vec::new();
    if let Some(title) = request.title.as_deref() {
        fields.push(format!(r#""title":{}"#, json_escape(title)));
    }
    if let Some(body) = request.body.as_deref() {
        fields.push(format!(r#""description":{}"#, json_escape(body)));
    }
    if let Some(base_ref) = request.base_ref.as_deref() {
        fields.push(format!(r#""target_branch":{}"#, json_escape(base_ref)));
    }
    if !request.add_labels.is_empty() {
        fields.push(format!(
            r#""add_labels":{}"#,
            json_escape(&request.add_labels.join(","))
        ));
    }
    if !request.remove_labels.is_empty() {
        fields.push(format!(
            r#""remove_labels":{}"#,
            json_escape(&request.remove_labels.join(","))
        ));
    }
    if fields.is_empty() {
        return Err(CliError::Forge(
            "specify at least one of --title, --body, --base, --add-label, or --remove-label"
                .to_owned(),
        ));
    }
    let url = format!(
        "{}/merge_requests/{}",
        project_api_base(target),
        request.number
    );
    let payload = format!("{{{}}}", fields.join(","));
    let resp = ForgeHttpClient.request(
        "PUT",
        &url,
        Some(auth),
        Some(&payload),
        Some("application/json"),
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("gitlab")?;
    parse_mr_view_json(&resp.body)
}

pub(crate) fn close(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &CloseChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let base = project_api_base(target);
    if let Some(comment) = request.comment.as_deref()
        && !comment.is_empty()
    {
        let _ = ForgeHttpClient.post_json(
            &format!("{base}/merge_requests/{}/notes", request.number),
            Some(auth),
            &format!(r#"{{"body":{}}}"#, json_escape(comment)),
            &[],
            "gitlab",
        )?;
    }
    let _ = ForgeHttpClient.put_json(
        &format!("{base}/merge_requests/{}", request.number),
        Some(auth),
        r#"{"state_event":"close"}"#,
        &[],
        "gitlab",
    )?;
    Ok(())
}

pub(crate) fn reopen(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ReopenChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let base = project_api_base(target);
    let _ = ForgeHttpClient.put_json(
        &format!("{base}/merge_requests/{}", request.number),
        Some(auth),
        r#"{"state_event":"reopen"}"#,
        &[],
        "gitlab",
    )?;
    Ok(())
}

pub(crate) fn ready(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ReadyChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let mr = view(target, auth, request.number)?;
    let new_title = if request.undo {
        if mr.title.starts_with("Draft:") {
            mr.title
        } else {
            format!("Draft: {}", mr.title)
        }
    } else {
        mr.title
            .strip_prefix("Draft:")
            .or_else(|| mr.title.strip_prefix("WIP:"))
            .unwrap_or(&mr.title)
            .trim()
            .to_owned()
    };
    let _ = ForgeHttpClient.put_json(
        &format!(
            "{}/merge_requests/{}",
            project_api_base(target),
            request.number
        ),
        Some(auth),
        &format!(r#"{{"title":{}}}"#, json_escape(&new_title)),
        &[],
        "gitlab",
    )?;
    Ok(())
}

pub(crate) fn status(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    current_branch: Option<&str>,
) -> Result<ForgeStatus, CliError> {
    let open = list(
        target,
        auth,
        "open",
        50,
        &ListChangeRequestFilters::default(),
    )?;
    let current = current_branch.and_then(|b| open.iter().find(|mr| mr.head_ref == b).cloned());
    Ok(ForgeStatus {
        current_branch: current,
        created_by_you: open,
        review_requested: Vec::new(),
    })
}

pub(crate) fn review(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ReviewRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let comments = request.resolved_comments();
    for comment in &comments {
        validate_review_path(&comment.path)?;
        validate_line_number(comment.line)?;
    }
    let base = project_api_base(target);
    let total = comments.len();
    for (idx, comment) in comments.iter().enumerate() {
        let payload = format!(
            r#"{{"body":{},"position":{{"position_type":"text","new_path":{},"new_line":{}}}}}"#,
            json_escape(&comment.body),
            json_escape(&comment.path),
            comment.line
        );
        ForgeHttpClient
            .post_json(
                &format!("{base}/merge_requests/{}/discussions", request.number),
                Some(auth),
                &payload,
                &[],
                "gitlab",
            )
            .map_err(|err| {
                super::with_partial_review_context(
                    err,
                    idx,
                    total,
                    &format!("posting inline comment {}", idx.saturating_add(1)),
                )
            })?;
    }
    if let Some(body) = request.summary_body() {
        ForgeHttpClient
            .post_json(
                &format!("{base}/merge_requests/{}/notes", request.number),
                Some(auth),
                &format!(r#"{{"body":{}}}"#, json_escape(body)),
                &[],
                "gitlab",
            )
            .map_err(|err| {
                super::with_partial_review_context(
                    err,
                    total,
                    total,
                    "posting review summary comment",
                )
            })?;
    }
    match request.action {
        ReviewAction::Approve => {
            ForgeHttpClient
                .post_json(
                    &format!("{base}/merge_requests/{}/approve", request.number),
                    Some(auth),
                    "{}",
                    &[],
                    "gitlab",
                )
                .map_err(|err| {
                    super::with_partial_review_context(
                        err,
                        total,
                        total,
                        "submitting review verdict",
                    )
                })?;
        }
        ReviewAction::RequestChanges => {
            ForgeHttpClient
                .post_json(
                    &format!("{base}/merge_requests/{}/unapprove", request.number),
                    Some(auth),
                    "{}",
                    &[],
                    "gitlab",
                )
                .map_err(|err| {
                    super::with_partial_review_context(
                        err,
                        total,
                        total,
                        "submitting review verdict",
                    )
                })?;
        }
        ReviewAction::Comment => {}
    }
    Ok(())
}

pub(crate) fn reviews(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<ReviewFeedback, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let base = project_api_base(target);
    let approvals_resp = ForgeHttpClient.request(
        "GET",
        &format!("{base}/merge_requests/{number}/approvals"),
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    let approvals_json = if approvals_resp.is_success() {
        approvals_resp.body
    } else {
        "{}".to_owned()
    };
    let (review_decision, reviews) = parse_gitlab_approvals_json(&approvals_json)?;
    let mut comments = Vec::new();
    let mut threads = Vec::new();
    let mut next_url = Some(format!(
        "{base}/merge_requests/{number}/discussions?per_page=100"
    ));
    let mut pages = 0usize;
    while let Some(page_url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES
            || comments.len().saturating_add(threads.len()) >= MAX_LIST_LIMIT
        {
            break;
        }
        pages = pages.saturating_add(1);
        let disc_resp = ForgeHttpClient.request(
            "GET",
            &page_url,
            Some(auth),
            None,
            None,
            Some("application/json"),
            &[],
        )?;
        disc_resp.ensure_success("gitlab")?;
        let (page_comments, page_threads) = parse_gitlab_discussions_json(&disc_resp.body)?;
        comments.extend(page_comments);
        threads.extend(page_threads);
        if let Some(next_page) = parse_next_page_header(&disc_resp.headers) {
            next_url = Some(set_query_param(&page_url, "page", &next_page.to_string()));
        }
    }
    Ok(ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads,
    })
}

pub(crate) fn reply_thread(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ThreadReplyRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    validate_thread_id(&request.thread_id)?;
    let url = format!(
        "{}/merge_requests/{}/discussions/{}/notes",
        project_api_base(target),
        request.number,
        url_encode(&request.thread_id)
    );
    let payload = format!(r#"{{"body":{}}}"#, json_escape(&request.body));
    let _ = ForgeHttpClient.post_json(&url, Some(auth), &payload, &[], "gitlab")?;
    Ok(())
}

pub(crate) fn set_thread_resolved(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ResolveThreadRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    validate_thread_id(&request.thread_id)?;
    let url = format!(
        "{}/merge_requests/{}/discussions/{}",
        project_api_base(target),
        request.number,
        url_encode(&request.thread_id)
    );
    let payload = format!(
        r#"{{"resolved":{}}}"#,
        if request.resolved { "true" } else { "false" }
    );
    let _ = ForgeHttpClient.put_json(&url, Some(auth), &payload, &[], "gitlab")?;
    Ok(())
}

pub(crate) fn check_logs(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    check: &CheckStatus,
) -> Result<String, CliError> {
    let job_id = check.job_id.as_deref().ok_or_else(|| {
        CliError::Forge(format!(
            "cannot fetch logs for check '{}': no GitLab job ID available",
            check.name
        ))
    })?;
    let url = format!("{}/jobs/{job_id}/trace", project_api_base(target));
    ForgeHttpClient.get_text(&url, Some(auth), "text/plain", &[], "gitlab")
}

pub(crate) fn merge(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    options: &MergeRequestOptions,
    _approval: &RemoteActionApproval,
) -> Result<MergeOutcome, CliError> {
    target.validate()?;
    validate_pr_number(options.number)?;
    let url = format!(
        "{}/merge_requests/{}/merge",
        project_api_base(target),
        options.number
    );
    let squash = options.method == MergeMethod::Squash;
    let payload = format!(
        r#"{{"squash":{squash},"should_remove_source_branch":{},"merge_when_pipeline_succeeds":{}}}"#,
        options.delete_branch,
        options.auto || options.queue
    );
    let resp = ForgeHttpClient.put_json(&url, Some(auth), &payload, &[], "gitlab")?;
    let merged_immediately = resp
        .get("state")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("merged"));
    if merged_immediately {
        return Ok(MergeOutcome::Merged);
    }
    if options.queue {
        Ok(MergeOutcome::Queued)
    } else if options.auto {
        Ok(MergeOutcome::AutoMergeScheduled)
    } else {
        Ok(MergeOutcome::Merged)
    }
}

fn parse_gitlab_job_values(jobs: &[Value], pipeline_id: &str) -> Vec<CheckStatus> {
    let mut out = Vec::with_capacity(jobs.len());
    for job in jobs {
        let Some(job_obj) = job.as_object() else {
            continue;
        };
        let raw_state = job_obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let bucket = match raw_state.to_ascii_lowercase().as_str() {
            "success" | "passed" | "manual" => "pass",
            "failed" | "error" => "fail",
            "skipped" => "skipping",
            "canceled" | "cancelled" => "cancel",
            _ => "pending",
        };
        let url = job_obj
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let job_id = extract_gitlab_id(job_obj).or_else(|| extract_gitlab_job_id_from_url(&url));
        out.push(CheckStatus {
            name: job_obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("job")
                .to_owned(),
            state: raw_state.to_ascii_uppercase(),
            bucket: bucket.to_owned(),
            url,
            job_id,
            run_id: Some(pipeline_id.to_owned()),
            required: job_obj
                .get("allow_failure")
                .and_then(Value::as_bool)
                .map(|allow_failure| !allow_failure),
        });
    }
    out
}
