//! Native REST 7.1 HTTP transport for Azure DevOps Repos (in-memory, zero temp files).

use pqvcs_cli_runtime::RemoteActionApproval;

use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::azure::split_azdo_repo;
use crate::forge::azure_api::{
    inline_thread_payload, reply_thread_payload, resolve_thread_payload, top_level_thread_payload,
};
use crate::forge::azure_parse::{
    extract_build_id_from_url, parse_az_build_log_content, parse_az_iteration_changes_to_diff,
    parse_az_latest_build_log_id, parse_az_latest_iteration_id, parse_az_pr_list_json,
    parse_az_pr_statuses_json, parse_az_pr_view_json, parse_az_reviewers_json,
    parse_az_threads_json,
};
use crate::forge::http::{
    api_base_override, git_checkout_head_branch, json_escape, set_query_param, url_encode,
    ForgeHttpClient, MAX_LIST_LIMIT, MAX_PAGINATION_PAGES,
};
use crate::forge::http_paginate::extract_continuation_token;
use crate::forge::{
    derive_decision_from_reviews, require_capability, validate_branch_name, validate_line_number,
    validate_list_state, validate_pr_number, validate_review_path, validate_thread_id,
    ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest,
    EditChangeRequest, ForgeKind, ForgeStatus, ForgeTarget, ListChangeRequestFilters, MergeMethod,
    MergeOutcome, MergeRequestOptions, ReadyChangeRequest, ReopenChangeRequest,
    ResolveThreadRequest, ReviewAction, ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

const API_VER: &str = "api-version=7.1";

pub(crate) fn host_for(target: &ForgeTarget) -> &str {
    target.host.as_deref().unwrap_or("dev.azure.com")
}

fn project_api_base(target: &ForgeTarget) -> Result<(String, String), CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    let root = api_base_override().unwrap_or(org_url);
    Ok((format!("{root}/{}", url_encode(&project)), repo))
}

fn repo_api_base(target: &ForgeTarget) -> Result<String, CliError> {
    let (proj_base, repo) = project_api_base(target)?;
    Ok(format!(
        "{proj_base}/_apis/git/repositories/{}",
        url_encode(&repo)
    ))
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
    let base = repo_api_base(target)?;
    let status = match state {
        "open" => "active",
        "closed" => "abandoned",
        "merged" => "completed",
        _ => "all",
    };
    let page_size = limit.clamp(1, 100);
    let mut base_url =
        format!("{base}/pullrequests?searchCriteria.status={status}&$top={page_size}&{API_VER}");
    if let Some(base_ref) = filters.base.as_deref() {
        base_url.push_str(&format!(
            "&searchCriteria.targetRefName={}",
            url_encode(&format!("refs/heads/{base_ref}"))
        ));
    }
    if let Some(head_ref) = filters.head.as_deref() {
        base_url.push_str(&format!(
            "&searchCriteria.sourceRefName={}",
            url_encode(&format!("refs/heads/{head_ref}"))
        ));
    }
    let mut items = Vec::new();
    let mut next_url = Some(base_url.clone());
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
        resp.ensure_success("azure-devops")?;
        let page_items = parse_az_pr_list_json(&resp.body)?;
        let page_len = page_items.len();
        items.extend(page_items);
        if items.len() >= limit || page_len == 0 {
            break;
        }
        if let Some(token) = extract_continuation_token(&resp.headers) {
            next_url = Some(set_query_param(&page_url, "continuationToken", &token));
        } else if page_len >= page_size {
            next_url = Some(set_query_param(
                &base_url,
                "$skip",
                &items.len().to_string(),
            ));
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
    let base = repo_api_base(target)?;
    let url = format!("{base}/pullrequests/{number}?{API_VER}");
    let resp = ForgeHttpClient.request(
        "GET",
        &url,
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("azure-devops")?;
    parse_az_pr_view_json(&resp.body)
}

pub(crate) fn diff(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<String, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let base = repo_api_base(target)?;
    let iters_resp = ForgeHttpClient.request(
        "GET",
        &format!("{base}/pullrequests/{number}/iterations?{API_VER}"),
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    iters_resp.ensure_success("azure-devops")?;
    let iter_id = parse_az_latest_iteration_id(&iters_resp.body)?;
    let changes_resp = ForgeHttpClient.request(
        "GET",
        &format!("{base}/pullrequests/{number}/iterations/{iter_id}/changes?{API_VER}"),
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    changes_resp.ensure_success("azure-devops")?;
    parse_az_iteration_changes_to_diff(&changes_resp.body)
}

pub(crate) fn checkout(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
    working_dir: Option<&std::path::Path>,
) -> Result<(), CliError> {
    let pr = view(target, auth, number)?;
    git_checkout_head_branch(&pr.head_ref, working_dir)
}

pub(crate) fn checks(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
    required_only: bool,
) -> Result<Vec<CheckStatus>, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let base = repo_api_base(target)?;
    let mut checks = Vec::new();
    let mut next_url = Some(format!("{base}/pullrequests/{number}/statuses?{API_VER}"));
    let mut pages = 0usize;
    while let Some(page_url) = next_url.take() {
        if pages >= MAX_PAGINATION_PAGES || checks.len() >= MAX_LIST_LIMIT {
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
        resp.ensure_success("azure-devops")?;
        checks.extend(parse_az_pr_statuses_json(&resp.body)?);
        if checks.len() >= MAX_LIST_LIMIT {
            break;
        }
        if let Some(token) = extract_continuation_token(&resp.headers) {
            next_url = Some(set_query_param(&page_url, "continuationToken", &token));
        }
    }
    checks.truncate(MAX_LIST_LIMIT);
    if required_only {
        checks.retain(|c| c.required == Some(true));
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
    let base = repo_api_base(target)?;
    let url = format!("{base}/pullrequests?{API_VER}");
    let payload = format!(
        r#"{{"sourceRefName":{},"targetRefName":{},"title":{},"description":{},"isDraft":{}}}"#,
        json_escape(&format!("refs/heads/{}", request.head_ref)),
        json_escape(&format!("refs/heads/{}", request.base_ref)),
        json_escape(&request.title),
        json_escape(&request.body),
        if request.draft { "true" } else { "false" }
    );
    let resp = ForgeHttpClient.request(
        "POST",
        &url,
        Some(auth),
        Some(&payload),
        Some("application/json"),
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("azure-devops")?;
    parse_az_pr_view_json(&resp.body)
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
        fields.push(format!(
            r#""targetRefName":{}"#,
            json_escape(&format!("refs/heads/{base_ref}"))
        ));
    }
    if fields.is_empty() {
        return Err(CliError::Forge(
            "specify at least one of --title, --body, or --base".to_owned(),
        ));
    }
    let base = repo_api_base(target)?;
    let url = format!("{base}/pullrequests/{}?{API_VER}", request.number);
    let payload = format!("{{{}}}", fields.join(","));
    let resp = ForgeHttpClient.request(
        "PATCH",
        &url,
        Some(auth),
        Some(&payload),
        Some("application/json"),
        Some("application/json"),
        &[],
    )?;
    resp.ensure_success("azure-devops")?;
    parse_az_pr_view_json(&resp.body)
}

pub(crate) fn close(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &CloseChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let base = repo_api_base(target)?;
    if let Some(comment) = request.comment.as_deref()
        && !comment.is_empty()
    {
        let _ = ForgeHttpClient.post_json(
            &format!("{base}/pullrequests/{}/threads?{API_VER}", request.number),
            Some(auth),
            &top_level_thread_payload(comment),
            &[],
            "azure-devops",
        )?;
    }
    let _ = ForgeHttpClient.patch_json(
        &format!("{base}/pullrequests/{}?{API_VER}", request.number),
        Some(auth),
        r#"{"status":"abandoned"}"#,
        &[],
        "azure-devops",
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
    let base = repo_api_base(target)?;
    let _ = ForgeHttpClient.patch_json(
        &format!("{base}/pullrequests/{}?{API_VER}", request.number),
        Some(auth),
        r#"{"status":"active"}"#,
        &[],
        "azure-devops",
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
    let base = repo_api_base(target)?;
    let payload = format!(
        r#"{{"isDraft":{}}}"#,
        if request.undo { "true" } else { "false" }
    );
    let _ = ForgeHttpClient.patch_json(
        &format!("{base}/pullrequests/{}?{API_VER}", request.number),
        Some(auth),
        &payload,
        &[],
        "azure-devops",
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
    let current = current_branch.and_then(|b| open.iter().find(|pr| pr.head_ref == b).cloned());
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
    let base = repo_api_base(target)?;
    let total = comments.len();
    for (idx, comment) in comments.iter().enumerate() {
        let payload = inline_thread_payload(&comment.path, comment.line, &comment.body);
        ForgeHttpClient
            .post_json(
                &format!("{base}/pullrequests/{}/threads?{API_VER}", request.number),
                Some(auth),
                &payload,
                &[],
                "azure-devops",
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
        let payload = top_level_thread_payload(body);
        ForgeHttpClient
            .post_json(
                &format!("{base}/pullrequests/{}/threads?{API_VER}", request.number),
                Some(auth),
                &payload,
                &[],
                "azure-devops",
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
    let vote = match request.action {
        ReviewAction::Approve => Some(10),
        ReviewAction::RequestChanges => Some(-10),
        ReviewAction::Comment => None,
    };
    if let Some(v) = vote {
        ForgeHttpClient
            .put_json(
                &format!(
                    "{base}/pullrequests/{}/reviewers/me?{API_VER}",
                    request.number
                ),
                Some(auth),
                &format!(r#"{{"vote":{v}}}"#),
                &[],
                "azure-devops",
            )
            .map_err(|err| {
                super::with_partial_review_context(err, total, total, "submitting review verdict")
            })?;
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
    let base = repo_api_base(target)?;
    let mut reviews = Vec::new();
    let mut decision: Option<String> = None;
    let mut next_rev_url = Some(format!("{base}/pullrequests/{number}/reviewers?{API_VER}"));
    let mut rev_pages = 0usize;
    while let Some(page_url) = next_rev_url.take() {
        if rev_pages >= MAX_PAGINATION_PAGES || reviews.len() >= MAX_LIST_LIMIT {
            break;
        }
        rev_pages = rev_pages.saturating_add(1);
        let rev_resp = ForgeHttpClient.request(
            "GET",
            &page_url,
            Some(auth),
            None,
            None,
            Some("application/json"),
            &[],
        )?;
        if !rev_resp.is_success() {
            break;
        }
        let (page_decision, page_reviews) = parse_az_reviewers_json(&rev_resp.body)?;
        if decision.is_none() {
            decision = page_decision;
        }
        reviews.extend(page_reviews);
        if let Some(token) = extract_continuation_token(&rev_resp.headers) {
            next_rev_url = Some(set_query_param(&page_url, "continuationToken", &token));
        }
    }
    reviews.truncate(MAX_LIST_LIMIT);
    let review_decision = derive_decision_from_reviews(&reviews).or(decision);

    let mut comments = Vec::new();
    let mut threads = Vec::new();
    let mut next_thread_url = Some(format!("{base}/pullrequests/{number}/threads?{API_VER}"));
    let mut thread_pages = 0usize;
    while let Some(page_url) = next_thread_url.take() {
        if thread_pages >= MAX_PAGINATION_PAGES
            || comments.len().saturating_add(threads.len()) >= MAX_LIST_LIMIT
        {
            break;
        }
        thread_pages = thread_pages.saturating_add(1);
        let threads_resp = ForgeHttpClient.request(
            "GET",
            &page_url,
            Some(auth),
            None,
            None,
            Some("application/json"),
            &[],
        )?;
        threads_resp.ensure_success("azure-devops")?;
        let (page_comments, page_threads) = parse_az_threads_json(&threads_resp.body)?;
        comments.extend(page_comments);
        threads.extend(page_threads);
        if let Some(token) = extract_continuation_token(&threads_resp.headers) {
            next_thread_url = Some(set_query_param(&page_url, "continuationToken", &token));
        }
    }
    threads.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
    });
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
    let base = repo_api_base(target)?;
    let payload = reply_thread_payload(&request.body);
    let _ = ForgeHttpClient.post_json(
        &format!(
            "{base}/pullrequests/{}/threads/{}/comments?{API_VER}",
            request.number, request.thread_id
        ),
        Some(auth),
        &payload,
        &[],
        "azure-devops",
    )?;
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
    let base = repo_api_base(target)?;
    let payload = resolve_thread_payload(request.resolved);
    let _ = ForgeHttpClient.patch_json(
        &format!(
            "{base}/pullrequests/{}/threads/{}?{API_VER}",
            request.number, request.thread_id
        ),
        Some(auth),
        &payload,
        &[],
        "azure-devops",
    )?;
    Ok(())
}

pub(crate) fn check_logs(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    check: &CheckStatus,
) -> Result<String, CliError> {
    let build_id = check
        .job_id
        .as_deref()
        .map(ToOwned::to_owned)
        .or_else(|| extract_build_id_from_url(&check.url))
        .ok_or_else(|| {
            CliError::Forge(format!(
                "cannot fetch logs for check '{}': no Azure Pipelines build ID available",
                check.name
            ))
        })?;
    let (proj_base, _) = project_api_base(target)?;
    let logs_resp = ForgeHttpClient.request(
        "GET",
        &format!("{proj_base}/_apis/build/builds/{build_id}/logs?{API_VER}"),
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    logs_resp.ensure_success("azure-devops")?;
    let log_id = parse_az_latest_build_log_id(&logs_resp.body)?;
    let content_resp = ForgeHttpClient.request(
        "GET",
        &format!("{proj_base}/_apis/build/builds/{build_id}/logs/{log_id}?{API_VER}"),
        Some(auth),
        None,
        None,
        Some("application/json"),
        &[],
    )?;
    content_resp.ensure_success("azure-devops")?;
    parse_az_build_log_content(&content_resp.body)
}

pub(crate) fn merge(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    options: &MergeRequestOptions,
    _approval: &RemoteActionApproval,
) -> Result<MergeOutcome, CliError> {
    target.validate()?;
    validate_pr_number(options.number)?;
    if options.queue {
        require_capability(ForgeKind::AzureDevOps, false, "merge queue")?;
    }
    let base = repo_api_base(target)?;
    let strategy = match options.method {
        MergeMethod::Merge => "noFastForward",
        MergeMethod::Squash => "squash",
        MergeMethod::Rebase => "rebase",
    };
    let payload = format!(
        r#"{{"status":"completed","completionOptions":{{"mergeStrategy":"{strategy}","deleteSourceBranch":{}}}}}"#,
        if options.delete_branch {
            "true"
        } else {
            "false"
        }
    );
    let _ = ForgeHttpClient.patch_json(
        &format!("{base}/pullrequests/{}?{API_VER}", options.number),
        Some(auth),
        &payload,
        &[],
        "azure-devops",
    )?;
    Ok(MergeOutcome::Merged)
}
