//! Native REST v1 HTTP transport for Gitea and Forgejo.

use pqvcs_cli_runtime::RemoteActionApproval;
use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::http::{
    api_base_override, fetch_paginated_link_array, git_checkout_head_branch, json_escape,
    parse_link_next, parse_next_page_header, set_query_param, ForgeHttpClient, JsonExt,
    MAX_LIST_LIMIT, MAX_PAGINATION_PAGES,
};
use crate::forge::http_paginate::resolve_relative_url;
use crate::forge::{
    derive_decision_from_reviews, validate_branch_name, validate_line_number, validate_list_state,
    validate_pr_number, validate_review_path, validate_thread_id, ChangeRequestSummary,
    ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest, EditChangeRequest,
    ForgeKind, ForgeStatus, ForgeTarget, InlineComment, InlineThread, ListChangeRequestFilters,
    MergeMethod, MergeOutcome, MergeRequestOptions, ReadyChangeRequest, ReopenChangeRequest,
    ResolveThreadRequest, ReviewAction, ReviewEntry, ReviewFeedback, ReviewRequest,
    SummaryFilterOptions, ThreadReplyRequest, TopLevelComment,
};

pub(crate) fn default_host(kind: ForgeKind) -> &'static str {
    match kind {
        ForgeKind::Forgejo => "codeberg.org",
        _ => "gitea.com",
    }
}

pub(crate) fn host_for(kind: ForgeKind, target: &ForgeTarget) -> &str {
    target.host.as_deref().unwrap_or_else(|| default_host(kind))
}

pub(crate) fn repo_api_base(kind: ForgeKind, target: &ForgeTarget) -> String {
    let root =
        api_base_override().unwrap_or_else(|| format!("https://{}/api/v1", host_for(kind, target)));
    format!("{root}/repos/{}", target.repo)
}

pub(crate) fn list(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    state: &str,
    limit: usize,
    filters: &ListChangeRequestFilters,
) -> Result<Vec<ChangeRequestSummary>, CliError> {
    target.validate()?;
    validate_list_state(state)?;
    filters.validate()?;
    let base = repo_api_base(kind, target);
    let api_state = match state {
        "open" => "open",
        "closed" | "merged" => "closed",
        _ => "all",
    };
    let per_page = limit.clamp(1, 50);
    let url = format!("{base}/pulls?state={api_state}&limit={per_page}&page=1");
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
        let val = resp.json(kind.as_str())?;
        let mut page_items = parse_gitea_pr_list(&val);
        if state == "merged" {
            page_items.retain(|i| i.state == "MERGED");
        } else if state == "closed" {
            page_items.retain(|i| i.state == "CLOSED");
        }
        filters.apply_to_summaries(&mut page_items, SummaryFilterOptions::STANDARD);
        items.extend(page_items);
        if items.len() >= limit {
            break;
        }
        if let Some(link) = parse_link_next(&resp.headers) {
            next_url = Some(resolve_relative_url(&page_url, &link)?);
        } else if let Some(next_page) = parse_next_page_header(&resp.headers) {
            next_url = Some(set_query_param(&page_url, "page", &next_page.to_string()));
        }
    }
    items.truncate(limit);
    Ok(items)
}

pub(crate) fn view(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<ChangeRequestView, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let url = format!("{}/pulls/{number}", repo_api_base(kind, target));
    let val = ForgeHttpClient.get_json(&url, Some(auth), &[], kind.as_str())?;
    Ok(parse_gitea_pr_view(&val))
}

pub(crate) fn diff(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<String, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let url = format!("{}/pulls/{number}.diff", repo_api_base(kind, target));
    ForgeHttpClient.get_text(&url, Some(auth), "text/plain", &[], kind.as_str())
}

pub(crate) fn checkout(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
    working_dir: Option<&std::path::Path>,
) -> Result<(), CliError> {
    let pr = view(kind, target, auth, number)?;
    git_checkout_head_branch(&pr.head_ref, working_dir)
}

pub(crate) fn checks(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
    required_only: bool,
) -> Result<Vec<CheckStatus>, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let pr = view(kind, target, auth, number)?;
    if pr.head_oid.is_empty() {
        return Ok(Vec::new());
    }
    let url = format!(
        "{}/commits/{}/statuses",
        repo_api_base(kind, target),
        pr.head_oid
    );
    let statuses = fetch_paginated_link_array(
        &ForgeHttpClient,
        &url,
        Some(auth),
        &[],
        kind.as_str(),
        MAX_LIST_LIMIT,
    )?;
    let mut checks = parse_gitea_statuses(&Value::Array(statuses));
    if required_only {
        checks.retain(|c| c.required == Some(true));
    }
    Ok(checks)
}

pub(crate) fn create(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &CreateChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<ChangeRequestView, CliError> {
    target.validate()?;
    validate_branch_name(&request.base_ref)?;
    validate_branch_name(&request.head_ref)?;
    let title = if request.draft && !request.title.starts_with("WIP:") {
        format!("WIP: {}", request.title)
    } else {
        request.title.clone()
    };
    let mut fields = vec![
        format!(r#""title":{}"#, json_escape(&title)),
        format!(r#""body":{}"#, json_escape(&request.body)),
        format!(r#""head":{}"#, json_escape(&request.head_ref)),
        format!(r#""base":{}"#, json_escape(&request.base_ref)),
    ];
    if !request.assignees.is_empty() {
        let arr: Vec<String> = request.assignees.iter().map(|a| json_escape(a)).collect();
        fields.push(format!(r#""assignees":[{}]"#, arr.join(",")));
    }
    let payload = format!("{{{}}}", fields.join(","));
    let url = format!("{}/pulls", repo_api_base(kind, target));
    let val = ForgeHttpClient.post_json(&url, Some(auth), &payload, &[], kind.as_str())?;
    Ok(parse_gitea_pr_view(&val))
}

pub(crate) fn edit(
    kind: ForgeKind,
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
        fields.push(format!(r#""body":{}"#, json_escape(body)));
    }
    if let Some(base_ref) = request.base_ref.as_deref() {
        fields.push(format!(r#""base":{}"#, json_escape(base_ref)));
    }
    if !request.add_assignees.is_empty() {
        let arr: Vec<String> = request
            .add_assignees
            .iter()
            .map(|a| json_escape(a))
            .collect();
        fields.push(format!(r#""assignees":[{}]"#, arr.join(",")));
    }
    if fields.is_empty() {
        return Err(CliError::Forge(
            "specify at least one of --title, --body, --base, or --add-assignee".to_owned(),
        ));
    }
    let payload = format!("{{{}}}", fields.join(","));
    let url = format!("{}/pulls/{}", repo_api_base(kind, target), request.number);
    let val = ForgeHttpClient.patch_json(&url, Some(auth), &payload, &[], kind.as_str())?;
    Ok(parse_gitea_pr_view(&val))
}

pub(crate) fn close(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &CloseChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let base = repo_api_base(kind, target);
    if let Some(comment) = request.comment.as_deref()
        && !comment.is_empty()
    {
        let _ = ForgeHttpClient.post_json(
            &format!("{base}/issues/{}/comments", request.number),
            Some(auth),
            &format!(r#"{{"body":{}}}"#, json_escape(comment)),
            &[],
            kind.as_str(),
        )?;
    }
    let _ = ForgeHttpClient.patch_json(
        &format!("{base}/pulls/{}", request.number),
        Some(auth),
        r#"{"state":"closed"}"#,
        &[],
        kind.as_str(),
    )?;
    Ok(())
}

pub(crate) fn reopen(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ReopenChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let base = repo_api_base(kind, target);
    let _ = ForgeHttpClient.patch_json(
        &format!("{base}/pulls/{}", request.number),
        Some(auth),
        r#"{"state":"open"}"#,
        &[],
        kind.as_str(),
    )?;
    if let Some(comment) = request.comment.as_deref()
        && !comment.is_empty()
    {
        let _ = ForgeHttpClient.post_json(
            &format!("{base}/issues/{}/comments", request.number),
            Some(auth),
            &format!(r#"{{"body":{}}}"#, json_escape(comment)),
            &[],
            kind.as_str(),
        )?;
    }
    Ok(())
}

pub(crate) fn ready(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ReadyChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let pr = view(kind, target, auth, request.number)?;
    let new_title = if request.undo {
        if pr.title.starts_with("WIP:") {
            pr.title
        } else {
            format!("WIP: {}", pr.title)
        }
    } else {
        pr.title
            .strip_prefix("WIP:")
            .or_else(|| pr.title.strip_prefix("[WIP]"))
            .unwrap_or(&pr.title)
            .trim()
            .to_owned()
    };
    let url = format!("{}/pulls/{}", repo_api_base(kind, target), request.number);
    let payload = format!(r#"{{"title":{}}}"#, json_escape(&new_title));
    let _ = ForgeHttpClient.patch_json(&url, Some(auth), &payload, &[], kind.as_str())?;
    Ok(())
}

pub(crate) fn status(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    current_branch: Option<&str>,
) -> Result<ForgeStatus, CliError> {
    let open = list(
        kind,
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
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ReviewRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    let base = repo_api_base(kind, target);
    let event = match request.action {
        ReviewAction::Approve => "APPROVED",
        ReviewAction::RequestChanges => "REQUEST_CHANGES",
        ReviewAction::Comment => "COMMENT",
    };
    let comments = request.resolved_comments();
    for comment in &comments {
        validate_review_path(&comment.path)?;
        validate_line_number(comment.line)?;
    }
    let body = request.summary_body().unwrap_or("");
    let payload = if !comments.is_empty() {
        let comments_json: Vec<String> = comments
            .iter()
            .map(|c| {
                format!(
                    r#"{{"path":{},"new_position":{},"body":{}}}"#,
                    json_escape(&c.path),
                    c.line,
                    json_escape(&c.body)
                )
            })
            .collect();
        format!(
            r#"{{"event":"{event}","body":{},"comments":[{}]}}"#,
            json_escape(body),
            comments_json.join(",")
        )
    } else {
        format!(r#"{{"event":"{event}","body":{}}}"#, json_escape(body))
    };
    let url = format!("{base}/pulls/{}/reviews", request.number);
    let _ = ForgeHttpClient.post_json(&url, Some(auth), &payload, &[], kind.as_str())?;
    Ok(())
}

pub(crate) fn reviews(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<ReviewFeedback, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let base = repo_api_base(kind, target);
    let rev_items = fetch_paginated_link_array(
        &ForgeHttpClient,
        &format!("{base}/pulls/{number}/reviews"),
        Some(auth),
        &[],
        kind.as_str(),
        MAX_LIST_LIMIT,
    )?;
    let comments_items = fetch_paginated_link_array(
        &ForgeHttpClient,
        &format!("{base}/issues/{number}/comments"),
        Some(auth),
        &[],
        kind.as_str(),
        MAX_LIST_LIMIT,
    )
    .unwrap_or_default();
    Ok(parse_gitea_reviews(
        &Value::Array(rev_items),
        &Value::Array(comments_items),
    ))
}

pub(crate) fn reply_thread(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ThreadReplyRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    validate_thread_id(&request.thread_id)?;
    let base = repo_api_base(kind, target);
    let url = format!("{base}/pulls/{}/reviews", request.number);
    let payload = format!(
        r#"{{"event":"COMMENT","body":{}}}"#,
        json_escape(&format!(
            "In reply to thread {}: {}",
            request.thread_id, request.body
        ))
    );
    let _ = ForgeHttpClient.post_json(&url, Some(auth), &payload, &[], kind.as_str())?;
    Ok(())
}

pub(crate) fn set_thread_resolved(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &ResolveThreadRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    validate_thread_id(&request.thread_id)?;
    let base = repo_api_base(kind, target);
    let url = format!(
        "{base}/pulls/{}/reviews/{}/{}",
        request.number,
        request.thread_id,
        if request.resolved {
            "dismissals"
        } else {
            "undismissals"
        }
    );
    let _ = ForgeHttpClient.post_json(
        &url,
        Some(auth),
        r#"{"message":"updated via ord"}"#,
        &[],
        kind.as_str(),
    )?;
    Ok(())
}

pub(crate) fn merge(
    kind: ForgeKind,
    target: &ForgeTarget,
    auth: &ForgeAuth,
    options: &MergeRequestOptions,
    _approval: &RemoteActionApproval,
) -> Result<MergeOutcome, CliError> {
    target.validate()?;
    validate_pr_number(options.number)?;
    let base = repo_api_base(kind, target);
    let do_method = match options.method {
        MergeMethod::Merge => "merge",
        MergeMethod::Squash => "squash",
        MergeMethod::Rebase => "rebase",
    };
    let payload = format!(
        r#"{{"Do":"{do_method}","delete_branch_after_merge":{}}}"#,
        if options.delete_branch {
            "true"
        } else {
            "false"
        }
    );
    let url = format!("{base}/pulls/{}/merge", options.number);
    let _ = ForgeHttpClient.post_json(&url, Some(auth), &payload, &[], kind.as_str())?;
    Ok(MergeOutcome::Merged)
}

fn parse_gitea_pr_list(val: &Value) -> Vec<ChangeRequestSummary> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter().map(parse_gitea_pr_summary).collect()
}

fn parse_gitea_pr_summary(item: &Value) -> ChangeRequestSummary {
    let number = item
        .get("number")
        .or_else(|| item.get("id"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let merged = item.get("merged").and_then(Value::as_bool).unwrap_or(false);
    let raw_state = item.get("state").and_then(Value::as_str).unwrap_or("open");
    let state = if merged {
        "MERGED"
    } else if raw_state.eq_ignore_ascii_case("closed") {
        "CLOSED"
    } else {
        "OPEN"
    }
    .to_owned();
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let author = item
        .get("user")
        .and_then(|u| u.get("login").or_else(|| u.get("username")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base_ref = item
        .get("base")
        .and_then(|b| b.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let head_ref = item
        .get("head")
        .and_then(|h| h.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let head_oid = item
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let url = item
        .get("html_url")
        .or_else(|| item.get("url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let body = item
        .get("body")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    ChangeRequestSummary {
        number,
        title,
        state,
        author,
        base_ref,
        head_ref,
        head_oid,
        url,
        body,
    }
}

fn parse_gitea_pr_view(item: &Value) -> ChangeRequestView {
    let s = parse_gitea_pr_summary(item);
    let is_draft = item
        .get("draft")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| s.title.starts_with("WIP:") || s.title.starts_with("[WIP]"));
    ChangeRequestView {
        number: s.number,
        title: s.title,
        state: s.state,
        author: s.author,
        base_ref: s.base_ref,
        head_ref: s.head_ref,
        head_oid: s.head_oid,
        url: s.url,
        body: s.body.unwrap_or_default(),
        is_draft,
    }
}

fn parse_gitea_statuses(val: &Value) -> Vec<CheckStatus> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .map(|s| {
            let name = s
                .get("context")
                .and_then(Value::as_str)
                .unwrap_or("status")
                .to_owned();
            let raw = s.get("status").and_then(Value::as_str).unwrap_or("pending");
            let (state, bucket) = match raw {
                "success" => ("PASS", "pass"),
                "failure" | "error" => ("FAIL", "fail"),
                _ => ("PENDING", "pending"),
            };
            CheckStatus {
                name,
                state: state.to_owned(),
                bucket: bucket.to_owned(),
                url: s
                    .get("target_url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                job_id: s.get("id").and_then(Value::as_u64).map(|n| n.to_string()),
                run_id: None,
                required: None,
            }
        })
        .collect()
}

fn parse_gitea_reviews(rev_val: &Value, comments_val: &Value) -> ReviewFeedback {
    let mut reviews = Vec::new();
    let mut threads = Vec::new();
    if let Some(arr) = rev_val.as_array() {
        for r in arr {
            let state = r.get("state").and_then(Value::as_str).unwrap_or("COMMENT");
            let author = r
                .get("user")
                .and_then(|u| u.get("login"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let body = r
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let submitted_at = r
                .get("submitted_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            reviews.push(ReviewEntry {
                author: author.clone(),
                state: state.to_owned(),
                body: body.clone(),
                submitted_at: submitted_at.clone(),
            });
            if let Some(path) = r.get("path").and_then(Value::as_str) {
                let id = r
                    .get("id")
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string())
                    .unwrap_or_default();
                let line = r.get("position").and_then(Value::as_u64);
                let is_resolved = r.get("dismissed").and_then(Value::as_bool).unwrap_or(false);
                threads.push(InlineThread {
                    id: Some(id.clone()),
                    path: path.to_owned(),
                    line,
                    is_resolved,
                    comments: vec![InlineComment {
                        id: Some(id),
                        author,
                        body,
                        created_at: submitted_at,
                    }],
                });
            }
        }
    }
    let mut comments = Vec::new();
    if let Some(arr) = comments_val.as_array() {
        for c in arr {
            comments.push(TopLevelComment {
                author: c
                    .get("user")
                    .and_then(|u| u.get("login"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                body: c
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                created_at: c
                    .get("created_at")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
        }
    }
    let review_decision = derive_decision_from_reviews(&reviews);
    ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads,
    }
}
