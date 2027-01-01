//! Native REST v3 + GraphQL HTTP transport for GitHub and GitHub Enterprise.

use pqvcs_cli_runtime::RemoteActionApproval;
use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::auth::ForgeAuth;
use crate::forge::github::parse::parse_pr_review_threads_json;
use crate::forge::http::{
    api_base_override, fetch_paginated_link_array, fetch_paginated_link_field,
    git_checkout_head_branch, json_escape, parse_link_next, ForgeHttpClient, JsonExt,
    MAX_LIST_LIMIT, MAX_PAGINATION_PAGES,
};
use crate::forge::http_paginate::resolve_relative_url;
use crate::forge::{
    derive_decision_from_reviews, validate_branch_name, validate_line_number, validate_list_state,
    validate_pr_number, validate_review_path, validate_thread_id, ChangeRequestSummary,
    ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest, EditChangeRequest,
    ForgeStatus, ForgeTarget, ListChangeRequestFilters, MergeMethod, MergeOutcome,
    MergeRequestOptions, ReadyChangeRequest, ReopenChangeRequest, ResolveThreadRequest,
    ReviewAction, ReviewEntry, ReviewFeedback, ReviewRequest, SummaryFilterOptions,
    ThreadReplyRequest, TopLevelComment,
};

const GH_HEADERS: &[(&str, &str)] = &[("X-GitHub-Api-Version", "2022-11-28")];

const GITHUB_REVIEW_THREADS_QUERY: &str = "query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){pullRequest(number:$number){reviewThreads(first:100){nodes{id isResolved path line originalLine comments(first:100){nodes{id author{login} body createdAt}}}}}}}";
const GITHUB_REPLY_THREAD_MUTATION: &str = "mutation($threadId:ID!,$body:String!){addPullRequestReviewThreadReply(input:{pullRequestReviewThreadId:$threadId,body:$body}){comment{id}}}";
const GITHUB_RESOLVE_THREAD_MUTATION: &str = "mutation($threadId:ID!){resolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}";
const GITHUB_UNRESOLVE_THREAD_MUTATION: &str = "mutation($threadId:ID!){unresolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}";
const GITHUB_ENQUEUE_PR_MUTATION: &str = "mutation($pullRequestId:ID!){enqueuePullRequest(input:{pullRequestId:$pullRequestId}){mergeQueueEntry{id state position}}}";

pub(crate) fn host_for(target: &ForgeTarget) -> &str {
    target.host.as_deref().unwrap_or("github.com")
}

fn api_root(target: &ForgeTarget) -> String {
    if let Some(base) = api_base_override() {
        return base;
    }
    match target.host.as_deref() {
        Some(h) if !h.eq_ignore_ascii_case("github.com") => format!("https://{h}/api/v3"),
        _ => "https://api.github.com".to_owned(),
    }
}

fn graphql_url(target: &ForgeTarget) -> String {
    if let Some(base) = api_base_override() {
        return format!("{base}/graphql");
    }
    match target.host.as_deref() {
        Some(h) if !h.eq_ignore_ascii_case("github.com") => format!("https://{h}/api/graphql"),
        _ => "https://api.github.com/graphql".to_owned(),
    }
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
        "open" => "open",
        "closed" | "merged" => "closed",
        _ => "all",
    };
    let per_page = limit.clamp(1, 100);
    let mut url = format!(
        "{}/repos/{}/pulls?state={api_state}&per_page={per_page}",
        api_root(target),
        target.repo
    );
    if let Some(base) = filters.base.as_deref() {
        url.push_str(&format!("&base={base}"));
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
            GH_HEADERS,
        )?;
        let val = resp.json("github")?;
        let mut page_items = parse_gh_pr_list(&val);
        if state == "merged" {
            page_items.retain(|i| i.state == "MERGED");
        } else if state == "closed" {
            page_items.retain(|i| i.state == "CLOSED");
        }
        filters.apply_to_summaries(&mut page_items, SummaryFilterOptions::WITHOUT_BASE);
        items.extend(page_items);
        if items.len() >= limit {
            break;
        }
        if let Some(link) = parse_link_next(&resp.headers) {
            next_url = Some(resolve_relative_url(&page_url, &link)?);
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
    let url = format!("{}/repos/{}/pulls/{number}", api_root(target), target.repo);
    let val = ForgeHttpClient.get_json(&url, Some(auth), GH_HEADERS, "github")?;
    Ok(parse_gh_pr_view(&val))
}

pub(crate) fn diff(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<String, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let url = format!("{}/repos/{}/pulls/{number}", api_root(target), target.repo);
    ForgeHttpClient.get_text(
        &url,
        Some(auth),
        "application/vnd.github.v3.diff",
        GH_HEADERS,
        "github",
    )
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
    let pr = view(target, auth, number)?;
    if pr.head_oid.is_empty() {
        return Ok(Vec::new());
    }
    let url = format!(
        "{}/repos/{}/commits/{}/check-runs?per_page=100",
        api_root(target),
        target.repo,
        pr.head_oid
    );
    let runs = fetch_paginated_link_field(
        &ForgeHttpClient,
        &url,
        "check_runs",
        Some(auth),
        GH_HEADERS,
        "github",
        MAX_LIST_LIMIT,
    )?;
    let mut obj = std::collections::BTreeMap::new();
    obj.insert("check_runs".to_owned(), Value::Array(runs));
    let mut checks = parse_gh_check_runs(&Value::Object(obj));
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
    let url = format!("{}/repos/{}/pulls", api_root(target), target.repo);
    let payload = format!(
        r#"{{"title":{},"body":{},"head":{},"base":{},"draft":{}}}"#,
        json_escape(&request.title),
        json_escape(&request.body),
        json_escape(&request.head_ref),
        json_escape(&request.base_ref),
        if request.draft { "true" } else { "false" }
    );
    let val = ForgeHttpClient.post_json(&url, Some(auth), &payload, GH_HEADERS, "github")?;
    Ok(parse_gh_pr_view(&val))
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
        fields.push(format!(r#""body":{}"#, json_escape(body)));
    }
    if let Some(base_ref) = request.base_ref.as_deref() {
        fields.push(format!(r#""base":{}"#, json_escape(base_ref)));
    }
    if fields.is_empty() {
        return Err(CliError::Forge(
            "specify at least one of --title, --body, or --base".to_owned(),
        ));
    }
    let url = format!(
        "{}/repos/{}/pulls/{}",
        api_root(target),
        target.repo,
        request.number
    );
    let payload = format!("{{{}}}", fields.join(","));
    let val = ForgeHttpClient.patch_json(&url, Some(auth), &payload, GH_HEADERS, "github")?;
    Ok(parse_gh_pr_view(&val))
}

pub(crate) fn close(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    request: &CloseChangeRequest,
    _approval: &RemoteActionApproval,
) -> Result<(), CliError> {
    target.validate()?;
    validate_pr_number(request.number)?;
    if let Some(comment) = request.comment.as_deref()
        && !comment.is_empty()
    {
        let _ = ForgeHttpClient.post_json(
            &format!(
                "{}/repos/{}/issues/{}/comments",
                api_root(target),
                target.repo,
                request.number
            ),
            Some(auth),
            &format!(r#"{{"body":{}}}"#, json_escape(comment)),
            GH_HEADERS,
            "github",
        )?;
    }
    let _ = ForgeHttpClient.patch_json(
        &format!(
            "{}/repos/{}/pulls/{}",
            api_root(target),
            target.repo,
            request.number
        ),
        Some(auth),
        r#"{"state":"closed"}"#,
        GH_HEADERS,
        "github",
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
    let _ = ForgeHttpClient.patch_json(
        &format!(
            "{}/repos/{}/pulls/{}",
            api_root(target),
            target.repo,
            request.number
        ),
        Some(auth),
        r#"{"state":"open"}"#,
        GH_HEADERS,
        "github",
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
    let pr_url = format!(
        "{}/repos/{}/pulls/{}",
        api_root(target),
        target.repo,
        request.number
    );
    let pr_val = ForgeHttpClient.get_json(&pr_url, Some(auth), GH_HEADERS, "github")?;
    let node_id = pr_val
        .get("node_id")
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::Forge("GitHub PR response missing node_id".to_owned()))?;
    let mutation = if request.undo {
        "mutation($id:ID!){convertPullRequestToDraft(input:{pullRequestId:$id}){pullRequest{id}}}"
    } else {
        "mutation($id:ID!){markPullRequestReadyForReview(input:{pullRequestId:$id}){pullRequest{id}}}"
    };
    let vars = format!(r#"{{"id":{}}}"#, json_escape(node_id));
    let _ = ForgeHttpClient.post_graphql(
        &graphql_url(target),
        Some(auth),
        mutation,
        &vars,
        GH_HEADERS,
        "github",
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
    let event = match request.action {
        ReviewAction::Approve => "APPROVE",
        ReviewAction::RequestChanges => "REQUEST_CHANGES",
        ReviewAction::Comment => "COMMENT",
    };
    let body = request.summary_body().unwrap_or("");
    let payload = if !comments.is_empty() {
        let pr = view(target, auth, request.number)?;
        let comments_json: Vec<String> = comments
            .iter()
            .map(|c| {
                format!(
                    r#"{{"path":{},"line":{},"side":"RIGHT","body":{}}}"#,
                    json_escape(&c.path),
                    c.line,
                    json_escape(&c.body)
                )
            })
            .collect();
        format!(
            r#"{{"event":"{event}","body":{},"commit_id":{},"comments":[{}]}}"#,
            json_escape(body),
            json_escape(&pr.head_oid),
            comments_json.join(",")
        )
    } else {
        format!(r#"{{"event":"{event}","body":{}}}"#, json_escape(body))
    };
    let url = format!(
        "{}/repos/{}/pulls/{}/reviews",
        api_root(target),
        target.repo,
        request.number
    );
    let _ = ForgeHttpClient.post_json(&url, Some(auth), &payload, GH_HEADERS, "github")?;
    Ok(())
}

pub(crate) fn reviews(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    number: u64,
) -> Result<ReviewFeedback, CliError> {
    target.validate()?;
    validate_pr_number(number)?;
    let rev_items = fetch_paginated_link_array(
        &ForgeHttpClient,
        &format!(
            "{}/repos/{}/pulls/{number}/reviews?per_page=100",
            api_root(target),
            target.repo
        ),
        Some(auth),
        GH_HEADERS,
        "github",
        MAX_LIST_LIMIT,
    )?;
    let rev_val = Value::Array(rev_items);
    let comments_items = fetch_paginated_link_array(
        &ForgeHttpClient,
        &format!(
            "{}/repos/{}/issues/{number}/comments?per_page=100",
            api_root(target),
            target.repo
        ),
        Some(auth),
        GH_HEADERS,
        "github",
        MAX_LIST_LIMIT,
    )
    .unwrap_or_default();
    let comments_val = Value::Array(comments_items);
    let mut threads = Vec::new();
    if let Some((owner, name)) = target.repo.split_once('/') {
        let vars = format!(
            r#"{{"owner":{},"name":{},"number":{number}}}"#,
            json_escape(owner),
            json_escape(name)
        );
        if let Ok(gql_resp) = ForgeHttpClient.request(
            "POST",
            &graphql_url(target),
            Some(auth),
            Some(&format!(
                r#"{{"query":{},"variables":{vars}}}"#,
                json_escape(GITHUB_REVIEW_THREADS_QUERY)
            )),
            Some("application/json"),
            Some("application/json"),
            GH_HEADERS,
        ) && gql_resp.is_success()
            && let Ok(parsed) = parse_pr_review_threads_json(&gql_resp.body)
        {
            threads = parsed;
        }
    }
    let mut reviews = Vec::new();
    if let Some(arr) = rev_val.as_array() {
        for r in arr {
            reviews.push(ReviewEntry {
                author: r
                    .get("user")
                    .and_then(|u| u.get("login"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                state: r
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("COMMENTED")
                    .to_owned(),
                body: r
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                submitted_at: r
                    .get("submitted_at")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            });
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
    let vars = format!(
        r#"{{"threadId":{},"body":{}}}"#,
        json_escape(&request.thread_id),
        json_escape(&request.body)
    );
    let _ = ForgeHttpClient.post_graphql(
        &graphql_url(target),
        Some(auth),
        GITHUB_REPLY_THREAD_MUTATION,
        &vars,
        GH_HEADERS,
        "github",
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
    let mutation = if request.resolved {
        GITHUB_RESOLVE_THREAD_MUTATION
    } else {
        GITHUB_UNRESOLVE_THREAD_MUTATION
    };
    let vars = format!(r#"{{"threadId":{}}}"#, json_escape(&request.thread_id));
    let _ = ForgeHttpClient.post_graphql(
        &graphql_url(target),
        Some(auth),
        mutation,
        &vars,
        GH_HEADERS,
        "github",
    )?;
    Ok(())
}

pub(crate) fn check_logs(
    target: &ForgeTarget,
    auth: &ForgeAuth,
    check: &CheckStatus,
) -> Result<String, CliError> {
    let job_id = check.job_id.as_deref().ok_or_else(|| {
        CliError::Forge(format!(
            "cannot fetch logs for check '{}': no GitHub Actions job ID available",
            check.name
        ))
    })?;
    let url = format!(
        "{}/repos/{}/actions/jobs/{job_id}/logs",
        api_root(target),
        target.repo
    );
    ForgeHttpClient.get_text(&url, Some(auth), "text/plain", GH_HEADERS, "github")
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
        let pr_url = format!(
            "{}/repos/{}/pulls/{}",
            api_root(target),
            target.repo,
            options.number
        );
        let pr_val = ForgeHttpClient.get_json(&pr_url, Some(auth), GH_HEADERS, "github")?;
        let node_id = pr_val
            .get("node_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::Forge("GitHub PR response missing node_id".to_owned()))?;
        let vars = format!(r#"{{"pullRequestId":{}}}"#, json_escape(node_id));
        let _ = ForgeHttpClient.post_graphql(
            &graphql_url(target),
            Some(auth),
            GITHUB_ENQUEUE_PR_MUTATION,
            &vars,
            GH_HEADERS,
            "github",
        )?;
        return Ok(MergeOutcome::Queued);
    }
    let method = match options.method {
        MergeMethod::Merge => "merge",
        MergeMethod::Squash => "squash",
        MergeMethod::Rebase => "rebase",
    };
    let url = format!(
        "{}/repos/{}/pulls/{}/merge",
        api_root(target),
        target.repo,
        options.number
    );
    let payload = format!(r#"{{"merge_method":"{method}"}}"#);
    let resp = ForgeHttpClient.put_json(&url, Some(auth), &payload, GH_HEADERS, "github")?;
    if options.auto && !resp.get("merged").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(MergeOutcome::AutoMergeScheduled);
    }
    Ok(MergeOutcome::Merged)
}

fn parse_gh_pr_list(val: &Value) -> Vec<ChangeRequestSummary> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter().map(parse_gh_pr_summary).collect()
}

fn parse_gh_pr_summary(item: &Value) -> ChangeRequestSummary {
    let number = item.get("number").and_then(Value::as_u64).unwrap_or(0);
    let merged_at = item.get("merged_at").and_then(Value::as_str);
    let raw_state = item.get("state").and_then(Value::as_str).unwrap_or("open");
    let state = if merged_at.is_some() {
        "MERGED"
    } else if raw_state.eq_ignore_ascii_case("closed") {
        "CLOSED"
    } else {
        "OPEN"
    }
    .to_owned();
    ChangeRequestSummary {
        number,
        title: item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        state,
        author: item
            .get("user")
            .and_then(|u| u.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        base_ref: item
            .get("base")
            .and_then(|b| b.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        head_ref: item
            .get("head")
            .and_then(|h| h.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        head_oid: item
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        url: item
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        body: item
            .get("body")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    }
}

fn parse_gh_pr_view(item: &Value) -> ChangeRequestView {
    let s = parse_gh_pr_summary(item);
    let is_draft = item.get("draft").and_then(Value::as_bool).unwrap_or(false);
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

fn parse_gh_check_runs(val: &Value) -> Vec<CheckStatus> {
    let Some(arr) = val.get("check_runs").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|run| {
            let name = run
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("check")
                .to_owned();
            let status = run
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("queued");
            let conclusion = run.get("conclusion").and_then(Value::as_str).unwrap_or("");
            let (state, bucket) = if status != "completed" {
                ("PENDING", "pending")
            } else {
                match conclusion {
                    "success" => ("PASS", "pass"),
                    "skipped" | "neutral" => ("SKIPPED", "skipping"),
                    "cancelled" => ("CANCELLED", "cancel"),
                    _ => ("FAIL", "fail"),
                }
            };
            CheckStatus {
                name,
                state: state.to_owned(),
                bucket: bucket.to_owned(),
                url: run
                    .get("html_url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                job_id: run.get("id").and_then(Value::as_u64).map(|n| n.to_string()),
                run_id: run
                    .get("check_suite")
                    .and_then(|s| s.get("id"))
                    .and_then(Value::as_u64)
                    .map(|n| n.to_string()),
                required: None,
            }
        })
        .collect()
}
