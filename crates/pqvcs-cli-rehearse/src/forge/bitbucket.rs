//! Bitbucket Cloud REST 2.0 forge adapter (`bitbucket.org`).

use pqvcs_cli_runtime::RemoteActionApproval;
use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::auth::require_auth;
use crate::forge::bitbucket_parse::{
    parse_bb_pr_list, parse_bb_pr_view, parse_bb_reviews, parse_bb_statuses,
};
use crate::forge::http::{
    api_base_override, fetch_paginated_json_next_values, git_checkout_head_branch, json_escape,
    url_encode, ForgeHttpClient, MAX_LIST_LIMIT, MAX_PAGINATION_PAGES,
};
use crate::forge::http_paginate::{extract_json_next_url, resolve_relative_url};
use crate::forge::{
    require_capability, require_planned_op_capability, validate_branch_name, validate_line_number,
    validate_list_state, validate_pr_number, validate_review_path, validate_thread_id,
    ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest,
    EditChangeRequest, ForgeAdapter, ForgeCapabilities, ForgeKind, ForgeStatus, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeOutcome, MergeRequestOptions, PlannedForgeOp,
    ReadyChangeRequest, ReopenChangeRequest, ResolveThreadRequest, ReviewAction, ReviewFeedback,
    ReviewRequest, SummaryFilterOptions, ThreadReplyRequest,
};

/// Native HTTP adapter for Bitbucket Cloud REST API 2.0.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BitbucketCloudAdapter;

impl BitbucketCloudAdapter {
    fn host(target: &ForgeTarget) -> &str {
        target.host.as_deref().unwrap_or("bitbucket.org")
    }

    fn repo_base_url(target: &ForgeTarget) -> Result<String, CliError> {
        let mut parts = target.repo.split('/');
        let (Some(workspace), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(CliError::Forge(format!(
                "invalid bitbucket repository '{}': expected WORKSPACE/REPO",
                target.repo
            )));
        };
        let base =
            api_base_override().unwrap_or_else(|| "https://api.bitbucket.org/2.0".to_owned());
        Ok(format!(
            "{base}/repositories/{}/{}",
            url_encode(workspace),
            url_encode(repo)
        ))
    }

    fn client() -> ForgeHttpClient {
        ForgeHttpClient
    }
}

impl ForgeAdapter for BitbucketCloudAdapter {
    fn capabilities(&self, _target: &ForgeTarget) -> ForgeCapabilities {
        ForgeCapabilities {
            checks: true,
            reviews: true,
            inline_comments: true,
            thread_actions: true,
            merge_queue: false,
            draft_toggle: true,
            diff: true,
            edit: true,
        }
    }

    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
        filters: &ListChangeRequestFilters,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        target.validate()?;
        validate_list_state(state)?;
        filters.validate()?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let pagelen = limit.clamp(1, 50);
        let mut url = format!("{base}/pullrequests?pagelen={pagelen}");
        match state {
            "open" => url.push_str("&state=OPEN"),
            "closed" => url.push_str("&state=DECLINED"),
            "merged" => url.push_str("&state=MERGED"),
            "all" => url.push_str("&state=OPEN&state=MERGED&state=DECLINED&state=SUPERSEDED"),
            _ => {}
        }
        let mut items = Vec::new();
        let mut next_url = Some(url);
        let mut pages = 0usize;
        while let Some(page_url) = next_url.take() {
            if pages >= MAX_PAGINATION_PAGES || items.len() >= limit {
                break;
            }
            pages = pages.saturating_add(1);
            let val = Self::client().get_json(&page_url, Some(&auth), &[], "bitbucket")?;
            let mut page_items = parse_bb_pr_list(&val);
            filters.apply_to_summaries(&mut page_items, SummaryFilterOptions::STANDARD);
            items.extend(page_items);
            if items.len() >= limit {
                break;
            }
            if let Some(next) = extract_json_next_url(&val) {
                next_url = Some(resolve_relative_url(&page_url, &next)?);
            }
        }
        items.truncate(limit);
        Ok(items)
    }

    fn find_by_head(
        &self,
        target: &ForgeTarget,
        head_ref: &str,
        state: &str,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        target.validate()?;
        validate_branch_name(head_ref)?;
        validate_list_state(state)?;
        let filters = ListChangeRequestFilters {
            head: Some(head_ref.to_owned()),
            ..ListChangeRequestFilters::default()
        };
        let items = self.list(target, state, 50, &filters)?;
        Ok(items
            .into_iter()
            .filter(|i| i.head_ref == head_ref)
            .collect())
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{number}");
        let val = Self::client().get_json(&url, Some(&auth), &[], "bitbucket")?;
        Ok(parse_bb_pr_view(&val))
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{number}/diff");
        Self::client().get_text(&url, Some(&auth), "text/plain", &[], "bitbucket")
    }

    fn checkout(
        &self,
        target: &ForgeTarget,
        number: u64,
        working_dir: Option<&std::path::Path>,
    ) -> Result<(), CliError> {
        let view = self.view(target, number)?;
        git_checkout_head_branch(&view.head_ref, working_dir)
    }

    fn checks(
        &self,
        target: &ForgeTarget,
        number: u64,
        required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{number}/statuses?pagelen=50");
        let vals = fetch_paginated_json_next_values(
            &Self::client(),
            &url,
            Some(&auth),
            &[],
            "bitbucket",
            MAX_LIST_LIMIT,
        )?;
        let mut obj = std::collections::BTreeMap::new();
        obj.insert("values".to_owned(), Value::Array(vals));
        let mut checks = parse_bb_statuses(&Value::Object(obj));
        if required_only {
            checks.retain(|c| c.required == Some(true));
        }
        Ok(checks)
    }

    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_branch_name(&request.base_ref)?;
        validate_branch_name(&request.head_ref)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests");
        let payload = format!(
            r#"{{"title":{},"description":{},"source":{{"branch":{{"name":{}}}}},"destination":{{"branch":{{"name":{}}}}},"draft":{}}}"#,
            json_escape(&request.title),
            json_escape(&request.body),
            json_escape(&request.head_ref),
            json_escape(&request.base_ref),
            if request.draft { "true" } else { "false" }
        );
        let val = Self::client().post_json(&url, Some(&auth), &payload, &[], "bitbucket")?;
        Ok(parse_bb_pr_view(&val))
    }

    fn edit(
        &self,
        target: &ForgeTarget,
        request: &EditChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(base_ref) = request.base_ref.as_deref() {
            validate_branch_name(base_ref)?;
        }
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{}", request.number);
        let mut fields = Vec::new();
        if let Some(title) = request.title.as_deref() {
            fields.push(format!(r#""title":{}"#, json_escape(title)));
        }
        if let Some(body) = request.body.as_deref() {
            fields.push(format!(r#""description":{}"#, json_escape(body)));
        }
        if let Some(base_ref) = request.base_ref.as_deref() {
            fields.push(format!(
                r#""destination":{{"branch":{{"name":{}}}}}"#,
                json_escape(base_ref)
            ));
        }
        if fields.is_empty() {
            return Err(CliError::Forge(
                "specify at least one of --title, --body, or --base".to_owned(),
            ));
        }
        let payload = format!("{{{}}}", fields.join(","));
        let val = Self::client().put_json(&url, Some(&auth), &payload, &[], "bitbucket")?;
        Ok(parse_bb_pr_view(&val))
    }

    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        if let Some(comment) = request.comment.as_deref()
            && !comment.is_empty()
        {
            let comment_url = format!("{base}/pullrequests/{}/comments", request.number);
            let body = format!(r#"{{"content":{{"raw":{}}}}}"#, json_escape(comment));
            let _ = Self::client().post_json(&comment_url, Some(&auth), &body, &[], "bitbucket")?;
        }
        let url = format!("{base}/pullrequests/{}/decline", request.number);
        let _ = Self::client().post_json(&url, Some(&auth), "{}", &[], "bitbucket")?;
        Ok(())
    }

    fn reopen(
        &self,
        target: &ForgeTarget,
        request: &ReopenChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{}", request.number);
        let _ =
            Self::client().put_json(&url, Some(&auth), r#"{"state":"OPEN"}"#, &[], "bitbucket")?;
        if let Some(comment) = request.comment.as_deref()
            && !comment.is_empty()
        {
            let comment_url = format!("{base}/pullrequests/{}/comments", request.number);
            let body = format!(r#"{{"content":{{"raw":{}}}}}"#, json_escape(comment));
            let _ = Self::client().post_json(&comment_url, Some(&auth), &body, &[], "bitbucket")?;
        }
        Ok(())
    }

    fn ready(
        &self,
        target: &ForgeTarget,
        request: &ReadyChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{}", request.number);
        let payload = format!(
            r#"{{"draft":{}}}"#,
            if request.undo { "true" } else { "false" }
        );
        let _ = Self::client().put_json(&url, Some(&auth), &payload, &[], "bitbucket")?;
        Ok(())
    }

    fn status(
        &self,
        target: &ForgeTarget,
        current_branch: Option<&str>,
    ) -> Result<ForgeStatus, CliError> {
        target.validate()?;
        let open = self.list(target, "open", 50, &ListChangeRequestFilters::default())?;
        let current = current_branch.and_then(|b| open.iter().find(|pr| pr.head_ref == b).cloned());
        Ok(ForgeStatus {
            current_branch: current,
            created_by_you: open,
            review_requested: Vec::new(),
        })
    }

    fn review(
        &self,
        target: &ForgeTarget,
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
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let total = comments.len();
        for (idx, comment) in comments.iter().enumerate() {
            let url = format!("{base}/pullrequests/{}/comments", request.number);
            let payload = format!(
                r#"{{"content":{{"raw":{}}},"inline":{{"path":{},"to":{}}}}}"#,
                json_escape(&comment.body),
                json_escape(&comment.path),
                comment.line
            );
            Self::client()
                .post_json(&url, Some(&auth), &payload, &[], "bitbucket")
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
            let url = format!("{base}/pullrequests/{}/comments", request.number);
            let payload = format!(r#"{{"content":{{"raw":{}}}}}"#, json_escape(body));
            Self::client()
                .post_json(&url, Some(&auth), &payload, &[], "bitbucket")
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
                let url = format!("{base}/pullrequests/{}/approve", request.number);
                Self::client()
                    .post_json(&url, Some(&auth), "{}", &[], "bitbucket")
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
                let url = format!("{base}/pullrequests/{}/request-changes", request.number);
                Self::client()
                    .post_json(&url, Some(&auth), "{}", &[], "bitbucket")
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

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let pr_val = Self::client().get_json(
            &format!("{base}/pullrequests/{number}"),
            Some(&auth),
            &[],
            "bitbucket",
        )?;
        let comment_vals = fetch_paginated_json_next_values(
            &Self::client(),
            &format!("{base}/pullrequests/{number}/comments?pagelen=50"),
            Some(&auth),
            &[],
            "bitbucket",
            MAX_LIST_LIMIT,
        )?;
        let mut comments_obj = std::collections::BTreeMap::new();
        comments_obj.insert("values".to_owned(), Value::Array(comment_vals));
        Ok(parse_bb_reviews(&pr_val, &Value::Object(comments_obj)))
    }

    fn reply_thread(
        &self,
        target: &ForgeTarget,
        request: &ThreadReplyRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        let parent_id = request.thread_id.parse::<u64>().map_err(|_| {
            CliError::Forge(format!(
                "bitbucket thread id '{}' must be numeric",
                request.thread_id
            ))
        })?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{}/comments", request.number);
        let payload = format!(
            r#"{{"content":{{"raw":{}}},"parent":{{"id":{parent_id}}}}}"#,
            json_escape(&request.body)
        );
        let _ = Self::client().post_json(&url, Some(&auth), &payload, &[], "bitbucket")?;
        Ok(())
    }

    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!(
            "{base}/pullrequests/{}/comments/{}/resolve",
            request.number, request.thread_id
        );
        if request.resolved {
            let _ = Self::client().post_json(&url, Some(&auth), "{}", &[], "bitbucket")?;
        } else {
            let _ = Self::client().delete(&url, Some(&auth), &[], "bitbucket")?;
        }
        Ok(())
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
        if !check.url.is_empty() {
            return Ok(format!(
                "Build status '{}' ({}): {}",
                check.name, check.state, check.url
            ));
        }
        Err(CliError::Forge(
            "bitbucket cloud build status does not include a log URL".to_owned(),
        ))
    }

    fn merge(
        &self,
        target: &ForgeTarget,
        options: &MergeRequestOptions,
        _approval: &RemoteActionApproval,
    ) -> Result<MergeOutcome, CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        if options.queue {
            require_capability(ForgeKind::Bitbucket, false, "merge queue")?;
        }
        let auth = require_auth(ForgeKind::Bitbucket, Self::host(target))?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pullrequests/{}/merge", options.number);
        let strategy = match options.method {
            MergeMethod::Merge => "merge_commit",
            MergeMethod::Squash => "squash",
            MergeMethod::Rebase => "fast_forward",
        };
        let payload = format!(
            r#"{{"merge_strategy":"{strategy}","close_source_branch":{}}}"#,
            if options.delete_branch {
                "true"
            } else {
                "false"
            }
        );
        let _ = Self::client().post_json(&url, Some(&auth), &payload, &[], "bitbucket")?;
        Ok(MergeOutcome::Merged)
    }

    fn plan_command(
        &self,
        target: &ForgeTarget,
        op: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError> {
        target.validate()?;
        require_planned_op_capability(ForgeKind::Bitbucket, self.capabilities(target), &op)?;
        let base = Self::repo_base_url(target)?;
        let plan = match op {
            PlannedForgeOp::Create(_) => {
                vec!["HTTP".into(), "POST".into(), format!("{base}/pullrequests")]
            }
            PlannedForgeOp::Edit(r) => vec![
                "HTTP".into(),
                "PUT".into(),
                format!("{base}/pullrequests/{}", r.number),
            ],
            PlannedForgeOp::Checkout { number } => {
                vec!["git".into(), "checkout".into(), format!("pr-{number}")]
            }
            PlannedForgeOp::Close(r) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pullrequests/{}/decline", r.number),
            ],
            PlannedForgeOp::Reopen(r) => vec![
                "HTTP".into(),
                "PUT".into(),
                format!("{base}/pullrequests/{}", r.number),
            ],
            PlannedForgeOp::Ready(r) => vec![
                "HTTP".into(),
                "PUT".into(),
                format!("{base}/pullrequests/{}", r.number),
            ],
            PlannedForgeOp::Review(r) => {
                let suffix = match r.action {
                    ReviewAction::Approve => "approve",
                    ReviewAction::RequestChanges => "request-changes",
                    ReviewAction::Comment => "comments",
                };
                vec![
                    "HTTP".into(),
                    "POST".into(),
                    format!("{base}/pullrequests/{}/{suffix}", r.number),
                ]
            }
            PlannedForgeOp::ReplyThread(r) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pullrequests/{}/comments", r.number),
            ],
            PlannedForgeOp::ResolveThread(r) => {
                let method = if r.resolved { "POST" } else { "DELETE" };
                vec![
                    "HTTP".into(),
                    method.into(),
                    format!(
                        "{base}/pullrequests/{}/comments/{}/resolve",
                        r.number, r.thread_id
                    ),
                ]
            }
            PlannedForgeOp::Merge(o) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pullrequests/{}/merge", o.number),
            ],
        };
        Ok(plan)
    }
}
