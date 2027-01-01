//! Bitbucket Data Center / Server REST 1.0 forge adapter.

use pqvcs_cli_runtime::RemoteActionApproval;
use pqvcs_kernel::json::JsonValue as Value;

use super::bitbucket_dc_parse::{
    parse_dc_pr_list, parse_dc_pr_view, parse_dc_reviews, parse_dc_statuses,
};
use crate::error::CliError;
use crate::forge::auth::require_auth;
use crate::forge::http::{
    api_base_override, fetch_paginated_dc_values, git_checkout_head_branch, json_escape,
    set_query_param, url_encode, ForgeHttpClient, JsonExt, MAX_LIST_LIMIT, MAX_PAGINATION_PAGES,
};
use crate::forge::http_paginate::extract_bitbucket_dc_next_start;
use crate::forge::{
    require_capability, require_planned_op_capability, validate_branch_name, validate_line_number,
    validate_list_state, validate_pr_number, validate_review_path, validate_thread_id,
    ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest,
    EditChangeRequest, ForgeAdapter, ForgeCapabilities, ForgeKind, ForgeStatus, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeOutcome, MergeRequestOptions, PlannedForgeOp,
    ReadyChangeRequest, ReopenChangeRequest, ResolveThreadRequest, ReviewAction, ReviewFeedback,
    ReviewRequest, SummaryFilterOptions, ThreadReplyRequest,
};

/// Native HTTP adapter for Bitbucket Data Center REST API 1.0.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BitbucketDataCenterAdapter;

impl BitbucketDataCenterAdapter {
    fn host(target: &ForgeTarget) -> Result<&str, CliError> {
        target.host.as_deref().ok_or_else(|| {
            CliError::Forge(
                "bitbucket-dc requires a self-hosted hostname (e.g. bitbucket.corp.example)"
                    .to_owned(),
            )
        })
    }

    fn root_base_url(target: &ForgeTarget) -> Result<String, CliError> {
        if let Some(base) = api_base_override() {
            return Ok(base);
        }
        let host = Self::host(target)?;
        Ok(format!("https://{host}"))
    }

    fn repo_base_url(target: &ForgeTarget) -> Result<String, CliError> {
        let mut parts = target.repo.split('/');
        let (Some(project), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(CliError::Forge(format!(
                "invalid bitbucket-dc repository '{}': expected PROJECT/REPO",
                target.repo
            )));
        };
        let root = Self::root_base_url(target)?;
        Ok(format!(
            "{root}/rest/api/1.0/projects/{}/repos/{}",
            url_encode(project),
            url_encode(repo)
        ))
    }

    fn client() -> ForgeHttpClient {
        ForgeHttpClient
    }

    fn fetch_pr_raw(&self, target: &ForgeTarget, number: u64) -> Result<Value, CliError> {
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        Self::client().get_json(
            &format!("{base}/pull-requests/{number}"),
            Some(&auth),
            &[],
            "bitbucket-dc",
        )
    }
}

impl ForgeAdapter for BitbucketDataCenterAdapter {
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let dc_state = match state {
            "open" => "OPEN",
            "closed" => "DECLINED",
            "merged" => "MERGED",
            _ => "ALL",
        };
        let page_limit = limit.clamp(1, 100);
        let url = format!("{base}/pull-requests?state={dc_state}&limit={page_limit}");
        let mut items = Vec::new();
        let mut next_url = Some(url);
        let mut pages = 0usize;
        while let Some(page_url) = next_url.take() {
            if pages >= MAX_PAGINATION_PAGES || items.len() >= limit {
                break;
            }
            pages = pages.saturating_add(1);
            let val = Self::client().get_json(&page_url, Some(&auth), &[], "bitbucket-dc")?;
            let mut page_items = parse_dc_pr_list(&val);
            filters.apply_to_summaries(&mut page_items, SummaryFilterOptions::STANDARD);
            items.extend(page_items);
            if items.len() >= limit {
                break;
            }
            if let Some(next_start) = extract_bitbucket_dc_next_start(&val) {
                next_url = Some(set_query_param(&page_url, "start", &next_start.to_string()));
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
        let items = self.list(target, state, 100, &filters)?;
        Ok(items
            .into_iter()
            .filter(|i| i.head_ref == head_ref)
            .collect())
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let val = self.fetch_pr_raw(target, number)?;
        Ok(parse_dc_pr_view(&val))
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pull-requests/{number}.diff");
        Self::client().get_text(&url, Some(&auth), "text/plain", &[], "bitbucket-dc")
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let view = self.view(target, number)?;
        if view.head_oid.is_empty() {
            return Ok(Vec::new());
        }
        let root = Self::root_base_url(target)?;
        let url = format!("{root}/rest/build-status/1.0/commits/{}", view.head_oid);
        let vals = fetch_paginated_dc_values(
            &Self::client(),
            &url,
            Some(&auth),
            &[],
            "bitbucket-dc",
            MAX_LIST_LIMIT,
        )?;
        let mut obj = std::collections::BTreeMap::new();
        obj.insert("values".to_owned(), Value::Array(vals));
        let mut checks = parse_dc_statuses(&Value::Object(obj));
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pull-requests");
        let payload = format!(
            r#"{{"title":{},"description":{},"fromRef":{{"id":{}}},"toRef":{{"id":{}}},"draft":{}}}"#,
            json_escape(&request.title),
            json_escape(&request.body),
            json_escape(&format!("refs/heads/{}", request.head_ref)),
            json_escape(&format!("refs/heads/{}", request.base_ref)),
            if request.draft { "true" } else { "false" }
        );
        let val = Self::client().post_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")?;
        Ok(parse_dc_pr_view(&val))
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let current = self.fetch_pr_raw(target, request.number)?;
        let version = current.get("version").and_then(Value::as_u64).unwrap_or(0);
        let title = request
            .title
            .as_deref()
            .or_else(|| current.get("title").and_then(Value::as_str))
            .unwrap_or("");
        let desc = request
            .body
            .as_deref()
            .or_else(|| current.get("description").and_then(Value::as_str))
            .unwrap_or("");
        let mut fields = vec![
            format!(r#""version":{version}"#),
            format!(r#""title":{}"#, json_escape(title)),
            format!(r#""description":{}"#, json_escape(desc)),
        ];
        if let Some(base_ref) = request.base_ref.as_deref() {
            fields.push(format!(
                r#""toRef":{{"id":{}}}"#,
                json_escape(&format!("refs/heads/{base_ref}"))
            ));
        }
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pull-requests/{}", request.number);
        let payload = format!("{{{}}}", fields.join(","));
        let val = Self::client().put_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")?;
        Ok(parse_dc_pr_view(&val))
    }

    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        _approval: &RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let current = self.fetch_pr_raw(target, request.number)?;
        let version = current.get("version").and_then(Value::as_u64).unwrap_or(0);
        let base = Self::repo_base_url(target)?;
        if let Some(comment) = request.comment.as_deref()
            && !comment.is_empty()
        {
            let _ = Self::client().post_json(
                &format!("{base}/pull-requests/{}/comments", request.number),
                Some(&auth),
                &format!(r#"{{"text":{}}}"#, json_escape(comment)),
                &[],
                "bitbucket-dc",
            )?;
        }
        let url = format!(
            "{base}/pull-requests/{}/decline?version={version}",
            request.number
        );
        let _ = Self::client().post_json(
            &url,
            Some(&auth),
            &format!(r#"{{"version":{version}}}"#),
            &[],
            "bitbucket-dc",
        )?;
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let current = self.fetch_pr_raw(target, request.number)?;
        let version = current.get("version").and_then(Value::as_u64).unwrap_or(0);
        let base = Self::repo_base_url(target)?;
        let url = format!(
            "{base}/pull-requests/{}/reopen?version={version}",
            request.number
        );
        let _ = Self::client().post_json(
            &url,
            Some(&auth),
            &format!(r#"{{"version":{version}}}"#),
            &[],
            "bitbucket-dc",
        )?;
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let current = self.fetch_pr_raw(target, request.number)?;
        let version = current.get("version").and_then(Value::as_u64).unwrap_or(0);
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pull-requests/{}", request.number);
        let payload = format!(
            r#"{{"version":{version},"draft":{}}}"#,
            if request.undo { "true" } else { "false" }
        );
        let _ = Self::client().put_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")?;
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let total = comments.len();
        for (idx, comment) in comments.iter().enumerate() {
            let url = format!("{base}/pull-requests/{}/comments", request.number);
            let payload = format!(
                r#"{{"text":{},"anchor":{{"path":{},"line":{},"lineType":"ADDED","fileType":"TO"}}}}"#,
                json_escape(&comment.body),
                json_escape(&comment.path),
                comment.line
            );
            Self::client()
                .post_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")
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
            let url = format!("{base}/pull-requests/{}/comments", request.number);
            let payload = format!(r#"{{"text":{}}}"#, json_escape(body));
            Self::client()
                .post_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")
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
                let url = format!("{base}/pull-requests/{}/approve", request.number);
                Self::client()
                    .post_json(&url, Some(&auth), "{}", &[], "bitbucket-dc")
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
                let url = format!("{base}/pull-requests/{}/participants/me", request.number);
                Self::client()
                    .put_json(
                        &url,
                        Some(&auth),
                        r#"{"status":"NEEDS_WORK"}"#,
                        &[],
                        "bitbucket-dc",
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

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let pr_val = self.fetch_pr_raw(target, number)?;
        let act_vals = fetch_paginated_dc_values(
            &Self::client(),
            &format!("{base}/pull-requests/{number}/activities"),
            Some(&auth),
            &[],
            "bitbucket-dc",
            MAX_LIST_LIMIT,
        )?;
        let mut act_obj = std::collections::BTreeMap::new();
        act_obj.insert("values".to_owned(), Value::Array(act_vals));
        Ok(parse_dc_reviews(&pr_val, &Value::Object(act_obj)))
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
                "bitbucket-dc thread id '{}' must be numeric",
                request.thread_id
            ))
        })?;
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let url = format!("{base}/pull-requests/{}/comments", request.number);
        let payload = format!(
            r#"{{"text":{},"parent":{{"id":{parent_id}}}}}"#,
            json_escape(&request.body)
        );
        let _ = Self::client().post_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")?;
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
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let base = Self::repo_base_url(target)?;
        let url = format!(
            "{base}/pull-requests/{}/comments/{}",
            request.number, request.thread_id
        );
        let state = if request.resolved { "RESOLVED" } else { "OPEN" };
        let payload = format!(r#"{{"state":"{state}","version":0}}"#);
        let _ = Self::client().put_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")?;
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
            "bitbucket-dc build status does not include a log URL".to_owned(),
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
            require_capability(ForgeKind::BitbucketDataCenter, false, "merge queue")?;
        }
        let host = Self::host(target)?;
        let auth = require_auth(ForgeKind::BitbucketDataCenter, host)?;
        let current = self.fetch_pr_raw(target, options.number)?;
        let version = current.get("version").and_then(Value::as_u64).unwrap_or(0);
        let base = Self::repo_base_url(target)?;
        let url = format!(
            "{base}/pull-requests/{}/merge?version={version}",
            options.number
        );
        let strategy = match options.method {
            MergeMethod::Merge => "no-ff",
            MergeMethod::Squash => "squash",
            MergeMethod::Rebase => "rebase-no-ff",
        };
        let payload = format!(
            r#"{{"version":{version},"strategyId":"{strategy}","deleteSourceBranch":{}}}"#,
            if options.delete_branch {
                "true"
            } else {
                "false"
            }
        );
        let _ = Self::client().post_json(&url, Some(&auth), &payload, &[], "bitbucket-dc")?;
        Ok(MergeOutcome::Merged)
    }

    fn plan_command(
        &self,
        target: &ForgeTarget,
        op: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError> {
        target.validate()?;
        require_planned_op_capability(
            ForgeKind::BitbucketDataCenter,
            self.capabilities(target),
            &op,
        )?;
        let base = Self::repo_base_url(target)?;
        let plan = match op {
            PlannedForgeOp::Create(_) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pull-requests"),
            ],
            PlannedForgeOp::Edit(r) => vec![
                "HTTP".into(),
                "PUT".into(),
                format!("{base}/pull-requests/{}", r.number),
            ],
            PlannedForgeOp::Checkout { number } => {
                vec!["git".into(), "checkout".into(), format!("pr-{number}")]
            }
            PlannedForgeOp::Close(r) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pull-requests/{}/decline", r.number),
            ],
            PlannedForgeOp::Reopen(r) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pull-requests/{}/reopen", r.number),
            ],
            PlannedForgeOp::Ready(r) => vec![
                "HTTP".into(),
                "PUT".into(),
                format!("{base}/pull-requests/{}", r.number),
            ],
            PlannedForgeOp::Review(r) => match r.action {
                ReviewAction::Approve => vec![
                    "HTTP".into(),
                    "POST".into(),
                    format!("{base}/pull-requests/{}/approve", r.number),
                ],
                ReviewAction::RequestChanges => vec![
                    "HTTP".into(),
                    "PUT".into(),
                    format!("{base}/pull-requests/{}/participants/me", r.number),
                ],
                ReviewAction::Comment => vec![
                    "HTTP".into(),
                    "POST".into(),
                    format!("{base}/pull-requests/{}/comments", r.number),
                ],
            },
            PlannedForgeOp::ReplyThread(r) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pull-requests/{}/comments", r.number),
            ],
            PlannedForgeOp::ResolveThread(r) => vec![
                "HTTP".into(),
                "PUT".into(),
                format!("{base}/pull-requests/{}/comments/{}", r.number, r.thread_id),
            ],
            PlannedForgeOp::Merge(o) => vec![
                "HTTP".into(),
                "POST".into(),
                format!("{base}/pull-requests/{}/merge", o.number),
            ],
        };
        Ok(plan)
    }
}
