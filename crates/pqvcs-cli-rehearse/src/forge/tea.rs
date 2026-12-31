//! Gitea and Forgejo forge adapter (native REST v1 HTTP with `tea` CLI fallback).

use std::process::{Command, Stdio};

use crate::error::CliError;
use crate::forge::auth::{env_var_hint, resolve_auth, ForgeAuth};
use crate::forge::gitea_http;
use crate::forge::github::extract_trailing_number;
use crate::forge::tea_parse::parse_tea_pr_view_json;
pub(super) use crate::forge::tea_parse::{parse_tea_pr_list_json, parse_tea_reviews_json};
use crate::forge::{
    require_capability, require_planned_op_capability, validate_branch_name, validate_handle,
    validate_label_name, validate_list_state, validate_milestone, validate_pr_number,
    ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest,
    EditChangeRequest, ForgeAdapter, ForgeCapabilities, ForgeKind, ForgeStatus, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest,
    ReopenChangeRequest, ResolveThreadRequest, ReviewAction, ReviewFeedback, ReviewRequest,
    ThreadReplyRequest,
};

/// Environment variable overriding the `tea` executable (used in tests and custom installs).
pub(crate) const TEA_ENV: &str = "ORD_TEA";

/// Gitea / Forgejo adapter delegating to `tea` with interactive prompts disabled.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TeaAdapter {
    pub(crate) kind: ForgeKind,
}

impl TeaAdapter {
    fn native_auth(&self, target: &ForgeTarget) -> Option<ForgeAuth> {
        resolve_auth(self.kind, gitea_http::host_for(self.kind, target))
    }

    fn cli_fallback_unsupported(&self, operation: &str) -> CliError {
        CliError::Forge(format!(
            "{operation} is not supported by the {} adapter in `tea` CLI fallback mode; set {} or configure Git credentials to use native HTTP",
            self.kind.as_str(),
            env_var_hint(self.kind),
        ))
    }

    fn run(&self, args: &[String]) -> Result<String, CliError> {
        let exe = crate::env::var_os(TEA_ENV).unwrap_or_else(|| "tea".into());
        let mut command = Command::new(exe);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        let output = command.output().map_err(|error| {
            CliError::Forge(format!(
                "tea could not be started: {}",
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?;
        if !output.status.success() {
            return Err(crate::forge::format_forge_command_failure(
                "tea",
                output.status,
                &output.stderr,
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl ForgeAdapter for TeaAdapter {
    fn capabilities(&self, target: &ForgeTarget) -> ForgeCapabilities {
        if self.native_auth(target).is_some() {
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
        } else {
            ForgeCapabilities {
                checks: false,
                reviews: true,
                inline_comments: false,
                thread_actions: false,
                merge_queue: false,
                draft_toggle: false,
                diff: false,
                edit: false,
            }
        }
    }

    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
        filters: &ListChangeRequestFilters,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::list(self.kind, target, &auth, state, limit, filters);
        }
        target.validate()?;
        validate_list_state(state)?;
        filters.validate()?;
        let args = build_list_args(target, state, limit, filters);
        let stdout = self.run(&args)?;
        let mut items = parse_tea_pr_list_json(&stdout)?;
        filter_summaries(&mut items, filters);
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
            .filter(|item| item.head_ref == head_ref)
            .collect())
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::view(self.kind, target, &auth, number);
        }
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_view_args(target, number);
        let stdout = self.run(&args)?;
        parse_tea_pr_view_json(&stdout)
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        let Some(auth) = self.native_auth(target) else {
            return Err(self.cli_fallback_unsupported("pr diff"));
        };
        gitea_http::diff(self.kind, target, &auth, number)
    }

    fn checkout(&self, target: &ForgeTarget, number: u64) -> Result<(), CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::checkout(self.kind, target, &auth, number);
        }
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_checkout_args(target, number);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn checks(
        &self,
        target: &ForgeTarget,
        number: u64,
        required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError> {
        let Some(auth) = self.native_auth(target) else {
            return Err(self.cli_fallback_unsupported("pr checks"));
        };
        gitea_http::checks(self.kind, target, &auth, number, required_only)
    }

    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::create(self.kind, target, &auth, request, approval);
        }
        target.validate()?;
        validate_branch_name(&request.base_ref)?;
        validate_branch_name(&request.head_ref)?;
        for a in &request.assignees {
            validate_handle(a, "assignee")?;
        }
        for l in &request.labels {
            validate_label_name(l)?;
        }
        if let Some(m) = request.milestone.as_deref() {
            validate_milestone(m)?;
        }
        let args = build_create_args(target, request);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_tea_pr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        let number = extract_trailing_number(&url).unwrap_or(0);
        Ok(ChangeRequestView {
            number,
            title: request.title.clone(),
            state: "OPEN".to_owned(),
            author: String::new(),
            base_ref: request.base_ref.clone(),
            head_ref: request.head_ref.clone(),
            head_oid: String::new(),
            url,
            body: request.body.clone(),
            is_draft: request.draft,
        })
    }

    fn edit(
        &self,
        target: &ForgeTarget,
        request: &EditChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        let Some(auth) = self.native_auth(target) else {
            return Err(self.cli_fallback_unsupported("pr edit"));
        };
        gitea_http::edit(self.kind, target, &auth, request, approval)
    }

    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::close(self.kind, target, &auth, request, approval);
        }
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_close_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reopen(
        &self,
        target: &ForgeTarget,
        request: &ReopenChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::reopen(self.kind, target, &auth, request, approval);
        }
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_reopen_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn ready(
        &self,
        target: &ForgeTarget,
        request: &ReadyChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        let Some(auth) = self.native_auth(target) else {
            return Err(self.cli_fallback_unsupported("pr ready"));
        };
        gitea_http::ready(self.kind, target, &auth, request, approval)
    }

    fn status(
        &self,
        target: &ForgeTarget,
        current_branch: Option<&str>,
    ) -> Result<ForgeStatus, CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::status(self.kind, target, &auth, current_branch);
        }
        target.validate()?;
        if let Some(branch) = current_branch {
            validate_branch_name(branch)?;
        }
        let open = self.list(target, "open", 50, &ListChangeRequestFilters::default())?;
        let current =
            current_branch.and_then(|branch| open.iter().find(|pr| pr.head_ref == branch).cloned());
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
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::review(self.kind, target, &auth, request, approval);
        }
        target.validate()?;
        validate_pr_number(request.number)?;
        if request.path.is_some() || request.line.is_some() {
            return Err(self.cli_fallback_unsupported("inline review comments"));
        }
        if request.reply_to.is_some() || request.resolve.is_some() || request.unresolve.is_some() {
            return Err(self.cli_fallback_unsupported("review thread actions"));
        }
        let args = build_review_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::reviews(self.kind, target, &auth, number);
        }
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_reviews_args(target, number);
        let stdout = self.run(&args)?;
        parse_tea_reviews_json(&stdout)
    }

    fn reply_thread(
        &self,
        target: &ForgeTarget,
        request: &ThreadReplyRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        let Some(auth) = self.native_auth(target) else {
            return Err(self.cli_fallback_unsupported("pr reply"));
        };
        gitea_http::reply_thread(self.kind, target, &auth, request, approval)
    }

    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        let Some(auth) = self.native_auth(target) else {
            return Err(self.cli_fallback_unsupported("pr resolve-thread"));
        };
        gitea_http::set_thread_resolved(self.kind, target, &auth, request, approval)
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
        if !check.url.is_empty() {
            return Ok(format!(
                "Status '{}' ({}): {}",
                check.name, check.state, check.url
            ));
        }
        Err(CliError::Forge(format!(
            "{} commit status '{}' does not include a log URL",
            self.kind.as_str(),
            check.name
        )))
    }

    fn merge(
        &self,
        target: &ForgeTarget,
        options: &MergeRequestOptions,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        if let Some(auth) = self.native_auth(target) {
            return gitea_http::merge(self.kind, target, &auth, options, approval);
        }
        target.validate()?;
        validate_pr_number(options.number)?;
        if options.queue {
            require_capability(
                self.kind,
                self.capabilities(target).merge_queue,
                "merge queue",
            )?;
        }
        let args = build_merge_args(target, options);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn plan_command(
        &self,
        target: &ForgeTarget,
        op: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError> {
        require_planned_op_capability(self.kind, self.capabilities(target), &op)?;
        let base = gitea_http::repo_api_base(self.kind, target);
        let mut argv = vec!["tea".to_owned()];
        match op {
            PlannedForgeOp::Create(req) => argv.extend(build_create_args(target, req)),
            PlannedForgeOp::Edit(req) => {
                return Ok(vec![
                    "HTTP".into(),
                    "PATCH".into(),
                    format!("{base}/pulls/{}", req.number),
                ]);
            }
            PlannedForgeOp::Checkout { number } => argv.extend(build_checkout_args(target, number)),
            PlannedForgeOp::Close(req) => argv.extend(build_close_args(target, req)),
            PlannedForgeOp::Reopen(req) => argv.extend(build_reopen_args(target, req)),
            PlannedForgeOp::Ready(req) => {
                return Ok(vec![
                    "HTTP".into(),
                    "PATCH".into(),
                    format!("{base}/pulls/{}", req.number),
                ]);
            }
            PlannedForgeOp::Review(req) => {
                if req.path.is_some()
                    || req.line.is_some()
                    || req.reply_to.is_some()
                    || req.resolve.is_some()
                    || req.unresolve.is_some()
                {
                    return Ok(vec![
                        "HTTP".into(),
                        "POST".into(),
                        format!("{base}/pulls/{}/reviews", req.number),
                    ]);
                }
                argv.extend(build_review_args(target, req));
            }
            PlannedForgeOp::ReplyThread(req) => {
                return Ok(vec![
                    "HTTP".into(),
                    "POST".into(),
                    format!("{base}/pulls/{}/reviews", req.number),
                ]);
            }
            PlannedForgeOp::ResolveThread(req) => {
                let action = if req.resolved {
                    "dismissals"
                } else {
                    "undismissals"
                };
                return Ok(vec![
                    "HTTP".into(),
                    "POST".into(),
                    format!(
                        "{base}/pulls/{}/reviews/{}/{action}",
                        req.number, req.thread_id
                    ),
                ]);
            }
            PlannedForgeOp::Merge(opts) => argv.extend(build_merge_args(target, opts)),
        }
        Ok(argv)
    }
}

fn push_repo_flag(args: &mut Vec<String>, target: &ForgeTarget) {
    args.push("--repo".to_owned());
    args.push(target.repo.clone());
    if let Some(host) = target.host.as_deref() {
        args.push("--login".to_owned());
        args.push(host.to_owned());
    }
}

pub(crate) fn build_list_args(
    target: &ForgeTarget,
    state: &str,
    limit: usize,
    filters: &ListChangeRequestFilters,
) -> Vec<String> {
    let tea_state = match state {
        "closed" | "merged" => "closed",
        "all" => "all",
        _ => "open",
    };
    let mut args = vec![
        "pulls".to_owned(),
        "list".to_owned(),
        "--state".to_owned(),
        tea_state.to_owned(),
        "--limit".to_owned(),
        limit.to_string(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    push_repo_flag(&mut args, target);
    if !filters.labels.is_empty() {
        args.push("--labels".to_owned());
        args.push(filters.labels.join(","));
    }
    args
}

fn build_view_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    let mut args = vec![
        "pulls".to_owned(),
        number.to_string(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    push_repo_flag(&mut args, target);
    args
}

pub(super) fn build_reviews_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    let mut args = vec![
        "pulls".to_owned(),
        number.to_string(),
        "--comments".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    push_repo_flag(&mut args, target);
    args
}

fn build_checkout_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    let mut args = vec![
        "pulls".to_owned(),
        "checkout".to_owned(),
        number.to_string(),
    ];
    push_repo_flag(&mut args, target);
    args
}

fn build_create_args(target: &ForgeTarget, request: &CreateChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pulls".to_owned(),
        "create".to_owned(),
        "--base".to_owned(),
        request.base_ref.clone(),
        "--head".to_owned(),
        request.head_ref.clone(),
        "--title".to_owned(),
        request.title.clone(),
        "--description".to_owned(),
        request.body.clone(),
    ];
    push_repo_flag(&mut args, target);
    if !request.assignees.is_empty() {
        args.push("--assignees".to_owned());
        args.push(request.assignees.join(","));
    }
    if !request.labels.is_empty() {
        args.push("--labels".to_owned());
        args.push(request.labels.join(","));
    }
    if let Some(milestone) = request.milestone.as_deref() {
        args.push("--milestone".to_owned());
        args.push(milestone.to_owned());
    }
    args
}

fn build_close_args(target: &ForgeTarget, request: &CloseChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pulls".to_owned(),
        "close".to_owned(),
        request.number.to_string(),
    ];
    push_repo_flag(&mut args, target);
    args
}

fn build_reopen_args(target: &ForgeTarget, request: &ReopenChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pulls".to_owned(),
        "reopen".to_owned(),
        request.number.to_string(),
    ];
    push_repo_flag(&mut args, target);
    args
}

fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
    let mut args = match request.action {
        ReviewAction::Approve => vec!["pulls".to_owned(), "approve".to_owned()],
        ReviewAction::RequestChanges => vec!["pulls".to_owned(), "reject".to_owned()],
        ReviewAction::Comment => vec!["comment".to_owned()],
    };
    push_repo_flag(&mut args, target);
    args.push("--".to_owned());
    args.push(request.number.to_string());
    if let Some(body) = request.body.as_deref().filter(|b| !b.is_empty()) {
        args.push(body.to_owned());
    }
    args
}

fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
    let style = match options.method {
        MergeMethod::Merge => "merge",
        MergeMethod::Squash => "squash",
        MergeMethod::Rebase => "rebase",
    };
    let mut args = vec![
        "pulls".to_owned(),
        "merge".to_owned(),
        options.number.to_string(),
        "--style".to_owned(),
        style.to_owned(),
    ];
    push_repo_flag(&mut args, target);
    args
}

fn filter_summaries(items: &mut Vec<ChangeRequestSummary>, filters: &ListChangeRequestFilters) {
    if let Some(author) = filters.author.as_deref() {
        let wanted = author.trim_start_matches('@');
        items.retain(|i| i.author.eq_ignore_ascii_case(wanted));
    }
    if let Some(base) = filters.base.as_deref() {
        items.retain(|i| i.base_ref == base);
    }
    if let Some(head) = filters.head.as_deref() {
        items.retain(|i| i.head_ref == head);
    }
    if let Some(search) = filters.search.as_deref() {
        let needle = search.to_ascii_lowercase();
        items.retain(|i| {
            i.title.to_ascii_lowercase().contains(&needle)
                || i.body
                    .as_deref()
                    .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
        });
    }
}
