//! GitLab forge adapter with native HTTPS REST v4 transport and `glab` CLI (`ORD_GLAB`) fallback.

use crate::error::CliError;
use crate::forge::auth::{resolve_auth, ForgeAuth};
use crate::forge::github::extract_trailing_number;
pub(crate) use crate::forge::gitlab_args::build_list_args;
use crate::forge::gitlab_args::{
    build_checkout_args, build_close_args, build_create_args, build_edit_args,
    build_inline_discussion_args, build_merge_args, build_ready_args, build_reopen_args,
    build_review_action_args, build_review_args,
};
use crate::forge::gitlab_http;
use crate::forge::gitlab_parse::{parse_mr_checks_json, parse_mr_list_json, parse_mr_view_json};
use crate::forge::gitlab_reviews::{
    build_approvals_api_args, build_discussion_reply_args, build_discussion_resolve_args,
    build_discussions_api_args, build_job_trace_args, build_note_args, build_reply_thread_args,
    build_resolve_thread_args, parse_gitlab_reviews,
};
use crate::forge::runner::{run_forge_command, run_forge_command_in_dir, GLAB_SPEC};
use crate::forge::{
    require_planned_op_capability, validate_branch_name, validate_handle, validate_label_name,
    validate_line_number, validate_list_state, validate_milestone, validate_numeric_id,
    validate_pr_number, validate_review_path, validate_thread_id, ChangeRequestSummary,
    ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest, EditChangeRequest,
    ForgeAdapter, ForgeCapabilities, ForgeKind, ForgeStatus, ForgeTarget, ListChangeRequestFilters,
    MergeOutcome, MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest,
    ResolveThreadRequest, ReviewAction, ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

/// Environment variable overriding the `glab` executable (used in tests and custom installs).
pub(crate) const GLAB_ENV: &str = "ORD_GLAB";

/// GitLab adapter using native HTTPS REST v4 when credentials are available,
/// falling back to the `glab` CLI with interactive prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct GitLabAdapter;

impl GitLabAdapter {
    fn native_auth(target: &ForgeTarget) -> Option<ForgeAuth> {
        if !crate::forge::http::native_transport_available() {
            return None;
        }
        resolve_auth(ForgeKind::GitLab, gitlab_http::host_for(target))
    }

    fn run(&self, args: &[String]) -> Result<String, CliError> {
        run_forge_command(&GLAB_SPEC, args)
    }
}

impl ForgeAdapter for GitLabAdapter {
    fn capabilities(&self, _target: &ForgeTarget) -> ForgeCapabilities {
        ForgeCapabilities::full()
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
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::list(target, &auth, state, limit, filters);
        }
        let args = build_list_args(target, state, limit, filters);
        let stdout = self.run(&args)?;
        parse_mr_list_json(&stdout)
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
        if let Some(auth) = Self::native_auth(target) {
            let filters = ListChangeRequestFilters {
                head: Some(head_ref.to_owned()),
                ..Default::default()
            };
            let items = gitlab_http::list(target, &auth, state, 100, &filters)?;
            return Ok(items
                .into_iter()
                .filter(|item| item.head_ref == head_ref)
                .collect());
        }
        let mut args = vec![
            "mr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--source-branch".to_owned(),
            head_ref.to_owned(),
            "--per-page".to_owned(),
            "100".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        match state {
            "closed" => args.push("--closed".to_owned()),
            "merged" => args.push("--merged".to_owned()),
            "all" => args.push("--all".to_owned()),
            _ => {}
        }
        let stdout = self.run(&args)?;
        let items = parse_mr_list_json(&stdout)?;
        Ok(items
            .into_iter()
            .filter(|item| item.head_ref == head_ref)
            .collect())
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::view(target, &auth, number);
        }
        let args = vec![
            "mr".to_owned(),
            "view".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        let stdout = self.run(&args)?;
        parse_mr_view_json(&stdout)
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::diff(target, &auth, number);
        }
        let args = vec![
            "mr".to_owned(),
            "diff".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
        ];
        self.run(&args)
    }

    fn checkout(
        &self,
        target: &ForgeTarget,
        number: u64,
        working_dir: Option<&std::path::Path>,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::checkout(target, &auth, number, working_dir);
        }
        let args = build_checkout_args(target, number);
        let _ = run_forge_command_in_dir(&GLAB_SPEC, &args, working_dir)?;
        Ok(())
    }

    fn checks(
        &self,
        target: &ForgeTarget,
        number: u64,
        required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::checks(target, &auth, number, required_only);
        }
        let args = vec![
            "mr".to_owned(),
            "view".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        let stdout = self.run(&args)?;
        let mut items = parse_mr_checks_json(&stdout)?;
        if required_only {
            items.retain(|c| c.required != Some(false));
        }
        Ok(items)
    }

    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_branch_name(&request.base_ref)?;
        validate_branch_name(&request.head_ref)?;
        for r in &request.reviewers {
            validate_handle(r, "reviewer")?;
        }
        for a in &request.assignees {
            validate_handle(a, "assignee")?;
        }
        for l in &request.labels {
            validate_label_name(l)?;
        }
        if let Some(m) = request.milestone.as_deref() {
            validate_milestone(m)?;
        }
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::create(target, &auth, request, approval);
        }
        let args = build_create_args(target, request);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_mr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| {
                let l = line.trim();
                l.starts_with("http://") || l.starts_with("https://")
            })
            .or_else(|| trimmed.lines().rev().find(|line| !line.trim().is_empty()))
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        let number = extract_trailing_number(&url).unwrap_or(0);
        Ok(ChangeRequestView {
            number,
            title: request.title.clone(),
            state: if request.draft {
                "DRAFT".to_owned()
            } else {
                "OPEN".to_owned()
            },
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
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(base) = request.base_ref.as_deref() {
            validate_branch_name(base)?;
        }
        for label in request.add_labels.iter().chain(&request.remove_labels) {
            validate_label_name(label)?;
        }
        for r in request
            .add_reviewers
            .iter()
            .chain(&request.remove_reviewers)
        {
            validate_handle(r, "reviewer")?;
        }
        for a in request
            .add_assignees
            .iter()
            .chain(&request.remove_assignees)
        {
            validate_handle(a, "assignee")?;
        }
        if let Some(m) = request.milestone.as_deref() {
            validate_milestone(m)?;
        }
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::edit(target, &auth, request, approval);
        }
        let args = build_edit_args(target, request);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_mr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| {
                let l = line.trim();
                l.starts_with("http://") || l.starts_with("https://")
            })
            .unwrap_or_default()
            .trim()
            .to_owned();
        Ok(ChangeRequestView {
            number: request.number,
            title: request.title.clone().unwrap_or_default(),
            state: "OPEN".to_owned(),
            author: String::new(),
            base_ref: request.base_ref.clone().unwrap_or_default(),
            head_ref: String::new(),
            head_oid: String::new(),
            url,
            body: request.body.clone().unwrap_or_default(),
            is_draft: false,
        })
    }

    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::close(target, &auth, request, approval);
        }
        if let Some(comment) = request.comment.as_deref().filter(|c| !c.is_empty()) {
            let note_args = build_note_args(target, request.number, comment);
            let _ = self.run(&note_args)?;
        }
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
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::reopen(target, &auth, request, approval);
        }
        let args = build_reopen_args(target, request);
        let _ = self.run(&args)?;
        if let Some(comment) = request.comment.as_deref().filter(|c| !c.is_empty()) {
            let note_args = build_note_args(target, request.number, comment);
            let _ = self.run(&note_args)?;
        }
        Ok(())
    }

    fn ready(
        &self,
        target: &ForgeTarget,
        request: &ReadyChangeRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::ready(target, &auth, request, approval);
        }
        let args = build_ready_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn status(
        &self,
        target: &ForgeTarget,
        current_branch: Option<&str>,
    ) -> Result<ForgeStatus, CliError> {
        target.validate()?;
        if let Some(branch) = current_branch {
            validate_branch_name(branch)?;
        }
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::status(target, &auth, current_branch);
        }
        let author_args = vec![
            "mr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--author".to_owned(),
            "@me".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        let created_by_you = parse_mr_list_json(&self.run(&author_args)?)?;

        let reviewer_args = vec![
            "mr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--reviewer".to_owned(),
            "@me".to_owned(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        let review_requested = parse_mr_list_json(&self.run(&reviewer_args)?)?;

        let current_branch = if let Some(branch) = current_branch {
            if let Some(found) = created_by_you.iter().find(|mr| mr.head_ref == branch) {
                Some(found.clone())
            } else {
                self.find_by_head(target, branch, "open")?
                    .into_iter()
                    .next()
            }
        } else {
            None
        };

        Ok(ForgeStatus {
            current_branch,
            created_by_you,
            review_requested,
        })
    }

    fn review(
        &self,
        target: &ForgeTarget,
        request: &ReviewRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(path) = request.path.as_deref() {
            validate_review_path(path)?;
        }
        if let Some(line) = request.line {
            validate_line_number(line)?;
        }
        for comment in &request.comments {
            validate_review_path(&comment.path)?;
            validate_line_number(comment.line)?;
        }
        if let Some(id) = request.reply_to.as_deref() {
            validate_thread_id(id)?;
        }
        if let Some(id) = request.resolve.as_deref() {
            validate_thread_id(id)?;
        }
        if let Some(id) = request.unresolve.as_deref() {
            validate_thread_id(id)?;
        }
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::review(target, &auth, request, approval);
        }
        if request.reply_to.is_some() || request.resolve.is_some() || request.unresolve.is_some() {
            if let Some(id) = request.reply_to.as_deref() {
                let args = build_discussion_reply_args(
                    target,
                    request.number,
                    id,
                    request.body.as_deref().unwrap_or_default(),
                );
                let _ = self.run(&args)?;
            }
            if let Some(id) = request.resolve.as_deref() {
                let args = build_discussion_resolve_args(target, request.number, id, true);
                let _ = self.run(&args)?;
            }
            if let Some(id) = request.unresolve.as_deref() {
                let args = build_discussion_resolve_args(target, request.number, id, false);
                let _ = self.run(&args)?;
            }
            return Ok(());
        }
        let comments = request.resolved_comments();
        if !comments.is_empty() {
            let total = comments.len();
            for (idx, comment) in comments.iter().enumerate() {
                let discussion_args = build_inline_discussion_args(
                    target,
                    request.number,
                    &comment.path,
                    comment.line,
                    &comment.body,
                );
                self.run(&discussion_args).map_err(|err| {
                    super::with_partial_review_context(
                        err,
                        idx,
                        total,
                        &format!("posting inline comment {}", idx.saturating_add(1)),
                    )
                })?;
            }
            if let Some(body) = request.summary_body() {
                let note_args = build_note_args(target, request.number, body);
                self.run(&note_args).map_err(|err| {
                    super::with_partial_review_context(
                        err,
                        total,
                        total,
                        "posting review summary comment",
                    )
                })?;
            }
            if matches!(
                request.action,
                ReviewAction::Approve | ReviewAction::RequestChanges
            ) {
                let action_args = build_review_action_args(target, request.number, request.action);
                self.run(&action_args).map_err(|err| {
                    super::with_partial_review_context(
                        err,
                        total,
                        total,
                        "submitting review verdict",
                    )
                })?;
            }
            return Ok(());
        }
        let primary = build_review_args(target, request);
        let _ = self.run(&primary)?;
        if matches!(
            request.action,
            ReviewAction::Approve | ReviewAction::RequestChanges
        ) && let Some(body) = request.body.as_deref().filter(|b| !b.is_empty())
        {
            let note_args = build_note_args(target, request.number, body);
            let _ = self.run(&note_args)?;
        }
        Ok(())
    }

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::reviews(target, &auth, number);
        }
        let approvals_args = build_approvals_api_args(target, number);
        let approvals_stdout = self.run(&approvals_args)?;
        let discussions_args = build_discussions_api_args(target, number);
        let discussions_stdout = self.run(&discussions_args)?;
        parse_gitlab_reviews(&approvals_stdout, &discussions_stdout)
    }

    fn reply_thread(
        &self,
        target: &ForgeTarget,
        request: &ThreadReplyRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        if request.body.trim().is_empty() {
            return Err(CliError::Forge(
                "reply requires a non-empty --body <TEXT>".to_owned(),
            ));
        }
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::reply_thread(target, &auth, request, approval);
        }
        let _ = self.run(&build_reply_thread_args(target, request))?;
        Ok(())
    }

    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::set_thread_resolved(target, &auth, request, approval);
        }
        let _ = self.run(&build_resolve_thread_args(target, request))?;
        Ok(())
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::check_logs(target, &auth, check);
        }
        let job_id = check.job_id.as_deref().ok_or_else(|| {
            CliError::Forge(format!(
                "cannot fetch failed logs for check '{}': no GitLab job id found",
                crate::display::escape(check.name.as_bytes())
            ))
        })?;
        validate_numeric_id("job", job_id)?;
        self.run(&build_job_trace_args(target, job_id))
    }

    fn merge(
        &self,
        target: &ForgeTarget,
        options: &MergeRequestOptions,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<MergeOutcome, CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        if let Some(auth) = Self::native_auth(target) {
            return gitlab_http::merge(target, &auth, options, approval);
        }
        let args = build_merge_args(target, options);
        let _ = self.run(&args)?;
        if options.queue {
            Ok(MergeOutcome::Queued)
        } else if options.auto {
            Ok(MergeOutcome::AutoMergeScheduled)
        } else {
            Ok(MergeOutcome::Merged)
        }
    }

    fn plan_command(
        &self,
        target: &ForgeTarget,
        op: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError> {
        require_planned_op_capability(ForgeKind::GitLab, self.capabilities(target), &op)?;
        let mut argv = vec!["glab".to_owned()];
        argv.extend(match op {
            PlannedForgeOp::Create(req) => build_create_args(target, req),
            PlannedForgeOp::Edit(req) => build_edit_args(target, req),
            PlannedForgeOp::Checkout { number } => build_checkout_args(target, number),
            PlannedForgeOp::Close(req) => build_close_args(target, req),
            PlannedForgeOp::Reopen(req) => build_reopen_args(target, req),
            PlannedForgeOp::Ready(req) => build_ready_args(target, req),
            PlannedForgeOp::Review(req) => build_review_args(target, req),
            PlannedForgeOp::ReplyThread(req) => build_reply_thread_args(target, req),
            PlannedForgeOp::ResolveThread(req) => build_resolve_thread_args(target, req),
            PlannedForgeOp::Merge(opts) => build_merge_args(target, opts),
        });
        Ok(argv)
    }
}
