//! Azure DevOps Repos forge adapter backed by the `az` CLI (`ORD_AZ`).

use std::process::{Command, Stdio};

use crate::error::CliError;
use crate::forge::azure_api::{
    build_create_thread_args, build_log_content_args, build_logs_list_args, build_policy_list_args,
    build_pr_iteration_changes_args, build_pr_iterations_args, build_pr_statuses_args,
    build_pr_threads_list_args, build_reply_thread_args, build_resolve_thread_args,
    build_reviewer_list_args, inline_thread_payload, reply_thread_payload, resolve_thread_payload,
    top_level_thread_payload, TempPayloadFile,
};
use crate::forge::azure_parse::{
    extract_build_id_from_url, parse_az_build_log_content, parse_az_iteration_changes_to_diff,
    parse_az_latest_build_log_id, parse_az_latest_iteration_id, parse_az_policy_checks_json,
    parse_az_pr_list_json, parse_az_pr_statuses_json, parse_az_pr_view_json, parse_az_reviews,
};
use crate::forge::{
    require_capability, require_planned_op_capability, validate_branch_name, validate_handle,
    validate_line_number, validate_list_state, validate_numeric_id, validate_pr_number,
    validate_review_path, validate_thread_id, ChangeRequestSummary, ChangeRequestView, CheckStatus,
    CloseChangeRequest, CreateChangeRequest, EditChangeRequest, ForgeAdapter, ForgeCapabilities,
    ForgeKind, ForgeStatus, ForgeTarget, ListChangeRequestFilters, MergeMethod,
    MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest,
    ResolveThreadRequest, ReviewAction, ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

/// Environment variable overriding the `az` executable (used in tests and custom installs).
pub(crate) const AZ_ENV: &str = "ORD_AZ";

/// Azure DevOps adapter delegating to `az repos pr` with prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct AzureDevOpsAdapter;

impl AzureDevOpsAdapter {
    fn run(&self, args: &[String]) -> Result<String, CliError> {
        let exe = crate::env::var_os(AZ_ENV).unwrap_or_else(|| "az".into());
        let mut command = Command::new(exe);
        command
            .args(args)
            .env("AZURE_CORE_NO_COLOR", "1")
            .env("AZURE_CORE_ONLY_SHOW_ERRORS", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        let output = command.output().map_err(|error| {
            CliError::Forge(format!(
                "az could not be started: {}",
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?;
        if !output.status.success() {
            return Err(crate::forge::format_forge_command_failure(
                "az",
                output.status,
                &output.stderr,
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

pub(super) fn split_azdo_repo(target: &ForgeTarget) -> Result<(String, String, String), CliError> {
    let mut parts = target.repo.split('/');
    let (Some(org), Some(project), Some(repo), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CliError::Forge(format!(
            "invalid azure-devops repository '{}': expected ORG/PROJECT/REPO",
            target.repo
        )));
    };
    let host = target.host.as_deref().unwrap_or("dev.azure.com");
    Ok((
        format!("https://{host}/{org}"),
        project.to_owned(),
        repo.to_owned(),
    ))
}

impl ForgeAdapter for AzureDevOpsAdapter {
    fn capabilities(&self) -> ForgeCapabilities {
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
        let args = build_list_args(target, state, limit, filters)?;
        let stdout = self.run(&args)?;
        parse_az_pr_list_json(&stdout)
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
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_view_args(target, number)?;
        let stdout = self.run(&args)?;
        parse_az_pr_view_json(&stdout)
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let iter_args = build_pr_iterations_args(target, number)?;
        let iter_stdout = self.run(&iter_args)?;
        let latest_id = parse_az_latest_iteration_id(&iter_stdout)?;
        let changes_args = build_pr_iteration_changes_args(target, number, latest_id)?;
        let changes_stdout = self.run(&changes_args)?;
        parse_az_iteration_changes_to_diff(&changes_stdout)
    }

    fn checkout(&self, target: &ForgeTarget, number: u64) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_checkout_args(target, number)?;
        let _ = self.run(&args)?;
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
        let policy_args = build_policy_list_args(target, number)?;
        let policy_stdout = self.run(&policy_args)?;
        let mut items = parse_az_policy_checks_json(&policy_stdout)?;

        let status_args = build_pr_statuses_args(target, number)?;
        let status_stdout = self.run(&status_args)?;
        items.extend(parse_az_pr_statuses_json(&status_stdout)?);

        if required_only {
            items.retain(|c| c.required != Some(false));
        }
        Ok(items)
    }

    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_branch_name(&request.base_ref)?;
        validate_branch_name(&request.head_ref)?;
        for r in &request.reviewers {
            validate_handle(r, "reviewer")?;
        }
        let args = build_create_args(target, request)?;
        let stdout = self.run(&args)?;
        parse_az_pr_view_json(&stdout)
    }

    fn edit(
        &self,
        target: &ForgeTarget,
        request: &EditChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(base) = request.base_ref.as_deref() {
            validate_branch_name(base)?;
        }
        let args = build_edit_args(target, request)?;
        let stdout = self.run(&args)?;
        parse_az_pr_view_json(&stdout)
    }

    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_close_args(target, request)?;
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reopen(
        &self,
        target: &ForgeTarget,
        request: &ReopenChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_reopen_args(target, request)?;
        let _ = self.run(&args)?;
        Ok(())
    }

    fn ready(
        &self,
        target: &ForgeTarget,
        request: &ReadyChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_ready_args(target, request)?;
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
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(path) = request.path.as_deref() {
            validate_review_path(path)?;
        }
        if let Some(line) = request.line {
            validate_line_number(line)?;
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
        if request.reply_to.is_some() || request.resolve.is_some() || request.unresolve.is_some() {
            if let Some(id) = request.reply_to.as_deref() {
                let reply_req = ThreadReplyRequest {
                    number: request.number,
                    thread_id: id.to_owned(),
                    body: request.body.clone().unwrap_or_default(),
                };
                self.reply_thread(target, &reply_req, approval)?;
            }
            if let Some(id) = request.resolve.as_deref() {
                let resolve_req = ResolveThreadRequest {
                    number: request.number,
                    thread_id: id.to_owned(),
                    resolved: true,
                };
                self.set_thread_resolved(target, &resolve_req, approval)?;
            }
            if let Some(id) = request.unresolve.as_deref() {
                let unresolve_req = ResolveThreadRequest {
                    number: request.number,
                    thread_id: id.to_owned(),
                    resolved: false,
                };
                self.set_thread_resolved(target, &unresolve_req, approval)?;
            }
            return Ok(());
        }
        if let (Some(path), Some(line)) = (request.path.as_deref(), request.line) {
            let body = request.body.as_deref().unwrap_or_default();
            let payload = TempPayloadFile::create(&inline_thread_payload(path, line, body))?;
            let payload_path = payload.as_str();
            let args = build_create_thread_args(target, request.number, Some(&payload_path))?;
            let _ = self.run(&args)?;
            if matches!(
                request.action,
                ReviewAction::Approve | ReviewAction::RequestChanges
            ) {
                let vote_args = build_review_args(target, request)?;
                let _ = self.run(&vote_args)?;
            }
            return Ok(());
        }
        if request.action == ReviewAction::Comment
            && let Some(body) = request.body.as_deref().filter(|b| !b.trim().is_empty())
        {
            let payload = TempPayloadFile::create(&top_level_thread_payload(body))?;
            let payload_path = payload.as_str();
            let args = build_create_thread_args(target, request.number, Some(&payload_path))?;
            let _ = self.run(&args)?;
            return Ok(());
        }
        let args = build_review_args(target, request)?;
        let _ = self.run(&args)?;
        if matches!(
            request.action,
            ReviewAction::Approve | ReviewAction::RequestChanges
        ) && let Some(body) = request.body.as_deref().filter(|b| !b.trim().is_empty())
        {
            let payload = TempPayloadFile::create(&top_level_thread_payload(body))?;
            let payload_path = payload.as_str();
            let comment_args =
                build_create_thread_args(target, request.number, Some(&payload_path))?;
            let _ = self.run(&comment_args)?;
        }
        Ok(())
    }

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let reviewer_args = build_reviewer_list_args(target, number)?;
        let reviewers_stdout = self.run(&reviewer_args)?;
        let threads_args = build_pr_threads_list_args(target, number)?;
        let threads_stdout = self.run(&threads_args)?;
        parse_az_reviews(&reviewers_stdout, &threads_stdout)
    }

    fn reply_thread(
        &self,
        target: &ForgeTarget,
        request: &ThreadReplyRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        if request.body.trim().is_empty() {
            return Err(CliError::Forge(
                "reply requires a non-empty --body <TEXT>".to_owned(),
            ));
        }
        let payload = TempPayloadFile::create(&reply_thread_payload(&request.body))?;
        let payload_path = payload.as_str();
        let args = build_reply_thread_args(target, request, Some(&payload_path))?;
        let _ = self.run(&args)?;
        Ok(())
    }

    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        let payload = TempPayloadFile::create(&resolve_thread_payload(request.resolved))?;
        let payload_path = payload.as_str();
        let args = build_resolve_thread_args(target, request, Some(&payload_path))?;
        let _ = self.run(&args)?;
        Ok(())
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
        let build_id = check
            .run_id
            .as_deref()
            .or(check.job_id.as_deref())
            .map(str::to_owned)
            .or_else(|| extract_build_id_from_url(&check.url))
            .ok_or_else(|| {
                CliError::Forge(format!(
                    "no Azure DevOps build id available for check '{}'",
                    crate::display::escape(check.name.as_bytes())
                ))
            })?;
        validate_numeric_id("build", &build_id)?;
        let list_args = build_logs_list_args(target, &build_id)?;
        let list_stdout = self.run(&list_args)?;
        let log_id = parse_az_latest_build_log_id(&list_stdout)?;
        let content_args = build_log_content_args(target, &build_id, log_id)?;
        let content_stdout = self.run(&content_args)?;
        parse_az_build_log_content(&content_stdout)
    }

    fn merge(
        &self,
        target: &ForgeTarget,
        options: &MergeRequestOptions,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        if options.queue {
            require_capability(
                ForgeKind::AzureDevOps,
                self.capabilities().merge_queue,
                "merge queue",
            )?;
        }
        let args = build_merge_args(target, options)?;
        let _ = self.run(&args)?;
        Ok(())
    }

    fn plan_command(
        &self,
        target: &ForgeTarget,
        op: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError> {
        require_planned_op_capability(ForgeKind::AzureDevOps, self.capabilities(), &op)?;
        let mut argv = vec!["az".to_owned()];
        let extra = match op {
            PlannedForgeOp::Create(req) => build_create_args(target, req)?,
            PlannedForgeOp::Edit(req) => build_edit_args(target, req)?,
            PlannedForgeOp::Checkout { number } => build_checkout_args(target, number)?,
            PlannedForgeOp::Close(req) => build_close_args(target, req)?,
            PlannedForgeOp::Reopen(req) => build_reopen_args(target, req)?,
            PlannedForgeOp::Ready(req) => build_ready_args(target, req)?,
            PlannedForgeOp::Review(req) => plan_review_args(target, req)?,
            PlannedForgeOp::ReplyThread(req) => build_reply_thread_args(target, req, Some("-"))?,
            PlannedForgeOp::ResolveThread(req) => {
                build_resolve_thread_args(target, req, Some("-"))?
            }
            PlannedForgeOp::Merge(opts) => build_merge_args(target, opts)?,
        };
        argv.extend(extra);
        Ok(argv)
    }
}

pub(crate) fn build_list_args(
    target: &ForgeTarget,
    state: &str,
    limit: usize,
    filters: &ListChangeRequestFilters,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    let status = match state {
        "closed" => "abandoned",
        "merged" => "completed",
        "all" => "all",
        _ => "active",
    };
    let mut args = vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "list".to_owned(),
        "--org".to_owned(),
        org_url,
        "--project".to_owned(),
        project,
        "--repository".to_owned(),
        repo,
        "--status".to_owned(),
        status.to_owned(),
        "--top".to_owned(),
        limit.to_string(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    if let Some(author) = filters.author.as_deref() {
        args.push("--creator".to_owned());
        args.push(author.to_owned());
    }
    if let Some(base) = filters.base.as_deref() {
        args.push("--target-branch".to_owned());
        args.push(base.to_owned());
    }
    if let Some(head) = filters.head.as_deref() {
        args.push("--source-branch".to_owned());
        args.push(head.to_owned());
    }
    Ok(args)
}

fn build_view_args(target: &ForgeTarget, number: u64) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "show".to_owned(),
        "--id".to_owned(),
        number.to_string(),
        "--org".to_owned(),
        org_url,
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

fn build_checkout_args(target: &ForgeTarget, number: u64) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "checkout".to_owned(),
        "--id".to_owned(),
        number.to_string(),
        "--org".to_owned(),
        org_url,
    ])
}

fn build_create_args(
    target: &ForgeTarget,
    request: &CreateChangeRequest,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    let mut args = vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "create".to_owned(),
        "--org".to_owned(),
        org_url,
        "--project".to_owned(),
        project,
        "--repository".to_owned(),
        repo,
        "--source-branch".to_owned(),
        request.head_ref.clone(),
        "--target-branch".to_owned(),
        request.base_ref.clone(),
        "--title".to_owned(),
        request.title.clone(),
        "--description".to_owned(),
        request.body.clone(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    if request.draft {
        args.push("--draft".to_owned());
        args.push("true".to_owned());
    }
    if !request.reviewers.is_empty() {
        args.push("--reviewers".to_owned());
        args.extend(request.reviewers.iter().cloned());
    }
    if request.web {
        args.push("--open".to_owned());
    }
    Ok(args)
}

fn build_edit_args(
    target: &ForgeTarget,
    request: &EditChangeRequest,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    let mut args = vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "update".to_owned(),
        "--id".to_owned(),
        request.number.to_string(),
        "--org".to_owned(),
        org_url,
        "--output".to_owned(),
        "json".to_owned(),
    ];
    if let Some(title) = request.title.as_deref() {
        args.push("--title".to_owned());
        args.push(title.to_owned());
    }
    if let Some(body) = request.body.as_deref() {
        args.push("--description".to_owned());
        args.push(body.to_owned());
    }
    if let Some(base) = request.base_ref.as_deref() {
        args.push("--target-branch".to_owned());
        args.push(base.to_owned());
    }
    Ok(args)
}

fn build_close_args(
    target: &ForgeTarget,
    request: &CloseChangeRequest,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "update".to_owned(),
        "--id".to_owned(),
        request.number.to_string(),
        "--org".to_owned(),
        org_url,
        "--status".to_owned(),
        "abandoned".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

fn build_reopen_args(
    target: &ForgeTarget,
    request: &ReopenChangeRequest,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "update".to_owned(),
        "--id".to_owned(),
        request.number.to_string(),
        "--org".to_owned(),
        org_url,
        "--status".to_owned(),
        "active".to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

fn build_ready_args(
    target: &ForgeTarget,
    request: &ReadyChangeRequest,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "update".to_owned(),
        "--id".to_owned(),
        request.number.to_string(),
        "--org".to_owned(),
        org_url,
        "--draft".to_owned(),
        if request.undo { "true" } else { "false" }.to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

fn plan_review_args(
    target: &ForgeTarget,
    request: &ReviewRequest,
) -> Result<Vec<String>, CliError> {
    if let Some(id) = request.reply_to.as_deref() {
        let reply_req = ThreadReplyRequest {
            number: request.number,
            thread_id: id.to_owned(),
            body: request.body.clone().unwrap_or_default(),
        };
        return build_reply_thread_args(target, &reply_req, Some("-"));
    }
    if let Some(id) = request.resolve.as_deref() {
        let resolve_req = ResolveThreadRequest {
            number: request.number,
            thread_id: id.to_owned(),
            resolved: true,
        };
        return build_resolve_thread_args(target, &resolve_req, Some("-"));
    }
    if let Some(id) = request.unresolve.as_deref() {
        let unresolve_req = ResolveThreadRequest {
            number: request.number,
            thread_id: id.to_owned(),
            resolved: false,
        };
        return build_resolve_thread_args(target, &unresolve_req, Some("-"));
    }
    if (request.path.is_some() && request.line.is_some())
        || (request.action == ReviewAction::Comment
            && request
                .body
                .as_deref()
                .is_some_and(|b| !b.trim().is_empty()))
    {
        return build_create_thread_args(target, request.number, Some("-"));
    }
    build_review_args(target, request)
}

fn build_review_args(
    target: &ForgeTarget,
    request: &ReviewRequest,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    let vote = match request.action {
        ReviewAction::Approve => "approve",
        ReviewAction::RequestChanges => "reject",
        ReviewAction::Comment => "wait-for-author",
    };
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "set-vote".to_owned(),
        "--id".to_owned(),
        request.number.to_string(),
        "--org".to_owned(),
        org_url,
        "--vote".to_owned(),
        vote.to_owned(),
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

fn build_merge_args(
    target: &ForgeTarget,
    options: &MergeRequestOptions,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    let mut args = vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "update".to_owned(),
        "--id".to_owned(),
        options.number.to_string(),
        "--org".to_owned(),
        org_url,
        "--output".to_owned(),
        "json".to_owned(),
    ];
    if options.auto {
        args.push("--auto-complete".to_owned());
        args.push("true".to_owned());
    } else {
        args.push("--status".to_owned());
        args.push("completed".to_owned());
    }
    if options.method == MergeMethod::Squash {
        args.push("--squash".to_owned());
        args.push("true".to_owned());
    }
    if options.delete_branch {
        args.push("--delete-source-branch".to_owned());
        args.push("true".to_owned());
    }
    Ok(args)
}
