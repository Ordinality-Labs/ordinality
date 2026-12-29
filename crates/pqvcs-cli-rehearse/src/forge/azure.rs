//! Azure DevOps Repos forge adapter backed by the `az` CLI (`ORD_AZ`).

use std::process::{Command, Stdio};

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::{
    parse_forge_json, require_capability, validate_branch_name, validate_handle,
    validate_list_state, validate_pr_number, ChangeRequestSummary, ChangeRequestView, CheckStatus,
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

fn split_azdo_repo(target: &ForgeTarget) -> Result<(String, String, String), CliError> {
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
            checks: false,
            reviews: false,
            inline_comments: false,
            thread_actions: false,
            merge_queue: false,
            draft_toggle: true,
            diff: false,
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

    fn diff(&self, _target: &ForgeTarget, _number: u64) -> Result<String, CliError> {
        require_capability(ForgeKind::AzureDevOps, self.capabilities().diff, "pr diff")
            .map(|()| String::new())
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
        _target: &ForgeTarget,
        _number: u64,
        _required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError> {
        require_capability(
            ForgeKind::AzureDevOps,
            self.capabilities().checks,
            "pr checks",
        )
        .map(|()| Vec::new())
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if request.path.is_some() || request.line.is_some() {
            require_capability(
                ForgeKind::AzureDevOps,
                self.capabilities().inline_comments,
                "inline review comments",
            )?;
        }
        if request.reply_to.is_some() || request.resolve.is_some() || request.unresolve.is_some() {
            require_capability(
                ForgeKind::AzureDevOps,
                self.capabilities().thread_actions,
                "review thread actions",
            )?;
        }
        let args = build_review_args(target, request)?;
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reviews(&self, _target: &ForgeTarget, _number: u64) -> Result<ReviewFeedback, CliError> {
        require_capability(
            ForgeKind::AzureDevOps,
            self.capabilities().reviews,
            "pr comments",
        )
        .map(|()| ReviewFeedback::default())
    }

    fn reply_thread(
        &self,
        _target: &ForgeTarget,
        _request: &ThreadReplyRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        require_capability(
            ForgeKind::AzureDevOps,
            self.capabilities().thread_actions,
            "pr reply",
        )
    }

    fn set_thread_resolved(
        &self,
        _target: &ForgeTarget,
        _request: &ResolveThreadRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        require_capability(
            ForgeKind::AzureDevOps,
            self.capabilities().thread_actions,
            "pr resolve-thread",
        )
    }

    fn check_logs(&self, _target: &ForgeTarget, _check: &CheckStatus) -> Result<String, CliError> {
        require_capability(
            ForgeKind::AzureDevOps,
            self.capabilities().checks,
            "pr checks --failed-logs",
        )
        .map(|()| String::new())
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

    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String> {
        let mut argv = vec!["az".to_owned()];
        let planned = match op {
            PlannedForgeOp::Create(req) => build_create_args(target, req),
            PlannedForgeOp::Edit(req) => build_edit_args(target, req),
            PlannedForgeOp::Checkout { number } => build_checkout_args(target, number),
            PlannedForgeOp::Close(req) => build_close_args(target, req),
            PlannedForgeOp::Reopen(req) => build_reopen_args(target, req),
            PlannedForgeOp::Ready(req) => build_ready_args(target, req),
            PlannedForgeOp::Review(req) => build_review_args(target, req),
            PlannedForgeOp::ReplyThread(req) => build_view_args(target, req.number),
            PlannedForgeOp::ResolveThread(req) => build_view_args(target, req.number),
            PlannedForgeOp::Merge(opts) => build_merge_args(target, opts),
        };
        if let Ok(extra) = planned {
            argv.extend(extra);
        }
        argv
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

fn strip_heads_prefix(raw: &str) -> String {
    raw.strip_prefix("refs/heads/").unwrap_or(raw).to_owned()
}

fn normalize_az_status(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "active" => "OPEN".to_owned(),
        "completed" => "MERGED".to_owned(),
        "abandoned" => "CLOSED".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

pub(super) fn parse_az_pr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("az repos pr list JSON was not an array".to_owned()))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("az repos pr list item was not an object".to_owned()))?;
        let number = obj
            .get("pullRequestId")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                CliError::Forge("az repos pr list item missing pullRequestId".to_owned())
            })?;
        let author = obj
            .get("createdBy")
            .and_then(Value::as_object)
            .and_then(|u| u.get("uniqueName").or_else(|| u.get("displayName")))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let head_oid = obj
            .get("lastMergeSourceCommit")
            .and_then(Value::as_object)
            .and_then(|c| c.get("commitId"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        out.push(ChangeRequestSummary {
            number,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state: normalize_az_status(
                obj.get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("active"),
            ),
            author,
            base_ref: strip_heads_prefix(
                obj.get("targetRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            head_ref: strip_heads_prefix(
                obj.get("sourceRefName")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            head_oid,
            url: obj
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body: obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok(out)
}

fn parse_az_pr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "az returned empty output for pull request view".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("az repos pr show JSON was not an object".to_owned()))?;
    let number = obj
        .get("pullRequestId")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("az repos pr show JSON missing pullRequestId".to_owned()))?;
    let author = obj
        .get("createdBy")
        .and_then(Value::as_object)
        .and_then(|u| u.get("uniqueName").or_else(|| u.get("displayName")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let head_oid = obj
        .get("lastMergeSourceCommit")
        .and_then(Value::as_object)
        .and_then(|c| c.get("commitId"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: normalize_az_status(
            obj.get("status")
                .and_then(Value::as_str)
                .unwrap_or("active"),
        ),
        author,
        base_ref: strip_heads_prefix(
            obj.get("targetRefName")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        head_ref: strip_heads_prefix(
            obj.get("sourceRefName")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        ),
        head_oid,
        url: obj
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("isDraft").and_then(Value::as_bool).unwrap_or(false),
    })
}
