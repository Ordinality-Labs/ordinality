//! GitLab forge adapter backed by the `glab` CLI (`ORD_GLAB`).

use std::process::{Command, Stdio};

use crate::error::CliError;
use crate::forge::github::extract_trailing_number;
use crate::forge::gitlab_parse::{parse_mr_checks_json, parse_mr_list_json, parse_mr_view_json};
use crate::forge::gitlab_reviews::{
    build_approvals_api_args, build_discussion_reply_args, build_discussion_resolve_args,
    build_discussions_api_args, build_job_trace_args, build_reply_thread_args,
    build_resolve_thread_args, parse_gitlab_reviews,
};
use crate::forge::{
    validate_branch_name, validate_handle, validate_label_name, validate_line_number,
    validate_list_state, validate_milestone, validate_numeric_id, validate_pr_number,
    validate_review_path, validate_thread_id, ChangeRequestSummary, ChangeRequestView, CheckStatus,
    CloseChangeRequest, CreateChangeRequest, EditChangeRequest, ForgeAdapter, ForgeCapabilities,
    ForgeStatus, ForgeTarget, ListChangeRequestFilters, MergeMethod, MergeRequestOptions,
    PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest, ResolveThreadRequest, ReviewAction,
    ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

/// Environment variable overriding the `glab` executable (used in tests and custom installs).
pub(crate) const GLAB_ENV: &str = "ORD_GLAB";

/// GitLab adapter delegating to `glab` with interactive prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct GitLabAdapter;

impl GitLabAdapter {
    fn run(&self, args: &[String]) -> Result<String, CliError> {
        let exe = crate::env::var_os(GLAB_ENV).unwrap_or_else(|| "glab".into());
        let mut command = Command::new(exe);
        command
            .args(args)
            .env("GLAB_NO_PROMPT", "1")
            .env("NO_PROMPT", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        let output = command.output().map_err(|error| {
            CliError::Forge(format!(
                "glab could not be started: {}",
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?;
        if !output.status.success() {
            return Err(crate::forge::format_forge_command_failure(
                "glab",
                output.status,
                &output.stderr,
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl ForgeAdapter for GitLabAdapter {
    fn capabilities(&self) -> ForgeCapabilities {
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
        let args = vec![
            "mr".to_owned(),
            "diff".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
        ];
        self.run(&args)
    }

    fn checkout(&self, target: &ForgeTarget, number: u64) -> Result<(), CliError> {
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
        target.validate()?;
        validate_pr_number(number)?;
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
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
        if let (Some(path), Some(line)) = (request.path.as_deref(), request.line) {
            let discussion_args = build_inline_discussion_args(
                target,
                request.number,
                path,
                line,
                request.body.as_deref().unwrap_or_default(),
            );
            let _ = self.run(&discussion_args)?;
            if matches!(
                request.action,
                ReviewAction::Approve | ReviewAction::RequestChanges
            ) {
                let action_args = build_review_action_args(target, request.number, request.action);
                let _ = self.run(&action_args)?;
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
        let _ = self.run(&build_reply_thread_args(target, request))?;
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
        let _ = self.run(&build_resolve_thread_args(target, request))?;
        Ok(())
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        let args = build_merge_args(target, options);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String> {
        let mut argv = vec!["glab".to_owned()];
        match op {
            PlannedForgeOp::Create(req) => argv.extend(build_create_args(target, req)),
            PlannedForgeOp::Edit(req) => argv.extend(build_edit_args(target, req)),
            PlannedForgeOp::Checkout { number } => argv.extend(build_checkout_args(target, number)),
            PlannedForgeOp::Close(req) => argv.extend(build_close_args(target, req)),
            PlannedForgeOp::Reopen(req) => argv.extend(build_reopen_args(target, req)),
            PlannedForgeOp::Ready(req) => argv.extend(build_ready_args(target, req)),
            PlannedForgeOp::Review(req) => argv.extend(build_review_args(target, req)),
            PlannedForgeOp::ReplyThread(req) => argv.extend(build_reply_thread_args(target, req)),
            PlannedForgeOp::ResolveThread(req) => {
                argv.extend(build_resolve_thread_args(target, req))
            }
            PlannedForgeOp::Merge(opts) => argv.extend(build_merge_args(target, opts)),
        }
        argv
    }
}

pub(crate) fn build_list_args(
    target: &ForgeTarget,
    state: &str,
    limit: usize,
    filters: &ListChangeRequestFilters,
) -> Vec<String> {
    let mut args = vec![
        "mr".to_owned(),
        "list".to_owned(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--per-page".to_owned(),
        limit.to_string(),
        "--output".to_owned(),
        "json".to_owned(),
    ];
    match state {
        "closed" => args.push("--closed".to_owned()),
        "merged" => args.push("--merged".to_owned()),
        "all" => args.push("--all".to_owned()),
        _ => {}
    }
    if let Some(author) = filters.author.as_deref() {
        args.push("--author".to_owned());
        args.push(author.to_owned());
    }
    if let Some(assignee) = filters.assignee.as_deref() {
        args.push("--assignee".to_owned());
        args.push(assignee.to_owned());
    }
    for label in &filters.labels {
        args.push("--label".to_owned());
        args.push(label.clone());
    }
    if let Some(base) = filters.base.as_deref() {
        args.push("--target-branch".to_owned());
        args.push(base.to_owned());
    }
    if let Some(head) = filters.head.as_deref() {
        args.push("--source-branch".to_owned());
        args.push(head.to_owned());
    }
    if filters.draft {
        args.push("--draft".to_owned());
    }
    if let Some(search) = filters.search.as_deref() {
        args.push("--search".to_owned());
        args.push(search.to_owned());
    }
    args
}

fn build_create_args(target: &ForgeTarget, request: &CreateChangeRequest) -> Vec<String> {
    let mut args = vec![
        "mr".to_owned(),
        "create".to_owned(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--source-branch".to_owned(),
        request.head_ref.clone(),
        "--target-branch".to_owned(),
        request.base_ref.clone(),
        "--title".to_owned(),
        request.title.clone(),
        "--description".to_owned(),
        request.body.clone(),
        "--yes".to_owned(),
    ];
    if request.draft {
        args.push("--draft".to_owned());
    }
    for reviewer in &request.reviewers {
        args.push("--reviewer".to_owned());
        args.push(reviewer.clone());
    }
    for assignee in &request.assignees {
        args.push("--assignee".to_owned());
        args.push(assignee.clone());
    }
    for label in &request.labels {
        args.push("--label".to_owned());
        args.push(label.clone());
    }
    if let Some(milestone) = request.milestone.as_deref() {
        args.push("--milestone".to_owned());
        args.push(milestone.to_owned());
    }
    if request.fill {
        args.push("--fill".to_owned());
    }
    if request.web {
        args.push("--web".to_owned());
    }
    args
}

fn build_edit_args(target: &ForgeTarget, request: &EditChangeRequest) -> Vec<String> {
    let mut args = vec![
        "mr".to_owned(),
        "update".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    if let Some(base) = request.base_ref.as_deref() {
        args.push("--target-branch".to_owned());
        args.push(base.to_owned());
    }
    if let Some(title) = request.title.as_deref() {
        args.push("--title".to_owned());
        args.push(title.to_owned());
    }
    if let Some(body) = request.body.as_deref() {
        args.push("--description".to_owned());
        args.push(body.to_owned());
    }
    for label in &request.add_labels {
        args.push("--label".to_owned());
        args.push(label.clone());
    }
    for label in &request.remove_labels {
        args.push("--unlabel".to_owned());
        args.push(label.clone());
    }
    for reviewer in &request.add_reviewers {
        args.push("--reviewer".to_owned());
        args.push(reviewer.clone());
    }
    for reviewer in &request.remove_reviewers {
        args.push("--reviewer".to_owned());
        args.push(format!("-{reviewer}"));
    }
    for assignee in &request.add_assignees {
        args.push("--assignee".to_owned());
        args.push(assignee.clone());
    }
    for assignee in &request.remove_assignees {
        args.push("--assignee".to_owned());
        args.push(format!("-{assignee}"));
    }
    if let Some(milestone) = request.milestone.as_deref() {
        args.push("--milestone".to_owned());
        args.push(milestone.to_owned());
    }
    if request.web {
        args.push("--web".to_owned());
    }
    args
}

fn build_checkout_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "checkout".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

fn build_close_args(target: &ForgeTarget, request: &CloseChangeRequest) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "close".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

fn build_reopen_args(target: &ForgeTarget, request: &ReopenChangeRequest) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "reopen".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

fn build_ready_args(target: &ForgeTarget, request: &ReadyChangeRequest) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "update".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        if request.undo {
            "--draft".to_owned()
        } else {
            "--ready".to_owned()
        },
    ]
}

fn build_review_action_args(
    target: &ForgeTarget,
    number: u64,
    action: ReviewAction,
) -> Vec<String> {
    let subcmd = match action {
        ReviewAction::Approve => "approve",
        ReviewAction::RequestChanges => "revoke",
        ReviewAction::Comment => "note",
    };
    vec![
        "mr".to_owned(),
        subcmd.to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

fn build_inline_discussion_args(
    target: &ForgeTarget,
    number: u64,
    path: &str,
    line: u64,
    body: &str,
) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let encoded_repo = target.repo.replace('/', "%2F");
    args.extend([
        format!("projects/{encoded_repo}/merge_requests/{number}/discussions"),
        "--method".to_owned(),
        "POST".to_owned(),
        "-f".to_owned(),
        format!("body={body}"),
        "-f".to_owned(),
        "position[position_type]=text".to_owned(),
        "-f".to_owned(),
        format!("position[new_path]={path}"),
        "-F".to_owned(),
        format!("position[new_line]={line}"),
    ]);
    args
}

fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
    if let Some(id) = request.reply_to.as_deref() {
        return build_discussion_reply_args(
            target,
            request.number,
            id,
            request.body.as_deref().unwrap_or_default(),
        );
    }
    if let Some(id) = request.resolve.as_deref() {
        return build_discussion_resolve_args(target, request.number, id, true);
    }
    if let Some(id) = request.unresolve.as_deref() {
        return build_discussion_resolve_args(target, request.number, id, false);
    }
    if let (Some(path), Some(line)) = (request.path.as_deref(), request.line) {
        return build_inline_discussion_args(
            target,
            request.number,
            path,
            line,
            request.body.as_deref().unwrap_or_default(),
        );
    }
    match request.action {
        ReviewAction::Approve => build_review_action_args(target, request.number, request.action),
        ReviewAction::RequestChanges => {
            build_review_action_args(target, request.number, request.action)
        }
        ReviewAction::Comment => build_note_args(
            target,
            request.number,
            request.body.as_deref().unwrap_or_default(),
        ),
    }
}

fn build_note_args(target: &ForgeTarget, number: u64, body: &str) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "note".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--message".to_owned(),
        body.to_owned(),
    ]
}

fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
    let mut args = vec![
        "mr".to_owned(),
        "merge".to_owned(),
        options.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--yes".to_owned(),
    ];
    match options.method {
        MergeMethod::Merge => {}
        MergeMethod::Squash => args.push("--squash".to_owned()),
        MergeMethod::Rebase => args.push("--rebase".to_owned()),
    }
    if options.delete_branch {
        args.push("--remove-source-branch".to_owned());
    }
    if options.auto || options.queue {
        args.push("--auto-merge".to_owned());
    }
    args
}
