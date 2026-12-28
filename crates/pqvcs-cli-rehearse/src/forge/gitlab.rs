//! GitLab forge adapter backed by the `glab` CLI (`ORD_GLAB`).

use std::process::{Command, Stdio};

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::github::extract_trailing_number;
use crate::forge::gitlab_reviews::{
    build_approvals_api_args, build_discussions_api_args, parse_gitlab_reviews,
};
use crate::forge::{
    parse_forge_json, validate_branch_name, validate_label_name, validate_line_number,
    validate_list_state, validate_pr_number, validate_review_path, ChangeRequestSummary,
    ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest, EditChangeRequest,
    ForgeAdapter, ForgeKind, ForgeStatus, ForgeTarget, MergeMethod, MergeRequestOptions,
    PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest, ReviewAction, ReviewFeedback,
    ReviewRequest,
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
        let output = command
            .output()
            .map_err(|error| CliError::Forge(format!("glab could not be started: {error}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let first = stderr.lines().next().unwrap_or("no message").trim();
            return Err(CliError::Forge(format!("glab failed: {first}")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl ForgeAdapter for GitLabAdapter {
    fn kind(&self) -> ForgeKind {
        ForgeKind::GitLab
    }

    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        target.validate()?;
        validate_list_state(state)?;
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

    fn checks(&self, target: &ForgeTarget, number: u64) -> Result<Vec<CheckStatus>, CliError> {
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
        parse_mr_checks_json(&stdout)
    }

    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_branch_name(&request.base_ref)?;
        validate_branch_name(&request.head_ref)?;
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
    ) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(base) = request.base_ref.as_deref() {
            validate_branch_name(base)?;
        }
        for label in request.add_labels.iter().chain(&request.remove_labels) {
            validate_label_name(label)?;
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

    fn update_base(
        &self,
        target: &ForgeTarget,
        number: u64,
        base_ref: &str,
    ) -> Result<ChangeRequestView, CliError> {
        self.edit(
            target,
            &EditChangeRequest {
                number,
                base_ref: Some(base_ref.to_owned()),
                ..EditChangeRequest::default()
            },
        )
    }

    fn close(&self, target: &ForgeTarget, request: &CloseChangeRequest) -> Result<(), CliError> {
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

    fn reopen(&self, target: &ForgeTarget, request: &ReopenChangeRequest) -> Result<(), CliError> {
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

    fn ready(&self, target: &ForgeTarget, request: &ReadyChangeRequest) -> Result<(), CliError> {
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

    fn review(&self, target: &ForgeTarget, request: &ReviewRequest) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(path) = request.path.as_deref() {
            validate_review_path(path)?;
        }
        if let Some(line) = request.line {
            validate_line_number(line)?;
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

    fn merge(&self, target: &ForgeTarget, options: &MergeRequestOptions) -> Result<(), CliError> {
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
            PlannedForgeOp::UpdateBase { number, base_ref } => {
                argv.extend(build_update_base_args(target, number, base_ref));
            }
            PlannedForgeOp::Edit(req) => argv.extend(build_edit_args(target, req)),
            PlannedForgeOp::Checkout { number } => argv.extend(build_checkout_args(target, number)),
            PlannedForgeOp::Close(req) => argv.extend(build_close_args(target, req)),
            PlannedForgeOp::Reopen(req) => argv.extend(build_reopen_args(target, req)),
            PlannedForgeOp::Ready(req) => argv.extend(build_ready_args(target, req)),
            PlannedForgeOp::Review(req) => argv.extend(build_review_args(target, req)),
            PlannedForgeOp::Merge(opts) => argv.extend(build_merge_args(target, opts)),
        }
        argv
    }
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
    args
}

fn build_update_base_args(target: &ForgeTarget, number: u64, base_ref: &str) -> Vec<String> {
    build_edit_args(
        target,
        &EditChangeRequest {
            number,
            base_ref: Some(base_ref.to_owned()),
            ..EditChangeRequest::default()
        },
    )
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
    if options.auto {
        args.push("--auto-merge".to_owned());
    }
    args
}

fn normalize_gitlab_state(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "opened" | "open" => "OPEN".to_owned(),
        "closed" => "CLOSED".to_owned(),
        "merged" => "MERGED".to_owned(),
        other => other.to_ascii_uppercase(),
    }
}

fn parse_mr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("glab mr list JSON was not an array".to_owned()))?;
    let mut mrs = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("glab mr list element was not an object".to_owned()))?;
        let number = obj
            .get("iid")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Forge("glab mr list item missing iid".to_owned()))?;
        let author = obj
            .get("author")
            .and_then(Value::as_object)
            .and_then(|a| a.get("username"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let state =
            normalize_gitlab_state(obj.get("state").and_then(Value::as_str).unwrap_or("opened"));
        let head_oid = obj
            .get("sha")
            .and_then(Value::as_str)
            .or_else(|| {
                obj.get("diff_refs")
                    .and_then(Value::as_object)
                    .and_then(|d| d.get("head_sha"))
                    .and_then(Value::as_str)
            })
            .unwrap_or_default()
            .to_ascii_lowercase();
        mrs.push(ChangeRequestSummary {
            number,
            title: obj
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state,
            author,
            base_ref: obj
                .get("target_branch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_ref: obj
                .get("source_branch")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            head_oid,
            url: obj
                .get("web_url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body: obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
        });
    }
    Ok(mrs)
}

fn normalize_gitlab_check_bucket(status: &str) -> String {
    match status.to_ascii_lowercase().as_str() {
        "success" | "passed" | "manual" => "pass".to_owned(),
        "failed" | "error" => "fail".to_owned(),
        "skipped" => "skipping".to_owned(),
        "canceled" | "cancelled" => "cancel".to_owned(),
        _ => "pending".to_owned(),
    }
}

fn parse_mr_checks_json(stdout: &str) -> Result<Vec<CheckStatus>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("glab mr view JSON was not an object".to_owned()))?;
    let pipeline = obj
        .get("head_pipeline")
        .or_else(|| obj.get("pipeline"))
        .and_then(Value::as_object);
    let Some(pipeline) = pipeline else {
        return Ok(Vec::new());
    };

    if let Some(jobs) = pipeline.get("jobs").and_then(Value::as_array)
        && !jobs.is_empty()
    {
        let mut checks = Vec::with_capacity(jobs.len());
        for job in jobs {
            let Some(job_obj) = job.as_object() else {
                continue;
            };
            let raw_state = job_obj
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            checks.push(CheckStatus {
                name: job_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("job")
                    .to_owned(),
                state: raw_state.to_ascii_uppercase(),
                bucket: normalize_gitlab_check_bucket(raw_state),
                url: job_obj
                    .get("web_url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
        return Ok(checks);
    }

    let raw_state = pipeline
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let name = match pipeline.get("id").and_then(Value::as_u64) {
        Some(id) => format!("pipeline #{id}"),
        None => "pipeline".to_owned(),
    };
    Ok(vec![CheckStatus {
        name,
        state: raw_state.to_ascii_uppercase(),
        bucket: normalize_gitlab_check_bucket(raw_state),
        url: pipeline
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    }])
}

fn parse_mr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "glab returned empty output for mr view".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("glab mr view JSON was not an object".to_owned()))?;
    let number = obj
        .get("iid")
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("glab mr view JSON missing iid".to_owned()))?;
    let author = obj
        .get("author")
        .and_then(Value::as_object)
        .and_then(|a| a.get("username"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let state =
        normalize_gitlab_state(obj.get("state").and_then(Value::as_str).unwrap_or("opened"));
    let head_oid = obj
        .get("sha")
        .and_then(Value::as_str)
        .or_else(|| {
            obj.get("diff_refs")
                .and_then(Value::as_object)
                .and_then(|d| d.get("head_sha"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_draft = obj
        .get("draft")
        .and_then(Value::as_bool)
        .or_else(|| obj.get("work_in_progress").and_then(Value::as_bool))
        .unwrap_or(false);
    Ok(ChangeRequestView {
        number,
        title: obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state,
        author,
        base_ref: obj
            .get("target_branch")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_ref: obj
            .get("source_branch")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        head_oid,
        url: obj
            .get("web_url")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gitlab_mr_list_and_view_json() {
        let list_json = r#"[{"iid":17,"title":"Add GitLab adapter","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gitlab","sha":"ABCDEF1234","web_url":"https://gitlab.com/acme/sub/repo/-/merge_requests/17"}]"#;
        let list = parse_mr_list_json(list_json).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].number, 17);
        assert_eq!(list[0].state, "OPEN");
        assert_eq!(list[0].author, "bob");
        assert_eq!(list[0].base_ref, "main");
        assert_eq!(list[0].head_ref, "feat/gitlab");
        assert_eq!(list[0].head_oid, "abcdef1234");

        let view_json = r#"{"iid":17,"title":"Add GitLab adapter","state":"opened","author":{"username":"bob"},"target_branch":"main","source_branch":"feat/gitlab","sha":"ABCDEF1234","web_url":"https://gitlab.com/acme/sub/repo/-/merge_requests/17","description":"Body text","draft":true}"#;
        let view = parse_mr_view_json(view_json).unwrap();
        assert_eq!(view.number, 17);
        assert_eq!(view.body, "Body text");
        assert!(view.is_draft);
    }

    #[test]
    fn plans_gitlab_commands_for_dry_run() {
        let target = ForgeTarget {
            kind: ForgeKind::GitLab,
            host: Some("gitlab.corp.example".to_owned()),
            repo: "team/app".to_owned(),
        };
        let req = CreateChangeRequest {
            title: "MR 1".to_owned(),
            body: "Desc".to_owned(),
            base_ref: "main".to_owned(),
            head_ref: "feat/a".to_owned(),
            draft: false,
        };
        assert_eq!(
            GitLabAdapter.plan_command(&target, PlannedForgeOp::Create(&req)),
            vec![
                "glab",
                "mr",
                "create",
                "--repo",
                "gitlab.corp.example/team/app",
                "--source-branch",
                "feat/a",
                "--target-branch",
                "main",
                "--title",
                "MR 1",
                "--description",
                "Desc",
                "--yes"
            ]
        );

        let inline = ReviewRequest {
            number: 9,
            action: ReviewAction::Comment,
            body: Some("Check bounds".to_owned()),
            path: Some("src/main.rs".to_owned()),
            line: Some(15),
        };
        assert_eq!(
            GitLabAdapter.plan_command(&target, PlannedForgeOp::Review(&inline)),
            vec![
                "glab",
                "api",
                "--hostname",
                "gitlab.corp.example",
                "projects/team%2Fapp/merge_requests/9/discussions",
                "--method",
                "POST",
                "-f",
                "body=Check bounds",
                "-f",
                "position[position_type]=text",
                "-f",
                "position[new_path]=src/main.rs",
                "-F",
                "position[new_line]=15"
            ]
        );

        let checks = parse_mr_checks_json(
            r#"{"iid":9,"head_pipeline":{"id":501,"status":"success","web_url":"https://gitlab.corp.example/team/app/-/pipelines/501"}}"#,
        )
        .unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name, "pipeline #501");
        assert_eq!(checks[0].bucket, "pass");
    }
}
