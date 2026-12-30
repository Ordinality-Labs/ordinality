//! Gitea and Forgejo forge adapter backed by the `tea` CLI (`ORD_TEA`).

use std::process::{Command, Stdio};

use pqvcs_kernel::json::JsonValue as Value;

use crate::error::CliError;
use crate::forge::github::extract_trailing_number;
use crate::forge::{
    derive_decision_from_reviews, parse_forge_json, require_capability, validate_branch_name,
    validate_handle, validate_label_name, validate_list_state, validate_milestone,
    validate_pr_number, ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest,
    CreateChangeRequest, EditChangeRequest, ForgeAdapter, ForgeCapabilities, ForgeKind,
    ForgeStatus, ForgeTarget, ListChangeRequestFilters, MergeMethod, MergeRequestOptions,
    PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest, ResolveThreadRequest, ReviewAction,
    ReviewEntry, ReviewFeedback, ReviewRequest, ThreadReplyRequest, TopLevelComment,
};

/// Environment variable overriding the `tea` executable (used in tests and custom installs).
pub(crate) const TEA_ENV: &str = "ORD_TEA";

/// Gitea / Forgejo adapter delegating to `tea` with interactive prompts disabled.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TeaAdapter {
    pub(crate) kind: ForgeKind,
}

impl TeaAdapter {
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
    fn capabilities(&self) -> ForgeCapabilities {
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
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_view_args(target, number);
        let stdout = self.run(&args)?;
        parse_tea_pr_view_json(&stdout)
    }

    fn diff(&self, _target: &ForgeTarget, _number: u64) -> Result<String, CliError> {
        require_capability(self.kind, self.capabilities().diff, "pr diff").map(|()| String::new())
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
        _target: &ForgeTarget,
        _number: u64,
        _required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError> {
        require_capability(self.kind, self.capabilities().checks, "pr checks").map(|()| Vec::new())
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
        _target: &ForgeTarget,
        _request: &EditChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError> {
        Err(CliError::Forge(format!(
            "pr edit is not supported by the {} adapter",
            self.kind.as_str()
        )))
    }

    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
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
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_reopen_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn ready(
        &self,
        _target: &ForgeTarget,
        _request: &ReadyChangeRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        require_capability(self.kind, self.capabilities().draft_toggle, "pr ready")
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
                self.kind,
                self.capabilities().inline_comments,
                "inline review comments",
            )?;
        }
        if request.reply_to.is_some() || request.resolve.is_some() || request.unresolve.is_some() {
            require_capability(
                self.kind,
                self.capabilities().thread_actions,
                "review thread actions",
            )?;
        }
        let args = build_review_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let args = build_reviews_args(target, number);
        let stdout = self.run(&args)?;
        parse_tea_reviews_json(&stdout)
    }

    fn reply_thread(
        &self,
        _target: &ForgeTarget,
        _request: &ThreadReplyRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        require_capability(self.kind, self.capabilities().thread_actions, "pr reply")
    }

    fn set_thread_resolved(
        &self,
        _target: &ForgeTarget,
        _request: &ResolveThreadRequest,
        _approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        require_capability(
            self.kind,
            self.capabilities().thread_actions,
            "pr resolve-thread",
        )
    }

    fn check_logs(&self, _target: &ForgeTarget, _check: &CheckStatus) -> Result<String, CliError> {
        require_capability(
            self.kind,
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
            require_capability(self.kind, self.capabilities().merge_queue, "merge queue")?;
        }
        let args = build_merge_args(target, options);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String> {
        let mut argv = vec!["tea".to_owned()];
        match op {
            PlannedForgeOp::Create(req) => argv.extend(build_create_args(target, req)),
            PlannedForgeOp::Edit(_) => {
                return vec![format!(
                    "# unsupported by {} adapter: pr edit",
                    self.kind.as_str()
                )];
            }
            PlannedForgeOp::Checkout { number } => argv.extend(build_checkout_args(target, number)),
            PlannedForgeOp::Close(req) => argv.extend(build_close_args(target, req)),
            PlannedForgeOp::Reopen(req) => argv.extend(build_reopen_args(target, req)),
            PlannedForgeOp::Ready(_) => {
                return vec![format!(
                    "# unsupported by {} adapter: pr ready",
                    self.kind.as_str()
                )];
            }
            PlannedForgeOp::Review(req) => argv.extend(build_review_args(target, req)),
            PlannedForgeOp::ReplyThread(_) => {
                return vec![format!(
                    "# unsupported by {} adapter: pr reply",
                    self.kind.as_str()
                )];
            }
            PlannedForgeOp::ResolveThread(_) => {
                return vec![format!(
                    "# unsupported by {} adapter: pr resolve-thread",
                    self.kind.as_str()
                )];
            }
            PlannedForgeOp::Merge(opts) => argv.extend(build_merge_args(target, opts)),
        }
        argv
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
        ReviewAction::Approve => vec![
            "pulls".to_owned(),
            "approve".to_owned(),
            request.number.to_string(),
        ],
        ReviewAction::RequestChanges => vec![
            "pulls".to_owned(),
            "reject".to_owned(),
            request.number.to_string(),
        ],
        ReviewAction::Comment => vec!["comment".to_owned(), request.number.to_string()],
    };
    push_repo_flag(&mut args, target);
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

pub(super) fn parse_tea_pr_list_json(stdout: &str) -> Result<Vec<ChangeRequestSummary>, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value = parse_forge_json(trimmed)?;
    let items = value
        .as_array()
        .ok_or_else(|| CliError::Forge("tea pulls list JSON was not an array".to_owned()))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| CliError::Forge("tea pulls list item was not an object".to_owned()))?;
        let number = obj
            .get("index")
            .or_else(|| obj.get("number"))
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Forge("tea pulls list item missing index".to_owned()))?;
        let author = obj
            .get("user")
            .or_else(|| obj.get("poster"))
            .and_then(Value::as_object)
            .and_then(|u| u.get("login").or_else(|| u.get("username")))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let base_ref = obj
            .get("base")
            .and_then(Value::as_object)
            .and_then(|b| b.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let head_ref = obj
            .get("head")
            .and_then(Value::as_object)
            .and_then(|h| h.get("ref"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let head_oid = obj
            .get("head")
            .and_then(Value::as_object)
            .and_then(|h| h.get("sha"))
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
            state: obj
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("open")
                .to_ascii_uppercase(),
            author,
            base_ref,
            head_ref,
            head_oid,
            url: obj
                .get("html_url")
                .or_else(|| obj.get("url"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            body: obj.get("body").and_then(Value::as_str).map(str::to_owned),
        });
    }
    Ok(out)
}

fn parse_tea_pr_view_json(stdout: &str) -> Result<ChangeRequestView, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(CliError::Forge(
            "tea returned empty output for pull request view".to_owned(),
        ));
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("tea pull view JSON was not an object".to_owned()))?;
    let number = obj
        .get("index")
        .or_else(|| obj.get("number"))
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::Forge("tea pull view JSON missing index".to_owned()))?;
    let author = obj
        .get("user")
        .or_else(|| obj.get("poster"))
        .and_then(Value::as_object)
        .and_then(|u| u.get("login").or_else(|| u.get("username")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let base_ref = obj
        .get("base")
        .and_then(Value::as_object)
        .and_then(|b| b.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let head_ref = obj
        .get("head")
        .and_then(Value::as_object)
        .and_then(|h| h.get("ref"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let head_oid = obj
        .get("head")
        .and_then(Value::as_object)
        .and_then(|h| h.get("sha"))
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
        state: obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_ascii_uppercase(),
        author,
        base_ref,
        head_ref,
        head_oid,
        url: obj
            .get("html_url")
            .or_else(|| obj.get("url"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body: obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        is_draft: obj.get("draft").and_then(Value::as_bool).unwrap_or(false),
    })
}

fn normalize_tea_review_state(raw: &str) -> String {
    match raw.trim().to_ascii_uppercase().as_str() {
        "APPROVED" | "APPROVE" => "APPROVED".to_owned(),
        "REQUEST_CHANGES" | "CHANGES_REQUESTED" | "REJECT" | "REJECTED" => {
            "CHANGES_REQUESTED".to_owned()
        }
        "COMMENT" | "COMMENTED" => "COMMENTED".to_owned(),
        "DISMISSED" => "DISMISSED".to_owned(),
        "PENDING" => "PENDING".to_owned(),
        other => other.to_owned(),
    }
}

fn tea_login(obj: &std::collections::BTreeMap<String, Value>) -> String {
    obj.get("user")
        .or_else(|| obj.get("poster"))
        .or_else(|| obj.get("author"))
        .and_then(Value::as_object)
        .and_then(|u| u.get("login").or_else(|| u.get("username")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

pub(super) fn parse_tea_reviews_json(stdout: &str) -> Result<ReviewFeedback, CliError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(ReviewFeedback::default());
    }
    let value = parse_forge_json(trimmed)?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::Forge("tea pull comments JSON was not an object".to_owned()))?;

    let mut reviews = Vec::new();
    if let Some(raw_reviews) = obj.get("reviews").and_then(Value::as_array) {
        for rev_obj in raw_reviews.iter().filter_map(Value::as_object) {
            let raw_state = rev_obj
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("COMMENTED");
            reviews.push(ReviewEntry {
                author: tea_login(rev_obj),
                state: normalize_tea_review_state(raw_state),
                body: rev_obj
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                submitted_at: rev_obj
                    .get("submitted_at")
                    .or_else(|| rev_obj.get("created_at"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let mut comments = Vec::new();
    if let Some(raw_comments) = obj.get("comments").and_then(Value::as_array) {
        for c in raw_comments.iter().filter_map(Value::as_object) {
            comments.push(TopLevelComment {
                author: tea_login(c),
                body: c
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                created_at: c
                    .get("created_at")
                    .or_else(|| c.get("created"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
        }
    }

    let review_decision = obj
        .get("review_decision")
        .or_else(|| obj.get("reviewDecision"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| derive_decision_from_reviews(&reviews));
    Ok(ReviewFeedback {
        review_decision,
        reviews,
        comments,
        threads: Vec::new(),
    })
}
