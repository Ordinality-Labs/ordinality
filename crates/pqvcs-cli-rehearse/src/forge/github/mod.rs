//! GitHub forge adapter with native HTTPS REST v3 / GraphQL transport and `gh` CLI (`ORD_GH`) fallback.

mod cli_args;
pub(crate) mod http;
pub(crate) mod parse;

use std::process::{Command, Stdio};

pub(crate) use self::cli_args::build_list_args;
use self::cli_args::{
    build_checkout_args, build_close_args, build_create_args, build_edit_args, build_enqueue_args,
    build_graphql_reply_args, build_graphql_thread_state_args, build_merge_args, build_ready_args,
    build_reopen_args, build_reply_thread_args, build_resolve_thread_args, build_review_args,
};
use self::parse::{
    parse_pr_checks, parse_pr_list, parse_pr_review_threads_json, parse_pr_reviews_view_json,
    parse_pr_status_json, parse_pr_view, parse_pr_view_json,
};
use crate::error::CliError;
use crate::forge::auth::{resolve_auth, ForgeAuth};
use crate::forge::{
    require_planned_op_capability, validate_branch_name, validate_handle, validate_label_name,
    validate_line_number, validate_list_state, validate_milestone, validate_numeric_id,
    validate_pr_number, validate_review_path, validate_thread_id, ChangeRequestSummary,
    ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest, EditChangeRequest,
    ForgeAdapter, ForgeCapabilities, ForgeKind, ForgeStatus, ForgeTarget, ListChangeRequestFilters,
    MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest,
    ResolveThreadRequest, ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

/// Environment variable overriding the `gh` executable (used in tests and custom installs).
pub(crate) const GH_ENV: &str = "ORD_GH";

const GITHUB_REVIEW_THREADS_QUERY: &str = "query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){pullRequest(number:$number){reviewThreads(first:100){nodes{id isResolved path line originalLine comments(first:100){nodes{id author{login} body createdAt}}}}}}}";
pub(super) const GITHUB_REPLY_THREAD_MUTATION: &str = "mutation($threadId:ID!,$body:String!){addPullRequestReviewThreadReply(input:{pullRequestReviewThreadId:$threadId,body:$body}){comment{id}}}";
pub(super) const GITHUB_RESOLVE_THREAD_MUTATION: &str = "mutation($threadId:ID!){resolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}";
pub(super) const GITHUB_UNRESOLVE_THREAD_MUTATION: &str = "mutation($threadId:ID!){unresolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}";
pub(super) const GITHUB_ENQUEUE_PR_MUTATION: &str = "mutation($pullRequestId:ID!){enqueuePullRequest(input:{pullRequestId:$pullRequestId}){mergeQueueEntry{id state position}}}";

/// GitHub adapter using native HTTPS REST/GraphQL when credentials are available,
/// falling back to the `gh` CLI with interactive prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct GitHubAdapter;

impl GitHubAdapter {
    fn native_auth(target: &ForgeTarget) -> Option<ForgeAuth> {
        resolve_auth(ForgeKind::GitHub, http::host_for(target))
    }

    fn run(&self, args: &[String]) -> Result<String, CliError> {
        let exe = crate::env::var_os(GH_ENV).unwrap_or_else(|| "gh".into());
        let mut command = Command::new(exe);
        command
            .args(args)
            .env("GH_PROMPT_DISABLED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::env::apply_to_command(&mut command);
        let output = command.output().map_err(|error| {
            CliError::Forge(format!(
                "gh could not be started: {}",
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?;
        if !output.status.success() {
            return Err(crate::forge::format_forge_command_failure(
                "gh",
                output.status,
                &output.stderr,
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl ForgeAdapter for GitHubAdapter {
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
            return http::list(target, &auth, state, limit, filters);
        }
        let args = build_list_args(target, state, limit, filters);
        let stdout = self.run(&args)?;
        parse_pr_list(&stdout)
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
            let items = http::list(target, &auth, state, 100, &filters)?;
            return Ok(items
                .into_iter()
                .filter(|item| item.head_ref == head_ref)
                .collect());
        }
        let repo = target.repo_arg();
        let args = vec![
            "pr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            repo,
            "--state".to_owned(),
            state.to_owned(),
            "--head".to_owned(),
            head_ref.to_owned(),
            "--limit".to_owned(),
            "100".to_owned(),
            "--json".to_owned(),
            "number,title,state,author,baseRefName,headRefName,headRefOid,url,body".to_owned(),
            "--jq".to_owned(),
            r#".[] | [.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // ""), (.body // "")] | @tsv"#.to_owned(),
        ];
        let stdout = self.run(&args)?;
        let items = parse_pr_list(&stdout)?;
        Ok(items
            .into_iter()
            .filter(|item| item.head_ref == head_ref)
            .collect())
    }

    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::view(target, &auth, number);
        }
        let repo = target.repo_arg();
        let args = vec![
            "pr".to_owned(),
            "view".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            repo,
            "--json".to_owned(),
            "number,title,state,author,baseRefName,headRefName,headRefOid,url,body,isDraft"
                .to_owned(),
            "--jq".to_owned(),
            r#"[.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // ""), (.body // ""), (.isDraft // false)] | @tsv"#.to_owned(),
        ];
        let stdout = self.run(&args)?;
        parse_pr_view(&stdout)
    }

    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::diff(target, &auth, number);
        }
        let args = vec![
            "pr".to_owned(),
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
        if let Some(auth) = Self::native_auth(target) {
            return http::checkout(target, &auth, number);
        }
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
        if let Some(auth) = Self::native_auth(target) {
            return http::checks(target, &auth, number, required_only);
        }
        let mut args = vec![
            "pr".to_owned(),
            "checks".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
        ];
        if required_only {
            args.push("--required".to_owned());
        }
        args.extend(["--json".to_owned(), "name,state,bucket,link".to_owned()]);
        let stdout = self.run(&args)?;
        let mut items = parse_pr_checks(&stdout)?;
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
        validate_create_metadata(request)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::create(target, &auth, request, approval);
        }
        let args = build_create_args(target, request);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_pr_view_json(trimmed);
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
        validate_edit_metadata(request)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::edit(target, &auth, request, approval);
        }
        let args = build_edit_args(target, request);
        let stdout = self.run(&args)?;
        let trimmed = stdout.trim();
        if trimmed.starts_with('{') {
            return parse_pr_view_json(trimmed);
        }
        let url = trimmed
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(str::trim)
            .unwrap_or_default()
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
            return http::close(target, &auth, request, approval);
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
            return http::reopen(target, &auth, request, approval);
        }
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
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::ready(target, &auth, request, approval);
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
            return http::status(target, &auth, current_branch);
        }
        let args = vec![
            "pr".to_owned(),
            "status".to_owned(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--json".to_owned(),
            "number,title,state,author,baseRefName,headRefName,headRefOid,url".to_owned(),
        ];
        let stdout = self.run(&args)?;
        let mut status = parse_pr_status_json(&stdout)?;
        if status.current_branch.is_none()
            && let Some(branch) = current_branch
        {
            status.current_branch = status
                .created_by_you
                .iter()
                .find(|item| item.head_ref == branch)
                .cloned();
        }
        Ok(status)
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
        if let Some(auth) = Self::native_auth(target) {
            return http::review(target, &auth, request, approval);
        }
        if request.reply_to.is_some() || request.resolve.is_some() || request.unresolve.is_some() {
            if let Some(thread_id) = request.reply_to.as_deref() {
                let args = build_graphql_reply_args(
                    target,
                    thread_id,
                    request.body.as_deref().unwrap_or_default(),
                );
                let _ = self.run(&args)?;
            }
            if let Some(thread_id) = request.resolve.as_deref() {
                let args = build_graphql_thread_state_args(target, thread_id, true);
                let _ = self.run(&args)?;
            }
            if let Some(thread_id) = request.unresolve.as_deref() {
                let args = build_graphql_thread_state_args(target, thread_id, false);
                let _ = self.run(&args)?;
            }
            return Ok(());
        }
        let args = build_review_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::reviews(target, &auth, number);
        }
        let view_args = vec![
            "pr".to_owned(),
            "view".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--json".to_owned(),
            "reviewDecision,reviews,comments".to_owned(),
        ];
        let view_stdout = self.run(&view_args)?;
        let (review_decision, reviews, comments) = parse_pr_reviews_view_json(&view_stdout)?;

        let (owner, name) = target.repo.split_once('/').ok_or_else(|| {
            CliError::Forge(format!("invalid GitHub repository '{}'", target.repo))
        })?;
        let mut threads_args = vec!["api".to_owned()];
        if let Some(host) = target.host.as_deref() {
            threads_args.push("--hostname".to_owned());
            threads_args.push(host.to_owned());
        }
        threads_args.extend([
            "graphql".to_owned(),
            "-f".to_owned(),
            format!("query={GITHUB_REVIEW_THREADS_QUERY}"),
            "-f".to_owned(),
            format!("owner={owner}"),
            "-f".to_owned(),
            format!("name={name}"),
            "-F".to_owned(),
            format!("number={number}"),
        ]);
        let threads_stdout = self.run(&threads_args)?;
        let threads = parse_pr_review_threads_json(&threads_stdout)?;

        Ok(ReviewFeedback {
            review_decision,
            reviews,
            comments,
            threads,
        })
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
            return http::reply_thread(target, &auth, request, approval);
        }
        let args = build_reply_thread_args(target, request);
        let _ = self.run(&args)?;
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
            return http::set_thread_resolved(target, &auth, request, approval);
        }
        let args = build_resolve_thread_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
        if let Some(auth) = Self::native_auth(target) {
            return http::check_logs(target, &auth, check);
        }
        if let Some(run_id) = check.run_id.as_deref() {
            validate_numeric_id("run", run_id)?;
            let mut args = vec![
                "run".to_owned(),
                "view".to_owned(),
                run_id.to_owned(),
                "--repo".to_owned(),
                target.repo_arg(),
            ];
            if let Some(job_id) = check.job_id.as_deref() {
                validate_numeric_id("job", job_id)?;
                args.push("--job".to_owned());
                args.push(job_id.to_owned());
            }
            args.push("--log-failed".to_owned());
            return self.run(&args);
        }
        if let Some(job_id) = check.job_id.as_deref() {
            validate_numeric_id("job", job_id)?;
            let mut args = vec!["api".to_owned()];
            if let Some(host) = target.host.as_deref() {
                args.push("--hostname".to_owned());
                args.push(host.to_owned());
            }
            args.push(format!("repos/{}/actions/jobs/{job_id}/logs", target.repo));
            return self.run(&args);
        }
        Err(CliError::Forge(format!(
            "cannot fetch failed logs for check '{}': no GitHub Actions run or job id found",
            crate::display::escape(check.name.as_bytes())
        )))
    }

    fn merge(
        &self,
        target: &ForgeTarget,
        options: &MergeRequestOptions,
        approval: &pqvcs_cli_runtime::RemoteActionApproval,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        if let Some(auth) = Self::native_auth(target) {
            return http::merge(target, &auth, options, approval);
        }
        if options.queue {
            let id_args = vec![
                "pr".to_owned(),
                "view".to_owned(),
                options.number.to_string(),
                "--repo".to_owned(),
                target.repo_arg(),
                "--json".to_owned(),
                "id".to_owned(),
                "--jq".to_owned(),
                ".id".to_owned(),
            ];
            let node_id = self.run(&id_args)?.trim().to_owned();
            if node_id.is_empty() {
                return Err(CliError::Forge(format!(
                    "could not resolve GraphQL node ID for PR #{}",
                    options.number
                )));
            }
            let enqueue_args = build_enqueue_args(target, &node_id);
            let _ = self.run(&enqueue_args)?;
            return Ok(());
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
        require_planned_op_capability(ForgeKind::GitHub, self.capabilities(target), &op)?;
        let mut argv = vec!["gh".to_owned()];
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

fn validate_create_metadata(request: &CreateChangeRequest) -> Result<(), CliError> {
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
    Ok(())
}

fn validate_edit_metadata(request: &EditChangeRequest) -> Result<(), CliError> {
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
    Ok(())
}

pub(crate) fn extract_trailing_number(text: &str) -> Option<u64> {
    let trimmed = text.trim().trim_end_matches('/');
    let last = trimmed.rsplit('/').next()?;
    last.parse::<u64>().ok().filter(|&n| n > 0)
}

#[cfg(test)]
mod workflow_tests;
