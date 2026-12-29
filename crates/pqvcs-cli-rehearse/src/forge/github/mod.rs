//! GitHub forge adapter backed by the `gh` CLI (`ORD_GH`).

pub(crate) mod parse;

use std::process::{Command, Stdio};

use self::parse::{
    parse_pr_checks, parse_pr_list, parse_pr_review_threads_json, parse_pr_reviews_view_json,
    parse_pr_status_json, parse_pr_view, parse_pr_view_json,
};
use crate::error::CliError;
use crate::forge::{
    validate_branch_name, validate_label_name, validate_line_number, validate_list_state,
    validate_numeric_id, validate_pr_number, validate_review_path, validate_thread_id,
    ChangeRequestSummary, ChangeRequestView, CheckStatus, CloseChangeRequest, CreateChangeRequest,
    EditChangeRequest, ForgeAdapter, ForgeStatus, ForgeTarget, MergeMethod, MergeRequestOptions,
    PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest, ResolveThreadRequest, ReviewAction,
    ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

/// Environment variable overriding the `gh` executable (used in tests and custom installs).
pub(crate) const GH_ENV: &str = "ORD_GH";

const GITHUB_REVIEW_THREADS_QUERY: &str = "query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){pullRequest(number:$number){reviewThreads(first:100){nodes{id isResolved path line originalLine comments(first:100){nodes{id author{login} body createdAt}}}}}}}";
const GITHUB_REPLY_THREAD_MUTATION: &str = "mutation($threadId:ID!,$body:String!){addPullRequestReviewThreadReply(input:{pullRequestReviewThreadId:$threadId,body:$body}){comment{id}}}";
const GITHUB_RESOLVE_THREAD_MUTATION: &str = "mutation($threadId:ID!){resolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}";
const GITHUB_UNRESOLVE_THREAD_MUTATION: &str = "mutation($threadId:ID!){unresolveReviewThread(input:{threadId:$threadId}){thread{id isResolved}}}";

/// GitHub adapter delegating to `gh` with interactive prompts disabled.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct GitHubAdapter;

impl GitHubAdapter {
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
    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
    ) -> Result<Vec<ChangeRequestSummary>, CliError> {
        target.validate()?;
        validate_list_state(state)?;
        let repo = target.repo_arg();
        let args = vec![
            "pr".to_owned(),
            "list".to_owned(),
            "--repo".to_owned(),
            repo,
            "--state".to_owned(),
            state.to_owned(),
            "--limit".to_owned(),
            limit.to_string(),
            "--json".to_owned(),
            "number,title,state,author,baseRefName,headRefName,headRefOid,url,body".to_owned(),
            "--jq".to_owned(),
            r#".[] | [.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // ""), (.body // "")] | @tsv"#.to_owned(),
        ];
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
        let args = build_checkout_args(target, number);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn checks(&self, target: &ForgeTarget, number: u64) -> Result<Vec<CheckStatus>, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
        let args = vec![
            "pr".to_owned(),
            "checks".to_owned(),
            number.to_string(),
            "--repo".to_owned(),
            target.repo_arg(),
            "--json".to_owned(),
            "name,state,bucket,link".to_owned(),
        ];
        let stdout = self.run(&args)?;
        parse_pr_checks(&stdout)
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

    fn close(&self, target: &ForgeTarget, request: &CloseChangeRequest) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_close_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reopen(&self, target: &ForgeTarget, request: &ReopenChangeRequest) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        let args = build_reopen_args(target, request);
        let _ = self.run(&args)?;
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

    fn review(&self, target: &ForgeTarget, request: &ReviewRequest) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        if let Some(path) = request.path.as_deref() {
            validate_review_path(path)?;
        }
        if let Some(line) = request.line {
            validate_line_number(line)?;
        }
        let args = build_review_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError> {
        target.validate()?;
        validate_pr_number(number)?;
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
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        if request.body.trim().is_empty() {
            return Err(CliError::Forge(
                "reply requires a non-empty --body <TEXT>".to_owned(),
            ));
        }
        let args = build_reply_thread_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
    ) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(request.number)?;
        validate_thread_id(&request.thread_id)?;
        let args = build_resolve_thread_args(target, request);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError> {
        target.validate()?;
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

    fn merge(&self, target: &ForgeTarget, options: &MergeRequestOptions) -> Result<(), CliError> {
        target.validate()?;
        validate_pr_number(options.number)?;
        let args = build_merge_args(target, options);
        let _ = self.run(&args)?;
        Ok(())
    }

    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String> {
        let mut argv = vec!["gh".to_owned()];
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

fn build_create_args(target: &ForgeTarget, request: &CreateChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "create".to_owned(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--base".to_owned(),
        request.base_ref.clone(),
        "--head".to_owned(),
        request.head_ref.clone(),
        "--title".to_owned(),
        request.title.clone(),
        "--body".to_owned(),
        request.body.clone(),
    ];
    if request.draft {
        args.push("--draft".to_owned());
    }
    args
}

fn build_edit_args(target: &ForgeTarget, request: &EditChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "edit".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    if let Some(base) = request.base_ref.as_deref() {
        args.push("--base".to_owned());
        args.push(base.to_owned());
    }
    if let Some(title) = request.title.as_deref() {
        args.push("--title".to_owned());
        args.push(title.to_owned());
    }
    if let Some(body) = request.body.as_deref() {
        args.push("--body".to_owned());
        args.push(body.to_owned());
    }
    for label in &request.add_labels {
        args.push("--add-label".to_owned());
        args.push(label.clone());
    }
    for label in &request.remove_labels {
        args.push("--remove-label".to_owned());
        args.push(label.clone());
    }
    args
}

fn build_checkout_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    vec![
        "pr".to_owned(),
        "checkout".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

fn build_close_args(target: &ForgeTarget, request: &CloseChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "close".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    if let Some(comment) = request.comment.as_deref().filter(|c| !c.is_empty()) {
        args.push("--comment".to_owned());
        args.push(comment.to_owned());
    }
    if request.delete_branch {
        args.push("--delete-branch".to_owned());
    }
    args
}

fn build_reopen_args(target: &ForgeTarget, request: &ReopenChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "reopen".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    if let Some(comment) = request.comment.as_deref().filter(|c| !c.is_empty()) {
        args.push("--comment".to_owned());
        args.push(comment.to_owned());
    }
    args
}

fn build_ready_args(target: &ForgeTarget, request: &ReadyChangeRequest) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "ready".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    if request.undo {
        args.push("--undo".to_owned());
    }
    args
}

fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
    if let (Some(path), Some(line)) = (request.path.as_deref(), request.line) {
        let mut args = vec!["api".to_owned()];
        if let Some(host) = target.host.as_deref() {
            args.push("--hostname".to_owned());
            args.push(host.to_owned());
        }
        let event = match request.action {
            ReviewAction::Approve => "APPROVE",
            ReviewAction::Comment => "COMMENT",
            ReviewAction::RequestChanges => "REQUEST_CHANGES",
        };
        let body = request.body.as_deref().unwrap_or_default();
        args.extend([
            format!("repos/{}/pulls/{}/reviews", target.repo, request.number),
            "--method".to_owned(),
            "POST".to_owned(),
            "-f".to_owned(),
            format!("event={event}"),
            "-f".to_owned(),
            format!("comments[][path]={path}"),
            "-F".to_owned(),
            format!("comments[][line]={line}"),
            "-f".to_owned(),
            "comments[][side]=RIGHT".to_owned(),
            "-f".to_owned(),
            format!("comments[][body]={body}"),
        ]);
        return args;
    }

    let mut args = vec![
        "pr".to_owned(),
        "review".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    match request.action {
        ReviewAction::Approve => args.push("--approve".to_owned()),
        ReviewAction::Comment => args.push("--comment".to_owned()),
        ReviewAction::RequestChanges => args.push("--request-changes".to_owned()),
    }
    if let Some(body) = request.body.as_deref().filter(|b| !b.is_empty()) {
        args.push("--body".to_owned());
        args.push(body.to_owned());
    }
    args
}

fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "merge".to_owned(),
        options.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ];
    match options.method {
        MergeMethod::Merge => args.push("--merge".to_owned()),
        MergeMethod::Squash => args.push("--squash".to_owned()),
        MergeMethod::Rebase => args.push("--rebase".to_owned()),
    }
    if options.delete_branch {
        args.push("--delete-branch".to_owned());
    }
    if options.auto {
        args.push("--auto".to_owned());
    }
    args
}

fn build_reply_thread_args(target: &ForgeTarget, request: &ThreadReplyRequest) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    args.extend([
        "graphql".to_owned(),
        "-f".to_owned(),
        format!("query={GITHUB_REPLY_THREAD_MUTATION}"),
        "-f".to_owned(),
        format!("threadId={}", request.thread_id),
        "-f".to_owned(),
        format!("body={}", request.body),
    ]);
    args
}

fn build_resolve_thread_args(target: &ForgeTarget, request: &ResolveThreadRequest) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let mutation = if request.resolved {
        GITHUB_RESOLVE_THREAD_MUTATION
    } else {
        GITHUB_UNRESOLVE_THREAD_MUTATION
    };
    args.extend([
        "graphql".to_owned(),
        "-f".to_owned(),
        format!("query={mutation}"),
        "-f".to_owned(),
        format!("threadId={}", request.thread_id),
    ]);
    args
}

pub(crate) fn extract_trailing_number(text: &str) -> Option<u64> {
    let trimmed = text.trim().trim_end_matches('/');
    let last = trimmed.rsplit('/').next()?;
    last.parse::<u64>().ok().filter(|&n| n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_github_commands_for_dry_run() {
        let target = ForgeTarget {
            kind: crate::forge::ForgeKind::GitHub,
            host: None,
            repo: "acme/widgets".to_owned(),
        };
        let create = CreateChangeRequest {
            title: "Stack 1".to_owned(),
            body: "Details".to_owned(),
            base_ref: "main".to_owned(),
            head_ref: "feat/one".to_owned(),
            draft: true,
        };
        let cmd = GitHubAdapter.plan_command(&target, PlannedForgeOp::Create(&create));
        assert_eq!(
            cmd,
            vec![
                "gh",
                "pr",
                "create",
                "--repo",
                "acme/widgets",
                "--base",
                "main",
                "--head",
                "feat/one",
                "--title",
                "Stack 1",
                "--body",
                "Details",
                "--draft"
            ]
        );

        let merge = MergeRequestOptions {
            number: 42,
            method: MergeMethod::Squash,
            delete_branch: true,
            auto: true,
        };
        let merge_cmd = GitHubAdapter.plan_command(&target, PlannedForgeOp::Merge(&merge));
        assert_eq!(
            merge_cmd,
            vec![
                "gh",
                "pr",
                "merge",
                "42",
                "--repo",
                "acme/widgets",
                "--squash",
                "--delete-branch",
                "--auto"
            ]
        );
    }

    #[test]
    fn parses_legacy_three_column_and_full_tsv_list() {
        let legacy = parse_pr_list("7\tABCDEF\tfeat/one\n").unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].number, 7);
        assert_eq!(legacy[0].head_oid, "abcdef");
        assert_eq!(legacy[0].head_ref, "feat/one");

        let full = parse_pr_list(
            "42\tAdd PRs\tOPEN\talice\tmain\tfeat/pr\t1234AB\thttps://github.com/a/b/pull/42\n",
        )
        .unwrap();
        assert_eq!(full[0].number, 42);
        assert_eq!(full[0].title, "Add PRs");
        assert_eq!(full[0].base_ref, "main");
        assert_eq!(full[0].head_ref, "feat/pr");
        assert_eq!(full[0].body, None);

        let with_body = parse_pr_list(
            "42\tAdd PRs\tOPEN\talice\tmain\tfeat/pr\t1234AB\thttps://github.com/a/b/pull/42\tBody\\nline 2\n",
        )
        .unwrap();
        assert_eq!(with_body[0].body.as_deref(), Some("Body\nline 2"));
    }

    #[test]
    fn parses_github_checks_and_status_and_plans_inline_review() {
        let checks = parse_pr_checks(
            r#"[{"name":"ci/build","state":"SUCCESS","bucket":"pass","link":"https://github.com/a/b/actions/1"}]"#,
        )
        .unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name, "ci/build");
        assert_eq!(checks[0].bucket, "pass");

        let status = parse_pr_status_json(
            r#"{"currentBranch":{"number":5,"title":"Feat","state":"OPEN","baseRefName":"main","headRefName":"feat/x","headRefOid":"abcd","url":"https://github.com/a/b/pull/5"},"createdBy":[],"needsReview":[]}"#,
        )
        .unwrap();
        assert_eq!(status.current_branch.as_ref().map(|c| c.number), Some(5));

        let target = ForgeTarget {
            kind: crate::forge::ForgeKind::GitHub,
            host: Some("ghe.corp.example".to_owned()),
            repo: "acme/widgets".to_owned(),
        };
        let inline = ReviewRequest {
            number: 12,
            action: ReviewAction::Comment,
            body: Some("Nit: rename".to_owned()),
            path: Some("src/lib.rs".to_owned()),
            line: Some(42),
        };
        let cmd = GitHubAdapter.plan_command(&target, PlannedForgeOp::Review(&inline));
        assert_eq!(
            cmd,
            vec![
                "gh",
                "api",
                "--hostname",
                "ghe.corp.example",
                "repos/acme/widgets/pulls/12/reviews",
                "--method",
                "POST",
                "-f",
                "event=COMMENT",
                "-f",
                "comments[][path]=src/lib.rs",
                "-F",
                "comments[][line]=42",
                "-f",
                "comments[][side]=RIGHT",
                "-f",
                "comments[][body]=Nit: rename"
            ]
        );
    }
}
