//! CLI argument builders for the `gh` fallback transport.

use crate::forge::github::{
    GITHUB_ENQUEUE_PR_MUTATION, GITHUB_REPLY_THREAD_MUTATION, GITHUB_RESOLVE_THREAD_MUTATION,
    GITHUB_UNRESOLVE_THREAD_MUTATION,
};
use crate::forge::{
    CloseChangeRequest, CreateChangeRequest, EditChangeRequest, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeRequestOptions, ReadyChangeRequest,
    ReopenChangeRequest, ResolveThreadRequest, ReviewAction, ReviewRequest, ThreadReplyRequest,
};

pub(crate) fn build_list_args(
    target: &ForgeTarget,
    state: &str,
    limit: usize,
    filters: &ListChangeRequestFilters,
) -> Vec<String> {
    let mut args = vec![
        "pr".to_owned(),
        "list".to_owned(),
        "--repo".to_owned(),
        target.repo_arg(),
        "--state".to_owned(),
        state.to_owned(),
        "--limit".to_owned(),
        limit.to_string(),
    ];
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
        args.push("--base".to_owned());
        args.push(base.to_owned());
    }
    if let Some(head) = filters.head.as_deref() {
        args.push("--head".to_owned());
        args.push(head.to_owned());
    }
    if filters.draft {
        args.push("--draft".to_owned());
    }
    if let Some(search) = filters.search.as_deref() {
        args.push("--search".to_owned());
        args.push(search.to_owned());
    }
    args.extend([
        "--json".to_owned(),
        "number,title,state,author,baseRefName,headRefName,headRefOid,url,body".to_owned(),
        "--jq".to_owned(),
        r#".[] | [.number, (.title // ""), (.state // ""), (.author.login // ""), (.baseRefName // ""), (.headRefName // ""), (.headRefOid // ""), (.url // ""), (.body // "")] | @tsv"#.to_owned(),
    ]);
    args
}

pub(crate) fn build_create_args(
    target: &ForgeTarget,
    request: &CreateChangeRequest,
) -> Vec<String> {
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

pub(crate) fn build_edit_args(target: &ForgeTarget, request: &EditChangeRequest) -> Vec<String> {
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
    for reviewer in &request.add_reviewers {
        args.push("--add-reviewer".to_owned());
        args.push(reviewer.clone());
    }
    for reviewer in &request.remove_reviewers {
        args.push("--remove-reviewer".to_owned());
        args.push(reviewer.clone());
    }
    for assignee in &request.add_assignees {
        args.push("--add-assignee".to_owned());
        args.push(assignee.clone());
    }
    for assignee in &request.remove_assignees {
        args.push("--remove-assignee".to_owned());
        args.push(assignee.clone());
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

pub(crate) fn build_checkout_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    vec![
        "pr".to_owned(),
        "checkout".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

pub(crate) fn build_close_args(target: &ForgeTarget, request: &CloseChangeRequest) -> Vec<String> {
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

pub(crate) fn build_reopen_args(
    target: &ForgeTarget,
    request: &ReopenChangeRequest,
) -> Vec<String> {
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

pub(crate) fn build_ready_args(target: &ForgeTarget, request: &ReadyChangeRequest) -> Vec<String> {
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

pub(crate) fn build_graphql_reply_args(
    target: &ForgeTarget,
    thread_id: &str,
    body: &str,
) -> Vec<String> {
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
        format!("threadId={thread_id}"),
        "-f".to_owned(),
        format!("body={body}"),
    ]);
    args
}

pub(crate) fn build_graphql_thread_state_args(
    target: &ForgeTarget,
    thread_id: &str,
    resolve: bool,
) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    let mutation = if resolve {
        GITHUB_RESOLVE_THREAD_MUTATION
    } else {
        GITHUB_UNRESOLVE_THREAD_MUTATION
    };
    args.extend([
        "graphql".to_owned(),
        "-f".to_owned(),
        format!("query={mutation}"),
        "-f".to_owned(),
        format!("threadId={thread_id}"),
    ]);
    args
}

pub(crate) fn build_enqueue_args(target: &ForgeTarget, pull_request_id: &str) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.push("--hostname".to_owned());
        args.push(host.to_owned());
    }
    args.extend([
        "graphql".to_owned(),
        "-f".to_owned(),
        format!("query={GITHUB_ENQUEUE_PR_MUTATION}"),
        "-f".to_owned(),
        format!("pullRequestId={pull_request_id}"),
    ]);
    args
}

pub(crate) fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
    if let Some(thread_id) = request.reply_to.as_deref() {
        return build_graphql_reply_args(
            target,
            thread_id,
            request.body.as_deref().unwrap_or_default(),
        );
    }
    if let Some(thread_id) = request.resolve.as_deref() {
        return build_graphql_thread_state_args(target, thread_id, true);
    }
    if let Some(thread_id) = request.unresolve.as_deref() {
        return build_graphql_thread_state_args(target, thread_id, false);
    }
    let comments = request.resolved_comments();
    if !comments.is_empty() {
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
        args.extend([
            format!("repos/{}/pulls/{}/reviews", target.repo, request.number),
            "--method".to_owned(),
            "POST".to_owned(),
            "-f".to_owned(),
            format!("event={event}"),
        ]);
        if let Some(body) = request.summary_body() {
            args.push("-f".to_owned());
            args.push(format!("body={body}"));
        }
        for comment in &comments {
            args.extend([
                "-f".to_owned(),
                format!("comments[][path]={}", comment.path),
                "-F".to_owned(),
                format!("comments[][line]={}", comment.line),
                "-f".to_owned(),
                "comments[][side]=RIGHT".to_owned(),
                "-f".to_owned(),
                format!("comments[][body]={}", comment.body),
            ]);
        }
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

pub(crate) fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
    if options.queue {
        return build_enqueue_args(target, &format!("<PR#{}>", options.number));
    }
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

fn build_graphql_prefix(target: &ForgeTarget, query: &str) -> Vec<String> {
    let mut args = vec!["api".to_owned()];
    if let Some(host) = target.host.as_deref() {
        args.extend(["--hostname".to_owned(), host.to_owned()]);
    }
    args.extend([
        "graphql".to_owned(),
        "-f".to_owned(),
        format!("query={query}"),
    ]);
    args
}

pub(crate) fn build_reply_thread_args(
    target: &ForgeTarget,
    request: &ThreadReplyRequest,
) -> Vec<String> {
    let mut args = build_graphql_prefix(target, GITHUB_REPLY_THREAD_MUTATION);
    args.extend([
        "-f".to_owned(),
        format!("threadId={}", request.thread_id),
        "-f".to_owned(),
        format!("body={}", request.body),
    ]);
    args
}

pub(crate) fn build_resolve_thread_args(
    target: &ForgeTarget,
    request: &ResolveThreadRequest,
) -> Vec<String> {
    let mutation = if request.resolved {
        GITHUB_RESOLVE_THREAD_MUTATION
    } else {
        GITHUB_UNRESOLVE_THREAD_MUTATION
    };
    let mut args = build_graphql_prefix(target, mutation);
    args.extend(["-f".to_owned(), format!("threadId={}", request.thread_id)]);
    args
}
