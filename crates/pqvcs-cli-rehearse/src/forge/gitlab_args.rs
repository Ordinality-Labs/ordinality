//! CLI argument builders for the `glab` fallback transport.

use crate::forge::gitlab_reviews::{
    build_discussion_reply_args, build_discussion_resolve_args, build_note_args,
};
use crate::forge::{
    CloseChangeRequest, CreateChangeRequest, EditChangeRequest, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeRequestOptions, ReadyChangeRequest,
    ReopenChangeRequest, ReviewAction, ReviewRequest,
};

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

pub(crate) fn build_create_args(
    target: &ForgeTarget,
    request: &CreateChangeRequest,
) -> Vec<String> {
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

pub(crate) fn build_edit_args(target: &ForgeTarget, request: &EditChangeRequest) -> Vec<String> {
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

pub(crate) fn build_checkout_args(target: &ForgeTarget, number: u64) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "checkout".to_owned(),
        number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

pub(crate) fn build_close_args(target: &ForgeTarget, request: &CloseChangeRequest) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "close".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

pub(crate) fn build_reopen_args(
    target: &ForgeTarget,
    request: &ReopenChangeRequest,
) -> Vec<String> {
    vec![
        "mr".to_owned(),
        "reopen".to_owned(),
        request.number.to_string(),
        "--repo".to_owned(),
        target.repo_arg(),
    ]
}

pub(crate) fn build_ready_args(target: &ForgeTarget, request: &ReadyChangeRequest) -> Vec<String> {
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

pub(crate) fn build_review_action_args(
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

pub(crate) fn build_inline_discussion_args(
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

pub(crate) fn build_review_args(target: &ForgeTarget, request: &ReviewRequest) -> Vec<String> {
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
        ReviewAction::Approve | ReviewAction::RequestChanges => {
            build_review_action_args(target, request.number, request.action)
        }
        ReviewAction::Comment => build_note_args(
            target,
            request.number,
            request.body.as_deref().unwrap_or_default(),
        ),
    }
}

pub(crate) fn build_merge_args(target: &ForgeTarget, options: &MergeRequestOptions) -> Vec<String> {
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
