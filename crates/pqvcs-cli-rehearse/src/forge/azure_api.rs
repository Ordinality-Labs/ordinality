//! Azure DevOps REST-bridge (`az devops invoke`) argument and payload builders.

use std::fmt::Write as _;

use crate::error::CliError;
use crate::forge::azure::split_azdo_repo;
use crate::forge::{
    CloseChangeRequest, ForgeTarget, MergeMethod, MergeRequestOptions, ReadyChangeRequest,
    ReopenChangeRequest, ResolveThreadRequest, ReviewAction, ReviewRequest, ThreadReplyRequest,
};

const AZ_API_VERSION: &str = "7.1";

fn build_invoke_args(
    org_url: String,
    area: &str,
    resource: &str,
    route_params: Vec<String>,
    http_method: Option<&str>,
    in_file: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "devops".to_owned(),
        "invoke".to_owned(),
        "--org".to_owned(),
        org_url,
        "--area".to_owned(),
        area.to_owned(),
        "--resource".to_owned(),
        resource.to_owned(),
    ];
    if !route_params.is_empty() {
        args.push("--route-parameters".to_owned());
        args.extend(route_params);
    }
    if let Some(method) = http_method {
        args.push("--http-method".to_owned());
        args.push(method.to_owned());
    }
    args.push("--api-version".to_owned());
    args.push(AZ_API_VERSION.to_owned());
    if let Some(path) = in_file {
        args.push("--in-file".to_owned());
        args.push(path.to_owned());
    }
    args.push("--output".to_owned());
    args.push("json".to_owned());
    args
}

pub(crate) fn build_policy_list_args(
    target: &ForgeTarget,
    number: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "policy".to_owned(),
        "list".to_owned(),
        "--id".to_owned(),
        number.to_string(),
        "--org".to_owned(),
        org_url,
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

pub(crate) fn build_pr_statuses_args(
    target: &ForgeTarget,
    number: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestStatuses",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={number}"),
        ],
        None,
        None,
    ))
}

pub(crate) fn build_reviewer_list_args(
    target: &ForgeTarget,
    number: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, _, _) = split_azdo_repo(target)?;
    Ok(vec![
        "repos".to_owned(),
        "pr".to_owned(),
        "reviewer".to_owned(),
        "list".to_owned(),
        "--id".to_owned(),
        number.to_string(),
        "--org".to_owned(),
        org_url,
        "--output".to_owned(),
        "json".to_owned(),
    ])
}

pub(crate) fn build_pr_threads_list_args(
    target: &ForgeTarget,
    number: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestThreads",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={number}"),
        ],
        None,
        None,
    ))
}

pub(crate) fn build_reply_thread_args(
    target: &ForgeTarget,
    request: &ThreadReplyRequest,
    in_file: Option<&str>,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestThreadComments",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={}", request.number),
            format!("threadId={}", request.thread_id),
        ],
        Some("POST"),
        in_file,
    ))
}

pub(crate) fn build_resolve_thread_args(
    target: &ForgeTarget,
    request: &ResolveThreadRequest,
    in_file: Option<&str>,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestThreads",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={}", request.number),
            format!("threadId={}", request.thread_id),
        ],
        Some("PATCH"),
        in_file,
    ))
}

pub(crate) fn build_create_thread_args(
    target: &ForgeTarget,
    number: u64,
    in_file: Option<&str>,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestThreads",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={number}"),
        ],
        Some("POST"),
        in_file,
    ))
}

pub(crate) fn build_pr_iterations_args(
    target: &ForgeTarget,
    number: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestIterations",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={number}"),
        ],
        None,
        None,
    ))
}

pub(crate) fn build_pr_iteration_changes_args(
    target: &ForgeTarget,
    number: u64,
    iteration_id: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, repo) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "git",
        "pullRequestIterationChanges",
        vec![
            format!("project={project}"),
            format!("repositoryId={repo}"),
            format!("pullRequestId={number}"),
            format!("iterationId={iteration_id}"),
        ],
        None,
        None,
    ))
}

pub(crate) fn build_logs_list_args(
    target: &ForgeTarget,
    build_id: &str,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, _) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "build",
        "logs",
        vec![format!("project={project}"), format!("buildId={build_id}")],
        None,
        None,
    ))
}

pub(crate) fn build_log_content_args(
    target: &ForgeTarget,
    build_id: &str,
    log_id: u64,
) -> Result<Vec<String>, CliError> {
    let (org_url, project, _) = split_azdo_repo(target)?;
    Ok(build_invoke_args(
        org_url,
        "build",
        "logs",
        vec![
            format!("project={project}"),
            format!("buildId={build_id}"),
            format!("logId={log_id}"),
        ],
        None,
        None,
    ))
}

fn json_escape_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(2));
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn reply_thread_payload(body: &str) -> String {
    format!(r#"{{"content":{},"commentType":1}}"#, json_escape_str(body))
}

pub(crate) fn resolve_thread_payload(resolved: bool) -> String {
    let status = if resolved { "fixed" } else { "active" };
    format!(r#"{{"status":"{status}"}}"#)
}

pub(crate) fn inline_thread_payload(path: &str, line: u64, body: &str) -> String {
    let normalized_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    format!(
        r#"{{"comments":[{{"content":{},"commentType":1}}],"status":"active","threadContext":{{"filePath":{},"rightFileStart":{{"line":{line},"offset":1}},"rightFileEnd":{{"line":{line},"offset":1}}}}}}"#,
        json_escape_str(body),
        json_escape_str(&normalized_path),
    )
}

pub(crate) fn top_level_thread_payload(body: &str) -> String {
    format!(
        r#"{{"comments":[{{"content":{},"commentType":1}}],"status":"active"}}"#,
        json_escape_str(body)
    )
}

pub(crate) fn build_close_args(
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

pub(crate) fn build_reopen_args(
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

pub(crate) fn build_ready_args(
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

pub(crate) fn plan_review_args(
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

pub(crate) fn build_review_args(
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

pub(crate) fn build_merge_args(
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
