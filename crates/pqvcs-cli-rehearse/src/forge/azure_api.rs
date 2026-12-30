//! Azure DevOps REST-bridge (`az devops invoke`) argument and payload builders.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::CliError;
use crate::forge::azure::split_azdo_repo;
use crate::forge::{ForgeTarget, ResolveThreadRequest, ThreadReplyRequest};

static PAYLOAD_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TempPayloadFile {
    path: PathBuf,
}

impl TempPayloadFile {
    pub(crate) fn create(contents: &str) -> Result<Self, CliError> {
        let seq = PAYLOAD_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("ord-az-payload-{pid}-{seq}.json"));
        std::fs::write(&path, contents).map_err(|error| {
            CliError::Forge(format!(
                "failed to write temporary az payload file: {}",
                crate::display::escape(error.to_string().as_bytes())
            ))
        })?;
        Ok(Self { path })
    }

    pub(crate) fn as_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempPayloadFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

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
