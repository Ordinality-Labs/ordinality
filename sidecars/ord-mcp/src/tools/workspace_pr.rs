//! Workspace and pull request MCP tools (`ord workspace`, `ord pr`).

mod lifecycle;
mod review_stack;

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

pub(super) use self::lifecycle::{
    build_pr_checkout_args, build_pr_close_args, build_pr_edit_args, build_pr_ready_args,
    build_pr_reopen_args,
};
pub(super) use self::review_stack::{
    build_pr_merge_args, build_pr_reply_args, build_pr_resolve_thread_args, build_pr_review_args,
    build_pr_sync_args,
};

use super::{
    open_world_mutation_annotations, opt_bool, opt_str, opt_str_list, opt_u64,
    read_only_annotations, read_only_open_world_annotations, ToolArgsError,
};

const VALID_FORGES: &[&str] = &["github", "gitlab", "gitea", "forgejo", "azure-devops"];
const VALID_PR_STATES: &[&str] = &["open", "closed", "merged", "all"];

fn push_forge_overrides(
    map: &Map<String, Value>,
    out: &mut Vec<String>,
) -> Result<(), ToolArgsError> {
    if let Some(forge) = opt_str(map, "forge")? {
        if !VALID_FORGES.contains(&forge) {
            return Err(ToolArgsError::InvalidParams(format!(
                "invalid `forge` value `{forge}` (expected github, gitlab, gitea, forgejo, or azure-devops)"
            )));
        }
        out.push("--forge".to_owned());
        out.push(forge.to_owned());
    }
    if let Some(remote) = opt_str(map, "remote")? {
        if remote.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`remote` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--remote".to_owned());
        out.push(remote.to_owned());
    }
    if let Some(repo) = opt_str(map, "repo")? {
        if repo.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`repo` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--repo".to_owned());
        out.push(repo.to_owned());
    }
    Ok(())
}

fn opt_pr_number(map: &Map<String, Value>) -> Result<Option<u64>, ToolArgsError> {
    let number = opt_u64(map, "number")?;
    if number == Some(0) {
        return Err(ToolArgsError::InvalidParams(
            "`number` must be at least 1".to_owned(),
        ));
    }
    Ok(number)
}

fn req_pr_number(map: &Map<String, Value>) -> Result<u64, ToolArgsError> {
    match opt_pr_number(map)? {
        Some(n) => Ok(n),
        None => Err(ToolArgsError::InvalidParams(
            "`number` is required and must be at least 1".to_owned(),
        )),
    }
}

/// Read-only workspace and PR inspection tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_workspace_list".to_owned(),
            description: "List repository workspaces and their read-only status, active agent runs, dirty counts, and conflicts (`ord workspace list --status --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "status": {
                        "type": "boolean",
                        "description": "Include per-workspace active runs, dirty counts, conflicts, and stale state (defaults to `true`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Workspaces"),
        },
        ToolDefinition {
            name: "ord_pr_check".to_owned(),
            description: "Run local offline PR readiness checks (verify, provenance, rehearsal, and proof) (`ord pr check --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "head": { "type": "string", "description": "Source / head branch to check (conflicts with `stack`)." },
                    "stack": { "type": "boolean", "description": "Check every branch in the local branch stack in topological order." },
                    "base": { "type": "string", "description": "Target / base branch (defaults to remote trunk or `main`)." },
                    "against": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Sibling candidate revisions to rehearse pairwise merges against (`--against`)."
                    },
                    "compare": { "type": "string", "description": "Older revset to compare against via range-diff (conflicts with `predecessors`)." },
                    "predecessors": { "type": "boolean", "description": "Summarize inter-revision changes against each revision's first predecessor." },
                    "require_proof": { "type": "boolean", "description": "Fail readiness if no verified offline `.ocp` proof bundle is present." },
                    "proof": { "type": "string", "description": "Explicit path to an `.ocp` proof bundle to verify offline." },
                    "overlay_cap_mib": { "type": "integer", "minimum": 1, "maximum": 65536, "description": "Stop rehearsal after this many MiB of new overlay objects." },
                    "remote": { "type": "string", "description": "Override the Git remote name used to resolve the default trunk branch." },
                    "require_trusted": { "type": "boolean", "description": "Fail readiness if any signer or agent delegator is untrusted or revoked." },
                    "fail_on_revoked": { "type": "boolean", "description": "Fail readiness if any signer or agent delegator is revoked." },
                    "local_trust_only": { "type": "boolean", "description": "Evaluate only the repository-local trust store." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Check PR Readiness"),
        },
        ToolDefinition {
            name: "ord_pr_status".to_owned(),
            description: "Show pull/merge request status for the current branch or local stack (`ord pr status --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "stack": { "type": "boolean", "description": "Show the local branch stack with PR state, CI checks, and reviews." },
                    "base": { "type": "string", "description": "Override the trunk/base branch for `stack: true`." },
                    "forge": {
                        "type": "string",
                        "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                        "description": "Override the detected forge."
                    },
                    "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                    "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_open_world_annotations("Inspect PR Status"),
        },
        ToolDefinition {
            name: "ord_pr_view".to_owned(),
            description: "View metadata, diff, and optionally comments for a pull or merge request (`ord pr view --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "no_diff": { "type": "boolean", "description": "Show only metadata without fetching the unified diff." },
                    "comments": { "type": "boolean", "description": "Include review decision, top-level comments, and inline review threads." },
                    "unresolved": { "type": "boolean", "description": "Show only unresolved inline review threads (requires `comments: true`)." },
                    "forge": {
                        "type": "string",
                        "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                        "description": "Override the detected forge."
                    },
                    "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                    "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_open_world_annotations("View Pull Request"),
        },
        ToolDefinition {
            name: "ord_pr_comments".to_owned(),
            description: "Inspect review decisions, top-level comments, and inline review threads for a PR/MR (`ord pr comments --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "unresolved": { "type": "boolean", "description": "Show only unresolved inline review threads." },
                    "forge": {
                        "type": "string",
                        "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                        "description": "Override the detected forge."
                    },
                    "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                    "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_open_world_annotations("Inspect PR Comments"),
        },
        ToolDefinition {
            name: "ord_pr_checks".to_owned(),
            description: "Show CI check or pipeline statuses and optional failure logs for a PR/MR or stack (`ord pr checks --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted; conflicts with `stack`)." },
                    "stack": { "type": "boolean", "description": "Aggregate CI checks for every branch in the local stack." },
                    "base": { "type": "string", "description": "Override the trunk/base branch for `stack: true`." },
                    "required": { "type": "boolean", "description": "Only show and evaluate required checks." },
                    "failed_logs": { "type": "boolean", "description": "Fetch bounded failure logs for failing checks." },
                    "max_log_bytes": { "type": "integer", "minimum": 1, "maximum": 1048576, "description": "Maximum bytes of failure log output retained per failing check." },
                    "forge": {
                        "type": "string",
                        "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                        "description": "Override the detected forge."
                    },
                    "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                    "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_open_world_annotations("Inspect PR Checks"),
        },
        ToolDefinition {
            name: "ord_pr_list".to_owned(),
            description: "List pull requests or merge requests on the detected forge (`ord pr list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "state": {
                        "type": "string",
                        "enum": ["open", "closed", "merged", "all"],
                        "description": "Filter by request state (default `open`)."
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum number of requests to list (default 30, max 1000)." },
                    "author": { "type": "string", "minLength": 1, "description": "Filter by author login/handle." },
                    "assignee": { "type": "string", "minLength": 1, "description": "Filter by assignee login/handle." },
                    "labels": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Filter by label(s) (`--label`)."
                    },
                    "base": { "type": "string", "minLength": 1, "description": "Filter by target/base branch name." },
                    "head": { "type": "string", "minLength": 1, "description": "Filter by source/head branch name." },
                    "draft": { "type": "boolean", "description": "Filter to draft requests only (`--draft`)." },
                    "search": { "type": "string", "minLength": 1, "description": "Filter using a free-text search query (`--search`)." },
                    "forge": {
                        "type": "string",
                        "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                        "description": "Override the detected forge."
                    },
                    "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                    "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_open_world_annotations("List Pull Requests"),
        },
        ToolDefinition {
            name: "ord_pr_diff".to_owned(),
            description: "Print the unified diff for a pull request or merge request (`ord pr diff --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "forge": {
                        "type": "string",
                        "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                        "description": "Override the detected forge."
                    },
                    "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                    "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_open_world_annotations("Pull Request Diff"),
        },
    ]
}

/// Mutating pull request tools (`openWorldHint: true`; omits `--web`).
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    let mut tools = vec![ToolDefinition {
        name: "ord_pr_create".to_owned(),
        description: "Create a single or stacked pull request / merge request on the detected forge (`ord pr create --json`).".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "title": { "type": "string", "minLength": 1, "description": "Request title (`-t`)." },
                "body": { "type": "string", "description": "Request description body (`-b`)." },
                "base": { "type": "string", "minLength": 1, "description": "Target/base branch (`--base`)." },
                "head": { "type": "string", "minLength": 1, "description": "Source/head branch (`--head`; conflicts with `stack`)." },
                "stack": { "type": "boolean", "description": "Open or update linked requests for the entire local branch stack (`--stack`)." },
                "push": { "type": "boolean", "description": "Push unpushed branch(es) to the remote before opening requests (`--push`)." },
                "draft": { "type": "boolean", "description": "Open the request(s) as draft (`--draft`)." },
                "reviewers": {
                    "type": "array",
                    "items": { "type": "string", "minLength": 1 },
                    "description": "Request review from user(s) or team(s) (`-r`)."
                },
                "assignees": {
                    "type": "array",
                    "items": { "type": "string", "minLength": 1 },
                    "description": "Assign user(s) to the request (`-a`)."
                },
                "labels": {
                    "type": "array",
                    "items": { "type": "string", "minLength": 1 },
                    "description": "Add label(s) to the request (`-l`)."
                },
                "milestone": { "type": "string", "minLength": 1, "description": "Associate the request with a milestone (`-m`)." },
                "fill": { "type": "boolean", "description": "Populate title and body from commit history (`-f`)." },
                "attach_proof": { "type": "boolean", "description": "Attach a verified `.ocp` proof receipt summary (`--attach-proof`)." },
                "proof": { "type": "string", "minLength": 1, "description": "Explicit path to an `.ocp` proof bundle (implies `--attach-proof`)." },
                "attach_provenance": { "type": "boolean", "description": "Attach an offline-verified Markdown provenance summary (`--attach-provenance`)." },
                "local_trust_only": { "type": "boolean", "description": "Evaluate only the repository-local trust store when verifying provenance." },
                "check": { "type": "boolean", "description": "Run local readiness checks (`ord pr check`) before pushing or contacting the forge." },
                "dry_run": { "type": "boolean", "description": "Print planned forge operations without contacting the network (`-n`)." },
                "forge": {
                    "type": "string",
                    "enum": ["github", "gitlab", "gitea", "forgejo", "azure-devops"],
                    "description": "Override the detected forge."
                },
                "remote": { "type": "string", "description": "Override the Git remote used to detect the forge repository." },
                "repo": { "type": "string", "description": "Override the forge repository (`OWNER/REPO`, etc.)." }
            },
            "additionalProperties": false
        }),
        annotations: open_world_mutation_annotations("Create Pull Request", false, false),
    }];
    tools.extend(review_stack::mutation_tools());
    tools.extend(lifecycle::mutation_tools());
    tools
}

pub(super) fn build_workspace_list_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let include_status = match map.get("status") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(ToolArgsError::InvalidParams(
                "`status` must be a boolean".to_owned(),
            ));
        }
    };
    let mut out = vec!["workspace".to_owned(), "list".to_owned()];
    if include_status {
        out.push("--status".to_owned());
    }
    Ok(out)
}

pub(super) fn build_pr_check_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let head = opt_str(map, "head")?;
    let stack = opt_bool(map, "stack")?;
    if head.is_some() && stack {
        return Err(ToolArgsError::InvalidParams(
            "`head` and `stack` are mutually exclusive".to_owned(),
        ));
    }
    let compare = opt_str(map, "compare")?;
    let predecessors = opt_bool(map, "predecessors")?;
    if compare.is_some() && predecessors {
        return Err(ToolArgsError::InvalidParams(
            "`compare` and `predecessors` are mutually exclusive".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "check".to_owned()];
    if let Some(h) = head {
        out.push("--head".to_owned());
        out.push(h.to_owned());
    }
    if stack {
        out.push("--stack".to_owned());
    }
    if let Some(base) = opt_str(map, "base")? {
        out.push("--base".to_owned());
        out.push(base.to_owned());
    }
    for candidate in opt_str_list(map, "against")? {
        out.push("--against".to_owned());
        out.push(candidate);
    }
    if let Some(cmp) = compare {
        out.push("--compare".to_owned());
        out.push(cmp.to_owned());
    }
    if predecessors {
        out.push("--predecessors".to_owned());
    }
    if opt_bool(map, "require_proof")? {
        out.push("--require-proof".to_owned());
    }
    if let Some(proof) = opt_str(map, "proof")? {
        out.push("--proof".to_owned());
        out.push(proof.to_owned());
    }
    if let Some(cap) = opt_u64(map, "overlay_cap_mib")? {
        if !(1..=65_536).contains(&cap) {
            return Err(ToolArgsError::InvalidParams(
                "`overlay_cap_mib` must be between 1 and 65536".to_owned(),
            ));
        }
        out.push("--overlay-cap-mib".to_owned());
        out.push(cap.to_string());
    }
    if let Some(remote) = opt_str(map, "remote")? {
        out.push("--remote".to_owned());
        out.push(remote.to_owned());
    }
    if opt_bool(map, "require_trusted")? {
        out.push("--require-trusted".to_owned());
    }
    if opt_bool(map, "fail_on_revoked")? {
        out.push("--fail-on-revoked".to_owned());
    }
    if opt_bool(map, "local_trust_only")? {
        out.push("--local-trust-only".to_owned());
    }
    Ok(out)
}

pub(super) fn build_pr_status_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let stack = opt_bool(map, "stack")?;
    let base = opt_str(map, "base")?;
    if base.is_some() && !stack {
        return Err(ToolArgsError::InvalidParams(
            "`base` requires `stack: true`".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "status".to_owned()];
    if stack {
        out.push("--stack".to_owned());
    }
    if let Some(b) = base {
        out.push("--base".to_owned());
        out.push(b.to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    Ok(out)
}

pub(super) fn build_pr_view_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let no_diff = opt_bool(map, "no_diff")?;
    let comments = opt_bool(map, "comments")?;
    let unresolved = opt_bool(map, "unresolved")?;
    if unresolved && !comments {
        return Err(ToolArgsError::InvalidParams(
            "`unresolved` requires `comments: true`".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "view".to_owned()];
    if no_diff {
        out.push("--no-diff".to_owned());
    }
    if comments {
        out.push("--comments".to_owned());
    }
    if unresolved {
        out.push("--unresolved".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}

pub(super) fn build_pr_comments_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let mut out = vec!["pr".to_owned(), "comments".to_owned()];
    if opt_bool(map, "unresolved")? {
        out.push("--unresolved".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}

pub(super) fn build_pr_checks_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let stack = opt_bool(map, "stack")?;
    let base = opt_str(map, "base")?;
    if number.is_some() && stack {
        return Err(ToolArgsError::InvalidParams(
            "`number` and `stack` are mutually exclusive".to_owned(),
        ));
    }
    if base.is_some() && !stack {
        return Err(ToolArgsError::InvalidParams(
            "`base` requires `stack: true`".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "checks".to_owned()];
    if stack {
        out.push("--stack".to_owned());
    }
    if let Some(b) = base {
        out.push("--base".to_owned());
        out.push(b.to_owned());
    }
    if opt_bool(map, "required")? {
        out.push("--required".to_owned());
    }
    if opt_bool(map, "failed_logs")? {
        out.push("--failed-logs".to_owned());
    }
    if let Some(max_bytes) = opt_u64(map, "max_log_bytes")? {
        if !(1..=1_048_576).contains(&max_bytes) {
            return Err(ToolArgsError::InvalidParams(
                "`max_log_bytes` must be between 1 and 1048576".to_owned(),
            ));
        }
        out.push("--max-log-bytes".to_owned());
        out.push(max_bytes.to_string());
    }
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}

pub(super) fn build_pr_list_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["pr".to_owned(), "list".to_owned()];
    if let Some(state) = opt_str(map, "state")? {
        if !VALID_PR_STATES.contains(&state) {
            return Err(ToolArgsError::InvalidParams(format!(
                "invalid `state` value `{state}` (expected open, closed, merged, or all)"
            )));
        }
        out.push("--state".to_owned());
        out.push(state.to_owned());
    }
    if let Some(limit) = opt_u64(map, "limit")? {
        if !(1..=1000).contains(&limit) {
            return Err(ToolArgsError::InvalidParams(
                "`limit` must be between 1 and 1000".to_owned(),
            ));
        }
        out.push("--limit".to_owned());
        out.push(limit.to_string());
    }
    for (key, flag) in [
        ("author", "--author"),
        ("assignee", "--assignee"),
        ("base", "--base"),
        ("head", "--head"),
        ("search", "--search"),
    ] {
        if let Some(val) = opt_str(map, key)? {
            if val.is_empty() {
                return Err(ToolArgsError::InvalidParams(format!(
                    "`{key}` must be a non-empty string"
                )));
            }
            out.push(flag.to_owned());
            out.push(val.to_owned());
        }
    }
    for label in opt_str_list(map, "labels")? {
        if label.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`labels` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--label".to_owned());
        out.push(label);
    }
    if opt_bool(map, "draft")? {
        out.push("--draft".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    Ok(out)
}

pub(super) fn build_pr_create_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let head = opt_str(map, "head")?;
    let stack = opt_bool(map, "stack")?;
    if head.is_some() && stack {
        return Err(ToolArgsError::InvalidParams(
            "`head` and `stack` are mutually exclusive".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "create".to_owned()];
    for (key, flag) in [
        ("title", "--title"),
        ("base", "--base"),
        ("head", "--head"),
        ("milestone", "--milestone"),
        ("proof", "--proof"),
    ] {
        if let Some(val) = opt_str(map, key)? {
            if val.is_empty() {
                return Err(ToolArgsError::InvalidParams(format!(
                    "`{key}` must be a non-empty string"
                )));
            }
            out.push(flag.to_owned());
            out.push(val.to_owned());
        }
    }
    if let Some(body) = opt_str(map, "body")? {
        out.push("--body".to_owned());
        out.push(body.to_owned());
    }
    if stack {
        out.push("--stack".to_owned());
    }
    for (key, flag) in [
        ("push", "--push"),
        ("draft", "--draft"),
        ("fill", "--fill"),
        ("attach_proof", "--attach-proof"),
        ("attach_provenance", "--attach-provenance"),
        ("local_trust_only", "--local-trust-only"),
        ("check", "--check"),
        ("dry_run", "--dry-run"),
    ] {
        if opt_bool(map, key)? {
            out.push(flag.to_owned());
        }
    }
    for (key, flag) in [
        ("reviewers", "--reviewer"),
        ("assignees", "--assignee"),
        ("labels", "--label"),
    ] {
        for item in opt_str_list(map, key)? {
            if item.is_empty() {
                return Err(ToolArgsError::InvalidParams(format!(
                    "`{key}` elements must be non-empty strings"
                )));
            }
            out.push(flag.to_owned());
            out.push(item);
        }
    }
    push_forge_overrides(map, &mut out)?;
    Ok(out)
}

pub(super) fn build_pr_diff_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let mut out = vec!["pr".to_owned(), "diff".to_owned()];
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}
