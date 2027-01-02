//! Mutating PR review, thread, stack sync, and merge MCP tools
//! (`ord pr review|reply|resolve-thread|sync|merge`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::super::{
    open_world_mutation_annotations, opt_bool, opt_str, opt_str_list, opt_u64, req_non_empty_str,
    ToolArgsError,
};
use super::{opt_pr_number, push_forge_overrides};

/// Mutating PR review, thread, stack sync, and merge tools (`openWorldHint: true`).
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_pr_review".to_owned(),
            description: "Submit a pull/merge request review (approve, request changes, comment, inline comments, or thread action) (`ord pr review --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "approve": { "type": "boolean", "description": "Approve the request (`--approve`; conflicts with `request_changes` and bare `comment`)." },
                    "request_changes": { "type": "boolean", "description": "Request changes on the request (`--request-changes`; conflicts with `approve` and bare `comment`)." },
                    "comment": { "type": "boolean", "description": "Leave a comment-only review without approving or requesting changes (bare `--comment`)." },
                    "comments": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Repeatable inline review comments in `PATH:LINE:BODY` format (`--comment=PATH:LINE:BODY`)."
                    },
                    "comments_file": { "type": "string", "minLength": 1, "description": "Path to a JSON file of inline review comments (`--comments-file`)." },
                    "body": { "type": "string", "description": "Review summary body (or inline comment body when `path`/`line` or `reply_to` are set) (`--body`)." },
                    "path": { "type": "string", "minLength": 1, "description": "Repository-relative file path for an inline review comment (`--path`; requires `line`)." },
                    "line": { "type": "integer", "minimum": 1, "description": "1-based line number for an inline review comment (`--line`; requires `path`)." },
                    "reply_to": { "type": "string", "minLength": 1, "description": "Reply to an inline review thread by its thread ID (`--reply-to`; requires non-empty `body`)." },
                    "resolve": { "type": "string", "minLength": 1, "description": "Mark an inline review thread resolved by thread ID (`--resolve`; conflicts with `unresolve`)." },
                    "unresolve": { "type": "string", "minLength": 1, "description": "Mark an inline review thread unresolved by thread ID (`--unresolve`; conflicts with `resolve`)." },
                    "dry_run": { "type": "boolean", "description": "Print the planned forge command without contacting the network (`-n`)." },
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
            annotations: open_world_mutation_annotations("Review Pull Request", false, false),
        },
        ToolDefinition {
            name: "ord_pr_reply".to_owned(),
            description: "Reply to an existing inline review thread on a pull/merge request (`ord pr reply --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["thread", "body"],
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "thread": { "type": "string", "minLength": 1, "description": "Inline review thread identifier from `ord_pr_comments` (`--thread`)." },
                    "body": { "type": "string", "minLength": 1, "description": "Reply body text (`--body`)." },
                    "dry_run": { "type": "boolean", "description": "Print the planned forge command without contacting the network (`-n`)." },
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
            annotations: open_world_mutation_annotations("Reply to PR Review Thread", false, false),
        },
        ToolDefinition {
            name: "ord_pr_resolve_thread".to_owned(),
            description: "Resolve or unresolve an existing inline review thread on a pull/merge request (`ord pr resolve-thread --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["thread"],
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "thread": { "type": "string", "minLength": 1, "description": "Inline review thread identifier from `ord_pr_comments` (`--thread`)." },
                    "undo": { "type": "boolean", "description": "Unresolve the thread instead of marking it resolved (`--undo`)." },
                    "dry_run": { "type": "boolean", "description": "Print the planned forge command without contacting the network (`-n`)." },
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
            annotations: open_world_mutation_annotations("Resolve PR Review Thread", false, true),
        },
        ToolDefinition {
            name: "ord_pr_sync".to_owned(),
            description: "Sync a local PR/MR stack after upstream merges (fetch trunk, prune merged branches, rebase, push, and retarget) (`ord pr sync --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "base": { "type": "string", "minLength": 1, "description": "Override the trunk/base branch (defaults to remote trunk or `main`) (`--base`)." },
                    "no_push": { "type": "boolean", "description": "Skip pushing rebased branches to the Git remote (`--no-push`)." },
                    "dry_run": { "type": "boolean", "description": "Print planned sync actions without fetching, mutating branches, pushing, or editing PRs (`-n`)." },
                    "no_reuse_resolutions": { "type": "boolean", "description": "Disable automatic replay of cached conflict resolutions (`--no-reuse-resolutions`)." },
                    "refresh_provenance": { "type": "boolean", "description": "Attach or refresh offline-verified Markdown provenance summaries on open PRs (`--refresh-provenance`)." },
                    "local_trust_only": { "type": "boolean", "description": "Evaluate only the repository-local trust store when refreshing provenance (`--local-trust-only`)." },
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
            annotations: open_world_mutation_annotations("Sync PR Stack", true, false),
        },
        ToolDefinition {
            name: "ord_pr_merge".to_owned(),
            description: "Merge a single pull/merge request or land a ready local PR stack bottom-to-top (`ord pr merge --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted; conflicts with `stack`)." },
                    "stack": { "type": "boolean", "description": "Merge ready PRs in the local branch stack bottom-to-top (`--stack`; conflicts with `number`)." },
                    "upto": { "type": "string", "minLength": 1, "description": "Stop merging the stack after this branch name or PR number (`--upto`; requires `stack: true`)." },
                    "base": { "type": "string", "minLength": 1, "description": "Override the trunk/base branch for `stack: true` (`--base`)." },
                    "skip_checks": { "type": "boolean", "description": "Skip CI check preflight validation during stack merge (`--skip-checks`; requires `stack: true`)." },
                    "skip_reviews": { "type": "boolean", "description": "Skip review approval preflight validation during stack merge (`--skip-reviews`; requires `stack: true`)." },
                    "merge": { "type": "boolean", "description": "Create a merge commit (`--merge`; mutually exclusive with `squash` and `rebase`)." },
                    "squash": { "type": "boolean", "description": "Squash commits when merging (`--squash`; mutually exclusive with `merge` and `rebase`)." },
                    "rebase": { "type": "boolean", "description": "Rebase commits when merging (`--rebase`; mutually exclusive with `merge` and `squash`)." },
                    "delete_branch": { "type": "boolean", "description": "Delete the source/head branch after merging (`--delete-branch`)." },
                    "auto": { "type": "boolean", "description": "Enable auto-merge once checks pass (`--auto`)." },
                    "queue": { "type": "boolean", "description": "Enqueue the request in the forge merge queue / merge train (`--queue`)." },
                    "no_wait": { "type": "boolean", "description": "Submit only the bottom-most trunk-targeted PR without waiting (`--no-wait`; requires `stack: true`)." },
                    "poll_interval": { "type": "integer", "minimum": 1, "description": "Polling interval in seconds during stack merge (`--poll-interval`; requires `stack: true`)." },
                    "timeout": { "type": "integer", "minimum": 1, "description": "Maximum wait time in seconds per layer during stack merge (`--timeout`; requires `stack: true`)." },
                    "dry_run": { "type": "boolean", "description": "Print the planned forge command without contacting the network (`-n`)." },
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
            annotations: open_world_mutation_annotations("Merge Pull Request", true, false),
        },
    ]
}

pub(in crate::tools) fn build_pr_review_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let approve = opt_bool(map, "approve")?;
    let request_changes = opt_bool(map, "request_changes")?;
    let comment = opt_bool(map, "comment")?;
    let comments = opt_str_list(map, "comments")?;
    let comments_file = opt_str(map, "comments_file")?;
    let body = opt_str(map, "body")?;
    let path = opt_str(map, "path")?;
    let line = opt_u64(map, "line")?;
    let reply_to = opt_str(map, "reply_to")?;
    let resolve = opt_str(map, "resolve")?;
    let unresolve = opt_str(map, "unresolve")?;

    if approve && request_changes {
        return Err(ToolArgsError::InvalidParams(
            "`approve` and `request_changes` are mutually exclusive".to_owned(),
        ));
    }
    if comment && (approve || request_changes) {
        return Err(ToolArgsError::InvalidParams(
            "bare `comment` cannot be combined with `approve` or `request_changes`".to_owned(),
        ));
    }
    if resolve.is_some() && unresolve.is_some() {
        return Err(ToolArgsError::InvalidParams(
            "`resolve` and `unresolve` are mutually exclusive".to_owned(),
        ));
    }
    if comments.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`comments` elements must be non-empty strings".to_owned(),
        ));
    }
    if let Some(file) = comments_file
        && (file.is_empty() || file == "-")
    {
        return Err(ToolArgsError::InvalidParams(
            "`comments_file` must be a non-empty file path (stdin `-` is not supported in MCP)"
                .to_owned(),
        ));
    }
    for (key, val) in [
        ("path", path),
        ("reply_to", reply_to),
        ("resolve", resolve),
        ("unresolve", unresolve),
    ] {
        if let Some(v) = val
            && v.is_empty()
        {
            return Err(ToolArgsError::InvalidParams(format!(
                "`{key}` must be a non-empty string"
            )));
        }
    }
    if line == Some(0) {
        return Err(ToolArgsError::InvalidParams(
            "`line` must be at least 1".to_owned(),
        ));
    }
    if path.is_some() != line.is_some() {
        return Err(ToolArgsError::InvalidParams(
            "`path` and `line` must be specified together".to_owned(),
        ));
    }

    let is_thread_action = reply_to.is_some() || resolve.is_some() || unresolve.is_some();
    let has_legacy_inline = path.is_some();
    let has_batch_inline = !comments.is_empty() || comments_file.is_some();

    if has_legacy_inline && has_batch_inline {
        return Err(ToolArgsError::InvalidParams(
            "`path`/`line` cannot be combined with `comments` or `comments_file`".to_owned(),
        ));
    }
    if is_thread_action && (has_batch_inline || comment || has_legacy_inline) {
        return Err(ToolArgsError::InvalidParams(
            "thread actions (`reply_to`, `resolve`, `unresolve`) cannot be combined with `comment`, `comments`, `comments_file`, or `path`/`line`"
                .to_owned(),
        ));
    }
    if (reply_to.is_some() || has_legacy_inline) && body.is_none_or(|b| b.trim().is_empty()) {
        return Err(ToolArgsError::InvalidParams(
            "`reply_to` and `path`/`line` inline comments require a non-empty `body`".to_owned(),
        ));
    }

    let has_any_action = approve
        || request_changes
        || comment
        || has_batch_inline
        || has_legacy_inline
        || is_thread_action
        || body.is_some_and(|b| !b.is_empty());
    if !has_any_action {
        return Err(ToolArgsError::InvalidParams(
            "specify one of `approve`, `request_changes`, `comment`, `comments`, `comments_file`, `body`, `reply_to`, `resolve`, or `unresolve`"
                .to_owned(),
        ));
    }
    if comment
        && !is_thread_action
        && !has_batch_inline
        && !has_legacy_inline
        && body.is_none_or(|b| b.trim().is_empty())
    {
        return Err(ToolArgsError::InvalidParams(
            "`comment: true` requires a non-empty `body`".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "review".to_owned()];
    // Place positional PR number before flags so bare `--comment` (num_args 0..=1) never consumes it.
    if let Some(n) = number {
        out.push(n.to_string());
    }
    if approve {
        out.push("--approve".to_owned());
    }
    if request_changes {
        out.push("--request-changes".to_owned());
    }
    if comment {
        out.push("--comment".to_owned());
    }
    for spec in comments {
        out.push(format!("--comment={spec}"));
    }
    if let Some(file) = comments_file {
        out.push("--comments-file".to_owned());
        out.push(file.to_owned());
    }
    if let Some(b) = body {
        out.push("--body".to_owned());
        out.push(b.to_owned());
    }
    if let Some(p) = path {
        out.push("--path".to_owned());
        out.push(p.to_owned());
    }
    if let Some(l) = line {
        out.push("--line".to_owned());
        out.push(l.to_string());
    }
    if let Some(id) = reply_to {
        out.push("--reply-to".to_owned());
        out.push(id.to_owned());
    }
    if let Some(id) = resolve {
        out.push(format!("--resolve={id}"));
    }
    if let Some(id) = unresolve {
        out.push(format!("--unresolve={id}"));
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    Ok(out)
}

pub(in crate::tools) fn build_pr_reply_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let thread = req_non_empty_str(map, "thread")?;
    let body = req_non_empty_str(map, "body")?;
    if body.trim().is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "`body` must not be blank".to_owned(),
        ));
    }

    let mut out = vec![
        "pr".to_owned(),
        "reply".to_owned(),
        "--thread".to_owned(),
        thread.to_owned(),
        "--body".to_owned(),
        body.to_owned(),
    ];
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}

pub(in crate::tools) fn build_pr_resolve_thread_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let thread = req_non_empty_str(map, "thread")?;
    let mut out = vec![
        "pr".to_owned(),
        "resolve-thread".to_owned(),
        "--thread".to_owned(),
        thread.to_owned(),
    ];
    if opt_bool(map, "undo")? {
        out.push("--undo".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}

pub(in crate::tools) fn build_pr_sync_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["pr".to_owned(), "sync".to_owned()];
    if let Some(base) = opt_str(map, "base")? {
        if base.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`base` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--base".to_owned());
        out.push(base.to_owned());
    }
    for (key, flag) in [
        ("no_push", "--no-push"),
        ("dry_run", "--dry-run"),
        ("no_reuse_resolutions", "--no-reuse-resolutions"),
        ("refresh_provenance", "--refresh-provenance"),
        ("local_trust_only", "--local-trust-only"),
    ] {
        if opt_bool(map, key)? {
            out.push(flag.to_owned());
        }
    }
    push_forge_overrides(map, &mut out)?;
    Ok(out)
}

pub(in crate::tools) fn build_pr_merge_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let stack = opt_bool(map, "stack")?;
    let upto = opt_str(map, "upto")?;
    let base = opt_str(map, "base")?;
    let skip_checks = opt_bool(map, "skip_checks")?;
    let skip_reviews = opt_bool(map, "skip_reviews")?;
    let merge = opt_bool(map, "merge")?;
    let squash = opt_bool(map, "squash")?;
    let rebase = opt_bool(map, "rebase")?;
    let no_wait = opt_bool(map, "no_wait")?;
    let poll_interval = opt_u64(map, "poll_interval")?;
    let timeout = opt_u64(map, "timeout")?;

    if number.is_some() && stack {
        return Err(ToolArgsError::InvalidParams(
            "`number` and `stack` are mutually exclusive".to_owned(),
        ));
    }
    if !stack
        && (upto.is_some()
            || base.is_some()
            || skip_checks
            || skip_reviews
            || no_wait
            || poll_interval.is_some()
            || timeout.is_some())
    {
        return Err(ToolArgsError::InvalidParams(
            "`upto`, `base`, `skip_checks`, `skip_reviews`, `no_wait`, `poll_interval`, and `timeout` require `stack: true`"
                .to_owned(),
        ));
    }
    if usize::from(merge) + usize::from(squash) + usize::from(rebase) > 1 {
        return Err(ToolArgsError::InvalidParams(
            "`merge`, `squash`, and `rebase` are mutually exclusive".to_owned(),
        ));
    }
    for (key, val) in [("upto", upto), ("base", base)] {
        if let Some(v) = val
            && v.is_empty()
        {
            return Err(ToolArgsError::InvalidParams(format!(
                "`{key}` must be a non-empty string"
            )));
        }
    }
    if poll_interval == Some(0) {
        return Err(ToolArgsError::InvalidParams(
            "`poll_interval` must be at least 1".to_owned(),
        ));
    }
    if timeout == Some(0) {
        return Err(ToolArgsError::InvalidParams(
            "`timeout` must be at least 1".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "merge".to_owned()];
    if stack {
        out.push("--stack".to_owned());
    }
    if let Some(u) = upto {
        out.push("--upto".to_owned());
        out.push(u.to_owned());
    }
    if let Some(b) = base {
        out.push("--base".to_owned());
        out.push(b.to_owned());
    }
    for (enabled, flag) in [
        (skip_checks, "--skip-checks"),
        (skip_reviews, "--skip-reviews"),
        (merge, "--merge"),
        (squash, "--squash"),
        (rebase, "--rebase"),
        (opt_bool(map, "delete_branch")?, "--delete-branch"),
        (opt_bool(map, "auto")?, "--auto"),
        (opt_bool(map, "queue")?, "--queue"),
        (no_wait, "--no-wait"),
    ] {
        if enabled {
            out.push(flag.to_owned());
        }
    }
    if let Some(secs) = poll_interval {
        out.push("--poll-interval".to_owned());
        out.push(secs.to_string());
    }
    if let Some(secs) = timeout {
        out.push("--timeout".to_owned());
        out.push(secs.to_string());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    if let Some(n) = number {
        out.push(n.to_string());
    }
    Ok(out)
}
