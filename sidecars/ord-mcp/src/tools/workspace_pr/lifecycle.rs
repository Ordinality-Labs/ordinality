//! Mutating PR lifecycle and checkout MCP tools (`ord pr edit|close|reopen|ready|checkout`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::super::{
    open_world_mutation_annotations, opt_bool, opt_str, opt_str_list, ToolArgsError,
};
use super::{opt_pr_number, push_forge_overrides, req_pr_number};

/// Mutating PR lifecycle and checkout tools (`openWorldHint: true`; omits `--web`).
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_pr_ready".to_owned(),
            description: "Mark a draft pull/merge request ready for review or convert it back to draft (`ord pr ready --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "undo": { "type": "boolean", "description": "Convert the request back to draft instead of marking it ready (`--undo`)." },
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
            annotations: open_world_mutation_annotations("Mark PR Ready or Draft", false, true),
        },
        ToolDefinition {
            name: "ord_pr_edit".to_owned(),
            description: "Edit title, body, base branch, labels, reviewers, assignees, or milestone on a pull/merge request (`ord pr edit --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "title": { "type": "string", "minLength": 1, "description": "Update the request title (`--title`)." },
                    "body": { "type": "string", "description": "Update the request description body (`--body`)." },
                    "base": { "type": "string", "minLength": 1, "description": "Update the target/base branch (`--base`)." },
                    "add_labels": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Add one or more labels (`--add-label`)."
                    },
                    "remove_labels": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Remove one or more labels (`--remove-label`)."
                    },
                    "add_reviewers": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Add one or more reviewers (`--add-reviewer`)."
                    },
                    "remove_reviewers": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Remove one or more reviewers (`--remove-reviewer`)."
                    },
                    "add_assignees": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Add one or more assignees (`--add-assignee`)."
                    },
                    "remove_assignees": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Remove one or more assignees (`--remove-assignee`)."
                    },
                    "milestone": { "type": "string", "minLength": 1, "description": "Update the milestone (`--milestone`)." },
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
            annotations: open_world_mutation_annotations("Edit Pull Request", false, true),
        },
        ToolDefinition {
            name: "ord_pr_close".to_owned(),
            description: "Close an open pull request or merge request (`ord pr close --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "comment": { "type": "string", "minLength": 1, "description": "Optional closing comment (`--comment`)." },
                    "delete_branch": { "type": "boolean", "description": "Delete the source/head branch after closing (`--delete-branch`)." },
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
            annotations: open_world_mutation_annotations("Close Pull Request", true, true),
        },
        ToolDefinition {
            name: "ord_pr_reopen".to_owned(),
            description: "Reopen a closed pull request or merge request (`ord pr reopen --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number (inferred from current branch when omitted)." },
                    "comment": { "type": "string", "minLength": 1, "description": "Optional comment when reopening (`--comment`)." },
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
            annotations: open_world_mutation_annotations("Reopen Pull Request", false, true),
        },
        ToolDefinition {
            name: "ord_pr_checkout".to_owned(),
            description: "Check out a pull/merge request branch locally or into an isolated secondary workspace (`ord pr checkout --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["number"],
                "properties": {
                    "number": { "type": "integer", "minimum": 1, "description": "Pull/merge request number to check out." },
                    "workspace_path": { "type": "string", "minLength": 1, "description": "Check out into a secondary workspace at this path (`--workspace`; conflicts with `isolated`)." },
                    "isolated": { "type": "boolean", "description": "Check out into a managed isolated workspace under `.ord/pr-workspaces/<name>` (`--isolated`; conflicts with `workspace_path`)." },
                    "force": { "type": "boolean", "description": "Allow in-place checkout even when the active working copy has unsaved edits (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Print the planned forge command without contacting the network or mutating local state (`-n`)." },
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
            annotations: open_world_mutation_annotations("Checkout Pull Request", true, false),
        },
    ]
}

pub(in crate::tools) fn build_pr_ready_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let mut out = vec!["pr".to_owned(), "ready".to_owned()];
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

pub(in crate::tools) fn build_pr_edit_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let title = opt_str(map, "title")?;
    let body = opt_str(map, "body")?;
    let base = opt_str(map, "base")?;
    let milestone = opt_str(map, "milestone")?;

    let mut out = vec!["pr".to_owned(), "edit".to_owned()];
    let mut has_edit = false;

    for (key, flag, val) in [
        ("title", "--title", title),
        ("base", "--base", base),
        ("milestone", "--milestone", milestone),
    ] {
        if let Some(v) = val {
            if v.is_empty() {
                return Err(ToolArgsError::InvalidParams(format!(
                    "`{key}` must be a non-empty string"
                )));
            }
            out.push(flag.to_owned());
            out.push(v.to_owned());
            has_edit = true;
        }
    }
    if let Some(b) = body {
        out.push("--body".to_owned());
        out.push(b.to_owned());
        has_edit = true;
    }

    for (key, flag) in [
        ("add_labels", "--add-label"),
        ("remove_labels", "--remove-label"),
        ("add_reviewers", "--add-reviewer"),
        ("remove_reviewers", "--remove-reviewer"),
        ("add_assignees", "--add-assignee"),
        ("remove_assignees", "--remove-assignee"),
    ] {
        for item in opt_str_list(map, key)? {
            if item.is_empty() {
                return Err(ToolArgsError::InvalidParams(format!(
                    "`{key}` elements must be non-empty strings"
                )));
            }
            out.push(flag.to_owned());
            out.push(item);
            has_edit = true;
        }
    }

    if !has_edit {
        return Err(ToolArgsError::InvalidParams(
            "specify at least one of `title`, `body`, `base`, `add_labels`, `remove_labels`, `add_reviewers`, `remove_reviewers`, `add_assignees`, `remove_assignees`, or `milestone`"
                .to_owned(),
        ));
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

pub(in crate::tools) fn build_pr_close_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let mut out = vec!["pr".to_owned(), "close".to_owned()];
    if let Some(comment) = opt_str(map, "comment")? {
        if comment.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`comment` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--comment".to_owned());
        out.push(comment.to_owned());
    }
    if opt_bool(map, "delete_branch")? {
        out.push("--delete-branch".to_owned());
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

pub(in crate::tools) fn build_pr_reopen_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = opt_pr_number(map)?;
    let mut out = vec!["pr".to_owned(), "reopen".to_owned()];
    if let Some(comment) = opt_str(map, "comment")? {
        if comment.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`comment` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--comment".to_owned());
        out.push(comment.to_owned());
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

pub(in crate::tools) fn build_pr_checkout_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let number = req_pr_number(map)?;
    let workspace_path = opt_str(map, "workspace_path")?;
    let isolated = opt_bool(map, "isolated")?;
    if let Some(path) = workspace_path
        && path.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`workspace_path` must be a non-empty string".to_owned(),
        ));
    }
    if workspace_path.is_some() && isolated {
        return Err(ToolArgsError::InvalidParams(
            "`workspace_path` and `isolated` are mutually exclusive".to_owned(),
        ));
    }

    let mut out = vec!["pr".to_owned(), "checkout".to_owned()];
    if let Some(path) = workspace_path {
        out.push("--workspace".to_owned());
        out.push(path.to_owned());
    }
    if isolated {
        out.push("--isolated".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    push_forge_overrides(map, &mut out)?;
    out.push(number.to_string());
    Ok(out)
}
