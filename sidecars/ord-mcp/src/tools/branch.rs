//! Local branch management MCP tools (`ord branch {create,set,rename,track,untrack,delete}`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{mutation_annotations, opt_bool, opt_str, req_non_empty_str, ToolArgsError};

/// Mutating local branch management tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_branch_create".to_owned(),
            description: "Create a new local branch at a target revision (defaults to `@-`) (`ord branch create --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Valid Git branch ref name to create." },
                    "revision": { "type": "string", "description": "Target revision (defaults to `@-`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Create Branch", false, false),
        },
        ToolDefinition {
            name: "ord_branch_set".to_owned(),
            description: "Create or move a local branch to a target revision (`ord branch set --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Valid Git branch ref name to create or move." },
                    "revision": { "type": "string", "minLength": 1, "description": "Target revision (defaults to `@-`) (`-r`)." },
                    "force": { "type": "boolean", "description": "Move an existing branch with the same name (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Preview the branch update without modifying repository state (`--dry-run`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Set Branch", true, true),
        },
        ToolDefinition {
            name: "ord_branch_rename".to_owned(),
            description: "Rename a local branch (defaults to the active branch when `old` is omitted) (`ord branch rename --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["new"],
                "properties": {
                    "old": { "type": "string", "minLength": 1, "description": "Existing branch name to rename (omit to rename the currently active branch)." },
                    "new": { "type": "string", "minLength": 1, "description": "New branch name." },
                    "force": { "type": "boolean", "description": "Overwrite an existing target branch or rename a branch checked out in another workspace (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Preview the branch rename without modifying repository state (`--dry-run`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Rename Branch", true, false),
        },
        ToolDefinition {
            name: "ord_branch_track".to_owned(),
            description: "Configure upstream tracking for a local branch (`ord branch track --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["upstream"],
                "properties": {
                    "upstream": { "type": "string", "minLength": 1, "description": "Upstream ref to track (e.g. `origin/main` or `refs/remotes/origin/main`)." },
                    "branch": { "type": "string", "minLength": 1, "description": "Local branch to configure (defaults to the currently active branch)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Track Branch Upstream", false, true),
        },
        ToolDefinition {
            name: "ord_branch_untrack".to_owned(),
            description: "Clear upstream tracking for a local branch (`ord branch untrack --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "branch": { "type": "string", "minLength": 1, "description": "Local branch whose upstream tracking to clear (defaults to the currently active branch)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Untrack Branch Upstream", false, true),
        },
        ToolDefinition {
            name: "ord_branch_delete".to_owned(),
            description: "Delete a local branch from the current view (`ord branch delete --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Name of the branch to delete." },
                    "force": { "type": "boolean", "description": "Allow deleting the currently active branch (detaches local HEAD) (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Preview the branch deletion without modifying repository state (`--dry-run`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Delete Branch", true, false),
        },
    ]
}

pub(super) fn build_branch_create_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = req_non_empty_str(map, "name")?;
    let mut out = vec!["branch".to_owned(), "create".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    out.push("--".to_owned());
    out.push(name.to_owned());
    Ok(out)
}

pub(super) fn build_branch_set_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = req_non_empty_str(map, "name")?;
    let mut out = vec!["branch".to_owned(), "set".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    out.push("--".to_owned());
    out.push(name.to_owned());
    Ok(out)
}

pub(super) fn build_branch_rename_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let old = opt_str(map, "old")?;
    if let Some(o) = old
        && o.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`old` must be a non-empty string".to_owned(),
        ));
    }
    let new = req_non_empty_str(map, "new")?;

    let mut out = vec!["branch".to_owned(), "rename".to_owned()];
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    out.push("--".to_owned());
    if let Some(o) = old {
        out.push(o.to_owned());
    }
    out.push(new.to_owned());
    Ok(out)
}

pub(super) fn build_branch_track_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let upstream = req_non_empty_str(map, "upstream")?;
    let branch = opt_str(map, "branch")?;
    if let Some(b) = branch
        && b.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`branch` must be a non-empty string".to_owned(),
        ));
    }

    let mut out = vec!["branch".to_owned(), "track".to_owned(), "--".to_owned()];
    out.push(upstream.to_owned());
    if let Some(b) = branch {
        out.push(b.to_owned());
    }
    Ok(out)
}

pub(super) fn build_branch_untrack_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let branch = opt_str(map, "branch")?;
    if let Some(b) = branch
        && b.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`branch` must be a non-empty string".to_owned(),
        ));
    }

    let mut out = vec!["branch".to_owned(), "untrack".to_owned()];
    if let Some(b) = branch {
        out.push("--".to_owned());
        out.push(b.to_owned());
    }
    Ok(out)
}

pub(super) fn build_branch_delete_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = req_non_empty_str(map, "name")?;
    let mut out = vec!["branch".to_owned(), "delete".to_owned()];
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    out.push("--".to_owned());
    out.push(name.to_owned());
    Ok(out)
}
