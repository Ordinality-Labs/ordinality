//! Mutating workspace lifecycle MCP tools (`ord workspace add|remove|prune|update-stale`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{mutation_annotations, opt_bool, opt_str, req_non_empty_str, ToolArgsError};

/// Mutation workspace lifecycle tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_workspace_add".to_owned(),
            description: "Add a new secondary workspace and linked Git worktree when colocated (`ord workspace add --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1, "description": "Directory path for the new secondary workspace." },
                    "name": { "type": "string", "minLength": 1, "description": "Optional workspace name (defaults to directory basename)." },
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to base the new workspace on (`-r`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Add Workspace", false, false),
        },
        ToolDefinition {
            name: "ord_workspace_remove".to_owned(),
            description: "Remove a secondary workspace directory, registry entry, and View entry (`ord workspace remove --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Name of the secondary workspace to remove." },
                    "force": { "type": "boolean", "description": "Remove even if the workspace has unsaved edits or an active session (`-f`)." },
                    "dry_run": { "type": "boolean", "description": "Preview the workspace removal without modifying state or deleting files (`--dry-run`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Remove Workspace", true, false),
        },
        ToolDefinition {
            name: "ord_workspace_prune".to_owned(),
            description: "Prune stale secondary workspaces whose directories no longer exist on disk (`ord workspace prune --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dry_run": { "type": "boolean", "description": "Preview stale workspaces that would be pruned without modifying state (`-n`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Prune Workspaces", true, true),
        },
        ToolDefinition {
            name: "ord_workspace_update_stale".to_owned(),
            description: "Update a stale workspace working copy to match its current revision in the View (`ord workspace update-stale --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Update Stale Workspace", false, true),
        },
    ]
}

pub(super) fn build_workspace_add_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let path = req_non_empty_str(map, "path")?;
    let mut out = vec!["workspace".to_owned(), "add".to_owned()];
    if let Some(name) = opt_str(map, "name")? {
        if name.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`name` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--name".to_owned());
        out.push(name.to_owned());
    }
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    out.push("--".to_owned());
    out.push(path.to_owned());
    Ok(out)
}

pub(super) fn build_workspace_remove_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = req_non_empty_str(map, "name")?;
    let mut out = vec!["workspace".to_owned(), "remove".to_owned()];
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

pub(super) fn build_workspace_prune_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["workspace".to_owned(), "prune".to_owned()];
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    Ok(out)
}

pub(super) fn build_workspace_update_stale_args(
    _map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    Ok(vec!["workspace".to_owned(), "update-stale".to_owned()])
}
