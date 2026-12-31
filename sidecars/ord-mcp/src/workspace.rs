//! Stateless per-call workspace selector validation and resolution over `ord workspace list --status --json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::protocol::ToolDefinition;
use crate::tools::ToolArgsError;

/// Repository-wide workspace registry tools that always target the startup repository directory.
pub const REPO_WIDE_WORKSPACE_TOOLS: &[&str] = &[
    "ord_workspace_list",
    "ord_workspace_add",
    "ord_workspace_remove",
    "ord_workspace_prune",
];

/// Returns `true` when `tool_name` accepts the optional per-call `workspace` selector.
pub fn is_workspace_scoped_tool(tool_name: &str) -> bool {
    !REPO_WIDE_WORKSPACE_TOOLS.contains(&tool_name)
}

/// Injects the optional `workspace` property into the input schema of every workspace-scoped tool.
pub(crate) fn attach_workspace_schema(tools: &mut [ToolDefinition]) {
    let workspace_prop = json!({
        "type": "string",
        "minLength": 1,
        "description": "Optional registered workspace name (from `ord_workspace_list`) to target instead of the server's default repository directory."
    });
    for tool in tools {
        if is_workspace_scoped_tool(&tool.name)
            && let Some(props) = tool
                .input_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
        {
            props.insert("workspace".to_owned(), workspace_prop.clone());
        }
    }
}

/// Enforces `additionalProperties: false` against the tool's declared schema properties.
pub(crate) fn validate_allowed_keys(
    tool_name: &str,
    schema: &Value,
    args: &Map<String, Value>,
) -> Result<(), ToolArgsError> {
    let allowed = schema.get("properties").and_then(Value::as_object);
    for key in args.keys() {
        let is_allowed = allowed.is_some_and(|props| props.contains_key(key));
        if !is_allowed {
            return Err(ToolArgsError::InvalidParams(format!(
                "unknown argument `{key}` for tool `{tool_name}`"
            )));
        }
    }
    Ok(())
}

/// Validates that `name` is a syntactically valid workspace name and not a raw filesystem path.
pub fn validate_workspace_name(name: &str, command: &str) -> Result<(), ClientError> {
    let invalid = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b':' | b'*' | b'?' | b'"')
        });
    if invalid {
        return Err(ClientError::workspace_error(
            command,
            "invalid_workspace",
            format!(
                "invalid workspace name `{name}`: expected a registered workspace name, not a filesystem path"
            ),
            "run `ord_workspace_list` to see registered workspace names and pass the workspace `name` instead of a path",
        ));
    }
    Ok(())
}

/// Resolves a registered workspace name to its validated canonical directory using
/// `ord workspace list --status --json` against the immutable startup `client`.
pub fn resolve_workspace_dir(
    client: &OrdClient,
    workspace_name: &str,
    handle: &Arc<ProcessHandle>,
    command: &str,
) -> Result<PathBuf, ClientError> {
    resolve_workspace_dir_with_options(client, workspace_name, handle, command, false)
}

/// Resolves a registered workspace name to its validated canonical directory.
///
/// When `allow_stale` is `true` (used exclusively for `ord_workspace_update_stale`),
/// an entry reported unavailable solely because its working copy is stale is permitted
/// provided its registered directory still exists as a canonical directory on disk.
pub(crate) fn resolve_workspace_dir_with_options(
    client: &OrdClient,
    workspace_name: &str,
    handle: &Arc<ProcessHandle>,
    command: &str,
    allow_stale: bool,
) -> Result<PathBuf, ClientError> {
    validate_workspace_name(workspace_name, command)?;

    let list_args = vec![
        "workspace".to_owned(),
        "list".to_owned(),
        "--status".to_owned(),
    ];
    let listing = client.call_json_cancellable(&list_args, handle)?;
    resolve_workspace_from_listing(&listing.data, workspace_name, command, allow_stale)
}

fn is_stale_unavailable(entry: &Value) -> bool {
    entry.get("stale").and_then(Value::as_bool).unwrap_or(false)
        || entry
            .get("unavailable_reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.contains("working copy is stale") || r.contains("update-stale"))
}

/// Extracts and validates the canonical directory for `workspace_name` from a parsed
/// `ord workspace list --status --json` `data` object.
pub(crate) fn resolve_workspace_from_listing(
    data: &Value,
    workspace_name: &str,
    command: &str,
    allow_stale: bool,
) -> Result<PathBuf, ClientError> {
    validate_workspace_name(workspace_name, command)?;

    let workspaces = data
        .get("workspaces")
        .and_then(Value::as_array)
        .ok_or_else(|| ClientError::Protocol {
            command: "workspace list".to_owned(),
            detail: "workspace list response missing `workspaces` array".to_owned(),
        })?;

    let mut registered_names: Vec<&str> = Vec::with_capacity(workspaces.len());
    let mut matched_entry: Option<&Value> = None;

    for entry in workspaces {
        if let Some(name) = entry.get("name").and_then(Value::as_str) {
            registered_names.push(name);
            if name == workspace_name {
                matched_entry = Some(entry);
            }
        }
    }

    let Some(entry) = matched_entry else {
        let hint = if registered_names.is_empty() {
            "run `ord_workspace_list` to inspect workspaces or create one with `ord_workspace_add`"
                .to_owned()
        } else {
            format!(
                "run `ord_workspace_list` to inspect registered workspaces (registered: {}) or create one with `ord_workspace_add`",
                registered_names.join(", ")
            )
        };
        return Err(ClientError::workspace_error(
            command,
            "workspace_not_found",
            format!("workspace `{workspace_name}` is not registered"),
            hint,
        ));
    };

    let available = entry
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stale_unavail = is_stale_unavailable(entry);
    if !available && !(allow_stale && stale_unavail) {
        let reason = entry
            .get("unavailable_reason")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty());
        let message = match reason {
            Some(detail) => format!("workspace `{workspace_name}` is unavailable: {detail}"),
            None => format!("workspace `{workspace_name}` is unavailable"),
        };
        let hint = if stale_unavail {
            format!(
                "run `ord_workspace_update_stale` with `workspace: \"{workspace_name}\"` to refresh the stale working copy"
            )
        } else {
            "ensure the workspace directory exists on disk, or run `ord_workspace_prune` or `ord_workspace_remove` to clean up stale entries".to_owned()
        };
        return Err(ClientError::workspace_error(
            command,
            "workspace_unavailable",
            message,
            hint,
        ));
    }

    let path_str = entry
        .get("path")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            ClientError::workspace_error(
                command,
                "workspace_unavailable",
                format!("workspace `{workspace_name}` has no registered directory path"),
                "run `ord_workspace_list` to inspect workspace registration state",
            )
        })?;

    verify_canonical_workspace_dir(Path::new(path_str), workspace_name, command)
}

fn verify_canonical_workspace_dir(
    registered_path: &Path,
    workspace_name: &str,
    command: &str,
) -> Result<PathBuf, ClientError> {
    if !registered_path.is_absolute() {
        return Err(ClientError::workspace_error(
            command,
            "workspace_unavailable",
            format!(
                "workspace `{workspace_name}` registered path `{}` is not absolute",
                registered_path.display()
            ),
            "run `ord_workspace_list` to inspect workspace registration state",
        ));
    }

    let canonical = fs::canonicalize(registered_path).map_err(|err| {
        ClientError::workspace_error(
            command,
            "workspace_unavailable",
            format!(
                "workspace `{workspace_name}` directory `{}` cannot be resolved: {err}",
                registered_path.display()
            ),
            "ensure the workspace directory exists on disk, or run `ord_workspace_prune` to remove stale entries",
        )
    })?;

    let is_dir = fs::metadata(&canonical).is_ok_and(|m| m.is_dir());
    if !is_dir {
        return Err(ClientError::workspace_error(
            command,
            "workspace_unavailable",
            format!(
                "workspace `{workspace_name}` path `{}` is not a directory",
                canonical.display()
            ),
            "ensure the workspace directory exists on disk, or run `ord_workspace_prune` to remove stale entries",
        ));
    }

    // Confirm exact canonical identity between the registered workspace path and target directory.
    let re_canonical = fs::canonicalize(&canonical).map_err(|err| {
        ClientError::workspace_error(
            command,
            "workspace_unavailable",
            format!("workspace `{workspace_name}` canonical directory check failed: {err}"),
            "retry the request or run `ord_workspace_list` to inspect workspace state",
        )
    })?;
    if re_canonical != canonical {
        return Err(ClientError::workspace_error(
            command,
            "workspace_unavailable",
            format!("workspace `{workspace_name}` canonical path changed during verification"),
            "retry the request or run `ord_workspace_list` to inspect workspace state",
        ));
    }

    Ok(canonical)
}
