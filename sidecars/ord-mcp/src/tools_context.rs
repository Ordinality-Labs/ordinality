//! Tool definition and argument builder for the read-only `ord_context` MCP tool.

use serde_json::{json, Map, Value};

use crate::protocol::{ToolAnnotations, ToolDefinition};
use crate::tools::{opt_str, opt_u64, ToolArgsError};

pub(crate) fn opt_str_list(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, ToolArgsError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    _ => {
                        return Err(ToolArgsError::InvalidParams(format!(
                            "`{key}` elements must be strings"
                        )));
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(ToolArgsError::InvalidParams(format!(
            "`{key}` must be an array of strings"
        ))),
    }
}

/// Returns the MCP [`ToolDefinition`] for `ord_context`.
pub(crate) fn context_tool_definition() -> ToolDefinition {
    ToolDefinition {
        name: "ord_context".to_owned(),
        description: "Return a single read-only, budget-capped repository orientation packet (`ord context --json`) containing working-copy status, diffstat counts, branch stack, recent revisions, agent guardrails, and sibling workspaces.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "max_bytes": {
                    "type": "integer",
                    "minimum": 512,
                    "description": "Maximum JSON output size in bytes (default 65536)."
                },
                "log_limit": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum number of recent revisions to include (default 10)."
                },
                "sections": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "enum": ["status", "diffstat", "branches", "log", "agent", "workspaces"]
                    },
                    "description": "Optional subset of sections to include (defaults to all)."
                },
                "profile": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Optional named agent profile to resolve guardrails with."
                },
                "paths": {
                    "type": "array",
                    "items": {
                        "type": "string",
                        "minLength": 1
                    },
                    "description": "Optional repository-relative file or directory paths to scope status and diffstat."
                }
            },
            "additionalProperties": false
        }),
        annotations: ToolAnnotations {
            title: "Repository Context".to_owned(),
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        },
    }
}

/// Translates `ord_context` tool arguments into `ord context` CLI flags.
pub(crate) fn build_context_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["context".to_owned()];
    if let Some(max_bytes) = opt_u64(map, "max_bytes")? {
        if max_bytes < 512 {
            return Err(ToolArgsError::InvalidParams(
                "`max_bytes` must be at least 512".to_owned(),
            ));
        }
        out.push("--max-bytes".to_owned());
        out.push(max_bytes.to_string());
    }
    if let Some(log_limit) = opt_u64(map, "log_limit")? {
        out.push("--log-limit".to_owned());
        out.push(log_limit.to_string());
    }
    for section in opt_str_list(map, "sections")? {
        match section.as_str() {
            "status" | "diffstat" | "branches" | "log" | "agent" | "workspaces" => {
                out.push("--section".to_owned());
                out.push(section);
            }
            other => {
                return Err(ToolArgsError::InvalidParams(format!(
                    "invalid section `{other}`; expected one of status, diffstat, branches, log, agent, workspaces"
                )));
            }
        }
    }
    if let Some(profile) = opt_str(map, "profile")? {
        if profile.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`profile` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--profile".to_owned());
        out.push(profile.to_owned());
    }
    for path in opt_str_list(map, "paths")? {
        if path.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`paths` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--path".to_owned());
        out.push(path);
    }
    Ok(out)
}
