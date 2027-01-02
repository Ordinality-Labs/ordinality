//! Evolution inspection and operation-log MCP tools
//! (`ord evolog`, `ord op log`, `ord op show`, `ord op diff`, `ord op restore`).
//!
//! `ord evolog --format` is omitted because it conflicts with `--json`, and
//! `ord op abandon` is intentionally omitted because its `--force` guard is
//! restricted to human operators outside `ord agent` runs.

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    mutation_annotations, opt_bool, opt_str, opt_u64, read_only_annotations, req_non_empty_str,
    ToolArgsError,
};

/// Read-only evolution and operation-log inspection tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_evolog".to_owned(),
            description: "Inspect how a revision evolved across rewrites (`ord evolog --json`)."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "minLength": 1, "description": "Revision whose evolution history to show (defaults to `@`) (`-r`)." },
                    "count": { "type": "integer", "minimum": 1, "description": "Maximum number of predecessor revisions to show (`-n`)." },
                    "stat": { "type": "boolean", "description": "Show paths changed between each revision and its first predecessor (`--stat`)." },
                    "patch": { "type": "boolean", "description": "Show unified diff patches between each revision and its first predecessor (`--patch`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Change Evolution Log"),
        },
        ToolDefinition {
            name: "ord_op_log".to_owned(),
            description: "List repository operations newest first (`ord op log --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "count": { "type": "integer", "minimum": 1, "description": "Maximum number of operations to show (`-n`)." },
                    "op_type": { "type": "string", "minLength": 1, "description": "Filter by operation type (e.g. `rebase`, `save`, `run start`) (`--op-type`)." },
                    "author": { "type": "string", "minLength": 1, "description": "Filter operations whose signer or agent run ID contains text (`--author`)." },
                    "since": { "type": "string", "minLength": 1, "description": "Show operations at or after this UTC date/time or relative duration (e.g. `2026-12-01`, `7d`) (`--since`)." },
                    "until": { "type": "string", "minLength": 1, "description": "Show operations at or before this UTC date/time or relative duration (`--until`)." },
                    "reverse": { "type": "boolean", "description": "Reverse output order (oldest first) (`--reverse`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Operation Log"),
        },
        ToolDefinition {
            name: "ord_op_show".to_owned(),
            description: "Show metadata, created revisions, working-copy changes, and branch deltas for one operation (`ord op show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["op"],
                "properties": {
                    "op": { "type": "string", "minLength": 1, "description": "Operation to inspect (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest)." },
                    "stat": { "type": "boolean", "description": "Show working-copy paths changed by this operation (`--stat`)." },
                    "patch": { "type": "boolean", "description": "Show unified diff patches for working-copy changes in this operation (`--patch`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show Operation"),
        },
        ToolDefinition {
            name: "ord_op_diff".to_owned(),
            description: "Compare repository state between two operations (`ord op diff --json`)."
                .to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["from"],
                "properties": {
                    "from": { "type": "string", "minLength": 1, "description": "Starting operation (`Op_ID` prefix or `@`) (`--from`)." },
                    "to": { "type": "string", "minLength": 1, "description": "Ending operation (`Op_ID` prefix or `@`; defaults to `@`) (`--to`)." },
                    "stat": { "type": "boolean", "description": "Show working-copy paths changed between the two operations (`--stat`)." },
                    "patch": { "type": "boolean", "description": "Show unified diff patches for working-copy changes between the two operations (`--patch`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Diff Operations"),
        },
    ]
}

/// Operation-log recovery mutation tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![ToolDefinition {
        name: "ord_op_restore".to_owned(),
        description: "Restore the repository and working copy to a past operation's output state (`ord op restore --json`).".to_owned(),
        input_schema: json!({
            "type": "object",
            "required": ["op"],
            "properties": {
                "op": { "type": "string", "minLength": 1, "description": "Operation to restore (`Op_ID` hex prefix, optional `<alg>:` prefix, or `@` for latest)." },
                "dry_run": { "type": "boolean", "description": "Preview what restoring this operation would change without modifying repository state (`--dry-run`)." },
                "force": { "type": "boolean", "description": "Allow restore during an active Git operation (`--force`)." },
                "stat": { "type": "boolean", "description": "Show per-file diffstat for the restore preview or summary (`--stat`)." },
                "patch": { "type": "boolean", "description": "Show unified diff patches for the restore preview or summary (`--patch`)." }
            },
            "additionalProperties": false
        }),
        annotations: mutation_annotations("Restore Operation", true, false),
    }]
}

fn opt_non_empty_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ToolArgsError> {
    let val = opt_str(map, key)?;
    if let Some(s) = val
        && s.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(format!(
            "`{key}` must be a non-empty string"
        )));
    }
    Ok(val)
}

pub(super) fn build_evolog_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["evolog".to_owned()];
    if let Some(rev) = opt_non_empty_str(map, "revision")? {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(count) = opt_u64(map, "count")? {
        if count == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`count` must be at least 1".to_owned(),
            ));
        }
        out.push("-n".to_owned());
        out.push(count.to_string());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    Ok(out)
}

pub(super) fn build_op_log_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["op".to_owned(), "log".to_owned()];
    if let Some(count) = opt_u64(map, "count")? {
        if count == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`count` must be at least 1".to_owned(),
            ));
        }
        out.push("-n".to_owned());
        out.push(count.to_string());
    }
    if let Some(op_type) = opt_non_empty_str(map, "op_type")? {
        out.push("--op-type".to_owned());
        out.push(op_type.to_owned());
    }
    if let Some(author) = opt_non_empty_str(map, "author")? {
        out.push("--author".to_owned());
        out.push(author.to_owned());
    }
    if let Some(since) = opt_non_empty_str(map, "since")? {
        out.push("--since".to_owned());
        out.push(since.to_owned());
    }
    if let Some(until) = opt_non_empty_str(map, "until")? {
        out.push("--until".to_owned());
        out.push(until.to_owned());
    }
    if opt_bool(map, "reverse")? {
        out.push("--reverse".to_owned());
    }
    Ok(out)
}

pub(super) fn build_op_show_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let op = req_non_empty_str(map, "op")?;
    let mut out = vec!["op".to_owned(), "show".to_owned()];
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    out.push("--".to_owned());
    out.push(op.to_owned());
    Ok(out)
}

pub(super) fn build_op_diff_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let from = req_non_empty_str(map, "from")?;
    let mut out = vec![
        "op".to_owned(),
        "diff".to_owned(),
        "--from".to_owned(),
        from.to_owned(),
    ];
    if let Some(to) = opt_non_empty_str(map, "to")? {
        out.push("--to".to_owned());
        out.push(to.to_owned());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    Ok(out)
}

pub(super) fn build_op_restore_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let op = req_non_empty_str(map, "op")?;
    let mut out = vec!["op".to_owned(), "restore".to_owned()];
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    } else {
        out.push("--yes".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    out.push("--".to_owned());
    out.push(op.to_owned());
    Ok(out)
}
