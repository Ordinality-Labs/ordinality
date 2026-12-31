//! Conflict inspection and resolution MCP tools (`ord resolve`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    mutation_annotations, opt_bool, opt_str, opt_str_list, read_only_annotations, ToolArgsError,
};

/// Read-only conflict inspection tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_resolve_list".to_owned(),
            description: "List conflicted paths, conflict kinds, hunk counts, and sides (`ord resolve --list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "description": "Target revision to inspect (defaults to `@`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Conflicts"),
        },
        ToolDefinition {
            name: "ord_resolve_show".to_owned(),
            description: "Show bounded inline diff3 conflict hunks or non-text summaries for conflicted paths (`ord resolve --show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "description": "Target revision to inspect (defaults to `@`)." },
                    "all": { "type": "boolean", "description": "Inspect all conflicted paths (default when `paths` is omitted)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Specific conflicted paths to inspect (mutually exclusive with `all: true`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show Conflict Hunks"),
        },
    ]
}

/// Mutation conflict resolution tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![ToolDefinition {
        name: "ord_resolve_apply".to_owned(),
        description: "Apply a conflict resolution by taking a side or marking paths resolved (`ord resolve --json`).".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "revision": { "type": "string", "description": "Target revision to resolve (defaults to `@`)." },
                "take": { "type": "string", "description": "Conflict side to take (`current`/`ours`, `after`/`base`, `before`/`theirs`, `side-<N>`, or `base-<N>`)." },
                "mark_resolved": { "type": "boolean", "description": "Mark paths resolved using their current on-disk contents." },
                "allow_markers": { "type": "boolean", "description": "Allow `mark_resolved` even when conflict markers remain." },
                "all": { "type": "boolean", "description": "Apply to all conflicted paths in the targeted revision." },
                "paths": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Specific conflicted paths to resolve (mutually exclusive with `all`)."
                },
                "dry_run": { "type": "boolean", "description": "Preview conflict resolution without modifying repository state." }
            },
            "additionalProperties": false
        }),
        annotations: mutation_annotations("Resolve Conflicts", true, false),
    }]
}

pub(super) fn build_resolve_list_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["resolve".to_owned(), "--list".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    Ok(out)
}

pub(super) fn build_resolve_show_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_str(map, "revision")?;
    let explicit_all = match map.get("all") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(ToolArgsError::InvalidParams(
                "`all` must be a boolean".to_owned(),
            ));
        }
    };
    let paths = opt_str_list(map, "paths")?;

    if explicit_all == Some(true) && !paths.is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "`all` and `paths` are mutually exclusive".to_owned(),
        ));
    }
    if explicit_all == Some(false) && paths.is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "specify either `all: true` or a non-empty `paths` array".to_owned(),
        ));
    }

    let mut out = vec!["resolve".to_owned()];
    if let Some(rev) = revision {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    out.push("--show".to_owned());
    if paths.is_empty() {
        out.push("--all".to_owned());
    } else {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

pub(super) fn build_resolve_apply_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_str(map, "revision")?;
    let take = opt_str(map, "take")?;
    let mark_resolved = opt_bool(map, "mark_resolved")?;
    let allow_markers = opt_bool(map, "allow_markers")?;
    let all = opt_bool(map, "all")?;
    let paths = opt_str_list(map, "paths")?;
    let dry_run = opt_bool(map, "dry_run")?;

    if take.is_some() == mark_resolved {
        return Err(ToolArgsError::InvalidParams(
            "specify exactly one of `take` or `mark_resolved: true`".to_owned(),
        ));
    }
    if allow_markers && !mark_resolved {
        return Err(ToolArgsError::InvalidParams(
            "`allow_markers` requires `mark_resolved: true`".to_owned(),
        ));
    }
    if all && !paths.is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "`all` and `paths` are mutually exclusive".to_owned(),
        ));
    }
    if !all && paths.is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "specify either `all: true` or a non-empty `paths` array".to_owned(),
        ));
    }

    let mut out = vec!["resolve".to_owned()];
    if let Some(rev) = revision {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(side) = take {
        out.push("--take".to_owned());
        out.push(side.to_owned());
    } else {
        out.push("--mark-resolved".to_owned());
        if allow_markers {
            out.push("--allow-markers".to_owned());
        }
    }
    if dry_run {
        out.push("--dry-run".to_owned());
    }
    if all {
        out.push("--all".to_owned());
    } else {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}
