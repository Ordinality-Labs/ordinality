//! Local binary-search regression MCP tools (`ord bisect`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    ensure_known_keys, mutation_annotations, opt_bool, opt_str, opt_str_list,
    read_only_annotations, ToolArgsError,
};

/// Read-only bisect inspection tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![ToolDefinition {
        name: "ord_bisect_status".to_owned(),
        description: "Show the current bisect session bounds, progress, and step history (`ord bisect status --json`).".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        annotations: read_only_annotations("Bisect Status"),
    }]
}

/// Mutating local bisect workflow tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_bisect_start".to_owned(),
            description: "Start a local bisect session between known good and bad revisions (`ord bisect start --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["good"],
                "properties": {
                    "good": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "One or more known-good revisions (`--good`)."
                    },
                    "bad": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Known-bad revision (defaults to `@`) (`--bad`)."
                    },
                    "no_checkout": {
                        "type": "boolean",
                        "description": "Do not materialize the first candidate into the working copy (`--no-checkout`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Start Bisect", false, false),
        },
        ToolDefinition {
            name: "ord_bisect_good".to_owned(),
            description: "Mark the current or specified revision as good (`ord bisect good --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Revision to mark good (defaults to the current bisect candidate)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Mark Bisect Good", false, false),
        },
        ToolDefinition {
            name: "ord_bisect_bad".to_owned(),
            description: "Mark the current or specified revision as bad (`ord bisect bad --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Revision to mark bad (defaults to the current bisect candidate)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Mark Bisect Bad", false, false),
        },
        ToolDefinition {
            name: "ord_bisect_skip".to_owned(),
            description: "Skip the current or specified revision(s) in an active bisect session (`ord bisect skip --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revisions": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Revision(s) to skip (defaults to the current bisect candidate)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Skip Bisect Revision", false, false),
        },
        ToolDefinition {
            name: "ord_bisect_run".to_owned(),
            description: "Run a test command automatically across candidate revisions to isolate the culprit (`ord bisect run --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string" },
                        "description": "Command and arguments to execute for each candidate (passed after `--`)."
                    },
                    "isolated": {
                        "type": "boolean",
                        "description": "Materialize each candidate tree in a temporary directory without touching the working copy (`--isolated`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Run Automated Bisect", true, false),
        },
        ToolDefinition {
            name: "ord_bisect_reset".to_owned(),
            description: "End the active bisect session and restore the original working-copy tree (`ord bisect reset --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "force": {
                        "type": "boolean",
                        "description": "Remove an unreadable `.ord/bisect-state.json` directly without restoring the pre-bisect working copy (`--force`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Reset Bisect", true, true),
        },
    ]
}

pub(super) fn build_bisect_status_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    ensure_known_keys(map, &[])?;
    Ok(vec!["bisect".to_owned(), "status".to_owned()])
}

pub(super) fn build_bisect_start_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    ensure_known_keys(map, &["good", "bad", "no_checkout"])?;

    let good = opt_str_list(map, "good")?;
    if good.is_empty() || good.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`good` is required and must contain at least one non-empty revision".to_owned(),
        ));
    }

    let mut out = vec!["bisect".to_owned(), "start".to_owned()];
    if let Some(bad) = opt_str(map, "bad")? {
        if bad.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`bad` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--bad".to_owned());
        out.push(bad.to_owned());
    }
    for rev in good {
        out.push("--good".to_owned());
        out.push(rev);
    }
    if opt_bool(map, "no_checkout")? {
        out.push("--no-checkout".to_owned());
    }
    Ok(out)
}

pub(super) fn build_bisect_mark_args(
    subcommand: &str,
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    ensure_known_keys(map, &["revision"])?;

    let mut out = vec!["bisect".to_owned(), subcommand.to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        if rev.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`revision` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--".to_owned());
        out.push(rev.to_owned());
    }
    Ok(out)
}

pub(super) fn build_bisect_skip_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    ensure_known_keys(map, &["revisions"])?;

    let revisions = opt_str_list(map, "revisions")?;
    if revisions.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`revisions` elements must be non-empty strings".to_owned(),
        ));
    }

    let mut out = vec!["bisect".to_owned(), "skip".to_owned()];
    if !revisions.is_empty() {
        out.push("--".to_owned());
        out.extend(revisions);
    }
    Ok(out)
}

pub(super) fn build_bisect_run_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    ensure_known_keys(map, &["command", "isolated"])?;

    let command = opt_str_list(map, "command")?;
    if command.is_empty() || command[0].is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "`command` is required and must start with a non-empty executable".to_owned(),
        ));
    }

    let mut out = vec!["bisect".to_owned(), "run".to_owned()];
    if opt_bool(map, "isolated")? {
        out.push("--isolated".to_owned());
    }
    out.push("--".to_owned());
    out.extend(command);
    Ok(out)
}

pub(super) fn build_bisect_reset_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    ensure_known_keys(map, &["force"])?;

    let mut out = vec!["bisect".to_owned(), "reset".to_owned()];
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    Ok(out)
}
