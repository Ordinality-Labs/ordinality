//! Delegated agent inspection and self-supervision MCP tools (`ord agent`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    mutation_annotations, opt_bool, opt_str, opt_str_list, opt_u64, read_only_annotations,
    req_non_empty_str, ToolArgsError,
};

/// Read-only agent inspection and guardrail tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_agent_list".to_owned(),
            description: "List recorded delegated agent runs (`ord agent list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "description": "Show at most this many runs (`-n`)." },
                    "status": {
                        "type": "string",
                        "enum": ["active", "ended", "closed", "dead"],
                        "description": "Filter by agent run status."
                    },
                    "failed": { "type": "boolean", "description": "Show only runs that exited with a non-zero exit code." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Agent Runs"),
        },
        ToolDefinition {
            name: "ord_agent_show".to_owned(),
            description: "Inspect details of a single delegated agent run by Run_ID prefix (`ord agent show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["run"],
                "properties": {
                    "run": { "type": "string", "minLength": 1, "description": "Run_ID hex prefix of the agent run." },
                    "stat": { "type": "boolean", "description": "Include per-file change kinds and line counts." },
                    "patch": { "type": "boolean", "description": "Include unified patch diffs for changed files." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show Agent Run"),
        },
        ToolDefinition {
            name: "ord_agent_policy".to_owned(),
            description: "Show effective layered agent guardrails and their source layers, plus live blast-radius usage (`files`, `lines`, `bytes`), per-cap remaining headroom, and `exceeded` status during an active run (`ord agent policy --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "profile": { "type": "string", "description": "Resolve guardrails with this named profile active (`--profile`)." },
                    "check_paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Candidate repository-relative paths to check against the effective policy (`--check-path`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Inspect Agent Policy"),
        },
        ToolDefinition {
            name: "ord_agent_checkpoint_list".to_owned(),
            description: "List recorded checkpoints for an agent run (`ord agent checkpoint list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "run": { "type": "string", "description": "Agent Run_ID hex prefix (defaults to the active agent run)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Agent Checkpoints"),
        },
        ToolDefinition {
            name: "ord_agent_checkpoint_show".to_owned(),
            description: "Inspect metadata and optional diff for a single recorded checkpoint (`ord agent checkpoint show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Name of the checkpoint to inspect." },
                    "run": { "type": "string", "description": "Agent Run_ID hex prefix (defaults to the active agent run)." },
                    "stat": { "type": "boolean", "description": "Include per-file change kinds and line counts from the previous checkpoint or run start." },
                    "patch": { "type": "boolean", "description": "Include unified patch diffs from the previous checkpoint or run start." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show Agent Checkpoint"),
        },
        ToolDefinition {
            name: "ord_agent_checkpoint_diff".to_owned(),
            description: "Show unified diffs or file stats between two checkpoints or from a checkpoint to current run state (`ord agent checkpoint diff --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["from"],
                "properties": {
                    "from": { "type": "string", "minLength": 1, "description": "Starting checkpoint name." },
                    "to": { "type": "string", "minLength": 1, "description": "Optional ending checkpoint name (defaults to live working copy for active runs or run end for finished runs)." },
                    "run": { "type": "string", "description": "Agent Run_ID hex prefix (defaults to the active agent run)." },
                    "stat": { "type": "boolean", "description": "Show per-file change kinds and line counts instead of unified hunks." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional repository paths to restrict the diff."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Diff Agent Checkpoints"),
        },
        ToolDefinition {
            name: "ord_agent_diff".to_owned(),
            description: "Show unified diffs or file stats for one agent run (`ord agent diff --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["run"],
                "properties": {
                    "run": { "type": "string", "minLength": 1, "description": "Run_ID hex prefix of the agent run." },
                    "stat": { "type": "boolean", "description": "Show per-file change kinds and line counts instead of unified hunks." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional repository paths to restrict the diff."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Diff Agent Run"),
        },
        ToolDefinition {
            name: "ord_agent_compare".to_owned(),
            description: "Compare two or more recorded agent runs side by side (`ord agent compare --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["runs"],
                "properties": {
                    "runs": {
                        "type": "array",
                        "minItems": 2,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Two or more Run_ID hex prefixes to compare."
                    },
                    "stat": { "type": "boolean", "description": "Show per-file diffstat between compared runs' output trees." },
                    "patch": { "type": "boolean", "description": "Show unified patch diffs between compared runs' output trees." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional paths to limit overlap and diff output (`--path`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Compare Agent Runs"),
        },
    ]
}

/// Mutation agent self-supervision tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_agent_checkpoint".to_owned(),
            description: "Record a named checkpoint for the active agent run (`ord agent checkpoint --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Unique checkpoint name within the active run." },
                    "message": { "type": "string", "description": "Optional human-readable note for this checkpoint (`-m`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Create Agent Checkpoint", false, false),
        },
        ToolDefinition {
            name: "ord_agent_rollback".to_owned(),
            description: "Roll back an agent run to a named checkpoint or run start (`ord agent rollback --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string", "minLength": 1, "description": "Named checkpoint to restore (mutually exclusive with `to_start`)." },
                    "to_start": { "type": "boolean", "description": "Restore working copy to the target run's `run start` state." },
                    "run": { "type": "string", "description": "Agent Run_ID hex prefix (defaults to the active run)." },
                    "dry_run": { "type": "boolean", "description": "Preview what rollback would change without modifying repository state." },
                    "force": { "type": "boolean", "description": "Allow rollback during an active Git operation." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Rollback Agent Run", true, false),
        },
        ToolDefinition {
            name: "ord_agent_promote".to_owned(),
            description: "Promote a finished winning agent run into the current workspace, automatically 3-way merging if the target workspace has drifted (`ord agent promote --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["run"],
                "properties": {
                    "run": { "type": "string", "minLength": 1, "description": "Finished winning agent Run_ID hex prefix to promote." },
                    "save": { "type": "boolean", "description": "Record a Device-signed SAVE revision after restoring or merging the winning tree (requires `message` unless `dry_run` is true)." },
                    "message": { "type": "string", "minLength": 1, "description": "Save message for the promoted revision (implies `--save`)." },
                    "discard": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Losing agent Run_ID prefixes to mark as discarded in local metadata (`--discard`)."
                    },
                    "dry_run": { "type": "boolean", "description": "Preview promotion changes, drift status, and predicted conflicts without modifying `.ord/` or the working copy." },
                    "keep_workspaces": { "type": "boolean", "description": "Preserve ephemeral secondary workspaces created by `ord agent --isolated` instead of removing them after promotion (`--keep-workspaces`)." },
                    "force": { "type": "boolean", "description": "Bypass 3-way drift merge to restore the winning snapshot verbatim, and allow promotion during an active Git operation (`--force`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Promote Agent Run", true, false),
        },
        ToolDefinition {
            name: "ord_agent_close".to_owned(),
            description: "Explicitly close one or all dead agent runs (`ord agent close --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "run": { "type": "string", "minLength": 1, "description": "Run_ID hex prefix of the dead agent run to close (mutually exclusive with `all`)." },
                    "all": { "type": "boolean", "description": "Close all dead agent runs (`--all`; mutually exclusive with `run`)." },
                    "snapshot": { "type": "boolean", "description": "Snapshot the current working copy into `RUN_CLOSED` instead of recording a zero-revision close (`--snapshot`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Close Dead Agent Run", false, true),
        },
    ]
}

pub(super) fn build_agent_list_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["agent".to_owned(), "list".to_owned()];
    if let Some(limit) = opt_u64(map, "limit")? {
        if limit == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`limit` must be at least 1".to_owned(),
            ));
        }
        out.push("-n".to_owned());
        out.push(limit.to_string());
    }
    if let Some(status) = opt_str(map, "status")? {
        if !matches!(status, "active" | "ended" | "closed" | "dead") {
            return Err(ToolArgsError::InvalidParams(format!(
                "invalid `status` value `{status}` (expected active, ended, closed, or dead)"
            )));
        }
        out.push("--status".to_owned());
        out.push(status.to_owned());
    }
    if opt_bool(map, "failed")? {
        out.push("--failed".to_owned());
    }
    Ok(out)
}

pub(super) fn build_agent_show_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let run = req_non_empty_str(map, "run")?;
    let mut out = vec!["agent".to_owned(), "show".to_owned()];
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    out.push("--".to_owned());
    out.push(run.to_owned());
    Ok(out)
}

pub(super) fn build_agent_policy_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["agent".to_owned(), "policy".to_owned()];
    if let Some(profile) = opt_str(map, "profile")? {
        if profile.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`profile` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--profile".to_owned());
        out.push(profile.to_owned());
    }
    for path in opt_str_list(map, "check_paths")? {
        if path.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`check_paths` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--check-path".to_owned());
        out.push(path);
    }
    Ok(out)
}

pub(super) fn build_agent_checkpoint_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = req_non_empty_str(map, "name")?;
    let mut out = vec!["agent".to_owned(), "checkpoint".to_owned()];
    if let Some(message) = opt_str(map, "message")? {
        out.push("-m".to_owned());
        out.push(message.to_owned());
    }
    out.push("--".to_owned());
    out.push(name.to_owned());
    Ok(out)
}

pub(super) fn build_agent_checkpoint_list_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec![
        "agent".to_owned(),
        "checkpoint".to_owned(),
        "list".to_owned(),
    ];
    if let Some(run) = opt_str(map, "run")? {
        if run.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`run` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--run".to_owned());
        out.push(run.to_owned());
    }
    Ok(out)
}

pub(super) fn build_agent_checkpoint_show_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = req_non_empty_str(map, "name")?;
    let mut out = vec![
        "agent".to_owned(),
        "checkpoint".to_owned(),
        "show".to_owned(),
    ];
    if let Some(run) = opt_str(map, "run")? {
        if run.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`run` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--run".to_owned());
        out.push(run.to_owned());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    out.push("--".to_owned());
    out.push(name.to_owned());
    Ok(out)
}

pub(super) fn build_agent_checkpoint_diff_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let from = req_non_empty_str(map, "from")?;
    let to = opt_str(map, "to")?;
    if let Some(t) = to
        && t.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`to` must be a non-empty string".to_owned(),
        ));
    }
    let paths = opt_str_list(map, "paths")?;
    if paths.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`paths` elements must be non-empty strings".to_owned(),
        ));
    }

    let mut out = vec![
        "agent".to_owned(),
        "checkpoint".to_owned(),
        "diff".to_owned(),
    ];
    if let Some(run) = opt_str(map, "run")? {
        if run.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`run` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--run".to_owned());
        out.push(run.to_owned());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    out.push(from.to_owned());
    if let Some(t) = to {
        out.push(t.to_owned());
    }
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

pub(super) fn build_agent_rollback_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let name = opt_str(map, "name")?;
    if let Some(n) = name
        && n.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`name` must be a non-empty string".to_owned(),
        ));
    }
    let to_start = opt_bool(map, "to_start")?;
    if name.is_some() == to_start {
        return Err(ToolArgsError::InvalidParams(
            "specify exactly one of `name` or `to_start: true`".to_owned(),
        ));
    }

    let mut out = vec!["agent".to_owned(), "rollback".to_owned()];
    if to_start {
        out.push("--to-start".to_owned());
    }
    if let Some(run) = opt_str(map, "run")? {
        if run.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`run` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--run".to_owned());
        out.push(run.to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    } else {
        out.push("--yes".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if let Some(n) = name {
        out.push("--".to_owned());
        out.push(n.to_owned());
    }
    Ok(out)
}

pub(super) fn build_agent_diff_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let run = req_non_empty_str(map, "run")?;
    let mut out = vec!["agent".to_owned(), "diff".to_owned()];
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    let paths = opt_str_list(map, "paths")?;
    out.push("--".to_owned());
    out.push(run.to_owned());
    out.extend(paths);
    Ok(out)
}

pub(super) fn build_agent_compare_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let runs = opt_str_list(map, "runs")?;
    if runs.len() < 2 || runs.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`runs` must contain at least two non-empty Run_ID prefixes".to_owned(),
        ));
    }
    let mut out = vec!["agent".to_owned(), "compare".to_owned()];
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "patch")? {
        out.push("--patch".to_owned());
    }
    for path in opt_str_list(map, "paths")? {
        out.push("--path".to_owned());
        out.push(path);
    }
    out.push("--".to_owned());
    out.extend(runs);
    Ok(out)
}

pub(super) fn build_agent_promote_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let run = req_non_empty_str(map, "run")?;
    let save = opt_bool(map, "save")?;
    let message = opt_str(map, "message")?;
    if let Some(m) = message
        && m.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`message` must be a non-empty string".to_owned(),
        ));
    }
    let dry_run = opt_bool(map, "dry_run")?;
    if save && message.is_none() && !dry_run {
        return Err(ToolArgsError::InvalidParams(
            "`save: true` requires `message` unless `dry_run: true`".to_owned(),
        ));
    }
    let discard = opt_str_list(map, "discard")?;
    if discard.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`discard` elements must be non-empty strings".to_owned(),
        ));
    }

    let mut out = vec!["agent".to_owned(), "promote".to_owned()];
    if save {
        out.push("--save".to_owned());
    }
    if let Some(msg) = message {
        out.push("-m".to_owned());
        out.push(msg.to_owned());
    }
    for losing in discard {
        out.push("--discard".to_owned());
        out.push(losing);
    }
    if dry_run {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "keep_workspaces")? {
        out.push("--keep-workspaces".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    out.push("--".to_owned());
    out.push(run.to_owned());
    Ok(out)
}

pub(super) fn build_agent_close_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let run = opt_str(map, "run")?;
    if let Some(r) = run
        && r.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`run` must be a non-empty string".to_owned(),
        ));
    }
    let all = opt_bool(map, "all")?;
    if run.is_some() == all {
        return Err(ToolArgsError::InvalidParams(
            "specify exactly one of `run` or `all: true`".to_owned(),
        ));
    }
    let mut out = vec!["agent".to_owned(), "close".to_owned()];
    if all {
        out.push("--all".to_owned());
    }
    if opt_bool(map, "snapshot")? {
        out.push("--snapshot".to_owned());
    }
    if let Some(r) = run {
        out.push("--".to_owned());
        out.push(r.to_owned());
    }
    Ok(out)
}
