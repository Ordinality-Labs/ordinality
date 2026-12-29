//! Typed MCP tool catalog and CLI argument builders for JSON-capable `ord` workflows.
//!
//! Commands that reject `--json` in `crates/pqvcs-cli/src/cli/metadata.rs` (`split`,
//! `file show`, `completions`, bare `agent`, `git lfs`, `git submodule`, `proof protect`,
//! non-JSON `hosted` subcommands, and non-list `key` subcommands) are intentionally excluded.

use serde_json::{json, Map, Value};

use crate::protocol::{ToolAnnotations, ToolDefinition};

/// Errors produced when validating MCP `tools/call` arguments before invoking `ord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolArgsError {
    UnknownTool(String),
    InvalidParams(String),
}

fn read_only_annotations(title: &str) -> ToolAnnotations {
    ToolAnnotations {
        title: title.to_owned(),
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    }
}

fn mutation_annotations(title: &str, destructive: bool, idempotent: bool) -> ToolAnnotations {
    ToolAnnotations {
        title: title.to_owned(),
        read_only_hint: false,
        destructive_hint: destructive,
        idempotent_hint: idempotent,
        open_world_hint: false,
    }
}

/// Returns the complete catalog of typed MCP tools exposed by `ord-mcp`.
pub fn catalog() -> Vec<ToolDefinition> {
    vec![
        // --- Read-only tools (11) ---
        ToolDefinition {
            name: "ord_status".to_owned(),
            description: "Inspect working-copy status read-only without taking a snapshot (`ord status --no-snapshot --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Repository Status"),
        },
        ToolDefinition {
            name: "ord_diff".to_owned(),
            description: "Show structured diff for the working copy, a single revision, or a revision range (`ord diff --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "description": "Single revision to diff against its first parent (mutually exclusive with from/to)." },
                    "from": { "type": "string", "description": "Starting revision for range comparison." },
                    "to": { "type": "string", "description": "Ending revision for range comparison." },
                    "context": { "type": "integer", "minimum": 0, "description": "Number of unchanged context lines around each hunk." },
                    "stat": { "type": "boolean", "description": "Show per-file change kinds and line counts instead of hunks." },
                    "name_only": { "type": "boolean", "description": "Show only changed file paths." },
                    "name_status": { "type": "boolean", "description": "Show changed file paths with status codes." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional repository paths to restrict the diff."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Repository Diff"),
        },
        ToolDefinition {
            name: "ord_log".to_owned(),
            description: "List revision history or operation log entries (`ord log --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revset": { "type": "string", "description": "Revision or revset expression (defaults to `--all` when omitted and `ops` is false)." },
                    "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of entries to return (`-n`)." },
                    "ops": { "type": "boolean", "description": "List operations instead of revisions (`--ops`)." },
                    "grep": { "type": "string", "description": "Filter revisions whose description contains text." },
                    "author": { "type": "string", "description": "Filter revisions or operations by signer/author substring." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Revision & Operation Log"),
        },
        ToolDefinition {
            name: "ord_show".to_owned(),
            description: "Inspect metadata and diff for a specific revision (defaults to `@`) (`ord show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "description": "Revision or revset expression to inspect (defaults to `@`)." },
                    "context": { "type": "integer", "minimum": 0, "description": "Number of context lines around each hunk." },
                    "stat": { "type": "boolean", "description": "Show per-file diffstat instead of full hunks." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show Revision"),
        },
        ToolDefinition {
            name: "ord_branch_list".to_owned(),
            description: "List local branches and their target revisions (`ord branch list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "verbose": { "type": "boolean", "description": "Include upstream tracking and ahead/behind status (`-v`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Branches"),
        },
        ToolDefinition {
            name: "ord_agent_list".to_owned(),
            description: "List recorded delegated agent runs (`ord agent list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "description": "Show at most this many runs (`-n`)." },
                    "status": {
                        "type": "string",
                        "enum": ["active", "completed", "failed"],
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
            name: "ord_rehearse_plan".to_owned(),
            description: "Compute a read-only merge rehearsal wave plan (`ord rehearse plan --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "candidates": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Candidate revisions or Git commits to include (`--candidate`)."
                    },
                    "base": { "type": "string", "description": "Base revision to integrate candidates onto (`--base`)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1024, "description": "Maximum number of candidates to rehearse." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Rehearse Merge Plan"),
        },
        ToolDefinition {
            name: "ord_doctor".to_owned(),
            description: "Run read-only repository health diagnostics (`ord doctor --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "strict": { "type": "boolean", "description": "Fail if any check error or orphan item is found." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Repository Doctor"),
        },
        ToolDefinition {
            name: "ord_verify".to_owned(),
            description: "Verify repository integrity and cryptographic signatures offline (`ord verify --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "trusted_only": { "type": "boolean", "description": "Fail if any verified signer is not locally trusted." },
                    "local_trust_only": { "type": "boolean", "description": "Evaluate only the repository-local trust store." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Verify Repository"),
        },
        ToolDefinition {
            name: "ord_proof_show".to_owned(),
            description: "Inspect IDs and producer-reported evidence in an `.ocp` proof bundle (`ord proof show --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1, "description": "Path to the `.ocp` proof bundle." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Inspect Proof Bundle"),
        },
        // --- Guarded mutation tools (7) ---
        ToolDefinition {
            name: "ord_save".to_owned(),
            description: "Save working-copy changes into a signed revision (`ord save --non-interactive --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["message"],
                "properties": {
                    "message": { "type": "string", "minLength": 1, "description": "Description of the saved change (`-m`)." },
                    "allow_empty": { "type": "boolean", "description": "Save even when nothing changed." },
                    "amend": { "type": "boolean", "description": "Amend the previous saved change (`@-`)." },
                    "dry_run": { "type": "boolean", "description": "Preview the save without writing to `.ord/`." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional paths to restrict which working-copy changes are saved."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Save Changes", false, false),
        },
        ToolDefinition {
            name: "ord_describe".to_owned(),
            description: "Update the description of a revision (default `@`) (`ord describe --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["message"],
                "properties": {
                    "message": { "type": "string", "minLength": 1, "description": "New description text (`-m`)." },
                    "revision": { "type": "string", "description": "Target revision to describe (defaults to `@`)." },
                    "dry_run": { "type": "boolean", "description": "Preview without modifying the repository." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Describe Revision", false, true),
        },
        ToolDefinition {
            name: "ord_switch".to_owned(),
            description: "Switch to a branch or revision non-interactively (`ord switch --non-interactive --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Branch name (or revision when `detach` is true)." },
                    "create": { "type": "boolean", "description": "Create a new branch named `target` and switch to it (`-c`)." },
                    "detach": { "type": "boolean", "description": "Detach HEAD at `target` (or `@-` if omitted)." },
                    "revision": { "type": "string", "description": "Starting revision when `create` is true (`-r`)." },
                    "carry": { "type": "boolean", "description": "Carry unsaved working-copy edits onto the target." },
                    "discard": { "type": "boolean", "description": "Discard unsaved working-copy edits into an unreferenced snapshot." },
                    "dry_run": { "type": "boolean", "description": "Preview branch and working-copy changes without mutating." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Switch Branch or Revision", true, false),
        },
        ToolDefinition {
            name: "ord_undo".to_owned(),
            description: "Undo the latest operation, a specific operation, a revision, or an agent run (`ord undo --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "op": { "type": "string", "description": "Op_ID prefix to undo instead of the latest operation." },
                    "selective": { "type": "boolean", "description": "Undo only the target operation's file changes via 3-way merge (requires `op`)." },
                    "run": { "type": "string", "description": "Agent Run_ID prefix whose file changes should be undone." },
                    "revision": { "type": "string", "description": "Single revision whose file changes should be undone." },
                    "dry_run": { "type": "boolean", "description": "Preview what undo would change without modifying repository state." },
                    "force": { "type": "boolean", "description": "Allow undo during an active Git operation." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Undo Operation or Run", true, false),
        },
        ToolDefinition {
            name: "ord_redo".to_owned(),
            description: "Redo the latest undone operation (`ord redo --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dry_run": { "type": "boolean", "description": "Preview what redo would change without modifying repository state." },
                    "force": { "type": "boolean", "description": "Allow redo during an active Git operation." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Redo Operation", true, false),
        },
        ToolDefinition {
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
        },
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
    ]
}

/// Converts a tool name and JSON arguments object into `ord` CLI arguments.
pub fn build_ord_args(name: &str, raw_args: Option<&Value>) -> Result<Vec<String>, ToolArgsError> {
    let empty = Map::new();
    let args = match raw_args {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(ToolArgsError::InvalidParams(
                "tool arguments must be a JSON object".to_owned(),
            ));
        }
    };

    match name {
        "ord_status" => Ok(vec!["status".to_owned(), "--no-snapshot".to_owned()]),
        "ord_diff" => build_diff_args(args),
        "ord_log" => build_log_args(args),
        "ord_show" => build_show_args(args),
        "ord_branch_list" => build_branch_list_args(args),
        "ord_agent_list" => build_agent_list_args(args),
        "ord_agent_show" => build_agent_show_args(args),
        "ord_rehearse_plan" => build_rehearse_plan_args(args),
        "ord_doctor" => build_doctor_args(args),
        "ord_verify" => build_verify_args(args),
        "ord_proof_show" => build_proof_show_args(args),
        "ord_save" => build_save_args(args),
        "ord_describe" => build_describe_args(args),
        "ord_switch" => build_switch_args(args),
        "ord_undo" => build_undo_args(args),
        "ord_redo" => build_redo_args(args),
        "ord_resolve_apply" => build_resolve_apply_args(args),
        "ord_branch_create" => build_branch_create_args(args),
        other => Err(ToolArgsError::UnknownTool(other.to_owned())),
    }
}

fn opt_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ToolArgsError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ToolArgsError::InvalidParams(format!(
            "`{key}` must be a string"
        ))),
    }
}

fn req_non_empty_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, ToolArgsError> {
    match opt_str(map, key)? {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(ToolArgsError::InvalidParams(format!(
            "`{key}` is required and must be a non-empty string"
        ))),
    }
}

fn opt_bool(map: &Map<String, Value>, key: &str) -> Result<bool, ToolArgsError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolArgsError::InvalidParams(format!(
            "`{key}` must be a boolean"
        ))),
    }
}

fn opt_u64(map: &Map<String, Value>, key: &str) -> Result<Option<u64>, ToolArgsError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            ToolArgsError::InvalidParams(format!("`{key}` must be a non-negative integer"))
        }),
        Some(_) => Err(ToolArgsError::InvalidParams(format!(
            "`{key}` must be a non-negative integer"
        ))),
    }
}

fn opt_str_list(map: &Map<String, Value>, key: &str) -> Result<Vec<String>, ToolArgsError> {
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

fn build_diff_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_str(map, "revision")?;
    let from = opt_str(map, "from")?;
    let to = opt_str(map, "to")?;
    if revision.is_some() && (from.is_some() || to.is_some()) {
        return Err(ToolArgsError::InvalidParams(
            "`revision` cannot be combined with `from` or `to`".to_owned(),
        ));
    }
    let mut out = vec!["diff".to_owned()];
    if let Some(rev) = revision {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(f) = from {
        out.push("--from".to_owned());
        out.push(f.to_owned());
    }
    if let Some(t) = to {
        out.push("--to".to_owned());
        out.push(t.to_owned());
    }
    if let Some(ctx) = opt_u64(map, "context")? {
        out.push("-U".to_owned());
        out.push(ctx.to_string());
    }
    let stat = opt_bool(map, "stat")?;
    let name_only = opt_bool(map, "name_only")?;
    let name_status = opt_bool(map, "name_status")?;
    if usize::from(stat) + usize::from(name_only) + usize::from(name_status) > 1 {
        return Err(ToolArgsError::InvalidParams(
            "`stat`, `name_only`, and `name_status` are mutually exclusive".to_owned(),
        ));
    }
    if stat {
        out.push("--stat".to_owned());
    } else if name_only {
        out.push("--name-only".to_owned());
    } else if name_status {
        out.push("--name-status".to_owned());
    }
    let paths = opt_str_list(map, "paths")?;
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

fn build_log_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let ops = opt_bool(map, "ops")?;
    let revset = opt_str(map, "revset")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let grep = opt_str(map, "grep")?;
    if ops && (revset.is_some() || grep.is_some()) {
        return Err(ToolArgsError::InvalidParams(
            "`ops` cannot be combined with `revset` or `grep`".to_owned(),
        ));
    }
    let mut out = vec!["log".to_owned()];
    if ops {
        out.push("--ops".to_owned());
    } else if let Some(expr) = revset {
        out.push("-r".to_owned());
        out.push(expr.to_owned());
    } else {
        out.push("--all".to_owned());
    }
    if let Some(limit) = opt_u64(map, "limit")? {
        if limit == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`limit` must be at least 1".to_owned(),
            ));
        }
        out.push("-n".to_owned());
        out.push(limit.to_string());
    }
    if let Some(g) = grep {
        out.push("--grep".to_owned());
        out.push(g.to_owned());
    }
    if let Some(author) = opt_str(map, "author")? {
        out.push("--author".to_owned());
        out.push(author.to_owned());
    }
    Ok(out)
}

fn build_show_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["show".to_owned()];
    if let Some(ctx) = opt_u64(map, "context")? {
        out.push("-U".to_owned());
        out.push(ctx.to_string());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if let Some(rev) = opt_str(map, "revision")? {
        out.push("--".to_owned());
        out.push(rev.to_owned());
    }
    Ok(out)
}

fn build_branch_list_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["branch".to_owned(), "list".to_owned()];
    if opt_bool(map, "verbose")? {
        out.push("--verbose".to_owned());
    }
    Ok(out)
}

fn build_agent_list_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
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
        if !matches!(status, "active" | "completed" | "failed") {
            return Err(ToolArgsError::InvalidParams(format!(
                "invalid `status` value `{status}` (expected active, completed, or failed)"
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

fn build_agent_show_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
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

fn build_rehearse_plan_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["rehearse".to_owned(), "plan".to_owned()];
    for candidate in opt_str_list(map, "candidates")? {
        out.push("--candidate".to_owned());
        out.push(candidate);
    }
    if let Some(base) = opt_str(map, "base")? {
        out.push("--base".to_owned());
        out.push(base.to_owned());
    }
    if let Some(limit) = opt_u64(map, "limit")? {
        if !(1..=1024).contains(&limit) {
            return Err(ToolArgsError::InvalidParams(
                "`limit` must be between 1 and 1024".to_owned(),
            ));
        }
        out.push("--limit".to_owned());
        out.push(limit.to_string());
    }
    Ok(out)
}

fn build_doctor_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["doctor".to_owned()];
    if opt_bool(map, "strict")? {
        out.push("--strict".to_owned());
    }
    Ok(out)
}

fn build_verify_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["verify".to_owned()];
    if opt_bool(map, "trusted_only")? {
        out.push("--trusted-only".to_owned());
    }
    if opt_bool(map, "local_trust_only")? {
        out.push("--local-trust-only".to_owned());
    }
    Ok(out)
}

fn build_proof_show_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let path = req_non_empty_str(map, "path")?;
    Ok(vec![
        "proof".to_owned(),
        "show".to_owned(),
        "--".to_owned(),
        path.to_owned(),
    ])
}

fn build_save_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let message = req_non_empty_str(map, "message")?;
    let mut out = vec![
        "save".to_owned(),
        "-m".to_owned(),
        message.to_owned(),
        "--non-interactive".to_owned(),
    ];
    if opt_bool(map, "allow_empty")? {
        out.push("--allow-empty".to_owned());
    }
    if opt_bool(map, "amend")? {
        out.push("--amend".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    let paths = opt_str_list(map, "paths")?;
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

fn build_describe_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let message = req_non_empty_str(map, "message")?;
    let mut out = vec!["describe".to_owned(), "--non-interactive".to_owned()];
    if let Some(rev) = opt_str(map, "revision")? {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    out.push("-m".to_owned());
    out.push(message.to_owned());
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    Ok(out)
}

fn build_switch_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let target = opt_str(map, "target")?;
    let create = opt_bool(map, "create")?;
    let detach = opt_bool(map, "detach")?;
    let revision = opt_str(map, "revision")?;
    let carry = opt_bool(map, "carry")?;
    let discard = opt_bool(map, "discard")?;
    let dry_run = opt_bool(map, "dry_run")?;

    if create && detach {
        return Err(ToolArgsError::InvalidParams(
            "`create` and `detach` are mutually exclusive".to_owned(),
        ));
    }
    if carry && discard {
        return Err(ToolArgsError::InvalidParams(
            "`carry` and `discard` are mutually exclusive".to_owned(),
        ));
    }
    if revision.is_some() && !create {
        return Err(ToolArgsError::InvalidParams(
            "`revision` requires `create: true`".to_owned(),
        ));
    }
    if !detach && target.is_none_or(str::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`target` is required unless `detach: true`".to_owned(),
        ));
    }

    let mut out = vec!["switch".to_owned(), "--non-interactive".to_owned()];
    if create {
        out.push("-c".to_owned());
    }
    if detach {
        out.push("--detach".to_owned());
    }
    if let Some(rev) = revision {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if carry {
        out.push("--carry".to_owned());
    }
    if discard {
        out.push("--discard".to_owned());
    }
    if dry_run {
        out.push("--dry-run".to_owned());
    }
    if let Some(t) = target {
        out.push("--".to_owned());
        out.push(t.to_owned());
    }
    Ok(out)
}

fn build_undo_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let op = opt_str(map, "op")?;
    let selective = opt_bool(map, "selective")?;
    let run = opt_str(map, "run")?;
    let revision = opt_str(map, "revision")?;
    let dry_run = opt_bool(map, "dry_run")?;
    let force = opt_bool(map, "force")?;

    let target_count =
        usize::from(op.is_some()) + usize::from(run.is_some()) + usize::from(revision.is_some());
    if target_count > 1 {
        return Err(ToolArgsError::InvalidParams(
            "`op`, `run`, and `revision` are mutually exclusive".to_owned(),
        ));
    }
    if selective && op.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`selective` requires `op`".to_owned(),
        ));
    }

    let mut out = vec!["undo".to_owned()];
    if let Some(op_id) = op {
        out.push("--op".to_owned());
        out.push(op_id.to_owned());
        if selective {
            out.push("--selective".to_owned());
        }
    } else if let Some(run_id) = run {
        out.push("--run".to_owned());
        out.push(run_id.to_owned());
    } else if let Some(rev) = revision {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if dry_run {
        out.push("--dry-run".to_owned());
    } else if run.is_some() || revision.is_some() || selective {
        out.push("--yes".to_owned());
    }
    if force {
        out.push("--force".to_owned());
    }
    Ok(out)
}

fn build_redo_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["redo".to_owned()];
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    Ok(out)
}

fn build_resolve_apply_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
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

fn build_branch_create_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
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
