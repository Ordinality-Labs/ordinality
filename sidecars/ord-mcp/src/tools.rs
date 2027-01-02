//! Typed MCP tool catalog and CLI argument builders for JSON-capable `ord` workflows.
//!
//! Commands that reject `--json` in `crates/pqvcs-cli/src/cli/metadata.rs` (`split --patch`,
//! `completions`, bare `agent`, `git lfs`, `git submodule`, `proof protect`,
//! non-JSON `hosted` subcommands, and non-list `key` subcommands) are intentionally excluded.

use std::path::Path;

use serde_json::{json, Map, Value};

use crate::client::ClientError;
use crate::policy::CapabilityPolicy;
use crate::protocol::{ToolAnnotations, ToolDefinition};

mod agent;
mod bisect;
mod branch;
mod evolution;
mod file;
mod history;
mod inspect;
mod rehearse_out;
mod remote;
mod resolve;
mod stack;
mod workspace_mutate;
mod workspace_pr;

/// Errors produced when validating MCP `tools/call` arguments before invoking `ord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolArgsError {
    UnknownTool(String),
    InvalidParams(String),
}

/// Validated MCP tool invocation: `ord` CLI arguments plus optional workspace and root targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolInvocation {
    pub args: Vec<String>,
    pub workspace: Option<String>,
    pub root: Option<String>,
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

fn read_only_open_world_annotations(title: &str) -> ToolAnnotations {
    ToolAnnotations {
        title: title.to_owned(),
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: true,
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

fn open_world_mutation_annotations(
    title: &str,
    destructive: bool,
    idempotent: bool,
) -> ToolAnnotations {
    ToolAnnotations {
        title: title.to_owned(),
        read_only_hint: false,
        destructive_hint: destructive,
        idempotent_hint: idempotent,
        open_world_hint: true,
    }
}

/// Returns the complete catalog of typed MCP tools exposed by `ord-mcp`.
pub fn catalog() -> Vec<ToolDefinition> {
    let mut tools = vec![
        // --- Core read-only tools ---
        crate::tools_context::context_tool_definition(),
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
                    "parent": { "type": "integer", "minimum": 1, "description": "Parent index (1-based) to reverse against when `revision` names a merge revision (`--parent`)." },
                    "dry_run": { "type": "boolean", "description": "Preview what undo would change without modifying repository state." },
                    "force": { "type": "boolean", "description": "Allow undo during an active Git operation." },
                    "stat": { "type": "boolean", "description": "Show per-file diffstat for the undo preview or summary (`--stat`)." },
                    "patch": { "type": "boolean", "description": "Show unified patches for the undo preview or summary (`--patch`)." },
                    "exclude": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Exclude these file or directory paths when undoing an agent run or revision (`--exclude`)."
                    },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Undo only these file or directory paths from the agent run or revision."
                    }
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
    ];
    tools.extend(inspect::read_only_tools());
    tools.extend(bisect::read_only_tools());
    tools.extend(agent::read_only_tools());
    tools.extend(resolve::read_only_tools());
    tools.extend(workspace_pr::read_only_tools());
    tools.extend(file::read_only_tools());
    tools.extend(history::read_only_tools());
    tools.extend(evolution::read_only_tools());
    tools.extend(inspect::mutation_tools());
    tools.extend(branch::mutation_tools());
    tools.extend(bisect::mutation_tools());
    tools.extend(agent::mutation_tools());
    tools.extend(resolve::mutation_tools());
    tools.extend(workspace_mutate::mutation_tools());
    tools.extend(remote::mutation_tools());
    tools.extend(history::mutation_tools());
    tools.extend(evolution::mutation_tools());
    tools.extend(stack::mutation_tools());
    tools.extend(workspace_pr::mutation_tools());
    crate::workspace::attach_workspace_schema(&mut tools);
    crate::roots::attach_root_schema(&mut tools);
    tools
}

/// Returns the tool catalog filtered and projected for the active [`CapabilityPolicy`].
pub(crate) fn catalog_for_policy(policy: CapabilityPolicy) -> Vec<ToolDefinition> {
    catalog()
        .into_iter()
        .filter(|tool| policy.allows(&tool.name, &tool.annotations))
        .map(|mut tool| {
            if policy.read_only {
                rehearse_out::project_read_only_tool(&mut tool);
            }
            tool
        })
        .collect()
}

/// Validates that a rehearsal `out` path stays within the active repository root and outside `.ord/`.
pub(crate) fn validate_rehearse_out_in_repo(
    repo_dir: &Path,
    raw_out: &str,
    command: &str,
) -> Result<(), ClientError> {
    rehearse_out::validate_rehearse_out_in_repo(repo_dir, raw_out, command)
}

/// Looks up a single tool definition by name.
pub(crate) fn find_tool(name: &str) -> Option<ToolDefinition> {
    catalog().into_iter().find(|tool| tool.name == name)
}

/// Validates tool arguments against the tool schema and extracts `ord` CLI arguments
/// together with the optional per-call `workspace` target.
pub fn build_tool_invocation(
    name: &str,
    raw_args: Option<&Value>,
) -> Result<ToolInvocation, ToolArgsError> {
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

    let Some(tool_def) = find_tool(name) else {
        return Err(ToolArgsError::UnknownTool(name.to_owned()));
    };
    crate::workspace::validate_allowed_keys(name, &tool_def.input_schema, args)?;
    let workspace = if crate::workspace::is_workspace_scoped_tool(name) {
        opt_str(args, "workspace")?.map(str::to_owned)
    } else {
        None
    };
    let root = opt_str(args, "root")?.map(str::to_owned);

    let ord_args = match name {
        "ord_context" => crate::tools_context::build_context_args(args),
        "ord_status" => Ok(vec!["status".to_owned(), "--no-snapshot".to_owned()]),
        "ord_diff" => build_diff_args(args),
        "ord_log" => build_log_args(args),
        "ord_show" => build_show_args(args),
        "ord_branch_list" => build_branch_list_args(args),
        "ord_agent_list" => agent::build_agent_list_args(args),
        "ord_agent_show" => agent::build_agent_show_args(args),
        "ord_agent_policy" => agent::build_agent_policy_args(args),
        "ord_agent_checkpoint" => agent::build_agent_checkpoint_args(args),
        "ord_agent_checkpoint_list" => agent::build_agent_checkpoint_list_args(args),
        "ord_agent_checkpoint_show" => agent::build_agent_checkpoint_show_args(args),
        "ord_agent_checkpoint_diff" => agent::build_agent_checkpoint_diff_args(args),
        "ord_agent_rollback" => agent::build_agent_rollback_args(args),
        "ord_agent_diff" => agent::build_agent_diff_args(args),
        "ord_agent_compare" => agent::build_agent_compare_args(args),
        "ord_agent_promote" => agent::build_agent_promote_args(args),
        "ord_agent_close" => agent::build_agent_close_args(args),
        "ord_rehearse_inventory" => inspect::build_rehearse_inventory_args(args),
        "ord_rehearse_pairs" => inspect::build_rehearse_pairs_args(args),
        "ord_rehearse_plan" => inspect::build_rehearse_plan_args(args),
        "ord_rehearse_package" => inspect::build_rehearse_package_args(args),
        "ord_range_diff" => inspect::build_range_diff_args(args),
        "ord_provenance" => inspect::build_provenance_args(args),
        "ord_bisect_status" => bisect::build_bisect_status_args(args),
        "ord_bisect_start" => bisect::build_bisect_start_args(args),
        "ord_bisect_good" => bisect::build_bisect_mark_args("good", args),
        "ord_bisect_bad" => bisect::build_bisect_mark_args("bad", args),
        "ord_bisect_skip" => bisect::build_bisect_skip_args(args),
        "ord_bisect_run" => bisect::build_bisect_run_args(args),
        "ord_bisect_reset" => bisect::build_bisect_reset_args(args),
        "ord_doctor" => inspect::build_doctor_args(args),
        "ord_doctor_fix" => inspect::build_doctor_fix_args(args),
        "ord_verify" => inspect::build_verify_args(args),
        "ord_proof_show" => inspect::build_proof_show_args(args),
        "ord_proof_verify" => inspect::build_proof_verify_args(args),
        "ord_proof_create" => inspect::build_proof_create_args(args),
        "ord_resolve_list" => resolve::build_resolve_list_args(args),
        "ord_resolve_show" => resolve::build_resolve_show_args(args),
        "ord_workspace_list" => workspace_pr::build_workspace_list_args(args),
        "ord_workspace_add" => workspace_mutate::build_workspace_add_args(args),
        "ord_workspace_remove" => workspace_mutate::build_workspace_remove_args(args),
        "ord_workspace_prune" => workspace_mutate::build_workspace_prune_args(args),
        "ord_workspace_update_stale" => workspace_mutate::build_workspace_update_stale_args(args),
        "ord_pr_check" => workspace_pr::build_pr_check_args(args),
        "ord_pr_status" => workspace_pr::build_pr_status_args(args),
        "ord_pr_view" => workspace_pr::build_pr_view_args(args),
        "ord_pr_comments" => workspace_pr::build_pr_comments_args(args),
        "ord_pr_checks" => workspace_pr::build_pr_checks_args(args),
        "ord_pr_list" => workspace_pr::build_pr_list_args(args),
        "ord_pr_diff" => workspace_pr::build_pr_diff_args(args),
        "ord_pr_create" => workspace_pr::build_pr_create_args(args),
        "ord_pr_review" => workspace_pr::build_pr_review_args(args),
        "ord_pr_reply" => workspace_pr::build_pr_reply_args(args),
        "ord_pr_resolve_thread" => workspace_pr::build_pr_resolve_thread_args(args),
        "ord_pr_sync" => workspace_pr::build_pr_sync_args(args),
        "ord_pr_merge" => workspace_pr::build_pr_merge_args(args),
        "ord_pr_ready" => workspace_pr::build_pr_ready_args(args),
        "ord_pr_edit" => workspace_pr::build_pr_edit_args(args),
        "ord_pr_close" => workspace_pr::build_pr_close_args(args),
        "ord_pr_reopen" => workspace_pr::build_pr_reopen_args(args),
        "ord_pr_checkout" => workspace_pr::build_pr_checkout_args(args),
        "ord_file_show" => file::build_file_show_args(args),
        "ord_file_list" => file::build_file_list_args(args),
        "ord_file_search" => file::build_file_search_args(args),
        "ord_file_annotate" => file::build_file_annotate_args(args),
        "ord_fetch" => remote::build_fetch_args(args),
        "ord_pull" => remote::build_pull_args(args),
        "ord_push" => remote::build_push_args(args),
        "ord_rebase" => history::build_rebase_args(args),
        "ord_squash" => history::build_squash_args(args),
        "ord_absorb" => history::build_absorb_args(args),
        "ord_merge" => history::build_merge_args(args),
        "ord_stash_list" => history::build_stash_list_args(args),
        "ord_stash_show" => history::build_stash_show_args(args),
        "ord_stash" => history::build_stash_args(args),
        "ord_restore" => history::build_restore_args(args),
        "ord_evolog" => evolution::build_evolog_args(args),
        "ord_op_log" => evolution::build_op_log_args(args),
        "ord_op_show" => evolution::build_op_show_args(args),
        "ord_op_diff" => evolution::build_op_diff_args(args),
        "ord_op_restore" => evolution::build_op_restore_args(args),
        "ord_split" => stack::build_split_args(args),
        "ord_fix" => stack::build_fix_args(args),
        "ord_cherry_pick" => stack::build_cherry_pick_args(args),
        "ord_abandon" => stack::build_abandon_args(args),
        "ord_revert" => stack::build_revert_args(args),
        "ord_save" => build_save_args(args),
        "ord_describe" => build_describe_args(args),
        "ord_switch" => build_switch_args(args),
        "ord_undo" => history::build_undo_args(args),
        "ord_redo" => build_redo_args(args),
        "ord_resolve_apply" => resolve::build_resolve_apply_args(args),
        "ord_branch_create" => branch::build_branch_create_args(args),
        "ord_branch_set" => branch::build_branch_set_args(args),
        "ord_branch_rename" => branch::build_branch_rename_args(args),
        "ord_branch_track" => branch::build_branch_track_args(args),
        "ord_branch_untrack" => branch::build_branch_untrack_args(args),
        "ord_branch_delete" => branch::build_branch_delete_args(args),
        other => Err(ToolArgsError::UnknownTool(other.to_owned())),
    }?;

    Ok(ToolInvocation {
        args: ord_args,
        workspace,
        root,
    })
}

pub(crate) fn opt_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ToolArgsError> {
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

pub(crate) fn opt_u64(map: &Map<String, Value>, key: &str) -> Result<Option<u64>, ToolArgsError> {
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

use crate::tools_context::opt_str_list;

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
