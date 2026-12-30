//! Remote synchronization MCP tools (`ord fetch`, `ord pull`, `ord push`).

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{open_world_mutation_annotations, opt_bool, opt_str, opt_str_list, ToolArgsError};

/// Remote sync tools (all interact with external Git remotes: `openWorldHint: true`).
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_fetch".to_owned(),
            description: "Fetch from a Git remote and sync remote-tracking refs into Ordinality (`ord fetch --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "remote": { "type": "string", "minLength": 1, "description": "Remote name to fetch from (defaults to Git's configured remote)." },
                    "refspecs": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional refspecs to fetch (requires `remote` when specified)."
                    },
                    "prune": { "type": "boolean", "description": "Remove remote-tracking references that no longer exist on the remote (`--prune`)." },
                    "all": { "type": "boolean", "description": "Fetch all configured remotes (`--all`; conflicts with `remote`)." }
                },
                "additionalProperties": false
            }),
            annotations: open_world_mutation_annotations("Fetch Remote", false, true),
        },
        ToolDefinition {
            name: "ord_pull".to_owned(),
            description: "Fetch from a Git remote and integrate upstream commits into the active branch (`ord pull --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "remote": { "type": "string", "minLength": 1, "description": "Remote name to fetch from (defaults to configured remote or `origin`)." },
                    "branch": { "type": "string", "minLength": 1, "description": "Remote branch name to integrate (requires `remote` when specified)." },
                    "rebase": { "type": "boolean", "description": "Rebase local commits onto the upstream branch when diverged (`--rebase`)." },
                    "merge": { "type": "boolean", "description": "Create a native merge revision when diverged (`--merge`)." },
                    "ff_only": { "type": "boolean", "description": "Refuse to rebase or merge; fail if fast-forward is not possible (`--ff-only`)." },
                    "stack": { "type": "boolean", "description": "Fetch trunk and restack all local branches in the current stack (`--stack`)." },
                    "prune": { "type": "boolean", "description": "Prune stale remote-tracking refs and gone merged local branches (`--prune`)." },
                    "force": { "type": "boolean", "description": "Allow pull during an active Git operation or with unsaved edits (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Preview what pull would change without fetching or modifying state (`-n`)." },
                    "no_reuse_resolutions": { "type": "boolean", "description": "Disable automatic replay of cached conflict resolutions." }
                },
                "additionalProperties": false
            }),
            annotations: open_world_mutation_annotations("Pull Remote", true, false),
        },
        ToolDefinition {
            name: "ord_push".to_owned(),
            description: "Export local changes, push to a Git remote, and sync remote-tracking refs (`ord push --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "remote": { "type": "string", "minLength": 1, "description": "Remote name to push to (defaults to configured remote or `origin`)." },
                    "refspecs": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional refspecs to push (requires `remote` when specified)."
                    },
                    "stack": { "type": "boolean", "description": "Push all local branches in the current stack using `--force-with-lease` (`--stack`)." },
                    "tags": { "type": "boolean", "description": "Push all local tags (`refs/tags/*`) to the remote (`--tags`)." },
                    "delete": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Delete the specified ref(s) on the remote (`-d`)."
                    },
                    "force": { "type": "boolean", "description": "Force-update remote refs safely using `--force-with-lease` (`-f`)." },
                    "set_upstream": { "type": "boolean", "description": "Set upstream tracking for pushed branches (`-u`)." },
                    "dry_run": { "type": "boolean", "description": "Show target remote, planned branches, and force mode without pushing (`-n`)." },
                    "include_trunk": { "type": "boolean", "description": "Include the remote's trunk branch when pushing with `stack: true`." }
                },
                "additionalProperties": false
            }),
            annotations: open_world_mutation_annotations("Push Remote", true, false),
        },
    ]
}

pub(super) fn build_fetch_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let remote = opt_str(map, "remote")?;
    if let Some(r) = remote
        && r.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`remote` must be a non-empty string".to_owned(),
        ));
    }
    let refspecs = opt_str_list(map, "refspecs")?;
    if refspecs.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`refspecs` elements must be non-empty strings".to_owned(),
        ));
    }
    let all = opt_bool(map, "all")?;
    if all && (remote.is_some() || !refspecs.is_empty()) {
        return Err(ToolArgsError::InvalidParams(
            "`all` cannot be combined with `remote` or `refspecs`".to_owned(),
        ));
    }
    if !refspecs.is_empty() && remote.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`refspecs` requires `remote`".to_owned(),
        ));
    }

    let mut out = vec!["fetch".to_owned()];
    if opt_bool(map, "prune")? {
        out.push("--prune".to_owned());
    }
    if all {
        out.push("--all".to_owned());
    }
    if let Some(r) = remote {
        out.push("--".to_owned());
        out.push(r.to_owned());
        out.extend(refspecs);
    }
    Ok(out)
}

pub(super) fn build_pull_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let remote = opt_str(map, "remote")?;
    if let Some(r) = remote
        && r.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`remote` must be a non-empty string".to_owned(),
        ));
    }
    let branch = opt_str(map, "branch")?;
    if let Some(b) = branch
        && b.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`branch` must be a non-empty string".to_owned(),
        ));
    }
    if branch.is_some() && remote.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`branch` requires `remote`".to_owned(),
        ));
    }

    let rebase = opt_bool(map, "rebase")?;
    let merge = opt_bool(map, "merge")?;
    let ff_only = opt_bool(map, "ff_only")?;
    if usize::from(rebase) + usize::from(merge) + usize::from(ff_only) > 1 {
        return Err(ToolArgsError::InvalidParams(
            "`rebase`, `merge`, and `ff_only` are mutually exclusive".to_owned(),
        ));
    }

    let mut out = vec!["pull".to_owned()];
    if rebase {
        out.push("--rebase".to_owned());
    } else if merge {
        out.push("--merge".to_owned());
    } else if ff_only {
        out.push("--ff-only".to_owned());
    }
    if opt_bool(map, "stack")? {
        out.push("--stack".to_owned());
    }
    if opt_bool(map, "prune")? {
        out.push("--prune".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "no_reuse_resolutions")? {
        out.push("--no-reuse-resolutions".to_owned());
    }
    if let Some(r) = remote {
        out.push("--".to_owned());
        out.push(r.to_owned());
        if let Some(b) = branch {
            out.push(b.to_owned());
        }
    }
    Ok(out)
}

pub(super) fn build_push_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let remote = opt_str(map, "remote")?;
    if let Some(r) = remote
        && r.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`remote` must be a non-empty string".to_owned(),
        ));
    }
    let refspecs = opt_str_list(map, "refspecs")?;
    if refspecs.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`refspecs` elements must be non-empty strings".to_owned(),
        ));
    }
    if !refspecs.is_empty() && remote.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`refspecs` requires `remote`".to_owned(),
        ));
    }
    let delete = opt_str_list(map, "delete")?;
    if delete.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`delete` elements must be non-empty strings".to_owned(),
        ));
    }
    let stack = opt_bool(map, "stack")?;
    let include_trunk = opt_bool(map, "include_trunk")?;
    if include_trunk && !stack {
        return Err(ToolArgsError::InvalidParams(
            "`include_trunk` requires `stack: true`".to_owned(),
        ));
    }

    let mut out = vec!["push".to_owned()];
    if stack {
        out.push("--stack".to_owned());
    }
    if opt_bool(map, "tags")? {
        out.push("--tags".to_owned());
    }
    for del in delete {
        out.push("--delete".to_owned());
        out.push(del);
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "set_upstream")? {
        out.push("--set-upstream".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if include_trunk {
        out.push("--include-trunk".to_owned());
    }
    if let Some(r) = remote {
        out.push("--".to_owned());
        out.push(r.to_owned());
        out.extend(refspecs);
    }
    Ok(out)
}
