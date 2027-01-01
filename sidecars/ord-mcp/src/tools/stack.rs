//! Non-interactive history-shaping and stack-editing MCP tools
//! (`ord split`, `ord fix`, `ord cherry-pick`, `ord abandon`, `ord revert`).
//!
//! Interactive split flags (`-p`/`--patch`, `-i`/`--interactive`) are omitted
//! because `ord split` disables `--json` when interactive patch mode is enabled.

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    mutation_annotations, open_world_mutation_annotations, opt_bool, opt_str, opt_str_list,
    opt_u64, ToolArgsError,
};

/// History-shaping and stack-editing mutation tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_split".to_owned(),
            description: "Split a revision non-interactively by path or hunk specification into two sequential revisions (`ord split --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to split (defaults to `@`) (`-r`)." },
                    "message": { "type": "string", "description": "Description for the first split revision (`-m`)." },
                    "hunks": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Non-interactive hunk specifications (`<path>:<indices>`, e.g. `src/lib.rs:1,3` or `1-2`) (`--hunk`)."
                    },
                    "expected_tree": { "type": "string", "minLength": 1, "description": "Expected target revision tree hash or prefix concurrency guard (`--expected-tree`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Paths to place in the first revision (remaining changes go into the second revision)."
                    },
                    "dry_run": { "type": "boolean", "description": "Preview split changes without modifying repository state (`--dry-run`)." },
                    "force": { "type": "boolean", "description": "Allow split during an active Git operation (`--force`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Split Revision", true, false),
        },
        ToolDefinition {
            name: "ord_fix".to_owned(),
            description: "Format matching files across a stack of mutable revisions using configured formatter tools (`ord fix --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "source": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Format the specified revision(s) and their mutable descendants (`-s`; mutually exclusive with `revset`)."
                    },
                    "revset": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Format the exact revision(s) matched by the revset without expanding descendants (`-r`; mutually exclusive with `source`)."
                    },
                    "tool": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Run only the named configured formatter tool(s) (`--tool`)."
                    },
                    "include_unchanged_files": { "type": "boolean", "description": "Format all matching regular files in each target revision's tree, not just changed files (`--include-unchanged-files`)." },
                    "dry_run": { "type": "boolean", "description": "Preview planned formatting changes without modifying repository state (`--dry-run`)." },
                    "force": { "type": "boolean", "description": "Allow fix during an active Git operation (`--force`)." }
                },
                "additionalProperties": false
            }),
            annotations: open_world_mutation_annotations("Format Revisions", true, false),
        },
        ToolDefinition {
            name: "ord_cherry_pick".to_owned(),
            description: "Replay selected revisions linearly onto the active branch or working copy (`ord cherry-pick --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["revisions"],
                "properties": {
                    "revisions": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Revision(s) or revset(s) to cherry-pick linearly in argument order."
                    },
                    "no_commit": { "type": "boolean", "description": "Apply changes to the working copy without creating new commits or advancing branches (`--no-commit`)." },
                    "no_reuse_resolutions": { "type": "boolean", "description": "Disable automatic replay of cached conflict resolutions (`--no-reuse-resolutions`)." },
                    "dry_run": { "type": "boolean", "description": "Preview cherry-pick changes without modifying repository state (`--dry-run`)." },
                    "force": { "type": "boolean", "description": "Allow cherry-pick during an active Git operation (`--force`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Cherry-Pick Revisions", true, false),
        },
        ToolDefinition {
            name: "ord_abandon".to_owned(),
            description: "Remove selected revisions from the active view DAG and reparent their children (`ord abandon --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revisions": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Revision(s) to abandon (defaults to `@`)."
                    },
                    "dry_run": { "type": "boolean", "description": "Preview abandon changes without modifying repository state (`--dry-run`)." },
                    "force": { "type": "boolean", "description": "Allow abandon during an active Git operation (`--force`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Abandon Revisions", true, false),
        },
        ToolDefinition {
            name: "ord_revert".to_owned(),
            description: "Create inverse commits that undo the changes of one or more revisions (`ord revert --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["revisions"],
                "properties": {
                    "revisions": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Revision(s) or revset(s) to revert linearly in argument order."
                    },
                    "parent": { "type": "integer", "minimum": 1, "description": "1-based parent number to reverse against when reverting a merge revision (`--parent`)." },
                    "no_commit": { "type": "boolean", "description": "Apply inverse changes to the working copy without creating new commits or advancing branches (`--no-commit`)." },
                    "no_reuse_resolutions": { "type": "boolean", "description": "Disable automatic replay of cached conflict resolutions (`--no-reuse-resolutions`)." },
                    "dry_run": { "type": "boolean", "description": "Preview revert changes without modifying repository state (`--dry-run`)." },
                    "force": { "type": "boolean", "description": "Allow revert during an active Git operation (`--force`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Revert Revisions", true, false),
        },
    ]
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

fn opt_non_empty_str_list(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, ToolArgsError> {
    let list = opt_str_list(map, key)?;
    if list.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(format!(
            "`{key}` elements must be non-empty strings"
        )));
    }
    Ok(list)
}

fn req_non_empty_str_list(
    map: &Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, ToolArgsError> {
    let list = opt_non_empty_str_list(map, key)?;
    if list.is_empty() {
        return Err(ToolArgsError::InvalidParams(format!(
            "`{key}` is required and must contain at least one non-empty string"
        )));
    }
    Ok(list)
}

pub(super) fn build_split_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["split".to_owned()];
    if let Some(rev) = opt_non_empty_str(map, "revision")? {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(msg) = opt_str(map, "message")? {
        out.push("-m".to_owned());
        out.push(msg.to_owned());
    }
    for hunk in opt_non_empty_str_list(map, "hunks")? {
        out.push("--hunk".to_owned());
        out.push(hunk);
    }
    if let Some(tree) = opt_non_empty_str(map, "expected_tree")? {
        out.push("--expected-tree".to_owned());
        out.push(tree.to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    let paths = opt_non_empty_str_list(map, "paths")?;
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

pub(super) fn build_fix_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let source = opt_non_empty_str_list(map, "source")?;
    let revset = opt_non_empty_str_list(map, "revset")?;
    if !source.is_empty() && !revset.is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "`source` and `revset` are mutually exclusive".to_owned(),
        ));
    }

    let mut out = vec!["fix".to_owned()];
    for s in source {
        out.push("-s".to_owned());
        out.push(s);
    }
    for r in revset {
        out.push("-r".to_owned());
        out.push(r);
    }
    for t in opt_non_empty_str_list(map, "tool")? {
        out.push("--tool".to_owned());
        out.push(t);
    }
    if opt_bool(map, "include_unchanged_files")? {
        out.push("--include-unchanged-files".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    Ok(out)
}

pub(super) fn build_cherry_pick_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let revisions = req_non_empty_str_list(map, "revisions")?;
    let mut out = vec!["cherry-pick".to_owned()];
    if opt_bool(map, "no_commit")? {
        out.push("--no-commit".to_owned());
    }
    if opt_bool(map, "no_reuse_resolutions")? {
        out.push("--no-reuse-resolutions".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    out.push("--".to_owned());
    out.extend(revisions);
    Ok(out)
}

pub(super) fn build_abandon_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let revisions = opt_non_empty_str_list(map, "revisions")?;
    let mut out = vec!["abandon".to_owned()];
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if !revisions.is_empty() {
        out.push("--".to_owned());
        out.extend(revisions);
    }
    Ok(out)
}

pub(super) fn build_revert_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let revisions = req_non_empty_str_list(map, "revisions")?;
    let mut out = vec!["revert".to_owned()];
    if let Some(parent) = opt_u64(map, "parent")? {
        if parent == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`parent` must be at least 1".to_owned(),
            ));
        }
        out.push("--parent".to_owned());
        out.push(parent.to_string());
    }
    if opt_bool(map, "no_commit")? {
        out.push("--no-commit".to_owned());
    }
    if opt_bool(map, "no_reuse_resolutions")? {
        out.push("--no-reuse-resolutions".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    out.push("--".to_owned());
    out.extend(revisions);
    Ok(out)
}
