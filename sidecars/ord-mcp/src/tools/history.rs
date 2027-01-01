//! Non-interactive history editing and working-copy MCP tools
//! (`ord rebase`, `ord squash`, `ord absorb`, `ord merge`, `ord stash`, `ord restore`).
//!
//! Interactive flags (`-i`/`--interactive`, `-p`/`--patch`, `--exec`) are
//! intentionally omitted for non-interactive MCP execution.

use serde_json::{json, Map, Value};

use crate::protocol::ToolDefinition;

use super::{
    mutation_annotations, opt_bool, opt_str, opt_str_list, opt_u64, read_only_annotations,
    req_non_empty_str, ToolArgsError,
};

/// Read-only working-copy stash inspection tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_stash_list".to_owned(),
            description: "List saved working-copy stashes (`ord stash list --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: read_only_annotations("List Stashes"),
        },
        ToolDefinition {
            name: "ord_stash_show".to_owned(),
            description:
                "Inspect the diff or diffstat of a saved working-copy stash (`ord stash show --json`)."
                    .to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "stash": { "type": "string", "minLength": 1, "description": "Target stash index, name, or operation ID prefix (defaults to the latest stash)." },
                    "stat": { "type": "boolean", "description": "Show per-file diffstat instead of unified hunks (`--stat`)." },
                    "context": { "type": "integer", "minimum": 0, "description": "Context lines around unified diff hunks (`-U`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Show Stash"),
        },
    ]
}

/// History editing and working-copy mutation tools.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_rebase".to_owned(),
            description: "Rebase revisions onto a new destination, preserving conflicts (`ord rebase --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "minLength": 1, "description": "Rebase only this revision (`-r`)." },
                    "source": { "type": "string", "minLength": 1, "description": "Rebase this revision and all of its descendants (`-s`)." },
                    "branch": { "type": "string", "minLength": 1, "description": "Rebase the whole branch containing this revision (`-b`)." },
                    "destination": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Destination revision(s) to rebase onto (`-d`)."
                    },
                    "insert_after": { "type": "string", "minLength": 1, "description": "Splice moved revision(s) immediately after REV (`-A`)." },
                    "insert_before": { "type": "string", "minLength": 1, "description": "Splice moved revision(s) immediately before REV (`-B`)." },
                    "continue_rebase": { "type": "boolean", "description": "Resume a paused rebase after resolving conflicts (`--continue`)." },
                    "abort": { "type": "boolean", "description": "Abort a paused rebase and restore the original view (`--abort`)." },
                    "force": { "type": "boolean", "description": "Allow rebase during an active Git operation (`-f`)." },
                    "dry_run": { "type": "boolean", "description": "Preview rebase changes without modifying state (`-n`)." },
                    "no_reuse_resolutions": { "type": "boolean", "description": "Disable automatic replay of cached conflict resolutions." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Rebase Revisions", true, false),
        },
        ToolDefinition {
            name: "ord_squash".to_owned(),
            description: "Fold changes from one revision into another (`ord squash --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "minLength": 1, "description": "Revision to squash into its parent (`-r`; conflicts with `from`/`into`)." },
                    "from": { "type": "string", "minLength": 1, "description": "Source revision to squash changes from (`--from`)." },
                    "into": { "type": "string", "minLength": 1, "description": "Destination revision to squash changes into (`--into`)." },
                    "message": { "type": "string", "description": "Inline description text for the destination revision (`-m`)." },
                    "trailers": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Git-style trailers (`TOKEN=VALUE`) to append (`--trailer`)."
                    },
                    "signoff": { "type": "boolean", "description": "Append a `Signed-off-by` trailer (`-s`)." },
                    "force": { "type": "boolean", "description": "Allow squash during an active Git operation (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Preview squash changes without modifying state (`-n`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional paths to restrict which changes are squashed."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Squash Revisions", true, false),
        },
        ToolDefinition {
            name: "ord_absorb".to_owned(),
            description: "Conservatively fold unambiguous hunks into their originating ancestor revisions (`ord absorb --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "from": { "type": "string", "minLength": 1, "description": "Source revision to absorb changes from (default `@`)." },
                    "into": { "type": "string", "minLength": 1, "description": "Override mutable candidate target revset (`--into`)." },
                    "dry_run": { "type": "boolean", "description": "Show planned hunk routing and skip reasons without modifying state (`-n`)." },
                    "force": { "type": "boolean", "description": "Allow absorb during an active Git operation (`--force`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional paths to restrict which files are absorbed."
                    }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Absorb Hunks", true, false),
        },
        ToolDefinition {
            name: "ord_merge".to_owned(),
            description: "Merge two or more revisions into a multi-parent change (`ord merge --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revisions": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Revision(s) to merge (mutually exclusive with `from_rehearsal`)."
                    },
                    "from_rehearsal": { "type": "string", "minLength": 1, "description": "Path to a saved `ord rehearse plan --json` file to land (`--from-rehearsal`)." },
                    "wave": { "type": "integer", "minimum": 1, "description": "1-indexed wave number to land from `from_rehearsal` (`--wave`)." },
                    "strict_all_candidates": { "type": "boolean", "description": "Verify every candidate in the rehearsal plan for drift." },
                    "message": { "type": "string", "description": "Inline description text for the merge revision (`-m`)." },
                    "trailers": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Git-style trailers (`TOKEN=VALUE`) to append (`--trailer`)."
                    },
                    "signoff": { "type": "boolean", "description": "Append a `Signed-off-by` trailer (`-s`)." },
                    "no_ff": { "type": "boolean", "description": "Create a merge revision even when fast-forward is possible (`--no-ff`)." },
                    "force": { "type": "boolean", "description": "Allow merge during an active Git operation (`-f`)." },
                    "dry_run": { "type": "boolean", "description": "Preview merge changes without modifying state (`-n`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Merge Revisions", true, false),
        },
        ToolDefinition {
            name: "ord_stash".to_owned(),
            description: "Stash, apply, pop, drop, or clear uncommitted working-copy edits (`ord stash <action> --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["push", "pop", "apply", "drop", "clear"],
                        "description": "Mutating stash subcommand to execute."
                    },
                    "stash": { "type": "string", "minLength": 1, "description": "Target stash index, name, or operation ID prefix (for `pop`, `apply`, `drop`)." },
                    "name": { "type": "string", "minLength": 1, "description": "Optional unique name for the stash entry (for `push`)." },
                    "message": { "type": "string", "description": "Optional description for the stash entry (for `push`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional paths to stash (for `push`)."
                    },
                    "force": { "type": "boolean", "description": "Allow stash mutation during an active Git operation (`--force`)." },
                    "dry_run": { "type": "boolean", "description": "Preview stash mutation without modifying state (`-n`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Manage Stashes", true, false),
        },
        ToolDefinition {
            name: "ord_restore".to_owned(),
            description: "Restore files in the working copy from another revision (`ord restore --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "from": { "type": "string", "minLength": 1, "description": "Revision to take files from (default `@-`)." },
                    "paths": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional paths to restore (default: every path)."
                    },
                    "force": { "type": "boolean", "description": "Allow restore during an active Git operation (`-f`)." },
                    "dry_run": { "type": "boolean", "description": "Preview restore changes without modifying state (`-n`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Restore Working Copy Files", true, false),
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

pub(super) fn build_rebase_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_non_empty_str(map, "revision")?;
    let source = opt_non_empty_str(map, "source")?;
    let branch = opt_non_empty_str(map, "branch")?;
    if usize::from(revision.is_some())
        + usize::from(source.is_some())
        + usize::from(branch.is_some())
        > 1
    {
        return Err(ToolArgsError::InvalidParams(
            "`revision`, `source`, and `branch` are mutually exclusive".to_owned(),
        ));
    }

    let destination = opt_non_empty_str_list(map, "destination")?;
    let insert_after = opt_non_empty_str(map, "insert_after")?;
    let insert_before = opt_non_empty_str(map, "insert_before")?;
    let cont = opt_bool(map, "continue_rebase")?;
    let abort = opt_bool(map, "abort")?;

    let mode_count = usize::from(!destination.is_empty())
        + usize::from(insert_after.is_some())
        + usize::from(insert_before.is_some())
        + usize::from(cont)
        + usize::from(abort);
    if mode_count != 1 {
        return Err(ToolArgsError::InvalidParams(
            "specify exactly one of `destination`, `insert_after`, `insert_before`, `continue_rebase: true`, or `abort: true`".to_owned(),
        ));
    }

    let mut out = vec!["rebase".to_owned()];
    if let Some(r) = revision {
        out.push("-r".to_owned());
        out.push(r.to_owned());
    } else if let Some(s) = source {
        out.push("-s".to_owned());
        out.push(s.to_owned());
    } else if let Some(b) = branch {
        out.push("-b".to_owned());
        out.push(b.to_owned());
    }
    for d in destination {
        out.push("-d".to_owned());
        out.push(d);
    }
    if let Some(a) = insert_after {
        out.push("-A".to_owned());
        out.push(a.to_owned());
    }
    if let Some(b) = insert_before {
        out.push("-B".to_owned());
        out.push(b.to_owned());
    }
    if cont {
        out.push("--continue".to_owned());
    }
    if abort {
        out.push("--abort".to_owned());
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
    Ok(out)
}

pub(super) fn build_squash_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_non_empty_str(map, "revision")?;
    let from = opt_non_empty_str(map, "from")?;
    let into = opt_non_empty_str(map, "into")?;
    if revision.is_some() && (from.is_some() || into.is_some()) {
        return Err(ToolArgsError::InvalidParams(
            "`revision` cannot be combined with `from` or `into`".to_owned(),
        ));
    }

    let mut out = vec!["squash".to_owned()];
    if let Some(r) = revision {
        out.push("-r".to_owned());
        out.push(r.to_owned());
    }
    if let Some(f) = from {
        out.push("--from".to_owned());
        out.push(f.to_owned());
    }
    if let Some(i) = into {
        out.push("--into".to_owned());
        out.push(i.to_owned());
    }
    if let Some(msg) = opt_str(map, "message")? {
        out.push("-m".to_owned());
        out.push(msg.to_owned());
    }
    for trailer in opt_non_empty_str_list(map, "trailers")? {
        out.push("--trailer".to_owned());
        out.push(trailer);
    }
    if opt_bool(map, "signoff")? {
        out.push("--signoff".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    let paths = opt_non_empty_str_list(map, "paths")?;
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

pub(super) fn build_absorb_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["absorb".to_owned()];
    if let Some(f) = opt_non_empty_str(map, "from")? {
        out.push("--from".to_owned());
        out.push(f.to_owned());
    }
    if let Some(i) = opt_non_empty_str(map, "into")? {
        out.push("--into".to_owned());
        out.push(i.to_owned());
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

pub(super) fn build_merge_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let revisions = opt_non_empty_str_list(map, "revisions")?;
    let from_rehearsal = opt_non_empty_str(map, "from_rehearsal")?;
    let wave = opt_u64(map, "wave")?;
    let strict_all = opt_bool(map, "strict_all_candidates")?;

    if !revisions.is_empty() && from_rehearsal.is_some() {
        return Err(ToolArgsError::InvalidParams(
            "`revisions` and `from_rehearsal` are mutually exclusive".to_owned(),
        ));
    }
    if revisions.is_empty() && from_rehearsal.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "specify either `revisions` or `from_rehearsal`".to_owned(),
        ));
    }
    if let Some(w) = wave {
        if w == 0 {
            return Err(ToolArgsError::InvalidParams(
                "`wave` must be at least 1".to_owned(),
            ));
        }
        if from_rehearsal.is_none() {
            return Err(ToolArgsError::InvalidParams(
                "`wave` requires `from_rehearsal`".to_owned(),
            ));
        }
    }
    if strict_all && from_rehearsal.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`strict_all_candidates` requires `from_rehearsal`".to_owned(),
        ));
    }

    let mut out = vec!["merge".to_owned()];
    if let Some(plan) = from_rehearsal {
        out.push("--from-rehearsal".to_owned());
        out.push(plan.to_owned());
    }
    if let Some(w) = wave {
        out.push("--wave".to_owned());
        out.push(w.to_string());
    }
    if strict_all {
        out.push("--strict-all-candidates".to_owned());
    }
    if let Some(msg) = opt_str(map, "message")? {
        out.push("-m".to_owned());
        out.push(msg.to_owned());
    }
    for trailer in opt_non_empty_str_list(map, "trailers")? {
        out.push("--trailer".to_owned());
        out.push(trailer);
    }
    if opt_bool(map, "signoff")? {
        out.push("--signoff".to_owned());
    }
    if opt_bool(map, "no_ff")? {
        out.push("--no-ff".to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    if !revisions.is_empty() {
        out.push("--".to_owned());
        out.extend(revisions);
    }
    Ok(out)
}

pub(super) fn build_stash_list_args(
    _map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    Ok(vec!["stash".to_owned(), "list".to_owned()])
}

pub(super) fn build_stash_show_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let stash = opt_non_empty_str(map, "stash")?;
    let stat = opt_bool(map, "stat")?;
    let context = opt_u64(map, "context")?;

    let mut out = vec!["stash".to_owned(), "show".to_owned()];
    if stat {
        out.push("--stat".to_owned());
    }
    if let Some(c) = context {
        out.push("-U".to_owned());
        out.push(c.to_string());
    }
    if let Some(s) = stash {
        out.push("--".to_owned());
        out.push(s.to_owned());
    }
    Ok(out)
}

pub(super) fn build_stash_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let action = req_non_empty_str(map, "action")?;
    let stash = opt_non_empty_str(map, "stash")?;
    let name = opt_non_empty_str(map, "name")?;
    let message = opt_str(map, "message")?;
    let paths = opt_non_empty_str_list(map, "paths")?;
    let force = opt_bool(map, "force")?;
    let dry_run = opt_bool(map, "dry_run")?;

    let mut out = vec!["stash".to_owned(), action.to_owned()];
    match action {
        "push" => {
            if stash.is_some() {
                return Err(ToolArgsError::InvalidParams(
                    "`stash` is not valid for `action: \"push\"`".to_owned(),
                ));
            }
            if let Some(n) = name {
                out.push("--name".to_owned());
                out.push(n.to_owned());
            }
            if let Some(m) = message {
                out.push("-m".to_owned());
                out.push(m.to_owned());
            }
            if force {
                out.push("--force".to_owned());
            }
            if dry_run {
                out.push("--dry-run".to_owned());
            }
            if !paths.is_empty() {
                out.push("--".to_owned());
                out.extend(paths);
            }
        }
        "pop" | "apply" | "drop" => {
            if name.is_some() || message.is_some() || !paths.is_empty() {
                return Err(ToolArgsError::InvalidParams(format!(
                    "`name`, `message`, and `paths` are not valid for `action: \"{action}\"`"
                )));
            }
            if force {
                out.push("--force".to_owned());
            }
            if dry_run {
                out.push("--dry-run".to_owned());
            }
            if let Some(s) = stash {
                out.push("--".to_owned());
                out.push(s.to_owned());
            }
        }
        "clear" => {
            if stash.is_some() || name.is_some() || message.is_some() || !paths.is_empty() {
                return Err(ToolArgsError::InvalidParams(
                    "`action: \"clear\"` only accepts `force` and `dry_run`".to_owned(),
                ));
            }
            if force {
                out.push("--force".to_owned());
            }
            if dry_run {
                out.push("--dry-run".to_owned());
            }
        }
        other => {
            return Err(ToolArgsError::InvalidParams(format!(
                "invalid `action` value `{other}` (expected push, pop, apply, drop, or clear; use `ord_stash_list` or `ord_stash_show` for read-only stash inspection)"
            )));
        }
    }
    Ok(out)
}

pub(super) fn build_restore_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["restore".to_owned()];
    if let Some(f) = opt_non_empty_str(map, "from")? {
        out.push("--from".to_owned());
        out.push(f.to_owned());
    }
    if opt_bool(map, "force")? {
        out.push("--force".to_owned());
    }
    if opt_bool(map, "dry_run")? {
        out.push("--dry-run".to_owned());
    }
    let paths = opt_non_empty_str_list(map, "paths")?;
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}

pub(super) fn build_undo_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let op = opt_str(map, "op")?;
    let selective = opt_bool(map, "selective")?;
    let run = opt_str(map, "run")?;
    let revision = opt_str(map, "revision")?;
    let parent = opt_u64(map, "parent")?;
    let dry_run = opt_bool(map, "dry_run")?;
    let force = opt_bool(map, "force")?;
    let stat = opt_bool(map, "stat")?;
    let patch = opt_bool(map, "patch")?;
    let exclude = opt_non_empty_str_list(map, "exclude")?;
    let paths = opt_non_empty_str_list(map, "paths")?;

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
    if let Some(p) = parent {
        if p < 1 {
            return Err(ToolArgsError::InvalidParams(
                "`parent` must be at least 1".to_owned(),
            ));
        }
        if revision.is_none() {
            return Err(ToolArgsError::InvalidParams(
                "`parent` requires `revision`".to_owned(),
            ));
        }
    }
    if !exclude.is_empty() && run.is_none() && revision.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`exclude` requires `run` or `revision`".to_owned(),
        ));
    }
    if !paths.is_empty() && run.is_none() && revision.is_none() {
        return Err(ToolArgsError::InvalidParams(
            "`paths` requires `run` or `revision`".to_owned(),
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
        if let Some(p) = parent {
            out.push("--parent".to_owned());
            out.push(p.to_string());
        }
    }
    if dry_run {
        out.push("--dry-run".to_owned());
    } else if op.is_some() || run.is_some() || revision.is_some() {
        out.push("--yes".to_owned());
    }
    if force {
        out.push("--force".to_owned());
    }
    if stat {
        out.push("--stat".to_owned());
    }
    if patch {
        out.push("--patch".to_owned());
    }
    for path in exclude {
        out.push("--exclude".to_owned());
        out.push(path);
    }
    if !paths.is_empty() {
        out.push("--".to_owned());
        out.extend(paths);
    }
    Ok(out)
}
