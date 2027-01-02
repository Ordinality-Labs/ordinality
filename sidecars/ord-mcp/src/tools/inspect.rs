//! Read-only inspection and repair-packaging MCP tools (`ord range-diff`,
//! `ord provenance`, `ord rehearse package`).

use std::fs;
use std::io;
use std::path::{Component, Path};

use serde_json::{json, Map, Value};

use crate::client::{ClientError, EnvelopeError};
use crate::protocol::ToolDefinition;

use super::{
    mutation_annotations, opt_bool, opt_str, opt_str_list, opt_u64, read_only_annotations,
    req_non_empty_str, ToolArgsError,
};

/// Read-only local inspection and repair-packaging tools.
pub(super) fn read_only_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "ord_range_diff".to_owned(),
            description: "Compare two revision ranges or compare a revision against its first predecessor (`ord range-diff --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Compare `<REV>` against its first predecessor (`-r`; mutually exclusive with `specs`)."
                    },
                    "specs": {
                        "type": "array",
                        "minItems": 2,
                        "maxItems": 3,
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Either `[RANGE1, RANGE2]` or `[BASE, REV1, REV2]` (mutually exclusive with `revision`)."
                    },
                    "stat": { "type": "boolean", "description": "Show per-revision file change stats (`--stat`)." },
                    "no_patch": { "type": "boolean", "description": "Omit unified inter-diff hunks for modified revisions (`--no-patch`)." },
                    "context": { "type": "integer", "minimum": 0, "description": "Number of unchanged context lines around each hunk (`-U`)." },
                    "ignore_all_space": { "type": "boolean", "description": "Ignore all whitespace when comparing lines (`--ignore-all-space`)." },
                    "ignore_space_change": { "type": "boolean", "description": "Ignore changes in the amount of whitespace (`--ignore-space-change`)." },
                    "ignore_blank_lines": { "type": "boolean", "description": "Ignore changes whose lines are all blank (`--ignore-blank-lines`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Range Diff"),
        },
        ToolDefinition {
            name: "ord_provenance".to_owned(),
            description: "Summarize offline-verified human and agent signer provenance across a revset (`ord provenance --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["revset"],
                "properties": {
                    "revset": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Revision or revset expression to summarize (e.g. `main..@`)."
                    },
                    "require_trusted": {
                        "type": "boolean",
                        "description": "Fail if any human signer or agent delegator in the revset is untrusted or revoked (`--require-trusted`)."
                    },
                    "fail_on_revoked": {
                        "type": "boolean",
                        "description": "Fail if any human signer or agent delegator in the revset is revoked (`--fail-on-revoked`)."
                    },
                    "local_trust_only": {
                        "type": "boolean",
                        "description": "Evaluate only the repository-local trust store (`--local-trust-only`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Revision Provenance"),
        },
        ToolDefinition {
            name: "ord_rehearse_inventory".to_owned(),
            description: "List local integration candidates and their availability without network access (`ord rehearse inventory --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "candidates": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Explicit candidate revisions or Git commits to include (`--candidate`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1024,
                        "description": "Maximum number of candidates to list (`--limit`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Rehearse Candidate Inventory"),
        },
        ToolDefinition {
            name: "ord_rehearse_pairs".to_owned(),
            description: "Rehearse pairwise merges of local candidates onto a base in an in-memory overlay (`ord rehearse pairs --json`), optionally saving the JSON envelope via `out`.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "candidates": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Explicit candidate revisions or Git commits to rehearse (`--candidate`)."
                    },
                    "base": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Base revision candidates are integrated onto (`--base`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1024,
                        "description": "Maximum number of candidates to rehearse (`--limit`)."
                    },
                    "overlay_cap_mib": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65536,
                        "description": "Stop with an incomplete result after this many MiB of new objects (`--overlay-cap-mib`)."
                    },
                    "out": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Atomically save the `ordinality.cli.v1` JSON envelope to this repository-relative file path (inside the active repository root and outside `.ord/`) while still returning it (`--out`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Rehearse Pairwise Merges"),
        },
        ToolDefinition {
            name: "ord_rehearse_plan".to_owned(),
            description: "Compute a read-only merge rehearsal wave plan (`ord rehearse plan --json`), optionally saving the JSON envelope via `out` for `from_rehearsal`.".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "candidates": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Candidate revisions or Git commits to include (`--candidate`)."
                    },
                    "base": { "type": "string", "minLength": 1, "description": "Base revision to integrate candidates onto (`--base`)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1024, "description": "Maximum number of candidates to rehearse (`--limit`)." },
                    "overlay_cap_mib": { "type": "integer", "minimum": 1, "maximum": 65536, "description": "Stop with an incomplete result after this many MiB of new objects (`--overlay-cap-mib`)." },
                    "group_size": { "type": "integer", "minimum": 3, "maximum": 8, "description": "Maximum group size for aggregate order simulation (`--group-size`)." },
                    "orders": { "type": "integer", "minimum": 1, "maximum": 64, "description": "Number of deterministic merge orders per group (`--orders`)." },
                    "max_groups": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Stop with an incomplete result after simulating this many groups (`--max-groups`)." },
                    "out": { "type": "string", "minLength": 1, "description": "Atomically save the `ordinality.cli.v1` JSON envelope to this repository-relative file path (inside the active repository root and outside `.ord/`) while still returning it (`--out`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Rehearse Merge Plan"),
        },
        ToolDefinition {
            name: "ord_rehearse_package".to_owned(),
            description: "Build a read-only local conflict repair package for a conflicted rehearsal candidate (`ord rehearse package --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["candidate"],
                "properties": {
                    "candidate": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Conflicted candidate to emit a repair package for (`--candidate`)."
                    },
                    "from_rehearsal": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Path to a saved `ord rehearse plan --json` or `pairs --json` file (`--from-rehearsal`)."
                    },
                    "checks": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Check commands to include in the repair package (`--check`)."
                    },
                    "base": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Base revision candidates are integrated onto (`--base`)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1024,
                        "description": "Maximum number of candidates to rehearse (`--limit`)."
                    },
                    "overlay_cap_mib": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65536,
                        "description": "Stop with an incomplete result after this many MiB of new objects (`--overlay-cap-mib`)."
                    },
                    "group_size": {
                        "type": "integer",
                        "minimum": 3,
                        "maximum": 8,
                        "description": "Maximum group size for aggregate order simulation (`--group-size`)."
                    },
                    "orders": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 64,
                        "description": "Number of deterministic merge orders per group (`--orders`)."
                    },
                    "max_groups": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10000,
                        "description": "Stop with an incomplete result after simulating this many groups (`--max-groups`)."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Rehearse Repair Package"),
        },
    ]
}

/// Guarded repair mutation tools paired with inspection commands.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![ToolDefinition {
        name: "ord_doctor_fix".to_owned(),
        description: "Preview or apply deterministic lock and workspace metadata repairs (`ord doctor --fix --json`).".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "description": "Preview planned `ord doctor --fix` actions without modifying `.ord/` or `.git/` (`--dry-run`)."
                },
                "yes": {
                    "type": "boolean",
                    "description": "Apply `ord doctor --fix` without interactive confirmation (`--yes`). Required unless `dry_run` is true."
                },
                "strict": {
                    "type": "boolean",
                    "description": "Fail if any check error or orphan item remains (`--strict`)."
                }
            },
            "additionalProperties": false
        }),
        annotations: mutation_annotations("Repair Repository Metadata", true, true),
    }]
}

pub(super) fn build_doctor_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["doctor".to_owned()];
    if opt_bool(map, "strict")? {
        out.push("--strict".to_owned());
    }
    Ok(out)
}

pub(super) fn build_doctor_fix_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let dry_run = opt_bool(map, "dry_run")?;
    let yes = opt_bool(map, "yes")?;
    let strict = opt_bool(map, "strict")?;

    if !dry_run && !yes {
        return Err(ToolArgsError::InvalidParams(
            "`ord_doctor_fix` requires `dry_run: true` (preview) or `yes: true` (apply)".to_owned(),
        ));
    }

    let mut out = vec!["doctor".to_owned(), "--fix".to_owned()];
    if strict {
        out.push("--strict".to_owned());
    }
    if dry_run {
        out.push("--dry-run".to_owned());
    }
    if yes {
        out.push("--yes".to_owned());
    }
    Ok(out)
}

pub(super) fn build_range_diff_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_str(map, "revision")?;
    if let Some(rev) = revision
        && rev.is_empty()
    {
        return Err(ToolArgsError::InvalidParams(
            "`revision` must be a non-empty string".to_owned(),
        ));
    }
    let specs = opt_str_list(map, "specs")?;
    if specs.iter().any(String::is_empty) {
        return Err(ToolArgsError::InvalidParams(
            "`specs` elements must be non-empty strings".to_owned(),
        ));
    }

    if revision.is_some() && !specs.is_empty() {
        return Err(ToolArgsError::InvalidParams(
            "`revision` cannot be combined with `specs`".to_owned(),
        ));
    }
    if revision.is_none() && !matches!(specs.len(), 2 | 3) {
        return Err(ToolArgsError::InvalidParams(
            "specify either `revision` or `specs` with 2 or 3 entries".to_owned(),
        ));
    }

    let mut out = vec!["range-diff".to_owned()];
    if let Some(rev) = revision {
        out.push("-r".to_owned());
        out.push(rev.to_owned());
    }
    if opt_bool(map, "stat")? {
        out.push("--stat".to_owned());
    }
    if opt_bool(map, "no_patch")? {
        out.push("--no-patch".to_owned());
    }
    if let Some(ctx) = opt_u64(map, "context")? {
        out.push("-U".to_owned());
        out.push(ctx.to_string());
    }
    if opt_bool(map, "ignore_all_space")? {
        out.push("--ignore-all-space".to_owned());
    }
    if opt_bool(map, "ignore_space_change")? {
        out.push("--ignore-space-change".to_owned());
    }
    if opt_bool(map, "ignore_blank_lines")? {
        out.push("--ignore-blank-lines".to_owned());
    }
    if !specs.is_empty() {
        out.push("--".to_owned());
        out.extend(specs);
    }
    Ok(out)
}

pub(super) fn build_provenance_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let revset = req_non_empty_str(map, "revset")?;
    let mut out = vec!["provenance".to_owned()];
    if opt_bool(map, "require_trusted")? {
        out.push("--require-trusted".to_owned());
    }
    if opt_bool(map, "fail_on_revoked")? {
        out.push("--fail-on-revoked".to_owned());
    }
    if opt_bool(map, "local_trust_only")? {
        out.push("--local-trust-only".to_owned());
    }
    out.push("--".to_owned());
    out.push(revset.to_owned());
    Ok(out)
}

pub(super) fn build_rehearse_inventory_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["rehearse".to_owned(), "inventory".to_owned()];
    for candidate in opt_str_list(map, "candidates")? {
        if candidate.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`candidates` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--candidate".to_owned());
        out.push(candidate);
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

pub(super) fn build_rehearse_pairs_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["rehearse".to_owned(), "pairs".to_owned()];
    for candidate in opt_str_list(map, "candidates")? {
        if candidate.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`candidates` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--candidate".to_owned());
        out.push(candidate);
    }
    if let Some(base) = opt_str(map, "base")? {
        if base.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`base` must be a non-empty string".to_owned(),
            ));
        }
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
    if let Some(cap) = opt_u64(map, "overlay_cap_mib")? {
        if !(1..=65536).contains(&cap) {
            return Err(ToolArgsError::InvalidParams(
                "`overlay_cap_mib` must be between 1 and 65536".to_owned(),
            ));
        }
        out.push("--overlay-cap-mib".to_owned());
        out.push(cap.to_string());
    }
    if let Some(path) = opt_str(map, "out")? {
        validate_rehearse_out_arg(path)?;
        out.push("--out".to_owned());
        out.push(path.to_owned());
    }
    Ok(out)
}

pub(super) fn build_rehearse_package_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let candidate = req_non_empty_str(map, "candidate")?;
    let mut out = vec![
        "rehearse".to_owned(),
        "package".to_owned(),
        "--candidate".to_owned(),
        candidate.to_owned(),
    ];

    if let Some(path) = opt_str(map, "from_rehearsal")? {
        if path.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`from_rehearsal` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--from-rehearsal".to_owned());
        out.push(path.to_owned());
    }
    for check in opt_str_list(map, "checks")? {
        if check.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`checks` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--check".to_owned());
        out.push(check);
    }
    if let Some(base) = opt_str(map, "base")? {
        if base.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`base` must be a non-empty string".to_owned(),
            ));
        }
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
    if let Some(cap) = opt_u64(map, "overlay_cap_mib")? {
        if !(1..=65536).contains(&cap) {
            return Err(ToolArgsError::InvalidParams(
                "`overlay_cap_mib` must be between 1 and 65536".to_owned(),
            ));
        }
        out.push("--overlay-cap-mib".to_owned());
        out.push(cap.to_string());
    }
    if let Some(group_size) = opt_u64(map, "group_size")? {
        if !(3..=8).contains(&group_size) {
            return Err(ToolArgsError::InvalidParams(
                "`group_size` must be between 3 and 8".to_owned(),
            ));
        }
        out.push("--group-size".to_owned());
        out.push(group_size.to_string());
    }
    if let Some(orders) = opt_u64(map, "orders")? {
        if !(1..=64).contains(&orders) {
            return Err(ToolArgsError::InvalidParams(
                "`orders` must be between 1 and 64".to_owned(),
            ));
        }
        out.push("--orders".to_owned());
        out.push(orders.to_string());
    }
    if let Some(max_groups) = opt_u64(map, "max_groups")? {
        if !(1..=10000).contains(&max_groups) {
            return Err(ToolArgsError::InvalidParams(
                "`max_groups` must be between 1 and 10000".to_owned(),
            ));
        }
        out.push("--max-groups".to_owned());
        out.push(max_groups.to_string());
    }
    Ok(out)
}

pub(super) fn build_rehearse_plan_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["rehearse".to_owned(), "plan".to_owned()];
    for candidate in opt_str_list(map, "candidates")? {
        if candidate.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`candidates` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--candidate".to_owned());
        out.push(candidate);
    }
    if let Some(base) = opt_str(map, "base")? {
        if base.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`base` must be a non-empty string".to_owned(),
            ));
        }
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
    if let Some(cap) = opt_u64(map, "overlay_cap_mib")? {
        if !(1..=65536).contains(&cap) {
            return Err(ToolArgsError::InvalidParams(
                "`overlay_cap_mib` must be between 1 and 65536".to_owned(),
            ));
        }
        out.push("--overlay-cap-mib".to_owned());
        out.push(cap.to_string());
    }
    if let Some(group_size) = opt_u64(map, "group_size")? {
        if !(3..=8).contains(&group_size) {
            return Err(ToolArgsError::InvalidParams(
                "`group_size` must be between 3 and 8".to_owned(),
            ));
        }
        out.push("--group-size".to_owned());
        out.push(group_size.to_string());
    }
    if let Some(orders) = opt_u64(map, "orders")? {
        if !(1..=64).contains(&orders) {
            return Err(ToolArgsError::InvalidParams(
                "`orders` must be between 1 and 64".to_owned(),
            ));
        }
        out.push("--orders".to_owned());
        out.push(orders.to_string());
    }
    if let Some(max_groups) = opt_u64(map, "max_groups")? {
        if !(1..=10000).contains(&max_groups) {
            return Err(ToolArgsError::InvalidParams(
                "`max_groups` must be between 1 and 10000".to_owned(),
            ));
        }
        out.push("--max-groups".to_owned());
        out.push(max_groups.to_string());
    }
    if let Some(path) = opt_str(map, "out")? {
        validate_rehearse_out_arg(path)?;
        out.push("--out".to_owned());
        out.push(path.to_owned());
    }
    Ok(out)
}

/// Removes file-writing `out` schema metadata from read-only rehearsal tools when `--read-only` is active.
pub(super) fn project_read_only_tool(tool: &mut ToolDefinition) {
    match tool.name.as_str() {
        "ord_rehearse_pairs" => {
            tool.description = "Rehearse pairwise merges of local candidates onto a base in an in-memory overlay (`ord rehearse pairs --json`).".to_owned();
        }
        "ord_rehearse_plan" => {
            tool.description =
                "Compute a read-only merge rehearsal wave plan (`ord rehearse plan --json`)."
                    .to_owned();
        }
        _ => return,
    }
    if let Some(props) = tool
        .input_schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        props.remove("out");
    }
}

fn is_ord_component(seg: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        seg.to_string_lossy().eq_ignore_ascii_case(".ord")
    } else {
        seg == ".ord"
    }
}

fn path_contains_ord_component(path: &Path) -> bool {
    path.components()
        .any(|comp| matches!(comp, Component::Normal(seg) if is_ord_component(seg)))
}

fn collect_relative_components(raw: &str) -> Result<Vec<&std::ffi::OsStr>, String> {
    if raw.is_empty() {
        return Err("`out` must be a non-empty string".to_owned());
    }
    if raw.contains('\0') {
        return Err("`out` must not contain NUL bytes".to_owned());
    }
    let path = Path::new(raw);
    if path.is_absolute() || raw.starts_with('/') || raw.starts_with('\\') {
        return Err(
            "`out` must be a repository-relative path (absolute paths are not allowed)".to_owned(),
        );
    }
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(
                    "`out` must be a repository-relative path (absolute paths are not allowed)"
                        .to_owned(),
                );
            }
            Component::ParentDir => {
                return Err(
                    "`out` must stay within the active repository root (`..` traversal is not allowed)"
                        .to_owned(),
                );
            }
            Component::CurDir => {}
            Component::Normal(seg) => normals.push(seg),
        }
    }
    if normals.is_empty() {
        return Err("`out` must name a file path inside the active repository root".to_owned());
    }
    Ok(normals)
}

pub(super) fn validate_rehearse_out_arg(raw: &str) -> Result<(), ToolArgsError> {
    collect_relative_components(raw)
        .map(|_| ())
        .map_err(ToolArgsError::InvalidParams)
}

/// Validates that a rehearsal `out` path stays inside `repo_dir` (rejecting absolute paths,
/// `..` traversal, escaping or dangling symlinks, existing directories, and `.ord/` targets).
pub(super) fn validate_rehearse_out_in_repo(
    repo_dir: &Path,
    raw: &str,
    command: &str,
) -> Result<(), ClientError> {
    let invalid = |message: String| {
        ClientError::Envelope {
        command: command.to_owned(),
        error: EnvelopeError {
            kind: "invalid_path".to_owned(),
            message,
            hint: Some(
                "pass a repository-relative `out` path inside the active repository root and outside `.ord/`"
                    .to_owned(),
            ),
        },
    }
    };

    let normals = collect_relative_components(raw).map_err(&invalid)?;
    if normals.iter().any(|seg| is_ord_component(seg)) {
        return Err(invalid(format!(
            "refusing to write rehearsal output inside `.ord/` metadata directory: `{raw}`"
        )));
    }

    let canon_repo = fs::canonicalize(repo_dir).map_err(|err| {
        invalid(format!(
            "failed to resolve active repository root `{}`: {err}",
            repo_dir.display()
        ))
    })?;
    let canon_ord_dir = canon_repo.join(".ord");

    let mut current = canon_repo.clone();
    for (idx, seg) in normals.iter().enumerate() {
        let is_last = idx + 1 == normals.len();
        current.push(seg);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let target = fs::canonicalize(&current).map_err(|err| {
                        invalid(format!(
                            "`out` path `{raw}` traverses an unresolvable symlink: {err}"
                        ))
                    })?;
                    if !target.starts_with(&canon_repo) {
                        return Err(invalid(format!(
                            "`out` path `{raw}` resolves outside the active repository root via symlink"
                        )));
                    }
                    if target.starts_with(&canon_ord_dir)
                        || target
                            .strip_prefix(&canon_repo)
                            .is_ok_and(path_contains_ord_component)
                    {
                        return Err(invalid(format!(
                            "refusing to write rehearsal output inside `.ord/` metadata directory: `{raw}`"
                        )));
                    }
                    if is_last && fs::metadata(&target).is_ok_and(|m| m.is_dir()) {
                        return Err(invalid(format!("`out` path `{raw}` is a directory")));
                    }
                    current = target;
                } else if is_last && meta.is_dir() {
                    return Err(invalid(format!("`out` path `{raw}` is a directory")));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(invalid(format!(
                    "failed to inspect `out` path `{raw}`: {err}"
                )));
            }
        }
    }

    Ok(())
}

pub(super) fn build_verify_args(map: &Map<String, Value>) -> Result<Vec<String>, ToolArgsError> {
    let mut out = vec!["verify".to_owned()];
    if opt_bool(map, "trusted_only")? {
        out.push("--trusted-only".to_owned());
    }
    if opt_bool(map, "local_trust_only")? {
        out.push("--local-trust-only".to_owned());
    }
    Ok(out)
}

pub(super) fn build_proof_show_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let path = req_non_empty_str(map, "path")?;
    Ok(vec![
        "proof".into(),
        "show".into(),
        "--".into(),
        path.into(),
    ])
}
