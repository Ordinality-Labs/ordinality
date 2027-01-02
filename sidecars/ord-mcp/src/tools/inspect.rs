//! Read-only inspection and repair-packaging MCP tools (`ord range-diff`,
//! `ord provenance`, `ord rehearse package`).

use serde_json::{json, Map, Value};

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
                        "description": "Atomically save the `ordinality.cli.v1` JSON envelope to this file path (outside `.ord/`) while still returning it (`--out`)."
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
                    "out": { "type": "string", "minLength": 1, "description": "Atomically save the `ordinality.cli.v1` JSON envelope to this file path (outside `.ord/`) while still returning it (`--out`)." }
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
        ToolDefinition {
            name: "ord_proof_verify".to_owned(),
            description: "Verify a portable `.ocp` proof bundle offline with auto-repo discovery or explicit trust anchors (`ord proof verify --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "minLength": 1, "description": "Path to the canonical `.ocp` proof bundle to verify." },
                    "repo": { "type": "string", "minLength": 1, "description": "Optional read-only repository path whose `.ord/signers` supplies trust anchors (`--repo`)." },
                    "no_auto_repo": { "type": "boolean", "description": "Disable automatic enclosing `.ord` repository discovery (`--no-auto-repo`)." },
                    "trust_anchors": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Explicit trusted signer public key file(s) or directory paths (`--trust-anchors`)."
                    },
                    "object_roots": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Explicit read-only content-addressed object root path(s) (`--object-root`)."
                    },
                    "witness_trust_anchors": { "type": "string", "minLength": 1, "description": "Pinned witness trust anchors file (`--witness-trust-anchors`)." },
                    "evaluation_time": { "type": "integer", "minimum": 0, "description": "Logical evaluation timestamp in milliseconds for warrant predicates (`--evaluation-time`)." }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Verify Proof Bundle"),
        },
    ]
}

/// Guarded local mutation tools paired with inspection commands.
pub(super) fn mutation_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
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
        },
        ToolDefinition {
            name: "ord_proof_create".to_owned(),
            description: "Create or export an `.ocp` proof-carrying change bundle from the working copy, a saved revision, or an agent run (`ord proof create --json`).".to_owned(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "revision": { "type": "string", "minLength": 1, "description": "Export a proof bundle for an already-saved revision (`--revision`; conflicts with `run`, `message`, `warrant`)." },
                    "run": { "type": "string", "minLength": 1, "description": "Export a proof bundle for the saved change from an agent run ID or prefix (`--run`; conflicts with `revision`, `message`, `warrant`)." },
                    "message": { "type": "string", "minLength": 1, "description": "Description of the saved change when saving from the working copy (`--message`; conflicts with `revision`, `run`)." },
                    "warrant": { "type": "string", "minLength": 1, "description": "Path to an existing signed agent change warrant (`--warrant`; conflicts with `revision`, `run`)." },
                    "output": { "type": "string", "minLength": 1, "description": "Write the proof bundle to this path instead of the default digest path (`--output`)." }
                },
                "additionalProperties": false
            }),
            annotations: mutation_annotations("Create Proof Bundle", false, false),
        },
    ]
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
        if path.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`out` must be a non-empty string".to_owned(),
            ));
        }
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
        if path.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`out` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--out".to_owned());
        out.push(path.to_owned());
    }
    Ok(out)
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

pub(super) fn build_proof_verify_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let path = req_non_empty_str(map, "path")?;
    let mut out = vec!["proof".to_owned(), "verify".to_owned()];

    if let Some(repo) = opt_str(map, "repo")? {
        if repo.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`repo` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--repo".to_owned());
        out.push(repo.to_owned());
    }
    if opt_bool(map, "no_auto_repo")? {
        out.push("--no-auto-repo".to_owned());
    }
    for anchor in opt_str_list(map, "trust_anchors")? {
        if anchor.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`trust_anchors` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--trust-anchors".to_owned());
        out.push(anchor);
    }
    for root in opt_str_list(map, "object_roots")? {
        if root.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`object_roots` elements must be non-empty strings".to_owned(),
            ));
        }
        out.push("--object-root".to_owned());
        out.push(root);
    }
    if let Some(witness) = opt_str(map, "witness_trust_anchors")? {
        if witness.is_empty() {
            return Err(ToolArgsError::InvalidParams(
                "`witness_trust_anchors` must be a non-empty string".to_owned(),
            ));
        }
        out.push("--witness-trust-anchors".to_owned());
        out.push(witness.to_owned());
    }
    if let Some(eval_time) = opt_u64(map, "evaluation_time")? {
        out.push("--evaluation-time".to_owned());
        out.push(eval_time.to_string());
    }
    out.push("--".to_owned());
    out.push(path.to_owned());
    Ok(out)
}

pub(super) fn build_proof_create_args(
    map: &Map<String, Value>,
) -> Result<Vec<String>, ToolArgsError> {
    let revision = opt_str(map, "revision")?;
    let run = opt_str(map, "run")?;
    let message = opt_str(map, "message")?;
    let warrant = opt_str(map, "warrant")?;
    let output = opt_str(map, "output")?;

    for (key, val) in [
        ("revision", revision),
        ("run", run),
        ("message", message),
        ("warrant", warrant),
        ("output", output),
    ] {
        if let Some(v) = val
            && v.is_empty()
        {
            return Err(ToolArgsError::InvalidParams(format!(
                "`{key}` must be a non-empty string"
            )));
        }
    }

    if revision.is_some() && (run.is_some() || message.is_some() || warrant.is_some()) {
        return Err(ToolArgsError::InvalidParams(
            "`revision` cannot be combined with `run`, `message`, or `warrant`".to_owned(),
        ));
    }
    if run.is_some() && (message.is_some() || warrant.is_some()) {
        return Err(ToolArgsError::InvalidParams(
            "`run` cannot be combined with `revision`, `message`, or `warrant`".to_owned(),
        ));
    }

    let mut out = vec!["proof".to_owned(), "create".to_owned()];
    if let Some(rev) = revision {
        out.push("--revision".to_owned());
        out.push(rev.to_owned());
    }
    if let Some(r) = run {
        out.push("--run".to_owned());
        out.push(r.to_owned());
    }
    if let Some(msg) = message {
        out.push("--message".to_owned());
        out.push(msg.to_owned());
    }
    if let Some(w) = warrant {
        out.push("--warrant".to_owned());
        out.push(w.to_owned());
    }
    if let Some(o) = output {
        out.push("--output".to_owned());
        out.push(o.to_owned());
    }
    Ok(out)
}
