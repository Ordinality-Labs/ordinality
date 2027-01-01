//! Offline `CODEOWNERS` evaluation and rendering for `ord pr check`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_cli_core::codeowners::Codeowners;
use pqvcs_cli_rehearse::commands::pr::changed_paths_for_branch_pair;

use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::json::{JsonObject, JsonSink};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::term::Style;

/// Offline ownership summary for a single branch in `ord pr check`.
#[derive(Debug, Clone)]
pub(super) struct BranchOwnershipReport {
    /// Discovered repository-relative `CODEOWNERS` path, if present.
    pub codeowners_path: Option<String>,
    /// Sorted deduplicated owner handles required by changed paths.
    pub required_owners: Vec<String>,
    /// Sorted changed paths with no declared `CODEOWNERS`.
    pub unowned_paths: Vec<String>,
    /// Whether `--require-owners` was enabled for this check.
    pub require_owners: bool,
}

/// Evaluates `CODEOWNERS` coverage for `(base_ref, head_ref)` under `LockMode::Read`.
pub(super) fn evaluate_branch_ownership(
    repo: &Repo,
    idx: &OpIndex,
    git: Option<&Git>,
    base_ref: &str,
    head_ref: &str,
    codeowners: Option<&Codeowners>,
    require_owners: bool,
) -> Result<BranchOwnershipReport, CliError> {
    let changed = changed_paths_for_branch_pair(repo, idx, git, base_ref, head_ref)?;
    let mut required_owners: BTreeSet<String> = BTreeSet::new();
    let mut unowned_paths: Vec<String> = Vec::new();

    for path in changed {
        if let Some(rule) = codeowners.and_then(|co| co.owners_for(&path)) {
            for owner in &rule.owners {
                required_owners.insert(owner.clone());
            }
        } else {
            unowned_paths.push(path);
        }
    }

    Ok(BranchOwnershipReport {
        codeowners_path: codeowners.map(|co| co.source_path().to_owned()),
        required_owners: required_owners.into_iter().collect(),
        unowned_paths,
        require_owners,
    })
}

/// Returns a blocking reason string if `--require-owners` is enabled and any
/// changed path lacks a declared owner.
pub(super) fn blocking_reason(report: &BranchOwnershipReport) -> Option<String> {
    if !report.require_owners || report.unowned_paths.is_empty() {
        return None;
    }
    if report.codeowners_path.is_none() {
        Some(format!(
            "required CODEOWNERS file is missing ({} unowned changed path(s))",
            report.unowned_paths.len()
        ))
    } else {
        Some(format!(
            "{} changed path(s) have no declared CODEOWNERS",
            report.unowned_paths.len()
        ))
    }
}

/// Renders the per-branch `Owners:` section for human-readable `ord pr check` output.
pub(super) fn render_branch_ownership_text(
    out: &mut String,
    ownership: &BranchOwnershipReport,
    style: Style,
) {
    match &ownership.codeowners_path {
        Some(co_path) => {
            let escaped_co = escape(co_path.as_bytes());
            if ownership.required_owners.is_empty() {
                let _ = writeln!(
                    out,
                    "  {} {} ({})",
                    style.header("Owners:"),
                    style.dim("none"),
                    escaped_co
                );
            } else {
                let owners = ownership
                    .required_owners
                    .iter()
                    .map(|o| escape(o.as_bytes()))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    out,
                    "  {} {} ({})",
                    style.header("Owners:"),
                    owners,
                    escaped_co
                );
            }
        }
        None => {
            let label = if ownership.require_owners && !ownership.unowned_paths.is_empty() {
                style.conflict("missing CODEOWNERS (required)")
            } else {
                style.dim("none (no CODEOWNERS file)")
            };
            let _ = writeln!(out, "  {} {}", style.header("Owners:"), label);
        }
    }

    if !ownership.unowned_paths.is_empty() {
        let heading = if ownership.require_owners {
            style.conflict("unowned paths (required):")
        } else {
            style.warning("unowned paths:")
        };
        let joined = ownership
            .unowned_paths
            .iter()
            .map(|p| style.path(&escape(p.as_bytes())))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "    {heading} {joined}");
    }
}

/// Writes the per-branch `"ownership"` JSON object for `ord pr check --json`.
pub(super) fn write_branch_ownership_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    ownership: &BranchOwnershipReport,
) {
    obj.field_bool("required", ownership.require_owners);
    obj.field_opt_str("codeowners_path", ownership.codeowners_path.as_deref());
    obj.field_array("required_owners", |arr| {
        for owner in &ownership.required_owners {
            arr.str(owner);
        }
    });
    obj.field_array("unowned_paths", |arr| {
        for path in &ownership.unowned_paths {
            arr.str(path);
        }
    });
}
