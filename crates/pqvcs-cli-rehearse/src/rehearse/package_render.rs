//! Pure text and JSON output for `ord rehearse package`
//! (`pqvcs/repair-package/v1`, `docs/m9/design.md` section 2.5, R8).

use std::fmt::Write as _;

use super::pairs_types::ConflictInfo;
use super::plan_types::{ConflictingCandidate, HeadDigest, RepairPackage};
use crate::json::Json;

/// The payload `schema` field of the JSON output.
pub(crate) const SCHEMA: &str = "pqvcs/repair-package/v1";

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Human-readable repair brief for one conflicted candidate.
pub(crate) fn text(pkg: &RepairPackage) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "repair package (advisory only): {}:{}",
        pkg.candidate_source.label(),
        pkg.candidate_name
    );
    let _ = writeln!(
        out,
        "base: {} (tree {}, hash {})",
        pkg.base_head, pkg.base_tree, pkg.base_hash_algorithm
    );
    let _ = writeln!(
        out,
        "candidate head: {} ({})",
        pkg.candidate_head,
        pkg.candidate_state.label()
    );
    match (pkg.wave, &pkg.wave_explanation) {
        (Some(wave), Some(expl)) => {
            let _ = writeln!(out, "wave: {wave} ({expl})");
        }
        (Some(wave), None) => {
            let _ = writeln!(out, "wave: {wave}");
        }
        (None, _) => {
            let _ = writeln!(out, "wave: none (outside waves)");
        }
    }
    if !pkg.suggested_order.is_empty() {
        let _ = writeln!(out, "suggested order: {}", pkg.suggested_order.join(" -> "));
    }
    if !pkg.conflicting_candidates.is_empty() {
        let _ = writeln!(
            out,
            "conflicting candidates ({}):",
            pkg.conflicting_candidates.len()
        );
        for other in &pkg.conflicting_candidates {
            let wave_label = other
                .wave
                .map_or_else(|| "no wave".to_owned(), |w| format!("wave {w}"));
            let _ = writeln!(
                out,
                "    {}:{} ({}, {wave_label}): {}",
                other.source.label(),
                other.name,
                other.head,
                other.reason
            );
            for path in &other.paths {
                let _ = writeln!(out, "        path {path}");
            }
        }
    }
    if !pkg.conflicts.is_empty() {
        let _ = writeln!(out, "conflicted paths ({}):", pkg.conflicts.len());
        for conflict in &pkg.conflicts {
            let _ = writeln!(out, "    {} ({})", conflict.path, conflict.kind);
        }
    }
    if pkg.checks.is_empty() {
        let _ = writeln!(out, "checks: none specified");
    } else {
        let _ = writeln!(out, "checks ({}):", pkg.checks.len());
        for check in &pkg.checks {
            let _ = writeln!(out, "    {check}");
        }
    }
    let _ = writeln!(out, "digests ({}):", pkg.digests.hash_algorithm);
    let _ = writeln!(out, "    base_head: {}", pkg.digests.base_head);
    let _ = writeln!(out, "    base_tree: {}", pkg.digests.base_tree);
    let _ = writeln!(out, "    candidate_head: {}", pkg.digests.candidate_head);
    for hd in &pkg.digests.conflicting_heads {
        let _ = writeln!(out, "    conflict {}: {}", hd.name, hd.digest);
    }
    if let Some(ref reh) = pkg.digests.rehearsal_sha384 {
        let _ = writeln!(out, "    rehearsal_sha384: {reh}");
    }
    out
}

fn conflict_json(conflict: &ConflictInfo) -> Json {
    Json::Object(vec![
        ("path", Json::text(conflict.path.clone())),
        ("kind", Json::text(conflict.kind)),
    ])
}

fn conflicting_candidate_json(other: &ConflictingCandidate) -> Json {
    Json::Object(vec![
        ("source", Json::text(other.source.label())),
        ("name", Json::text(other.name.clone())),
        ("head", Json::text(other.head.clone())),
        (
            "wave",
            other.wave.map_or(Json::Null, |w| Json::Number(to_u64(w))),
        ),
        (
            "paths",
            Json::Array(other.paths.iter().cloned().map(Json::text).collect()),
        ),
        ("reason", Json::text(other.reason.clone())),
    ])
}

fn head_digest_json(hd: &HeadDigest) -> Json {
    Json::Object(vec![
        ("name", Json::text(hd.name.clone())),
        ("head", Json::text(hd.head.clone())),
        ("digest", Json::text(hd.digest.clone())),
    ])
}

/// The `ordinality.cli.v1` envelope around `pqvcs/repair-package/v1`.
pub(crate) fn json(ctx: &crate::commands::RunContext, pkg: &RepairPackage) -> String {
    ctx.json_success(
        "rehearse package",
        Json::Object(vec![
            ("schema", Json::text(SCHEMA)),
            ("advisory", Json::Bool(true)),
            (
                "base",
                Json::Object(vec![
                    ("head", Json::text(pkg.base_head.clone())),
                    ("tree", Json::text(pkg.base_tree.clone())),
                    (
                        "hash_algorithm",
                        Json::text(pkg.base_hash_algorithm.clone()),
                    ),
                ]),
            ),
            (
                "candidate",
                Json::Object(vec![
                    ("source", Json::text(pkg.candidate_source.label())),
                    ("name", Json::text(pkg.candidate_name.clone())),
                    ("head", Json::text(pkg.candidate_head.clone())),
                    ("state", Json::text(pkg.candidate_state.label())),
                ]),
            ),
            (
                "conflicting_candidates",
                Json::Array(
                    pkg.conflicting_candidates
                        .iter()
                        .map(conflicting_candidate_json)
                        .collect(),
                ),
            ),
            (
                "conflicts",
                Json::Array(pkg.conflicts.iter().map(conflict_json).collect()),
            ),
            (
                "wave",
                pkg.wave.map_or(Json::Null, |w| Json::Number(to_u64(w))),
            ),
            (
                "wave_explanation",
                Json::opt_text(pkg.wave_explanation.clone()),
            ),
            (
                "suggested_order",
                Json::Array(
                    pkg.suggested_order
                        .iter()
                        .cloned()
                        .map(Json::text)
                        .collect(),
                ),
            ),
            (
                "checks",
                Json::Array(pkg.checks.iter().cloned().map(Json::text).collect()),
            ),
            (
                "digests",
                Json::Object(vec![
                    (
                        "hash_algorithm",
                        Json::text(pkg.digests.hash_algorithm.clone()),
                    ),
                    ("base_head", Json::text(pkg.digests.base_head.clone())),
                    ("base_tree", Json::text(pkg.digests.base_tree.clone())),
                    (
                        "candidate_head",
                        Json::text(pkg.digests.candidate_head.clone()),
                    ),
                    (
                        "conflicting_heads",
                        Json::Array(
                            pkg.digests
                                .conflicting_heads
                                .iter()
                                .map(head_digest_json)
                                .collect(),
                        ),
                    ),
                    (
                        "rehearsal_sha384",
                        Json::opt_text(pkg.digests.rehearsal_sha384.clone()),
                    ),
                ]),
            ),
        ]),
    )
}
