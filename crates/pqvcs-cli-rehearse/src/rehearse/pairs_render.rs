//! Text and JSON output of the pairwise rehearsal. Both are pure functions of
//! the result, so equal input gives byte-identical output.

use std::fmt::Write as _;

use super::pairs_types::{
    CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use crate::json::{self, Json};

/// The payload `schema` field of the JSON output.
pub(crate) const SCHEMA: &str = "pqvcs/rehearsal/v1";
/// The stage this command produces.
pub(crate) const STAGE: &str = "pairs";

fn short(id: &str) -> &str {
    let start = id.find(':').map_or(0, |colon| colon.saturating_add(1));
    id.get(..start.saturating_add(12)).unwrap_or(id)
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn label(row: &CandidateRow) -> String {
    format!("{}:{}", row.source.label(), row.name)
}

/// The human report: counts first, then conflicts, overlaps and the rest.
pub(crate) fn text(result: &Rehearsal) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "base {} (tree {})",
        short(&result.base.head),
        short(&result.base.tree)
    );
    let rehearsed = result
        .candidates
        .iter()
        .filter(|row| row.state == CandidateState::Rehearsed)
        .count();
    let _ = writeln!(
        out,
        "{} candidate(s): {} rehearsed, {} conflict with the base, {} unavailable",
        result.candidates.len(),
        rehearsed,
        result
            .candidates
            .iter()
            .filter(|row| row.state == CandidateState::ConflictsWithBase)
            .count(),
        result
            .candidates
            .iter()
            .filter(|row| row.state == CandidateState::Unavailable)
            .count(),
    );
    let _ = writeln!(
        out,
        "{} pair(s): {} conflict, {} clean overlap (same file, no conflict), {} clean disjoint, {} error",
        result.pairs.len(),
        result.count(PairClass::Conflict),
        result.count(PairClass::CleanOverlap),
        result.count(PairClass::CleanDisjoint),
        result.count(PairClass::Error),
    );
    if let Completion::Incomplete(reason) = &result.completion {
        let _ = writeln!(out, "INCOMPLETE: {reason}");
    }
    for row in &result.candidates {
        if row.state != CandidateState::Rehearsed {
            let _ = writeln!(out, "{} {}", row.state.label(), label(row));
            if let Some(reason) = &row.reason {
                let _ = writeln!(out, "    why: {reason}");
            }
            for conflict in &row.conflicts {
                let _ = writeln!(out, "    {} ({})", conflict.path, conflict.kind);
            }
        }
    }
    for pair in &result.pairs {
        if pair.class == PairClass::CleanDisjoint {
            continue;
        }
        let name = |index: usize| result.candidates.get(index).map_or_else(String::new, label);
        let _ = writeln!(
            out,
            "{} {} + {}",
            pair.class.label(),
            name(pair.a),
            name(pair.b)
        );
        for conflict in &pair.conflicts {
            let _ = writeln!(out, "    conflict {} ({})", conflict.path, conflict.kind);
        }
        if pair.class == PairClass::CleanOverlap {
            for path in &pair.shared_paths {
                let _ = writeln!(out, "    shared {path}");
            }
        }
        if let Some(error) = &pair.error {
            let _ = writeln!(out, "    error: {error}");
        }
    }
    out
}

fn conflict_json(conflict: &ConflictInfo) -> Json {
    Json::Object(vec![
        ("path", Json::text(conflict.path.clone())),
        ("kind", Json::text(conflict.kind)),
    ])
}

fn candidate_json(index: usize, row: &CandidateRow) -> Json {
    Json::Object(vec![
        ("index", Json::Number(to_u64(index))),
        ("source", Json::text(row.source.label())),
        ("name", Json::text(row.name.clone())),
        ("head", Json::opt_text(row.head.clone())),
        ("availability", Json::text(row.availability.label())),
        ("state", Json::text(row.state.label())),
        ("reason", Json::opt_text(row.reason.clone())),
        (
            "conflicts",
            Json::Array(row.conflicts.iter().map(conflict_json).collect()),
        ),
    ])
}

fn pair_json(pair: &PairRow) -> Json {
    Json::Object(vec![
        ("a", Json::Number(to_u64(pair.a))),
        ("b", Json::Number(to_u64(pair.b))),
        ("class", Json::text(pair.class.label())),
        (
            "shared_paths",
            Json::Array(pair.shared_paths.iter().cloned().map(Json::text).collect()),
        ),
        (
            "conflicts",
            Json::Array(pair.conflicts.iter().map(conflict_json).collect()),
        ),
        ("error", Json::opt_text(pair.error.clone())),
    ])
}

/// The `ordinality.cli.v1` envelope around `pqvcs/rehearsal/v1`.
pub(crate) fn json(result: &Rehearsal) -> String {
    let (complete, reason) = match &result.completion {
        Completion::Complete => (true, None),
        Completion::Incomplete(reason) => (false, Some(reason.clone())),
    };
    let totals = Json::Object(vec![
        ("candidates", Json::Number(to_u64(result.candidates.len()))),
        ("pairs", Json::Number(to_u64(result.pairs.len()))),
        (
            "clean_disjoint",
            Json::Number(to_u64(result.count(PairClass::CleanDisjoint))),
        ),
        (
            "clean_overlap",
            Json::Number(to_u64(result.count(PairClass::CleanOverlap))),
        ),
        (
            "conflict",
            Json::Number(to_u64(result.count(PairClass::Conflict))),
        ),
        (
            "error",
            Json::Number(to_u64(result.count(PairClass::Error))),
        ),
    ]);
    json::success(
        "rehearse pairs",
        Json::Object(vec![
            ("schema", Json::text(SCHEMA)),
            ("stage", Json::text(STAGE)),
            (
                "base",
                Json::Object(vec![
                    ("head", Json::text(result.base.head.clone())),
                    ("tree", Json::text(result.base.tree.clone())),
                ]),
            ),
            ("complete", Json::Bool(complete)),
            ("incomplete_reason", Json::opt_text(reason)),
            ("overlay_cap_bytes", Json::Number(result.cap_bytes)),
            (
                "candidates",
                Json::Array(
                    result
                        .candidates
                        .iter()
                        .enumerate()
                        .map(|(index, row)| candidate_json(index, row))
                        .collect(),
                ),
            ),
            (
                "pairs",
                Json::Array(result.pairs.iter().map(pair_json).collect()),
            ),
            ("totals", totals),
        ]),
    )
}
