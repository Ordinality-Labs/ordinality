//! Text and JSON output of the pairwise rehearsal. Both are pure functions of
//! the result, so equal input gives byte-identical output.

use std::fmt::Write as _;

use super::pairs_types::{
    CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use crate::json::{JsonObject, JsonSink};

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

fn write_conflict_json<S: JsonSink>(w: &mut JsonObject<'_, S>, conflict: &ConflictInfo) {
    w.field_str("path", &conflict.path);
    w.field_str("kind", conflict.kind);
}

fn write_candidate_json<S: JsonSink>(w: &mut JsonObject<'_, S>, index: usize, row: &CandidateRow) {
    w.field_u64("index", to_u64(index));
    w.field_str("source", row.source.label());
    w.field_str("name", &row.name);
    w.field_opt_str("head", row.head.as_deref());
    w.field_str("availability", row.availability.label());
    w.field_str("state", row.state.label());
    w.field_opt_str("reason", row.reason.as_deref());
    w.field_array("conflicts", |arr| {
        for conflict in &row.conflicts {
            arr.object(|obj| write_conflict_json(obj, conflict));
        }
    });
}

fn write_pair_json<S: JsonSink>(w: &mut JsonObject<'_, S>, pair: &PairRow) {
    w.field_u64("a", to_u64(pair.a));
    w.field_u64("b", to_u64(pair.b));
    w.field_str("class", pair.class.label());
    w.field_array("shared_paths", |arr| {
        for path in &pair.shared_paths {
            arr.str(path);
        }
    });
    w.field_array("conflicts", |arr| {
        for conflict in &pair.conflicts {
            arr.object(|obj| write_conflict_json(obj, conflict));
        }
    });
    w.field_opt_str("error", pair.error.as_deref());
}

/// Writes the versioned `rehearse pairs` payload fields directly into a
/// streaming [`JsonObject`].
pub(crate) fn write_json<S: JsonSink>(w: &mut JsonObject<'_, S>, result: &Rehearsal) {
    let (complete, reason) = match &result.completion {
        Completion::Complete => (true, None),
        Completion::Incomplete(reason) => (false, Some(reason.as_str())),
    };
    w.field_str("schema", SCHEMA);
    w.field_str("stage", STAGE);
    w.field_object("base", |obj| {
        obj.field_str("head", &result.base.head);
        obj.field_str("tree", &result.base.tree);
    });
    w.field_bool("complete", complete);
    w.field_opt_str("incomplete_reason", reason);
    w.field_u64("overlay_cap_bytes", result.cap_bytes);
    w.field_array("candidates", |arr| {
        for (index, row) in result.candidates.iter().enumerate() {
            arr.object(|obj| write_candidate_json(obj, index, row));
        }
    });
    w.field_array("pairs", |arr| {
        for pair in &result.pairs {
            arr.object(|obj| write_pair_json(obj, pair));
        }
    });
    w.field_object("totals", |obj| {
        obj.field_u64("candidates", to_u64(result.candidates.len()));
        obj.field_u64("pairs", to_u64(result.pairs.len()));
        obj.field_u64(
            "clean_disjoint",
            to_u64(result.count(PairClass::CleanDisjoint)),
        );
        obj.field_u64(
            "clean_overlap",
            to_u64(result.count(PairClass::CleanOverlap)),
        );
        obj.field_u64("conflict", to_u64(result.count(PairClass::Conflict)));
        obj.field_u64("error", to_u64(result.count(PairClass::Error)));
    });
}
