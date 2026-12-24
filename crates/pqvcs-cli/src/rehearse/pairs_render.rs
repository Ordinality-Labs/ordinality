//! Text and JSON output of the pairwise rehearsal. Both are pure functions of
//! the result, so equal input gives byte-identical output.

use std::fmt::Write as _;

use super::pairs_types::{
    CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use crate::json::{self, Json};
use crate::term::Style;

/// The payload `schema` field of the JSON output.
pub(crate) const SCHEMA: &str = "pqvcs/rehearsal/v1";
/// The stage this command produces.
pub(crate) const STAGE: &str = "pairs";

pub(super) fn short(id: &str) -> &str {
    let start = id.find(':').map_or(0, |colon| colon.saturating_add(1));
    id.get(..start.saturating_add(12)).unwrap_or(id)
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

pub(super) fn label(row: &CandidateRow) -> String {
    format!("{}:{}", row.source.label(), row.name)
}

pub(super) fn write_base_header(out: &mut String, result: &Rehearsal, style: Style) {
    let tree_meta = format!("(tree {})", short(&result.base.tree));
    let _ = writeln!(
        out,
        "{} {} {}",
        style.header("base"),
        short(&result.base.head),
        style.dim(&tree_meta),
    );
}

pub(super) fn write_summary_and_details(out: &mut String, result: &Rehearsal, style: Style) {
    let rehearsed = result
        .candidates
        .iter()
        .filter(|row| row.state == CandidateState::Rehearsed)
        .count();
    let conflicts_with_base = result
        .candidates
        .iter()
        .filter(|row| row.state == CandidateState::ConflictsWithBase)
        .count();
    let unavailable = result
        .candidates
        .iter()
        .filter(|row| row.state == CandidateState::Unavailable)
        .count();

    let candidates_hdr = format!("{} candidate(s):", result.candidates.len());
    let rehearsed_str = format!("{rehearsed} rehearsed");
    let base_conflict_str = format!("{conflicts_with_base} conflict with the base");
    let unavailable_str = format!("{unavailable} unavailable");
    let _ = writeln!(
        out,
        "{} {}, {}, {}",
        style.header(&candidates_hdr),
        style.ok(&rehearsed_str),
        if conflicts_with_base > 0 {
            style.conflict(&base_conflict_str)
        } else {
            style.dim(&base_conflict_str)
        },
        style.dim(&unavailable_str),
    );

    let conflict_count = result.count(PairClass::Conflict);
    let overlap_count = result.count(PairClass::CleanOverlap);
    let disjoint_count = result.count(PairClass::CleanDisjoint);
    let error_count = result.count(PairClass::Error);

    let pairs_hdr = format!("{} pair(s):", result.pairs.len());
    let conflict_str = format!("{conflict_count} conflict");
    let overlap_str = format!("{overlap_count} clean overlap (same file, no conflict)");
    let disjoint_str = format!("{disjoint_count} clean disjoint");
    let error_str = format!("{error_count} error");
    let _ = writeln!(
        out,
        "{} {}, {}, {}, {}",
        style.header(&pairs_hdr),
        if conflict_count > 0 {
            style.conflict(&conflict_str)
        } else {
            style.dim(&conflict_str)
        },
        if overlap_count > 0 {
            style.warning(&overlap_str)
        } else {
            style.dim(&overlap_str)
        },
        style.ok(&disjoint_str),
        if error_count > 0 {
            style.conflict(&error_str)
        } else {
            style.dim(&error_str)
        },
    );

    if let Completion::Incomplete(reason) = &result.completion {
        let _ = writeln!(out, "{}", style.warning(&format!("INCOMPLETE: {reason}")));
    }
    for row in &result.candidates {
        if row.state != CandidateState::Rehearsed {
            let state_label = match row.state {
                CandidateState::Rehearsed => style.ok(row.state.label()),
                CandidateState::ConflictsWithBase => style.conflict(row.state.label()),
                CandidateState::Unavailable => style.dim(row.state.label()),
            };
            let _ = writeln!(out, "{state_label} {}", label(row));
            if let Some(reason) = &row.reason {
                let _ = writeln!(out, "    {} {reason}", style.dim("why:"));
            }
            for conflict in &row.conflicts {
                let kind_meta = format!("({})", conflict.kind);
                let _ = writeln!(out, "    {} {}", conflict.path, style.dim(&kind_meta));
            }
        }
    }
    for pair in &result.pairs {
        if pair.class == PairClass::CleanDisjoint {
            continue;
        }
        let name = |index: usize| result.candidates.get(index).map_or_else(String::new, label);
        let class_label = match pair.class {
            PairClass::CleanDisjoint => style.ok(pair.class.label()),
            PairClass::CleanOverlap => style.warning(pair.class.label()),
            PairClass::Conflict | PairClass::Error => style.conflict(pair.class.label()),
        };
        let _ = writeln!(out, "{class_label} {} + {}", name(pair.a), name(pair.b));
        for conflict in &pair.conflicts {
            let kind_meta = format!("({})", conflict.kind);
            let _ = writeln!(
                out,
                "    {} {} {}",
                style.conflict("conflict"),
                conflict.path,
                style.dim(&kind_meta),
            );
        }
        if pair.class == PairClass::CleanOverlap {
            for path in &pair.shared_paths {
                let _ = writeln!(out, "    {} {path}", style.warning("shared"));
            }
        }
        if let Some(error) = &pair.error {
            let _ = writeln!(out, "    {} {error}", style.conflict("error:"));
        }
    }
}

/// The human report: counts first, then conflicts, overlaps and the rest.
pub(crate) fn text(result: &Rehearsal, style: Style) -> String {
    let mut out = String::new();
    write_base_header(&mut out, result, style);
    write_summary_and_details(&mut out, result, style);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rehearse::pairs_types::BasePin;
    use crate::rehearse::types::{Source, State};

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn pairs_text_plain_matches_legacy_and_colored_strips_cleanly() {
        let rehearsal = Rehearsal {
            base: BasePin {
                head: "sha384:0123456789abcdef0000".to_owned(),
                tree: "sha384:fedcba98765432100000".to_owned(),
            },
            completion: Completion::Incomplete("cap hit".to_owned()),
            cap_bytes: 1 << 20,
            candidates: vec![
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/f1".to_owned(),
                    head: Some("1111".to_owned()),
                    availability: State::Available,
                    state: CandidateState::Rehearsed,
                    reason: None,
                    conflicts: vec![],
                },
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/f2".to_owned(),
                    head: Some("2222".to_owned()),
                    availability: State::Available,
                    state: CandidateState::Rehearsed,
                    reason: None,
                    conflicts: vec![],
                },
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/stale".to_owned(),
                    head: Some("3333".to_owned()),
                    availability: State::Available,
                    state: CandidateState::ConflictsWithBase,
                    reason: Some("stale branch".to_owned()),
                    conflicts: vec![ConflictInfo {
                        path: "a.txt".to_owned(),
                        kind: "content",
                    }],
                },
            ],
            pairs: vec![
                PairRow {
                    a: 0,
                    b: 1,
                    class: PairClass::Conflict,
                    shared_paths: vec!["a.txt".to_owned()],
                    conflicts: vec![ConflictInfo {
                        path: "a.txt".to_owned(),
                        kind: "content",
                    }],
                    error: None,
                },
                PairRow {
                    a: 0,
                    b: 1,
                    class: PairClass::CleanOverlap,
                    shared_paths: vec!["b.txt".to_owned()],
                    conflicts: vec![],
                    error: None,
                },
            ],
            groups: None,
            graph: None,
            waves: None,
        };

        let plain = text(&rehearsal, Style::plain());
        assert!(!plain.as_bytes().contains(&0x1b));
        assert_eq!(
            plain,
            concat!(
                "base sha384:0123456789ab (tree sha384:fedcba987654)\n",
                "3 candidate(s): 2 rehearsed, 1 conflict with the base, 0 unavailable\n",
                "2 pair(s): 1 conflict, 1 clean overlap (same file, no conflict), 0 clean disjoint, 0 error\n",
                "INCOMPLETE: cap hit\n",
                "conflicts-with-base git-ref:refs/heads/stale\n",
                "    why: stale branch\n",
                "    a.txt (content)\n",
                "conflict git-ref:refs/heads/f1 + git-ref:refs/heads/f2\n",
                "    conflict a.txt (content)\n",
                "clean-overlap git-ref:refs/heads/f1 + git-ref:refs/heads/f2\n",
                "    shared b.txt\n",
            )
        );

        let colored = text(&rehearsal, Style::colored());
        assert!(colored.as_bytes().contains(&0x1b));
        assert!(colored.contains("\x1b[1;33mINCOMPLETE: cap hit\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mconflicts-with-base\x1b[0m"));
        assert!(colored.contains("\x1b[1;31mconflict\x1b[0m"));
        assert!(colored.contains("\x1b[1;33mclean-overlap\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);
    }
}
