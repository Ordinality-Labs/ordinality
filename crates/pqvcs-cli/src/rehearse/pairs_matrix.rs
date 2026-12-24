//! Symmetric terminal conflict matrix renderer for `ord rehearse pairs --format matrix`.
//!
//! Pure function of [`Rehearsal`] and [`Style`]: handles up to `MAX_LIMIT` (1024)
//! rehearsed candidates using checked/saturating arithmetic and ANSI-safe column
//! alignment.

use std::collections::HashMap;
use std::fmt::Write as _;

use super::pairs_render::{label, write_base_header, write_summary_and_details};
use super::pairs_types::{CandidateRow, CandidateState, PairClass, Rehearsal};
use crate::term::Style;

fn decimal_digits(mut n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    let mut digits: usize = 0;
    while n > 0 {
        digits = digits.saturating_add(1);
        n = n.checked_div(10).unwrap_or(0);
    }
    digits
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

fn styled_cell(cell: Option<PairClass>, is_diag: bool, style: Style) -> String {
    if is_diag {
        return style.dim("-");
    }
    match cell {
        Some(PairClass::CleanDisjoint) => style.ok("."),
        Some(PairClass::CleanOverlap) => style.warning("~"),
        Some(PairClass::Conflict) => style.conflict("X"),
        Some(PairClass::Error) => style.kind_changed("!"),
        None => style.dim("?"),
    }
}

/// Renders a symmetric terminal conflict matrix with legend, candidate index
/// key, summary counts, and non-disjoint details.
pub(crate) fn render(result: &Rehearsal, style: Style) -> String {
    let mut out = String::new();
    write_base_header(&mut out, result, style);

    let rehearsed: Vec<(usize, &CandidateRow)> = result
        .candidates
        .iter()
        .enumerate()
        .filter(|(_, row)| row.state == CandidateState::Rehearsed)
        .collect();

    if rehearsed.is_empty() {
        let _ = writeln!(out, "{}", style.dim("(no rehearsed candidates)"));
        out.push('\n');
        write_summary_and_details(&mut out, result, style);
        return out;
    }

    let mut pair_map: HashMap<(usize, usize), PairClass> =
        HashMap::with_capacity(result.pairs.len());
    for pair in &result.pairs {
        let key = if pair.a <= pair.b {
            (pair.a, pair.b)
        } else {
            (pair.b, pair.a)
        };
        pair_map.insert(key, pair.class);
    }

    let count = rehearsed.len();
    let idx_width = decimal_digits(count);
    let cell_pad = idx_width.saturating_sub(1);
    let mut has_unattempted = false;

    // Column header row: left gutter of (idx_width + 2), then right-aligned 1..=count.
    push_spaces(&mut out, idx_width.saturating_add(2));
    for col_pos in 0..count {
        if col_pos > 0 {
            out.push(' ');
        }
        let col_num = col_pos.saturating_add(1);
        let num_str = col_num.to_string();
        push_spaces(&mut out, idx_width.saturating_sub(num_str.len()));
        out.push_str(&style.header(&num_str));
    }
    out.push('\n');

    // Symmetric matrix rows.
    for (row_pos, &(row_cand_idx, _)) in rehearsed.iter().enumerate() {
        let row_num = row_pos.saturating_add(1);
        let row_num_str = row_num.to_string();
        push_spaces(&mut out, idx_width.saturating_sub(row_num_str.len()));
        out.push_str(&style.header(&row_num_str));
        out.push_str("  ");

        for (col_pos, &(col_cand_idx, _)) in rehearsed.iter().enumerate() {
            if col_pos > 0 {
                out.push(' ');
            }
            push_spaces(&mut out, cell_pad);
            let is_diag = row_pos == col_pos;
            let class = if is_diag {
                None
            } else {
                let key = if row_cand_idx <= col_cand_idx {
                    (row_cand_idx, col_cand_idx)
                } else {
                    (col_cand_idx, row_cand_idx)
                };
                let found = pair_map.get(&key).copied();
                if found.is_none() {
                    has_unattempted = true;
                }
                found
            };
            out.push_str(&styled_cell(class, is_diag, style));
        }
        out.push('\n');
    }

    out.push('\n');
    let _ = write!(
        out,
        "{} {} clean-disjoint  {} clean-overlap  {} conflict  {} error  {} self",
        style.header("legend:"),
        style.ok("."),
        style.warning("~"),
        style.conflict("X"),
        style.kind_changed("!"),
        style.dim("-"),
    );
    if has_unattempted {
        let _ = write!(out, "  {} not-run", style.dim("?"));
    }
    out.push('\n');

    let _ = writeln!(out, "{}", style.header("candidates:"));
    for (pos, &(_, row)) in rehearsed.iter().enumerate() {
        let num_str = pos.saturating_add(1).to_string();
        out.push_str("  ");
        push_spaces(&mut out, idx_width.saturating_sub(num_str.len()));
        let _ = writeln!(out, "{}  {}", style.header(&num_str), label(row));
    }

    out.push('\n');
    write_summary_and_details(&mut out, result, style);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rehearse::pairs_types::{BasePin, Completion, ConflictInfo, PairRow};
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

    fn candidate(name: &str, state: CandidateState) -> CandidateRow {
        CandidateRow {
            source: Source::GitRef,
            name: name.to_owned(),
            head: Some("1111111111111111111111111111111111111111".to_owned()),
            availability: State::Available,
            state,
            reason: None,
            conflicts: vec![],
        }
    }

    fn sample_rehearsal() -> Rehearsal {
        Rehearsal {
            base: BasePin {
                head: "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                tree: "sha384:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            },
            completion: Completion::Complete,
            cap_bytes: 64 << 20,
            candidates: vec![
                candidate("refs/heads/f1", CandidateState::Rehearsed),
                candidate("refs/heads/f2", CandidateState::Rehearsed),
                candidate("refs/heads/f3", CandidateState::Rehearsed),
                candidate("refs/heads/f4", CandidateState::Rehearsed),
                CandidateRow {
                    source: Source::GitRef,
                    name: "refs/heads/stale".to_owned(),
                    head: Some("2222222222222222222222222222222222222222".to_owned()),
                    availability: State::Available,
                    state: CandidateState::ConflictsWithBase,
                    reason: None,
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
                    class: PairClass::CleanOverlap,
                    shared_paths: vec!["a.txt".to_owned()],
                    conflicts: vec![],
                    error: None,
                },
                PairRow {
                    a: 0,
                    b: 2,
                    class: PairClass::CleanDisjoint,
                    shared_paths: vec![],
                    conflicts: vec![],
                    error: None,
                },
                PairRow {
                    a: 0,
                    b: 3,
                    class: PairClass::Conflict,
                    shared_paths: vec!["a.txt".to_owned()],
                    conflicts: vec![ConflictInfo {
                        path: "a.txt".to_owned(),
                        kind: "content",
                    }],
                    error: None,
                },
                PairRow {
                    a: 1,
                    b: 2,
                    class: PairClass::Error,
                    shared_paths: vec![],
                    conflicts: vec![],
                    error: Some("overlay read failed".to_owned()),
                },
                PairRow {
                    a: 1,
                    b: 3,
                    class: PairClass::CleanOverlap,
                    shared_paths: vec!["a.txt".to_owned()],
                    conflicts: vec![],
                    error: None,
                },
                PairRow {
                    a: 2,
                    b: 3,
                    class: PairClass::CleanDisjoint,
                    shared_paths: vec![],
                    conflicts: vec![],
                    error: None,
                },
            ],
            groups: None,
            graph: None,
            waves: None,
        }
    }

    #[test]
    fn matrix_is_symmetric_has_legend_key_and_details() {
        let rehearsal = sample_rehearsal();
        let plain = render(&rehearsal, Style::plain());
        assert!(!plain.as_bytes().contains(&0x1b), "{plain}");
        assert!(plain.contains("   1 2 3 4\n"), "{plain}");
        assert!(plain.contains("1  - ~ . X\n"), "{plain}");
        assert!(plain.contains("2  ~ - ! ~\n"), "{plain}");
        assert!(plain.contains("3  . ! - .\n"), "{plain}");
        assert!(plain.contains("4  X ~ . -\n"), "{plain}");
        assert!(
            plain.contains(
                "legend: . clean-disjoint  ~ clean-overlap  X conflict  ! error  - self\n"
            ),
            "{plain}"
        );
        assert!(plain.contains("  1  git-ref:refs/heads/f1\n"), "{plain}");
        assert!(plain.contains("  4  git-ref:refs/heads/f4\n"), "{plain}");
        assert!(plain.contains("conflicts-with-base git-ref:refs/heads/stale"));
        assert!(plain.contains("    conflict a.txt (content)"));
        assert!(plain.contains("    shared a.txt"));
        assert!(plain.contains("    error: overlay read failed"));

        let colored = render(&rehearsal, Style::colored());
        assert!(colored.as_bytes().contains(&0x1b));
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn matrix_handles_incomplete_unattempted_pairs_and_empty_rehearsed() {
        let mut rehearsal = sample_rehearsal();
        rehearsal.pairs.retain(|p| !(p.a == 2 && p.b == 3));
        rehearsal.completion = Completion::Incomplete("overlay cap reached".to_owned());
        let plain = render(&rehearsal, Style::plain());
        assert!(plain.contains("3  . ! - ?\n"), "{plain}");
        assert!(plain.contains("4  X ~ ? -\n"), "{plain}");
        assert!(plain.contains("? not-run\n"), "{plain}");
        assert!(
            plain.contains("INCOMPLETE: overlay cap reached\n"),
            "{plain}"
        );

        rehearsal.candidates.clear();
        rehearsal.pairs.clear();
        let empty = render(&rehearsal, Style::plain());
        assert!(empty.contains("(no rehearsed candidates)"), "{empty}");
    }

    #[test]
    fn matrix_handles_max_limit_1024_candidates_with_consistent_alignment() {
        let n = 1024usize;
        let candidates: Vec<CandidateRow> = (0..n)
            .map(|i| candidate(&format!("refs/heads/b{i:04}"), CandidateState::Rehearsed))
            .collect();
        let rehearsal = Rehearsal {
            base: BasePin {
                head: "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                tree: "sha384:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            },
            completion: Completion::Incomplete("truncated for test".to_owned()),
            cap_bytes: 64 << 20,
            candidates,
            pairs: vec![PairRow {
                a: 0,
                b: 1023,
                class: PairClass::Conflict,
                shared_paths: vec!["x.txt".to_owned()],
                conflicts: vec![ConflictInfo {
                    path: "x.txt".to_owned(),
                    kind: "content",
                }],
                error: None,
            }],
            groups: None,
            graph: None,
            waves: None,
        };

        let plain = render(&rehearsal, Style::plain());
        let lines: Vec<&str> = plain.lines().collect();
        // Line 0: base header, Line 1: column header, Lines 2..=1025: 1024 matrix rows.
        let header_len = lines[1].len();
        assert_eq!(lines[2].len(), header_len);
        assert_eq!(lines[1025].len(), header_len);
        assert!(lines[1].ends_with(" 1024"));
        assert!(lines[2].starts_with("   1     -"));
        assert!(lines[2].ends_with("    X"));
        assert!(lines[1025].starts_with("1024     X"));
        assert!(lines[1025].ends_with("    -"));
    }
}
