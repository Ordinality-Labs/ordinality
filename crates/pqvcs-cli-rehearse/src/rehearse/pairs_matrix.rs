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
#[doc(hidden)]
pub fn render(result: &Rehearsal, style: Style) -> String {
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
