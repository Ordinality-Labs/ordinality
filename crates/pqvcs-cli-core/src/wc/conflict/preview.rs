use super::{strip_crlf, Side};
use crate::wc::merge;

/// Renders a bounded, line-numbered inline preview of a multi-sided text
/// conflict so large multi-sided conflicts do not dump unbounded output.
pub(super) fn format_bounded_multi(bases: &[Side], adds: &[Side], context_lines: usize) -> String {
    let head_lines = context_lines.saturating_add(2);
    let tail_lines = context_lines.saturating_add(2);
    let max_section_lines = head_lines.saturating_add(tail_lines);

    let mut max_line_no = 1usize;
    for side in adds.iter().chain(bases.iter()) {
        if let Side::Bytes(b) = side {
            max_line_no = max_line_no.max(merge::split_lines(b).len());
        }
    }
    let num_width = decimal_digits(max_line_no);

    let mut out = format!(
        "@@ conflict ({} sides, {} bases) @@\n",
        adds.len(),
        bases.len(),
    );
    out.push_str(&format!("<<<<<<< conflict ({} sides)\n", adds.len()));
    for (idx, add) in adds.iter().enumerate() {
        let side_num = idx.saturating_add(1);
        out.push_str(&format!("+++++++ side {side_num}\n"));
        push_bounded_side_lines(
            &mut out,
            add,
            head_lines,
            tail_lines,
            max_section_lines,
            num_width,
        );
        if let Some(base) = bases.get(idx) {
            out.push_str(&format!("------- base {side_num}\n"));
            push_bounded_side_lines(
                &mut out,
                base,
                head_lines,
                tail_lines,
                max_section_lines,
                num_width,
            );
        }
    }
    out.push_str(">>>>>>> conflict ends\n");
    out
}

fn push_bounded_side_lines(
    out: &mut String,
    side: &Side,
    head_lines: usize,
    tail_lines: usize,
    max_section_lines: usize,
    num_width: usize,
) {
    let Side::Bytes(b) = side else {
        return;
    };
    let lines = merge::split_lines(b);
    if lines.is_empty() {
        return;
    }
    if lines.len() <= max_section_lines {
        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx.saturating_add(1);
            let escaped = crate::display::escape(strip_crlf(line));
            out.push_str(&format!("{line_no:>num_width$} | {escaped}\n"));
        }
        return;
    }
    if let Some(head) = lines.get(..head_lines) {
        for (idx, line) in head.iter().enumerate() {
            let line_no = idx.saturating_add(1);
            let escaped = crate::display::escape(strip_crlf(line));
            out.push_str(&format!("{line_no:>num_width$} | {escaped}\n"));
        }
    }
    let tail_start = lines.len().saturating_sub(tail_lines);
    let omitted = tail_start.saturating_sub(head_lines);
    let word = if omitted == 1 { "line" } else { "lines" };
    out.push_str(&format!("... ({omitted} {word} omitted)\n"));
    if let Some(tail) = lines.get(tail_start..) {
        for (offset, line) in tail.iter().enumerate() {
            let line_no = tail_start.saturating_add(offset).saturating_add(1);
            let escaped = crate::display::escape(strip_crlf(line));
            out.push_str(&format!("{line_no:>num_width$} | {escaped}\n"));
        }
    }
}

pub(super) fn decimal_digits(n: usize) -> usize {
    let mut digits = 1usize;
    let mut value = n;
    while value >= 10 {
        value /= 10;
        digits = digits.saturating_add(1);
    }
    digits
}

pub(super) fn push_merged_window(windows: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if let Some((_, last_end)) = windows.last_mut()
        && start <= *last_end
    {
        *last_end = (*last_end).max(end);
        return;
    }
    windows.push((start, end));
}
