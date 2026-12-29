//! Zero-panic line-level diff for `ord file annotate`, `ord agent diff`, and
//! `ord agent show`.
//!
//! Uses Myers' O(ND) shortest-edit-script algorithm after stripping common
//! prefix and suffix lines, returning sorted matching `(parent_idx, child_idx)`
//! pairs for lines unchanged between `parent` and `child`, and building
//! unified diff hunks and insertion/deletion counts on top of those matches.

mod hunk_edit;
pub mod hunk_select;
mod hunks;

pub use hunks::diff_text_hunks;

use std::fmt::Write as _;

use crate::display::escape;
use crate::wc::merge::split_lines;
use crate::wc::myers::collect_matches;

/// Default number of unchanged context lines around each unified diff hunk.
pub const DEFAULT_CONTEXT_LINES: usize = 3;

/// Maximum display width (in Unicode scalar values) for enclosing hunk context headers.
const MAX_HUNK_CONTEXT_CHARS: usize = 80;

/// Line-level unified diff and statistics for two UTF-8 text byte slices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextDiff {
    /// Number of inserted lines in `after`.
    pub insertions: usize,
    /// Number of deleted lines from `before`.
    pub deletions: usize,
    /// Formatted unified diff hunks (`@@ -a,b +c,d @@` and body lines).
    pub hunks: String,
}

/// Trimmed view of `before` and `after` keeping only the differing middle lines
/// plus up to `context` leading/trailing unchanged lines.
struct TrimmedDiff<'a> {
    prefix_bytes: &'a [u8],
    prefix_line_count: usize,
    prefix_ctx_lines: Vec<&'a [u8]>,
    mid_old_lines: Vec<&'a [u8]>,
    mid_new_lines: Vec<&'a [u8]>,
    suffix_ctx_lines: Vec<&'a [u8]>,
}

impl<'a> TrimmedDiff<'a> {
    fn from_bytes(before: &'a [u8], after: &'a [u8], context: usize) -> Self {
        let common_prefix = before
            .iter()
            .zip(after.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let prefix_byte_end = before
            .get(..common_prefix)
            .and_then(|s| s.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |pos| pos.saturating_add(1));

        let prefix_bytes = before.get(..prefix_byte_end).unwrap_or(&[]);
        let before_rem = before.get(prefix_byte_end..).unwrap_or(&[]);
        let after_rem = after.get(prefix_byte_end..).unwrap_or(&[]);

        let common_suffix = before_rem
            .iter()
            .rev()
            .zip(after_rem.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let mut b_suf = before_rem.len().saturating_sub(common_suffix);
        let mut a_suf = after_rem.len().saturating_sub(common_suffix);
        let b_is_boundary = b_suf == 0 || before_rem.get(b_suf.saturating_sub(1)) == Some(&b'\n');
        let a_is_boundary = a_suf == 0 || after_rem.get(a_suf.saturating_sub(1)) == Some(&b'\n');
        if !(b_is_boundary && a_is_boundary) {
            if let Some(rel) = before_rem
                .get(b_suf..)
                .and_then(|s| s.iter().position(|&b| b == b'\n'))
            {
                let adv = rel.saturating_add(1);
                b_suf = b_suf.saturating_add(adv);
                a_suf = a_suf.saturating_add(adv);
            } else {
                b_suf = before_rem.len();
                a_suf = after_rem.len();
            }
        }

        let prefix_line_count = prefix_bytes.iter().filter(|&&b| b == b'\n').count();
        let prefix_ctx_lines = trailing_lines(prefix_bytes, context);
        let mid_old_lines = split_lines(before_rem.get(..b_suf).unwrap_or(&[]));
        let mid_new_lines = split_lines(after_rem.get(..a_suf).unwrap_or(&[]));
        let suffix_ctx_lines = leading_lines(before_rem.get(b_suf..).unwrap_or(&[]), context);

        Self {
            prefix_bytes,
            prefix_line_count,
            prefix_ctx_lines,
            mid_old_lines,
            mid_new_lines,
            suffix_ctx_lines,
        }
    }

    fn old_line(&self, global_idx: usize) -> Option<&'a [u8]> {
        if global_idx < self.prefix_line_count {
            let ctx_start = self
                .prefix_line_count
                .saturating_sub(self.prefix_ctx_lines.len());
            let rel = global_idx.checked_sub(ctx_start)?;
            return self.prefix_ctx_lines.get(rel).copied();
        }
        let mid_idx = global_idx.saturating_sub(self.prefix_line_count);
        if let Some(&line) = self.mid_old_lines.get(mid_idx) {
            return Some(line);
        }
        let suf_idx = mid_idx.checked_sub(self.mid_old_lines.len())?;
        self.suffix_ctx_lines.get(suf_idx).copied()
    }

    fn new_line(&self, global_idx: usize) -> Option<&'a [u8]> {
        if global_idx < self.prefix_line_count {
            let ctx_start = self
                .prefix_line_count
                .saturating_sub(self.prefix_ctx_lines.len());
            let rel = global_idx.checked_sub(ctx_start)?;
            return self.prefix_ctx_lines.get(rel).copied();
        }
        let mid_idx = global_idx.saturating_sub(self.prefix_line_count);
        if let Some(&line) = self.mid_new_lines.get(mid_idx) {
            return Some(line);
        }
        let suf_idx = mid_idx.checked_sub(self.mid_new_lines.len())?;
        self.suffix_ctx_lines.get(suf_idx).copied()
    }
}

/// Returns up to `max_lines` trailing `\n`-terminated lines from `bytes` in
/// forward order without splitting the rest of `bytes`.
fn trailing_lines(bytes: &[u8], max_lines: usize) -> Vec<&[u8]> {
    if max_lines == 0 || bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(max_lines);
    let mut end = bytes.len();
    while lines.len() < max_lines && end > 0 {
        let search_end = if bytes.get(end.saturating_sub(1)) == Some(&b'\n') {
            end.saturating_sub(1)
        } else {
            end
        };
        let start = bytes
            .get(..search_end)
            .and_then(|s| s.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |pos| pos.saturating_add(1));
        if let Some(line) = bytes.get(start..end) {
            lines.push(line);
        }
        end = start;
    }
    lines.reverse();
    lines
}

/// Returns up to `max_lines` leading lines from `bytes` without splitting the
/// rest of `bytes`.
fn leading_lines(bytes: &[u8], max_lines: usize) -> Vec<&[u8]> {
    if max_lines == 0 || bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(max_lines);
    let mut start = 0usize;
    while lines.len() < max_lines && start < bytes.len() {
        let tail = bytes.get(start..).unwrap_or(&[]);
        let end = match tail.iter().position(|&b| b == b'\n') {
            Some(rel) => start.saturating_add(rel).saturating_add(1),
            None => bytes.len(),
        };
        if let Some(line) = bytes.get(start..end) {
            lines.push(line);
        }
        start = end;
    }
    lines
}

#[derive(Debug, Clone, Copy)]
struct ChangeSpan {
    old_start: usize,
    old_end: usize,
    new_start: usize,
    new_end: usize,
}

#[derive(Debug, Clone, Copy)]
struct HunkWindow {
    change_start: usize,
    change_end: usize,
    old_start_idx: usize,
    old_end_idx: usize,
    new_start_idx: usize,
    new_end_idx: usize,
}

/// Computes change spans directly from `(a_start, b_start, len)` runs returned
/// by [`collect_matches`], plus total `(insertions, deletions)`.
fn collect_change_spans(trimmed: &TrimmedDiff<'_>) -> (Vec<ChangeSpan>, usize, usize) {
    let mut runs = Vec::new();
    collect_matches(
        &trimmed.mid_old_lines,
        0,
        trimmed.mid_old_lines.len(),
        &trimmed.mid_new_lines,
        0,
        trimmed.mid_new_lines.len(),
        &mut runs,
    );

    let base = trimmed.prefix_line_count;
    let mut changes = Vec::new();
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    for (m_old, m_new, len) in runs {
        if old_pos < m_old || new_pos < m_new {
            deletions = deletions.saturating_add(m_old.saturating_sub(old_pos));
            insertions = insertions.saturating_add(m_new.saturating_sub(new_pos));
            changes.push(ChangeSpan {
                old_start: base.saturating_add(old_pos),
                old_end: base.saturating_add(m_old),
                new_start: base.saturating_add(new_pos),
                new_end: base.saturating_add(m_new),
            });
        }
        old_pos = m_old.saturating_add(len);
        new_pos = m_new.saturating_add(len);
    }

    let mid_old_len = trimmed.mid_old_lines.len();
    let mid_new_len = trimmed.mid_new_lines.len();
    if old_pos < mid_old_len || new_pos < mid_new_len {
        deletions = deletions.saturating_add(mid_old_len.saturating_sub(old_pos));
        insertions = insertions.saturating_add(mid_new_len.saturating_sub(new_pos));
        changes.push(ChangeSpan {
            old_start: base.saturating_add(old_pos),
            old_end: base.saturating_add(mid_old_len),
            new_start: base.saturating_add(new_pos),
            new_end: base.saturating_add(mid_new_len),
        });
    }

    (changes, insertions, deletions)
}

/// Groups [`ChangeSpan`]s into unified diff hunk windows separated by more than
/// `2 * context` unchanged lines.
fn build_hunk_windows(
    trimmed: &TrimmedDiff<'_>,
    changes: &[ChangeSpan],
    context: usize,
) -> Vec<HunkWindow> {
    if changes.is_empty() {
        return Vec::new();
    }
    let merge_gap = context.saturating_mul(2);
    let mid_old_end = trimmed
        .prefix_line_count
        .saturating_add(trimmed.mid_old_lines.len());
    let mut windows = Vec::new();
    let mut g_start = 0usize;

    while let Some(&first) = changes.get(g_start) {
        let mut g_end = g_start.saturating_add(1);
        while let (Some(&prev), Some(&next)) =
            (changes.get(g_end.saturating_sub(1)), changes.get(g_end))
        {
            if next.old_start.saturating_sub(prev.old_end) <= merge_gap {
                g_end = g_end.saturating_add(1);
            } else {
                break;
            }
        }
        let Some(&last) = changes.get(g_end.saturating_sub(1)) else {
            break;
        };

        let prev_eq = if g_start == 0 {
            first.old_start
        } else {
            changes
                .get(g_start.saturating_sub(1))
                .map_or(first.old_start, |p| {
                    first.old_start.saturating_sub(p.old_end)
                })
        };
        let lead = prev_eq.min(context);

        let next_eq = match changes.get(g_end) {
            Some(next) => next.old_start.saturating_sub(last.old_end),
            None => mid_old_end
                .saturating_sub(last.old_end)
                .saturating_add(trimmed.suffix_ctx_lines.len()),
        };
        let trail = next_eq.min(context);

        windows.push(HunkWindow {
            change_start: g_start,
            change_end: g_end,
            old_start_idx: first.old_start.saturating_sub(lead),
            old_end_idx: last.old_end.saturating_add(trail),
            new_start_idx: first.new_start.saturating_sub(lead),
            new_end_idx: last.new_end.saturating_add(trail),
        });
        g_start = g_end;
    }

    windows
}

/// Computes line-level insertion/deletion counts and unified diff hunks between
/// `before` and `after` using byte-level prefix/suffix trimming and Myers match
/// runs.
pub fn diff_text_lines(before: &[u8], after: &[u8], context: usize) -> TextDiff {
    if before == after {
        return TextDiff {
            insertions: 0,
            deletions: 0,
            hunks: String::new(),
        };
    }

    let trimmed = TrimmedDiff::from_bytes(before, after, context);
    let (changes, insertions, deletions) = collect_change_spans(&trimmed);
    let windows = build_hunk_windows(&trimmed, &changes, context);

    let mut hunks = String::new();
    for win in windows {
        let old_count = win.old_end_idx.saturating_sub(win.old_start_idx);
        let new_count = win.new_end_idx.saturating_sub(win.new_start_idx);
        let first_old = (old_count > 0).then_some(win.old_start_idx);
        let first_new = (new_count > 0).then_some(win.new_start_idx);

        // Standard unified diff 1-based start line (or 0 when count == 0 at start).
        let old_start = first_old.map_or(0, |oi| oi.saturating_add(1));
        let new_start = first_new.map_or(0, |ni| ni.saturating_add(1));

        if let Some(header) = find_hunk_context_trimmed(&trimmed, first_old) {
            let _ = writeln!(
                hunks,
                "@@ -{old_start},{old_count} +{new_start},{new_count} @@ {header}"
            );
        } else {
            let _ = writeln!(
                hunks,
                "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
            );
        }

        let mut old_cursor = win.old_start_idx;
        for &span in changes.get(win.change_start..win.change_end).unwrap_or(&[]) {
            for oi in old_cursor..span.old_start {
                if let Some(line) = trimmed.old_line(oi) {
                    push_diff_line(&mut hunks, ' ', line);
                }
            }
            for oi in span.old_start..span.old_end {
                if let Some(line) = trimmed.old_line(oi) {
                    push_diff_line(&mut hunks, '-', line);
                }
            }
            for ni in span.new_start..span.new_end {
                if let Some(line) = trimmed.new_line(ni) {
                    push_diff_line(&mut hunks, '+', line);
                }
            }
            old_cursor = span.old_end;
        }
        for oi in old_cursor..win.old_end_idx {
            if let Some(line) = trimmed.old_line(oi) {
                push_diff_line(&mut hunks, ' ', line);
            }
        }
    }

    TextDiff {
        insertions,
        deletions,
        hunks,
    }
}

/// Computes token-level inline word diffs (`[-removed-]` and `{+added+}`) on
/// top of Myers line match runs between `before` and `after`.
pub fn diff_text_words(before: &[u8], after: &[u8], context: usize) -> TextDiff {
    if before == after {
        return TextDiff {
            insertions: 0,
            deletions: 0,
            hunks: String::new(),
        };
    }

    let trimmed = TrimmedDiff::from_bytes(before, after, context);
    let (changes, insertions, deletions) = collect_change_spans(&trimmed);
    let windows = build_hunk_windows(&trimmed, &changes, context);

    let mut hunks = String::new();
    for win in windows {
        let old_count = win.old_end_idx.saturating_sub(win.old_start_idx);
        let new_count = win.new_end_idx.saturating_sub(win.new_start_idx);
        let old_start = if old_count > 0 {
            win.old_start_idx.saturating_add(1)
        } else {
            0
        };
        let new_start = if new_count > 0 {
            win.new_start_idx.saturating_add(1)
        } else {
            0
        };
        let _ = writeln!(
            hunks,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );

        let mut old_cursor = win.old_start_idx;
        for &span in changes.get(win.change_start..win.change_end).unwrap_or(&[]) {
            for oi in old_cursor..span.old_start {
                if let Some(line) = trimmed.old_line(oi) {
                    push_diff_line(&mut hunks, ' ', line);
                }
            }
            let del_count = span.old_end.saturating_sub(span.old_start);
            let ins_count = span.new_end.saturating_sub(span.new_start);
            let paired = del_count.min(ins_count);
            for offset in 0..paired {
                if let (Some(old_line), Some(new_line)) = (
                    trimmed.old_line(span.old_start.saturating_add(offset)),
                    trimmed.new_line(span.new_start.saturating_add(offset)),
                ) {
                    push_word_diff_line(&mut hunks, old_line, new_line);
                }
            }
            for offset in paired..del_count {
                if let Some(old_line) = trimmed.old_line(span.old_start.saturating_add(offset)) {
                    push_whole_word_line(&mut hunks, "[-", "-]", old_line);
                }
            }
            for offset in paired..ins_count {
                if let Some(new_line) = trimmed.new_line(span.new_start.saturating_add(offset)) {
                    push_whole_word_line(&mut hunks, "{+", "+}", new_line);
                }
            }
            old_cursor = span.old_end;
        }
        for oi in old_cursor..win.old_end_idx {
            if let Some(line) = trimmed.old_line(oi) {
                push_diff_line(&mut hunks, ' ', line);
            }
        }
    }

    TextDiff {
        insertions,
        deletions,
        hunks,
    }
}

fn push_whole_word_line(out: &mut String, open: &str, close: &str, line: &[u8]) {
    let text = String::from_utf8_lossy(line);
    let (body, has_nl) = match text.strip_suffix('\n') {
        Some(stripped) => (stripped, true),
        None => (text.as_ref(), false),
    };
    out.push_str(open);
    out.push_str(body);
    out.push_str(close);
    out.push('\n');
    if !has_nl {
        out.push_str("\\ No newline at end of file\n");
    }
}

fn push_word_diff_line(out: &mut String, old_line: &[u8], new_line: &[u8]) {
    let old_body = old_line.strip_suffix(b"\n").unwrap_or(old_line);
    let new_body = new_line.strip_suffix(b"\n").unwrap_or(new_line);
    let old_tokens = tokenize_words(old_body);
    let new_tokens = tokenize_words(new_body);
    let matches = match_lines(&old_tokens, &new_tokens);

    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    for (m_old, m_new) in matches {
        if old_pos < m_old {
            out.push_str("[-");
            for &tok in old_tokens.get(old_pos..m_old).unwrap_or_default() {
                out.push_str(&String::from_utf8_lossy(tok));
            }
            out.push_str("-]");
        }
        if new_pos < m_new {
            out.push_str("{+");
            for &tok in new_tokens.get(new_pos..m_new).unwrap_or_default() {
                out.push_str(&String::from_utf8_lossy(tok));
            }
            out.push_str("+}");
        }
        if let Some(&tok) = old_tokens.get(m_old) {
            out.push_str(&String::from_utf8_lossy(tok));
        }
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    if old_pos < old_tokens.len() {
        out.push_str("[-");
        for &tok in old_tokens.get(old_pos..).unwrap_or_default() {
            out.push_str(&String::from_utf8_lossy(tok));
        }
        out.push_str("-]");
    }
    if new_pos < new_tokens.len() {
        out.push_str("{+");
        for &tok in new_tokens.get(new_pos..).unwrap_or_default() {
            out.push_str(&String::from_utf8_lossy(tok));
        }
        out.push_str("+}");
    }
    out.push('\n');
    if !new_line.ends_with(b"\n") {
        out.push_str("\\ No newline at end of file\n");
    }
}

/// Splits a single UTF-8 (or byte) line into alternating word, whitespace, and
/// punctuation tokens so Myers matching highlights word-level edits.
fn tokenize_words(line: &[u8]) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut idx = 0usize;
    while let Some(&b) = line.get(idx) {
        let start = idx;
        if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
            idx = idx.saturating_add(1);
            while let Some(&next) = line.get(idx) {
                if next.is_ascii_alphanumeric() || next == b'_' || next >= 0x80 {
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
        } else if b.is_ascii_whitespace() {
            idx = idx.saturating_add(1);
            while let Some(&next) = line.get(idx) {
                if next.is_ascii_whitespace() {
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
        } else {
            idx = idx.saturating_add(1);
        }
        if let Some(tok) = line.get(start..idx) {
            tokens.push(tok);
        }
    }
    tokens
}

/// Computes a bounded similarity score (`0..=100`) between two file byte slices
/// for rename and copy detection.
pub fn compute_similarity(before: &[u8], after: &[u8]) -> u8 {
    if before == after {
        return 100;
    }
    let max_len = before.len().max(after.len());
    if max_len == 0 {
        return 100;
    }
    let min_len = before.len().min(after.len());
    // Fast upper-bound: if size ratio alone is tiny, skip heavy diffing.
    let size_bound = min_len
        .saturating_mul(100)
        .checked_div(max_len)
        .unwrap_or(0);
    if size_bound == 0 {
        return 0;
    }

    let old_lines = split_lines(before);
    let new_lines = split_lines(after);
    let matches = match_lines(&old_lines, &new_lines);
    let matched_bytes: usize = matches
        .iter()
        .filter_map(|&(oi, _)| old_lines.get(oi).map(|line| line.len()))
        .fold(0usize, usize::saturating_add);
    let pct = matched_bytes
        .saturating_mul(100)
        .checked_div(max_len)
        .unwrap_or(0)
        .min(100);
    u8::try_from(pct).unwrap_or(100)
}

fn push_diff_line(out: &mut String, prefix: char, line: &[u8]) {
    out.push(prefix);
    if let Some(stripped) = line.strip_suffix(b"\n") {
        out.push_str(&String::from_utf8_lossy(stripped));
        out.push('\n');
    } else {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
        out.push_str("\\ No newline at end of file\n");
    }
}

/// Scans backward from `first_old` in a [`TrimmedDiff`] to find the nearest
/// enclosing function, type, or Markdown heading line without splitting the
/// common prefix into a `Vec<&[u8]>`.
fn find_hunk_context_trimmed(
    trimmed: &TrimmedDiff<'_>,
    first_old: Option<usize>,
) -> Option<String> {
    let start_idx = first_old?;

    // 1. Scan backward through `mid_old_lines` above `prefix_line_count`.
    if start_idx > trimmed.prefix_line_count {
        let mid_end = trimmed
            .prefix_line_count
            .saturating_add(trimmed.mid_old_lines.len());
        let mut idx = start_idx.min(mid_end);
        while idx > trimmed.prefix_line_count {
            idx = idx.saturating_sub(1);
            let rel = idx.saturating_sub(trimmed.prefix_line_count);
            let Some(&raw) = trimmed.mid_old_lines.get(rel) else {
                continue;
            };
            if let Some(header) = format_hunk_context_line(raw) {
                return Some(header);
            }
        }
    }

    // 2. Scan backward line-by-line through `prefix_bytes`.
    let mut end = trimmed.prefix_bytes.len();
    let mut skip = trimmed.prefix_line_count.saturating_sub(start_idx);
    while end > 0 {
        let search_end = if trimmed.prefix_bytes.get(end.saturating_sub(1)) == Some(&b'\n') {
            end.saturating_sub(1)
        } else {
            end
        };
        let start = trimmed
            .prefix_bytes
            .get(..search_end)
            .and_then(|s| s.iter().rposition(|&b| b == b'\n'))
            .map_or(0, |pos| pos.saturating_add(1));
        if skip > 0 {
            skip = skip.saturating_sub(1);
        } else if let Some(raw) = trimmed.prefix_bytes.get(start..end)
            && let Some(header) = format_hunk_context_line(raw)
        {
            return Some(header);
        }
        end = start;
    }

    None
}

fn format_hunk_context_line(raw: &[u8]) -> Option<String> {
    if !is_hunk_context_line(raw) {
        return None;
    }
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let escaped = escape(trimmed.as_bytes());
    Some(truncate_chars(&escaped, MAX_HUNK_CONTEXT_CHARS))
}

/// Scans backward from `first_old` to find the nearest enclosing function,
/// type, or Markdown heading line, returning a trimmed, escaped, and width-capped
/// header suitable for appending after `@@ ... @@ `.
pub fn find_hunk_context(old_lines: &[&[u8]], first_old: Option<usize>) -> Option<String> {
    let start_idx = first_old?;
    let mut idx = start_idx;
    while idx > 0 {
        idx = idx.saturating_sub(1);
        let Some(raw) = old_lines.get(idx) else {
            continue;
        };
        if let Some(header) = format_hunk_context_line(raw) {
            return Some(header);
        }
    }
    None
}

/// Returns `true` when `raw` looks like a function, type, module, or Markdown
/// heading declaration.
pub fn is_hunk_context_line(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    let no_nl = text.trim_end_matches(['\r', '\n']);
    if no_nl.is_empty() {
        return false;
    }

    // Markdown ATX heading at column 0: 1..=6 `#` followed by space and non-empty text.
    if no_nl.starts_with('#') {
        let hashes = no_nl.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes)
            && let Some(rest) = no_nl.get(hashes..)
            && rest.starts_with(' ')
            && !rest.trim().is_empty()
        {
            return true;
        }
        return false;
    }

    let trimmed = no_nl.trim_start();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
    {
        return false;
    }

    // Strip up to 4 visibility / qualifier prefixes (e.g. `pub(crate) async unsafe`).
    let mut rest = trimmed;
    for _ in 0..4 {
        if let Some(after_pub) = rest.strip_prefix("pub(")
            && let Some(close) = after_pub.find(')')
        {
            let next_idx = close.saturating_add(1);
            if let Some(tail) = after_pub.get(next_idx..) {
                let tail = tail.trim_start();
                if !tail.is_empty() {
                    rest = tail;
                    continue;
                }
            }
        }
        let mut stripped_any = false;
        for prefix in [
            "pub ",
            "export ",
            "default ",
            "async ",
            "unsafe ",
            "const ",
            "static ",
            "extern ",
            "private ",
            "public ",
            "protected ",
            "internal ",
            "abstract ",
            "virtual ",
            "override ",
            "final ",
            "inline ",
        ] {
            if let Some(tail) = rest.strip_prefix(prefix) {
                rest = tail.trim_start();
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            break;
        }
    }

    const CONTEXT_KEYWORDS: &[&str] = &[
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "impl<",
        "mod ",
        "type ",
        "macro_rules! ",
        "def ",
        "class ",
        "function ",
        "interface ",
        "func ",
        "namespace ",
        "module ",
        "protocol ",
        "extension ",
        "actor ",
    ];
    CONTEXT_KEYWORDS.iter().any(|kw| rest.starts_with(kw))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let keep = max_chars.saturating_sub(3);
        let mut out: String = prefix.chars().take(keep).collect();
        out.push_str("...");
        out
    } else {
        prefix
    }
}

/// Returns sorted `(parent_idx, child_idx)` pairs of matching lines between
/// `parent` and `child` using Myers' linear-space bidirectional algorithm.
pub fn match_lines(parent: &[&[u8]], child: &[&[u8]]) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    collect_matches(parent, 0, parent.len(), child, 0, child.len(), &mut runs);

    let total_matched: usize = runs
        .iter()
        .fold(0usize, |acc, &(_, _, len)| acc.saturating_add(len));
    let mut matches = Vec::with_capacity(total_matched);
    for (p_start, c_start, len) in runs {
        for offset in 0..len {
            matches.push((
                p_start.saturating_add(offset),
                c_start.saturating_add(offset),
            ));
        }
    }
    matches
}

#[cfg(test)]
mod tests;
