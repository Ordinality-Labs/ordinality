//! Pure-Rust case-insensitive in-pane search and span highlighting for `ord-tui`.
//!
//! Operates strictly on already-sanitized Ratatui [`Line`]s (produced via
//! [`crate::sanitize::sanitize_code_line`] or [`crate::sanitize::sanitize_display`])
//! so untrusted repository control characters and bidirectional overrides are
//! never emitted.

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use crate::sanitize::sanitize_display;
use crate::theme::Theme;

/// A single case-insensitive match location inside a rendered right-hand pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    /// 0-based rendered line index in the pane.
    pub line: usize,
    /// 0-based byte offset within the concatenated sanitized plain text of `line`.
    pub byte_start: usize,
    /// Exclusive byte offset within the concatenated sanitized plain text of `line`.
    pub byte_end: usize,
    /// 0-based display column (character count before `byte_start`) for horizontal scroll.
    pub col: usize,
}

/// Per-tab in-pane search state for right-hand code and detail panes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaneSearchState {
    pub query: String,
    pub editing: bool,
    pub matches: Vec<SearchMatch>,
    pub active_match: usize,
    pub(crate) line_count: usize,
}

impl PaneSearchState {
    /// Returns `true` when a non-empty search query is active for this pane.
    pub fn is_active(&self) -> bool {
        !self.query.is_empty()
    }

    /// Formats the `[current/total]` match progress counter (or `[0/0]` when unmatched),
    /// returning an empty string when no query is active.
    pub fn counter_label(&self) -> String {
        if self.query.is_empty() {
            return String::new();
        }
        let total = self.matches.len();
        if total == 0 {
            "[0/0]".to_owned()
        } else {
            let current = self.active_match.min(total - 1) + 1;
            format!("[{current}/{total}]")
        }
    }

    /// Clears the query, matches, active index, and editing flag.
    pub(crate) fn clear(&mut self) {
        self.query.clear();
        self.editing = false;
        self.matches.clear();
        self.active_match = 0;
    }

    /// Returns the currently active match, if any.
    pub fn current_match(&self) -> Option<SearchMatch> {
        self.matches.get(self.active_match).copied()
    }
}

/// Concatenates the sanitized plain text of all spans in `line`.
fn line_plain_text(line: &Line<'_>) -> String {
    let total_len: usize = line.spans.iter().map(|s| s.content.len()).sum();
    let mut out = String::with_capacity(total_len);
    for span in &line.spans {
        out.push_str(span.content.as_ref());
    }
    out
}

/// Finds all non-overlapping case-insensitive occurrences of `query` in `text`,
/// returning `(byte_start, byte_end)` ranges guaranteed to fall on valid UTF-8
/// char boundaries of `text`.
fn find_line_matches(text: &str, query_lower: &str) -> Vec<(usize, usize)> {
    if query_lower.is_empty() || text.is_empty() {
        return Vec::new();
    }

    // Fast path for pure ASCII text & query (1:1 byte mapping).
    if text.is_ascii() && query_lower.is_ascii() {
        let lower = text.to_ascii_lowercase();
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < lower.len() {
            let Some(rel) = lower[offset..].find(query_lower) else {
                break;
            };
            let start = offset + rel;
            let end = start + query_lower.len();
            out.push((start, end));
            offset = end;
        }
        return out;
    }

    // General Unicode path: track mapping from lowercased byte indices back to
    // original UTF-8 byte boundaries in `text`.
    let mut lower = String::with_capacity(text.len());
    let mut byte_map: Vec<usize> = Vec::with_capacity(text.len() + 1);
    for (orig_idx, ch) in text.char_indices() {
        for lc in ch.to_lowercase() {
            let mut buf = [0u8; 4];
            let encoded = lc.encode_utf8(&mut buf);
            for _ in 0..encoded.len() {
                byte_map.push(orig_idx);
            }
            lower.push_str(encoded);
        }
    }
    byte_map.push(text.len());

    let mut out = Vec::new();
    let mut offset = 0;
    while offset < lower.len() {
        let Some(rel) = lower[offset..].find(query_lower) else {
            break;
        };
        let lower_start = offset + rel;
        let lower_end = lower_start + query_lower.len();
        let orig_start = byte_map[lower_start];
        let mut orig_end = byte_map[lower_end];
        if orig_end <= orig_start {
            // Handle rare multi-codepoint lowercasing where lower_end lands inside
            // the expansion of the same original character.
            if let Some(ch) = text[orig_start..].chars().next() {
                orig_end = orig_start + ch.len_utf8();
            }
        }
        if orig_start < orig_end
            && text.is_char_boundary(orig_start)
            && text.is_char_boundary(orig_end)
        {
            out.push((orig_start, orig_end));
        }
        offset = lower_end;
    }
    out
}

/// Runs case-insensitive substring search across all sanitized rendered `lines`.
pub(crate) fn find_matches_in_lines(lines: &[Line<'_>], query: &str) -> Vec<SearchMatch> {
    if query.is_empty() {
        return Vec::new();
    }
    let query_lower = query.to_lowercase();
    let mut matches = Vec::new();
    for (line_idx, line) in lines.iter().enumerate() {
        let text = line_plain_text(line);
        for (byte_start, byte_end) in find_line_matches(&text, &query_lower) {
            let col = text[..byte_start].chars().count();
            matches.push(SearchMatch {
                line: line_idx,
                byte_start,
                byte_end,
                col,
            });
        }
    }
    matches
}

fn inactive_match_style(theme: &Theme) -> Style {
    Style::default()
        .bg(theme.search_match_bg)
        .fg(theme.search_match_fg)
        .add_modifier(Modifier::UNDERLINED)
}

fn active_match_style(theme: &Theme) -> Style {
    Style::default()
        .bg(theme.search_active_bg)
        .fg(theme.search_active_fg)
        .add_modifier(Modifier::BOLD)
}

/// Highlights all matches from `search` inside `lines`, distinguishing the
/// active match from other matches while preserving original styles outside
/// matched ranges.
pub(crate) fn highlight_lines_for_search<'a>(
    lines: Vec<Line<'a>>,
    search: Option<&PaneSearchState>,
    theme: &Theme,
) -> Vec<Line<'a>> {
    let Some(search) = search.filter(|s| s.is_active() && !s.matches.is_empty()) else {
        return lines;
    };

    let inactive_style = inactive_match_style(theme);
    let active_style = active_match_style(theme);
    let mut match_cursor = 0usize;

    lines
        .into_iter()
        .enumerate()
        .map(|(line_idx, line)| {
            while match_cursor < search.matches.len()
                && search.matches[match_cursor].line < line_idx
            {
                match_cursor += 1;
            }
            let start_idx = match_cursor;
            while match_cursor < search.matches.len()
                && search.matches[match_cursor].line == line_idx
            {
                match_cursor += 1;
            }
            if start_idx == match_cursor {
                return line;
            }

            let line_matches = &search.matches[start_idx..match_cursor];
            let mut new_spans: Vec<Span<'a>> =
                Vec::with_capacity(line.spans.len() + line_matches.len() * 2);
            let mut span_start = 0usize;

            for span in line.spans {
                let text = span.content.as_ref();
                let span_end = span_start + text.len();
                let base_style = span.style;

                let has_overlap = line_matches
                    .iter()
                    .any(|m| m.byte_start < span_end && m.byte_end > span_start);
                if !has_overlap {
                    new_spans.push(span);
                    span_start = span_end;
                    continue;
                }

                let mut pos = span_start;
                for (offset_in_line, m) in line_matches.iter().enumerate() {
                    if m.byte_end <= pos || m.byte_start >= span_end {
                        continue;
                    }
                    let ov_start = m.byte_start.max(pos);
                    let ov_end = m.byte_end.min(span_end);
                    if ov_start > pos {
                        let rel_a = pos - span_start;
                        let rel_b = ov_start - span_start;
                        if text.is_char_boundary(rel_a) && text.is_char_boundary(rel_b) {
                            new_spans.push(Span::styled(text[rel_a..rel_b].to_owned(), base_style));
                        }
                    }
                    if ov_end > ov_start {
                        let rel_a = ov_start - span_start;
                        let rel_b = ov_end - span_start;
                        if text.is_char_boundary(rel_a) && text.is_char_boundary(rel_b) {
                            let is_active = start_idx + offset_in_line == search.active_match;
                            let style = if is_active {
                                active_style
                            } else {
                                inactive_style
                            };
                            new_spans.push(Span::styled(text[rel_a..rel_b].to_owned(), style));
                        }
                    }
                    pos = ov_end;
                }

                if pos < span_end {
                    let rel_a = pos - span_start;
                    if text.is_char_boundary(rel_a) {
                        new_spans.push(Span::styled(text[rel_a..].to_owned(), base_style));
                    }
                }
                span_start = span_end;
            }

            let mut highlighted = Line::from(new_spans);
            highlighted.style = line.style;
            highlighted.alignment = line.alignment;
            highlighted
        })
        .collect()
}

/// Appends the active search query and `[current/total]` match counter to a
/// right-hand pane title when a search query is active.
pub(crate) fn append_search_title<'a>(
    title: impl Into<Line<'a>>,
    search: Option<&PaneSearchState>,
    theme: &Theme,
) -> Line<'a> {
    let mut line = title.into();
    let Some(search) = search.filter(|s| s.is_active()) else {
        return line;
    };
    let query = sanitize_display(&search.query);
    let counter = search.counter_label();
    let badge_style = if search.matches.is_empty() {
        Style::default()
            .fg(theme.warning)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD)
    };
    line.spans
        .push(Span::styled(format!("/{query} {counter} "), badge_style));
    line
}
