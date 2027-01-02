//! Shared conflict-block parser and single-hunk replacement engine.
//!
//! Supports `undo-run`, `merge`, `rebase`, and stacked multi-sided conflict
//! blocks. All parsing and slicing operates on exact byte offsets so line
//! endings (`LF` vs `CRLF`) and surrounding manual edits remain byte-identical.

use std::fmt;
use std::ops::Range;

use crate::wc::merge;

use super::preview::{decimal_digits, push_merged_window};
use super::{
    contains_markers, strip_crlf, MarkerSet, MERGE_MARKERS, REBASE_MARKERS, UNDO_RUN_MARKERS,
};

/// Origin/format of a parsed conflict marker block on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictBlockKind {
    /// `ord undo --run` diff3 markers (`<<<<<<< current` ... `>>>>>>> before agent run`).
    UndoRun,
    /// `ord merge` diff3 markers (`<<<<<<< ours` ... `>>>>>>> theirs`).
    Merge,
    /// `ord rebase` / `ord duplicate` diff3 markers (`<<<<<<< ours (destination)` ... `>>>>>>> theirs (rebased)`).
    Rebase,
    /// Stacked multi-sided conflict block (`<<<<<<< conflict (N sides)` ... `>>>>>>> conflict ends`).
    StackedMulti,
}

impl ConflictBlockKind {
    /// Stable lowercase identifier for JSON serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UndoRun => "undo_run",
            Self::Merge => "merge",
            Self::Rebase => "rebase",
            Self::StackedMulti => "multi",
        }
    }
}

/// Side selector for replacing a single parsed conflict hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HunkSideSelector {
    /// Current / ours side (`adds[0]`).
    Current,
    /// Base / after-agent-run side (`bases[0]`).
    Base,
    /// Other / theirs / before-agent-run side (`adds[1]`).
    Other,
    /// Explicit 0-based added side index (`side-1` => `0`).
    AddIndex(usize),
    /// Explicit 0-based base side index (`base-1` => `0`).
    BaseIndex(usize),
    /// Keep both sides in order (current/ours followed by other/theirs; diff3 hunks only).
    Both,
}

impl HunkSideSelector {
    /// Human-readable label for diagnostics and user messages.
    pub fn display_for_kind(self, kind: ConflictBlockKind) -> String {
        match (kind, self) {
            (ConflictBlockKind::UndoRun, Self::Current) => "current".to_owned(),
            (ConflictBlockKind::UndoRun, Self::Base) => "after".to_owned(),
            (ConflictBlockKind::UndoRun, Self::Other) => "before".to_owned(),
            (ConflictBlockKind::Merge | ConflictBlockKind::Rebase, Self::Current) => {
                "ours".to_owned()
            }
            (ConflictBlockKind::Merge | ConflictBlockKind::Rebase, Self::Base) => "base".to_owned(),
            (ConflictBlockKind::Merge | ConflictBlockKind::Rebase, Self::Other) => {
                "theirs".to_owned()
            }
            (ConflictBlockKind::StackedMulti, Self::Current) => "side-1".to_owned(),
            (ConflictBlockKind::StackedMulti, Self::Base) => "base-1".to_owned(),
            (ConflictBlockKind::StackedMulti, Self::Other) => "side-2".to_owned(),
            (_, Self::AddIndex(idx)) => format!("side-{}", idx.saturating_add(1)),
            (_, Self::BaseIndex(idx)) => format!("base-{}", idx.saturating_add(1)),
            (_, Self::Both) => "both".to_owned(),
        }
    }
}

/// One selectable side inside a [`ParsedConflictHunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct HunkSection {
    selector: String,
    is_base: bool,
    ordinal: usize,
    byte_range: Range<usize>,
}

/// A validated conflict marker block parsed from UTF-8 text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConflictHunk {
    /// 1-based hunk index in document order.
    pub index: usize,
    /// Conflict marker dialect.
    pub kind: ConflictBlockKind,
    /// 1-based line number of the opening `<<<<<<<` marker.
    pub start_line: usize,
    /// 1-based line number of the closing `>>>>>>>` marker.
    pub end_line: usize,
    /// Byte offset of the start of the opening marker line.
    pub byte_start: usize,
    /// Byte offset immediately after the closing marker line (including its line ending).
    pub byte_end: usize,
    /// Canonical side names accepted for this hunk (e.g. `ours`, `base`, `theirs` or `side-1`, `base-1`).
    pub available_sides: Vec<String>,
    sections: Vec<HunkSection>,
}

impl ParsedConflictHunk {
    /// Returns the raw byte slice for `side` within the source `bytes` buffer,
    /// or `None` if this hunk does not contain that side (or for [`HunkSideSelector::Both`]).
    pub fn side_bytes<'a>(&self, bytes: &'a [u8], side: HunkSideSelector) -> Option<&'a [u8]> {
        let section = self.resolve_section(side)?;
        bytes.get(section.byte_range.clone())
    }

    fn side_not_available(&self, hunk_index: usize, side: HunkSideSelector) -> HunkError {
        HunkError::SideNotAvailable {
            hunk: hunk_index,
            side: side.display_for_kind(self.kind),
            available: self.available_sides.clone(),
        }
    }

    fn replacement_ranges(
        &self,
        hunk_index: usize,
        side: HunkSideSelector,
    ) -> Result<Vec<Range<usize>>, HunkError> {
        if side == HunkSideSelector::Both {
            if matches!(self.kind, ConflictBlockKind::StackedMulti) {
                return Err(self.side_not_available(hunk_index, side));
            }
            return match (
                self.resolve_section(HunkSideSelector::Current),
                self.resolve_section(HunkSideSelector::Other),
            ) {
                (Some(cur), Some(oth)) => Ok(vec![cur.byte_range.clone(), oth.byte_range.clone()]),
                _ => Err(self.side_not_available(hunk_index, side)),
            };
        }
        let section = self
            .resolve_section(side)
            .ok_or_else(|| self.side_not_available(hunk_index, side))?;
        Ok(vec![section.byte_range.clone()])
    }

    fn resolve_section(&self, side: HunkSideSelector) -> Option<&HunkSection> {
        match self.kind {
            ConflictBlockKind::UndoRun | ConflictBlockKind::Merge | ConflictBlockKind::Rebase => {
                let target = match side {
                    HunkSideSelector::Current | HunkSideSelector::AddIndex(0) => (false, 0),
                    HunkSideSelector::Base | HunkSideSelector::BaseIndex(0) => (true, 0),
                    HunkSideSelector::Other | HunkSideSelector::AddIndex(1) => (false, 1),
                    HunkSideSelector::AddIndex(_)
                    | HunkSideSelector::BaseIndex(_)
                    | HunkSideSelector::Both => return None,
                };
                self.sections
                    .iter()
                    .find(|s| s.is_base == target.0 && s.ordinal == target.1)
            }
            ConflictBlockKind::StackedMulti => {
                let target = match side {
                    HunkSideSelector::Current => (false, 0),
                    HunkSideSelector::Base => (true, 0),
                    HunkSideSelector::Other => (false, 1),
                    HunkSideSelector::AddIndex(idx) => (false, idx),
                    HunkSideSelector::BaseIndex(idx) => (true, idx),
                    HunkSideSelector::Both => return None,
                };
                self.sections
                    .iter()
                    .find(|s| s.is_base == target.0 && s.ordinal == target.1)
            }
        }
    }
}

/// Result of replacing a single hunk in a conflicted text buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkReplacement {
    /// Updated file bytes with only the targeted hunk replaced.
    pub bytes: Vec<u8>,
    /// Metadata of the hunk that was replaced.
    pub hunk: ParsedConflictHunk,
    /// Number of remaining parsed conflict hunks after replacement.
    pub remaining_hunks: usize,
    /// Whether any Ordinality conflict marker lines remain anywhere in `bytes`.
    pub has_remaining_markers: bool,
}

/// Result of replacing one or more consecutive hunks starting at a 1-based index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkHunkReplacement {
    /// Updated file bytes with all targeted hunks replaced.
    pub bytes: Vec<u8>,
    /// Number of hunks replaced in this operation.
    pub replaced_hunks: usize,
    /// Number of remaining parsed conflict hunks after replacement.
    pub remaining_hunks: usize,
    /// Whether any Ordinality conflict marker lines remain anywhere in `bytes`.
    pub has_remaining_markers: bool,
}

/// Fail-closed error returned by [`parse_conflict_hunks`] and [`replace_conflict_hunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HunkError {
    /// Input is binary (contains NUL) or invalid UTF-8.
    NotUtf8Text,
    /// A second opening conflict marker appeared inside an unclosed conflict block.
    NestedMarker {
        /// 1-based line number of the nested marker.
        line: usize,
    },
    /// Malformed, out-of-order, mismatched, stray, or unclosed conflict marker.
    MalformedMarker {
        /// 1-based line number where the malformed marker was detected.
        line: usize,
        /// Human-readable description of the marker violation.
        detail: String,
    },
    /// Requested 1-based hunk index does not exist in the current file.
    HunkOutOfRange {
        /// Requested 1-based hunk index.
        requested: usize,
        /// Total valid hunks currently present in the file.
        available: usize,
    },
    /// Requested side is not present in the targeted hunk.
    SideNotAvailable {
        /// Targeted 1-based hunk index.
        hunk: usize,
        /// Requested side name.
        side: String,
        /// Sides available in this hunk.
        available: Vec<String>,
    },
}

impl fmt::Display for HunkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUtf8Text => write!(
                f,
                "cannot parse conflict hunks: file is not valid UTF-8 text"
            ),
            Self::NestedMarker { line } => write!(
                f,
                "nested conflict marker at line {line}; fix the markers manually and refresh"
            ),
            Self::MalformedMarker { line, detail } => write!(
                f,
                "malformed conflict markers at line {line}: {detail}; refresh and inspect with 'ord resolve --show'"
            ),
            Self::HunkOutOfRange {
                requested,
                available,
            } => {
                if *requested == 0 {
                    write!(f, "--hunk is 1-based and must be at least 1")
                } else if *available == 0 {
                    write!(
                        f,
                        "hunk {requested} is out of range: no conflict hunks remain on disk; refresh or run 'ord resolve --mark-resolved -- <path>'"
                    )
                } else {
                    let word = if *available == 1 { "hunk" } else { "hunks" };
                    write!(
                        f,
                        "hunk {requested} is out of range (only {available} conflict {word} found on disk); refresh and inspect with 'ord resolve --show'"
                    )
                }
            }
            Self::SideNotAvailable {
                hunk,
                side,
                available,
            } => write!(
                f,
                "side '{side}' is not available in hunk {hunk} (available: {})",
                available.join(", ")
            ),
        }
    }
}

impl std::error::Error for HunkError {}

#[derive(Debug, Clone, Copy)]
enum OpenMarker {
    Diff3 {
        kind: ConflictBlockKind,
        markers: MarkerSet,
    },
    StackedMulti {
        expected_sides: usize,
    },
}

fn match_open_marker(trimmed: &[u8]) -> Option<OpenMarker> {
    for (kind, markers) in [
        (ConflictBlockKind::UndoRun, UNDO_RUN_MARKERS),
        (ConflictBlockKind::Merge, MERGE_MARKERS),
        (ConflictBlockKind::Rebase, REBASE_MARKERS),
    ] {
        if trimmed == markers.current {
            return Some(OpenMarker::Diff3 { kind, markers });
        }
    }
    if let Some(rest) = trimmed.strip_prefix(b"<<<<<<< conflict (")
        && let Some(num_bytes) = rest.strip_suffix(b" sides)")
        && let Ok(num_str) = std::str::from_utf8(num_bytes)
        && !num_str.starts_with('0')
        && let Ok(expected_sides) = num_str.parse::<usize>()
        && expected_sides >= 1
    {
        return Some(OpenMarker::StackedMulti { expected_sides });
    }
    None
}

fn parse_multi_section_marker(trimmed: &[u8]) -> Option<(bool, usize)> {
    if let Some(rest) = trimmed.strip_prefix(b"+++++++ side ")
        && let Ok(num_str) = std::str::from_utf8(rest)
        && !num_str.starts_with('0')
        && let Ok(n) = num_str.parse::<usize>()
        && let Some(idx) = n.checked_sub(1)
    {
        return Some((false, idx));
    }
    if let Some(rest) = trimmed.strip_prefix(b"------- base ")
        && let Ok(num_str) = std::str::from_utf8(rest)
        && !num_str.starts_with('0')
        && let Ok(n) = num_str.parse::<usize>()
        && let Some(idx) = n.checked_sub(1)
    {
        return Some((true, idx));
    }
    None
}

fn is_any_non_open_conflict_marker(trimmed: &[u8]) -> bool {
    if trimmed == b">>>>>>> conflict ends" || parse_multi_section_marker(trimmed).is_some() {
        return true;
    }
    for set in [UNDO_RUN_MARKERS, MERGE_MARKERS, REBASE_MARKERS] {
        if trimmed == set.base || trimmed == set.other || trimmed == set.end {
            return true;
        }
    }
    false
}

#[derive(Debug)]
enum ActiveBlock {
    Diff3 {
        kind: ConflictBlockKind,
        markers: MarkerSet,
        start_line: usize,
        byte_start: usize,
        current_start: usize,
        current_end: Option<usize>,
        base_start: Option<usize>,
        base_end: Option<usize>,
        other_start: Option<usize>,
    },
    StackedMulti {
        start_line: usize,
        byte_start: usize,
        expected_sides: usize,
        sections: Vec<HunkSection>,
        active_section: Option<(bool, usize, usize)>,
    },
}

/// Parses all conflict marker blocks from `bytes` with strict fail-closed validation.
///
/// Supports `undo-run`, `merge`, `rebase`, and stacked multi-sided conflict blocks.
/// Refuses nested markers, mismatched closing markers, out-of-order separators,
/// stray conflict markers outside a block, and unclosed conflict blocks.
pub fn parse_conflict_hunks(bytes: &[u8]) -> Result<Vec<ParsedConflictHunk>, HunkError> {
    if !merge::is_utf8_text(bytes) {
        return Err(HunkError::NotUtf8Text);
    }

    let mut hunks = Vec::new();
    let mut active: Option<ActiveBlock> = None;
    let mut offset = 0usize;

    for (line_idx, raw_line) in merge::split_lines(bytes).into_iter().enumerate() {
        let line_no = line_idx.saturating_add(1);
        let line_start = offset;
        let line_end = offset.saturating_add(raw_line.len());
        offset = line_end;
        let trimmed = strip_crlf(raw_line);

        if let Some(open) = match_open_marker(trimmed) {
            if active.is_some() {
                return Err(HunkError::NestedMarker { line: line_no });
            }
            active = Some(match open {
                OpenMarker::Diff3 { kind, markers } => ActiveBlock::Diff3 {
                    kind,
                    markers,
                    start_line: line_no,
                    byte_start: line_start,
                    current_start: line_end,
                    current_end: None,
                    base_start: None,
                    base_end: None,
                    other_start: None,
                },
                OpenMarker::StackedMulti { expected_sides } => ActiveBlock::StackedMulti {
                    start_line: line_no,
                    byte_start: line_start,
                    expected_sides,
                    sections: Vec::new(),
                    active_section: None,
                },
            });
            continue;
        }

        match active.as_mut() {
            None => {
                if is_any_non_open_conflict_marker(trimmed) {
                    return Err(HunkError::MalformedMarker {
                        line: line_no,
                        detail: "unexpected conflict marker outside an open conflict block"
                            .to_owned(),
                    });
                }
            }
            Some(ActiveBlock::Diff3 {
                kind,
                markers,
                start_line,
                byte_start,
                current_start,
                current_end,
                base_start,
                base_end,
                other_start,
            }) => {
                if trimmed == markers.base {
                    if base_start.is_some() || other_start.is_some() {
                        return Err(HunkError::MalformedMarker {
                            line: line_no,
                            detail: "unexpected base separator in conflict block".to_owned(),
                        });
                    }
                    *current_end = Some(line_start);
                    *base_start = Some(line_end);
                } else if trimmed == markers.other {
                    if other_start.is_some() {
                        return Err(HunkError::MalformedMarker {
                            line: line_no,
                            detail: "duplicate '=======' separator in conflict block".to_owned(),
                        });
                    }
                    if base_start.is_some() {
                        *base_end = Some(line_start);
                    } else {
                        *current_end = Some(line_start);
                    }
                    *other_start = Some(line_end);
                } else if trimmed == markers.end {
                    let Some(oth_start) = *other_start else {
                        return Err(HunkError::MalformedMarker {
                            line: line_no,
                            detail: "closing conflict marker before '=======' separator".to_owned(),
                        });
                    };
                    let cur_end = current_end.unwrap_or(line_start);
                    let (cur_label, base_label, oth_label) = match kind {
                        ConflictBlockKind::UndoRun => ("current", "after", "before"),
                        ConflictBlockKind::Merge | ConflictBlockKind::Rebase => {
                            ("ours", "base", "theirs")
                        }
                        ConflictBlockKind::StackedMulti => ("side-1", "base-1", "side-2"),
                    };
                    let mut sections = Vec::with_capacity(3);
                    let mut available_sides = Vec::with_capacity(3);
                    sections.push(HunkSection {
                        selector: cur_label.to_owned(),
                        is_base: false,
                        ordinal: 0,
                        byte_range: *current_start..cur_end,
                    });
                    available_sides.push(cur_label.to_owned());
                    if let (Some(b_start), Some(b_end)) = (*base_start, *base_end) {
                        sections.push(HunkSection {
                            selector: base_label.to_owned(),
                            is_base: true,
                            ordinal: 0,
                            byte_range: b_start..b_end,
                        });
                        available_sides.push(base_label.to_owned());
                    }
                    sections.push(HunkSection {
                        selector: oth_label.to_owned(),
                        is_base: false,
                        ordinal: 1,
                        byte_range: oth_start..line_start,
                    });
                    available_sides.push(oth_label.to_owned());

                    let hunk_index = hunks.len().saturating_add(1);
                    hunks.push(ParsedConflictHunk {
                        index: hunk_index,
                        kind: *kind,
                        start_line: *start_line,
                        end_line: line_no,
                        byte_start: *byte_start,
                        byte_end: line_end,
                        available_sides,
                        sections,
                    });
                    active = None;
                } else if is_any_non_open_conflict_marker(trimmed) {
                    return Err(HunkError::MalformedMarker {
                        line: line_no,
                        detail: "mismatched conflict marker inside diff3 block".to_owned(),
                    });
                }
            }
            Some(ActiveBlock::StackedMulti {
                start_line,
                byte_start,
                expected_sides,
                sections,
                active_section,
            }) => {
                if let Some((is_base, ordinal)) = parse_multi_section_marker(trimmed) {
                    if let Some((prev_is_base, prev_ord, prev_start)) = active_section.take() {
                        let selector = if prev_is_base {
                            format!("base-{}", prev_ord.saturating_add(1))
                        } else {
                            format!("side-{}", prev_ord.saturating_add(1))
                        };
                        sections.push(HunkSection {
                            selector,
                            is_base: prev_is_base,
                            ordinal: prev_ord,
                            byte_range: prev_start..line_start,
                        });
                    }
                    *active_section = Some((is_base, ordinal, line_end));
                } else if trimmed == b">>>>>>> conflict ends" {
                    if let Some((prev_is_base, prev_ord, prev_start)) = active_section.take() {
                        let selector = if prev_is_base {
                            format!("base-{}", prev_ord.saturating_add(1))
                        } else {
                            format!("side-{}", prev_ord.saturating_add(1))
                        };
                        sections.push(HunkSection {
                            selector,
                            is_base: prev_is_base,
                            ordinal: prev_ord,
                            byte_range: prev_start..line_start,
                        });
                    }
                    let add_count = sections.iter().filter(|s| !s.is_base).count();
                    if sections.is_empty() || add_count != *expected_sides {
                        return Err(HunkError::MalformedMarker {
                            line: line_no,
                            detail: format!(
                                "stacked conflict declared {expected_sides} side(s) but found {add_count}"
                            ),
                        });
                    }
                    let available_sides = sections.iter().map(|s| s.selector.clone()).collect();
                    let hunk_index = hunks.len().saturating_add(1);
                    hunks.push(ParsedConflictHunk {
                        index: hunk_index,
                        kind: ConflictBlockKind::StackedMulti,
                        start_line: *start_line,
                        end_line: line_no,
                        byte_start: *byte_start,
                        byte_end: line_end,
                        available_sides,
                        sections: std::mem::take(sections),
                    });
                    active = None;
                } else if is_any_non_open_conflict_marker(trimmed) {
                    return Err(HunkError::MalformedMarker {
                        line: line_no,
                        detail: "unexpected diff3 marker inside stacked multi-sided conflict block"
                            .to_owned(),
                    });
                }
            }
        }
    }

    if let Some(unclosed) = active {
        let start_line = match unclosed {
            ActiveBlock::Diff3 { start_line, .. }
            | ActiveBlock::StackedMulti { start_line, .. } => start_line,
        };
        return Err(HunkError::MalformedMarker {
            line: start_line,
            detail: "unclosed conflict block at end of file".to_owned(),
        });
    }

    Ok(hunks)
}

/// Replaces only the 1-based `hunk_index` conflict block in `bytes` with `side`.
///
/// Preserves all bytes outside the targeted marker block verbatim (including
/// `LF`/`CRLF` line endings and any manual edits between hunks).
pub fn replace_conflict_hunk(
    bytes: &[u8],
    hunk_index: usize,
    side: HunkSideSelector,
) -> Result<HunkReplacement, HunkError> {
    let hunks = parse_conflict_hunks(bytes)?;
    let Some(hunk) = hunk_index
        .checked_sub(1)
        .and_then(|idx| hunks.get(idx))
        .cloned()
    else {
        return Err(HunkError::HunkOutOfRange {
            requested: hunk_index,
            available: hunks.len(),
        });
    };
    let replacement_ranges = hunk.replacement_ranges(hunk_index, side)?;
    let prefix = bytes.get(..hunk.byte_start).unwrap_or(&[]);
    let suffix = bytes.get(hunk.byte_end..).unwrap_or(&[]);
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(prefix);
    for range in replacement_ranges {
        if let Some(slice) = bytes.get(range) {
            out.extend_from_slice(slice);
        }
    }
    out.extend_from_slice(suffix);
    Ok(HunkReplacement {
        has_remaining_markers: contains_markers(&out),
        bytes: out,
        hunk,
        remaining_hunks: hunks.len().saturating_sub(1),
    })
}

/// Replaces every conflict hunk from the 1-based `start_hunk_index` through the
/// end of `bytes` with `side`.
///
/// Fails closed with [`HunkError::SideNotAvailable`] if any targeted hunk lacks
/// `side`, without producing partial output. Preserves all bytes before
/// `start_hunk_index`, between hunks, and after the final hunk verbatim.
pub fn replace_remaining_conflict_hunks(
    bytes: &[u8],
    start_hunk_index: usize,
    side: HunkSideSelector,
) -> Result<BulkHunkReplacement, HunkError> {
    let hunks = parse_conflict_hunks(bytes)?;
    let Some((start_offset, targeted)) = start_hunk_index
        .checked_sub(1)
        .and_then(|off| hunks.get(off..).filter(|s| !s.is_empty()).map(|s| (off, s)))
    else {
        return Err(HunkError::HunkOutOfRange {
            requested: start_hunk_index,
            available: hunks.len(),
        });
    };

    let mut planned = Vec::with_capacity(targeted.len());
    for hunk in targeted {
        let ranges = hunk.replacement_ranges(hunk.index, side)?;
        planned.push((hunk, ranges));
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut cursor = 0usize;
    for (hunk, ranges) in &planned {
        if let Some(gap) = bytes.get(cursor..hunk.byte_start) {
            out.extend_from_slice(gap);
        }
        for range in ranges {
            if let Some(slice) = bytes.get(range.clone()) {
                out.extend_from_slice(slice);
            }
        }
        cursor = hunk.byte_end;
    }
    if let Some(tail) = bytes.get(cursor..) {
        out.extend_from_slice(tail);
    }

    Ok(BulkHunkReplacement {
        has_remaining_markers: contains_markers(&out),
        bytes: out,
        replaced_hunks: planned.len(),
        remaining_hunks: start_offset,
    })
}

/// Renders a bounded, line-numbered preview around a single 1-based hunk from `bytes`.
pub fn format_bounded_hunk_preview(
    bytes: &[u8],
    hunk_index: usize,
    context_lines: usize,
) -> Result<String, HunkError> {
    let hunks = parse_conflict_hunks(bytes)?;
    let Some(hunk) = hunk_index.checked_sub(1).and_then(|idx| hunks.get(idx)) else {
        return Err(HunkError::HunkOutOfRange {
            requested: hunk_index,
            available: hunks.len(),
        });
    };
    let lines = merge::split_lines(bytes);
    let win_start = hunk
        .start_line
        .saturating_sub(1)
        .saturating_sub(context_lines);
    let win_end = hunk.end_line.saturating_add(context_lines).min(lines.len());
    let num_width = decimal_digits(win_end.max(1));
    let mut out = format!(
        "@@ hunk {}/{} (lines {}-{}) @@\n",
        hunk.index,
        hunks.len(),
        hunk.start_line,
        hunk.end_line
    );
    if let Some(slice) = lines.get(win_start..win_end) {
        for (offset, line) in slice.iter().enumerate() {
            let line_no = win_start.saturating_add(offset).saturating_add(1);
            let escaped = crate::display::escape(strip_crlf(line));
            out.push_str(&format!("{line_no:>num_width$} | {escaped}\n"));
        }
    }
    Ok(out)
}

/// Renders a bounded preview of all currently parsed on-disk hunks for `ord resolve --show`.
///
/// Returns `None` if `bytes` has no valid hunks or fails marker validation.
pub fn format_bounded_on_disk_preview(bytes: &[u8], context_lines: usize) -> Option<String> {
    let hunks = parse_conflict_hunks(bytes).ok()?;
    let lines = merge::split_lines(bytes);
    if lines.is_empty() {
        return Some(String::new());
    }
    if hunks.is_empty() {
        return Some("(no conflict markers remaining on disk)\n".to_owned());
    }
    let mut windows = Vec::new();
    for hunk in &hunks {
        let win_start = hunk
            .start_line
            .saturating_sub(1)
            .saturating_sub(context_lines);
        let win_end = hunk.end_line.saturating_add(context_lines).min(lines.len());
        push_merged_window(&mut windows, win_start, win_end);
    }
    let max_line_no = windows
        .iter()
        .map(|&(_, end)| end)
        .max()
        .unwrap_or(lines.len())
        .max(1);
    let num_width = decimal_digits(max_line_no);
    let mut out = String::new();
    let mut prev_end = 0usize;
    for (win_start, win_end) in windows {
        if win_start > prev_end {
            out.push_str("...\n");
        }
        let start_line = win_start.saturating_add(1);
        out.push_str(&format!("@@ lines {start_line}-{win_end} @@\n"));
        if let Some(slice) = lines.get(win_start..win_end) {
            for (offset, line) in slice.iter().enumerate() {
                let line_no = start_line.saturating_add(offset);
                let escaped = crate::display::escape(strip_crlf(line));
                out.push_str(&format!("{line_no:>num_width$} | {escaped}\n"));
            }
        }
        prev_end = win_end;
    }
    if prev_end < lines.len() {
        out.push_str("...\n");
    }
    Some(out)
}
