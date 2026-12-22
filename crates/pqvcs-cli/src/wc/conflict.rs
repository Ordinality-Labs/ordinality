//! Conflict files written by checkout (Requirement 9.10; design.md,
//! "Conflict files").
//!
//! A Tree_Entry of kind conflict points at a Conflict object with three
//! sides. Checkout writes one file for it:
//!
//! - **Text,** when every present side is a file or symlink whose content is
//!   valid UTF-8 without a zero byte: hunk-level diff3 conflict markers
//!   wrapping only conflicting hunks (falling back to whole-file markers when
//!   any side is absent or a recorded conflict has no overlapping line hunks).
//! - **Binary,** otherwise: the current side's content, or no file at all
//!   when the current side is absent.
//!
//! The written content's Object_ID goes into WC_State, which is how Snapshot
//! tells an untouched conflict file from a resolved one (Requirement 8.10).

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{
    Conflict, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::merge::{self, MergeOutcome};

/// The line that opens the current side (undo-run origin).
pub const CURRENT_MARKER: &[u8] = b"<<<<<<< current\n";
/// The line that opens the base side (undo-run origin).
pub const BASE_MARKER: &[u8] = b"||||||| after agent run\n";
/// The line that opens the other side.
pub const OTHER_MARKER: &[u8] = b"=======\n";
/// The line that ends the conflict (undo-run origin).
pub const END_MARKER: &[u8] = b">>>>>>> before agent run\n";

/// Diff3 marker lines for a specific [`ConflictOrigin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerSet {
    /// Line opening the current/ours side.
    pub current: &'static [u8],
    /// Line opening the base side.
    pub base: &'static [u8],
    /// Line separating base from other/theirs.
    pub other: &'static [u8],
    /// Line closing the conflict block.
    pub end: &'static [u8],
}

/// Marker set for `ord undo --run` conflicts.
pub const UNDO_RUN_MARKERS: MarkerSet = MarkerSet {
    current: CURRENT_MARKER,
    base: BASE_MARKER,
    other: OTHER_MARKER,
    end: END_MARKER,
};

/// Marker set for `ord merge` conflicts.
pub const MERGE_MARKERS: MarkerSet = MarkerSet {
    current: b"<<<<<<< ours\n",
    base: b"||||||| base\n",
    other: OTHER_MARKER,
    end: b">>>>>>> theirs\n",
};

/// Marker set for `ord rebase` and `ord duplicate` conflicts.
pub const REBASE_MARKERS: MarkerSet = MarkerSet {
    current: b"<<<<<<< ours (destination)\n",
    base: b"||||||| base\n",
    other: OTHER_MARKER,
    end: b">>>>>>> theirs (rebased)\n",
};

/// Returns the diff3 [`MarkerSet`] appropriate for `origin`.
pub fn markers_for_origin(origin: ConflictOrigin) -> MarkerSet {
    match origin {
        ConflictOrigin::UndoRun => UNDO_RUN_MARKERS,
        ConflictOrigin::Merge => MERGE_MARKERS,
        ConflictOrigin::Rebase => REBASE_MARKERS,
    }
}

/// Human-readable `(current, base, other)` side labels for `origin`.
pub fn side_labels(origin: ConflictOrigin) -> (&'static str, &'static str, &'static str) {
    match origin {
        ConflictOrigin::UndoRun => ("current", "after", "before"),
        ConflictOrigin::Merge | ConflictOrigin::Rebase => ("ours", "base", "theirs"),
    }
}

/// Short human-readable origin name, or `None` for the default `UndoRun` origin.
pub fn origin_label(origin: ConflictOrigin) -> Option<&'static str> {
    match origin {
        ConflictOrigin::UndoRun => None,
        ConflictOrigin::Merge => Some("merge"),
        ConflictOrigin::Rebase => Some("rebase"),
    }
}

/// Whether `bytes` is a text file (valid UTF-8 without NUL bytes) that
/// contains any Ordinality conflict marker line.
pub fn contains_markers(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    const ALL_SETS: [MarkerSet; 3] = [UNDO_RUN_MARKERS, MERGE_MARKERS, REBASE_MARKERS];
    text.lines().any(|line| {
        let line_bytes = line.as_bytes();
        let is_stacked_multi = (line_bytes.starts_with(b"<<<<<<< conflict (")
            && line_bytes.ends_with(b" sides)"))
            || line_bytes == b">>>>>>> conflict ends"
            || line_bytes.starts_with(b"+++++++ side ")
            || line_bytes.starts_with(b"------- base ");
        is_stacked_multi
            || ALL_SETS.iter().any(|set| {
                [set.current, set.base, set.other, set.end]
                    .iter()
                    .any(|marker| {
                        let trimmed = marker.strip_suffix(b"\n").unwrap_or(marker);
                        line_bytes == trimmed
                    })
            })
    })
}

/// One side's content as far as a conflict file cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    /// The path is absent on this side.
    Absent,
    /// A file, executable file or symlink with these bytes (a symlink's
    /// bytes are its target).
    Bytes(Vec<u8>),
    /// A directory: present, but with no file content to show.
    Opaque,
}

impl Side {
    /// Reads a Conflict side's content from the Object_Store.
    pub fn load(store: &dyn ObjectStore, side: &ConflictSide) -> Result<Self, CliError> {
        match (side.kind, &side.target) {
            (Some(EntryKind::File | EntryKind::Executable | EntryKind::Symlink), Some(target)) => {
                Ok(Self::Bytes(read_file(store, target)?))
            }
            (Some(_), Some(_)) => Ok(Self::Opaque),
            _ => Ok(Self::Absent),
        }
    }

    /// Whether this side can go between text markers: absent, or bytes that
    /// are valid UTF-8 without a zero byte.
    fn is_text(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Bytes(b) => merge::is_utf8_text(b),
            Self::Opaque => false,
        }
    }
}

/// The content of the conflict file for these sides, or `None` when no file
/// is written (a binary conflict whose current side is absent or a
/// directory).
///
/// When all three sides are present UTF-8 text without NUL bytes and have at
/// least one overlapping conflicting hunk, diff3 markers are emitted only
/// around the conflicting hunks while shared context lines appear once.
/// When any side is absent or a recorded conflict has no overlapping text
/// hunks (for example, a file-mode mismatch), whole-file markers are emitted.
///
/// Each side's bytes inside a marker block are followed by a line feed when
/// they don't already end in one, so every marker starts a line.
pub fn render_sides(current: &Side, base: &Side, other: &Side) -> Option<Vec<u8>> {
    render_sides_for_origin(ConflictOrigin::UndoRun, current, base, other)
}

/// Renders conflict content using marker labels appropriate for `origin`.
pub fn render_sides_for_origin(
    origin: ConflictOrigin,
    current: &Side,
    base: &Side,
    other: &Side,
) -> Option<Vec<u8>> {
    if !(current.is_text() && base.is_text() && other.is_text()) {
        return match current {
            Side::Bytes(b) => Some(b.clone()),
            Side::Absent | Side::Opaque => None,
        };
    }
    let markers = markers_for_origin(origin);
    if let (Side::Bytes(cur), Side::Bytes(b), Side::Bytes(oth)) = (current, base, other) {
        if let MergeOutcome::Conflict {
            bytes: rendered, ..
        } = merge::merge_text_with_markers(cur, b, oth, markers)
        {
            return Some(rendered);
        }
    }
    render_whole_file(current, base, other, markers)
}

fn render_whole_file(
    current: &Side,
    base: &Side,
    other: &Side,
    markers: MarkerSet,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (marker, side) in [
        (markers.current, current),
        (markers.base, base),
        (markers.other, other),
    ] {
        out.extend_from_slice(marker);
        if let Side::Bytes(b) = side {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
    }
    out.extend_from_slice(markers.end);
    Some(out)
}

/// The content of the conflict file for `conflict`, reading its sides from
/// `store` (Requirement 9.10). `None` when no file is written.
pub fn render(store: &dyn ObjectStore, conflict: &Conflict) -> Result<Option<Vec<u8>>, CliError> {
    render_multi(store, &MultiConflict::from_v1(conflict))
}

/// Renders a 3-term or multi-sided [`MultiConflict`].
///
/// - For 3-term conflicts (`adds.len() == 2 && bases.len() == 1`), delegates to
///   [`render_sides_for_origin`] for standard hunk-level diff3 rendering.
/// - For multi-sided conflicts (`adds.len() > 2`), emits stacked diff3 markers
///   when every present side is valid UTF-8 text without NUL bytes, and falls
///   back to the first added side's raw bytes (or `None` when absent/opaque)
///   for binary or directory conflicts.
pub fn render_multi(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
) -> Result<Option<Vec<u8>>, CliError> {
    let loaded_bases = conflict
        .bases
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let loaded_adds = conflict
        .adds
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;

    if let ([base], [current, other]) = (loaded_bases.as_slice(), loaded_adds.as_slice()) {
        return Ok(render_sides_for_origin(
            conflict.origin,
            current,
            base,
            other,
        ));
    }

    let all_text = loaded_bases.iter().all(Side::is_text) && loaded_adds.iter().all(Side::is_text);
    if !all_text {
        return Ok(match loaded_adds.first() {
            Some(Side::Bytes(b)) => Some(b.clone()),
            _ => None,
        });
    }

    Ok(Some(render_stacked_multi(&loaded_bases, &loaded_adds)))
}

fn render_stacked_multi(bases: &[Side], adds: &[Side]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("<<<<<<< conflict ({} sides)\n", adds.len()).as_bytes());
    for (idx, add) in adds.iter().enumerate() {
        let side_num = idx.saturating_add(1);
        out.extend_from_slice(format!("+++++++ side {side_num}\n").as_bytes());
        if let Side::Bytes(b) = add {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
        if let Some(base) = bases.get(idx) {
            out.extend_from_slice(format!("------- base {side_num}\n").as_bytes());
            if let Side::Bytes(b) = base {
                out.extend_from_slice(b);
                if !b.is_empty() && !b.ends_with(b"\n") {
                    out.push(b'\n');
                }
            }
        }
    }
    out.extend_from_slice(b">>>>>>> conflict ends\n");
    out
}

/// High-level classification of a [`Conflict`] for inspection and user guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Every present side is a UTF-8 file or symlink without NUL bytes;
    /// checkout writes editable conflict markers.
    Text,
    /// At least one side is non-text binary content and `current` is present;
    /// checkout writes only the raw `current` bytes.
    Binary,
    /// At least one side is a directory.
    Directory,
    /// Non-text conflict with `current` absent (or all sides absent);
    /// checkout writes no file.
    Absent,
}

impl ConflictKind {
    /// Short human-readable label for CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Directory => "directory",
            Self::Absent => "absent",
        }
    }

    /// Whether checkout writes editable text conflict markers for this conflict.
    pub fn is_text(self) -> bool {
        matches!(self, Self::Text)
    }
}

/// Human-readable summary of one [`ConflictSide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideSummary {
    /// The entry kind label (`file`, `executable`, `symlink`, `directory`, `submodule`, `absent`).
    pub kind_name: &'static str,
    /// Size or entry-count detail when present.
    pub detail: Option<String>,
}

impl SideSummary {
    /// Renders this side with its size/entry-count detail for `ord resolve --list`.
    pub fn render_detailed(&self) -> String {
        match &self.detail {
            Some(detail) => format!("{} ({detail})", self.kind_name),
            None => self.kind_name.to_owned(),
        }
    }
}

/// Summary of a [`Conflict`] or [`MultiConflict`], its kind, and its sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictSummary {
    /// Why this conflict was recorded.
    pub origin: ConflictOrigin,
    /// High-level conflict type.
    pub kind: ConflictKind,
    /// Number of conflicting hunks for text conflicts, or `None` for non-text conflicts.
    pub hunk_count: Option<usize>,
    /// The `current` / `ours` side (`adds[0]`).
    pub current: SideSummary,
    /// The `after` / `base` side (`bases[0]`).
    pub after: SideSummary,
    /// The `before` / `theirs` side (`adds[1]`).
    pub before: SideSummary,
    /// All base (removed) terms in order.
    pub bases: Vec<SideSummary>,
    /// All added (positive) terms in order.
    pub adds: Vec<SideSummary>,
}

impl ConflictSummary {
    /// Returns `true` when this summary describes a multi-sided conflict with
    /// more than two added sides.
    pub fn is_multi_sided(&self) -> bool {
        self.adds.len() > 2
    }
}

fn entry_kind_name(kind: Option<EntryKind>) -> &'static str {
    match kind {
        None => "absent",
        Some(EntryKind::File) => "file",
        Some(EntryKind::Executable) => "executable",
        Some(EntryKind::Symlink) => "symlink",
        Some(EntryKind::Directory) => "directory",
        Some(EntryKind::Submodule) => "submodule",
        Some(EntryKind::Conflict) => "conflict",
    }
}

fn classify_loaded_multi(
    conflict: &MultiConflict,
    loaded_bases: &[Side],
    loaded_adds: &[Side],
) -> ConflictKind {
    if conflict
        .bases
        .iter()
        .chain(conflict.adds.iter())
        .any(|s| s.kind == Some(EntryKind::Directory))
    {
        return ConflictKind::Directory;
    }
    let all_absent = loaded_bases
        .iter()
        .chain(loaded_adds.iter())
        .all(|s| matches!(s, Side::Absent));
    if all_absent {
        return ConflictKind::Absent;
    }
    if loaded_bases.iter().all(Side::is_text) && loaded_adds.iter().all(Side::is_text) {
        return ConflictKind::Text;
    }
    if !matches!(loaded_adds.first(), Some(Side::Bytes(_))) {
        return ConflictKind::Absent;
    }
    ConflictKind::Binary
}

fn summarize_side(
    store: &dyn ObjectStore,
    side: &ConflictSide,
    loaded: &Side,
) -> Result<SideSummary, CliError> {
    let kind_name = entry_kind_name(side.kind);
    let detail = match (side.kind, &side.target, loaded) {
        (Some(EntryKind::File | EntryKind::Executable | EntryKind::Symlink), _, Side::Bytes(b)) => {
            let len = b.len();
            Some(format!("{len} {}", if len == 1 { "byte" } else { "bytes" }))
        }
        (Some(EntryKind::Directory), Some(target), _) => {
            let tree = Tree::decode(&store.get(target)?).map_err(KernelError::from)?;
            let count = tree.entries().len();
            Some(format!(
                "{count} {}",
                if count == 1 { "entry" } else { "entries" }
            ))
        }
        _ => None,
    };
    Ok(SideSummary { kind_name, detail })
}

/// Classifies `conflict` into text, binary, directory, or absent.
pub fn classify(store: &dyn ObjectStore, conflict: &Conflict) -> Result<ConflictKind, CliError> {
    classify_multi(store, &MultiConflict::from_v1(conflict))
}

/// Classifies a 3-term or multi-sided [`MultiConflict`].
pub fn classify_multi(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
) -> Result<ConflictKind, CliError> {
    let loaded_bases = conflict
        .bases
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let loaded_adds = conflict
        .adds
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(classify_loaded_multi(conflict, &loaded_bases, &loaded_adds))
}

fn compute_hunk_count(
    kind: ConflictKind,
    origin: ConflictOrigin,
    current: &Side,
    base: &Side,
    other: &Side,
) -> Option<usize> {
    if !kind.is_text() {
        return None;
    }
    if let (Side::Bytes(cur), Side::Bytes(b), Side::Bytes(oth)) = (current, base, other) {
        let markers = markers_for_origin(origin);
        return match merge::merge_text_with_markers(cur, b, oth, markers) {
            MergeOutcome::Conflict { hunks, .. } => Some(hunks),
            // Whole-file fallback (for example, a file-mode mismatch with identical text).
            MergeOutcome::Clean(_) => Some(1),
        };
    }
    // Absent side in a text conflict renders as a single whole-file conflict block.
    Some(1)
}

/// Summarizes `conflict` for `ord resolve --list` and `ord status`.
pub fn summarize(
    store: &dyn ObjectStore,
    conflict: &Conflict,
) -> Result<ConflictSummary, CliError> {
    summarize_multi(store, &MultiConflict::from_v1(conflict))
}

/// Summarizes a 3-term or multi-sided [`MultiConflict`] for `ord resolve --list`
/// and `ord status`.
pub fn summarize_multi(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
) -> Result<ConflictSummary, CliError> {
    let loaded_bases = conflict
        .bases
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let loaded_adds = conflict
        .adds
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let kind = classify_loaded_multi(conflict, &loaded_bases, &loaded_adds);
    let hunk_count = if !kind.is_text() {
        None
    } else if conflict.is_multi_sided() {
        Some(1)
    } else {
        compute_hunk_count(
            kind,
            conflict.origin,
            loaded_adds.first().unwrap_or(&Side::Absent),
            loaded_bases.first().unwrap_or(&Side::Absent),
            loaded_adds.get(1).unwrap_or(&Side::Absent),
        )
    };
    let bases = conflict
        .bases
        .iter()
        .zip(loaded_bases.iter())
        .map(|(side, loaded)| summarize_side(store, side, loaded))
        .collect::<Result<Vec<_>, _>>()?;
    let adds = conflict
        .adds
        .iter()
        .zip(loaded_adds.iter())
        .map(|(side, loaded)| summarize_side(store, side, loaded))
        .collect::<Result<Vec<_>, _>>()?;
    let absent_summary = SideSummary {
        kind_name: "absent",
        detail: None,
    };
    let current = adds
        .first()
        .cloned()
        .unwrap_or_else(|| absent_summary.clone());
    let after = bases
        .first()
        .cloned()
        .unwrap_or_else(|| absent_summary.clone());
    let before = adds.get(1).cloned().unwrap_or(absent_summary);
    Ok(ConflictSummary {
        origin: conflict.origin,
        kind,
        hunk_count,
        current,
        after,
        before,
        bases,
        adds,
    })
}

/// Renders a bounded inline preview of `conflict` for `ord resolve --show` and
/// the interactive conflict wizard.
///
/// For text conflicts, emits only the diff3 conflict hunks plus up to
/// `context_lines` of surrounding context lines, collapsing omitted unchanged
/// spans with `...`. For binary, directory, or absent conflicts, emits a clear
/// non-text summary of all sides.
pub fn render_preview(
    store: &dyn ObjectStore,
    conflict: &Conflict,
    context_lines: usize,
) -> Result<String, CliError> {
    render_preview_multi(store, &MultiConflict::from_v1(conflict), context_lines)
}

/// Renders a bounded inline preview of a 3-term or multi-sided [`MultiConflict`]
/// for `ord resolve --show` and the interactive conflict wizard.
pub fn render_preview_multi(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
    context_lines: usize,
) -> Result<String, CliError> {
    let loaded_bases = conflict
        .bases
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let loaded_adds = conflict
        .adds
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let kind = classify_loaded_multi(conflict, &loaded_bases, &loaded_adds);

    if kind.is_text() {
        if let ([base], [current, other]) = (loaded_bases.as_slice(), loaded_adds.as_slice()) {
            let markers = markers_for_origin(conflict.origin);
            let rendered =
                render_sides_for_origin(conflict.origin, current, base, other).unwrap_or_default();
            return Ok(format_bounded_diff3(&rendered, markers, context_lines));
        }
        let rendered = render_stacked_multi(&loaded_bases, &loaded_adds);
        return Ok(String::from_utf8_lossy(&rendered).into_owned());
    }

    if conflict.is_multi_sided() {
        let mut out = format!(
            "({} conflict, {} sides: inline text preview unavailable)\n",
            kind.as_str(),
            conflict.adds.len(),
        );
        for (idx, (side, loaded)) in conflict.adds.iter().zip(loaded_adds.iter()).enumerate() {
            let sum = summarize_side(store, side, loaded)?;
            let prefix = format!("side {}:", idx.saturating_add(1));
            out.push_str(&format!("  {prefix:<8} {}\n", sum.render_detailed()));
        }
        for (idx, (side, loaded)) in conflict.bases.iter().zip(loaded_bases.iter()).enumerate() {
            let sum = summarize_side(store, side, loaded)?;
            let prefix = format!("base {}:", idx.saturating_add(1));
            out.push_str(&format!("  {prefix:<8} {}\n", sum.render_detailed()));
        }
        return Ok(out);
    }

    let absent_side = ConflictSide::absent();
    let current_side = conflict.adds.first().unwrap_or(&absent_side);
    let base_side = conflict.bases.first().unwrap_or(&absent_side);
    let other_side = conflict.adds.get(1).unwrap_or(&absent_side);
    let current_sum = summarize_side(
        store,
        current_side,
        loaded_adds.first().unwrap_or(&Side::Absent),
    )?;
    let base_sum = summarize_side(
        store,
        base_side,
        loaded_bases.first().unwrap_or(&Side::Absent),
    )?;
    let other_sum = summarize_side(
        store,
        other_side,
        loaded_adds.get(1).unwrap_or(&Side::Absent),
    )?;
    let (cur_label, base_label, oth_label) = side_labels(conflict.origin);
    let cur_prefix = format!("{cur_label}:");
    let base_prefix = format!("{base_label}:");
    let oth_prefix = format!("{oth_label}:");
    Ok(format!(
        "({} conflict: inline text preview unavailable)\n  {cur_prefix:<8} {}\n  {base_prefix:<8} {}\n  {oth_prefix:<8} {}\n",
        kind.as_str(),
        current_sum.render_detailed(),
        base_sum.render_detailed(),
        other_sum.render_detailed(),
    ))
}

/// Extracts bounded diff3 conflict windows with up to `context_lines` of
/// context before and after each conflict block.
pub fn format_bounded_diff3(rendered: &[u8], markers: MarkerSet, context_lines: usize) -> String {
    let lines = merge::split_lines(rendered);
    if lines.is_empty() {
        return String::new();
    }

    let open_marker = markers
        .current
        .strip_suffix(b"\n")
        .unwrap_or(markers.current);
    let close_marker = markers.end.strip_suffix(b"\n").unwrap_or(markers.end);

    let mut windows: Vec<(usize, usize)> = Vec::new();
    let mut block_start: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = strip_crlf(line);
        if block_start.is_none() && trimmed == open_marker {
            block_start = Some(idx);
        } else if let Some(start) = block_start {
            if trimmed == close_marker {
                let win_start = start.saturating_sub(context_lines);
                let win_end = idx
                    .saturating_add(context_lines)
                    .saturating_add(1)
                    .min(lines.len());
                push_merged_window(&mut windows, win_start, win_end);
                block_start = None;
            }
        }
    }
    if let Some(start) = block_start {
        let win_start = start.saturating_sub(context_lines);
        push_merged_window(&mut windows, win_start, lines.len());
    }

    if windows.is_empty() {
        let limit = lines
            .len()
            .min(context_lines.saturating_mul(2).saturating_add(10));
        windows.push((0, limit));
    }

    let mut out = String::new();
    let mut prev_end = 0usize;
    for (win_start, win_end) in windows {
        if win_start > prev_end {
            out.push_str("...\n");
        }
        if let Some(slice) = lines.get(win_start..win_end) {
            for line in slice {
                out.push_str(&String::from_utf8_lossy(line));
                if !line.ends_with(b"\n") {
                    out.push('\n');
                }
            }
        }
        prev_end = win_end;
    }
    if prev_end < lines.len() {
        out.push_str("...\n");
    }
    out
}

fn strip_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn push_merged_window(windows: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if let Some((_, last_end)) = windows.last_mut() {
        if start <= *last_end {
            *last_end = (*last_end).max(end);
            return;
        }
    }
    windows.push((start, end));
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::ConflictOrigin;
    use pqvcs_kernel::store::MemoryStore;

    use super::*;

    fn bytes(s: &[u8]) -> Side {
        Side::Bytes(s.to_vec())
    }

    #[test]
    fn text_sides_get_markers_with_every_side() {
        let got = render_sides(&bytes(b"mine\n"), &bytes(b"agent"), &bytes(b"old\n")).unwrap();
        let want = b"<<<<<<< current\nmine\n||||||| after agent run\nagent\n=======\nold\n>>>>>>> before agent run\n";
        assert_eq!(got, want.to_vec());
    }

    #[test]
    fn overlapping_multiline_text_emits_hunk_markers_only() {
        let cur = bytes(b"header\nline 2\nuser edit\nfooter\n");
        let base = bytes(b"header\nline 2\nagent edit\nfooter\n");
        let oth = bytes(b"header\nline 2\nbefore edit\nfooter\n");
        let got = render_sides(&cur, &base, &oth).unwrap();
        let want = b"header\nline 2\n\
<<<<<<< current\n\
user edit\n\
||||||| after agent run\n\
agent edit\n\
=======\n\
before edit\n\
>>>>>>> before agent run\n\
footer\n";
        assert_eq!(got, want.to_vec());
        // Deterministic across repeated calls.
        assert_eq!(render_sides(&cur, &base, &oth).unwrap(), want.to_vec());
    }

    #[test]
    fn absent_sides_are_empty_sections() {
        let got = render_sides(&Side::Absent, &bytes(b"b\n"), &Side::Absent).unwrap();
        let want =
            b"<<<<<<< current\n||||||| after agent run\nb\n=======\n>>>>>>> before agent run\n";
        assert_eq!(got, want.to_vec());
        // An empty side adds no line either.
        let got = render_sides(&bytes(b""), &Side::Absent, &bytes(b"x")).unwrap();
        assert!(got.starts_with(b"<<<<<<< current\n||||||| after agent run\n=======\nx\n"));
    }

    #[test]
    fn binary_writes_the_current_side_or_nothing() {
        let bin = bytes(b"a\0b");
        assert_eq!(
            render_sides(&bytes(b"cur"), &Side::Absent, &bin),
            Some(b"cur".to_vec())
        );
        assert_eq!(
            render_sides(&bin, &bytes(b"x"), &bytes(b"y")),
            Some(b"a\0b".to_vec())
        );
        assert_eq!(render_sides(&Side::Absent, &Side::Absent, &bin), None);
        // Invalid UTF-8 is binary too.
        assert_eq!(
            render_sides(&bytes(b"cur"), &bytes(b"\xff"), &Side::Absent),
            Some(b"cur".to_vec())
        );
        // A directory side has no text, and as the current side writes nothing.
        assert_eq!(
            render_sides(&Side::Opaque, &bytes(b"x"), &bytes(b"y")),
            None
        );
        assert_eq!(
            render_sides(&bytes(b"c"), &Side::Opaque, &bytes(b"y")),
            Some(b"c".to_vec())
        );
    }

    #[test]
    fn render_reads_sides_from_the_store() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
        let conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            base: ConflictSide::entry(EntryKind::File, put(b"base\n")),
            current: ConflictSide::entry(EntryKind::Executable, put(b"cur\n")),
            other: ConflictSide::absent(),
        };
        let got = render(&store, &conflict).unwrap().unwrap();
        assert!(got.starts_with(b"<<<<<<< current\ncur\n||||||| after agent run\nbase\n"));
    }

    #[test]
    fn summarize_classifies_text_binary_directory_and_absent_conflicts() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();
        let dir_tree = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: put(b"hi"),
        }])
        .unwrap();
        let dir_id = store.put(&dir_tree.encode().unwrap()).unwrap();

        let text_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, put(b"cur")),
            base: ConflictSide::entry(EntryKind::File, put(b"after")),
            other: ConflictSide::entry(EntryKind::Symlink, put(b"target")),
        };
        let text_sum = summarize(&store, &text_conflict).unwrap();
        assert_eq!(text_sum.kind, ConflictKind::Text);
        assert_eq!(text_sum.hunk_count, Some(1));
        assert_eq!(text_sum.current.render_detailed(), "file (3 bytes)");
        assert_eq!(text_sum.after.render_detailed(), "file (5 bytes)");
        assert_eq!(text_sum.before.render_detailed(), "symlink (6 bytes)");

        let binary_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
            base: ConflictSide::entry(EntryKind::File, put(b"\x00\x02\x03")),
            other: ConflictSide::absent(),
        };
        let bin_sum = summarize(&store, &binary_conflict).unwrap();
        assert_eq!(bin_sum.kind, ConflictKind::Binary);
        assert_eq!(bin_sum.hunk_count, None);
        assert_eq!(bin_sum.current.render_detailed(), "file (2 bytes)");
        assert_eq!(bin_sum.after.render_detailed(), "file (3 bytes)");
        assert_eq!(bin_sum.before.render_detailed(), "absent");

        let absent_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::absent(),
            base: ConflictSide::entry(EntryKind::File, put(b"\x00")),
            other: ConflictSide::entry(EntryKind::File, put(b"\xff")),
        };
        let absent_sum = summarize(&store, &absent_conflict).unwrap();
        assert_eq!(absent_sum.kind, ConflictKind::Absent);
        assert_eq!(absent_sum.hunk_count, None);
        assert_eq!(absent_sum.current.render_detailed(), "absent");

        let dir_conflict = Conflict {
            origin: ConflictOrigin::UndoRun,
            current: ConflictSide::entry(EntryKind::Directory, dir_id),
            base: ConflictSide::absent(),
            other: ConflictSide::entry(EntryKind::File, put(b"x")),
        };
        let dir_sum = summarize(&store, &dir_conflict).unwrap();
        assert_eq!(dir_sum.kind, ConflictKind::Directory);
        assert_eq!(dir_sum.hunk_count, None);
        assert_eq!(dir_sum.current.render_detailed(), "directory (1 entry)");
        assert_eq!(dir_sum.after.render_detailed(), "absent");
        assert_eq!(dir_sum.before.render_detailed(), "file (1 byte)");
    }

    #[test]
    fn summarize_counts_multiple_text_hunks_and_preview_bounds_context() {
        let alg = HashAlgorithm::Sha384;
        let store = MemoryStore::new(alg);
        let put = |b: &[u8]| store_file(&store, alg, b, &ChunkerParams::default()).unwrap();

        let base = b"l1\nl2\nl3\nl4\nl5\nhunk1_base\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_base\nl17\nl18\nl19\nl20\n";
        let ours = b"l1\nl2\nl3\nl4\nl5\nhunk1_ours\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_ours\nl17\nl18\nl19\nl20\n";
        let theirs = b"l1\nl2\nl3\nl4\nl5\nhunk1_theirs\nl7\nl8\nl9\nl10\nl11\nl12\nl13\nl14\nl15\nhunk2_theirs\nl17\nl18\nl19\nl20\n";

        let conflict = Conflict {
            origin: ConflictOrigin::Merge,
            current: ConflictSide::entry(EntryKind::File, put(ours)),
            base: ConflictSide::entry(EntryKind::File, put(base)),
            other: ConflictSide::entry(EntryKind::File, put(theirs)),
        };

        let summary = summarize(&store, &conflict).unwrap();
        assert_eq!(summary.kind, ConflictKind::Text);
        assert_eq!(summary.hunk_count, Some(2));

        let preview = render_preview(&store, &conflict, 2).unwrap();
        assert!(preview.contains("<<<<<<< ours\n"), "{preview}");
        assert!(preview.contains("||||||| base\n"), "{preview}");
        assert!(preview.contains(">>>>>>> theirs\n"), "{preview}");
        assert!(preview.contains("...\n"), "{preview}");
        // Distant context lines l1, l2, l11, l20 should be omitted.
        assert!(!preview.contains("l1\n"), "{preview}");
        assert!(!preview.contains("l11\n"), "{preview}");
        assert!(!preview.contains("l20\n"), "{preview}");
        // Adjacent context lines should be preserved.
        assert!(preview.contains("l4\nl5\n"), "{preview}");
        assert!(preview.contains("l7\nl8\n"), "{preview}");
    }

    #[test]
    fn contains_markers_detects_text_markers_and_skips_binary() {
        let rendered = render_sides(&bytes(b"mine\n"), &bytes(b"agent\n"), &bytes(b"old\n"))
            .expect("text conflict renders");
        assert!(contains_markers(&rendered));

        // Individual leftover markers (including CRLF and EOF without trailing newline).
        assert!(contains_markers(b"hello\n<<<<<<< current\nworld\n"));
        assert!(contains_markers(b"hello\r\n||||||| after agent run\r\n"));
        assert!(contains_markers(b"hello\n=======\nworld\n"));
        assert!(contains_markers(b"hello\n>>>>>>> before agent run"));

        // Clean text and near-miss lines do not trigger.
        assert!(!contains_markers(b"resolved content\n"));
        assert!(!contains_markers(b"========\nheading\n"));
        assert!(!contains_markers(b"<<<<<<< current extra\n"));

        // Binary files (NUL byte or invalid UTF-8) are never inspected as text.
        assert!(!contains_markers(b"\x00<<<<<<< current\n=======\n"));
        assert!(!contains_markers(b"\xff\n<<<<<<< current\n"));
    }

    #[test]
    fn renders_and_classifies_multi_sided_conflicts() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let put = |data: &[u8]| {
            store_file(
                &store,
                HashAlgorithm::Sha384,
                data,
                &ChunkerParams::default(),
            )
            .unwrap()
        };

        let text_mc = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![
                ConflictSide::entry(EntryKind::File, put(b"base\n")),
                ConflictSide::entry(EntryKind::File, put(b"base\n")),
            ],
            adds: vec![
                ConflictSide::entry(EntryKind::File, put(b"side-a\n")),
                ConflictSide::entry(EntryKind::File, put(b"side-b\n")),
                ConflictSide::entry(EntryKind::File, put(b"side-c")),
            ],
        };
        assert_eq!(
            classify_multi(&store, &text_mc).unwrap(),
            ConflictKind::Text
        );
        let rendered = render_multi(&store, &text_mc).unwrap().unwrap();
        let text = std::str::from_utf8(&rendered).unwrap();
        assert!(text.contains("<<<<<<< conflict (3 sides)\n"));
        assert!(text.contains("+++++++ side 1\nside-a\n"));
        assert!(text.contains("------- base 1\nbase\n"));
        assert!(text.contains("+++++++ side 2\nside-b\n"));
        assert!(text.contains("------- base 2\nbase\n"));
        assert!(text.contains("+++++++ side 3\nside-c\n"));
        assert!(text.contains(">>>>>>> conflict ends\n"));
        assert!(contains_markers(&rendered));

        let binary_mc = MultiConflict {
            origin: ConflictOrigin::Merge,
            bases: vec![
                ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
                ConflictSide::entry(EntryKind::File, put(b"\x00\x01")),
            ],
            adds: vec![
                ConflictSide::entry(EntryKind::File, put(b"\x00\x02")),
                ConflictSide::entry(EntryKind::File, put(b"\x00\x03")),
                ConflictSide::entry(EntryKind::File, put(b"\x00\x04")),
            ],
        };
        assert_eq!(
            classify_multi(&store, &binary_mc).unwrap(),
            ConflictKind::Binary
        );
        assert_eq!(
            render_multi(&store, &binary_mc).unwrap(),
            Some(b"\x00\x02".to_vec())
        );
    }
}
