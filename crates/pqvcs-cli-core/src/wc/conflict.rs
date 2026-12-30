//! Conflict files written by checkout (Requirement 9.10; design.md,
//! "Conflict files").
//!
//! A Tree_Entry of kind conflict points at a Conflict object with three
//! sides. Checkout writes one file for it:
//!
//! - **Text,** when every present side is a file whose content is valid UTF-8
//!   without a zero byte: hunk-level diff3 conflict markers wrapping only
//!   conflicting hunks (falling back to whole-file markers when any side is
//!   absent or a recorded conflict has no overlapping line hunks).
//! - **Symlink,** when at least one side is a symlink (and no side is a
//!   directory): no file is written on disk so symlink conflicts are never
//!   materialized as regular marker files.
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
pub mod hunks;
mod preview;
use preview::{decimal_digits, format_bounded_multi, push_merged_window};

/// The marker text that opens the current side (undo-run origin), without a line ending.
pub const CURRENT_MARKER: &[u8] = b"<<<<<<< current";
/// The marker text that opens the base side (undo-run origin), without a line ending.
pub const BASE_MARKER: &[u8] = b"||||||| after agent run";
/// The marker text that opens the other side, without a line ending.
pub const OTHER_MARKER: &[u8] = b"=======";
/// The marker text that ends the conflict (undo-run origin), without a line ending.
pub const END_MARKER: &[u8] = b">>>>>>> before agent run";

/// Diff3 marker lines for a specific [`ConflictOrigin`] (without line terminators).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerSet {
    /// Marker text opening the current/ours side.
    pub current: &'static [u8],
    /// Marker text opening the base side.
    pub base: &'static [u8],
    /// Marker text separating base from other/theirs.
    pub other: &'static [u8],
    /// Marker text closing the conflict block.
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
    current: b"<<<<<<< ours",
    base: b"||||||| base",
    other: OTHER_MARKER,
    end: b">>>>>>> theirs",
};

/// Marker set for `ord rebase` and `ord duplicate` conflicts.
pub const REBASE_MARKERS: MarkerSet = MarkerSet {
    current: b"<<<<<<< ours (destination)",
    base: b"||||||| base",
    other: OTHER_MARKER,
    end: b">>>>>>> theirs (rebased)",
};

/// Line ending used when emitting conflict markers and synthetic trailing separators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineEnding {
    /// Unix line feed (`\n`).
    Lf,
    /// Windows carriage return + line feed (`\r\n`).
    Crlf,
}

impl LineEnding {
    /// Raw byte representation of this line ending.
    pub(crate) const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Lf => b"\n",
            Self::Crlf => b"\r\n",
        }
    }

    /// UTF-8 string representation of this line ending.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }
}

/// Counts `(crlf, lf_only)` line terminators in `bytes`.
fn count_line_endings(bytes: &[u8]) -> (usize, usize) {
    let mut crlf = 0usize;
    let mut lf = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            if idx > 0 && bytes.get(idx.saturating_sub(1)) == Some(&b'\r') {
                crlf = crlf.saturating_add(1);
            } else {
                lf = lf.saturating_add(1);
            }
        }
    }
    (crlf, lf)
}

/// Returns the dominant line ending for a single byte slice, or `None` when
/// the slice has no line breaks or an exact internal tie.
fn detect_single_line_ending(bytes: &[u8]) -> Option<LineEnding> {
    let (crlf, lf) = count_line_endings(bytes);
    if crlf > lf {
        Some(LineEnding::Crlf)
    } else if lf > crlf {
        Some(LineEnding::Lf)
    } else {
        None
    }
}

/// Deterministically detects the marker [`LineEnding`] from present text byte slices.
///
/// Selects CRLF when present text sides use CRLF line endings, breaks mixed-ending
/// ties deterministically by preferring `current`, and defaults to LF when no side
/// has line breaks.
pub(crate) fn detect_line_ending_bytes<'a>(
    current: Option<&[u8]>,
    sides: impl IntoIterator<Item = &'a [u8]>,
) -> LineEnding {
    let mut crlf_sides = 0usize;
    let mut lf_sides = 0usize;
    let mut total_crlf = 0usize;
    let mut total_lf = 0usize;
    for bytes in sides {
        let (crlf, lf) = count_line_endings(bytes);
        total_crlf = total_crlf.saturating_add(crlf);
        total_lf = total_lf.saturating_add(lf);
        match detect_single_line_ending(bytes) {
            Some(LineEnding::Crlf) => crlf_sides = crlf_sides.saturating_add(1),
            Some(LineEnding::Lf) => lf_sides = lf_sides.saturating_add(1),
            None => {}
        }
    }
    if crlf_sides > lf_sides {
        return LineEnding::Crlf;
    }
    if lf_sides > crlf_sides {
        return LineEnding::Lf;
    }
    if let Some(cur) = current
        && let Some(ending) = detect_single_line_ending(cur)
    {
        return ending;
    }
    if total_crlf > total_lf {
        LineEnding::Crlf
    } else {
        LineEnding::Lf
    }
}

fn detect_line_ending_sides<'a>(
    current: Option<&Side>,
    sides: impl IntoIterator<Item = &'a Side>,
) -> LineEnding {
    let current_bytes = match current {
        Some(Side::Bytes(b)) => Some(b.as_slice()),
        _ => None,
    };
    let text_sides = sides.into_iter().filter_map(|side| match side {
        Side::Bytes(b) => Some(b.as_slice()),
        Side::Absent | Side::Symlink(_) | Side::Opaque => None,
    });
    detect_line_ending_bytes(current_bytes, text_sides)
}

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
                    .any(|marker| line_bytes == strip_crlf(marker))
            })
    })
}

/// One side's content as far as a conflict file cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Side {
    /// The path is absent on this side.
    Absent,
    /// A file or executable file with these bytes.
    Bytes(Vec<u8>),
    /// A symlink with these target bytes.
    Symlink(Vec<u8>),
    /// A directory: present, but with no file content to show.
    Opaque,
}

impl Side {
    /// Reads a Conflict side's content from the Object_Store.
    pub fn load(store: &dyn ObjectStore, side: &ConflictSide) -> Result<Self, CliError> {
        match (side.kind, &side.target) {
            (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
                Ok(Self::Bytes(read_file(store, target)?))
            }
            (Some(EntryKind::Symlink), Some(target)) => {
                Ok(Self::Symlink(read_file(store, target)?))
            }
            (Some(_), Some(_)) => Ok(Self::Opaque),
            _ => Ok(Self::Absent),
        }
    }

    /// Whether this side is a symlink.
    fn is_symlink(&self) -> bool {
        matches!(self, Self::Symlink(_))
    }

    /// Whether this side can go between text markers: absent, or regular-file
    /// bytes that are valid UTF-8 without a zero byte.
    fn is_text(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Bytes(b) => merge::is_utf8_text(b),
            Self::Symlink(_) | Self::Opaque => false,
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
    if current.is_symlink() || base.is_symlink() || other.is_symlink() {
        return None;
    }
    if !(current.is_text() && base.is_text() && other.is_text()) {
        return match current {
            Side::Bytes(b) => Some(b.clone()),
            Side::Absent | Side::Symlink(_) | Side::Opaque => None,
        };
    }
    let markers = markers_for_origin(origin);
    if let (Side::Bytes(cur), Side::Bytes(b), Side::Bytes(oth)) = (current, base, other)
        && let MergeOutcome::Conflict {
            bytes: rendered, ..
        } = merge::merge_text_with_markers(cur, b, oth, markers)
    {
        return Some(rendered);
    }
    render_whole_file(current, base, other, markers)
}

fn render_whole_file(
    current: &Side,
    base: &Side,
    other: &Side,
    markers: MarkerSet,
) -> Option<Vec<u8>> {
    let eol = detect_line_ending_sides(Some(current), [current, base, other]).as_bytes();
    let mut out = Vec::new();
    for (marker, side) in [
        (markers.current, current),
        (markers.base, base),
        (markers.other, other),
    ] {
        out.extend_from_slice(marker);
        out.extend_from_slice(eol);
        if let Side::Bytes(b) = side {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.extend_from_slice(eol);
            }
        }
    }
    out.extend_from_slice(markers.end);
    out.extend_from_slice(eol);
    Some(out)
}

fn load_multi_sides(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
) -> Result<(Vec<Side>, Vec<Side>), CliError> {
    let bases = conflict
        .bases
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    let adds = conflict
        .adds
        .iter()
        .map(|s| Side::load(store, s))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((bases, adds))
}

/// The content of the conflict file for `conflict`, reading its sides from
/// `store` (Requirement 9.10). `None` when no file is written.
pub fn render(store: &dyn ObjectStore, conflict: &Conflict) -> Result<Option<Vec<u8>>, CliError> {
    render_multi(store, &MultiConflict::from_v1(conflict))
}

/// Returns the cleanly merged bytes when `conflict` is a 3-term text conflict
/// whose three sides are all present regular files (`File` or `Executable`)
/// with differing modes and cleanly merging text.
fn mode_only_merged_bytes(
    conflict: &MultiConflict,
    loaded_bases: &[Side],
    loaded_adds: &[Side],
) -> Option<Vec<u8>> {
    let ([base_side], [current_side, other_side]) =
        (conflict.bases.as_slice(), conflict.adds.as_slice())
    else {
        return None;
    };
    let (
        Some(b_kind @ (EntryKind::File | EntryKind::Executable)),
        Some(c_kind @ (EntryKind::File | EntryKind::Executable)),
        Some(o_kind @ (EntryKind::File | EntryKind::Executable)),
    ) = (base_side.kind, current_side.kind, other_side.kind)
    else {
        return None;
    };
    if c_kind == b_kind && c_kind == o_kind {
        return None;
    }
    let ([Side::Bytes(base)], [Side::Bytes(current), Side::Bytes(other)]) =
        (loaded_bases, loaded_adds)
    else {
        return None;
    };
    if !(merge::is_utf8_text(current) && merge::is_utf8_text(base) && merge::is_utf8_text(other)) {
        return None;
    }
    match merge::merge_text(current, base, other) {
        MergeOutcome::Clean(merged) => Some(merged),
        MergeOutcome::Conflict { .. } => None,
    }
}

/// Returns `true` when `conflict` is a 3-term regular-file text conflict whose
/// text merges cleanly and whose sides differ only in file mode (`File` vs
/// `Executable`).
pub fn is_mode_only_conflict(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
) -> Result<bool, CliError> {
    if conflict.bases.len() != 1 || conflict.adds.len() != 2 {
        return Ok(false);
    }
    let (loaded_bases, loaded_adds) = load_multi_sides(store, conflict)?;
    Ok(mode_only_merged_bytes(conflict, &loaded_bases, &loaded_adds).is_some())
}

/// Renders a 3-term or multi-sided [`MultiConflict`].
///
/// - For mode-only 3-term regular-file conflicts whose text merges cleanly,
///   returns the single merged byte buffer without duplicating the file inside
///   diff3 markers.
/// - For other 3-term conflicts (`adds.len() == 2 && bases.len() == 1`),
///   delegates to [`render_sides_for_origin`] for standard hunk-level diff3
///   rendering.
/// - For multi-sided conflicts (`adds.len() > 2`), emits stacked diff3 markers
///   when every present side is valid UTF-8 text without NUL bytes, and falls
///   back to the first added side's raw bytes (or `None` when absent/opaque)
///   for binary or directory conflicts.
pub fn render_multi(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
) -> Result<Option<Vec<u8>>, CliError> {
    let (loaded_bases, loaded_adds) = load_multi_sides(store, conflict)?;

    if loaded_bases.iter().any(Side::is_symlink) || loaded_adds.iter().any(Side::is_symlink) {
        return Ok(None);
    }

    if let Some(merged) = mode_only_merged_bytes(conflict, &loaded_bases, &loaded_adds) {
        return Ok(Some(merged));
    }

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
    let line_ending = detect_line_ending_sides(adds.first(), adds.iter().chain(bases.iter()));
    let eol = line_ending.as_bytes();
    let eol_str = line_ending.as_str();
    let mut out = Vec::new();
    out.extend_from_slice(format!("<<<<<<< conflict ({} sides){eol_str}", adds.len()).as_bytes());
    for (idx, add) in adds.iter().enumerate() {
        let side_num = idx.saturating_add(1);
        out.extend_from_slice(format!("+++++++ side {side_num}{eol_str}").as_bytes());
        if let Side::Bytes(b) = add {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.extend_from_slice(eol);
            }
        }
        if let Some(base) = bases.get(idx) {
            out.extend_from_slice(format!("------- base {side_num}{eol_str}").as_bytes());
            if let Side::Bytes(b) = base {
                out.extend_from_slice(b);
                if !b.is_empty() && !b.ends_with(b"\n") {
                    out.extend_from_slice(eol);
                }
            }
        }
    }
    out.extend_from_slice(b">>>>>>> conflict ends");
    out.extend_from_slice(eol);
    out
}

/// High-level classification of a [`Conflict`] for inspection and user guidance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Every present side is a UTF-8 file without NUL bytes;
    /// checkout writes editable conflict markers.
    Text,
    /// At least one side is non-text binary content and `current` is present;
    /// checkout writes only the raw `current` bytes.
    Binary,
    /// At least one side is a symlink (and no side is a directory);
    /// checkout writes no file.
    Symlink,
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
            Self::Symlink => "symlink",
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
    if conflict
        .bases
        .iter()
        .chain(conflict.adds.iter())
        .any(|s| s.kind == Some(EntryKind::Symlink))
    {
        return ConflictKind::Symlink;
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
        (Some(EntryKind::File | EntryKind::Executable), _, Side::Bytes(b))
        | (Some(EntryKind::Symlink), _, Side::Symlink(b)) => {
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
    let (loaded_bases, loaded_adds) = load_multi_sides(store, conflict)?;
    Ok(classify_loaded_multi(conflict, &loaded_bases, &loaded_adds))
}

fn compute_hunk_count(
    kind: ConflictKind,
    conflict: &MultiConflict,
    loaded_bases: &[Side],
    loaded_adds: &[Side],
) -> Option<usize> {
    if !kind.is_text() {
        return None;
    }
    if mode_only_merged_bytes(conflict, loaded_bases, loaded_adds).is_some() {
        return Some(0);
    }
    let current = loaded_adds.first().unwrap_or(&Side::Absent);
    let base = loaded_bases.first().unwrap_or(&Side::Absent);
    let other = loaded_adds.get(1).unwrap_or(&Side::Absent);
    if let (Side::Bytes(cur), Side::Bytes(b), Side::Bytes(oth)) = (current, base, other) {
        let markers = markers_for_origin(conflict.origin);
        return match merge::merge_text_with_markers(cur, b, oth, markers) {
            MergeOutcome::Conflict { hunks, .. } => Some(hunks),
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
    let (loaded_bases, loaded_adds) = load_multi_sides(store, conflict)?;
    let kind = classify_loaded_multi(conflict, &loaded_bases, &loaded_adds);
    let hunk_count = if !kind.is_text() {
        None
    } else if conflict.is_multi_sided() {
        Some(1)
    } else {
        compute_hunk_count(kind, conflict, &loaded_bases, &loaded_adds)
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
    let (loaded_bases, loaded_adds) = load_multi_sides(store, conflict)?;
    let kind = classify_loaded_multi(conflict, &loaded_bases, &loaded_adds);

    if kind.is_text() {
        if mode_only_merged_bytes(conflict, &loaded_bases, &loaded_adds).is_some() {
            return format_three_side_summary(
                store,
                conflict,
                &loaded_bases,
                &loaded_adds,
                "(mode-only conflict: text merges cleanly, but file modes differ)",
            );
        }
        if let ([base], [current, other]) = (loaded_bases.as_slice(), loaded_adds.as_slice()) {
            let markers = markers_for_origin(conflict.origin);
            let rendered =
                render_sides_for_origin(conflict.origin, current, base, other).unwrap_or_default();
            return Ok(format_bounded_diff3(&rendered, markers, context_lines));
        }
        return Ok(format_bounded_multi(
            &loaded_bases,
            &loaded_adds,
            context_lines,
        ));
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

    let header = format!(
        "({} conflict: inline text preview unavailable)",
        kind.as_str()
    );
    format_three_side_summary(store, conflict, &loaded_bases, &loaded_adds, &header)
}

fn format_three_side_summary(
    store: &dyn ObjectStore,
    conflict: &MultiConflict,
    loaded_bases: &[Side],
    loaded_adds: &[Side],
    header: &str,
) -> Result<String, CliError> {
    let absent_side = ConflictSide::absent();
    let current_sum = summarize_side(
        store,
        conflict.adds.first().unwrap_or(&absent_side),
        loaded_adds.first().unwrap_or(&Side::Absent),
    )?;
    let base_sum = summarize_side(
        store,
        conflict.bases.first().unwrap_or(&absent_side),
        loaded_bases.first().unwrap_or(&Side::Absent),
    )?;
    let other_sum = summarize_side(
        store,
        conflict.adds.get(1).unwrap_or(&absent_side),
        loaded_adds.get(1).unwrap_or(&Side::Absent),
    )?;
    let (cur_label, base_label, oth_label) = side_labels(conflict.origin);
    let cur_prefix = format!("{cur_label}:");
    let base_prefix = format!("{base_label}:");
    let oth_prefix = format!("{oth_label}:");
    Ok(format!(
        "{header}\n  {cur_prefix:<8} {}\n  {base_prefix:<8} {}\n  {oth_prefix:<8} {}\n",
        current_sum.render_detailed(),
        base_sum.render_detailed(),
        other_sum.render_detailed(),
    ))
}

/// Extracts bounded diff3 conflict windows with up to `context_lines` of
/// context before and after each conflict block, annotated with 1-based line
/// numbers and `@@ ... @@` hunk headers. Every content line is escaped via
/// [`crate::display::escape`].
pub fn format_bounded_diff3(rendered: &[u8], markers: MarkerSet, context_lines: usize) -> String {
    let lines = merge::split_lines(rendered);
    if lines.is_empty() {
        return String::new();
    }

    let open_marker = strip_crlf(markers.current);
    let close_marker = strip_crlf(markers.end);

    let mut windows: Vec<(usize, usize)> = Vec::new();
    let mut block_start: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = strip_crlf(line);
        if block_start.is_none() && trimmed == open_marker {
            block_start = Some(idx);
        } else if let Some(start) = block_start
            && trimmed == close_marker
        {
            let win_start = start.saturating_sub(context_lines);
            let win_end = idx
                .saturating_add(context_lines)
                .saturating_add(1)
                .min(lines.len());
            push_merged_window(&mut windows, win_start, win_end);
            block_start = None;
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
    out
}

fn strip_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}
#[cfg(test)]
mod hunks_tests;
#[cfg(test)]
mod tests;
