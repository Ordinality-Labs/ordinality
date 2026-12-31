//! Diff display preference parsing and resolution (`diff.syntax`, `diff.layout`,
//! and `diff.side_by_side_overflow`).

use super::{LayeredPreferences, PrefKey};
use crate::error::CliError;
use crate::repo::bad;

/// Built-in default syntax highlighting mode for `diff.syntax`.
pub(super) const DEFAULT_DIFF_SYNTAX_STR: &str = "auto";

/// Built-in default diff layout mode for `diff.layout`.
pub(super) const DEFAULT_DIFF_LAYOUT_STR: &str = "unified";

/// Built-in default side-by-side overflow mode for `diff.side_by_side_overflow`.
pub(super) const DEFAULT_DIFF_SIDE_BY_SIDE_OVERFLOW_STR: &str = "wrap";

/// Effective syntax highlighting mode for unified terminal diffs (`diff.syntax`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffSyntaxMode {
    /// Enable syntax highlighting automatically when terminal color is active.
    #[default]
    Auto,
    /// Enable syntax highlighting whenever ANSI styling is active.
    Always,
    /// Disable syntax highlighting even when terminal color is active.
    Never,
}

impl DiffSyntaxMode {
    /// Whether syntax highlighting should be applied given `color_enabled`.
    pub const fn is_enabled(self, color_enabled: bool) -> bool {
        color_enabled && !matches!(self, Self::Never)
    }
}

/// Effective patch layout preference for interactive `ord diff` and `ord show` (`diff.layout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffLayoutMode {
    /// Standard single-column unified diff.
    #[default]
    Unified,
    /// Built-in two-column side-by-side diff.
    SideBySide,
}

/// Effective overflow handling mode for side-by-side panes (`diff.side_by_side_overflow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffSideBySideOverflowMode {
    /// Wrap long lines across aligned continuation rows.
    #[default]
    Wrap,
    /// Clip long lines at the pane edge with a visible overflow marker.
    Truncate,
}

/// Parses and validates a `diff.syntax` preference value (`auto`, `always`, or `never`).
pub fn parse_diff_syntax(value: &str) -> Result<DiffSyntaxMode, CliError> {
    match value {
        "auto" => Ok(DiffSyntaxMode::Auto),
        "always" => Ok(DiffSyntaxMode::Always),
        "never" => Ok(DiffSyntaxMode::Never),
        _ => Err(bad("diff.syntax", "expected 'auto', 'always', or 'never'")),
    }
}

/// Resolves the effective diff syntax highlighting mode with precedence:
/// explicit `--syntax` > local/global `diff.syntax` > [`DiffSyntaxMode::Auto`].
pub fn resolve_diff_syntax(
    explicit: Option<DiffSyntaxMode>,
    prefs: &LayeredPreferences,
) -> Result<DiffSyntaxMode, CliError> {
    if let Some(mode) = explicit {
        return Ok(mode);
    }
    if let Some((raw, _)) = prefs.configured_get(&PrefKey::DiffSyntax) {
        return parse_diff_syntax(raw);
    }
    Ok(DiffSyntaxMode::Auto)
}

/// Parses and validates a `diff.layout` preference value (`unified` or `side-by-side`).
pub fn parse_diff_layout(value: &str) -> Result<DiffLayoutMode, CliError> {
    match value {
        "unified" => Ok(DiffLayoutMode::Unified),
        "side-by-side" => Ok(DiffLayoutMode::SideBySide),
        _ => Err(bad("diff.layout", "expected 'unified' or 'side-by-side'")),
    }
}

/// Resolves the effective diff layout mode with precedence:
/// explicit `--side-by-side`/`--unified` > local/global `diff.layout` > [`DiffLayoutMode::Unified`].
pub fn resolve_diff_layout(
    explicit: Option<DiffLayoutMode>,
    prefs: &LayeredPreferences,
) -> Result<DiffLayoutMode, CliError> {
    if let Some(mode) = explicit {
        return Ok(mode);
    }
    if let Some((raw, _)) = prefs.configured_get(&PrefKey::DiffLayout) {
        return parse_diff_layout(raw);
    }
    Ok(DiffLayoutMode::Unified)
}

/// Parses and validates a `diff.side_by_side_overflow` preference value (`wrap` or `truncate`).
pub fn parse_diff_side_by_side_overflow(
    value: &str,
) -> Result<DiffSideBySideOverflowMode, CliError> {
    match value {
        "wrap" => Ok(DiffSideBySideOverflowMode::Wrap),
        "truncate" => Ok(DiffSideBySideOverflowMode::Truncate),
        _ => Err(bad(
            "diff.side_by_side_overflow",
            "expected 'wrap' or 'truncate'",
        )),
    }
}

/// Resolves the effective side-by-side overflow mode with precedence:
/// explicit `--overflow` > local/global `diff.side_by_side_overflow` > [`DiffSideBySideOverflowMode::Wrap`].
pub fn resolve_diff_side_by_side_overflow(
    explicit: Option<DiffSideBySideOverflowMode>,
    prefs: &LayeredPreferences,
) -> Result<DiffSideBySideOverflowMode, CliError> {
    if let Some(mode) = explicit {
        return Ok(mode);
    }
    if let Some((raw, _)) = prefs.configured_get(&PrefKey::DiffSideBySideOverflow) {
        return parse_diff_side_by_side_overflow(raw);
    }
    Ok(DiffSideBySideOverflowMode::Wrap)
}

/// Built-in default unified diff context line count for `diff.context`.
pub(super) const DEFAULT_DIFF_CONTEXT: usize = 3;

/// Built-in default unified diff context line count as a string.
pub(super) const DEFAULT_DIFF_CONTEXT_STR: &str = "3";

/// Parses and validates a `diff.context` preference value (non-negative integer).
pub fn parse_diff_context(value: &str) -> Result<usize, CliError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(
            "diff.context",
            "expected a non-negative integer context line count",
        ));
    }
    value
        .parse::<usize>()
        .map_err(|_| bad("diff.context", "context line count is too large"))
}

/// Resolves the effective unified diff context line count with precedence:
/// explicit `-U`/`--context` > local/global `diff.context` > [`DEFAULT_DIFF_CONTEXT`].
pub fn resolve_diff_context(
    explicit: Option<usize>,
    prefs: &LayeredPreferences,
) -> Result<usize, CliError> {
    if let Some(lines) = explicit {
        return Ok(lines);
    }
    if let Some((raw, _)) = prefs.configured_get(&PrefKey::DiffContext) {
        return parse_diff_context(raw);
    }
    Ok(DEFAULT_DIFF_CONTEXT)
}
