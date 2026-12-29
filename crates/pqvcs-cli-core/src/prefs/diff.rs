//! Diff display preference parsing and resolution (`diff.syntax`).

use super::{LayeredPreferences, PrefKey};
use crate::error::CliError;
use crate::repo::bad;

/// Built-in default syntax highlighting mode for `diff.syntax`.
pub(super) const DEFAULT_DIFF_SYNTAX_STR: &str = "auto";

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
