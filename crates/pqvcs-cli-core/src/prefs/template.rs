//! Log template placeholder parsing and caret diagnostics.

use crate::diag::{closest_match, format_span_diagnostic};
use crate::display::escape;

use super::{LogPlaceholder, TemplateSegment};

/// All accepted log template placeholder names (14 canonical + 4 shorthands)
/// used for Levenshtein typo suggestions.
pub const ALL_LOG_PLACEHOLDER_NAMES: &[&str] = &[
    "change_id",
    "change_id_short",
    "change",
    "revision",
    "commit_id",
    "revision_short",
    "rev",
    "time",
    "signer",
    "description",
    "desc",
    "branches",
    "tags",
    "git",
    "git_author",
    "git_committer",
    "op_tag",
    "working_copy",
];

/// Full untruncated list of supported placeholders for diagnostic hints.
const SUPPORTED_PLACEHOLDERS_SUMMARY: &str = "change_id, change_id_short (change), revision (commit_id), revision_short (rev), time, signer, description (desc), branches, tags, git, git_author, git_committer, op_tag, working_copy";

/// Parses and validates a log template string into segments, returning a
/// formatted caret diagnostic on error.
pub(super) fn parse_template_segments(input: &str) -> Result<Vec<TemplateSegment>, String> {
    if input.is_empty() {
        return Err(format_span_diagnostic(
            input,
            0,
            0,
            "template cannot be empty",
            Some(&format!(
                "supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}"
            )),
        ));
    }
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut chars = input.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some((_, 'n')) => literal.push('\n'),
                Some((_, 't')) => literal.push('\t'),
                Some((_, '\\')) => literal.push('\\'),
                Some((_, '{')) => literal.push('{'),
                Some((_, '}')) => literal.push('}'),
                Some((_, other)) => {
                    literal.push('\\');
                    literal.push(other);
                }
                None => literal.push('\\'),
            },
            '{' => {
                if chars.peek().is_some_and(|&(_, next)| next == '{') {
                    let _ = chars.next();
                    literal.push('{');
                    continue;
                }
                let mut name = String::new();
                let mut close_end: Option<usize> = None;
                for (next_idx, next) in chars.by_ref() {
                    if next == '}' {
                        close_end = Some(next_idx.saturating_add(1));
                        break;
                    }
                    if next == '{' {
                        return Err(format_span_diagnostic(
                            input,
                            next_idx,
                            next_idx.saturating_add(1),
                            "unexpected '{' inside placeholder",
                            Some(
                                "close the placeholder with '}' or escape a literal brace with '{{'",
                            ),
                        ));
                    }
                    name.push(next);
                }
                let Some(end_idx) = close_end else {
                    return Err(format_span_diagnostic(
                        input,
                        idx,
                        input.len(),
                        "unclosed '{' placeholder",
                        Some("add a matching '}' or escape a literal brace with '{{'"),
                    ));
                };
                let trimmed = name.trim();
                let placeholder = LogPlaceholder::parse(trimmed).ok_or_else(|| {
                    let hint = match closest_match(
                        trimmed,
                        ALL_LOG_PLACEHOLDER_NAMES.iter().copied(),
                        2,
                    ) {
                        Some(suggestion) => format!(
                            "did you mean '{suggestion}'? Supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}"
                        ),
                        None => {
                            format!("supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}")
                        }
                    };
                    format_span_diagnostic(
                        input,
                        idx,
                        end_idx,
                        &format!("unknown placeholder '{}'", escape(trimmed.as_bytes())),
                        Some(&hint),
                    )
                })?;
                if !literal.is_empty() {
                    segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
                }
                segments.push(TemplateSegment::Placeholder(placeholder));
            }
            '}' => {
                if chars.peek().is_some_and(|&(_, next)| next == '}') {
                    let _ = chars.next();
                    literal.push('}');
                } else {
                    return Err(format_span_diagnostic(
                        input,
                        idx,
                        idx.saturating_add(1),
                        "unmatched '}' in template",
                        Some("escape a literal closing brace with '}}'"),
                    ));
                }
            }
            other => literal.push(other),
        }
    }

    if !literal.is_empty() {
        segments.push(TemplateSegment::Literal(literal));
    }
    Ok(segments)
}
