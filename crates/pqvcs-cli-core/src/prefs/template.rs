//! Log template placeholder and hybrid expression AST parsing with caret diagnostics.

use std::collections::BTreeMap;

use crate::diag::{closest_match, format_span_diagnostic};
use crate::display::escape;
use crate::error::CliError;

use super::template_preset::resolve_template_source;

/// All accepted log template placeholder names (20 canonical + 4 shorthands)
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
    "description_first_line",
    "branches",
    "tags",
    "git",
    "git_author",
    "git_committer",
    "op_tag",
    "working_copy",
    "conflict",
    "empty",
    "immutable",
    "parents",
    "workspaces",
];

/// Supported template expression combinator names.
const TEMPLATE_COMBINATORS: &[&str] = &["if", "separate", "label", "truncate_end"];

/// Supported semantic style names for `label(style, expr)`.
const TEMPLATE_STYLE_NAMES: &[&str] = &[
    "warning",
    "yellow",
    "conflict",
    "error",
    "red",
    "ok",
    "success",
    "working_copy",
    "green",
    "dim",
    "muted",
    "faint",
    "branch",
    "branches",
    "cyan",
    "header",
    "bold",
    "timestamp",
    "time",
    "change_id",
    "magenta",
    "revision_id",
    "blue",
    "added",
    "modified",
    "deleted",
];

/// Full untruncated list of supported placeholders for diagnostic hints.
const SUPPORTED_PLACEHOLDERS_SUMMARY: &str = "change_id, change_id_short (change), revision (commit_id), revision_short (rev), time, signer, description (desc), description_first_line, branches, tags, git, git_author, git_committer, op_tag, working_copy, conflict, empty, immutable, parents, workspaces";

/// Full list of supported `label(style, expr)` style names for diagnostic hints.
const SUPPORTED_STYLES_SUMMARY: &str = "warning, conflict, error, ok, working_copy, dim, branch, header, bold, timestamp, change_id, revision_id, added, modified, deleted";

/// Maximum nesting depth for template expressions to keep parsing bounded.
const MAX_EXPR_DEPTH: usize = 64;

/// Supported placeholders in an `ord log` formatting template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogPlaceholder {
    /// Full Change_ID (`{change_id}`).
    ChangeId,
    /// Short 8-character Change_ID prefix (`{change_id_short}`, `{change}`).
    ChangeIdShort,
    /// Full Revision hex digest (`{revision}`, `{commit_id}`).
    Revision,
    /// Short 12-character Revision hex prefix (`{revision_short}`, `{rev}`).
    RevisionShort,
    /// UTC timestamp (`{time}`).
    Time,
    /// Signer label (`{signer}`).
    Signer,
    /// Escaped revision description (`{description}`, `{desc}`).
    Description,
    /// First line of escaped revision description (`{description_first_line}`).
    DescriptionFirstLine,
    /// Comma-separated escaped branch names (`{branches}`).
    Branches,
    /// Comma-separated escaped tag names (`{tags}`).
    Tags,
    /// Mapped short Git commit hex, if colocated (`{git}`).
    Git,
    /// Escaped observed Git author, if any (`{git_author}`).
    GitAuthor,
    /// Escaped observed Git committer, if any (`{git_committer}`).
    GitCommitter,
    /// Operation tag (`rescue` / `run closed`), if any (`{op_tag}`).
    OpTag,
    /// `@` for the working-copy revision, empty otherwise (`{working_copy}`).
    WorkingCopy,
    /// `conflict` when the revision tree has conflict entries, empty otherwise (`{conflict}`).
    Conflict,
    /// `empty` when the revision has no tree changes relative to its parent(s), empty otherwise (`{empty}`).
    Empty,
    /// `immutable` when the revision is in `immutable()`, empty otherwise (`{immutable}`).
    Immutable,
    /// Space-separated short parent revision IDs (`{parents}`).
    Parents,
    /// Comma-separated escaped `<workspace>@` names pointing to this revision (`{workspaces}`).
    Workspaces,
}

impl LogPlaceholder {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "change_id" => Some(Self::ChangeId),
            "change_id_short" | "change" => Some(Self::ChangeIdShort),
            "revision" | "commit_id" => Some(Self::Revision),
            "revision_short" | "rev" => Some(Self::RevisionShort),
            "time" => Some(Self::Time),
            "signer" => Some(Self::Signer),
            "description" | "desc" => Some(Self::Description),
            "description_first_line" => Some(Self::DescriptionFirstLine),
            "branches" => Some(Self::Branches),
            "tags" => Some(Self::Tags),
            "git" => Some(Self::Git),
            "git_author" => Some(Self::GitAuthor),
            "git_committer" => Some(Self::GitCommitter),
            "op_tag" => Some(Self::OpTag),
            "working_copy" => Some(Self::WorkingCopy),
            "conflict" => Some(Self::Conflict),
            "empty" => Some(Self::Empty),
            "immutable" => Some(Self::Immutable),
            "parents" => Some(Self::Parents),
            "workspaces" => Some(Self::Workspaces),
            _ => None,
        }
    }
}

/// Semantic style selector for `label(style, expr)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateStyle {
    /// Warning highlight (bold yellow).
    Warning,
    /// Conflict or error highlight (bold red).
    Conflict,
    /// Positive / working-copy highlight (bold green).
    Ok,
    /// Dimmed / faint text.
    Dim,
    /// Branch / tag badge (bold cyan).
    Branch,
    /// Section header / bold text.
    Header,
    /// Timestamp style (cyan).
    Timestamp,
    /// Change_ID highlight (bold magenta).
    ChangeId,
    /// Revision_ID highlight (bold blue).
    RevisionId,
    /// Added status (green).
    Added,
    /// Modified status (yellow).
    Modified,
    /// Deleted status (red).
    Deleted,
}

impl TemplateStyle {
    fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "warning" | "yellow" => Some(Self::Warning),
            "conflict" | "error" | "red" => Some(Self::Conflict),
            "ok" | "success" | "working_copy" | "green" => Some(Self::Ok),
            "dim" | "muted" | "faint" => Some(Self::Dim),
            "branch" | "branches" | "cyan" => Some(Self::Branch),
            "header" | "bold" => Some(Self::Header),
            "timestamp" | "time" => Some(Self::Timestamp),
            "change_id" | "magenta" => Some(Self::ChangeId),
            "revision_id" | "blue" => Some(Self::RevisionId),
            "added" => Some(Self::Added),
            "modified" => Some(Self::Modified),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// Composable expression node inside a [`LogTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateExpr {
    /// Escaped or literal text.
    Literal(String),
    /// A revision field placeholder.
    Placeholder(LogPlaceholder),
    /// Concatenation of sub-expressions (`a ++ b`).
    Concat(Vec<TemplateExpr>),
    /// Boolean negation (`!expr`), returning `"true"` when `expr` is empty and `""` otherwise.
    Not(Box<TemplateExpr>),
    /// Conditional evaluation (`if(cond, then[, else])`).
    If {
        /// Condition expression (truthy when rendered visible text is non-empty).
        cond: Box<TemplateExpr>,
        /// Expression rendered when `cond` is truthy.
        then_branch: Box<TemplateExpr>,
        /// Optional expression rendered when `cond` is falsy.
        else_branch: Option<Box<TemplateExpr>>,
    },
    /// Joins non-empty rendered `items` with `sep` (`separate(sep, item1, ...)`).
    Separate {
        /// Separator expression.
        sep: Box<TemplateExpr>,
        /// Item expressions; empty rendered items are omitted.
        items: Vec<TemplateExpr>,
    },
    /// Applies a semantic [`TemplateStyle`] to `expr` (`label(style, expr)`).
    Label {
        /// Semantic style to apply.
        style: TemplateStyle,
        /// Inner expression to style.
        expr: Box<TemplateExpr>,
    },
    /// Truncates `expr` to at most `width` visible characters (`truncate_end(width, expr)`).
    TruncateEnd {
        /// Maximum visible character count.
        width: usize,
        /// Inner expression to truncate.
        expr: Box<TemplateExpr>,
    },
}

impl TemplateExpr {
    fn uses_placeholder(&self, target: LogPlaceholder) -> bool {
        match self {
            Self::Literal(_) => false,
            Self::Placeholder(p) => *p == target,
            Self::Concat(parts) => parts.iter().any(|p| p.uses_placeholder(target)),
            Self::Not(inner)
            | Self::Label { expr: inner, .. }
            | Self::TruncateEnd { expr: inner, .. } => inner.uses_placeholder(target),
            Self::If {
                cond,
                then_branch,
                else_branch,
            } => {
                cond.uses_placeholder(target)
                    || then_branch.uses_placeholder(target)
                    || else_branch
                        .as_deref()
                        .is_some_and(|e| e.uses_placeholder(target))
            }
            Self::Separate { sep, items } => {
                sep.uses_placeholder(target) || items.iter().any(|i| i.uses_placeholder(target))
            }
        }
    }
}

/// One segment of a parsed [`LogTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSegment {
    /// Literal text.
    Literal(String),
    /// A revision field placeholder.
    Placeholder(LogPlaceholder),
    /// A composable template expression.
    Expr(TemplateExpr),
}

/// Parsed, validated `ord log` formatting template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTemplate {
    segments: Vec<TemplateSegment>,
}

impl LogTemplate {
    /// Parses and validates a `log.template` preference value without panicking.
    ///
    /// Returns [`CliError::Config`] with key `"log.template"` (preserving
    /// `stable_kind() == "invalid_config"`), safe escaping via
    /// [`crate::display::escape`], caret underlines, typo hints, and the full
    /// untruncated placeholder list.
    pub fn parse(input: &str) -> Result<Self, CliError> {
        parse_template_segments(input)
            .map(|segments| Self { segments })
            .map_err(|diag| CliError::Config {
                key: "log.template".to_owned(),
                value: diag,
            })
    }

    /// Parses and validates a CLI `-T` / `--template` argument without panicking.
    ///
    /// Decoupled from `log.template` config errors so CLI diagnostics report
    /// CLI template context with caret underlines, typo hints, and the full
    /// untruncated placeholder list.
    pub fn parse_cli(input: &str) -> Result<Self, CliError> {
        parse_template_segments(input)
            .map(|segments| Self { segments })
            .map_err(CliError::InvalidTemplate)
    }

    /// Resolves built-in presets and layered `template-alias.<name>` entries,
    /// then parses and validates a `log.template` preference value.
    pub fn resolve_config(
        input: &str,
        aliases: &BTreeMap<String, String>,
    ) -> Result<Self, CliError> {
        let resolved =
            resolve_template_source(input, aliases).map_err(|diag| CliError::Config {
                key: "log.template".to_owned(),
                value: diag,
            })?;
        Self::parse(resolved)
    }

    /// Resolves built-in presets and layered `template-alias.<name>` entries,
    /// then parses and validates a CLI `-T` / `--template` argument.
    pub fn resolve_cli(input: &str, aliases: &BTreeMap<String, String>) -> Result<Self, CliError> {
        let resolved =
            resolve_template_source(input, aliases).map_err(CliError::InvalidTemplate)?;
        Self::parse_cli(resolved)
    }

    /// Returns the parsed template segments.
    pub fn segments(&self) -> &[TemplateSegment] {
        &self.segments
    }

    /// Whether this template references `placeholder` anywhere in its segments or expressions.
    pub fn uses_placeholder(&self, placeholder: LogPlaceholder) -> bool {
        self.segments.iter().any(|seg| match seg {
            TemplateSegment::Literal(_) => false,
            TemplateSegment::Placeholder(p) => *p == placeholder,
            TemplateSegment::Expr(expr) => expr.uses_placeholder(placeholder),
        })
    }
}

/// Returns `true` when `trimmed` starts with a top-level combinator call such as
/// `if(...)`, `separate(...)`, `label(...)`, or `truncate_end(...)`.
fn starts_with_combinator(trimmed: &str) -> bool {
    for &name in TEMPLATE_COMBINATORS {
        if let Some(after) = trimmed.strip_prefix(name)
            && after.trim_start().starts_with('(')
        {
            return true;
        }
    }
    false
}

/// Parses and validates a log template string into segments, returning a
/// formatted caret diagnostic on error.
fn parse_template_segments(input: &str) -> Result<Vec<TemplateSegment>, String> {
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

    let trimmed = input.trim_start();
    if starts_with_combinator(trimmed) {
        let mut parser = ExprParser {
            source: input,
            offset: input.len().saturating_sub(trimmed.len()),
            end: input.len(),
            depth: 0,
        };
        let expr = parser.parse_concat()?;
        parser.skip_ws();
        if parser.offset < parser.end {
            let rest = parser.rest();
            return Err(format_span_diagnostic(
                input,
                parser.offset,
                parser.end,
                &format!(
                    "unexpected trailing token '{}' in template expression",
                    escape(rest.as_bytes())
                ),
                Some("combine expressions with '++' or wrap them inside separate(...)"),
            ));
        }
        return Ok(vec![TemplateSegment::Expr(expr)]);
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
                let inner_start = idx.saturating_add(1);
                let mut close_idx: Option<usize> = None;
                let mut in_quote: Option<char> = None;
                let mut escaped = false;
                for (next_idx, next) in chars.by_ref() {
                    if let Some(q) = in_quote {
                        if escaped {
                            escaped = false;
                        } else if next == '\\' {
                            escaped = true;
                        } else if next == q {
                            in_quote = None;
                        }
                        continue;
                    }
                    if next == '"' || next == '\'' {
                        in_quote = Some(next);
                        continue;
                    }
                    if next == '}' {
                        close_idx = Some(next_idx);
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
                }
                let Some(inner_end) = close_idx else {
                    return Err(format_span_diagnostic(
                        input,
                        idx,
                        input.len(),
                        "unclosed '{' placeholder",
                        Some("add a matching '}' or escape a literal brace with '{{'"),
                    ));
                };
                let end_idx = inner_end.saturating_add(1);
                let raw_inner = input.get(inner_start..inner_end).unwrap_or("");
                let trimmed_inner = raw_inner.trim();
                let is_expr = trimmed_inner.contains('(')
                    || trimmed_inner.contains("++")
                    || trimmed_inner.starts_with(['!', '"', '\'']);
                if is_expr {
                    let mut parser = ExprParser {
                        source: input,
                        offset: inner_start,
                        end: inner_end,
                        depth: 0,
                    };
                    let expr = parser.parse_concat()?;
                    parser.skip_ws();
                    if parser.offset < parser.end {
                        let rest = parser.rest();
                        return Err(format_span_diagnostic(
                            input,
                            parser.offset,
                            parser.end,
                            &format!(
                                "unexpected trailing token '{}' in template expression",
                                escape(rest.as_bytes())
                            ),
                            Some("combine expressions with '++' or close with '}'"),
                        ));
                    }
                    if !literal.is_empty() {
                        segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
                    }
                    segments.push(TemplateSegment::Expr(expr));
                } else {
                    let placeholder = LogPlaceholder::parse(trimmed_inner).ok_or_else(|| {
                        unknown_placeholder_diag(input, idx, end_idx, trimmed_inner)
                    })?;
                    if !literal.is_empty() {
                        segments.push(TemplateSegment::Literal(std::mem::take(&mut literal)));
                    }
                    segments.push(TemplateSegment::Placeholder(placeholder));
                }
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

fn unknown_placeholder_diag(input: &str, start: usize, end: usize, name: &str) -> String {
    let hint = match closest_match(name, ALL_LOG_PLACEHOLDER_NAMES.iter().copied(), 2) {
        Some(suggestion) => format!(
            "did you mean '{suggestion}'? Supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}"
        ),
        None => format!("supported placeholders: {SUPPORTED_PLACEHOLDERS_SUMMARY}"),
    };
    format_span_diagnostic(
        input,
        start,
        end,
        &format!("unknown placeholder '{}'", escape(name.as_bytes())),
        Some(&hint),
    )
}

struct ExprParser<'a> {
    source: &'a str,
    offset: usize,
    end: usize,
    depth: usize,
}

impl<'a> ExprParser<'a> {
    fn rest(&self) -> &'a str {
        self.source.get(self.offset..self.end).unwrap_or("")
    }

    fn advance(&mut self, bytes: usize) {
        self.offset = self.offset.saturating_add(bytes).min(self.end);
    }

    fn eat(&mut self, prefix: &str) -> bool {
        if self.rest().starts_with(prefix) {
            self.advance(prefix.len());
            true
        } else {
            false
        }
    }

    fn skip_ws(&mut self) {
        let rest = self.rest();
        let trimmed = rest.trim_start();
        self.advance(rest.len().saturating_sub(trimmed.len()));
    }

    fn error(&self, start: usize, end: usize, message: &str, hint: Option<&str>) -> String {
        format_span_diagnostic(self.source, start, end, message, hint)
    }

    fn parse_concat(&mut self) -> Result<TemplateExpr, String> {
        let first = self.parse_unary()?;
        let mut parts = Vec::new();
        loop {
            self.skip_ws();
            if self.eat("++") {
                if parts.is_empty() {
                    parts.push(first.clone());
                }
                parts.push(self.parse_unary()?);
            } else {
                break;
            }
        }
        if parts.is_empty() {
            Ok(first)
        } else {
            Ok(TemplateExpr::Concat(parts))
        }
    }

    fn parse_unary(&mut self) -> Result<TemplateExpr, String> {
        self.skip_ws();
        if self.depth >= MAX_EXPR_DEPTH {
            return Err(self.error(
                self.offset,
                self.offset.saturating_add(1).min(self.end),
                "template expression nesting exceeds maximum depth",
                Some("simplify nested template combinators"),
            ));
        }
        if self.eat("!") {
            self.depth = self.depth.saturating_add(1);
            let inner = self.parse_unary();
            self.depth = self.depth.saturating_sub(1);
            return inner.map(|e| TemplateExpr::Not(Box::new(e)));
        }
        self.parse_atom()
    }

    fn parse_atom(&mut self) -> Result<TemplateExpr, String> {
        self.skip_ws();
        let start = self.offset;
        let rest = self.rest();
        if rest.is_empty() {
            return Err(self.error(
                start,
                start,
                "unexpected end of template expression",
                Some("expected a placeholder, string literal, or combinator (if, separate, label, truncate_end)"),
            ));
        }
        if rest.starts_with('"') {
            return self.parse_string_literal('"').map(TemplateExpr::Literal);
        }
        if rest.starts_with('\'') {
            return self.parse_string_literal('\'').map(TemplateExpr::Literal);
        }
        if rest.starts_with('(') {
            let lparen = self.offset;
            self.advance(1);
            self.depth = self.depth.saturating_add(1);
            let inner = self.parse_concat();
            self.depth = self.depth.saturating_sub(1);
            let inner = inner?;
            self.skip_ws();
            if !self.eat(")") {
                return Err(self.error(
                    lparen,
                    lparen.saturating_add(1),
                    "unclosed '(' in template expression",
                    Some("add a matching ')' to close the group"),
                ));
            }
            return Ok(inner);
        }

        let ident_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if ident_len == 0 {
            let ch = rest.chars().next().unwrap_or('?');
            let mut buf = [0u8; 4];
            let ch_esc = escape(ch.encode_utf8(&mut buf).as_bytes());
            return Err(self.error(
                start,
                start.saturating_add(ch.len_utf8()),
                &format!("unexpected token '{ch_esc}' in template expression"),
                Some("expected a placeholder, string literal, or combinator (if, separate, label, truncate_end)"),
            ));
        }
        let ident = rest.get(..ident_len).unwrap_or("");
        let ident_end = start.saturating_add(ident_len);
        self.offset = ident_end;
        self.skip_ws();

        if self.rest().starts_with('(') {
            let lparen = self.offset;
            self.advance(1);
            self.depth = self.depth.saturating_add(1);
            let call = self.parse_combinator(ident, start, ident_end, lparen);
            self.depth = self.depth.saturating_sub(1);
            return call;
        }

        let placeholder = LogPlaceholder::parse(ident)
            .ok_or_else(|| unknown_placeholder_diag(self.source, start, ident_end, ident))?;
        Ok(TemplateExpr::Placeholder(placeholder))
    }

    fn parse_string_literal(&mut self, quote: char) -> Result<String, String> {
        let start = self.offset;
        self.advance(quote.len_utf8());
        let content_start = self.offset;
        let src = self.rest();
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_rel: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, esc)) = chars.next() else {
                    return Err(self.error(
                        content_start.saturating_add(idx),
                        self.end,
                        "unterminated escape sequence in template string literal",
                        Some("complete the escape sequence and close the string literal"),
                    ));
                };
                match esc {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else if ch == quote {
                end_rel = Some(idx.saturating_add(ch.len_utf8()));
                break;
            } else {
                out.push(ch);
            }
        }
        let Some(after) = end_rel else {
            return Err(self.error(
                start,
                self.end,
                "unterminated string literal in template expression",
                Some(&format!("add a closing {quote} to terminate the string")),
            ));
        };
        self.offset = content_start.saturating_add(after);
        Ok(out)
    }

    fn parse_combinator(
        &mut self,
        name: &str,
        name_start: usize,
        name_end: usize,
        lparen: usize,
    ) -> Result<TemplateExpr, String> {
        match name {
            "if" => self.parse_if(lparen),
            "separate" => self.parse_separate(lparen),
            "label" => self.parse_label(lparen),
            "truncate_end" => self.parse_truncate_end(lparen),
            other => {
                let hint = match closest_match(other, TEMPLATE_COMBINATORS.iter().copied(), 2) {
                    Some(suggestion) => format!(
                        "did you mean '{suggestion}'? Supported combinators: if, separate, label, truncate_end"
                    ),
                    None => {
                        "supported combinators: if(cond, then[, else]), separate(sep, ...), label(style, expr), truncate_end(width, expr)".to_owned()
                    }
                };
                Err(self.error(
                    name_start,
                    name_end,
                    &format!("unknown template combinator '{}'", escape(other.as_bytes())),
                    Some(&hint),
                ))
            }
        }
    }

    fn parse_if(&mut self, lparen: usize) -> Result<TemplateExpr, String> {
        let mut args = self.parse_expr_args("if", lparen)?;
        if args.len() < 2 || args.len() > 3 {
            return Err(self.error(
                lparen,
                self.offset,
                &format!("if(...) expects 2 or 3 arguments, found {}", args.len()),
                Some("use if(cond, then) or if(cond, then, else)"),
            ));
        }
        let else_branch = if args.len() == 3 {
            args.pop().map(Box::new)
        } else {
            None
        };
        let then_branch = args.pop().ok_or_else(|| {
            self.error(lparen, self.offset, "if(...) requires a then-branch", None)
        })?;
        let cond = args
            .pop()
            .ok_or_else(|| self.error(lparen, self.offset, "if(...) requires a condition", None))?;
        Ok(TemplateExpr::If {
            cond: Box::new(cond),
            then_branch: Box::new(then_branch),
            else_branch,
        })
    }

    fn parse_separate(&mut self, lparen: usize) -> Result<TemplateExpr, String> {
        let mut args = self.parse_expr_args("separate", lparen)?;
        if args.len() < 2 {
            return Err(self.error(
                lparen,
                self.offset,
                "separate(...) requires a separator and at least one item",
                Some("use separate(\" \", expr1, expr2, ...)"),
            ));
        }
        let sep = args.remove(0);
        Ok(TemplateExpr::Separate {
            sep: Box::new(sep),
            items: args,
        })
    }

    fn parse_label(&mut self, lparen: usize) -> Result<TemplateExpr, String> {
        self.skip_ws();
        let style_start = self.offset;
        let style_name = if self.rest().starts_with('"') {
            self.parse_string_literal('"')?
        } else if self.rest().starts_with('\'') {
            self.parse_string_literal('\'')?
        } else {
            let len = self
                .rest()
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if len == 0 {
                return Err(self.error(
                    style_start,
                    style_start.saturating_add(1).min(self.end),
                    "label(...) expects a style name as its first argument",
                    Some(&format!("supported styles: {SUPPORTED_STYLES_SUMMARY}")),
                ));
            }
            let raw = self.rest().get(..len).unwrap_or("").to_owned();
            self.advance(len);
            raw
        };
        let style_end = self.offset;
        let style = TemplateStyle::parse(&style_name).ok_or_else(|| {
            let hint = match closest_match(&style_name, TEMPLATE_STYLE_NAMES.iter().copied(), 2) {
                Some(s) => {
                    format!("did you mean '{s}'? Supported styles: {SUPPORTED_STYLES_SUMMARY}")
                }
                None => format!("supported styles: {SUPPORTED_STYLES_SUMMARY}"),
            };
            self.error(
                style_start,
                style_end,
                &format!("unknown label style '{}'", escape(style_name.as_bytes())),
                Some(&hint),
            )
        })?;
        self.skip_ws();
        if !self.eat(",") {
            return Err(self.error(
                self.offset,
                self.offset.saturating_add(1).min(self.end),
                "expected ',' after label(...) style name",
                Some("use label(\"warning\", expr)"),
            ));
        }
        let expr = self.parse_concat()?;
        self.skip_ws();
        if !self.eat(")") {
            return Err(self.error(
                lparen,
                lparen.saturating_add(1),
                "expected ')' after label(style, expr)",
                Some("label(...) takes exactly 2 arguments: label(style, expr)"),
            ));
        }
        Ok(TemplateExpr::Label {
            style,
            expr: Box::new(expr),
        })
    }

    fn parse_truncate_end(&mut self, lparen: usize) -> Result<TemplateExpr, String> {
        self.skip_ws();
        let width_start = self.offset;
        let digits_len = self.rest().bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            let bad_len = self
                .rest()
                .bytes()
                .take_while(|b| !matches!(b, b',' | b')') && !b.is_ascii_whitespace())
                .count()
                .max(1);
            return Err(self.error(
                width_start,
                width_start.saturating_add(bad_len).min(self.end),
                "truncate_end(...) expects a non-negative integer width as its first argument",
                Some("use truncate_end(40, description_first_line)"),
            ));
        }
        let digits = self.rest().get(..digits_len).unwrap_or("");
        let width_end = width_start.saturating_add(digits_len);
        let width: usize = digits.parse().map_err(|_| {
            self.error(
                width_start,
                width_end,
                "truncate_end(...) width is too large",
                Some("provide a smaller non-negative integer width"),
            )
        })?;
        self.offset = width_end;
        self.skip_ws();
        if !self.eat(",") {
            return Err(self.error(
                self.offset,
                self.offset.saturating_add(1).min(self.end),
                "expected ',' after truncate_end(...) width",
                Some("use truncate_end(40, description_first_line)"),
            ));
        }
        let expr = self.parse_concat()?;
        self.skip_ws();
        if !self.eat(")") {
            return Err(self.error(
                lparen,
                lparen.saturating_add(1),
                "expected ')' after truncate_end(width, expr)",
                Some("truncate_end(...) takes exactly 2 arguments: truncate_end(width, expr)"),
            ));
        }
        Ok(TemplateExpr::TruncateEnd {
            width,
            expr: Box::new(expr),
        })
    }

    fn parse_expr_args(&mut self, name: &str, lparen: usize) -> Result<Vec<TemplateExpr>, String> {
        let mut args = Vec::new();
        self.skip_ws();
        if self.eat(")") {
            return Ok(args);
        }
        loop {
            args.push(self.parse_concat()?);
            self.skip_ws();
            if self.eat(",") {
                self.skip_ws();
                if self.rest().starts_with(')') {
                    return Err(self.error(
                        self.offset,
                        self.offset.saturating_add(1).min(self.end),
                        &format!("expected argument after ',' in {name}(...)"),
                        Some("remove the trailing ',' or provide another expression"),
                    ));
                }
                continue;
            }
            if self.eat(")") {
                return Ok(args);
            }
            return Err(self.error(
                lparen,
                lparen.saturating_add(1),
                &format!("expected ',' or ')' in {name}(...)"),
                Some(&format!("close {name}(...) with ')'")),
            ));
        }
    }
}
