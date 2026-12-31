//! each call; add a Change_ID index to [`OpIndex`] if that shows in timings.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::diag::{closest_match, format_span_diagnostic};
use pqvcs_kernel::history::View;

use crate::display::escape;
use crate::error::CliError;
use crate::prefs::MAX_REVSET_ALIAS_DEPTH;

use super::date::parse_date_spec;
use super::parser_args::{find_word_end, find_word_end_without_dag};
use super::{alias_source, parse_revset_with_aliases, resolve_exact_base};
use super::{parse_revset_path, RevsetExpr, REVSET_FUNCTIONS};

/// A parsed string argument paired with its `[start, end)` byte span in the source.
pub(super) type SpannedString = (String, usize, usize);

pub(super) struct Parser<'a, 'r, 'b> {
    pub(super) source: &'a str,
    pub(super) offset: usize,
    pub(super) view: Option<&'a View>,
    pub(super) remotes: &'r mut alias_source::RemoteBranchSource<'b>,
    pub(super) aliases: &'a BTreeMap<String, String>,
    pub(super) seen: &'a mut BTreeSet<String>,
    pub(super) depth: usize,
}

impl<'a> Parser<'a, '_, '_> {
    pub(super) fn rest(&self) -> &'a str {
        self.source.get(self.offset..).unwrap_or("")
    }

    pub(super) fn advance(&mut self, bytes: usize) {
        self.offset = self.offset.saturating_add(bytes).min(self.source.len());
    }

    pub(super) fn eat(&mut self, prefix: &str) -> bool {
        if self.rest().starts_with(prefix) {
            self.advance(prefix.len());
            true
        } else {
            false
        }
    }

    pub(super) fn skip_ws(&mut self) {
        let rest = self.rest();
        let trimmed = rest.trim_start();
        self.advance(rest.len().saturating_sub(trimmed.len()));
    }

    pub(super) fn error_at(
        &self,
        start: usize,
        end: usize,
        message: &str,
        hint: Option<&str>,
    ) -> CliError {
        CliError::InvalidRevset(format_span_diagnostic(
            self.source,
            start,
            end,
            message,
            hint,
        ))
    }

    /// Precedence 1 (lowest): `a | b | c`
    pub(super) fn parse_union(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_intersect_diff()?;
        loop {
            self.skip_ws();
            if self.eat("|") {
                let rhs = self.parse_intersect_diff()?;
                lhs = RevsetExpr::Union(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    /// Precedence 2: `a & b`, `a ~ b`
    pub(super) fn parse_intersect_diff(&mut self) -> Result<RevsetExpr, CliError> {
        let mut lhs = self.parse_range()?;
        loop {
            self.skip_ws();
            if self.eat("&") {
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Intersect(Box::new(lhs), Box::new(rhs));
            } else if self.eat("~") {
                let rhs = self.parse_range()?;
                lhs = RevsetExpr::Diff(Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    /// Precedence 3: `a..b`, `..b`, `a..`, `a::b`, `::b`, `a::`
    pub(super) fn parse_range(&mut self) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        let op_start = self.offset;
        let prefix_dag = if self.eat("..") {
            Some(false)
        } else if self.eat("::") {
            Some(true)
        } else {
            None
        };
        if let Some(is_dag) = prefix_dag {
            let op_end = self.offset;
            let op = if is_dag { "::" } else { ".." };
            self.skip_ws();
            if self.rest().is_empty()
                || self.rest().starts_with(['|', '&', '~', ')'])
                || self.rest().starts_with("..")
                || self.rest().starts_with("::")
            {
                let hint = if is_dag {
                    "use '::B' for ancestors of B, 'A::' for descendants of A, or 'A::B' for an inclusive DAG range"
                } else {
                    "use '..B' for ancestors of B or 'A..B' for a range"
                };
                return Err(self.error_at(
                    op_start,
                    op_end,
                    &format!("expected revision after '{op}'"),
                    Some(hint),
                ));
            }
            let to = self.parse_primary()?;
            self.skip_ws();
            if self.rest().starts_with("..") || self.rest().starts_with("::") {
                return Err(self.error_at(
                    self.offset,
                    self.offset.saturating_add(2),
                    "chained range operators are not allowed",
                    Some("group sub-expressions with parentheses or combine ranges with '|' / '&'"),
                ));
            }
            return Ok(if is_dag {
                RevsetExpr::DagRange {
                    from: None,
                    to: Some(Box::new(to)),
                }
            } else {
                RevsetExpr::Range {
                    from: None,
                    to: Some(Box::new(to)),
                }
            });
        }

        let lhs = self.parse_primary()?;
        self.skip_ws();
        let infix_dag = if self.eat("..") {
            Some(false)
        } else if self.eat("::") {
            Some(true)
        } else {
            None
        };
        if let Some(is_dag) = infix_dag {
            self.skip_ws();
            if self.rest().starts_with("..") || self.rest().starts_with("::") {
                return Err(self.error_at(
                    self.offset,
                    self.offset.saturating_add(2),
                    "chained range operators are not allowed",
                    Some("group sub-expressions with parentheses or combine ranges with '|' / '&'"),
                ));
            }
            let to = if self.rest().is_empty() || self.rest().starts_with(['|', '&', '~', ')']) {
                None
            } else {
                let rhs = self.parse_primary()?;
                self.skip_ws();
                if self.rest().starts_with("..") || self.rest().starts_with("::") {
                    return Err(self.error_at(
                        self.offset,
                        self.offset.saturating_add(2),
                        "chained range operators are not allowed",
                        Some(
                            "group sub-expressions with parentheses or combine ranges with '|' / '&'",
                        ),
                    ));
                }
                Some(Box::new(rhs))
            };
            return Ok(if is_dag {
                RevsetExpr::DagRange {
                    from: Some(Box::new(lhs)),
                    to,
                }
            } else {
                RevsetExpr::Range {
                    from: Some(Box::new(lhs)),
                    to,
                }
            });
        }
        Ok(lhs)
    }

    /// Precedence 4 (highest): `(expr)`, functions, or single-revision symbols.
    pub(super) fn parse_primary(&mut self) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if self.rest().is_empty() {
            return Err(self.error_at(
                self.offset,
                self.offset,
                "unexpected end of revset expression",
                Some("expected a revision, function call, or '(...)'"),
            ));
        }
        if self.rest().starts_with('(') {
            let lparen = self.offset;
            self.advance(1);
            let inner = self.parse_union()?;
            self.skip_ws();
            if !self.eat(")") {
                return Err(self.error_at(
                    lparen,
                    lparen.saturating_add(1),
                    "unclosed '('",
                    Some("add a matching ')' to close the group"),
                ));
            }
            return Ok(inner);
        }
        if self.rest().starts_with(['|', '&', '~', ')']) {
            let ch = self.rest().chars().next().unwrap_or('?');
            let mut utf8_buf = [0u8; 4];
            let ch_escaped = escape(ch.encode_utf8(&mut utf8_buf).as_bytes());
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(ch.len_utf8()),
                &format!("unexpected '{ch_escaped}'"),
                Some("expected a revision, function call, or '(...)'"),
            ));
        }

        // Check exact branch/remote ref (including names containing `::`) before
        // splitting on `::`.
        let word_start = self.offset;
        let full_len = find_word_end_without_dag(self.rest());
        if let Some(full_word) = self
            .source
            .get(word_start..word_start.saturating_add(full_len))
            && full_word.contains("::")
            && alias_source::is_exact_ref_or_offset(self.view, self.remotes, full_word)?
        {
            self.offset = word_start.saturating_add(full_len);
            return Ok(RevsetExpr::Symbol(full_word.to_owned()));
        }

        // Scan up to the next whitespace, delimiter, `..`, or `::`.
        let word_len = find_word_end(self.rest());
        let word_end = word_start.saturating_add(word_len);
        let word = self.source.get(word_start..word_end).ok_or_else(|| {
            self.error_at(
                word_start,
                self.source.len(),
                "malformed revset token",
                Some("run 'ord help revsets' for supported syntax"),
            )
        })?;
        let after_word = self.source.get(word_end..).unwrap_or("");

        if after_word.starts_with('(') {
            let lparen = word_end;
            self.offset = lparen.saturating_add(1);
            return self.parse_function(word, word_start, word_end, lparen);
        }

        // Exact branch or remote ref name (or + parent offset) wins before splitting on `~`.
        if alias_source::is_exact_ref_or_offset(self.view, self.remotes, word)? {
            self.offset = word_end;
            return Ok(RevsetExpr::Symbol(word.to_owned()));
        }

        // Expand exact revset alias (when not shadowed by a branch, tag, or remote ref).
        if resolve_exact_base(View::DEFAULT_WORKSPACE, self.view, self.remotes, word)?.is_none()
            && let Some(target) = self.aliases.get(word)
        {
            if !self.seen.insert(word.to_owned()) {
                return Err(self.error_at(
                    word_start,
                    word_end,
                    &format!("recursive revset alias '{}'", escape(word.as_bytes())),
                    Some("remove the cycle from your revset alias definition"),
                ));
            }
            if self.depth >= MAX_REVSET_ALIAS_DEPTH {
                self.seen.remove(word);
                return Err(self.error_at(
                    word_start,
                    word_end,
                    &format!(
                        "revset alias expansion exceeded maximum depth ({MAX_REVSET_ALIAS_DEPTH})"
                    ),
                    Some("simplify nested revset alias definitions"),
                ));
            }
            let expanded = parse_revset_with_aliases(
                target,
                self.view,
                self.remotes,
                self.aliases,
                self.seen,
                self.depth.saturating_add(1),
            );
            self.seen.remove(word);
            self.offset = word_end;
            return expanded;
        }

        // Split on the first `~` that is NOT a `~N` parent offset (where N is ASCII digits).
        if let Some(tilde_pos) = find_diff_tilde(word) {
            let prefix = word.get(..tilde_pos).unwrap_or("");
            if prefix.is_empty() {
                return Err(self.error_at(
                    word_start,
                    word_start.saturating_add(1),
                    "unexpected '~'",
                    Some("use 'A ~ B' for set difference or 'A~N' for Nth first-parent"),
                ));
            }
            self.offset = word_start.saturating_add(tilde_pos);
            return Ok(RevsetExpr::Symbol(prefix.to_owned()));
        }

        self.offset = word_end;
        Ok(RevsetExpr::Symbol(word.to_owned()))
    }

    pub(super) fn parse_zero_arg(&mut self, name: &str) -> Result<(), CliError> {
        self.skip_ws();
        if self.eat(")") {
            return Ok(());
        }
        let end = self
            .rest()
            .find(')')
            .map_or(self.source.len(), |pos| self.offset.saturating_add(pos));
        Err(self.error_at(
            self.offset,
            end.max(self.offset.saturating_add(1)),
            &format!("{name}() does not take arguments"),
            Some(&format!("call '{name}()' with empty parentheses")),
        ))
    }

    pub(super) fn parse_single_expr_arg(
        &mut self,
        name: &str,
        lparen: usize,
    ) -> Result<RevsetExpr, CliError> {
        self.skip_ws();
        if self.rest().starts_with(')') {
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(1),
                &format!("{name}(...) requires an argument"),
                Some(&format!("pass a revision or revset, e.g. '{name}(@)'")),
            ));
        }
        let inner = self.parse_union()?;
        self.skip_ws();
        if !self.eat(")") {
            return Err(self.error_at(
                lparen,
                lparen.saturating_add(1),
                &format!("expected ')' after {name}(...) argument"),
                Some("add a matching ')' to close the function call"),
            ));
        }
        Ok(inner)
    }

    pub(super) fn parse_function(
        &mut self,
        name: &str,
        name_start: usize,
        name_end: usize,
        lparen: usize,
    ) -> Result<RevsetExpr, CliError> {
        match name {
            "all" => {
                self.parse_zero_arg("all")?;
                Ok(RevsetExpr::All)
            }
            "heads" => {
                self.skip_ws();
                if self.eat(")") {
                    return Ok(RevsetExpr::Heads(None));
                }
                let inner = self.parse_union()?;
                self.skip_ws();
                if !self.eat(")") {
                    return Err(self.error_at(
                        lparen,
                        lparen.saturating_add(1),
                        "expected ')' after heads(...) argument",
                        Some("add a matching ')' to close heads(...)"),
                    ));
                }
                Ok(RevsetExpr::Heads(Some(Box::new(inner))))
            }
            "ancestors" => Ok(RevsetExpr::Ancestors(Box::new(
                self.parse_single_expr_arg("ancestors", lparen)?,
            ))),
            "descendants" => Ok(RevsetExpr::Descendants(Box::new(
                self.parse_single_expr_arg("descendants", lparen)?,
            ))),
            "children" => Ok(RevsetExpr::Children(Box::new(
                self.parse_single_expr_arg("children", lparen)?,
            ))),
            "parents" => Ok(RevsetExpr::Parents(Box::new(
                self.parse_single_expr_arg("parents", lparen)?,
            ))),
            "roots" => Ok(RevsetExpr::Roots(Box::new(
                self.parse_single_expr_arg("roots", lparen)?,
            ))),
            "fork_point" => Ok(RevsetExpr::ForkPoint(Box::new(
                self.parse_single_expr_arg("fork_point", lparen)?,
            ))),
            "working_copies" => {
                self.parse_zero_arg("working_copies")?;
                Ok(RevsetExpr::WorkingCopies)
            }
            "trunk" => {
                self.parse_zero_arg("trunk")?;
                Ok(RevsetExpr::Trunk)
            }
            "mutable" => {
                self.parse_zero_arg("mutable")?;
                Ok(RevsetExpr::Mutable)
            }
            "immutable" => {
                self.parse_zero_arg("immutable")?;
                Ok(RevsetExpr::Immutable)
            }
            "bookmarks" => {
                self.skip_ws();
                if self.eat(")") {
                    return Ok(RevsetExpr::Bookmarks(None));
                }
                let (pattern, _, _) = self.parse_string_arg("bookmarks", lparen)?;
                Ok(RevsetExpr::Bookmarks(Some(pattern)))
            }
            "conflicts" => {
                self.parse_zero_arg("conflicts")?;
                Ok(RevsetExpr::Conflicts)
            }
            "files" => {
                let (raw, arg_start, arg_end) = self.parse_string_arg("files", lparen)?;
                let parts = parse_revset_path(&raw).map_err(|_| {
                    self.error_at(
                        arg_start,
                        arg_end,
                        &format!(
                            "invalid path '{}' in files(...)",
                            escape(raw.trim().as_bytes())
                        ),
                        Some("provide a non-empty repository-relative path without '..' or '\\'"),
                    )
                })?;
                Ok(RevsetExpr::Files(parts))
            }
            "diff_contains" => {
                let (pattern, path_opt) =
                    self.parse_one_or_two_string_args("diff_contains", lparen)?;
                let path = match path_opt {
                    Some((path_raw, path_start, path_end)) => Some(
                        parse_revset_path(&path_raw).map_err(|_| {
                            self.error_at(
                                path_start,
                                path_end,
                                &format!(
                                    "invalid path '{}' in diff_contains(...)",
                                    escape(path_raw.trim().as_bytes())
                                ),
                                Some("provide a non-empty repository-relative path without '..' or '\\'"),
                            )
                        })?,
                    ),
                    None => None,
                };
                Ok(RevsetExpr::DiffContains { pattern, path })
            }
            "empty" => {
                self.parse_zero_arg("empty")?;
                Ok(RevsetExpr::Empty)
            }
            "merges" => {
                self.parse_zero_arg("merges")?;
                Ok(RevsetExpr::Merges)
            }
            "description" => {
                let (text, _, _) = self.parse_string_arg("description", lparen)?;
                Ok(RevsetExpr::Description(text))
            }
            "author" => {
                let (text, _, _) = self.parse_string_arg("author", lparen)?;
                Ok(RevsetExpr::Author(text))
            }
            "agent" => {
                self.skip_ws();
                if self.eat(")") {
                    return Ok(RevsetExpr::Agent(None));
                }
                let (text, arg_start, arg_end) = self.parse_string_arg("agent", lparen)?;
                if text.is_empty() {
                    return Err(self.error_at(
                        arg_start,
                        arg_end,
                        "agent(...) query cannot be empty",
                        Some("call 'agent()' for all agent revisions or pass a non-empty workload/run query"),
                    ));
                }
                Ok(RevsetExpr::Agent(Some(text)))
            }
            "mine" => {
                self.parse_zero_arg("mine")?;
                Ok(RevsetExpr::Mine)
            }
            "after" => {
                let (raw, arg_start, arg_end) = self.parse_string_arg("after", lparen)?;
                let spec = parse_date_spec(&raw).map_err(|_| {
                    self.error_at(
                        arg_start,
                        arg_end,
                        &format!(
                            "invalid date or duration '{}'",
                            escape(raw.trim().as_bytes())
                        ),
                        Some("use YYYY-MM-DD, RFC 3339 UTC, relative duration (e.g. '7d', '2h'), or 'today'"),
                    )
                })?;
                Ok(RevsetExpr::After(spec))
            }
            "before" => {
                let (raw, arg_start, arg_end) = self.parse_string_arg("before", lparen)?;
                let spec = parse_date_spec(&raw).map_err(|_| {
                    self.error_at(
                        arg_start,
                        arg_end,
                        &format!(
                            "invalid date or duration '{}'",
                            escape(raw.trim().as_bytes())
                        ),
                        Some("use YYYY-MM-DD, RFC 3339 UTC, relative duration (e.g. '7d', '2h'), or 'today'"),
                    )
                })?;
                Ok(RevsetExpr::Before(spec))
            }
            other => {
                let hint = match closest_match(other, REVSET_FUNCTIONS.iter().copied(), 2) {
                    Some(suggestion) => format!("did you mean '{suggestion}'?"),
                    None => {
                        "run 'ord help revsets' to see all supported revset functions".to_owned()
                    }
                };
                Err(self.error_at(
                    name_start,
                    name_end,
                    &format!("unknown revset function '{}'", escape(other.as_bytes())),
                    Some(&hint),
                ))
            }
        }
    }
}

/// Finds the byte index of the first `~` in `word` that is NOT followed by a
/// positive ASCII integer offset (such as `~1` or `~2-`).
pub(super) fn find_diff_tilde(word: &str) -> Option<usize> {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'~' {
            let mut j = i.saturating_add(1);
            let mut has_digit = false;
            while let Some(&d) = bytes.get(j) {
                if d.is_ascii_digit() {
                    has_digit = true;
                    j = j.saturating_add(1);
                } else {
                    break;
                }
            }
            let valid_offset = has_digit
                && match bytes.get(j) {
                    None => true,
                    Some(b'-' | b'~' | b'^') => true,
                    Some(_) => false,
                };
            if !valid_offset {
                return Some(i);
            }
            i = j;
            continue;
        }
        i = i.saturating_add(1);
    }
    None
}
