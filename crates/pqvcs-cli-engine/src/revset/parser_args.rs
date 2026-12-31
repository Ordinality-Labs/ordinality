//! String-argument parsing and token-boundary helpers for the revset [`Parser`].

use super::{Parser, SpannedString};
use crate::error::CliError;

impl Parser<'_, '_, '_> {
    /// Parses a single quoted or unquoted text argument up to `)`, returning
    /// `(value, arg_start, arg_end)`.
    pub(super) fn parse_string_arg(
        &mut self,
        func_name: &str,
        lparen: usize,
    ) -> Result<(String, usize, usize), CliError> {
        self.skip_ws();
        let arg_start = self.offset;
        if self.eat("\"") {
            return self.parse_quoted_arg(arg_start, '"', func_name);
        }
        if self.eat("'") {
            return self.parse_quoted_arg(arg_start, '\'', func_name);
        }
        let Some(close_pos) = self.rest().find(')') else {
            return Err(self.error_at(
                lparen,
                lparen.saturating_add(1),
                &format!("unclosed '(' in {func_name}(...)"),
                Some("add a matching ')' to close the function call"),
            ));
        };
        let raw_slice = self.rest().get(..close_pos).unwrap_or("");
        let raw = raw_slice.trim();
        let arg_end = arg_start.saturating_add(close_pos);
        if raw.is_empty() {
            return Err(self.error_at(
                arg_start,
                arg_end.max(arg_start.saturating_add(1)),
                &format!("{func_name}(...) requires a text argument"),
                Some(&format!("pass a value inside '{func_name}(...)'")),
            ));
        }
        self.offset = arg_end.saturating_add(1);
        Ok((raw.to_owned(), arg_start, arg_end))
    }

    fn parse_quoted_arg(
        &mut self,
        quote_start: usize,
        quote: char,
        func_name: &str,
    ) -> Result<(String, usize, usize), CliError> {
        let content_start = self.offset;
        let src = self.rest();
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_idx: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, escaped)) = chars.next() else {
                    return Err(self.error_at(
                        content_start.saturating_add(idx),
                        self.source.len(),
                        &format!("unterminated escape in {func_name}(...)"),
                        Some("complete the escape sequence and close the string literal"),
                    ));
                };
                out.push(escaped);
            } else if ch == quote {
                end_idx = Some(idx.saturating_add(ch.len_utf8()));
                break;
            } else {
                out.push(ch);
            }
        }
        let Some(after_quote_idx) = end_idx else {
            return Err(self.error_at(
                quote_start,
                self.source.len(),
                &format!("unterminated string literal in {func_name}(...)"),
                Some(&format!("add a closing {quote} to terminate the string")),
            ));
        };
        let arg_end = content_start.saturating_add(after_quote_idx);
        self.offset = arg_end;
        self.skip_ws();
        if !self.eat(")") {
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(1),
                &format!("expected ')' after {func_name}(...) string argument"),
                Some("add a matching ')' after the closing quote"),
            ));
        }
        Ok((out, quote_start, arg_end))
    }

    /// Parses one required string argument and an optional comma-separated
    /// second string argument up to `)`.
    pub(super) fn parse_one_or_two_string_args(
        &mut self,
        func_name: &str,
        lparen: usize,
    ) -> Result<(String, Option<SpannedString>), CliError> {
        let first = self.parse_string_item(func_name, lparen)?;
        self.skip_ws();
        if self.eat(")") {
            return Ok((first, None));
        }
        if !self.eat(",") {
            return Err(self.error_at(
                self.offset,
                self.offset.saturating_add(1),
                &format!("expected ',' or ')' after {func_name}(...) argument"),
                Some("separate optional arguments with ',' or close with ')'"),
            ));
        }
        let second = self.parse_string_arg(func_name, lparen)?;
        Ok((first, Some(second)))
    }

    /// Parses a single quoted or unquoted string argument, stopping before
    /// `,` or `)` without consuming the delimiter.
    fn parse_string_item(&mut self, func_name: &str, lparen: usize) -> Result<String, CliError> {
        self.skip_ws();
        let arg_start = self.offset;
        if self.eat("\"") {
            return self.parse_quoted_item(arg_start, '"', func_name);
        }
        if self.eat("'") {
            return self.parse_quoted_item(arg_start, '\'', func_name);
        }
        let Some(delim_pos) = self.rest().find([',', ')']) else {
            return Err(self.error_at(
                lparen,
                lparen.saturating_add(1),
                &format!("unclosed '(' in {func_name}(...)"),
                Some("add a matching ')' to close the function call"),
            ));
        };
        let raw = self.rest().get(..delim_pos).unwrap_or("").trim();
        let arg_end = arg_start.saturating_add(delim_pos);
        if raw.is_empty() {
            return Err(self.error_at(
                arg_start,
                arg_end.max(arg_start.saturating_add(1)),
                &format!("{func_name}(...) requires a text argument"),
                Some(&format!("pass a value inside '{func_name}(...)'")),
            ));
        }
        self.offset = arg_end;
        Ok(raw.to_owned())
    }

    fn parse_quoted_item(
        &mut self,
        quote_start: usize,
        quote: char,
        func_name: &str,
    ) -> Result<String, CliError> {
        let content_start = self.offset;
        let src = self.rest();
        let mut out = String::new();
        let mut chars = src.char_indices();
        let mut end_idx: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let Some((_, escaped)) = chars.next() else {
                    return Err(self.error_at(
                        content_start.saturating_add(idx),
                        self.source.len(),
                        &format!("unterminated escape in {func_name}(...)"),
                        Some("complete the escape sequence and close the string literal"),
                    ));
                };
                out.push(escaped);
            } else if ch == quote {
                end_idx = Some(idx.saturating_add(ch.len_utf8()));
                break;
            } else {
                out.push(ch);
            }
        }
        let Some(after_quote_idx) = end_idx else {
            return Err(self.error_at(
                quote_start,
                self.source.len(),
                &format!("unterminated string literal in {func_name}(...)"),
                Some(&format!("add a closing {quote} to terminate the string")),
            ));
        };
        self.offset = content_start.saturating_add(after_quote_idx);
        Ok(out)
    }
}

/// Byte offset where a symbol/function word ends (before whitespace, `(`, `)`,
/// `|`, `&`, `..`, or `::`).
pub(super) fn find_word_end(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'|' | b'&') {
            break;
        }
        if (b == b'.' && bytes.get(i.saturating_add(1)) == Some(&b'.'))
            || (b == b':' && bytes.get(i.saturating_add(1)) == Some(&b':'))
        {
            break;
        }
        i = i.saturating_add(1);
    }
    i
}

/// Like [`find_word_end`], but does not stop at `::` so exact ref names
/// containing `::` can be checked first.
pub(super) fn find_word_end_without_dag(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'|' | b'&') {
            break;
        }
        if b == b'.' && bytes.get(i.saturating_add(1)) == Some(&b'.') {
            break;
        }
        i = i.saturating_add(1);
    }
    i
}
