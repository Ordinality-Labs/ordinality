//! Syntax-highlighted line and intraline span rendering helpers for terminal diffs.

use std::borrow::Cow;

use super::super::syntax::{tokenize_line, Language, TokenKind};
use super::MAX_INTRALINE_LINE_BYTES;
use crate::term::Style;

fn paint_syntax_token(style: Style, kind: TokenKind, text: &str) -> String {
    match kind {
        TokenKind::Plain => text.to_owned(),
        TokenKind::Keyword => style.syntax_keyword(text),
        TokenKind::String => style.syntax_string(text),
        TokenKind::Comment => style.syntax_comment(text),
        TokenKind::Number => style.syntax_number(text),
        TokenKind::Type => style.syntax_type(text),
    }
}

/// Applies bounded single-line syntax highlighting to already-escaped UTF-8
/// source text using the built-in tokenizer.
///
/// Returns `escaped` unchanged when `style` is disabled or when `escaped.len()`
/// exceeds the line-length cap (`1024` bytes), preserving
/// `strip_ansi(colored) == plain`.
pub fn highlight_escaped_line(escaped: &str, lang: Language, style: Style) -> String {
    render_context_line_syntax(escaped, lang, style)
}

/// Applies bounded single-line syntax highlighting to already-escaped UTF-8
/// source text, painting [`TokenKind::Plain`] spans with `paint_base` and
/// syntax tokens with the corresponding [`Style`] syntax helpers.
///
/// When `style` is disabled, `language` is `None`, `escaped.len()` exceeds the
/// line-length cap (`1024` bytes), or all spans are plain text, delegates
/// directly to `paint_base(escaped)`. Preserves `strip_ansi(colored) == plain`.
pub fn highlight_escaped_line_with_base<FBase>(
    escaped: &str,
    language: Option<Language>,
    style: Style,
    paint_base: FBase,
) -> String
where
    FBase: Fn(&str) -> String,
{
    let Some(lang) =
        language.filter(|_| style.is_enabled() && escaped.len() <= MAX_INTRALINE_LINE_BYTES)
    else {
        return paint_base(escaped);
    };
    let spans = tokenize_line(escaped, lang, MAX_INTRALINE_LINE_BYTES);
    if spans.iter().all(|span| span.kind == TokenKind::Plain) {
        return paint_base(escaped);
    }
    let mut out = String::with_capacity(escaped.len().saturating_add(16));
    for span in spans {
        if span.kind == TokenKind::Plain {
            out.push_str(&paint_base(span.text));
        } else {
            out.push_str(&paint_syntax_token(style, span.kind, span.text));
        }
    }
    out
}

pub(super) fn highlight_optional_line<'a>(
    escaped: &'a str,
    language: Option<Language>,
    style: Style,
) -> Cow<'a, str> {
    match language {
        Some(lang) => Cow::Owned(render_context_line_syntax(escaped, lang, style)),
        None => Cow::Borrowed(escaped),
    }
}

pub(super) fn render_context_line_syntax(escaped: &str, lang: Language, style: Style) -> String {
    if !style.is_enabled() || escaped.len() > MAX_INTRALINE_LINE_BYTES {
        return escaped.to_owned();
    }
    let spans = tokenize_line(escaped, lang, MAX_INTRALINE_LINE_BYTES);
    let mut out = String::with_capacity(escaped.len());
    for span in spans {
        out.push_str(&paint_syntax_token(style, span.kind, span.text));
    }
    out
}

pub(super) fn render_change_line_styled<FBase>(
    prefix: char,
    escaped: &str,
    language: Option<Language>,
    style: Style,
    paint_base: FBase,
) -> String
where
    FBase: Fn(&str) -> String,
{
    let Some(lang) =
        language.filter(|_| style.is_enabled() && escaped.len() <= MAX_INTRALINE_LINE_BYTES)
    else {
        return paint_base(&format!("{prefix}{escaped}"));
    };
    let spans = tokenize_line(escaped, lang, MAX_INTRALINE_LINE_BYTES);
    if spans.iter().all(|span| span.kind == TokenKind::Plain) {
        return paint_base(&format!("{prefix}{escaped}"));
    }
    let mut out = String::with_capacity(escaped.len().saturating_add(16));
    let mut prefix_buf = [0u8; 4];
    out.push_str(&paint_base(prefix.encode_utf8(&mut prefix_buf)));
    for span in spans {
        if span.kind == TokenKind::Plain {
            out.push_str(&paint_base(span.text));
        } else {
            out.push_str(&paint_syntax_token(style, span.kind, span.text));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_intraline_spans_with_syntax<FBase, FEmph>(
    prefix: char,
    escaped: &str,
    tokens: &[&str],
    matched: &[bool],
    lang: Language,
    style: Style,
    paint_base: FBase,
    paint_emph: FEmph,
) -> String
where
    FBase: Fn(&str) -> String,
    FEmph: Fn(&str) -> String,
{
    let mut emph_ranges: Vec<(usize, usize)> = Vec::new();
    let mut offset = 0usize;
    for (tok, &is_matched) in tokens.iter().zip(matched.iter()) {
        let end = offset.saturating_add(tok.len());
        if !is_matched {
            if let Some((_, last_end)) = emph_ranges.last_mut()
                && *last_end == offset
            {
                *last_end = end;
            } else {
                emph_ranges.push((offset, end));
            }
        }
        offset = end;
    }

    let spans = tokenize_line(escaped, lang, MAX_INTRALINE_LINE_BYTES);
    let mut span_ranges: Vec<(TokenKind, usize, usize)> = Vec::with_capacity(spans.len());
    let mut span_pos = 0usize;
    for span in spans {
        let end = span_pos.saturating_add(span.text.len());
        span_ranges.push((span.kind, span_pos, end));
        span_pos = end;
    }

    let mut out = String::with_capacity(escaped.len().saturating_add(16));
    let mut prefix_buf = [0u8; 4];
    out.push_str(&paint_base(prefix.encode_utf8(&mut prefix_buf)));

    let len = escaped.len();
    let mut pos = 0usize;
    let mut emph_idx = 0usize;
    let mut span_idx = 0usize;

    while pos < len {
        if let Some(&(e_start, e_end)) = emph_ranges.get(emph_idx)
            && e_start <= pos
            && pos < e_end
        {
            if let Some(slice) = escaped.get(pos..e_end) {
                out.push_str(&paint_emph(slice));
            }
            pos = e_end;
            emph_idx = emph_idx.saturating_add(1);
            while span_ranges
                .get(span_idx)
                .is_some_and(|&(_, _, s_end)| s_end <= pos)
            {
                span_idx = span_idx.saturating_add(1);
            }
            continue;
        }

        let next_emph = emph_ranges
            .get(emph_idx)
            .map_or(len, |&(e_start, _)| e_start);
        let Some(&(kind, _, s_end)) = span_ranges.get(span_idx) else {
            break;
        };
        let seg_end = s_end.min(next_emph);
        if seg_end > pos {
            if let Some(slice) = escaped.get(pos..seg_end) {
                if kind == TokenKind::Plain {
                    out.push_str(&paint_base(slice));
                } else {
                    out.push_str(&paint_syntax_token(style, kind, slice));
                }
            }
            pos = seg_end;
        }
        if s_end <= pos {
            span_idx = span_idx.saturating_add(1);
        }
    }

    out
}
