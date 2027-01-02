//! Lightweight, zero-dependency, line-local syntax tokenizer for terminal diffs.
//!
//! Operates on already-escaped UTF-8 text (after [`crate::display::escape_preserving_tabs`])
//! and always emits contiguous, non-overlapping spans whose concatenation equals
//! the input line byte-for-byte.

mod tables;
use tables::{is_builtin_type, is_keyword, is_sql_keyword, is_sql_type};

/// Supported built-in languages for terminal diff syntax highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// Rust (`.rs`).
    Rust,
    /// Python (`.py`, `.pyi`, `.pyw`).
    Python,
    /// JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`).
    JavaScript,
    /// TypeScript (`.ts`, `.mts`, `.cts`, `.tsx`).
    TypeScript,
    /// Go (`.go`).
    Go,
    /// C (`.c`, `.h`).
    C,
    /// C++ (`.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`).
    Cpp,
    /// Java (`.java`).
    Java,
    /// JSON / JSONC (`.json`, `.jsonc`).
    Json,
    /// TOML (`.toml`, `Cargo.lock`).
    Toml,
    /// YAML (`.yml`, `.yaml`).
    Yaml,
    /// Shell scripts and Makefiles (`.sh`, `.bash`, `Makefile`, `Dockerfile`, ...).
    Shell,
    /// SQL (`.sql`).
    Sql,
    /// Markdown (`.md`, `.markdown`, `.mdx`).
    Markdown,
}

/// Semantic token category mapped to [`crate::term::Style`] helpers and HTML syntax classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Unstyled plain source text or punctuation.
    Plain,
    /// Language keyword or preprocessor directive.
    Keyword,
    /// String or character literal.
    String,
    /// Line or inline block comment.
    Comment,
    /// Numeric literal.
    Number,
    /// Built-in type, PascalCase type identifier, or section header.
    Type,
}

/// A contiguous slice of a line paired with its semantic [`TokenKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenSpan<'a> {
    /// Semantic token category for `text`.
    pub kind: TokenKind,
    /// Contiguous slice of the tokenized input line.
    pub text: &'a str,
}

/// Detects a built-in [`Language`] from a repository-relative path's basename or
/// file extension. Returns `None` for unknown or plain-text files.
pub fn detect_language(path: &[u8]) -> Option<Language> {
    let basename_bytes = match path.iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(idx) => path.get(idx.saturating_add(1)..).unwrap_or(b""),
        None => path,
    };
    let basename = std::str::from_utf8(basename_bytes).ok()?;
    if basename.is_empty() {
        return None;
    }

    match basename {
        "Cargo.lock" => return Some(Language::Toml),
        "Makefile" | "GNUmakefile" | "Dockerfile" | ".bashrc" | ".zshrc" | ".profile"
        | ".bash_profile" => return Some(Language::Shell),
        _ => {}
    }

    let (_, ext) = basename.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 16 || !ext.is_ascii() {
        return None;
    }
    let ext_lower = ext.to_ascii_lowercase();
    match ext_lower.as_str() {
        "rs" => Some(Language::Rust),
        "py" | "pyi" | "pyw" => Some(Language::Python),
        "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
        "ts" | "mts" | "cts" | "tsx" => Some(Language::TypeScript),
        "go" => Some(Language::Go),
        "c" | "h" => Some(Language::C),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Language::Cpp),
        "java" => Some(Language::Java),
        "json" | "jsonc" => Some(Language::Json),
        "toml" => Some(Language::Toml),
        "yml" | "yaml" => Some(Language::Yaml),
        "sh" | "bash" | "zsh" | "ksh" | "fish" => Some(Language::Shell),
        "sql" => Some(Language::Sql),
        "md" | "markdown" | "mdx" => Some(Language::Markdown),
        _ => None,
    }
}

/// Tokenizes an already-escaped line into contiguous, non-overlapping
/// [`TokenSpan`]s whose concatenation equals `line`.
///
/// Lines longer than `max_bytes` skip tokenization and return a single
/// [`TokenKind::Plain`] span so minified files stay fast.
pub fn tokenize_line<'a>(line: &'a str, lang: Language, max_bytes: usize) -> Vec<TokenSpan<'a>> {
    if line.is_empty() {
        return Vec::new();
    }
    if line.len() > max_bytes {
        return vec![TokenSpan {
            kind: TokenKind::Plain,
            text: line,
        }];
    }

    if lang == Language::Markdown {
        return tokenize_markdown(line);
    }

    let mut ranges: Vec<(TokenKind, usize, usize)> = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    // TOML `[table]` / `[[array]]` header lines.
    if lang == Language::Toml {
        let trimmed_start = skip_ws(bytes, 0);
        if bytes.get(trimmed_start) == Some(&b'[')
            && let Some(close_rel) = line.get(trimmed_start..).and_then(|s| s.find(']'))
        {
            let mut end = trimmed_start.saturating_add(close_rel).saturating_add(1);
            if bytes.get(end) == Some(&b']') {
                end = end.saturating_add(1);
            }
            if trimmed_start > 0 {
                push_range(&mut ranges, TokenKind::Plain, 0, trimmed_start);
            }
            push_range(&mut ranges, TokenKind::Type, trimmed_start, end);
            pos = end;
        }
    }

    while pos < len {
        let Some(rest) = line.get(pos..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };

        // Line comments.
        if is_line_comment_start(lang, bytes, pos) {
            push_range(&mut ranges, TokenKind::Comment, pos, len);
            break;
        }

        // Inline block comments (`/* ... */` or unclosed to EOL).
        if supports_block_comment(lang) && rest.starts_with("/*") {
            let after_open = pos.saturating_add(2);
            let end = line
                .get(after_open..)
                .and_then(|s| s.find("*/"))
                .map_or(len, |rel| after_open.saturating_add(rel).saturating_add(2));
            push_range(&mut ranges, TokenKind::Comment, pos, end);
            pos = end;
            continue;
        }

        // C / C++ preprocessor directives (`#include`, `#define`, ...).
        if matches!(lang, Language::C | Language::Cpp) && ch == '#' {
            let mut end = pos.saturating_add(1);
            while let Some(&b) = bytes.get(end) {
                if b == b' ' || b == b'\t' {
                    end = end.saturating_add(1);
                } else {
                    break;
                }
            }
            let ident_start = end;
            while let Some(&b) = bytes.get(end) {
                if b.is_ascii_alphanumeric() || b == b'_' {
                    end = end.saturating_add(1);
                } else {
                    break;
                }
            }
            if end > ident_start {
                push_range(&mut ranges, TokenKind::Keyword, pos, end);
                pos = end;
                continue;
            }
        }

        // Quoted strings (`"..."`, `'...'`, `` `...` ``).
        if ch == '"' || (ch == '`' && supports_backtick_string(lang)) {
            let end = scan_quoted_string(bytes, pos, ch as u8);
            push_range(&mut ranges, TokenKind::String, pos, end);
            pos = end;
            continue;
        }
        if ch == '\'' && supports_single_quote_string(lang) {
            if lang == Language::Rust {
                if let Some(end) = scan_rust_char_literal(bytes, pos) {
                    push_range(&mut ranges, TokenKind::String, pos, end);
                    pos = end;
                    continue;
                }
            } else {
                let end = scan_quoted_string(bytes, pos, b'\'');
                push_range(&mut ranges, TokenKind::String, pos, end);
                pos = end;
                continue;
            }
        }

        // Numeric literals.
        if ch.is_ascii_digit() {
            let end = scan_number(bytes, pos);
            push_range(&mut ranges, TokenKind::Number, pos, end);
            pos = end;
            continue;
        }

        // Identifiers, keywords, types, and YAML keys.
        if ch.is_ascii_alphabetic() || ch == '_' {
            let end = scan_ident(bytes, pos);
            let ident = line.get(pos..end).unwrap_or("");
            let kind = classify_ident(lang, ident, bytes, pos, end);
            push_range(&mut ranges, kind, pos, end);
            pos = end;
            continue;
        }

        let next = pos.saturating_add(ch.len_utf8());
        push_range(&mut ranges, TokenKind::Plain, pos, next);
        pos = next;
    }

    ranges
        .into_iter()
        .filter_map(|(kind, start, end)| line.get(start..end).map(|text| TokenSpan { kind, text }))
        .collect()
}

fn tokenize_markdown(line: &str) -> Vec<TokenSpan<'_>> {
    let trimmed = line.trim_start();
    if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
        return vec![TokenSpan {
            kind: TokenKind::Comment,
            text: line,
        }];
    }
    if trimmed.starts_with('#') {
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        let after = trimmed.as_bytes().get(hashes);
        if hashes <= 6 && matches!(after, Some(b' ' | b'\t') | None) {
            return vec![TokenSpan {
                kind: TokenKind::Keyword,
                text: line,
            }];
        }
    }

    let mut ranges: Vec<(TokenKind, usize, usize)> = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    while pos < len {
        let Some(rest) = line.get(pos..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == '`' {
            let after = pos.saturating_add(1);
            if let Some(rel) = line.get(after..).and_then(|s| s.find('`')) {
                let end = after.saturating_add(rel).saturating_add(1);
                push_range(&mut ranges, TokenKind::String, pos, end);
                pos = end;
                continue;
            }
        }
        let next = pos.saturating_add(ch.len_utf8());
        push_range(&mut ranges, TokenKind::Plain, pos, next);
        pos = next;
    }

    ranges
        .into_iter()
        .filter_map(|(kind, start, end)| line.get(start..end).map(|text| TokenSpan { kind, text }))
        .collect()
}

fn push_range(
    ranges: &mut Vec<(TokenKind, usize, usize)>,
    kind: TokenKind,
    start: usize,
    end: usize,
) {
    if start >= end {
        return;
    }
    if let Some((last_kind, _, last_end)) = ranges.last_mut()
        && *last_kind == kind
        && *last_end == start
    {
        *last_end = end;
        return;
    }
    ranges.push((kind, start, end));
}

fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == b' ' || b == b'\t' {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    pos
}

fn is_line_comment_start(lang: Language, bytes: &[u8], pos: usize) -> bool {
    let cur = bytes.get(pos).copied();
    let next = bytes.get(pos.saturating_add(1)).copied();
    match lang {
        Language::Rust
        | Language::JavaScript
        | Language::TypeScript
        | Language::Go
        | Language::C
        | Language::Cpp
        | Language::Java
        | Language::Json => cur == Some(b'/') && next == Some(b'/'),
        Language::Python | Language::Toml | Language::Shell => cur == Some(b'#'),
        Language::Yaml => {
            cur == Some(b'#')
                && (pos == 0
                    || matches!(
                        pos.checked_sub(1).and_then(|p| bytes.get(p)),
                        Some(b' ' | b'\t')
                    ))
        }
        Language::Sql => cur == Some(b'-') && next == Some(b'-'),
        Language::Markdown => false,
    }
}

fn supports_block_comment(lang: Language) -> bool {
    matches!(
        lang,
        Language::Rust
            | Language::JavaScript
            | Language::TypeScript
            | Language::Go
            | Language::C
            | Language::Cpp
            | Language::Java
            | Language::Sql
    )
}

fn supports_backtick_string(lang: Language) -> bool {
    matches!(
        lang,
        Language::JavaScript | Language::TypeScript | Language::Go | Language::Shell
    )
}

fn supports_single_quote_string(lang: Language) -> bool {
    !matches!(lang, Language::Json | Language::Markdown)
}

/// Scans a quoted string starting at `start` (whose byte is `quote`).
///
/// Accounts for both raw single-backslash escapes (`\"`) and
/// `escape_preserving_tabs`-escaped double backslashes (`\\"`) before `quote`.
fn scan_quoted_string(bytes: &[u8], start: usize, quote: u8) -> usize {
    let len = bytes.len();
    let mut pos = start.saturating_add(1);
    while pos < len {
        if bytes.get(pos) == Some(&quote) {
            let mut backslashes = 0usize;
            let mut back = pos;
            while back > start.saturating_add(1) {
                let prev = back.saturating_sub(1);
                if bytes.get(prev) == Some(&b'\\') {
                    backslashes = backslashes.saturating_add(1);
                    back = prev;
                } else {
                    break;
                }
            }
            let escaped = backslashes % 2 == 1 || backslashes % 4 == 2;
            if !escaped {
                return pos.saturating_add(1);
            }
        }
        pos = pos.saturating_add(1);
    }
    len
}

/// Scans a Rust character literal (`'a'`, `'\\n'`, `'\\x7f'`) without mistaking
/// lifetime annotations like `'a` or `'static` for unclosed strings.
fn scan_rust_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let max_end = start.saturating_add(14).min(bytes.len());
    let mut pos = start.saturating_add(1);
    if pos >= max_end {
        return None;
    }
    let is_escape = bytes.get(pos) == Some(&b'\\');
    if !is_escape {
        // Single UTF-8 char followed immediately by `'`.
        let rest = std::str::from_utf8(bytes.get(pos..max_end)?).ok()?;
        let ch = rest.chars().next()?;
        let close = pos.saturating_add(ch.len_utf8());
        if bytes.get(close) == Some(&b'\'') {
            return Some(close.saturating_add(1));
        }
        return None;
    }
    pos = pos.saturating_add(1);
    while pos < max_end {
        if bytes.get(pos) == Some(&b'\'') {
            return Some(pos.saturating_add(1));
        }
        pos = pos.saturating_add(1);
    }
    None
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut pos = start;
    if bytes.get(pos) == Some(&b'0')
        && matches!(
            bytes.get(pos.saturating_add(1)),
            Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
        )
    {
        pos = pos.saturating_add(2);
        while let Some(&b) = bytes.get(pos) {
            if b.is_ascii_hexdigit() || b == b'_' {
                pos = pos.saturating_add(1);
            } else {
                break;
            }
        }
    } else {
        while let Some(&b) = bytes.get(pos) {
            if b.is_ascii_digit()
                || b == b'_'
                || (b == b'.'
                    && bytes
                        .get(pos.saturating_add(1))
                        .is_some_and(u8::is_ascii_digit))
            {
                pos = pos.saturating_add(1);
            } else if matches!(b, b'e' | b'E') {
                let next_idx = pos.saturating_add(1);
                let after_sign = if matches!(bytes.get(next_idx), Some(b'+' | b'-')) {
                    next_idx.saturating_add(1)
                } else {
                    next_idx
                };
                if bytes.get(after_sign).is_some_and(u8::is_ascii_digit) {
                    pos = after_sign;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
    // Optional numeric type suffix (e.g. `u32`, `usize`, `f64`, `u64`, `L`).
    while pos < len {
        if bytes
            .get(pos)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    pos
}

fn scan_ident(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_alphanumeric() || b == b'_' {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    pos
}

fn is_pascal_case_type(ident: &str) -> bool {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase() && chars.any(|c| c.is_ascii_lowercase())
}

fn classify_ident(
    lang: Language,
    ident: &str,
    bytes: &[u8],
    start: usize,
    end: usize,
) -> TokenKind {
    if lang == Language::Yaml {
        let after = skip_ws(bytes, end);
        if bytes.get(after) == Some(&b':')
            && matches!(
                bytes.get(after.saturating_add(1)),
                None | Some(b' ' | b'\t')
            )
            && skip_ws(bytes, 0) == start
        {
            return TokenKind::Type;
        }
    }

    if lang == Language::Sql {
        let upper = ident.to_ascii_uppercase();
        if is_sql_keyword(&upper) {
            return TokenKind::Keyword;
        }
        if is_sql_type(&upper) {
            return TokenKind::Type;
        }
        return TokenKind::Plain;
    }

    if is_keyword(lang, ident) {
        return TokenKind::Keyword;
    }
    if is_builtin_type(lang, ident) {
        return TokenKind::Type;
    }
    if matches!(
        lang,
        Language::Rust | Language::TypeScript | Language::Go | Language::Cpp | Language::Java
    ) && is_pascal_case_type(ident)
    {
        return TokenKind::Type;
    }
    TokenKind::Plain
}
