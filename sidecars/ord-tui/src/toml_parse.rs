//! Lightweight, zero-dependency TOML subset parser for `ord-tui` configuration.
//!
//! Supports standard `[section]` and `[section.sub]` headers, dotted keys,
//! basic quoted strings with escapes, literal `'...'` strings, string arrays
//! (single-line or multi-line), booleans, and `#` comments with line-numbered
//! syntax error reporting.

use std::collections::BTreeMap;
use std::fmt;

/// Parsed TOML value supported by `ord-tui` configuration files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    String(String),
    Array(Vec<String>),
    Bool(bool),
}

/// Parsed TOML document grouped by table path (`""` for top-level keys).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TomlDocument {
    pub tables: BTreeMap<String, BTreeMap<String, TomlValue>>,
}

/// Syntax error returned when parsing a TOML configuration string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TomlError {}

/// Parses `input` into a [`TomlDocument`].
pub fn parse_toml(input: &str) -> Result<TomlDocument, TomlError> {
    let mut doc = TomlDocument::default();
    let mut current_table = String::new();
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let line_no = idx + 1;
        let stripped = strip_comment(lines[idx]).trim();
        if stripped.is_empty() {
            idx += 1;
            continue;
        }

        if stripped.starts_with('[') {
            if !stripped.ends_with(']') || stripped.starts_with("[[") {
                return Err(TomlError {
                    line: line_no,
                    message: format!("invalid table header `{stripped}`"),
                });
            }
            let inner = stripped[1..stripped.len() - 1].trim();
            if inner.is_empty() {
                return Err(TomlError {
                    line: line_no,
                    message: "empty table header `[]`".to_owned(),
                });
            }
            let segments = parse_key_path(inner, line_no)?;
            current_table = segments.join(".");
            doc.tables.entry(current_table.clone()).or_default();
            idx += 1;
            continue;
        }

        let Some((raw_key, raw_val_start)) = split_key_value(stripped) else {
            return Err(TomlError {
                line: line_no,
                message: format!("expected `key = value`, found `{stripped}`"),
            });
        };

        let segments = parse_key_path(raw_key.trim(), line_no)?;
        let (table_name, leaf_key) = if segments.len() == 1 {
            (current_table.clone(), segments[0].clone())
        } else {
            let prefix = if current_table.is_empty() {
                segments[..segments.len() - 1].join(".")
            } else {
                format!(
                    "{}.{}",
                    current_table,
                    segments[..segments.len() - 1].join(".")
                )
            };
            (prefix, segments[segments.len() - 1].clone())
        };

        let mut val_buf = raw_val_start.trim().to_owned();
        if val_buf.starts_with('[') && !array_is_closed(&val_buf) {
            while idx + 1 < lines.len() && !array_is_closed(&val_buf) {
                idx += 1;
                let next_part = strip_comment(lines[idx]).trim();
                if !next_part.is_empty() {
                    val_buf.push(' ');
                    val_buf.push_str(next_part);
                }
            }
            if !array_is_closed(&val_buf) {
                return Err(TomlError {
                    line: line_no,
                    message: "unterminated array `[`".to_owned(),
                });
            }
        }

        let value = parse_value(&val_buf, line_no)?;
        doc.tables
            .entry(table_name)
            .or_default()
            .insert(leaf_key, value);
        idx += 1;
    }

    Ok(doc)
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..byte_idx],
                _ => {}
            }
        }
    }
    line
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (byte_idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '=' => return Some((&line[..byte_idx], &line[byte_idx + 1..])),
                _ => {}
            }
        }
    }
    None
}

fn parse_key_path(raw: &str, line: usize) -> Result<Vec<String>, TomlError> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => current.push(ch),
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '.' => {
                    let seg = current.trim().to_owned();
                    if seg.is_empty() {
                        return Err(TomlError {
                            line,
                            message: format!("empty key segment in `{raw}`"),
                        });
                    }
                    segments.push(seg);
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }

    if in_double || in_single {
        return Err(TomlError {
            line,
            message: format!("unterminated quoted key in `{raw}`"),
        });
    }
    let last = current.trim().to_owned();
    if last.is_empty() {
        return Err(TomlError {
            line,
            message: format!("empty key in `{raw}`"),
        });
    }
    segments.push(last);
    for seg in &segments {
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(TomlError {
                line,
                message: format!("invalid key `{seg}`"),
            });
        }
    }
    Ok(segments)
}

fn array_is_closed(s: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
        }
    }
    depth == 0
}

fn parse_value(raw: &str, line: usize) -> Result<TomlValue, TomlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TomlError {
            line,
            message: "missing value after `=`".to_owned(),
        });
    }
    if trimmed == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if trimmed == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return Ok(TomlValue::String(parse_string(trimmed, line)?));
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = trimmed[1..trimmed.len() - 1].trim();
        if inner.is_empty() {
            return Ok(TomlValue::Array(Vec::new()));
        }
        let items = split_array_items(inner, line)?;
        let mut parsed = Vec::with_capacity(items.len());
        for item in items {
            parsed.push(parse_string(item.trim(), line)?);
        }
        return Ok(TomlValue::Array(parsed));
    }
    Err(TomlError {
        line,
        message: format!("unsupported or invalid TOML value `{trimmed}`"),
    })
}

fn split_array_items(inner: &str, line: usize) -> Result<Vec<String>, TomlError> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_double {
            current.push(ch);
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
        } else if in_single {
            current.push(ch);
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => {
                    in_double = true;
                    current.push(ch);
                }
                '\'' => {
                    in_single = true;
                    current.push(ch);
                }
                ',' => {
                    let trimmed = current.trim().to_owned();
                    if !trimmed.is_empty() {
                        items.push(trimmed);
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }

    if in_double || in_single {
        return Err(TomlError {
            line,
            message: "unterminated string inside array".to_owned(),
        });
    }
    let tail = current.trim().to_owned();
    if !tail.is_empty() {
        items.push(tail);
    }
    Ok(items)
}

fn parse_string(raw: &str, line: usize) -> Result<String, TomlError> {
    if let Some(rest) = raw.strip_prefix('\'') {
        let Some(inner) = rest.strip_suffix('\'') else {
            return Err(TomlError {
                line,
                message: format!("unterminated literal string `{raw}`"),
            });
        };
        if inner.contains('\'') {
            return Err(TomlError {
                line,
                message: format!("unexpected quote in literal string `{raw}`"),
            });
        }
        return Ok(inner.to_owned());
    }

    let Some(rest) = raw.strip_prefix('"') else {
        return Err(TomlError {
            line,
            message: format!("expected quoted string, found `{raw}`"),
        });
    };
    let Some(inner) = rest.strip_suffix('"') else {
        return Err(TomlError {
            line,
            message: format!("unterminated string `{raw}`"),
        });
    };

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(TomlError {
                        line,
                        message: format!("unsupported escape sequence `\\{other}`"),
                    });
                }
                None => {
                    return Err(TomlError {
                        line,
                        message: "trailing backslash in string".to_owned(),
                    });
                }
            }
        } else if ch == '"' {
            return Err(TomlError {
                line,
                message: format!("unescaped quote inside string `{raw}`"),
            });
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}
