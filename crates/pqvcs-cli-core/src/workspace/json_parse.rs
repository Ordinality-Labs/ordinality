//! Strict zero-dependency JSON parser for local-only workspace state files.
//!
//! Parses a single UTF-8 JSON object with string, u64, bool, null, and string-array
//! values. Rejects duplicate keys, trailing data, invalid escapes, and oversized
//! nesting without panicking or indexing.

use std::collections::BTreeMap;

/// A parsed JSON value for bounded local workspace files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_opt_str(&self) -> Result<Option<&str>, &'static str> {
        match self {
            Self::Null => Ok(None),
            Self::String(s) => Ok(Some(s.as_str())),
            _ => Err("expected string or null"),
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Parses `bytes` as a single strict UTF-8 JSON object.
pub(crate) fn parse_object(bytes: &[u8]) -> Result<BTreeMap<String, JsonValue>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not valid UTF-8")?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let obj = parser.parse_object()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("unexpected trailing data");
    }
    Ok(obj)
}

const MAX_DEPTH: usize = 8;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos = self.pos.saturating_add(1);
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), &'static str> {
        match self.next_byte() {
            Some(b) if b == expected => Ok(()),
            _ => Err("unexpected token"),
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, &'static str> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object().map(JsonValue::Object),
            Some(b'[') => self.parse_array().map(JsonValue::Array),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'0'..=b'9') => self.parse_u64().map(JsonValue::U64),
            _ => Err("invalid JSON value"),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), &'static str> {
        for &expected in lit {
            self.expect_byte(expected)?;
        }
        Ok(())
    }

    fn parse_object(&mut self) -> Result<BTreeMap<String, JsonValue>, &'static str> {
        if self.depth >= MAX_DEPTH {
            return Err("JSON nesting too deep");
        }
        self.depth = self.depth.saturating_add(1);
        self.expect_byte(b'{')?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            self.depth = self.depth.saturating_sub(1);
            return Ok(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            let value = self.parse_value()?;
            if map.insert(key, value).is_some() {
                return Err("duplicate JSON key");
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in object"),
            }
        }
        self.depth = self.depth.saturating_sub(1);
        Ok(map)
    }

    fn parse_array(&mut self) -> Result<Vec<JsonValue>, &'static str> {
        if self.depth >= MAX_DEPTH {
            return Err("JSON nesting too deep");
        }
        self.depth = self.depth.saturating_add(1);
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            self.depth = self.depth.saturating_sub(1);
            return Ok(items);
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err("expected ',' or ']' in array"),
            }
        }
        self.depth = self.depth.saturating_sub(1);
        Ok(items)
    }

    fn parse_u64(&mut self) -> Result<u64, &'static str> {
        let start = self.pos;
        let first = self.next_byte().ok_or("expected digit")?;
        if first == b'0' {
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("leading zero in JSON number");
            }
            return Ok(0);
        }
        if !first.is_ascii_digit() {
            return Err("expected digit");
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos = self.pos.saturating_add(1);
        }
        let slice = self.bytes.get(start..self.pos).ok_or("invalid number")?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid number")?;
        text.parse::<u64>().map_err(|_| "integer overflow")
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.next_byte().ok_or("unterminated JSON string")?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next_byte().ok_or("unterminated escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                self.expect_byte(b'\\')?;
                                self.expect_byte(b'u')?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid UTF-16 surrogate pair");
                                }
                                let hi_part = u32::from(code.saturating_sub(0xD800)) << 10;
                                let lo_part = u32::from(low.saturating_sub(0xDC00));
                                let scalar = hi_part
                                    .checked_add(lo_part)
                                    .and_then(|v| v.checked_add(0x10000))
                                    .ok_or("invalid surrogate")?;
                                let ch = char::from_u32(scalar).ok_or("invalid Unicode scalar")?;
                                out.push(ch);
                            } else {
                                let ch =
                                    char::from_u32(u32::from(code)).ok_or("invalid Unicode")?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid escape sequence"),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string"),
                _ => {
                    // Valid UTF-8 because the input was validated as `&str`; step by char.
                    let start = self.pos.saturating_sub(1);
                    let rest = self.bytes.get(start..).ok_or("invalid UTF-8")?;
                    let rest_str = std::str::from_utf8(rest).map_err(|_| "invalid UTF-8")?;
                    let ch = rest_str.chars().next().ok_or("invalid UTF-8")?;
                    out.push(ch);
                    self.pos = start.saturating_add(ch.len_utf8());
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte().ok_or("incomplete \\u escape")?;
            let digit: u16 = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a')).saturating_add(10),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A')).saturating_add(10),
                _ => return Err("invalid hex digit in \\u escape"),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }
}
