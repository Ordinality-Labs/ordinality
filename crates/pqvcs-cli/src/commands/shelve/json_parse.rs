//! Minimal zero-dependency, zero-panic JSON parser for local `.ord/shelves/`
//! manifests. Rejects duplicate object keys, trailing bytes, unescaped control
//! characters, and excessive nesting depth.

use std::collections::BTreeMap;

/// Maximum nesting depth to prevent stack overflow on untrusted inputs.
const MAX_DEPTH: usize = 16;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            Self::I64(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }
}

/// Parses a single JSON value from `input`, rejecting duplicate object keys
/// and trailing non-whitespace bytes.
pub(crate) fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes after JSON value".to_owned());
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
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
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth.saturating_add(1)),
            Some(b'[') => self.parse_array(depth.saturating_add(1)),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err("unexpected token in JSON".to_owned()),
            None => Err("unexpected end of JSON input".to_owned()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(val)
        } else {
            Err("invalid JSON literal".to_owned())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        let _ = self.next_byte(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let _ = self.next_byte();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected JSON object key".to_owned());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err("expected ':' after JSON object key".to_owned());
            }
            let value = self.parse_value(depth)?;
            if map.insert(key, value).is_some() {
                return Err("duplicate key in JSON object".to_owned());
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err("expected ',' or '}' in JSON object".to_owned()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        let _ = self.next_byte(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            let _ = self.next_byte();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err("expected ',' or ']' in JSON array".to_owned()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next_byte() != Some(b'"') {
            return Err("expected '\"'".to_owned());
        }
        let mut out = String::new();
        let mut start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    if let Some(chunk) = self.bytes.get(start..self.pos) {
                        let s = std::str::from_utf8(chunk)
                            .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                        out.push_str(s);
                    }
                    self.pos = self.pos.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    if let Some(chunk) = self.bytes.get(start..self.pos) {
                        let s = std::str::from_utf8(chunk)
                            .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                        out.push_str(s);
                    }
                    self.pos = self.pos.saturating_add(1);
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: must be followed by \uXXXX low surrogate.
                                if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u')
                                {
                                    return Err("unpaired high surrogate in JSON string".to_owned());
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate in JSON string".to_owned());
                                }
                                let hi = u32::from(code.saturating_sub(0xD800));
                                let lo = u32::from(low.saturating_sub(0xDC00));
                                let scalar = 0x10000u32.saturating_add((hi << 10) | lo);
                                let ch = char::from_u32(scalar)
                                    .ok_or_else(|| "invalid unicode surrogate pair".to_owned())?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    "invalid unicode escape in JSON string".to_owned()
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid JSON escape sequence".to_owned()),
                    }
                    start = self.pos;
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_owned()),
                _ => {
                    self.pos = self.pos.saturating_add(1);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| "short \\u escape in JSON".to_owned())?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a').saturating_add(10)),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A').saturating_add(10)),
                _ => return Err("invalid hex digit in \\u escape".to_owned()),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => {
                self.pos = self.pos.saturating_add(1);
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zero in JSON number".to_owned());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
            }
            _ => return Err("invalid JSON number".to_owned()),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("floating-point numbers are not supported in shelf manifests".to_owned());
        }
        let raw = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid JSON number slice".to_owned())?;
        let text =
            std::str::from_utf8(raw).map_err(|_| "invalid UTF-8 in JSON number".to_owned())?;
        if negative {
            let n = text
                .parse::<i64>()
                .map_err(|_| "JSON signed integer out of range".to_owned())?;
            Ok(JsonValue::I64(n))
        } else {
            let n = text
                .parse::<u64>()
                .map_err(|_| "JSON integer out of range".to_owned())?;
            Ok(JsonValue::U64(n))
        }
    }
}
