//! Configurable zero-dependency, panic-free recursive-descent JSON parser.
//!
//! Shared across workspace crates (including trust crates where `serde_json` is
//! forbidden by `pqvcs-build-firewall`) so each caller configures its exact
//! nesting limit, duplicate-key policy, surrogate handling, leading-zero rule,
//! and number representation without duplicating parser logic.

use std::collections::BTreeMap;
use std::fmt;

/// A parsed JSON value returned by [`parse_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Non-negative 64-bit integer.
    U64(u64),
    /// Signed 64-bit integer.
    I64(i64),
    /// Raw JSON number text (produced by [`NumberMode::AnyJsonNumber`] for
    /// negative integers, floating-point numbers, or integers exceeding
    /// `u64::MAX`).
    RawNumber(String),
    /// Decoded UTF-8 string.
    String(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object keyed by decoded member name.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Returns this value as an object map.
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns this value as an array slice.
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns this value as a string slice.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns `Some(None)` for `null`, `Some(Some(s))` for a string, and
    /// `None` for any other JSON value type.
    pub fn as_opt_str(&self) -> Option<Option<&str>> {
        match self {
            Self::Null => Some(None),
            Self::String(s) => Some(Some(s.as_str())),
            _ => None,
        }
    }

    /// Returns this value as a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns this value as a non-negative `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            Self::I64(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    /// Returns this value as a signed `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I64(n) => Some(*n),
            Self::U64(n) => i64::try_from(*n).ok(),
            _ => None,
        }
    }
}

/// Policy for handling duplicate keys in a JSON object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuplicateKeyPolicy {
    /// Return a parse error when an object contains a duplicate key.
    Reject,
    /// Overwrite the earlier value with the later value (last-wins).
    Overwrite,
}

/// Policy for handling UTF-16 surrogate escapes (`\uD800`..=`\uDFFF`) in JSON
/// strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurrogatePolicy {
    /// Decode valid high+low UTF-16 surrogate pairs into Unicode scalar values,
    /// rejecting unpaired or invalid surrogates.
    Decode,
    /// Reject all surrogate code units without attempting pair decoding.
    Reject,
}

/// Policy for handling leading zeros in JSON numbers (for example `01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeadingZeroPolicy {
    /// Reject numbers with leading zeros (RFC 8259 compliant).
    Reject,
    /// Allow leading zeros in integer literals.
    Allow,
}

/// Number parsing mode for [`parse_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberMode {
    /// Accept only non-negative integers fitting in `u64` ([`JsonValue::U64`]).
    U64Only,
    /// Accept only signed integers fitting in `i64` ([`JsonValue::I64`]).
    I64Only,
    /// Accept non-negative integers as [`JsonValue::U64`] and negative integers
    /// as [`JsonValue::I64`], rejecting fractional and exponential numbers.
    IntU64OrI64,
    /// Accept any RFC 8259 JSON number: non-negative integers fitting in `u64`
    /// become [`JsonValue::U64`], while negative integers, floating-point
    /// numbers, and integers exceeding `u64::MAX` are preserved as raw text in
    /// [`JsonValue::RawNumber`].
    AnyJsonNumber,
}

/// Explicit configuration for [`parse_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Maximum allowed nesting depth for objects and arrays.
    pub max_depth: usize,
    /// How to handle duplicate keys within a JSON object.
    pub duplicate_keys: DuplicateKeyPolicy,
    /// How to handle UTF-16 surrogate escapes in JSON strings.
    pub surrogates: SurrogatePolicy,
    /// Whether to reject or allow leading zeros in JSON numbers.
    pub leading_zeros: LeadingZeroPolicy,
    /// Which JSON number forms are accepted and how they are represented.
    pub numbers: NumberMode,
}

/// Structured error returned by [`parse_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonParseError {
    /// Zero-based byte offset in the input where parsing failed.
    pub offset: usize,
    /// Human-readable diagnostic describing the syntax or policy violation.
    pub message: &'static str,
}

impl fmt::Display for JsonParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for JsonParseError {}

/// Parses a single UTF-8 JSON value from `input` according to `options`,
/// rejecting trailing non-whitespace bytes, unescaped control characters, and
/// nesting deeper than `options.max_depth`.
pub fn parse_with_options(input: &str, options: ParseOptions) -> Result<JsonValue, JsonParseError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        options,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing bytes after JSON value"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    options: ParseOptions,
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
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos = self.pos.saturating_add(1);
        }
    }

    const fn err(&self, message: &'static str) -> JsonParseError {
        JsonParseError {
            offset: self.pos,
            message,
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonParseError> {
        if depth > self.options.max_depth {
            return Err(self.err("JSON nesting depth exceeded"));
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
            Some(_) => Err(self.err("unexpected token in JSON")),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonParseError> {
        for &expected in lit {
            if self.next_byte() != Some(expected) {
                return Err(self.err("invalid JSON literal"));
            }
        }
        Ok(val)
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonParseError> {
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
                return Err(self.err("expected JSON object key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            let value = self.parse_value(depth)?;
            let replaced = map.insert(key, value).is_some();
            if replaced && self.options.duplicate_keys == DuplicateKeyPolicy::Reject {
                return Err(self.err("duplicate key in JSON object"));
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonParseError> {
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
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonParseError> {
        if self.next_byte() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        let mut out = String::new();
        let mut start = self.pos;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    if let Some(chunk) = self.bytes.get(start..self.pos) {
                        let s = std::str::from_utf8(chunk)
                            .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                        out.push_str(s);
                    }
                    self.pos = self.pos.saturating_add(1);
                    return Ok(out);
                }
                b'\\' => {
                    if let Some(chunk) = self.bytes.get(start..self.pos) {
                        let s = std::str::from_utf8(chunk)
                            .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                        out.push_str(s);
                    }
                    self.pos = self.pos.saturating_add(1);
                    let esc = self
                        .next_byte()
                        .ok_or_else(|| self.err("unterminated JSON escape"))?;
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
                            let ch = self.parse_unicode_escape()?;
                            out.push(ch);
                        }
                        _ => return Err(self.err("invalid JSON escape sequence")),
                    }
                    start = self.pos;
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in JSON string")),
                _ => {
                    self.pos = self.pos.saturating_add(1);
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_unicode_escape(&mut self) -> Result<char, JsonParseError> {
        let code = self.parse_hex4()?;
        if self.options.surrogates == SurrogatePolicy::Decode && (0xD800..=0xDBFF).contains(&code) {
            if self.next_byte() != Some(b'\\') || self.next_byte() != Some(b'u') {
                return Err(self.err("unpaired high surrogate in JSON string"));
            }
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(self.err("invalid low surrogate in JSON string"));
            }
            let hi = u32::from(code.saturating_sub(0xD800));
            let lo = u32::from(low.saturating_sub(0xDC00));
            let scalar = 0x10000u32.saturating_add((hi << 10) | lo);
            return char::from_u32(scalar)
                .ok_or_else(|| self.err("invalid unicode surrogate pair"));
        }
        char::from_u32(u32::from(code))
            .ok_or_else(|| self.err("invalid unicode escape in JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonParseError> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self
                .next_byte()
                .ok_or_else(|| self.err("short \\u escape in JSON"))?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b.saturating_sub(b'0')),
                b'a'..=b'f' => u16::from(b.saturating_sub(b'a').saturating_add(10)),
                b'A'..=b'F' => u16::from(b.saturating_sub(b'A').saturating_add(10)),
                _ => return Err(self.err("invalid hex digit in \\u escape")),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonParseError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            if self.options.numbers == NumberMode::U64Only {
                return Err(self.err("negative numbers are not supported"));
            }
            self.pos = self.pos.saturating_add(1);
            true
        } else {
            false
        };

        match self.options.leading_zeros {
            LeadingZeroPolicy::Reject => match self.peek() {
                Some(b'0') => {
                    self.pos = self.pos.saturating_add(1);
                    if matches!(self.peek(), Some(b'0'..=b'9')) {
                        return Err(self.err("leading zero in JSON number"));
                    }
                }
                Some(b'1'..=b'9') => {
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos = self.pos.saturating_add(1);
                    }
                }
                _ => return Err(self.err("invalid JSON number")),
            },
            LeadingZeroPolicy::Allow => {
                let digits_start = self.pos;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos = self.pos.saturating_add(1);
                }
                if self.pos == digits_start {
                    return Err(self.err("invalid JSON number"));
                }
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            if self.options.numbers != NumberMode::AnyJsonNumber {
                return Err(self.err("floating-point numbers are not supported"));
            }
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected fractional digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            if self.options.numbers != NumberMode::AnyJsonNumber {
                return Err(self.err("floating-point numbers are not supported"));
            }
            is_float = true;
            self.pos = self.pos.saturating_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected exponent digit"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos = self.pos.saturating_add(1);
            }
        }

        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| self.err("invalid JSON number slice"))?;
        let text =
            std::str::from_utf8(slice).map_err(|_| self.err("invalid UTF-8 in JSON number"))?;

        match self.options.numbers {
            NumberMode::U64Only => text
                .parse::<u64>()
                .map(JsonValue::U64)
                .map_err(|_| self.err("JSON integer out of u64 range")),
            NumberMode::I64Only => text
                .parse::<i64>()
                .map(JsonValue::I64)
                .map_err(|_| self.err("JSON integer out of i64 range")),
            NumberMode::IntU64OrI64 => {
                if negative {
                    text.parse::<i64>()
                        .map(JsonValue::I64)
                        .map_err(|_| self.err("JSON signed integer out of range"))
                } else {
                    text.parse::<u64>()
                        .map(JsonValue::U64)
                        .map_err(|_| self.err("JSON integer out of range"))
                }
            }
            NumberMode::AnyJsonNumber => {
                if !negative
                    && !is_float
                    && let Ok(n) = text.parse::<u64>()
                {
                    return Ok(JsonValue::U64(n));
                }
                Ok(JsonValue::RawNumber(text.to_owned()))
            }
        }
    }
}
