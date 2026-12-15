//! A bounded JSON parser for `cargo metadata`.
//!
//! The workspace deliberately does not add a general serialization dependency
//! to the build firewall. This parser accepts the complete JSON grammar, caps
//! input size and nesting, and exposes only the untyped shape the checker needs.

use crate::FirewallError;

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number,
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub(crate) fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

pub(crate) fn parse(input: &str) -> Result<JsonValue, FirewallError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(FirewallError::Json {
            offset: MAX_INPUT_BYTES,
            kind: "input too large",
        });
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let value = parser.value(0)?;
    parser.whitespace();
    if parser.pos != input.len() {
        return Err(parser.error("trailing bytes"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn error(&self, kind: &'static str) -> FirewallError {
        FirewallError::Json {
            offset: self.pos,
            kind,
        }
    }

    fn byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn whitespace(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.bump();
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), FirewallError> {
        if self.byte() == Some(expected) {
            self.bump();
            Ok(())
        } else {
            Err(self.error("unexpected byte"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, FirewallError> {
        if depth >= MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        self.whitespace();
        match self.byte() {
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'\"') => self.string().map(JsonValue::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(_) => Err(self.error("unexpected byte")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn literal(&mut self, text: &str, value: JsonValue) -> Result<JsonValue, FirewallError> {
        if self
            .bytes
            .get(self.pos..self.pos.saturating_add(text.len()))
            == Some(text.as_bytes())
        {
            self.pos = self.pos.saturating_add(text.len());
            Ok(value)
        } else {
            Err(self.error("invalid literal"))
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, FirewallError> {
        self.expect(b'[')?;
        let mut values = Vec::new();
        self.whitespace();
        if self.byte() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(values));
        }
        loop {
            values.push(self.value(depth.saturating_add(1))?);
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b']') => {
                    self.bump();
                    return Ok(JsonValue::Array(values));
                }
                _ => return Err(self.error("expected comma or closing bracket")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, FirewallError> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.whitespace();
        if self.byte() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            self.whitespace();
            self.expect(b':')?;
            let value = self.value(depth.saturating_add(1))?;
            entries.push((key, value));
            self.whitespace();
            match self.byte() {
                Some(b',') => self.bump(),
                Some(b'}') => {
                    self.bump();
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.error("expected comma or closing brace")),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, FirewallError> {
        let mut value = 0_u16;
        for _ in 0..4 {
            let digit = match self.byte() {
                Some(byte @ b'0'..=b'9') => u16::from(byte.saturating_sub(b'0')),
                Some(byte @ b'a'..=b'f') => u16::from(byte.saturating_sub(b'a')).saturating_add(10),
                Some(byte @ b'A'..=b'F') => u16::from(byte.saturating_sub(b'A')).saturating_add(10),
                _ => return Err(self.error("invalid unicode escape")),
            };
            value = value.saturating_mul(16).saturating_add(digit);
            self.bump();
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String, FirewallError> {
        self.expect(b'\"')?;
        let mut out = Vec::new();
        loop {
            let byte = self
                .byte()
                .ok_or_else(|| self.error("unterminated string"))?;
            self.bump();
            match byte {
                b'\"' => break,
                b'\\' => {
                    let escaped = self
                        .byte()
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    self.bump();
                    match escaped {
                        b'\"' => out.push(b'\"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let scalar = if (0xd800..=0xdbff).contains(&first) {
                                if self.byte() != Some(b'\\') {
                                    return Err(self.error("unpaired unicode surrogate"));
                                }
                                self.bump();
                                if self.byte() != Some(b'u') {
                                    return Err(self.error("unpaired unicode surrogate"));
                                }
                                self.bump();
                                let second = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(self.error("unpaired unicode surrogate"));
                                }
                                let high = u32::from(first).saturating_sub(0xd800);
                                let low = u32::from(second).saturating_sub(0xdc00);
                                0x1_0000_u32
                                    .saturating_add(high.saturating_mul(0x400).saturating_add(low))
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(self.error("unpaired unicode surrogate"));
                            } else {
                                u32::from(first)
                            };
                            let ch = char::from_u32(scalar)
                                .ok_or_else(|| self.error("invalid unicode scalar"))?;
                            let mut encoded = [0_u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut encoded).as_bytes());
                        }
                        _ => return Err(self.error("invalid string escape")),
                    }
                }
                0x00..=0x1f => return Err(self.error("control byte in string")),
                _ => out.push(byte),
            }
        }
        String::from_utf8(out).map_err(|_| self.error("invalid UTF-8 string"))
    }

    fn number(&mut self) -> Result<JsonValue, FirewallError> {
        if self.byte() == Some(b'-') {
            self.bump();
        }
        match self.byte() {
            Some(b'0') => self.bump(),
            Some(b'1'..=b'9') => {
                while matches!(self.byte(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        if self.byte() == Some(b'.') {
            self.bump();
            if !matches!(self.byte(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid number"));
            }
            while matches!(self.byte(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        if matches!(self.byte(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.byte(), Some(b'+' | b'-')) {
                self.bump();
            }
            if !matches!(self.byte(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid number"));
            }
            while matches!(self.byte(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        Ok(JsonValue::Number)
    }
}
