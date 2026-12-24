//! Minimal zero-dependency JSON serializer and envelope helpers.
//!
//! Shared by machine-readable CLI surfaces (`ord` and `pqvcs-sign`) so both
//! binaries emit byte-for-byte consistent minified JSON without introducing a
//! third-party serialization dependency into the trust crates.

/// A small JSON value. Object members keep their insertion order so output is
/// byte-for-byte reproducible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// JSON `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A nonnegative integer.
    Number(u64),
    /// A signed integer (for example, platform process exit codes).
    Signed(i64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object in emission order.
    Object(Vec<(&'static str, Json)>),
}

impl Json {
    /// Convenience constructor for a string value.
    pub fn text(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    /// Convenience constructor for a nullable string value.
    pub fn opt_text(value: Option<impl Into<String>>) -> Self {
        match value {
            Some(v) => Self::String(v.into()),
            None => Self::Null,
        }
    }

    /// Fast lower-bound byte estimate for pre-sizing output buffers without
    /// allocating intermediate strings.
    pub(crate) fn estimated_len(&self) -> usize {
        match self {
            Self::Null | Self::Bool(true) => 4,
            Self::Bool(false) => 5,
            Self::Number(_) => 10,
            Self::Signed(_) => 11,
            Self::String(s) => s.len().saturating_add(2),
            Self::Array(values) => values.iter().fold(2usize, |acc, value| {
                acc.saturating_add(value.estimated_len()).saturating_add(1)
            }),
            Self::Object(members) => members.iter().fold(2usize, |acc, (key, value)| {
                acc.saturating_add(key.len())
                    .saturating_add(4)
                    .saturating_add(value.estimated_len())
            }),
        }
    }

    /// Serialize exactly as one minified JSON value.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(self.estimated_len().max(256));
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => write_json_u64(*n, out),
            Self::Signed(n) => write_json_i64(*n, out),
            Self::String(s) => write_json_string(s, out),
            Self::Array(values) => {
                out.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    value.write(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (index, (key, value)) in members.iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// A zero-dependency streaming writer that emits minified JSON directly into a
/// caller-provided or pre-sized [`String`] buffer without building a [`Json`]
/// DOM tree.
#[derive(Debug, Default)]
pub struct JsonWriter {
    out: String,
}

impl JsonWriter {
    /// Create an empty streaming writer.
    pub fn new() -> Self {
        Self { out: String::new() }
    }

    /// Create a streaming writer with an initial buffer capacity hint.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            out: String::with_capacity(capacity),
        }
    }

    /// Create a streaming writer that appends into an existing [`String`].
    pub fn from_string(out: String) -> Self {
        Self { out }
    }

    /// Return the accumulated JSON text.
    pub fn as_str(&self) -> &str {
        &self.out
    }

    /// Consume the writer and return the underlying [`String`] buffer.
    pub fn into_string(self) -> String {
        self.out
    }

    /// Write JSON `null`.
    pub fn null(&mut self) {
        self.out.push_str("null");
    }

    /// Write a JSON boolean.
    pub fn bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    /// Write a JSON nonnegative integer without heap allocation.
    pub fn u64(&mut self, value: u64) {
        write_json_u64(value, &mut self.out);
    }

    /// Write a JSON signed integer without heap allocation.
    pub fn i64(&mut self, value: i64) {
        write_json_i64(value, &mut self.out);
    }

    /// Write a JSON-escaped quoted string.
    pub fn str(&mut self, value: &str) {
        write_json_string(value, &mut self.out);
    }

    /// Write a nullable JSON string (`null` when `None`).
    pub fn opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => write_json_string(text, &mut self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write an existing [`Json`] value into the stream.
    pub fn value(&mut self, value: &Json) {
        value.write(&mut self.out);
    }

    /// Write a JSON object, managing `{`, commas, key escaping, and `}`.
    pub fn object<R>(&mut self, f: impl FnOnce(&mut JsonObject<'_>) -> R) -> R {
        self.out.push('{');
        let mut obj = JsonObject {
            out: &mut self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push('}');
        result
    }

    /// Write a JSON array, managing `[`, commas, and `]`.
    pub fn array<R>(&mut self, f: impl FnOnce(&mut JsonArray<'_>) -> R) -> R {
        self.out.push('[');
        let mut arr = JsonArray {
            out: &mut self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push(']');
        result
    }
}

/// Scoped streaming writer for members of a JSON object in emission order.
#[derive(Debug)]
pub struct JsonObject<'a> {
    out: &'a mut String,
    has_entries: bool,
}

impl JsonObject<'_> {
    fn begin_field(&mut self, key: &str) {
        if self.has_entries {
            self.out.push(',');
        } else {
            self.has_entries = true;
        }
        write_json_string(key, self.out);
        self.out.push(':');
    }

    /// Write a `null` object member.
    pub fn field_null(&mut self, key: &str) {
        self.begin_field(key);
        self.out.push_str("null");
    }

    /// Write a boolean object member.
    pub fn field_bool(&mut self, key: &str, value: bool) {
        self.begin_field(key);
        self.out.push_str(if value { "true" } else { "false" });
    }

    /// Write a nonnegative integer object member.
    pub fn field_u64(&mut self, key: &str, value: u64) {
        self.begin_field(key);
        write_json_u64(value, self.out);
    }

    /// Write a signed integer object member.
    pub fn field_i64(&mut self, key: &str, value: i64) {
        self.begin_field(key);
        write_json_i64(value, self.out);
    }

    /// Write a string object member.
    pub fn field_str(&mut self, key: &str, value: &str) {
        self.begin_field(key);
        write_json_string(value, self.out);
    }

    /// Write a nullable string object member (`null` when `None`).
    pub fn field_opt_str(&mut self, key: &str, value: Option<&str>) {
        self.begin_field(key);
        match value {
            Some(text) => write_json_string(text, self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write a [`Json`] value object member.
    pub fn field_value(&mut self, key: &str, value: &Json) {
        self.begin_field(key);
        value.write(self.out);
    }

    /// Write a nested object member.
    pub fn field_object<R>(&mut self, key: &str, f: impl FnOnce(&mut JsonObject<'_>) -> R) -> R {
        self.begin_field(key);
        self.out.push('{');
        let mut obj = JsonObject {
            out: self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push('}');
        result
    }

    /// Write a nested array member.
    pub fn field_array<R>(&mut self, key: &str, f: impl FnOnce(&mut JsonArray<'_>) -> R) -> R {
        self.begin_field(key);
        self.out.push('[');
        let mut arr = JsonArray {
            out: self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push(']');
        result
    }
}

/// Scoped streaming writer for elements of a JSON array in emission order.
#[derive(Debug)]
pub struct JsonArray<'a> {
    out: &'a mut String,
    has_items: bool,
}

impl JsonArray<'_> {
    fn begin_item(&mut self) {
        if self.has_items {
            self.out.push(',');
        } else {
            self.has_items = true;
        }
    }

    /// Write a `null` array element.
    pub fn null(&mut self) {
        self.begin_item();
        self.out.push_str("null");
    }

    /// Write a boolean array element.
    pub fn bool(&mut self, value: bool) {
        self.begin_item();
        self.out.push_str(if value { "true" } else { "false" });
    }

    /// Write a nonnegative integer array element.
    pub fn u64(&mut self, value: u64) {
        self.begin_item();
        write_json_u64(value, self.out);
    }

    /// Write a signed integer array element.
    pub fn i64(&mut self, value: i64) {
        self.begin_item();
        write_json_i64(value, self.out);
    }

    /// Write a string array element.
    pub fn str(&mut self, value: &str) {
        self.begin_item();
        write_json_string(value, self.out);
    }

    /// Write a nullable string array element (`null` when `None`).
    pub fn opt_str(&mut self, value: Option<&str>) {
        self.begin_item();
        match value {
            Some(text) => write_json_string(text, self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write a [`Json`] value array element.
    pub fn value(&mut self, value: &Json) {
        self.begin_item();
        value.write(self.out);
    }

    /// Write a nested object array element.
    pub fn object<R>(&mut self, f: impl FnOnce(&mut JsonObject<'_>) -> R) -> R {
        self.begin_item();
        self.out.push('{');
        let mut obj = JsonObject {
            out: self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push('}');
        result
    }

    /// Write a nested array element.
    pub fn array<R>(&mut self, f: impl FnOnce(&mut JsonArray<'_>) -> R) -> R {
        self.begin_item();
        self.out.push('[');
        let mut arr = JsonArray {
            out: self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push(']');
        result
    }
}

/// Write a nonnegative integer into `out` in base 10 without heap allocation.
pub fn write_json_u64(mut value: u64, out: &mut String) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while value > 0 {
        pos = pos.saturating_sub(1);
        let digit = u8::try_from(value % 10).unwrap_or(0);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(digit);
        }
        value /= 10;
    }
    if let Some(slice) = buf.get(pos..) {
        if let Ok(text) = std::str::from_utf8(slice) {
            out.push_str(text);
        }
    }
}

/// Write a signed integer into `out` in base 10 without heap allocation.
pub fn write_json_i64(value: i64, out: &mut String) {
    if value < 0 {
        out.push('-');
    }
    write_json_u64(value.unsigned_abs(), out);
}

fn write_control_escape(byte: u8, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hi = usize::from(byte >> 4);
    let lo = usize::from(byte & 0x0f);
    out.push_str("\\u00");
    if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
        out.push(char::from(h));
        out.push(char::from(l));
    }
}

/// Write `value` as a JSON-escaped quoted string into `out`.
pub fn write_json_string(value: &str, out: &mut String) {
    out.push('"');
    let bytes = value.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        let escaped: Option<&str> = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if let Some(clean) = value.get(start..idx) {
            if !clean.is_empty() {
                out.push_str(clean);
            }
        }
        if let Some(seq) = escaped {
            out.push_str(seq);
        } else {
            write_control_escape(b, out);
        }
        start = idx.saturating_add(1);
    }
    if let Some(tail) = value.get(start..) {
        if !tail.is_empty() {
            out.push_str(tail);
        }
    }
    out.push('"');
}

/// Format one minified, newline-terminated JSON success envelope.
pub fn success_envelope(schema: &str, command: &str, data: Json) -> String {
    let capacity = 64usize
        .saturating_add(schema.len())
        .saturating_add(command.len())
        .saturating_add(data.estimated_len())
        .max(256);
    success_envelope_stream(schema, command, capacity, |w| {
        w.value(&data);
    })
}

/// Format one minified, newline-terminated JSON success envelope by streaming
/// the `data` payload directly into a pre-sized buffer.
pub fn success_envelope_stream(
    schema: &str,
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter),
) -> String {
    let mut writer = JsonWriter::with_capacity(capacity);
    writer.out.push_str("{\"schema\":");
    write_json_string(schema, &mut writer.out);
    writer.out.push_str(",\"command\":");
    write_json_string(command, &mut writer.out);
    writer.out.push_str(",\"ok\":true,\"data\":");
    write_data(&mut writer);
    writer.out.push_str("}\n");
    writer.into_string()
}

/// Fallible counterpart to [`success_envelope_stream`] for callers whose `data`
/// emission may fail mid-stream.
pub fn try_success_envelope_stream<E>(
    schema: &str,
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter) -> Result<(), E>,
) -> Result<String, E> {
    let mut writer = JsonWriter::with_capacity(capacity);
    writer.out.push_str("{\"schema\":");
    write_json_string(schema, &mut writer.out);
    writer.out.push_str(",\"command\":");
    write_json_string(command, &mut writer.out);
    writer.out.push_str(",\"ok\":true,\"data\":");
    write_data(&mut writer)?;
    writer.out.push_str("}\n");
    Ok(writer.into_string())
}

/// Format one minified, newline-terminated JSON error envelope by streaming
/// extra `error` object members directly into a pre-sized buffer.
pub fn error_envelope_stream(
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    capacity: usize,
    write_extra: impl FnOnce(&mut JsonObject<'_>),
) -> String {
    let mut writer = JsonWriter::with_capacity(capacity);
    writer.out.push_str("{\"schema\":");
    write_json_string(schema, &mut writer.out);
    writer.out.push_str(",\"command\":");
    write_json_string(command, &mut writer.out);
    writer.out.push_str(",\"ok\":false,\"error\":");
    writer.object(|err| {
        err.field_str("kind", kind);
        err.field_str("message", message);
        write_extra(err);
    });
    writer.out.push_str("}\n");
    writer.into_string()
}

/// Format one minified, newline-terminated JSON error envelope.
///
/// `kind` is the stable machine-readable error code, `message` is a human
/// diagnostic, and `extra_fields` appends any error-specific members to the
/// `error` object in emission order.
pub fn error_envelope(
    schema: &str,
    command: &str,
    kind: &str,
    message: impl Into<String>,
    extra_fields: Vec<(&'static str, Json)>,
) -> String {
    let message = message.into();
    let extra_len: usize = extra_fields.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len())
            .saturating_add(4)
            .saturating_add(v.estimated_len())
    });
    let capacity = 80usize
        .saturating_add(schema.len())
        .saturating_add(command.len())
        .saturating_add(kind.len())
        .saturating_add(message.len())
        .saturating_add(extra_len)
        .max(256);
    error_envelope_stream(schema, command, kind, &message, capacity, |err| {
        for (key, value) in &extra_fields {
            err.field_value(key, value);
        }
    })
}
