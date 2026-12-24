//! Minimal zero-dependency JSON serializer and envelope helpers.
//!
//! Shared by machine-readable CLI surfaces (`ord` and `pqvcs-sign`) so both
//! binaries emit byte-for-byte consistent minified JSON without introducing a
//! third-party serialization dependency into the trust crates.

use std::io::{self, Write as _};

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

    /// Serialize exactly as one minified JSON value.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(128);
        self.write_to(&mut out);
        out
    }

    fn write_to<S: JsonSink>(&self, out: &mut S) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => write_json_u64_to(*n, out),
            Self::Signed(n) => write_json_i64_to(*n, out),
            Self::String(s) => write_json_string_to(s, out),
            Self::Array(values) => {
                out.push_char('[');
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        out.push_char(',');
                    }
                    value.write_to(out);
                }
                out.push_char(']');
            }
            Self::Object(members) => {
                out.push_char('{');
                for (index, (key, value)) in members.iter().enumerate() {
                    if index != 0 {
                        out.push_char(',');
                    }
                    write_json_string_to(key, out);
                    out.push_char(':');
                    value.write_to(out);
                }
                out.push_char('}');
            }
        }
    }
}

/// Output sink for [`JsonWriter`], implemented for [`String`] and buffered
/// [`std::io::Write`] writers via [`IoSink`].
pub trait JsonSink {
    /// Append a UTF-8 string slice to the sink.
    fn push_str(&mut self, text: &str);

    /// Append a single character to the sink.
    fn push_char(&mut self, ch: char);
}

impl JsonSink for String {
    #[inline]
    fn push_str(&mut self, text: &str) {
        String::push_str(self, text);
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        String::push(self, ch);
    }
}

/// Buffered [`std::io::Write`] sink that streams JSON bytes directly into an
/// underlying writer (such as a locked `StdoutLock` or `StderrLock`) without
/// materializing an intermediate [`String`].
///
/// Write errors are captured on the first failure so streaming closures stay
/// infallible; call [`IoSink::finish`] (or [`JsonWriter::finish`]) to flush
/// buffered bytes and inspect any I/O error.
#[derive(Debug)]
pub struct IoSink<W: io::Write> {
    writer: io::BufWriter<W>,
    error: Option<io::Error>,
}

impl<W: io::Write> IoSink<W> {
    /// Wrap `writer` in a buffered sink using the default buffer capacity.
    pub fn new(writer: W) -> Self {
        Self {
            writer: io::BufWriter::new(writer),
            error: None,
        }
    }

    /// Wrap `writer` in a buffered sink with an explicit buffer capacity.
    pub fn with_capacity(capacity: usize, writer: W) -> Self {
        Self {
            writer: io::BufWriter::with_capacity(capacity, writer),
            error: None,
        }
    }

    /// Flush buffered bytes and return the first I/O error encountered, if any.
    pub fn finish(mut self) -> io::Result<()> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        self.writer.flush()
    }
}

impl<W: io::Write> JsonSink for IoSink<W> {
    #[inline]
    fn push_str(&mut self, text: &str) {
        if self.error.is_none() {
            if let Err(err) = self.writer.write_all(text.as_bytes()) {
                self.error = Some(err);
            }
        }
    }

    #[inline]
    fn push_char(&mut self, ch: char) {
        if self.error.is_none() {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            if let Err(err) = self.writer.write_all(encoded.as_bytes()) {
                self.error = Some(err);
            }
        }
    }
}

/// A zero-dependency streaming writer that emits minified JSON directly into a
/// caller-provided or pre-sized [`String`] buffer, or into a buffered
/// [`std::io::Write`] sink via [`JsonWriter::from_writer`], without building a
/// [`Json`] DOM tree.
#[derive(Debug, Default)]
pub struct JsonWriter<S = String> {
    out: S,
}

impl JsonWriter<String> {
    /// Create an empty streaming writer backed by a [`String`].
    pub fn new() -> Self {
        Self { out: String::new() }
    }

    /// Create a streaming writer with an initial [`String`] buffer capacity hint.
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
}

impl<W: io::Write> JsonWriter<IoSink<W>> {
    /// Create a streaming writer that writes directly into a buffered
    /// [`std::io::Write`] sink.
    pub fn from_writer(writer: W) -> Self {
        Self {
            out: IoSink::new(writer),
        }
    }

    /// Create a streaming writer backed by a [`std::io::Write`] sink with an
    /// explicit buffer capacity.
    pub fn from_writer_with_capacity(capacity: usize, writer: W) -> Self {
        Self {
            out: IoSink::with_capacity(capacity, writer),
        }
    }

    /// Flush buffered bytes and return the first I/O error encountered, if any.
    pub fn finish(self) -> io::Result<()> {
        self.out.finish()
    }
}

impl<S: JsonSink> JsonWriter<S> {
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
        write_json_u64_to(value, &mut self.out);
    }

    /// Write a JSON signed integer without heap allocation.
    pub fn i64(&mut self, value: i64) {
        write_json_i64_to(value, &mut self.out);
    }

    /// Write a JSON-escaped quoted string.
    pub fn str(&mut self, value: &str) {
        write_json_string_to(value, &mut self.out);
    }

    /// Write a nullable JSON string (`null` when `None`).
    pub fn opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => write_json_string_to(text, &mut self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write an existing [`Json`] value into the stream.
    pub fn value(&mut self, value: &Json) {
        value.write_to(&mut self.out);
    }

    /// Write a trailing newline character (`\n`).
    pub fn newline(&mut self) {
        self.out.push_char('\n');
    }

    /// Write a JSON object, managing `{`, commas, key escaping, and `}`.
    pub fn object<R>(&mut self, f: impl FnOnce(&mut JsonObject<'_, S>) -> R) -> R {
        self.out.push_char('{');
        let mut obj = JsonObject {
            out: &mut self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push_char('}');
        result
    }

    /// Write a JSON array, managing `[`, commas, and `]`.
    pub fn array<R>(&mut self, f: impl FnOnce(&mut JsonArray<'_, S>) -> R) -> R {
        self.out.push_char('[');
        let mut arr = JsonArray {
            out: &mut self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push_char(']');
        result
    }
}

/// Scoped streaming writer for members of a JSON object in emission order.
#[derive(Debug)]
pub struct JsonObject<'a, S = String> {
    out: &'a mut S,
    has_entries: bool,
}

impl<S: JsonSink> JsonObject<'_, S> {
    fn begin_field(&mut self, key: &str) {
        if self.has_entries {
            self.out.push_char(',');
        } else {
            self.has_entries = true;
        }
        write_json_string_to(key, self.out);
        self.out.push_char(':');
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
        write_json_u64_to(value, self.out);
    }

    /// Write a nullable nonnegative integer object member (`null` when `None`).
    pub fn field_opt_u64(&mut self, key: &str, value: Option<u64>) {
        self.begin_field(key);
        match value {
            Some(n) => write_json_u64_to(n, self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write a signed integer object member.
    pub fn field_i64(&mut self, key: &str, value: i64) {
        self.begin_field(key);
        write_json_i64_to(value, self.out);
    }

    /// Write a nullable signed integer object member (`null` when `None`).
    pub fn field_opt_i64(&mut self, key: &str, value: Option<i64>) {
        self.begin_field(key);
        match value {
            Some(n) => write_json_i64_to(n, self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write a string object member.
    pub fn field_str(&mut self, key: &str, value: &str) {
        self.begin_field(key);
        write_json_string_to(value, self.out);
    }

    /// Write a nullable string object member (`null` when `None`).
    pub fn field_opt_str(&mut self, key: &str, value: Option<&str>) {
        self.begin_field(key);
        match value {
            Some(text) => write_json_string_to(text, self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write a [`Json`] value object member.
    pub fn field_value(&mut self, key: &str, value: &Json) {
        self.begin_field(key);
        value.write_to(self.out);
    }

    /// Write a nested object member.
    pub fn field_object<R>(&mut self, key: &str, f: impl FnOnce(&mut JsonObject<'_, S>) -> R) -> R {
        self.begin_field(key);
        self.out.push_char('{');
        let mut obj = JsonObject {
            out: self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push_char('}');
        result
    }

    /// Write a nested array member.
    pub fn field_array<R>(&mut self, key: &str, f: impl FnOnce(&mut JsonArray<'_, S>) -> R) -> R {
        self.begin_field(key);
        self.out.push_char('[');
        let mut arr = JsonArray {
            out: self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push_char(']');
        result
    }
}

/// Scoped streaming writer for elements of a JSON array in emission order.
#[derive(Debug)]
pub struct JsonArray<'a, S = String> {
    out: &'a mut S,
    has_items: bool,
}

impl<S: JsonSink> JsonArray<'_, S> {
    fn begin_item(&mut self) {
        if self.has_items {
            self.out.push_char(',');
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
        write_json_u64_to(value, self.out);
    }

    /// Write a signed integer array element.
    pub fn i64(&mut self, value: i64) {
        self.begin_item();
        write_json_i64_to(value, self.out);
    }

    /// Write a string array element.
    pub fn str(&mut self, value: &str) {
        self.begin_item();
        write_json_string_to(value, self.out);
    }

    /// Write a nullable string array element (`null` when `None`).
    pub fn opt_str(&mut self, value: Option<&str>) {
        self.begin_item();
        match value {
            Some(text) => write_json_string_to(text, self.out),
            None => self.out.push_str("null"),
        }
    }

    /// Write a [`Json`] value array element.
    pub fn value(&mut self, value: &Json) {
        self.begin_item();
        value.write_to(self.out);
    }

    /// Write a nested object array element.
    pub fn object<R>(&mut self, f: impl FnOnce(&mut JsonObject<'_, S>) -> R) -> R {
        self.begin_item();
        self.out.push_char('{');
        let mut obj = JsonObject {
            out: self.out,
            has_entries: false,
        };
        let result = f(&mut obj);
        self.out.push_char('}');
        result
    }

    /// Write a nested array element.
    pub fn array<R>(&mut self, f: impl FnOnce(&mut JsonArray<'_, S>) -> R) -> R {
        self.begin_item();
        self.out.push_char('[');
        let mut arr = JsonArray {
            out: self.out,
            has_items: false,
        };
        let result = f(&mut arr);
        self.out.push_char(']');
        result
    }
}

/// Write a nonnegative integer into `out` in base 10 without heap allocation.
pub fn write_json_u64(value: u64, out: &mut String) {
    write_json_u64_to(value, out);
}

fn write_json_u64_to<S: JsonSink>(mut value: u64, out: &mut S) {
    if value == 0 {
        out.push_char('0');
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
    write_json_i64_to(value, out);
}

fn write_json_i64_to<S: JsonSink>(value: i64, out: &mut S) {
    if value < 0 {
        out.push_char('-');
    }
    write_json_u64_to(value.unsigned_abs(), out);
}

fn write_control_escape_to<S: JsonSink>(byte: u8, out: &mut S) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hi = usize::from(byte >> 4);
    let lo = usize::from(byte & 0x0f);
    out.push_str("\\u00");
    if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
        out.push_char(char::from(h));
        out.push_char(char::from(l));
    }
}

/// Write `value` as a JSON-escaped quoted string into `out`.
pub fn write_json_string(value: &str, out: &mut String) {
    write_json_string_to(value, out);
}

fn write_json_string_to<S: JsonSink>(value: &str, out: &mut S) {
    out.push_char('"');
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
            write_control_escape_to(b, out);
        }
        start = idx.saturating_add(1);
    }
    if let Some(tail) = value.get(start..) {
        if !tail.is_empty() {
            out.push_str(tail);
        }
    }
    out.push_char('"');
}

fn write_success_envelope_into<S: JsonSink>(
    writer: &mut JsonWriter<S>,
    schema: &str,
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<S>),
) {
    writer.out.push_str("{\"schema\":");
    write_json_string_to(schema, &mut writer.out);
    writer.out.push_str(",\"command\":");
    write_json_string_to(command, &mut writer.out);
    writer.out.push_str(",\"ok\":true,\"data\":");
    write_data(writer);
    writer.out.push_str("}\n");
}

fn write_error_envelope_into<S: JsonSink>(
    writer: &mut JsonWriter<S>,
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    write_extra: impl FnOnce(&mut JsonObject<'_, S>),
) {
    writer.out.push_str("{\"schema\":");
    write_json_string_to(schema, &mut writer.out);
    writer.out.push_str(",\"command\":");
    write_json_string_to(command, &mut writer.out);
    writer.out.push_str(",\"ok\":false,\"error\":{");
    let mut err_obj = JsonObject {
        out: &mut writer.out,
        has_entries: false,
    };
    err_obj.field_str("kind", kind);
    err_obj.field_str("message", message);
    write_extra(&mut err_obj);
    writer.out.push_str("}}\n");
}

/// Format one minified, newline-terminated JSON success envelope.
pub fn success_envelope(schema: &str, command: &str, data: Json) -> String {
    success_envelope_stream(schema, command, 256, |w| {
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
    write_success_envelope_into(&mut writer, schema, command, write_data);
    writer.into_string()
}

/// Stream one minified, newline-terminated JSON success envelope directly into
/// a buffered [`std::io::Write`] sink without materializing an intermediate
/// [`String`].
pub fn write_success_envelope_stream<W: io::Write>(
    out: W,
    schema: &str,
    command: &str,
    write_data: impl FnOnce(&mut JsonWriter<IoSink<W>>),
) -> io::Result<()> {
    let mut writer = JsonWriter::from_writer(out);
    write_success_envelope_into(&mut writer, schema, command, write_data);
    writer.finish()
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
    write_json_string_to(schema, &mut writer.out);
    writer.out.push_str(",\"command\":");
    write_json_string_to(command, &mut writer.out);
    writer.out.push_str(",\"ok\":true,\"data\":");
    write_data(&mut writer)?;
    writer.out.push_str("}\n");
    Ok(writer.into_string())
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
    let msg = message.into();
    let capacity = 128usize
        .saturating_add(schema.len())
        .saturating_add(command.len())
        .saturating_add(kind.len())
        .saturating_add(msg.len())
        .saturating_add(extra_fields.len().saturating_mul(64));
    error_envelope_stream(schema, command, kind, &msg, capacity, |obj| {
        for (key, value) in &extra_fields {
            obj.field_value(key, value);
        }
    })
}

/// Format one minified, newline-terminated JSON error envelope by streaming
/// `kind`, `message`, and any error-specific members directly into a pre-sized
/// buffer without building [`Json::Object`] wrappers.
pub fn error_envelope_stream(
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    capacity: usize,
    write_extra: impl FnOnce(&mut JsonObject<'_>),
) -> String {
    let mut writer = JsonWriter::with_capacity(capacity);
    write_error_envelope_into(&mut writer, schema, command, kind, message, write_extra);
    writer.into_string()
}

/// Stream one minified, newline-terminated JSON error envelope directly into a
/// buffered [`std::io::Write`] sink without building [`Json::Object`] wrappers
/// or an intermediate [`String`].
pub fn write_error_envelope_stream<W: io::Write>(
    out: W,
    schema: &str,
    command: &str,
    kind: &str,
    message: &str,
    write_extra: impl FnOnce(&mut JsonObject<'_, IoSink<W>>),
) -> io::Result<()> {
    let mut writer = JsonWriter::from_writer(out);
    write_error_envelope_into(&mut writer, schema, command, kind, message, write_extra);
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_json_escaped() {
        let value = Json::text("quote\" backslash\\ newline\n nul\0 tab\t snowman☃");
        assert_eq!(
            value.render(),
            "\"quote\\\" backslash\\\\ newline\\n nul\\u0000 tab\\t snowman☃\""
        );
    }

    #[test]
    fn object_order_and_numbers_are_stable() {
        let value = Json::Object(vec![
            ("b", Json::Number(2)),
            ("a", Json::Array(vec![Json::Bool(true), Json::Null])),
        ]);
        assert_eq!(value.render(), "{\"b\":2,\"a\":[true,null]}");
    }

    #[test]
    fn opt_text_encodes_some_and_none() {
        assert_eq!(Json::opt_text(Some("hello")).render(), "\"hello\"");
        assert_eq!(Json::opt_text(None::<&str>).render(), "null");
    }

    #[test]
    fn success_envelope_is_minified_and_newline_terminated() {
        assert_eq!(
            success_envelope(
                "ordinality.test.v1",
                "version",
                Json::Object(vec![("product", Json::text("Ordinality"))]),
            ),
            "{\"schema\":\"ordinality.test.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\"}}\n"
        );
    }

    #[test]
    fn error_envelope_supports_extra_fields() {
        assert_eq!(
            error_envelope(
                "ordinality.test.v1",
                "verify",
                "digest_mismatch",
                "mismatch",
                vec![],
            ),
            "{\"schema\":\"ordinality.test.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"digest_mismatch\",\"message\":\"mismatch\"}}\n"
        );

        assert_eq!(
            error_envelope(
                "ordinality.test.v1",
                "sign",
                "output_exists",
                "exists",
                vec![("signed", Json::Array(vec![Json::text("a")]))],
            ),
            "{\"schema\":\"ordinality.test.v1\",\"command\":\"sign\",\"ok\":false,\"error\":{\"kind\":\"output_exists\",\"message\":\"exists\",\"signed\":[\"a\"]}}\n"
        );
    }

    #[test]
    fn streaming_writer_matches_dom_for_empty_and_nested_structures() {
        let dom = Json::Object(vec![
            ("empty_obj", Json::Object(vec![])),
            ("empty_arr", Json::Array(vec![])),
            (
                "nested",
                Json::Array(vec![
                    Json::Null,
                    Json::Bool(true),
                    Json::Bool(false),
                    Json::Number(0),
                    Json::Number(42),
                    Json::Number(u64::MAX),
                    Json::text(""),
                    Json::opt_text(Some("opt")),
                    Json::opt_text(None::<&str>),
                    Json::Array(vec![Json::Object(vec![("k", Json::text("v"))])]),
                    Json::Object(vec![
                        ("n", Json::Null),
                        ("b", Json::Bool(false)),
                        ("u", Json::Number(u64::MAX)),
                        ("o", Json::opt_text(Some("present"))),
                        ("none", Json::opt_text(None::<&str>)),
                        ("raw", Json::Number(7)),
                    ]),
                ]),
            ),
        ]);

        let mut writer = JsonWriter::with_capacity(256);
        writer.object(|obj| {
            obj.field_object("empty_obj", |_| {});
            obj.field_array("empty_arr", |_| {});
            obj.field_array("nested", |arr| {
                arr.null();
                arr.bool(true);
                arr.bool(false);
                arr.u64(0);
                arr.u64(42);
                arr.u64(u64::MAX);
                arr.str("");
                arr.opt_str(Some("opt"));
                arr.opt_str(None);
                arr.array(|inner| {
                    inner.object(|item| {
                        item.field_str("k", "v");
                    });
                });
                arr.object(|item| {
                    item.field_null("n");
                    item.field_bool("b", false);
                    item.field_u64("u", u64::MAX);
                    item.field_opt_str("o", Some("present"));
                    item.field_opt_str("none", None);
                    item.field_value("raw", &Json::Number(7));
                });
            });
        });

        assert_eq!(writer.as_str(), dom.render());
        assert_eq!(writer.into_string(), dom.render());
    }

    #[test]
    fn bulk_string_escape_matches_all_control_chars_quotes_backslashes_and_utf8() {
        let mut all_controls = String::new();
        for b in 0x00u8..=0x1f {
            all_controls.push(char::from(b));
        }
        let samples = [
            "",
            "plain ascii without escapes",
            "\"leading and trailing\"",
            "\\\\consecutive\\\\",
            "\n\r\t\0\x1b\x1f",
            "☃日本語🎉\"escaped\"\\path\nline2\t\x08\x0c🚀",
            &all_controls,
        ];

        for sample in samples {
            let mut streamed = JsonWriter::new();
            streamed.str(sample);
            let dom_rendered = Json::text(sample).render();
            assert_eq!(streamed.as_str(), dom_rendered);

            // Cross-check against a reference char-by-char encoder.
            let mut expected = String::from("\"");
            for c in sample.chars() {
                match c {
                    '"' => expected.push_str("\\\""),
                    '\\' => expected.push_str("\\\\"),
                    '\n' => expected.push_str("\\n"),
                    '\r' => expected.push_str("\\r"),
                    '\t' => expected.push_str("\\t"),
                    c if c <= '\u{1f}' => {
                        expected.push_str(&format!("\\u{:04x}", c as u32));
                    }
                    c => expected.push(c),
                }
            }
            expected.push('"');
            assert_eq!(streamed.as_str(), expected);
        }
    }

    #[test]
    fn write_json_u64_handles_boundaries() {
        for n in [
            0u64,
            1,
            9,
            10,
            99,
            100,
            1_700_000_000_000,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut writer = JsonWriter::new();
            writer.u64(n);
            assert_eq!(writer.as_str(), n.to_string());
            assert_eq!(Json::Number(n).render(), n.to_string());
        }
    }

    #[test]
    fn streaming_envelopes_match_dom_envelope_and_propagate_errors() {
        let dom = success_envelope(
            "ordinality.cli.v1",
            "file list",
            Json::Object(vec![
                ("revision", Json::text("abcd")),
                ("files", Json::Array(vec![Json::text("a.rs")])),
            ]),
        );
        let streamed = success_envelope_stream("ordinality.cli.v1", "file list", 128, |w| {
            w.object(|obj| {
                obj.field_str("revision", "abcd");
                obj.field_array("files", |arr| {
                    arr.str("a.rs");
                });
            });
        });
        assert_eq!(streamed, dom);

        let try_streamed: Result<String, &'static str> =
            try_success_envelope_stream("ordinality.cli.v1", "file list", 128, |w| {
                w.object(|obj| {
                    obj.field_str("revision", "abcd");
                    obj.field_array("files", |arr| {
                        arr.str("a.rs");
                    });
                });
                Ok(())
            });
        assert_eq!(try_streamed, Ok(dom));

        let err: Result<String, &'static str> =
            try_success_envelope_stream("ordinality.cli.v1", "file list", 64, |_| Err("boom"));
        assert_eq!(err, Err("boom"));
    }

    #[test]
    fn from_string_appends_into_caller_buffer() {
        let mut writer = JsonWriter::from_string(String::from("prefix:"));
        writer.object(|obj| {
            obj.field_str("ok", "yes");
        });
        assert_eq!(writer.into_string(), "prefix:{\"ok\":\"yes\"}");
    }

    #[test]
    fn signed_integers_handle_negative_zero_and_boundaries() {
        for n in [i64::MIN, -1_073_741_819, -1, 0, 1, 42, i64::MAX] {
            assert_eq!(Json::Signed(n).render(), n.to_string());
            let mut writer = JsonWriter::new();
            writer.i64(n);
            assert_eq!(writer.as_str(), n.to_string());
        }
        let mut writer = JsonWriter::new();
        writer.object(|obj| {
            obj.field_i64("exit_code", -1_073_741_819);
            obj.field_array("codes", |arr| {
                arr.i64(0);
                arr.i64(-1);
                arr.i64(137);
            });
        });
        assert_eq!(
            writer.as_str(),
            "{\"exit_code\":-1073741819,\"codes\":[0,-1,137]}"
        );
    }

    #[test]
    fn io_sink_matches_string_writer_and_handles_envelopes() {
        let mut buf = Vec::new();
        write_success_envelope_stream(&mut buf, "ordinality.cli.v1", "status", |w| {
            w.object(|obj| {
                obj.field_str("working_copy", "abcd");
                obj.field_opt_u64("insertions", Some(12));
                obj.field_opt_u64("deletions", None);
                obj.field_opt_i64("exit_code", Some(-1));
                obj.field_opt_i64("no_code", None);
                obj.field_array("files", |arr| {
                    arr.str("src/main.rs");
                    arr.str("a\"b\\c\n");
                });
            });
        })
        .unwrap();

        let expected = success_envelope_stream("ordinality.cli.v1", "status", 256, |w| {
            w.object(|obj| {
                obj.field_str("working_copy", "abcd");
                obj.field_opt_u64("insertions", Some(12));
                obj.field_opt_u64("deletions", None);
                obj.field_opt_i64("exit_code", Some(-1));
                obj.field_opt_i64("no_code", None);
                obj.field_array("files", |arr| {
                    arr.str("src/main.rs");
                    arr.str("a\"b\\c\n");
                });
            });
        });
        assert_eq!(String::from_utf8(buf).unwrap(), expected);
    }

    #[test]
    fn error_envelope_stream_matches_dom_with_and_without_extras() {
        let dom_plain = error_envelope(
            "ordinality.cli.v1",
            "status",
            "not_a_repo",
            "not a repository",
            vec![],
        );
        let streamed_plain = error_envelope_stream(
            "ordinality.cli.v1",
            "status",
            "not_a_repo",
            "not a repository",
            128,
            |_| {},
        );
        assert_eq!(streamed_plain, dom_plain);

        let dom_extra = error_envelope(
            "ordinality.sign.v1",
            "sign",
            "output_exists",
            "exists",
            vec![("signed", Json::Array(vec![Json::text("a")]))],
        );
        let streamed_extra = error_envelope_stream(
            "ordinality.sign.v1",
            "sign",
            "output_exists",
            "exists",
            128,
            |obj| {
                obj.field_array("signed", |arr| arr.str("a"));
            },
        );
        assert_eq!(streamed_extra, dom_extra);

        let mut io_buf = Vec::new();
        write_error_envelope_stream(
            &mut io_buf,
            "ordinality.sign.v1",
            "sign",
            "output_exists",
            "exists",
            |obj| {
                obj.field_array("signed", |arr| arr.str("a"));
            },
        )
        .unwrap();
        assert_eq!(String::from_utf8(io_buf).unwrap(), dom_extra);
    }

    #[test]
    fn io_sink_propagates_broken_pipe_without_panicking() {
        struct BrokenPipeWriter;
        impl io::Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let err =
            write_success_envelope_stream(BrokenPipeWriter, "ordinality.cli.v1", "version", |w| {
                w.object(|obj| {
                    obj.field_str("product", "Ordinality");
                });
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
