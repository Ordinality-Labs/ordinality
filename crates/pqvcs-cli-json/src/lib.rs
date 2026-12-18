//! The stable `ordinality.cli.v1` JSON envelope shared by `ord` and `pqvcs-sign`.
//!
//! The schema is deliberately small and zero-dependency: a command writes one
//! minified success envelope to standard output or, when invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! preserves insertion order so output is byte-for-byte reproducible.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

use std::fmt::Write as _;

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.cli.v1";

/// A small JSON value. Object members keep their insertion order so output is
/// byte-for-byte reproducible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// JSON `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A nonnegative integer. The initial schema has no fractional or negative
    /// numbers, and nonnegative integers are exactly representable in the
    /// range this type covers on supported platforms.
    Number(u64),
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

    /// Convenience constructor for an optional string value.
    pub fn optional_text(value: Option<impl Into<String>>) -> Self {
        match value {
            Some(v) => Self::String(v.into()),
            None => Self::Null,
        }
    }

    /// Serialize exactly as one minified JSON value.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => out.push_str(&n.to_string()),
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

fn write_json_string(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => {
                let n = c as u32;
                let _ = write!(out, "\\u{n:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// One success envelope, terminated by a newline.
pub fn success(command: &str, data: Json) -> String {
    let envelope = Json::Object(vec![
        ("schema", Json::text(SCHEMA)),
        ("command", Json::text(command)),
        ("ok", Json::Bool(true)),
        ("data", data),
    ]);
    let mut out = envelope.render();
    out.push('\n');
    out
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `kind` is the stable machine-readable field.
pub fn error_envelope(command: &str, kind: &str, message: &str) -> String {
    error_envelope_with_details(command, kind, message, None)
}

/// One runtime-error envelope with optional structured `details`, terminated
/// by a newline.
pub fn error_envelope_with_details(
    command: &str,
    kind: &str,
    message: &str,
    details: Option<Json>,
) -> String {
    let mut error_fields = vec![("kind", Json::text(kind)), ("message", Json::text(message))];
    if let Some(details) = details {
        error_fields.push(("details", details));
    }
    let envelope = Json::Object(vec![
        ("schema", Json::text(SCHEMA)),
        ("command", Json::text(command)),
        ("ok", Json::Bool(false)),
        ("error", Json::Object(error_fields)),
    ]);
    let mut out = envelope.render();
    out.push('\n');
    out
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
    fn success_envelope_is_minified_and_newline_terminated() {
        assert_eq!(
            success(
                "version",
                Json::Object(vec![("product", Json::text("Ordinality"))]),
            ),
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"Ordinality\"}}\n"
        );
    }

    #[test]
    fn error_envelope_is_minified_and_newline_terminated() {
        assert_eq!(
            error_envelope("verify", "no_repository", "not in a repo"),
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"no_repository\",\"message\":\"not in a repo\"}}\n"
        );
    }

    #[test]
    fn error_envelope_with_details_includes_details_field() {
        assert_eq!(
            error_envelope_with_details(
                "sign",
                "output_exists",
                "b.pqsig already exists",
                Some(Json::Object(vec![
                    ("signed", Json::Array(vec![Json::text("a")])),
                    ("not_signed", Json::Array(vec![Json::text("b")])),
                ])),
            ),
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"sign\",\"ok\":false,\"error\":{\"kind\":\"output_exists\",\"message\":\"b.pqsig already exists\",\"details\":{\"signed\":[\"a\"],\"not_signed\":[\"b\"]}}}\n"
        );
    }
}
