//! The stable JSON envelope used by machine-readable `pqvcs-sign` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids adding third-party dependencies to `pqvcs-sign`.

use std::path::PathBuf;

use crate::error::ToolError;

pub use pqvcs_cli_common::json::Json;

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.sign.v1";

fn path_array(paths: &[PathBuf]) -> Json {
    Json::Array(
        paths
            .iter()
            .map(|p| Json::text(p.display().to_string()))
            .collect(),
    )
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
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &ToolError) -> String {
    let mut members = vec![
        ("kind", Json::text(error.stable_kind())),
        ("message", Json::text(error.to_string())),
    ];
    if let ToolError::BatchSign {
        signed,
        uncertain,
        not_signed,
        ..
    } = error
    {
        members.push(("signed", path_array(signed)));
        members.push(("uncertain", path_array(uncertain)));
        members.push(("not_signed", path_array(not_signed)));
    }
    let envelope = Json::Object(vec![
        ("schema", Json::text(SCHEMA)),
        ("command", Json::text(command)),
        ("ok", Json::Bool(false)),
        ("error", Json::Object(members)),
    ]);
    let mut out = envelope.render();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::ArtifactError;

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
                Json::Object(vec![("product", Json::text("pqvcs-sign"))])
            ),
            "{\"schema\":\"ordinality.sign.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"pqvcs-sign\"}}\n"
        );
    }

    #[test]
    fn error_envelope_uses_stable_kind() {
        let err = ToolError::Verify(ArtifactError::DigestMismatch);
        assert_eq!(
            error("verify", &err),
            "{\"schema\":\"ordinality.sign.v1\",\"command\":\"verify\",\"ok\":false,\"error\":{\"kind\":\"digest_mismatch\",\"message\":\"digest mismatch: the file's bytes differ from the signed ones\"}}\n"
        );
    }

    #[test]
    fn batch_sign_error_envelope_includes_partial_arrays() {
        let err = ToolError::BatchSign {
            failed: PathBuf::from("b"),
            source: Box::new(ToolError::OutputExists(PathBuf::from("b.pqsig"))),
            signed: vec![PathBuf::from("a")],
            uncertain: vec![],
            not_signed: vec![PathBuf::from("b"), PathBuf::from("c")],
        };
        let rendered = error("sign", &err);
        assert!(rendered.ends_with('\n'));
        assert!(rendered.contains("\"kind\":\"output_exists\""));
        assert!(rendered.contains("\"signed\":[\"a\"]"));
        assert!(rendered.contains("\"uncertain\":[]"));
        assert!(rendered.contains("\"not_signed\":[\"b\",\"c\"]"));
    }
}
