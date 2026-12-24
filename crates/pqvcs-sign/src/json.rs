//! The stable JSON envelope used by machine-readable `pqvcs-sign` output.
//!
//! The schema is deliberately small: a command either writes one minified
//! success envelope to standard output or, when it was invoked with `--json`,
//! one minified error envelope to standard error. Keeping serialization here
//! avoids adding third-party dependencies to `pqvcs-sign`.

use std::path::PathBuf;

use crate::error::ToolError;
pub use pqvcs_kernel::json::Json;
pub(crate) use pqvcs_kernel::json::{JsonArray, JsonObject, JsonWriter};

/// The JSON envelope version. Additive fields do not change it; a breaking
/// change needs a new value.
pub const SCHEMA: &str = "ordinality.sign.v1";

fn write_path_array(arr: &mut JsonArray<'_>, paths: &[PathBuf]) {
    for path in paths {
        arr.str(&path.display().to_string());
    }
}

/// One success envelope, terminated by a newline.
pub fn success(command: &str, data: Json) -> String {
    pqvcs_kernel::json::success_envelope(SCHEMA, command, data)
}

/// One success envelope, terminated by a newline, streamed directly into a
/// pre-sized buffer without materializing a [`Json`] DOM tree.
pub(crate) fn success_stream(
    command: &str,
    capacity: usize,
    write_data: impl FnOnce(&mut JsonWriter),
) -> String {
    pqvcs_kernel::json::success_envelope_stream(SCHEMA, command, capacity, write_data)
}

/// One error envelope, terminated by a newline, streamed directly into a
/// pre-sized buffer without materializing a [`Json`] DOM tree.
pub(crate) fn error_stream(
    command: &str,
    kind: &str,
    message: &str,
    capacity: usize,
    write_extra: impl FnOnce(&mut JsonObject<'_>),
) -> String {
    pqvcs_kernel::json::error_envelope_stream(SCHEMA, command, kind, message, capacity, write_extra)
}

/// One runtime-error envelope, terminated by a newline. `message` is a human
/// diagnostic; `error.kind` is the stable machine-readable field.
pub fn error(command: &str, error: &ToolError) -> String {
    let kind = error.stable_kind();
    let message = error.to_string();
    let extra_capacity = match error {
        ToolError::BatchSign {
            signed,
            uncertain,
            not_signed,
            ..
        } => signed
            .len()
            .saturating_add(uncertain.len())
            .saturating_add(not_signed.len())
            .saturating_mul(64),
        ToolError::BatchVerify { verified, failed } => verified
            .len()
            .saturating_mul(64)
            .saturating_add(failed.len().saturating_mul(160)),
        _ => 0,
    };
    let capacity = 128usize
        .saturating_add(command.len())
        .saturating_add(kind.len())
        .saturating_add(message.len())
        .saturating_add(extra_capacity)
        .max(256);

    error_stream(command, kind, &message, capacity, |err| match error {
        ToolError::BatchSign {
            signed,
            uncertain,
            not_signed,
            ..
        } => {
            err.field_array("signed", |arr| write_path_array(arr, signed));
            err.field_array("uncertain", |arr| write_path_array(arr, uncertain));
            err.field_array("not_signed", |arr| write_path_array(arr, not_signed));
        }
        ToolError::BatchVerify { verified, failed } => {
            err.field_array("verified", |arr| write_path_array(arr, verified));
            err.field_array("failed", |arr| {
                for (path, source) in failed {
                    arr.object(|item| {
                        item.field_str("file", &path.display().to_string());
                        item.field_str("kind", source.stable_kind());
                        item.field_str("message", &source.to_string());
                    });
                }
            });
        }
        _ => {}
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::ArtifactError;

    #[test]
    fn success_envelope_is_minified_and_newline_terminated() {
        let dom = success(
            "version",
            Json::Object(vec![("product", Json::text("pqvcs-sign"))]),
        );
        assert_eq!(
            dom,
            "{\"schema\":\"ordinality.sign.v1\",\"command\":\"version\",\"ok\":true,\"data\":{\"product\":\"pqvcs-sign\"}}\n"
        );
        let streamed = success_stream("version", 128, |w| {
            w.object(|obj| {
                obj.field_str("product", "pqvcs-sign");
            });
        });
        assert_eq!(streamed, dom);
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

    #[test]
    fn batch_verify_error_envelope_includes_verified_and_failed() {
        let err = ToolError::BatchVerify {
            verified: vec![PathBuf::from("a")],
            failed: vec![(
                PathBuf::from("b"),
                ToolError::Verify(ArtifactError::RepoMismatch),
            )],
        };
        let rendered = error("verify", &err);
        assert!(rendered.ends_with('\n'));
        assert!(rendered.contains("\"kind\":\"repo_mismatch\""));
        assert!(rendered.contains("\"verified\":[\"a\"]"));
        assert!(rendered.contains("\"file\":\"b\""));
        assert!(rendered.contains("\"failed\":[{\"file\":\"b\",\"kind\":\"repo_mismatch\""));
    }
}
