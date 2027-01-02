//! Cross-language golden-vector tests for hosted enrollment bundle, preview (v1/v2),
//! and local enrollment pin (v1/v2) codecs.

use std::fs;
use std::path::PathBuf;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_wire::hosted_bundle::{HostedBundleError, SignedEnrollmentBundle};
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, LocalEnrollmentPin};
use pqvcs_wire::rec_codec::RecordErrorKind;
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("pqvcs-kernel")
        .join("vectors")
        .join("hosted-enrollment")
}

fn sha384_tagged(bytes: &[u8]) -> String {
    let d = digest(&SHA384, bytes);
    let mut out = String::from("sha384:");
    for b in d.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_tagged(bytes: &[u8; 48]) -> String {
    let mut out = String::from("sha384:");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn req_str<'a>(obj: &'a Value, key: &str) -> &'a str {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string field `{key}` in manifest entry"))
}

#[test]
fn hosted_enrollment_wire_vectors_match_manifest() {
    let dir = vectors_dir();
    let manifest_raw = fs::read_to_string(dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Value =
        serde_json::from_str(&manifest_raw).expect("parse hosted-enrollment manifest.json");
    assert_eq!(
        req_str(&manifest, "schema"),
        "pqvcs/hosted-enrollment-vectors/v1"
    );
    let vectors = manifest
        .get("vectors")
        .and_then(Value::as_array)
        .expect("manifest.vectors must be an array");
    assert!(!vectors.is_empty());

    let mut checked_wire = 0usize;

    for entry in vectors {
        let name = req_str(entry, "name");
        let schema = req_str(entry, "schema");
        let file = req_str(entry, "file");
        let expect = req_str(entry, "expect");
        let file_sha384 = req_str(entry, "file_sha384");
        let expected_error = entry.get("expected_error").and_then(Value::as_str);

        let raw = fs::read(dir.join(file)).unwrap_or_else(|e| panic!("read {file}: {e}"));
        assert_eq!(
            sha384_tagged(&raw),
            file_sha384,
            "file_sha384 mismatch for {name}"
        );

        match schema {
            "pqvcs/hosted-enrollment-bundle/v1" => {
                checked_wire = checked_wire.saturating_add(1);
                let text = std::str::from_utf8(&raw).expect("bundle vector utf8");
                if expect == "accept" {
                    let bundle = SignedEnrollmentBundle::decode_text(text)
                        .unwrap_or_else(|e| panic!("{name} should decode: {e}"));
                    let reencoded = bundle
                        .encode_text()
                        .unwrap_or_else(|e| panic!("{name} should re-encode: {e}"));
                    assert_eq!(
                        reencoded.as_bytes(),
                        raw.as_slice(),
                        "byte-exact round-trip mismatch for {name}"
                    );
                    let canonical = bundle
                        .payload
                        .canonical_bytes()
                        .expect("canonical_bytes must succeed");
                    let expected_canonical = req_str(entry, "canonical_bytes_sha384");
                    assert_eq!(
                        sha384_tagged(&canonical),
                        expected_canonical,
                        "canonical_bytes_sha384 mismatch for {name}"
                    );
                } else {
                    let err = SignedEnrollmentBundle::decode_text(text)
                        .expect_err(&format!("{name} must be rejected"));
                    assert!(
                        matches!(err, HostedBundleError::Malformed(_)),
                        "{name} expected Malformed, got {err:?}"
                    );
                    if expected_error == Some("unknown_key") {
                        assert_eq!(err, HostedBundleError::Malformed("unknown bundle key"));
                    } else if expected_error == Some("duplicate_key") {
                        assert_eq!(err, HostedBundleError::Malformed("duplicate bundle key"));
                    }
                }
            }
            "pqvcs/hosted-enrollment-preview/v1" | "pqvcs/hosted-enrollment-preview/v2" => {
                checked_wire = checked_wire.saturating_add(1);
                if expect == "accept" {
                    let preview = EnrollmentPreview::decode(&raw)
                        .unwrap_or_else(|e| panic!("{name} should decode: {e}"));
                    let reencoded = preview
                        .encode_vec()
                        .unwrap_or_else(|e| panic!("{name} should re-encode: {e}"));
                    assert_eq!(
                        reencoded, raw,
                        "byte-exact preview round-trip mismatch for {name}"
                    );
                    let digest = preview.digest().expect("preview digest");
                    let expected_digest = req_str(entry, "preview_digest");
                    assert_eq!(
                        hex_tagged(&digest),
                        expected_digest,
                        "preview_digest mismatch for {name}"
                    );
                } else {
                    let err = EnrollmentPreview::decode(&raw)
                        .expect_err(&format!("{name} must be rejected"));
                    match expected_error {
                        Some("wrong_tag") => assert_eq!(err.kind, RecordErrorKind::UnknownRecord),
                        Some("trailing_bytes") => {
                            assert_eq!(err.kind, RecordErrorKind::TrailingBytes)
                        }
                        Some("oversize_field") => assert_eq!(err.kind, RecordErrorKind::Malformed),
                        other => panic!("unexpected error expectation {other:?} for {name}"),
                    }
                }
            }
            "pqvcs/hosted-enrollment-pin/v1" | "pqvcs/hosted-enrollment-pin/v2" => {
                checked_wire = checked_wire.saturating_add(1);
                if expect == "accept" {
                    let pin = LocalEnrollmentPin::decode(&raw)
                        .unwrap_or_else(|e| panic!("{name} should decode: {e}"));
                    let reencoded = pin
                        .encode_vec()
                        .unwrap_or_else(|e| panic!("{name} should re-encode: {e}"));
                    assert_eq!(
                        reencoded, raw,
                        "byte-exact pin round-trip mismatch for {name}"
                    );
                    let expected_digest = req_str(entry, "preview_digest");
                    assert_eq!(
                        hex_tagged(&pin.preview_digest),
                        expected_digest,
                        "pin preview_digest mismatch for {name}"
                    );
                } else {
                    let err = LocalEnrollmentPin::decode(&raw)
                        .expect_err(&format!("{name} must be rejected"));
                    match expected_error {
                        Some("digest_mismatch") => {
                            assert_eq!(err.kind, RecordErrorKind::ScopeMismatch)
                        }
                        Some("trailing_bytes") => {
                            assert_eq!(err.kind, RecordErrorKind::TrailingBytes)
                        }
                        other => panic!("unexpected error expectation {other:?} for {name}"),
                    }
                }
            }
            "pqvcs/hosted-transport-profile/v1" | "pqvcs/hosted-client-credentials/v1" => {
                // Verified by pqvcs-cli-core and Python reader; file_sha384 already checked above.
            }
            other => panic!("unrecognized schema {other} in manifest.json"),
        }
    }

    assert!(
        checked_wire >= 15,
        "expected at least 15 wire vectors, checked {checked_wire}"
    );
}
