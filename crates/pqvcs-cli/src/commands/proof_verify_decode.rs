//! Structured offline bundle decode error mapping for `ord proof verify`.

use std::collections::BTreeSet;

use pqvcs_wire::wire::WireErrorKind;
use pqvcs_wire_proofs::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofVersion, RefusalCode, CHANGE_PROOF_TAG_V2,
};
use pqvcs_wire_proofs::offline_bundle::OfflineBundleError;

use super::proof_output;
use crate::error::CliError;
use crate::json::Json;
use crate::term::Style;

pub(crate) fn detect_proof_version(bytes: &[u8]) -> ProofVersion {
    if bytes.starts_with(CHANGE_PROOF_TAG_V2) {
        ProofVersion::V2
    } else {
        ProofVersion::V1
    }
}

fn looks_like_json_projection(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'{')
}

pub(crate) fn map_bundle_decode_error(
    error: OfflineBundleError,
    bytes: &[u8],
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> CliError {
    match error {
        OfflineBundleError::IncompleteEvidence {
            field: "capsule.strict_head_section",
            ..
        } => {
            let incomplete = IncompleteProof {
                missing: BTreeSet::from([MissingDependency::CapsuleSection(11)]),
            };
            proof_output::verify_error(
                proof_output::format_verify_incomplete_styled(
                    &incomplete,
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                3,
                json,
            )
        }
        OfflineBundleError::IncompleteEvidence { field, offset } => {
            let refusal = PccRefusal::at_offset(RefusalCode::PccCapsuleIncomplete, field, offset);
            let cause = Json::Object(vec![
                ("category", Json::text("wire")),
                ("code", Json::text("ERR_INCOMPLETE_EVIDENCE")),
                ("field", Json::text(field)),
                ("offset", Json::Number(offset as u64)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::ResourceLimit {
            resource,
            limit,
            actual,
        } => {
            let field = if resource.contains("capsule") {
                "capsule.bytes"
            } else {
                "envelope.bytes"
            };
            let refusal = PccRefusal::new(RefusalCode::PccResourceLimit, field);
            let cause = Json::Object(vec![
                ("category", Json::text("resource_limit")),
                ("code", Json::text("ERR_RESOURCE_LIMIT")),
                ("resource", Json::text(resource)),
                ("limit", Json::Number(limit)),
                ("actual", Json::Number(actual)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::Wire(wire_err) => {
            let code = match wire_err.kind {
                WireErrorKind::UnknownRecord | WireErrorKind::NotEnabled => {
                    RefusalCode::PccSchemaUnsupported
                }
                WireErrorKind::Truncated => RefusalCode::PccTruncated,
                WireErrorKind::TrailingBytes => RefusalCode::PccTrailingBytes,
                WireErrorKind::Malformed
                | WireErrorKind::InvalidValue
                | WireErrorKind::ScopeMismatch
                | WireErrorKind::MonotonicityViolation
                | WireErrorKind::NonAdjacentSeal => RefusalCode::PccCapsuleMalformed,
            };
            let refusal = PccRefusal::at_offset(code, wire_err.field, wire_err.offset);
            let cause = Json::Object(vec![
                ("category", Json::text("wire")),
                ("code", Json::text(wire_err.kind.code())),
                ("field", Json::text(wire_err.field)),
                ("offset", Json::Number(wire_err.offset as u64)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::Proof(mut refusal) => {
            if refusal.code == RefusalCode::PccSchemaUnsupported && refusal.offset.is_none() {
                refusal.offset = Some(0);
            }
            let mut cause_fields = vec![
                (
                    "category",
                    Json::text(if refusal.code == RefusalCode::PccResourceLimit {
                        "resource_limit"
                    } else {
                        "wire"
                    }),
                ),
                ("code", Json::text(refusal.code_str())),
                ("field", Json::text(refusal.field)),
            ];
            if refusal.code == RefusalCode::PccSchemaUnsupported
                && looks_like_json_projection(bytes)
            {
                cause_fields.push(("detail", Json::text("json_projection")));
            }
            if let Some(offset) = refusal.offset {
                cause_fields.push(("offset", Json::Number(offset as u64)));
            }
            let cause = Json::Object(cause_fields);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::InvalidInput(detail) => {
            let refusal =
                PccRefusal::at_offset(RefusalCode::PccSchemaUnsupported, "envelope.bytes", 0);
            let cause = Json::Object(vec![
                ("category", Json::text("wire")),
                ("code", Json::text("ERR_WIRE_INVALID_VALUE")),
                ("detail", Json::text(detail)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::Storage(failure) => {
            let refusal = PccRefusal::new(RefusalCode::PccCapsuleMalformed, "envelope.bytes");
            let cause = Json::Object(vec![
                ("category", Json::text("storage")),
                ("code", Json::text(failure.code())),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::SpoolDigestMismatch { .. } => {
            let refusal = PccRefusal::new(RefusalCode::PccDigestMismatch, "envelope.bytes");
            let cause = Json::Object(vec![
                ("category", Json::text("storage")),
                ("code", Json::text("ERR_STORAGE_CORRUPTED")),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
        OfflineBundleError::PublicationIndeterminate { stage, failure } => {
            let refusal = PccRefusal::new(RefusalCode::PccPublicationIndeterminate, stage);
            let cause = Json::Object(vec![
                ("category", Json::text("storage")),
                ("code", Json::text(failure.code())),
                ("stage", Json::text(stage)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                    style,
                ),
                1,
                json,
            )
        }
    }
}
