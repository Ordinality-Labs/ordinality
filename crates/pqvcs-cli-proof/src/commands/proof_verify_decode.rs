//! Structured offline bundle decode error mapping for `ord proof verify`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::RwLock;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel_store::pack_cache::{PackCache, PackIndexSnapshot, PackReadSnapshot};
use pqvcs_wire::wire::WireErrorKind;
use pqvcs_wire_proofs::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofVersion, RefusalCode, CHANGE_PROOF_TAG_V2,
};
use pqvcs_wire_proofs::offline_bundle::OfflineBundleError;
use pqvcs_wire_proofs::protected_proof::{WitnessTrustAnchors, MAX_TRUST_ANCHORS_BYTES};

use super::proof_output;
use super::proof_trust::TrustAnchorLoadError;
use super::proof_verify::{
    increment_files_seen, load_witness_trust_anchors, read_repo_config, ObjectRootBudget,
    MAX_REPO_CONFIG_BYTES,
};
use crate::error::CliError;
use crate::json::Json;
use crate::repo::Config;
use crate::term::Style;

/// Context for formatting structured `ord proof verify` refusals.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifyRefusalContext {
    pub(crate) evaluation_time: Option<u64>,
    pub(crate) version: ProofVersion,
    pub(crate) json: bool,
    pub(crate) style: Style,
}

pub(crate) fn format_verify_input_refusal(
    refusal: &PccRefusal,
    cause: Json,
    ctx: VerifyRefusalContext,
) -> CliError {
    proof_output::verify_error(
        proof_output::format_verify_refusal_styled(
            refusal,
            None,
            Some(cause),
            ctx.evaluation_time,
            ctx.version,
            ctx.json,
            ctx.style,
        ),
        1,
        ctx.json,
    )
}

pub(crate) fn map_trust_anchor_load_error(
    error: TrustAnchorLoadError,
    ctx: VerifyRefusalContext,
) -> CliError {
    match error {
        TrustAnchorLoadError::Io(io_err) => io_err,
        TrustAnchorLoadError::TooLarge {
            field,
            resource,
            limit,
            detail,
        } => {
            let refusal = PccRefusal::new(RefusalCode::PccResourceLimit, field);
            let cause = Json::Object(vec![
                ("category", Json::text("resource_limit")),
                ("code", Json::text("ERR_RESOURCE_LIMIT")),
                ("field", Json::text(field)),
                ("resource", Json::text(resource)),
                ("limit", Json::Number(limit)),
                ("detail", Json::text(detail)),
            ]);
            format_verify_input_refusal(&refusal, cause, ctx)
        }
        TrustAnchorLoadError::Symlink { field, detail } => {
            let refusal = PccRefusal::new(RefusalCode::PccNoncanonical, field);
            let cause = Json::Object(vec![
                ("category", Json::text("trust_anchors")),
                ("code", Json::text("ERR_TRUST_ANCHOR_SYMLINK")),
                ("field", Json::text(field)),
                ("detail", Json::text(detail)),
            ]);
            format_verify_input_refusal(&refusal, cause, ctx)
        }
        TrustAnchorLoadError::NotRegular { field, detail } => {
            let refusal = PccRefusal::new(RefusalCode::PccNoncanonical, field);
            let cause = Json::Object(vec![
                ("category", Json::text("trust_anchors")),
                ("code", Json::text("ERR_TRUST_ANCHOR_NOT_REGULAR")),
                ("field", Json::text(field)),
                ("detail", Json::text(detail)),
            ]);
            format_verify_input_refusal(&refusal, cause, ctx)
        }
        TrustAnchorLoadError::NotDirectory { field, detail } => {
            let refusal = PccRefusal::new(RefusalCode::PccNoncanonical, field);
            let cause = Json::Object(vec![
                ("category", Json::text("trust_anchors")),
                ("code", Json::text("ERR_TRUST_ANCHOR_NOT_DIRECTORY")),
                ("field", Json::text(field)),
                ("detail", Json::text(detail)),
            ]);
            format_verify_input_refusal(&refusal, cause, ctx)
        }
        TrustAnchorLoadError::Malformed { field, detail } => {
            let refusal = PccRefusal::new(RefusalCode::PccNoncanonical, field);
            let cause = Json::Object(vec![
                ("category", Json::text("trust_anchors")),
                ("code", Json::text("ERR_TRUST_ANCHOR_MALFORMED")),
                ("field", Json::text(field)),
                ("detail", Json::text(detail)),
            ]);
            format_verify_input_refusal(&refusal, cause, ctx)
        }
        TrustAnchorLoadError::Refusal {
            mut refusal,
            detail,
        } => {
            if !refusal.field.contains('.') {
                refusal.field = "trustAnchors.keys";
            }
            let cause = Json::Object(vec![
                ("category", Json::text("trust_anchors")),
                ("code", Json::text(refusal.code_str())),
                ("field", Json::text(refusal.field)),
                ("detail", Json::text(detail)),
            ]);
            format_verify_input_refusal(&refusal, cause, ctx)
        }
    }
}

pub(crate) fn map_resource_limit_refusal(
    field: &'static str,
    resource: &'static str,
    limit: u64,
    detail: impl Into<String>,
    ctx: VerifyRefusalContext,
) -> CliError {
    let refusal = PccRefusal::new(RefusalCode::PccResourceLimit, field);
    let cause = Json::Object(vec![
        ("category", Json::text("resource_limit")),
        ("code", Json::text("ERR_RESOURCE_LIMIT")),
        ("field", Json::text(field)),
        ("resource", Json::text(resource)),
        ("limit", Json::Number(limit)),
        ("detail", Json::text(detail)),
    ]);
    format_verify_input_refusal(&refusal, cause, ctx)
}

pub(crate) fn map_noncanonical_input_refusal(
    field: &'static str,
    category: &'static str,
    cause_code: &'static str,
    detail: impl Into<String>,
    ctx: VerifyRefusalContext,
) -> CliError {
    let refusal = PccRefusal::new(RefusalCode::PccNoncanonical, field);
    let cause = Json::Object(vec![
        ("category", Json::text(category)),
        ("code", Json::text(cause_code)),
        ("field", Json::text(field)),
        ("detail", Json::text(detail)),
    ]);
    format_verify_input_refusal(&refusal, cause, ctx)
}

pub(crate) fn load_verify_witness_trust_anchors(
    path: &Path,
    refusal_ctx: VerifyRefusalContext,
) -> Result<WitnessTrustAnchors, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        return Err(map_noncanonical_input_refusal(
            "witnessTrustAnchors.path",
            "witness",
            "ERR_WITNESS_TRUST_ANCHORS_SYMLINK",
            format!(
                "witness trust anchors path {} must not be a symlink",
                path.display()
            ),
            refusal_ctx,
        ));
    }
    load_witness_trust_anchors(path).map_err(|err| match err {
        CliError::Io { .. } => err,
        CliError::WitnessTrustAnchors(detail) if detail.contains("exceeds maximum byte limit") => {
            map_resource_limit_refusal(
                "witnessTrustAnchors.bytes",
                "witness trust anchors bytes",
                MAX_TRUST_ANCHORS_BYTES as u64,
                detail,
                refusal_ctx,
            )
        }
        CliError::WitnessTrustAnchors(detail) => map_noncanonical_input_refusal(
            "witnessTrustAnchors.format",
            "witness",
            "ERR_WITNESS_TRUST_ANCHORS_MALFORMED",
            detail,
            refusal_ctx,
        ),
        other => map_noncanonical_input_refusal(
            "witnessTrustAnchors.format",
            "witness",
            "ERR_WITNESS_TRUST_ANCHORS_MALFORMED",
            other.to_string(),
            refusal_ctx,
        ),
    })
}

pub(crate) fn load_verify_repo_config(
    repo: &Path,
    refusal_ctx: VerifyRefusalContext,
) -> Result<Option<Config>, CliError> {
    let ord_dir = repo.join(".ord");
    if let Ok(ord_meta) = fs::symlink_metadata(&ord_dir)
        && ord_meta.file_type().is_symlink()
    {
        return Err(map_noncanonical_input_refusal(
            "repository.metadata",
            "trust_anchors",
            "ERR_TRUST_ANCHOR_SYMLINK",
            format!(
                "repository metadata directory {} must not be a symlink",
                ord_dir.display()
            ),
            refusal_ctx,
        ));
    }
    let config_path = ord_dir.join("config");
    match fs::symlink_metadata(&config_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(map_noncanonical_input_refusal(
                "repository.config",
                "config",
                "ERR_CONFIG_SYMLINK",
                format!(
                    "repository config path {} must not be a symlink",
                    config_path.display()
                ),
                refusal_ctx,
            ));
        }
        Ok(_) => {}
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(CliError::Io {
                path: config_path,
                source,
            });
        }
    }
    read_repo_config(repo).map_err(|err| match err {
        CliError::Io { .. } => err,
        CliError::Config { key, value } if key == "config" && value == "too large" => {
            map_resource_limit_refusal(
                "repository.config",
                "repository config bytes",
                MAX_REPO_CONFIG_BYTES,
                "repository config file exceeds maximum byte limit",
                refusal_ctx,
            )
        }
        other => map_noncanonical_input_refusal(
            "repository.config",
            "config",
            "ERR_CONFIG_INVALID",
            other.to_string(),
            refusal_ctx,
        ),
    })
}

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

pub(crate) fn decode_error_for_html(
    error: &OfflineBundleError,
) -> (PccRefusal, Option<IncompleteProof>) {
    match error {
        OfflineBundleError::IncompleteEvidence {
            field: "capsule.strict_head_section",
            ..
        } => (
            PccRefusal::new(RefusalCode::PccCapsuleIncomplete, "capsule.sections"),
            Some(IncompleteProof {
                missing: BTreeSet::from([MissingDependency::CapsuleSection(11)]),
            }),
        ),
        OfflineBundleError::IncompleteEvidence { field, offset } => (
            PccRefusal::at_offset(RefusalCode::PccCapsuleIncomplete, field, *offset),
            None,
        ),
        OfflineBundleError::ResourceLimit { resource, .. } => {
            let field = if resource.contains("capsule") {
                "capsule.bytes"
            } else {
                "envelope.bytes"
            };
            (PccRefusal::new(RefusalCode::PccResourceLimit, field), None)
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
            (
                PccRefusal::at_offset(code, wire_err.field, wire_err.offset),
                None,
            )
        }
        OfflineBundleError::Proof(refusal) => (refusal.clone(), None),
        OfflineBundleError::InvalidInput(_) => (
            PccRefusal::at_offset(RefusalCode::PccSchemaUnsupported, "envelope.bytes", 0),
            None,
        ),
        OfflineBundleError::Storage(_) => (
            PccRefusal::new(RefusalCode::PccCapsuleMalformed, "envelope.bytes"),
            None,
        ),
        OfflineBundleError::SpoolDigestMismatch { .. } => (
            PccRefusal::new(RefusalCode::PccDigestMismatch, "envelope.bytes"),
            None,
        ),
        OfflineBundleError::PublicationIndeterminate { stage, .. } => (
            PccRefusal::new(RefusalCode::PccPublicationIndeterminate, stage),
            None,
        ),
    }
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

pub(super) fn decode_object_root_bytes(
    path: &std::path::Path,
    expected_id: &[u8; 48],
    raw_bytes: Vec<u8>,
    max_file_bytes: u64,
    max_total_bytes: u64,
    total_bytes: &mut u64,
) -> Result<Option<Vec<u8>>, CliError> {
    let raw_len = u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX);
    if pqvcs_wire_proofs::change_proof::sha384(&raw_bytes) == *expected_id {
        *total_bytes = total_bytes.saturating_add(raw_len);
        return Ok(Some(raw_bytes));
    }
    let Ok(object_bytes) = pqvcs_kernel_store::decode_loose_sha384_bytes(expected_id, raw_bytes)
    else {
        *total_bytes = total_bytes.saturating_add(raw_len);
        return Ok(None);
    };
    let decoded_len = u64::try_from(object_bytes.len()).unwrap_or(u64::MAX);
    if decoded_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds budget of {max_file_bytes} bytes"),
            ),
        });
    }
    let next_total = total_bytes.saturating_add(decoded_len.max(raw_len));
    if next_total > max_total_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    *total_bytes = next_total;
    if pqvcs_wire_proofs::change_proof::sha384(&object_bytes) == *expected_id {
        Ok(Some(object_bytes))
    } else {
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_packed_object_candidate<'a>(
    root: &Path,
    pack_cache: Option<&'a PackCache>,
    pack_snapshot: &RwLock<Option<(PackIndexSnapshot, PackReadSnapshot<'a>)>>,
    expected_id: &[u8; 48],
    budget: ObjectRootBudget,
    files_seen: &mut usize,
    total_bytes: &mut u64,
) -> Result<Option<Vec<u8>>, CliError> {
    let Some(cache) = pack_cache else {
        return Ok(None);
    };
    let packs_dir = root.join("packs");
    let guard = {
        let read_guard = pack_snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if read_guard.is_some() {
            read_guard
        } else {
            drop(read_guard);
            let mut write_guard = pack_snapshot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if write_guard.is_none() {
                let index = cache.snapshot().map_err(CliError::Kernel)?;
                let reader = cache.read_snapshot().map_err(CliError::Kernel)?;
                *write_guard = Some((index, reader));
            }
            drop(write_guard);
            pack_snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    };
    let Some((index, reader)) = guard.as_ref() else {
        return Ok(None);
    };
    if index.pack_count() == 0 {
        return Ok(None);
    }

    let object_id =
        ObjectId::from_digest(HashAlgorithm::Sha384, expected_id).map_err(CliError::Kernel)?;
    let Some(uncompressed_len) = index
        .lookup_uncompressed_len(&object_id)
        .map_err(CliError::Kernel)?
    else {
        return Ok(None);
    };

    increment_files_seen(files_seen, budget.max_files, &packs_dir)?;
    let expected_len = u64::from(uncompressed_len);
    if expected_len > budget.max_file_bytes {
        return Err(CliError::Io {
            path: packs_dir,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "object root file exceeds per-file limit of {} bytes",
                    budget.max_file_bytes
                ),
            ),
        });
    }
    if total_bytes
        .checked_add(expected_len)
        .is_none_or(|sum| sum > budget.max_total_bytes)
    {
        return Err(CliError::Io {
            path: packs_dir,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "object root total bytes exceed budget of {} bytes",
                    budget.max_total_bytes
                ),
            ),
        });
    }

    let Some(object_bytes) = reader.get(&object_id).map_err(CliError::Kernel)? else {
        return Ok(None);
    };
    let actual_len = u64::try_from(object_bytes.len()).map_err(|_| CliError::Io {
        path: packs_dir.clone(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "object root file exceeds per-file limit of {} bytes",
                budget.max_file_bytes
            ),
        ),
    })?;
    if actual_len > budget.max_file_bytes {
        return Err(CliError::Io {
            path: packs_dir,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "object root file exceeds per-file limit of {} bytes",
                    budget.max_file_bytes
                ),
            ),
        });
    }
    let next_total = total_bytes
        .checked_add(actual_len)
        .filter(|&sum| sum <= budget.max_total_bytes)
        .ok_or_else(|| CliError::Io {
            path: packs_dir,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "object root total bytes exceed budget of {} bytes",
                    budget.max_total_bytes
                ),
            ),
        })?;
    *total_bytes = next_total;

    if pqvcs_wire_proofs::change_proof::sha384(&object_bytes) == *expected_id {
        Ok(Some(object_bytes))
    } else {
        Ok(None)
    }
}
