//! Embedded transparency log, RFC 3161 timestamp, and OIDC witnessed-time
//! verification helpers for DSSE `.pqbundle` attestations.

use std::path::Path;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use crate::bundle::{verify_bundle_rfc3161_timestamp, PqBundle};
use crate::error::ToolError;
use crate::json::{parse_json, JsonValue, JsonWriter};
use crate::oidc::{check_witnessed_time_within_oidc_window, VerifiedOidcAttestation};
use crate::rfc3161::TrustedTsaKeys;
use crate::tlog::verify_tlog_proof_json_for_statement;

pub(super) fn build_default_slsa_predicate(
    repo: Option<&str>,
    revision: Option<&str>,
    run: Option<&str>,
) -> Result<JsonValue, ToolError> {
    let mut w = JsonWriter::new();
    w.object(|obj| {
        obj.field_object("buildDefinition", |bd| {
            bd.field_str(
                "buildType",
                "https://ordinality.dev/buildtypes/pqvcs-sign/v1",
            );
            bd.field_object("externalParameters", |ep| {
                ep.field_opt_str("repository", repo);
                ep.field_opt_str("revision", revision);
            });
        });
        obj.field_object("runDetails", |rd| {
            rd.field_object("builder", |b| {
                b.field_str("id", "https://ordinality.dev/pqvcs-sign/v1");
            });
            rd.field_object("metadata", |m| {
                m.field_opt_str("invocationId", run);
            });
        });
    });
    parse_json(&w.into_string()).map_err(ToolError::Attestation)
}

pub(super) fn parse_tlog_root(raw: Option<&str>) -> Result<Option<String>, ToolError> {
    match raw {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::TlogVerification(
                    "--tlog-root must not be empty".to_owned(),
                ));
            }
            Ok(Some(trimmed.to_owned()))
        }
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_dsse_embedded_proofs(
    bundle: &PqBundle,
    bundle_path: &Path,
    payload_bytes: &[u8],
    matched_digest: &str,
    tlog_key: Option<&KeyId>,
    tlog_root: Option<&str>,
    tsa_keys: Option<&TrustedTsaKeys>,
    oidc: Option<&VerifiedOidcAttestation>,
) -> Result<(), ToolError> {
    let require_tlog = tlog_key.is_some() || tlog_root.is_some();
    let stmt_hash_alg = if matched_digest.starts_with("sha512:") {
        HashAlgorithm::Sha512
    } else {
        HashAlgorithm::Sha384
    };
    let statement_id = ObjectId::of_encoded(stmt_hash_alg, payload_bytes);
    let tlog = match bundle.tlog_proof_json() {
        Some(tlog_json) => Some(verify_tlog_proof_json_for_statement(
            &tlog_json,
            payload_bytes,
            &statement_id,
            tlog_key,
            tlog_root,
        )?),
        None if require_tlog => {
            return Err(ToolError::TlogVerification(format!(
                "transparency log verification required, but bundle {} contains no embedded tlog proof",
                bundle_path.display()
            )));
        }
        None => None,
    };
    let bundle_ts_secs = verify_bundle_rfc3161_timestamp(
        bundle,
        bundle_path,
        payload_bytes,
        tsa_keys,
        oidc.is_some(),
    )?;
    if let Some(att) = oidc {
        if let Some(ref proof) = tlog {
            check_witnessed_time_within_oidc_window(
                proof.integrated_time_ms,
                att,
                "transparency log integrated_time",
            )?;
        }
        if let Some(ts_secs) = att.verified_timestamp_secs {
            check_witnessed_time_within_oidc_window(
                ts_secs.saturating_mul(1000),
                att,
                "RFC 3161 timestamp",
            )?;
        }
        if let Some(ts_secs) = bundle_ts_secs {
            check_witnessed_time_within_oidc_window(
                ts_secs.saturating_mul(1000),
                att,
                "bundle RFC 3161 timestamp",
            )?;
        }
    }
    Ok(())
}
