//! Embedded transparency log, RFC 3161 timestamp, and OIDC witnessed-time
//! verification helpers for DSSE `.pqbundle` attestations.

use std::path::Path;
use std::sync::Arc;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::VerifyAttestationArgs;
use crate::bundle::{verify_bundle_rfc3161_timestamp, PqBundle};
use crate::error::ToolError;
use crate::json::{parse_json, JsonValue, JsonWriter};
use crate::oidc::{
    check_witnessed_time_within_oidc_window, verify_oidc_attestation_text_with_tsa_keys,
    JwksResolver, VerifiedOidcAttestation,
};
use crate::revocation::{load_revocation_manifest, parse_and_verify_manifest, RevocationManifest};
use crate::rfc3161::TrustedTsaKeys;
use crate::tlog::{verify_tlog_proof_json_for_statement, VerifiedTlogProof};
use crate::verify::key_ids_from_args;

pub(super) struct PreparedDsseOidc<'a> {
    pub(super) resolver: JwksResolver,
    pub(super) issuer: &'a str,
    pub(super) att_text: String,
    pub(super) att_label_path: &'a Path,
}

pub(super) fn verify_dsse_oidc(
    prepared: &PreparedDsseOidc<'_>,
    args: &VerifyAttestationArgs,
    tsa_keys: Option<&Arc<TrustedTsaKeys>>,
    allow_parallel: bool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let att = verify_oidc_attestation_text_with_tsa_keys(
        prepared.att_label_path,
        &prepared.att_text,
        &prepared.resolver,
        prepared.issuer,
        args.oidc_repo.as_deref(),
        tsa_keys,
        allow_parallel,
    )?;
    if let Some(want_sub) = args.oidc_subject.as_deref() {
        let matches_sub = att.subject.as_deref() == Some(want_sub);
        let matches_email = att.email.as_deref() == Some(want_sub);
        if !matches_sub && !matches_email {
            let actual = att
                .subject
                .as_deref()
                .or(att.email.as_deref())
                .unwrap_or("(missing)");
            return Err(ToolError::OidcVerification(format!(
                "OIDC subject mismatch: expected '{want_sub}', got '{actual}'"
            )));
        }
    }
    Ok(att)
}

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

pub(super) fn verify_embedded_revocation(
    bundle: &PqBundle,
    args: &VerifyAttestationArgs,
) -> Result<Option<RevocationManifest>, ToolError> {
    match bundle.revocation_manifest_json() {
        Some(rev_json) => {
            let authorities = key_ids_from_args(&args.revocation_authorities);
            let rev = parse_and_verify_manifest(&rev_json, &authorities).map_err(|reason| {
                ToolError::RevocationManifest {
                    path: args.bundle.clone(),
                    reason,
                }
            })?;
            Ok(Some(rev))
        }
        None => Ok(None),
    }
}

pub(super) fn verify_external_revocation(
    args: &VerifyAttestationArgs,
) -> Result<Option<RevocationManifest>, ToolError> {
    match &args.revocation_file {
        Some(rev_path) => {
            let authorities = key_ids_from_args(&args.revocation_authorities);
            Ok(Some(load_revocation_manifest(rev_path, &authorities)?))
        }
        None => Ok(None),
    }
}

pub(super) fn check_revocations(
    embedded_rev: Result<Option<RevocationManifest>, ToolError>,
    external_rev: Result<Option<RevocationManifest>, ToolError>,
    key_id: &KeyId,
) -> Result<(), ToolError> {
    if let Some(rev) = embedded_rev? {
        rev.check_not_revoked(key_id)?;
    }
    if let Some(rev) = external_rev? {
        rev.check_not_revoked(key_id)?;
    }
    Ok(())
}

pub(super) fn verify_dsse_tlog(
    bundle: &PqBundle,
    bundle_path: &Path,
    payload_bytes: &[u8],
    stmt_hash_alg: HashAlgorithm,
    tlog_key: Option<&KeyId>,
    tlog_root: Option<&str>,
) -> Result<Option<VerifiedTlogProof>, ToolError> {
    let require_tlog = tlog_key.is_some() || tlog_root.is_some();
    match bundle.tlog_proof_json() {
        Some(tlog_json) => {
            let statement_id = ObjectId::of_encoded(stmt_hash_alg, payload_bytes);
            Ok(Some(verify_tlog_proof_json_for_statement(
                &tlog_json,
                payload_bytes,
                &statement_id,
                tlog_key,
                tlog_root,
            )?))
        }
        None if require_tlog => Err(ToolError::TlogVerification(format!(
            "transparency log verification required, but bundle {} contains no embedded tlog proof",
            bundle_path.display()
        ))),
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
    precomputed_tlog: Option<(HashAlgorithm, Result<Option<VerifiedTlogProof>, ToolError>)>,
    precomputed_bundle_ts: Option<Result<Option<u64>, ToolError>>,
) -> Result<(), ToolError> {
    let stmt_hash_alg = if matched_digest.starts_with("sha512:") {
        HashAlgorithm::Sha512
    } else {
        HashAlgorithm::Sha384
    };
    let tlog = match precomputed_tlog {
        Some((alg, res)) if alg == stmt_hash_alg => res?,
        _ => verify_dsse_tlog(
            bundle,
            bundle_path,
            payload_bytes,
            stmt_hash_alg,
            tlog_key,
            tlog_root,
        )?,
    };
    let bundle_ts_secs = match precomputed_bundle_ts {
        Some(res) => res?,
        None => verify_bundle_rfc3161_timestamp(
            bundle,
            bundle_path,
            payload_bytes,
            tsa_keys,
            oidc.is_some(),
        )?,
    };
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
