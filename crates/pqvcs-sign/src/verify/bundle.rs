//! Single-file `.pqbundle` verification helper for `pqvcs-sign verify --bundle`.

use std::path::Path;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::ArtifactError;

use super::{
    verify_artifact_file, verify_oidc_witnessed_times, FileVerifyOutcome, VerifyArgs, VerifyContext,
};
use crate::bundle::{read_bundle_file, verify_bundle_rfc3161_timestamp, BundleContent};
use crate::error::ToolError;
use crate::oidc::{
    check_witnessed_time_within_oidc_window, verify_oidc_attestation_text_with_tsa_keys,
    VerifiedOidcAttestation, DEFAULT_GITHUB_OIDC_ISSUER,
};
use crate::revocation::parse_and_verify_manifest;
use crate::tlog::{verify_tlog_proof_json, verify_tlog_proof_json_unpinned, VerifiedTlogProof};

/// Verifies one artifact `input` using a single `.pqbundle` file at `bundle_path`.
pub(super) fn verify_one_bundle(
    input: &Path,
    bundle_path: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
) -> FileVerifyOutcome {
    let bundle = read_bundle_file(bundle_path)?;
    let sig_bytes = match &bundle.content {
        BundleContent::Signature(bytes) => bytes.as_slice(),
        BundleContent::DsseEnvelope(_) => {
            return Err(ToolError::Bundle(format!(
                "{} is a DSSE attestation bundle, not an artifact signature bundle (use `pqvcs-sign verify-attestation`)",
                bundle_path.display()
            )));
        }
    };

    let attested: Option<VerifiedOidcAttestation> = if ctx.oidc_mode {
        let resolver = ctx
            .oidc_jwks
            .as_ref()
            .ok_or_else(|| ToolError::OidcVerification("missing OIDC JWKS resolver".to_owned()))?;
        let issuer = args
            .oidc_issuer
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
        let att_text = if let Some(explicit_att) = &args.oidc_attestation {
            crate::oidc_jwks::read_bounded_utf8(explicit_att, "OIDC attestation")?
        } else {
            bundle.oidc_attestation_json().ok_or_else(|| {
                ToolError::OidcVerification(format!(
                    "bundle {} contains no embedded OIDC attestation",
                    bundle_path.display()
                ))
            })?
        };
        let att_label_path = args.oidc_attestation.as_deref().unwrap_or(bundle_path);
        let att = verify_oidc_attestation_text_with_tsa_keys(
            att_label_path,
            &att_text,
            resolver,
            issuer,
            args.oidc_repo.as_deref(),
            ctx.tsa_keys.as_ref(),
            false,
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
                let note = if att.unverified_email_ignored {
                    " (unverified email claim ignored; requires email_verified=true)"
                } else {
                    ""
                };
                return Err(ToolError::OidcVerification(format!(
                    "OIDC subject mismatch: expected '{want_sub}', got '{actual}'{note}"
                )));
            }
        }
        if !ctx.pins.is_empty() && !ctx.pins.contains(&att.key_id) {
            return Err(ToolError::Verify(ArtifactError::KeyNotPinned {
                signer: att.key_id,
            }));
        }
        Some(att)
    } else {
        None
    };

    let tlog: Option<VerifiedTlogProof> = match bundle.tlog_proof_json() {
        Some(tlog_json) => {
            let proof = if ctx.tlog_key.is_some() || ctx.tlog_root.is_some() {
                verify_tlog_proof_json(
                    &tlog_json,
                    sig_bytes,
                    ctx.tlog_key.as_ref(),
                    ctx.tlog_root.as_deref(),
                )?
            } else {
                verify_tlog_proof_json_unpinned(&tlog_json, sig_bytes)?
            };
            Some(proof)
        }
        None => {
            if ctx.require_tlog {
                return Err(ToolError::TlogVerification(format!(
                    "transparency log verification required, but bundle {} contains no embedded tlog proof",
                    bundle_path.display()
                )));
            }
            None
        }
    };

    let bundle_ts_secs = verify_bundle_rfc3161_timestamp(
        &bundle,
        bundle_path,
        sig_bytes,
        ctx.tsa_keys.as_deref(),
        ctx.oidc_mode,
    )?;

    let embedded_rev = match bundle.revocation_manifest_json() {
        Some(rev_json) => {
            let authorities = super::key_ids_from_args(&args.revocation_authorities);
            let rev = parse_and_verify_manifest(&rev_json, &authorities).map_err(|reason| {
                ToolError::RevocationManifest {
                    path: bundle_path.to_path_buf(),
                    reason,
                }
            })?;
            Some(rev)
        }
        None => None,
    };

    let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
    let effective_pins: &[KeyId] = match &oidc_pin {
        Some(p) => p,
        None => &ctx.pins,
    };

    let v = verify_artifact_file(input, sig_bytes, effective_pins, args, None)?;

    if let Some(ref rev) = embedded_rev {
        rev.check_not_revoked(&v.key_id)?;
    }
    if let Some(ref rev) = ctx.revocations {
        rev.check_not_revoked(&v.key_id)?;
    }
    verify_oidc_witnessed_times(&v, attested.as_ref(), tlog.as_ref())?;
    if let (Some(att), Some(ts_secs)) = (attested.as_ref(), bundle_ts_secs) {
        check_witnessed_time_within_oidc_window(
            ts_secs.saturating_mul(1000),
            att,
            "bundle RFC 3161 timestamp",
        )?;
    }
    Ok((bundle_path.to_path_buf(), v, attested, tlog))
}
