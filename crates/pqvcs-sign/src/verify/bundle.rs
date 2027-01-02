//! Single-file `.pqbundle` verification helper for `pqvcs-sign verify --bundle`.

use std::path::Path;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::ArtifactError;

use super::{
    available_parallelism, provisional_signer_key_id, verify_artifact_file,
    verify_oidc_witnessed_times, FileVerifyOutcome, VerifyArgs, VerifyContext,
};
use crate::bundle::{read_bundle_file, verify_bundle_rfc3161_timestamp, BundleContent, PqBundle};
use crate::error::ToolError;
use crate::json::JsonValue;
use crate::oidc::{
    check_witnessed_time_within_oidc_window, verify_oidc_attestation_text_with_tsa_keys,
    verify_oidc_attestation_value_with_tsa_keys, JwksResolver, VerifiedOidcAttestation,
    DEFAULT_GITHUB_OIDC_ISSUER,
};
use crate::revocation::{verify_manifest_value, RevocationManifest};
use crate::tlog::{verify_tlog_proof_value, verify_tlog_proof_value_unpinned, VerifiedTlogProof};

enum BundleOidcInput<'a> {
    Embedded(&'a JsonValue),
    ExternalText { path: &'a Path, text: String },
}

struct PreparedBundleOidc<'a> {
    resolver: &'a JwksResolver,
    issuer: &'a str,
    input: BundleOidcInput<'a>,
}

fn prepare_bundle_oidc<'a>(
    bundle: &'a PqBundle,
    bundle_path: &'a Path,
    ctx: &'a VerifyContext,
    args: &'a VerifyArgs,
) -> Result<PreparedBundleOidc<'a>, ToolError> {
    let resolver = ctx
        .oidc_jwks
        .as_ref()
        .ok_or_else(|| ToolError::OidcVerification("missing OIDC JWKS resolver".to_owned()))?;
    let issuer = args
        .oidc_issuer
        .as_deref()
        .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
    let input = if let Some(explicit_att) = &args.oidc_attestation {
        BundleOidcInput::ExternalText {
            path: explicit_att.as_path(),
            text: crate::oidc_jwks::read_bounded_utf8(explicit_att, "OIDC attestation")?,
        }
    } else {
        let value = bundle
            .verification_material
            .oidc_attestation
            .as_ref()
            .ok_or_else(|| {
                ToolError::OidcVerification(format!(
                    "bundle {} contains no embedded OIDC attestation",
                    bundle_path.display()
                ))
            })?;
        BundleOidcInput::Embedded(value)
    };
    Ok(PreparedBundleOidc {
        resolver,
        issuer,
        input,
    })
}

fn verify_bundle_oidc(
    prepared: &PreparedBundleOidc<'_>,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    allow_parallel: bool,
) -> Result<VerifiedOidcAttestation, ToolError> {
    let att = match &prepared.input {
        BundleOidcInput::Embedded(value) => verify_oidc_attestation_value_with_tsa_keys(
            value,
            prepared.resolver,
            prepared.issuer,
            args.oidc_repo.as_deref(),
            ctx.tsa_keys.as_ref(),
            allow_parallel,
        )?,
        BundleOidcInput::ExternalText { path, text } => verify_oidc_attestation_text_with_tsa_keys(
            path,
            text,
            prepared.resolver,
            prepared.issuer,
            args.oidc_repo.as_deref(),
            ctx.tsa_keys.as_ref(),
            allow_parallel,
        )?,
    };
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
    Ok(att)
}

fn verify_bundle_tlog(
    bundle: &PqBundle,
    bundle_path: &Path,
    sig_bytes: &[u8],
    ctx: &VerifyContext,
) -> Result<Option<VerifiedTlogProof>, ToolError> {
    match bundle.verification_material.tlog_proof.as_ref() {
        Some(tlog_val) => {
            let proof = if ctx.tlog_key.is_some() || ctx.tlog_root.is_some() {
                verify_tlog_proof_value(
                    tlog_val,
                    sig_bytes,
                    ctx.tlog_key.as_ref(),
                    ctx.tlog_root.as_deref(),
                )?
            } else {
                verify_tlog_proof_value_unpinned(tlog_val, sig_bytes)?
            };
            Ok(Some(proof))
        }
        None => {
            if ctx.require_tlog {
                return Err(ToolError::TlogVerification(format!(
                    "transparency log verification required, but bundle {} contains no embedded tlog proof",
                    bundle_path.display()
                )));
            }
            Ok(None)
        }
    }
}

fn verify_bundle_revocation(
    bundle: &PqBundle,
    bundle_path: &Path,
    args: &VerifyArgs,
) -> Result<Option<RevocationManifest>, ToolError> {
    match bundle.verification_material.revocation_manifest.as_ref() {
        Some(rev_val) => {
            let authorities = super::key_ids_from_args(&args.revocation_authorities);
            let rev = verify_manifest_value(rev_val, &authorities).map_err(|reason| {
                ToolError::RevocationManifest {
                    path: bundle_path.to_path_buf(),
                    reason,
                }
            })?;
            Ok(Some(rev))
        }
        None => Ok(None),
    }
}

fn join_or_resume<T>(handle: std::thread::ScopedJoinHandle<'_, T>) -> T {
    match handle.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Verifies one artifact `input` using a single `.pqbundle` file at `bundle_path`,
/// overlapping independent verification stages when parallelism >= 2 while
/// preserving strict serial error precedence.
pub(super) fn verify_one_bundle(
    input: &Path,
    bundle_path: &Path,
    ctx: &VerifyContext,
    args: &VerifyArgs,
    parallelism_override: Option<usize>,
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

    let prepared_oidc = if ctx.oidc_mode {
        Some(prepare_bundle_oidc(&bundle, bundle_path, ctx, args)?)
    } else {
        None
    };

    let has_oidc = prepared_oidc.is_some();
    let has_tlog = bundle.verification_material.tlog_proof.is_some();
    let has_bundle_ts = bundle.verification_material.rfc3161_timestamp_b64.is_some();
    let has_embedded_rev = bundle.verification_material.revocation_manifest.is_some();

    let (attested, tlog, bundle_ts_secs, embedded_rev, v) = if has_oidc
        || has_tlog
        || has_bundle_ts
        || has_embedded_rev
    {
        let can_overlap = parallelism_override.unwrap_or_else(available_parallelism) >= 2;
        if can_overlap {
            if let Some(ref prepared) = prepared_oidc {
                let provisional_key_id = provisional_signer_key_id(sig_bytes);
                let (oidc_res, tlog_res, ts_res, rev_res, artifact_res) =
                    std::thread::scope(|scope| {
                        let artifact_handle = provisional_key_id.map(|pk_id| {
                            scope.spawn(move || {
                                verify_artifact_file(input, sig_bytes, &[pk_id], args, Some(true))
                            })
                        });
                        let tlog_handle = has_tlog.then(|| {
                            scope.spawn(|| verify_bundle_tlog(&bundle, bundle_path, sig_bytes, ctx))
                        });
                        let ts_handle = has_bundle_ts.then(|| {
                            scope.spawn(|| {
                                verify_bundle_rfc3161_timestamp(
                                    &bundle,
                                    bundle_path,
                                    sig_bytes,
                                    ctx.tsa_keys.as_deref(),
                                    ctx.oidc_mode,
                                )
                            })
                        });
                        let rev_handle = has_embedded_rev.then(|| {
                            scope.spawn(|| verify_bundle_revocation(&bundle, bundle_path, args))
                        });

                        let oidc_res = verify_bundle_oidc(prepared, ctx, args, true);
                        let tlog_res = match tlog_handle {
                            Some(h) => join_or_resume(h),
                            None => verify_bundle_tlog(&bundle, bundle_path, sig_bytes, ctx),
                        };
                        let ts_res = match ts_handle {
                            Some(h) => join_or_resume(h),
                            None => verify_bundle_rfc3161_timestamp(
                                &bundle,
                                bundle_path,
                                sig_bytes,
                                ctx.tsa_keys.as_deref(),
                                ctx.oidc_mode,
                            ),
                        };
                        let rev_res = match rev_handle {
                            Some(h) => join_or_resume(h),
                            None => Ok(None),
                        };
                        let artifact_res = artifact_handle.map(join_or_resume);
                        (oidc_res, tlog_res, ts_res, rev_res, artifact_res)
                    });
                let attested = Some(oidc_res?);
                let tlog = tlog_res?;
                let bundle_ts_secs = ts_res?;
                let embedded_rev = rev_res?;
                let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
                let effective_pins: &[KeyId] = match &oidc_pin {
                    Some(p) => p,
                    None => &ctx.pins,
                };
                let v = match (provisional_key_id, artifact_res) {
                    (Some(pk_id), Some(res))
                        if attested.as_ref().is_some_and(|a| a.key_id == pk_id) =>
                    {
                        res?
                    }
                    _ => verify_artifact_file(input, sig_bytes, effective_pins, args, Some(false))?,
                };
                (attested, tlog, bundle_ts_secs, embedded_rev, v)
            } else {
                let (tlog_res, ts_res, rev_res, artifact_res) = std::thread::scope(|scope| {
                    let tlog_handle = has_tlog.then(|| {
                        scope.spawn(|| verify_bundle_tlog(&bundle, bundle_path, sig_bytes, ctx))
                    });
                    let ts_handle = has_bundle_ts.then(|| {
                        scope.spawn(|| {
                            verify_bundle_rfc3161_timestamp(
                                &bundle,
                                bundle_path,
                                sig_bytes,
                                ctx.tsa_keys.as_deref(),
                                ctx.oidc_mode,
                            )
                        })
                    });
                    let rev_handle = has_embedded_rev.then(|| {
                        scope.spawn(|| verify_bundle_revocation(&bundle, bundle_path, args))
                    });

                    let artifact_res =
                        verify_artifact_file(input, sig_bytes, &ctx.pins, args, Some(true));
                    let tlog_res = match tlog_handle {
                        Some(h) => join_or_resume(h),
                        None => verify_bundle_tlog(&bundle, bundle_path, sig_bytes, ctx),
                    };
                    let ts_res = match ts_handle {
                        Some(h) => join_or_resume(h),
                        None => verify_bundle_rfc3161_timestamp(
                            &bundle,
                            bundle_path,
                            sig_bytes,
                            ctx.tsa_keys.as_deref(),
                            ctx.oidc_mode,
                        ),
                    };
                    let rev_res = match rev_handle {
                        Some(h) => join_or_resume(h),
                        None => Ok(None),
                    };
                    (tlog_res, ts_res, rev_res, artifact_res)
                });
                let tlog = tlog_res?;
                let bundle_ts_secs = ts_res?;
                let embedded_rev = rev_res?;
                let v = artifact_res?;
                (None, tlog, bundle_ts_secs, embedded_rev, v)
            }
        } else {
            let attested = match prepared_oidc {
                Some(ref prepared) => Some(verify_bundle_oidc(prepared, ctx, args, false)?),
                None => None,
            };
            let tlog = verify_bundle_tlog(&bundle, bundle_path, sig_bytes, ctx)?;
            let bundle_ts_secs = verify_bundle_rfc3161_timestamp(
                &bundle,
                bundle_path,
                sig_bytes,
                ctx.tsa_keys.as_deref(),
                ctx.oidc_mode,
            )?;
            let embedded_rev = verify_bundle_revocation(&bundle, bundle_path, args)?;
            let oidc_pin = attested.as_ref().map(|a| [a.key_id]);
            let effective_pins: &[KeyId] = match &oidc_pin {
                Some(p) => p,
                None => &ctx.pins,
            };
            let v = verify_artifact_file(input, sig_bytes, effective_pins, args, Some(false))?;
            (attested, tlog, bundle_ts_secs, embedded_rev, v)
        }
    } else {
        let tlog = verify_bundle_tlog(&bundle, bundle_path, sig_bytes, ctx)?;
        let bundle_ts_secs = verify_bundle_rfc3161_timestamp(
            &bundle,
            bundle_path,
            sig_bytes,
            ctx.tsa_keys.as_deref(),
            ctx.oidc_mode,
        )?;
        let allow_concurrent = parallelism_override.map(|p| p >= 2);
        let v = verify_artifact_file(input, sig_bytes, &ctx.pins, args, allow_concurrent)?;
        (None, tlog, bundle_ts_secs, None, v)
    };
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
