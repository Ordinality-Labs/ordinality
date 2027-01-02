//! DSSE / in-toto Statement v1 verification with parallel stage overlap.

use std::io::BufReader;
use std::path::Path;

use pqvcs_kernel::artifact::ArtifactDigest;
use pqvcs_kernel::crypto::{verify_signature, KeyId, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::hash::HashAlgorithm;

use super::proofs::{
    check_revocations, provisional_dsse_signer_key_id, verify_dsse_embedded_proofs,
    verify_dsse_oidc, verify_dsse_tlog, verify_embedded_revocation, verify_external_revocation,
    DsseOidcInput, PreparedDsseOidc,
};
use super::{
    dsse_pae, resolve_predicate_type, split_rendered_digest, VerifyAttestationArgs,
    INTOTO_PAYLOAD_TYPE, INTOTO_STATEMENT_TYPE_V1,
};
use crate::base64::decode_standard_whitespace;
use crate::bundle::{read_bundle_file, verify_bundle_rfc3161_timestamp, BundleContent};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, parse_json, JsonValue};
use crate::oidc::{
    load_trusted_tsa_keys, JwksResolver, VerifiedOidcAttestation, DEFAULT_GITHUB_OIDC_ISSUER,
};
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::open_regular_file;
use crate::verify::{
    available_parallelism, key_id_from_arg, key_ids_from_args, load_key_file_public, parse_key_id,
};

/// Verified DSSE attestation summary returned internally.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct VerifiedDsse {
    pub(super) key_id: KeyId,
    pub(super) alg: SigAlgorithm,
    pub(super) predicate_type: String,
    pub(super) subject_name: String,
    pub(super) matched_digest: String,
    pub(super) oidc: Option<VerifiedOidcAttestation>,
}

fn join_or_resume<T>(handle: std::thread::ScopedJoinHandle<'_, T>) -> T {
    match handle.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

struct PredecodedStatement {
    payload_bytes: Option<Vec<u8>>,
    parsed_statement: Option<JsonValue>,
    want_sha384: bool,
    want_sha512: bool,
    hinted_stmt_hash_alg: HashAlgorithm,
}

/// Decodes `envelope["payload"]` once and inspects the untrusted DSSE payload
/// only as a hint for which hash algorithm(s) to precompute on the local
/// artifact file and for speculative transparency log verification. The
/// pre-parsed [`JsonValue`] is never trusted or used to satisfy verification
/// until `verify_dsse_signature` succeeds over the raw decoded payload bytes.
fn predecode_and_hint_statement(
    envelope: &JsonValue,
    expected_name: Option<&str>,
) -> PredecodedStatement {
    let empty = PredecodedStatement {
        payload_bytes: None,
        parsed_statement: None,
        want_sha384: false,
        want_sha512: false,
        hinted_stmt_hash_alg: HashAlgorithm::Sha384,
    };
    let Some(payload_b64) = envelope
        .as_object()
        .and_then(|o| o.get("payload"))
        .and_then(JsonValue::as_str)
    else {
        return empty;
    };
    let Ok(bytes) = decode_standard_whitespace(payload_b64) else {
        return empty;
    };
    let mut want_sha384 = false;
    let mut want_sha512 = false;
    let parsed_statement = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| parse_json(text).ok());
    if let Some(subjects) = parsed_statement
        .as_ref()
        .and_then(JsonValue::as_object)
        .and_then(|o| o.get("subject"))
        .and_then(JsonValue::as_array)
    {
        for subj in subjects {
            let Some(subj_obj) = subj.as_object() else {
                continue;
            };
            let subj_name = subj_obj
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if let Some(want_name) = expected_name
                && subj_name != want_name
            {
                continue;
            }
            let Some(digest_obj) = subj_obj.get("digest").and_then(JsonValue::as_object) else {
                continue;
            };
            if digest_obj
                .get("sha384")
                .and_then(JsonValue::as_str)
                .is_some()
            {
                want_sha384 = true;
            }
            if digest_obj
                .get("sha512")
                .and_then(JsonValue::as_str)
                .is_some()
            {
                want_sha512 = true;
            }
        }
    }
    let hinted_stmt_hash_alg = if want_sha512 && !want_sha384 {
        HashAlgorithm::Sha512
    } else {
        HashAlgorithm::Sha384
    };
    PredecodedStatement {
        payload_bytes: Some(bytes),
        parsed_statement,
        want_sha384,
        want_sha512,
        hinted_stmt_hash_alg,
    }
}

fn compute_artifact_digest_hex(
    artifact_path: &Path,
    alg: HashAlgorithm,
) -> Result<String, ToolError> {
    let mut f = open_regular_file(artifact_path)?;
    let (d, _) = ArtifactDigest::of_reader(alg, &mut BufReader::new(&mut f)).map_err(|source| {
        ToolError::Io {
            path: artifact_path.to_path_buf(),
            source,
        }
    })?;
    let rendered = d.render();
    let (_, hex_part) = split_rendered_digest(&rendered)?;
    Ok(hex_part.to_owned())
}

fn verify_dsse_signature(
    envelope: &JsonValue,
    pins: &[KeyId],
    oidc_key: Option<&KeyId>,
    predecoded_payload: Option<&[u8]>,
) -> Result<(KeyId, SigAlgorithm, Vec<u8>), ToolError> {
    let env_obj = envelope
        .as_object()
        .ok_or_else(|| ToolError::Attestation("DSSE envelope must be a JSON object".to_owned()))?;
    let payload_type = env_obj
        .get("payloadType")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::Attestation("DSSE envelope missing payloadType".to_owned()))?;
    if payload_type != INTOTO_PAYLOAD_TYPE {
        return Err(ToolError::Attestation(format!(
            "unsupported DSSE payloadType '{payload_type}'"
        )));
    }
    let payload_bytes = match predecoded_payload {
        Some(bytes) => bytes.to_vec(),
        None => {
            let payload_b64 = env_obj
                .get("payload")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    ToolError::Attestation("DSSE envelope missing payload".to_owned())
                })?;
            decode_standard_whitespace(payload_b64).map_err(|e| {
                ToolError::Attestation(format!("invalid base64 in DSSE payload: {e}"))
            })?
        }
    };
    let sigs = env_obj
        .get("signatures")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| ToolError::Attestation("DSSE envelope missing signatures".to_owned()))?;
    if sigs.is_empty() {
        return Err(ToolError::Attestation(
            "DSSE envelope contains no signatures".to_owned(),
        ));
    }
    let pae = dsse_pae(payload_type, &payload_bytes);
    let mut last_err = "no matching signature in DSSE envelope".to_owned();
    for entry in sigs {
        let Some(s_obj) = entry.as_object() else {
            last_err = "DSSE signature entry must be an object".to_owned();
            continue;
        };
        let Some(keyid_str) = s_obj.get("keyid").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing keyid".to_owned();
            continue;
        };
        let key_id = match parse_key_id(keyid_str) {
            Ok(id) => id,
            Err(e) => {
                last_err = format!("DSSE signature keyid invalid: {e}");
                continue;
            }
        };
        let Some(alg_str) = s_obj.get("algorithm").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing algorithm".to_owned();
            continue;
        };
        let Some(alg) = SigAlgorithm::from_id(alg_str.as_bytes()) else {
            last_err = format!("unsupported DSSE signature algorithm '{alg_str}'");
            continue;
        };
        let Some(pk_hex) = s_obj.get("publicKey").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing publicKey".to_owned();
            continue;
        };
        let Ok(pk_bytes) = hex::decode(pk_hex) else {
            last_err = "DSSE signature publicKey is not valid hex".to_owned();
            continue;
        };
        let Ok(pk) = PublicKey::from_encoded(alg, &pk_bytes) else {
            last_err = "DSSE signature publicKey is invalid".to_owned();
            continue;
        };
        if pk.key_id() != key_id {
            last_err = "DSSE signature keyid does not match publicKey".to_owned();
            continue;
        }
        let pinned_ok = match oidc_key {
            Some(ok_id) => *ok_id == key_id && (pins.is_empty() || pins.contains(&key_id)),
            None => pins.contains(&key_id),
        };
        if !pinned_ok {
            last_err = format!(
                "DSSE signer key {} is not pinned",
                hex::encode(key_id.as_bytes())
            );
            continue;
        }
        let Some(sig_b64) = s_obj.get("sig").and_then(JsonValue::as_str) else {
            last_err = "DSSE signature missing sig".to_owned();
            continue;
        };
        let Ok(sig_bytes) = decode_standard_whitespace(sig_b64) else {
            last_err = "DSSE signature sig is not valid base64".to_owned();
            continue;
        };
        let sig = Signature::new(alg, sig_bytes);
        match verify_signature(&pk, &pae, &sig) {
            Ok(()) => return Ok((key_id, alg, payload_bytes)),
            Err(e) => {
                last_err = format!("DSSE cryptographic signature verification failed: {e}");
            }
        }
    }
    Err(ToolError::Attestation(last_err))
}

fn verify_statement_subject_with_precomputed(
    payload_bytes: &[u8],
    preparsed_statement: Option<JsonValue>,
    artifact_path: &Path,
    expected_predicate_type: Option<&str>,
    expected_name: Option<&str>,
    mut precomputed_sha384: Option<Result<String, ToolError>>,
    mut precomputed_sha512: Option<Result<String, ToolError>>,
) -> Result<(String, String, String), ToolError> {
    let stmt_val = match preparsed_statement {
        Some(val) => val,
        None => {
            let text = std::str::from_utf8(payload_bytes).map_err(|_| {
                ToolError::Attestation("DSSE payload is not valid UTF-8".to_owned())
            })?;
            parse_json(text).map_err(|e| {
                ToolError::Attestation(format!("invalid in-toto statement JSON: {e}"))
            })?
        }
    };
    let stmt_obj = stmt_val
        .as_object()
        .ok_or_else(|| ToolError::Attestation("in-toto statement must be an object".to_owned()))?;
    let stmt_type = stmt_obj
        .get("_type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::Attestation("in-toto statement missing _type".to_owned()))?;
    if stmt_type != INTOTO_STATEMENT_TYPE_V1 {
        return Err(ToolError::Attestation(format!(
            "unsupported in-toto statement _type '{stmt_type}'"
        )));
    }
    let predicate_type = stmt_obj
        .get("predicateType")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::Attestation("in-toto statement missing predicateType".to_owned())
        })?;
    if let Some(want_pt) = expected_predicate_type
        && predicate_type != want_pt
    {
        return Err(ToolError::Attestation(format!(
            "predicateType mismatch: expected '{want_pt}', got '{predicate_type}'"
        )));
    }
    let subjects = stmt_obj
        .get("subject")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ToolError::Attestation("in-toto statement missing subject array".to_owned())
        })?;
    if subjects.is_empty() {
        return Err(ToolError::Attestation(
            "in-toto statement has no subjects".to_owned(),
        ));
    }

    let mut sha384_hex: Option<String> = None;
    let mut sha512_hex: Option<String> = None;

    for subj in subjects {
        let Some(subj_obj) = subj.as_object() else {
            continue;
        };
        let subj_name = subj_obj
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if let Some(want_name) = expected_name
            && subj_name != want_name
        {
            continue;
        }
        let Some(digest_obj) = subj_obj.get("digest").and_then(JsonValue::as_object) else {
            continue;
        };
        if let Some(expected_hex) = digest_obj.get("sha384").and_then(JsonValue::as_str) {
            let actual = match &sha384_hex {
                Some(h) => h.clone(),
                None => {
                    let h = match precomputed_sha384.take() {
                        Some(res) => res?,
                        None => compute_artifact_digest_hex(artifact_path, HashAlgorithm::Sha384)?,
                    };
                    sha384_hex = Some(h.clone());
                    h
                }
            };
            if actual.eq_ignore_ascii_case(expected_hex) {
                return Ok((
                    predicate_type.to_owned(),
                    subj_name.to_owned(),
                    format!("sha384:{actual}"),
                ));
            }
        }
        if let Some(expected_hex) = digest_obj.get("sha512").and_then(JsonValue::as_str) {
            let actual = match &sha512_hex {
                Some(h) => h.clone(),
                None => {
                    let h = match precomputed_sha512.take() {
                        Some(res) => res?,
                        None => compute_artifact_digest_hex(artifact_path, HashAlgorithm::Sha512)?,
                    };
                    sha512_hex = Some(h.clone());
                    h
                }
            };
            if actual.eq_ignore_ascii_case(expected_hex) {
                return Ok((
                    predicate_type.to_owned(),
                    subj_name.to_owned(),
                    format!("sha512:{actual}"),
                ));
            }
        }
    }

    Err(ToolError::Attestation(format!(
        "subject digest mismatch: {} does not match any subject in the attestation",
        artifact_path.display()
    )))
}

type PrecomputedDigests = (
    Option<Result<String, ToolError>>,
    Option<Result<String, ToolError>>,
);

fn compute_hinted_digests(
    artifact_path: &Path,
    want_sha384: bool,
    want_sha512: bool,
) -> PrecomputedDigests {
    let sha384 =
        want_sha384.then(|| compute_artifact_digest_hex(artifact_path, HashAlgorithm::Sha384));
    let sha512 = if want_sha512 && !sha384.as_ref().is_some_and(Result::is_err) {
        Some(compute_artifact_digest_hex(
            artifact_path,
            HashAlgorithm::Sha512,
        ))
    } else {
        None
    };
    (sha384, sha512)
}

/// Core DSSE attestation verification logic with optional parallelism override
/// for deterministic serial vs parallel parity testing.
pub(super) fn verify_attestation_inner(
    args: &VerifyAttestationArgs,
    parallelism_override: Option<usize>,
) -> Result<VerifiedDsse, ToolError> {
    let oidc_mode =
        args.oidc_repo.is_some() || args.oidc_issuer.is_some() || args.oidc_subject.is_some();
    let mut pins = key_ids_from_args(&args.keys);
    for path in &args.key_files {
        for id in load_key_file_public(path)? {
            if !pins.contains(&id) {
                pins.push(id);
            }
        }
    }
    if pins.is_empty() && !oidc_mode {
        return Err(ToolError::Attestation(
            "verify-attestation requires --key, --key-file, or OIDC flags".to_owned(),
        ));
    }

    let expected_predicate_type = match &args.predicate_type {
        Some(raw) => Some(resolve_predicate_type(raw)?),
        None => None,
    };
    let tlog_key = args.tlog_key.map(key_id_from_arg);
    let tlog_root = super::proofs::parse_tlog_root(args.tlog_root.as_deref())?;

    let bundle = read_bundle_file(&args.bundle)?;
    let envelope = match &bundle.content {
        BundleContent::DsseEnvelope(env) => env,
        BundleContent::Signature(_) => {
            return Err(ToolError::Attestation(format!(
                "{} is an artifact signature bundle, not a DSSE attestation bundle (use `pqvcs-sign verify --bundle`)",
                args.bundle.display()
            )));
        }
    };

    let tsa_keys = load_trusted_tsa_keys(args.tsa_cert.as_deref())?;
    let prepared_oidc = if oidc_mode {
        let issuer = args
            .oidc_issuer
            .as_deref()
            .unwrap_or(DEFAULT_GITHUB_OIDC_ISSUER);
        let resolver = JwksResolver::new(
            issuer,
            args.oidc_jwks.as_deref(),
            args.offline,
            args.ca_bundle.as_deref(),
        )?;
        let input = if let Some(path) = &args.oidc_attestation {
            DsseOidcInput::ExternalText {
                path: path.as_path(),
                text: crate::oidc_jwks::read_bounded_utf8(path, "OIDC attestation")?,
            }
        } else {
            let value = bundle
                .verification_material
                .oidc_attestation
                .as_ref()
                .ok_or_else(|| {
                    ToolError::OidcVerification(format!(
                        "bundle {} contains no embedded OIDC attestation",
                        args.bundle.display()
                    ))
                })?;
            DsseOidcInput::Embedded(value)
        };
        Some(PreparedDsseOidc {
            resolver,
            issuer,
            input,
        })
    } else {
        None
    };

    let has_oidc = prepared_oidc.is_some();
    let has_embedded_rev = bundle.verification_material.revocation_manifest.is_some();
    let has_external_rev = args.revocation_file.is_some();
    let PredecodedStatement {
        payload_bytes: predecoded_payload,
        parsed_statement: preparsed_statement,
        want_sha384,
        want_sha512,
        hinted_stmt_hash_alg,
    } = predecode_and_hint_statement(envelope, args.name.as_deref());
    let predecoded_slice = predecoded_payload.as_deref();
    let can_precompute_tlog =
        predecoded_slice.is_some() && bundle.verification_material.tlog_proof.is_some();
    let can_precompute_ts =
        predecoded_slice.is_some() && bundle.verification_material.rfc3161_timestamp_b64.is_some();
    let has_concurrent_stages = has_oidc
        || has_embedded_rev
        || has_external_rev
        || want_sha384
        || want_sha512
        || can_precompute_tlog
        || can_precompute_ts;

    let can_overlap =
        has_concurrent_stages && parallelism_override.unwrap_or_else(available_parallelism) >= 2;

    let (oidc, key_id, alg, payload_bytes, pre_sha384, pre_sha512, pre_tlog, pre_ts) =
        if can_overlap {
            let pins_slice = pins.as_slice();
            let provisional_key_id = prepared_oidc
                .as_ref()
                .and_then(|_| provisional_dsse_signer_key_id(envelope, pins_slice));
            let (
                oidc_res,
                dsse_res,
                embedded_rev_res,
                external_rev_res,
                digest_res,
                pre_tlog,
                pre_ts,
            ) = std::thread::scope(|scope| {
                let dsse_handle = provisional_key_id.map(|pk_id| {
                    scope.spawn(move || {
                        verify_dsse_signature(envelope, pins_slice, Some(&pk_id), predecoded_slice)
                    })
                });
                let embedded_rev_handle = has_embedded_rev
                    .then(|| scope.spawn(|| verify_embedded_revocation(&bundle, args)));
                let external_rev_handle =
                    has_external_rev.then(|| scope.spawn(|| verify_external_revocation(args)));
                let digest_handle = (want_sha384 || want_sha512).then(|| {
                    scope.spawn(|| compute_hinted_digests(&args.file, want_sha384, want_sha512))
                });
                let tlog_handle = predecoded_slice
                    .filter(|_| can_precompute_tlog)
                    .map(|bytes| {
                        scope.spawn(|| {
                            (
                                hinted_stmt_hash_alg,
                                verify_dsse_tlog(
                                    &bundle,
                                    &args.bundle,
                                    bytes,
                                    hinted_stmt_hash_alg,
                                    tlog_key.as_ref(),
                                    tlog_root.as_deref(),
                                ),
                            )
                        })
                    });
                let ts_handle = predecoded_slice.filter(|_| can_precompute_ts).map(|bytes| {
                    scope.spawn(|| {
                        verify_bundle_rfc3161_timestamp(
                            &bundle,
                            &args.bundle,
                            bytes,
                            tsa_keys.as_deref(),
                            oidc_mode,
                        )
                    })
                });

                let (oidc_res, main_dsse_res) = match prepared_oidc {
                    Some(ref prepared) => (
                        Some(verify_dsse_oidc(prepared, args, tsa_keys.as_ref(), true)),
                        None,
                    ),
                    None => (
                        None,
                        Some(verify_dsse_signature(
                            envelope,
                            pins_slice,
                            None,
                            predecoded_slice,
                        )),
                    ),
                };
                let dsse_res = main_dsse_res.or_else(|| dsse_handle.map(join_or_resume));
                let embedded_rev_res = embedded_rev_handle.map_or(Ok(None), join_or_resume);
                let external_rev_res = external_rev_handle.map_or(Ok(None), join_or_resume);
                let digest_res = digest_handle.map_or((None, None), join_or_resume);
                let pre_tlog = tlog_handle.map(join_or_resume);
                let pre_ts = ts_handle.map(join_or_resume);
                (
                    oidc_res,
                    dsse_res,
                    embedded_rev_res,
                    external_rev_res,
                    digest_res,
                    pre_tlog,
                    pre_ts,
                )
            });

            let oidc = match oidc_res {
                Some(res) => Some(res?),
                None => None,
            };
            let (key_id, alg, payload_bytes) = match (&oidc, provisional_key_id, dsse_res) {
                (None, _, Some(res)) => res?,
                (Some(att), Some(pk_id), Some(res))
                    if att.key_id == pk_id && (pins.is_empty() || pins.contains(&pk_id)) =>
                {
                    res?
                }
                _ => verify_dsse_signature(
                    envelope,
                    &pins,
                    oidc.as_ref().map(|a| &a.key_id),
                    predecoded_slice,
                )?,
            };
            check_revocations(embedded_rev_res, external_rev_res, &key_id)?;
            (
                oidc,
                key_id,
                alg,
                payload_bytes,
                digest_res.0,
                digest_res.1,
                pre_tlog,
                pre_ts,
            )
        } else {
            let oidc = match prepared_oidc {
                Some(ref prepared) => {
                    Some(verify_dsse_oidc(prepared, args, tsa_keys.as_ref(), false)?)
                }
                None => None,
            };
            let (key_id, alg, payload_bytes) = verify_dsse_signature(
                envelope,
                &pins,
                oidc.as_ref().map(|a| &a.key_id),
                predecoded_slice,
            )?;
            check_revocations(
                verify_embedded_revocation(&bundle, args),
                verify_external_revocation(args),
                &key_id,
            )?;
            (oidc, key_id, alg, payload_bytes, None, None, None, None)
        };

    let (predicate_type, subject_name, matched_digest) = verify_statement_subject_with_precomputed(
        &payload_bytes,
        preparsed_statement,
        &args.file,
        expected_predicate_type.as_deref(),
        args.name.as_deref(),
        pre_sha384,
        pre_sha512,
    )?;
    verify_dsse_embedded_proofs(
        &bundle,
        &args.bundle,
        &payload_bytes,
        &matched_digest,
        tlog_key.as_ref(),
        tlog_root.as_deref(),
        tsa_keys.as_deref(),
        oidc.as_ref(),
        pre_tlog,
        pre_ts,
    )?;

    Ok(VerifiedDsse {
        key_id,
        alg,
        predicate_type,
        subject_name,
        matched_digest,
        oidc,
    })
}

/// Verifies a DSSE attestation with an explicit parallelism override for testing.
#[cfg(test)]
pub(super) fn verify_attestation_with_parallelism(
    args: &VerifyAttestationArgs,
    parallelism: usize,
) -> Result<VerifiedDsse, ToolError> {
    verify_attestation_inner(args, Some(parallelism))
}

/// `pqvcs-sign verify-attestation`: verifies a DSSE / in-toto `.pqbundle`
/// against a target artifact file.
pub fn verify_attestation_with_mode(
    args: &VerifyAttestationArgs,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let verified = verify_attestation_inner(args, None)?;

    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            let mut out = BatchOut::default();
            out.line(format_args!(
                "{} {}",
                style.ok("verified attestation"),
                args.file.display()
            ));
            out.line(format_args!(
                "  {}    {}",
                style.label("digest"),
                verified.matched_digest
            ));
            out.line(format_args!(
                "  {}   {}",
                style.label("subject"),
                escape(verified.subject_name.as_bytes())
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("predicate"),
                escape(verified.predicate_type.as_bytes())
            ));
            out.line(format_args!(
                "  {}       {}",
                style.label("key"),
                style.key_id(&hex::encode(verified.key_id.as_bytes()))
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("algorithm"),
                escape(verified.alg.id())
            ));
            if let Some(ref att) = verified.oidc {
                out.line(format_args!(
                    "  {}      issuer={}",
                    style.label("oidc"),
                    escape(att.issuer.as_bytes())
                ));
                if let Some(ref repo) = att.repository {
                    out.line(format_args!(
                        "  {} {}",
                        style.label("oidc_repo"),
                        escape(repo.as_bytes())
                    ));
                }
            }
            out.finish()
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let file_str = args.file.display().to_string();
            let bundle_str = args.bundle.display().to_string();
            let key_id_hex = hex::encode(verified.key_id.as_bytes());
            let alg_str = escape(verified.alg.id());
            json::write_success_stream("verify-attestation", |w| {
                w.object(|obj| {
                    obj.field_bool("verified", true);
                    obj.field_str("file", &file_str);
                    obj.field_str("bundle", &bundle_str);
                    obj.field_str("digest", &verified.matched_digest);
                    obj.field_str("subject", &escape(verified.subject_name.as_bytes()));
                    obj.field_str(
                        "predicate_type",
                        &escape(verified.predicate_type.as_bytes()),
                    );
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("algorithm", &alg_str);
                    if let Some(ref att) = verified.oidc {
                        obj.field_object("oidc", |o| {
                            o.field_str("issuer", &att.issuer);
                            o.field_opt_str("repository", att.repository.as_deref());
                            o.field_opt_str("subject", att.subject.as_deref());
                        });
                    }
                });
            })
        }
    }
}
