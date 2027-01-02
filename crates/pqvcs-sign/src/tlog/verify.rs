//! Offline Merkle inclusion proof and signed checkpoint verification for
//! transparency log proofs (`ordinality.tlog-proof.v1` and
//! `ordinality.rekor-proof.v1`), supporting both parsed [`JsonValue`] trees
//! and UTF-8 JSON text.

use std::path::Path;

use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::crypto::{verify_signature, KeyId, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::merkle::{leaf_hash, verify_inclusion};

use crate::error::ToolError;
use crate::json::{parse_json, JsonValue};
use crate::verify::{parse_key_id, BatchVerifyCache, CheckpointCacheKey};

use super::{
    read_tlog_proof_file, tlog_checkpoint_payload, tlog_leaf_payload, validate_tlog_trust_anchors,
    TlogTrustMode, VerifiedTlogProof, TLOG_PROOF_SCHEMA,
};

/// Reads and verifies a transparency log proof file offline against `sig_bytes`
/// and at least one pinned trust anchor (`pinned_log_key` or `pinned_root_hex`).
pub(crate) fn verify_tlog_proof_file(
    path: &Path,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root = validate_tlog_trust_anchors(
        pinned_log_key,
        pinned_root_hex,
        TlogTrustMode::RequirePinnedAnchor,
    )?;
    let text = read_tlog_proof_file(path)?;
    verify_tlog_proof_json(&text, sig_bytes, pinned_log_key, pinned_root)
}

/// Reads and verifies a transparency log proof file offline using pre-decoded
/// statement payload bytes, `statement_id`, and a batch-scoped checkpoint cache.
pub(crate) fn verify_tlog_proof_file_cached(
    path: &Path,
    sig_bytes: &[u8],
    statement_bytes: &[u8],
    statement_id: &ObjectId,
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    cache: &BatchVerifyCache,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root = validate_tlog_trust_anchors(
        pinned_log_key,
        pinned_root_hex,
        TlogTrustMode::RequirePinnedAnchor,
    )?;
    let text = read_tlog_proof_file(path)?;
    let _ = sig_bytes;
    verify_tlog_proof_json_inner(
        &text,
        statement_bytes,
        statement_id,
        pinned_log_key,
        pinned_root,
        TlogTrustMode::RequirePinnedAnchor,
        Some(cache),
    )
}

/// Verifies a `ordinality.tlog-proof.v1` JSON document offline against `sig_bytes`.
///
/// Requires at least one pinned trust anchor (`pinned_log_key` or non-empty
/// `pinned_root_hex`).
pub(crate) fn verify_tlog_proof_json(
    text: &str,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<VerifiedTlogProof, ToolError> {
    verify_tlog_proof_json_with_mode(
        text,
        sig_bytes,
        pinned_log_key,
        pinned_root_hex,
        TlogTrustMode::RequirePinnedAnchor,
    )
}

/// Verifies a pre-parsed `ordinality.tlog-proof.v1` or `ordinality.rekor-proof.v1`
/// [`JsonValue`] offline against `sig_bytes` with at least one pinned trust anchor.
pub(crate) fn verify_tlog_proof_value(
    root: &JsonValue,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<VerifiedTlogProof, ToolError> {
    verify_tlog_proof_value_with_mode(
        root,
        sig_bytes,
        pinned_log_key,
        pinned_root_hex,
        TlogTrustMode::RequirePinnedAnchor,
    )
}

/// Verifies a pre-parsed `ordinality.tlog-proof.v1` or `ordinality.rekor-proof.v1`
/// [`JsonValue`] embedded in a `.pqbundle` for cryptographic self-consistency
/// when the caller did not pin `--tlog-key` or `--tlog-root`.
pub(crate) fn verify_tlog_proof_value_unpinned(
    root: &JsonValue,
    sig_bytes: &[u8],
) -> Result<VerifiedTlogProof, ToolError> {
    verify_tlog_proof_value_with_mode(
        root,
        sig_bytes,
        None,
        None,
        TlogTrustMode::AllowUnpinnedOnlineSubmission,
    )
}

/// Verifies a pre-parsed `ordinality.tlog-proof.v1` or `ordinality.rekor-proof.v1`
/// [`JsonValue`] offline over raw statement bytes without decoding a `.pqsig` envelope.
pub(crate) fn verify_tlog_proof_value_for_statement(
    root: &JsonValue,
    statement_bytes: &[u8],
    statement_id: &ObjectId,
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<VerifiedTlogProof, ToolError> {
    let mode = if pinned_log_key.is_some() || pinned_root_hex.is_some() {
        TlogTrustMode::RequirePinnedAnchor
    } else {
        TlogTrustMode::AllowUnpinnedOnlineSubmission
    };
    verify_tlog_proof_value_inner(
        root,
        statement_bytes,
        statement_id,
        pinned_log_key,
        pinned_root_hex,
        mode,
        None,
    )
}

fn check_pinned_log_key(
    pinned_log_key: Option<&KeyId>,
    log_key_id: &KeyId,
) -> Result<(), ToolError> {
    if let Some(want_key) = pinned_log_key
        && *want_key != *log_key_id
    {
        return Err(ToolError::TlogVerification(format!(
            "checkpoint log_key_id {} does not match pinned --tlog-key {}",
            hex::encode(log_key_id.as_bytes()),
            hex::encode(want_key.as_bytes())
        )));
    }
    Ok(())
}

fn check_pinned_root(pinned_root_hex: Option<&str>, root_hash_hex: &str) -> Result<(), ToolError> {
    if let Some(want_root) = pinned_root_hex
        && !root_hash_hex.eq_ignore_ascii_case(want_root.trim())
    {
        return Err(ToolError::TlogVerification(
            "checkpoint root_hash does not match pinned --tlog-root".to_owned(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_checkpoint_uncached(
    origin: &str,
    tree_size: u64,
    hash_alg: HashAlgorithm,
    root_hash: &[u8],
    root_hash_hex: &str,
    checkpoint_time_ms: u64,
    log_key_id: &KeyId,
    log_alg: SigAlgorithm,
    log_pk_bytes: &[u8],
    cp_sig_bytes: Vec<u8>,
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
) -> Result<(), ToolError> {
    let log_pk = PublicKey::from_encoded(log_alg, log_pk_bytes)
        .map_err(|_| ToolError::TlogVerification("invalid checkpoint log_public_key".to_owned()))?;
    if log_pk.key_id() != *log_key_id {
        return Err(ToolError::TlogVerification(
            "checkpoint log_key_id does not match log_public_key".to_owned(),
        ));
    }
    check_pinned_log_key(pinned_log_key, log_key_id)?;
    check_pinned_root(pinned_root_hex, root_hash_hex)?;

    let cp_payload =
        tlog_checkpoint_payload(origin, tree_size, hash_alg, root_hash, checkpoint_time_ms);
    let cp_sig = Signature::new(log_alg, cp_sig_bytes);
    verify_signature(&log_pk, &cp_payload, &cp_sig).map_err(|e| {
        ToolError::TlogVerification(format!("checkpoint signature verification failed: {e}"))
    })
}

fn verify_tlog_proof_json_with_mode(
    text: &str,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    mode: TlogTrustMode,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root_hex = validate_tlog_trust_anchors(pinned_log_key, pinned_root_hex, mode)?;
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    verify_tlog_proof_json_inner(
        text,
        &sig_file.signed.payload,
        &statement_id,
        pinned_log_key,
        pinned_root_hex,
        mode,
        None,
    )
}

fn verify_tlog_proof_value_with_mode(
    root: &JsonValue,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    mode: TlogTrustMode,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root_hex = validate_tlog_trust_anchors(pinned_log_key, pinned_root_hex, mode)?;
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    verify_tlog_proof_value_inner(
        root,
        &sig_file.signed.payload,
        &statement_id,
        pinned_log_key,
        pinned_root_hex,
        mode,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_tlog_proof_json_inner(
    text: &str,
    statement_bytes: &[u8],
    statement_id: &ObjectId,
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    mode: TlogTrustMode,
    cache: Option<&BatchVerifyCache>,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root_hex = validate_tlog_trust_anchors(pinned_log_key, pinned_root_hex, mode)?;
    let root = parse_json(text).map_err(|e| {
        ToolError::TlogVerification(format!("invalid transparency log proof JSON: {e}"))
    })?;
    verify_tlog_proof_value_inner(
        &root,
        statement_bytes,
        statement_id,
        pinned_log_key,
        pinned_root_hex,
        mode,
        cache,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_tlog_proof_value_inner(
    root: &JsonValue,
    statement_bytes: &[u8],
    statement_id: &ObjectId,
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    mode: TlogTrustMode,
    cache: Option<&BatchVerifyCache>,
) -> Result<VerifiedTlogProof, ToolError> {
    let pinned_root_hex = validate_tlog_trust_anchors(pinned_log_key, pinned_root_hex, mode)?;

    let obj = root.as_object().ok_or_else(|| {
        ToolError::TlogVerification("transparency log proof root must be a JSON object".to_owned())
    })?;
    let schema = obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing schema".to_owned())
        })?;
    if schema == crate::rekor::REKOR_PROOF_SCHEMA {
        return crate::rekor::verify_rekor_proof_parsed(
            root,
            statement_bytes,
            statement_id,
            pinned_log_key,
            pinned_root_hex,
            mode == TlogTrustMode::RequirePinnedAnchor,
            cache,
        );
    }
    if schema != TLOG_PROOF_SCHEMA {
        return Err(ToolError::TlogVerification(format!(
            "unsupported transparency log proof schema '{schema}'"
        )));
    }

    let proof_stmt_id = obj
        .get("statement_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing statement_id".to_owned())
        })?;
    if proof_stmt_id != statement_id.to_string() {
        return Err(ToolError::TlogVerification(
            "transparency log proof statement_id does not match .pqsig statement".to_owned(),
        ));
    }

    let log_index = obj
        .get("log_index")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing log_index".to_owned())
        })?;
    let integrated_time_ms = obj
        .get("integrated_time_ms")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification(
                "transparency log proof missing integrated_time_ms".to_owned(),
            )
        })?;

    let hashes_arr = obj
        .get("inclusion_proof")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing inclusion_proof".to_owned())
        })?;
    let mut proof_hashes = Vec::with_capacity(hashes_arr.len());
    for item in hashes_arr {
        let h_hex = item.as_str().ok_or_else(|| {
            ToolError::TlogVerification("inclusion_proof entries must be hex strings".to_owned())
        })?;
        let h_bytes = hex::decode(h_hex).map_err(|_| {
            ToolError::TlogVerification("invalid hex in inclusion_proof".to_owned())
        })?;
        proof_hashes.push(h_bytes);
    }

    let cp = obj
        .get("checkpoint")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            ToolError::TlogVerification("transparency log proof missing checkpoint".to_owned())
        })?;
    let origin = cp
        .get("origin")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing origin".to_owned()))?
        .to_owned();
    let tree_size = cp
        .get("tree_size")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing tree_size".to_owned()))?;
    let hash_alg_str = cp
        .get("hash_algorithm")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing hash_algorithm".to_owned())
        })?;
    let hash_alg = HashAlgorithm::from_name(hash_alg_str.as_bytes()).ok_or_else(|| {
        ToolError::TlogVerification(format!(
            "unsupported checkpoint hash_algorithm '{hash_alg_str}'"
        ))
    })?;
    let root_hash_hex = cp
        .get("root_hash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing root_hash".to_owned()))?
        .to_ascii_lowercase();
    let root_hash = hex::decode(&root_hash_hex).map_err(|_| {
        ToolError::TlogVerification("invalid hex in checkpoint root_hash".to_owned())
    })?;
    let checkpoint_time_ms = cp
        .get("checkpoint_time_ms")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing checkpoint_time_ms".to_owned())
        })?;
    let log_key_id_str = cp
        .get("log_key_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("checkpoint missing log_key_id".to_owned()))?;
    let log_key_id = parse_key_id(log_key_id_str).map_err(ToolError::TlogVerification)?;
    let log_alg_str = cp
        .get("log_algorithm")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing log_algorithm".to_owned())
        })?;
    let log_alg = SigAlgorithm::from_id(log_alg_str.as_bytes()).ok_or_else(|| {
        ToolError::TlogVerification(format!(
            "unsupported checkpoint log_algorithm '{log_alg_str}'"
        ))
    })?;
    let log_pk_hex = cp
        .get("log_public_key")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("checkpoint missing log_public_key".to_owned())
        })?;
    let log_pk_bytes = hex::decode(log_pk_hex).map_err(|_| {
        ToolError::TlogVerification("invalid hex in checkpoint log_public_key".to_owned())
    })?;
    let cached_cp_sig = cache.and_then(|_| {
        cp.get("checkpoint_signature")
            .and_then(JsonValue::as_str)
            .and_then(|s| hex::decode(s).ok())
    });
    if let (Some(cache), Some(cp_sig_bytes)) = (cache, cached_cp_sig) {
        let key = CheckpointCacheKey::compute(
            &origin,
            tree_size,
            hash_alg,
            &root_hash,
            checkpoint_time_ms,
            &log_key_id,
            log_alg,
            &log_pk_bytes,
            &cp_sig_bytes,
        );
        if cache.contains_checkpoint(&key) {
            check_pinned_log_key(pinned_log_key, &log_key_id)?;
            check_pinned_root(pinned_root_hex, &root_hash_hex)?;
        } else {
            cache.get_or_verify_checkpoint(key, || {
                verify_checkpoint_uncached(
                    &origin,
                    tree_size,
                    hash_alg,
                    &root_hash,
                    &root_hash_hex,
                    checkpoint_time_ms,
                    &log_key_id,
                    log_alg,
                    &log_pk_bytes,
                    cp_sig_bytes,
                    pinned_log_key,
                    pinned_root_hex,
                )
            })?;
            check_pinned_log_key(pinned_log_key, &log_key_id)?;
            check_pinned_root(pinned_root_hex, &root_hash_hex)?;
        }
    } else {
        let log_pk = PublicKey::from_encoded(log_alg, &log_pk_bytes).map_err(|_| {
            ToolError::TlogVerification("invalid checkpoint log_public_key".to_owned())
        })?;
        if log_pk.key_id() != log_key_id {
            return Err(ToolError::TlogVerification(
                "checkpoint log_key_id does not match log_public_key".to_owned(),
            ));
        }
        check_pinned_log_key(pinned_log_key, &log_key_id)?;
        check_pinned_root(pinned_root_hex, &root_hash_hex)?;
        let cp_sig_hex = cp
            .get("checkpoint_signature")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                ToolError::TlogVerification("checkpoint missing checkpoint_signature".to_owned())
            })?;
        let cp_sig_bytes = hex::decode(cp_sig_hex).map_err(|_| {
            ToolError::TlogVerification("invalid hex in checkpoint_signature".to_owned())
        })?;

        // Verify checkpoint signature.
        let cp_payload =
            tlog_checkpoint_payload(&origin, tree_size, hash_alg, &root_hash, checkpoint_time_ms);
        let cp_sig = Signature::new(log_alg, cp_sig_bytes);
        verify_signature(&log_pk, &cp_payload, &cp_sig).map_err(|e| {
            ToolError::TlogVerification(format!("checkpoint signature verification failed: {e}"))
        })?;
    }

    // Verify RFC 9162 Merkle inclusion proof over canonical statement + integrated_time_ms.
    let leaf = tlog_leaf_payload(statement_bytes, integrated_time_ms);
    let lh = leaf_hash(hash_alg, &leaf);
    verify_inclusion(
        hash_alg,
        &lh,
        log_index,
        tree_size,
        &proof_hashes,
        &root_hash,
    )
    .map_err(|e| {
        ToolError::TlogVerification(format!("Merkle inclusion proof verification failed: {e}"))
    })?;

    Ok(VerifiedTlogProof {
        origin,
        log_index,
        tree_size,
        integrated_time_ms,
        checkpoint_time_ms,
        root_hash_hex,
        log_key_id,
    })
}
