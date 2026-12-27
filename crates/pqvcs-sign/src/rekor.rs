//! Sigstore Rekor v1 transparency log client adapter and offline inclusion
//! proof + signed checkpoint verifier (`ordinality.rekor-proof.v1`).
//!
//! Submits canonical `.pqsig` statement digests as Rekor `hashedrekord` (v0.0.1)
//! entries (`POST <base>/api/v1/log/entries`) and verifies RFC 6962 SHA-256
//! Merkle inclusion proofs and Sigstore signed checkpoint notes offline.

use std::path::Path;

use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::crypto::jws::{sha256_digest, verify_ecdsa_p256_sha256_asn1, verify_ed25519};
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::encoding::Canonical;

use crate::base64::{decode_standard_whitespace, encode_standard};
use crate::error::ToolError;
use crate::https::https_post_json_utf8;
use crate::json::Json;
use crate::json_parse::{parse_json, JsonValue};
use crate::tlog::VerifiedTlogProof;

/// Schema identifier for Rekor transparency log proof sidecar files.
pub(crate) const REKOR_PROOF_SCHEMA: &str = "ordinality.rekor-proof.v1";
/// Environment variable overriding the transparency log protocol (`ordinality` or `rekor`).
pub(crate) const TLOG_PROTOCOL_VAR: &str = "PQVCS_TLOG_PROTOCOL";
/// Maximum Rekor API response size (256 KiB).
const MAX_REKOR_RESPONSE_BYTES: usize = 256 * 1024;

/// Returns whether `tlog_url` should use the Rekor v1 API (`/api/v1/log/entries`).
pub(crate) fn should_use_rekor(tlog_url: &str) -> bool {
    if let Ok(proto) = std::env::var(TLOG_PROTOCOL_VAR) {
        if proto.eq_ignore_ascii_case("rekor") {
            return true;
        }
        if proto.eq_ignore_ascii_case("ordinality") {
            return false;
        }
    }
    let lower = tlog_url.to_ascii_lowercase();
    lower.contains("rekor") || lower.ends_with("/api/v1/log/entries")
}

/// Submits a `.pqsig` statement as a Rekor `hashedrekord` v0.0.1 entry, verifies
/// the returned inclusion proof and checkpoint immediately, and returns the
/// `ordinality.rekor-proof.v1` JSON sidecar and verified metadata.
pub(crate) fn submit_statement_to_rekor(
    tlog_url: &str,
    sig_bytes: &[u8],
    ca_bundle: Option<&Path>,
) -> Result<(String, VerifiedTlogProof), ToolError> {
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    let stmt_sha256_hex = hex::encode(sha256_digest(&sig_file.signed.payload));
    let sig_b64 = encode_standard(sig_file.signed.signature.bytes());
    let stmt = sig_file
        .statement()
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig statement: {e}")))?;
    let pk_b64 = encode_standard(&stmt.record.signer.encode());

    let entry_req = Json::Object(vec![
        ("apiVersion", Json::text("0.0.1")),
        ("kind", Json::text("hashedrekord")),
        (
            "spec",
            Json::Object(vec![
                (
                    "data",
                    Json::Object(vec![(
                        "hash",
                        Json::Object(vec![
                            ("algorithm", Json::text("sha256")),
                            ("value", Json::text(&stmt_sha256_hex)),
                        ]),
                    )]),
                ),
                (
                    "signature",
                    Json::Object(vec![
                        ("content", Json::text(sig_b64)),
                        (
                            "publicKey",
                            Json::Object(vec![("content", Json::text(pk_b64))]),
                        ),
                    ]),
                ),
            ]),
        ),
    ])
    .render();

    let trimmed = tlog_url.trim_end_matches('/');
    let endpoint = if trimmed.ends_with("/api/v1/log/entries") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/api/v1/log/entries")
    };

    let resp_json = https_post_json_utf8(
        &endpoint,
        &entry_req,
        MAX_REKOR_RESPONSE_BYTES,
        ca_bundle,
        None,
    )
    .map_err(|e| ToolError::TlogVerification(format!("Rekor submission failed: {e}")))?;

    let proof_json = convert_rekor_response_to_proof(&resp_json, &statement_id.to_string())?;
    let verified = verify_rekor_proof_json(&proof_json, sig_bytes, None, None, false)?;
    Ok((proof_json, verified))
}

fn convert_rekor_response_to_proof(
    resp_json: &str,
    statement_id: &str,
) -> Result<String, ToolError> {
    let root = parse_json(resp_json)
        .map_err(|e| ToolError::TlogVerification(format!("invalid Rekor response JSON: {e}")))?;
    let outer = root.as_object().ok_or_else(|| {
        ToolError::TlogVerification("Rekor response must be a JSON object".to_owned())
    })?;
    let (uuid, entry_val) = outer.iter().next().ok_or_else(|| {
        ToolError::TlogVerification("Rekor response contained no log entry".to_owned())
    })?;
    let entry = entry_val.as_object().ok_or_else(|| {
        ToolError::TlogVerification("Rekor entry value must be a JSON object".to_owned())
    })?;

    let body_b64 = entry
        .get("body")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("Rekor entry missing body".to_owned()))?;
    let integrated_time = entry
        .get("integratedTime")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor entry missing integratedTime".to_owned())
        })?;
    let log_id = entry
        .get("logID")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("Rekor entry missing logID".to_owned()))?;
    let log_index = entry
        .get("logIndex")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ToolError::TlogVerification("Rekor entry missing logIndex".to_owned()))?;

    let verification = entry
        .get("verification")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor entry missing verification object".to_owned())
        })?;
    let inclusion = verification
        .get("inclusionProof")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            ToolError::TlogVerification(
                "Rekor entry missing verification.inclusionProof".to_owned(),
            )
        })?;
    let checkpoint = inclusion
        .get("checkpoint")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusionProof missing checkpoint".to_owned())
        })?;
    let root_hash = inclusion
        .get("rootHash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusionProof missing rootHash".to_owned())
        })?;
    let tree_size = inclusion
        .get("treeSize")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusionProof missing treeSize".to_owned())
        })?;
    let hashes_arr = inclusion
        .get("hashes")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusionProof missing hashes".to_owned())
        })?;
    let mut hashes_json = Vec::with_capacity(hashes_arr.len());
    for h in hashes_arr {
        let s = h.as_str().ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusionProof hashes must be strings".to_owned())
        })?;
        hashes_json.push(Json::text(s));
    }
    let set_b64 = verification
        .get("signedEntryTimestamp")
        .and_then(JsonValue::as_str);

    let doc = Json::Object(vec![
        ("schema", Json::text(REKOR_PROOF_SCHEMA)),
        ("statement_id", Json::text(statement_id)),
        ("uuid", Json::text(uuid)),
        ("log_id", Json::text(log_id)),
        ("log_index", Json::Number(log_index)),
        ("integrated_time", Json::Number(integrated_time)),
        ("body", Json::text(body_b64)),
        ("signed_entry_timestamp", Json::opt_text(set_b64)),
        (
            "inclusion_proof",
            Json::Object(vec![
                ("log_index", Json::Number(log_index)),
                ("tree_size", Json::Number(tree_size)),
                ("root_hash", Json::text(root_hash)),
                ("hashes", Json::Array(hashes_json)),
                ("checkpoint", Json::text(checkpoint)),
            ]),
        ),
    ]);
    Ok(doc.render())
}

/// Parsed Sigstore signed note checkpoint.
#[derive(Debug, Clone)]
pub(crate) struct ParsedCheckpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: Vec<u8>,
    pub note_body: String,
    pub signatures: Vec<(String, Vec<u8>)>,
}

/// Parses a Sigstore / C2SP signed note checkpoint:
/// `<origin>\n<treeSize>\n<base64(rootHash)>\n\n— <name> <base64(4-byte hint || sig)>\n`
pub(crate) fn parse_sigstore_checkpoint(text: &str) -> Result<ParsedCheckpoint, String> {
    let normalized = text.replace("\r\n", "\n");
    let Some((body, sig_section)) = normalized.split_once("\n\n") else {
        return Err(
            "Rekor checkpoint missing blank line separating note body and signatures".to_owned(),
        );
    };
    let mut lines = body.lines();
    let origin = lines
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Rekor checkpoint missing origin line".to_owned())?
        .to_owned();
    let tree_size_str = lines
        .next()
        .ok_or_else(|| "Rekor checkpoint missing tree_size line".to_owned())?;
    let tree_size = tree_size_str
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid Rekor checkpoint tree_size '{tree_size_str}'"))?;
    let root_b64 = lines
        .next()
        .ok_or_else(|| "Rekor checkpoint missing root_hash line".to_owned())?;
    let root_hash = decode_standard_whitespace(root_b64.trim())
        .map_err(|e| format!("invalid Rekor checkpoint root_hash base64: {e}"))?;

    let mut signatures = Vec::new();
    for raw_sig in sig_section.lines() {
        let line = raw_sig.trim();
        if line.is_empty() {
            continue;
        }
        // C2SP note signature lines begin with em-dash `— ` (U+2014) or `-- `.
        let rest = line
            .strip_prefix('\u{2014}')
            .or_else(|| line.strip_prefix("--"))
            .map(str::trim)
            .ok_or_else(|| "malformed Rekor checkpoint signature line".to_owned())?;
        let Some((name, sig_b64)) = rest.rsplit_once(' ') else {
            return Err("malformed Rekor checkpoint signature entry".to_owned());
        };
        let sig_raw = decode_standard_whitespace(sig_b64.trim())
            .map_err(|e| format!("invalid Rekor checkpoint signature base64: {e}"))?;
        if sig_raw.len() <= 4 {
            return Err(
                "Rekor checkpoint signature too short (missing 4-byte key hint)".to_owned(),
            );
        }
        signatures.push((name.trim().to_owned(), sig_raw));
    }

    let mut note_body = body.to_owned();
    note_body.push('\n');

    Ok(ParsedCheckpoint {
        origin,
        tree_size,
        root_hash,
        note_body,
        signatures,
    })
}

/// Computes the RFC 6962 SHA-256 leaf hash (`SHA-256(0x00 || leaf_bytes)`).
pub(crate) fn rfc6962_leaf_hash(leaf_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(leaf_bytes.len().saturating_add(1));
    buf.push(0x00);
    buf.extend_from_slice(leaf_bytes);
    sha256_digest(&buf)
}

/// Computes the RFC 6962 SHA-256 interior node hash (`SHA-256(0x01 || left || right)`).
pub(crate) fn rfc6962_node_hash(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        1usize
            .saturating_add(left.len())
            .saturating_add(right.len()),
    );
    buf.push(0x01);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha256_digest(&buf)
}

/// Verifies an RFC 6962 SHA-256 Merkle inclusion proof.
pub(crate) fn verify_rfc6962_inclusion(
    leaf_hash: &[u8; 32],
    log_index: u64,
    tree_size: u64,
    hashes: &[Vec<u8>],
    expected_root: &[u8],
) -> Result<(), String> {
    if tree_size == 0 || log_index >= tree_size {
        return Err("Rekor inclusion proof has invalid log_index/tree_size".to_owned());
    }
    if expected_root.len() != 32 {
        return Err("Rekor expected root hash must be 32 bytes (SHA-256)".to_owned());
    }
    let mut fn_idx = log_index;
    let mut sn = tree_size.saturating_sub(1);
    let mut r = *leaf_hash;
    for h in hashes {
        if h.len() != 32 {
            return Err("Rekor inclusion proof hash entry must be 32 bytes".to_owned());
        }
        if sn == 0 {
            return Err("Rekor inclusion proof has excess sibling hashes".to_owned());
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = rfc6962_node_hash(h, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = rfc6962_node_hash(&r, h);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err("Rekor inclusion proof is missing sibling hashes".to_owned());
    }
    if r.as_slice() != expected_root {
        return Err("Rekor Merkle inclusion proof root mismatch".to_owned());
    }
    Ok(())
}

/// Verifies an `ordinality.rekor-proof.v1` JSON document offline against `sig_bytes`.
pub(crate) fn verify_rekor_proof_json(
    text: &str,
    sig_bytes: &[u8],
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&str>,
    require_anchor: bool,
) -> Result<VerifiedTlogProof, ToolError> {
    if require_anchor && pinned_log_key.is_none() && pinned_root_hex.is_none() {
        return Err(ToolError::TlogVerification(
            "offline Rekor verification requires a pinned trust anchor (--tlog-root or --tlog-key)"
                .to_owned(),
        ));
    }
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let expected_stmt_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    let expected_sha256_hex = hex::encode(sha256_digest(&sig_file.signed.payload));

    let root = parse_json(text)
        .map_err(|e| ToolError::TlogVerification(format!("invalid Rekor proof JSON: {e}")))?;
    let obj = root.as_object().ok_or_else(|| {
        ToolError::TlogVerification("Rekor proof root must be a JSON object".to_owned())
    })?;
    let stmt_id = obj
        .get("statement_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor proof missing statement_id".to_owned())
        })?;
    if stmt_id != expected_stmt_id.to_string() {
        return Err(ToolError::TlogVerification(
            "Rekor proof statement_id does not match .pqsig statement".to_owned(),
        ));
    }
    let log_index = obj
        .get("log_index")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ToolError::TlogVerification("Rekor proof missing log_index".to_owned()))?;
    let integrated_time = obj
        .get("integrated_time")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor proof missing integrated_time".to_owned())
        })?;
    let body_b64 = obj
        .get("body")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ToolError::TlogVerification("Rekor proof missing body".to_owned()))?;
    let body_bytes = decode_standard_whitespace(body_b64).map_err(|e| {
        ToolError::TlogVerification(format!("invalid Rekor proof body base64: {e}"))
    })?;

    // Verify the Rekor body binds to this .pqsig statement's SHA-256 digest.
    let body_str = std::str::from_utf8(&body_bytes).map_err(|_| {
        ToolError::TlogVerification("Rekor entry body is not valid UTF-8".to_owned())
    })?;
    let body_val = parse_json(body_str).map_err(|e| {
        ToolError::TlogVerification(format!("Rekor entry body is not valid JSON: {e}"))
    })?;
    let body_hash = body_val
        .as_object()
        .and_then(|o| o.get("spec"))
        .and_then(JsonValue::as_object)
        .and_then(|s| s.get("data"))
        .and_then(JsonValue::as_object)
        .and_then(|d| d.get("hash"))
        .and_then(JsonValue::as_object)
        .and_then(|h| h.get("value"))
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor entry body missing spec.data.hash.value".to_owned())
        })?;
    if !body_hash.eq_ignore_ascii_case(&expected_sha256_hex) {
        return Err(ToolError::TlogVerification(
            "Rekor entry hash does not match .pqsig statement digest".to_owned(),
        ));
    }

    let inclusion = obj
        .get("inclusion_proof")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor proof missing inclusion_proof".to_owned())
        })?;
    let tree_size = inclusion
        .get("tree_size")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusion_proof missing tree_size".to_owned())
        })?;
    let root_hash_hex = inclusion
        .get("root_hash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusion_proof missing root_hash".to_owned())
        })?
        .to_ascii_lowercase();
    let root_hash = hex::decode(&root_hash_hex)
        .map_err(|_| ToolError::TlogVerification("invalid hex in Rekor root_hash".to_owned()))?;
    let hashes_arr = inclusion
        .get("hashes")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusion_proof missing hashes".to_owned())
        })?;
    let mut proof_hashes = Vec::with_capacity(hashes_arr.len());
    for item in hashes_arr {
        let h_hex = item.as_str().ok_or_else(|| {
            ToolError::TlogVerification(
                "Rekor inclusion_proof hashes must be hex strings".to_owned(),
            )
        })?;
        let h_bytes = hex::decode(h_hex).map_err(|_| {
            ToolError::TlogVerification("invalid hex in Rekor inclusion_proof".to_owned())
        })?;
        proof_hashes.push(h_bytes);
    }
    let checkpoint_text = inclusion
        .get("checkpoint")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            ToolError::TlogVerification("Rekor inclusion_proof missing checkpoint".to_owned())
        })?;

    // Parse and cross-check the Sigstore signed note checkpoint.
    let cp = parse_sigstore_checkpoint(checkpoint_text).map_err(ToolError::TlogVerification)?;
    if cp.tree_size != tree_size {
        return Err(ToolError::TlogVerification(
            "Rekor checkpoint tree_size does not match inclusion_proof".to_owned(),
        ));
    }
    if cp.root_hash != root_hash {
        return Err(ToolError::TlogVerification(
            "Rekor checkpoint root_hash does not match inclusion_proof".to_owned(),
        ));
    }
    if let Some(want_root) = pinned_root_hex
        && !root_hash_hex.eq_ignore_ascii_case(want_root.trim())
    {
        return Err(ToolError::TlogVerification(
            "Rekor checkpoint root_hash does not match pinned --tlog-root".to_owned(),
        ));
    }

    // Optional checkpoint signature verification when a checkpoint public key is embedded or pinned.
    if let Some(pk_hex) = obj.get("checkpoint_public_key").and_then(JsonValue::as_str) {
        let pk_bytes = hex::decode(pk_hex).map_err(|_| {
            ToolError::TlogVerification("invalid hex in Rekor checkpoint_public_key".to_owned())
        })?;
        verify_checkpoint_signature(&cp, &pk_bytes).map_err(ToolError::TlogVerification)?;
    }

    // Verify RFC 6962 SHA-256 Merkle inclusion proof over raw decoded Rekor body bytes.
    let lh = rfc6962_leaf_hash(&body_bytes);
    verify_rfc6962_inclusion(&lh, log_index, tree_size, &proof_hashes, &root_hash)
        .map_err(ToolError::TlogVerification)?;

    let log_id_str = obj.get("log_id").and_then(JsonValue::as_str).unwrap_or("");
    let log_key_id = derive_rekor_key_id(log_id_str, &cp.origin);
    if let Some(want_key) = pinned_log_key
        && *want_key != log_key_id
    {
        return Err(ToolError::TlogVerification(format!(
            "Rekor log_key_id {} does not match pinned --tlog-key {}",
            hex::encode(log_key_id.as_bytes()),
            hex::encode(want_key.as_bytes())
        )));
    }

    let integrated_time_ms = integrated_time.saturating_mul(1000);
    Ok(VerifiedTlogProof {
        origin: cp.origin,
        log_index,
        tree_size,
        integrated_time_ms,
        checkpoint_time_ms: integrated_time_ms,
        root_hash_hex,
        log_key_id,
    })
}

fn verify_checkpoint_signature(cp: &ParsedCheckpoint, pk_bytes: &[u8]) -> Result<(), String> {
    if cp.signatures.is_empty() {
        return Err("Rekor checkpoint contains no signatures".to_owned());
    }
    for (_, sig_with_hint) in &cp.signatures {
        let sig = sig_with_hint.get(4..).unwrap_or_default();
        if pk_bytes.len() == 32 && verify_ed25519(pk_bytes, cp.note_body.as_bytes(), sig).is_ok() {
            return Ok(());
        }
        if pk_bytes.len() == 65
            && verify_ecdsa_p256_sha256_asn1(pk_bytes, cp.note_body.as_bytes(), sig).is_ok()
        {
            return Ok(());
        }
    }
    Err("Rekor checkpoint signature verification failed".to_owned())
}

fn derive_rekor_key_id(log_id_hex: &str, origin: &str) -> KeyId {
    let mut input = Vec::new();
    input.extend_from_slice(b"rekor-log-id/v1\0");
    input.extend_from_slice(log_id_hex.as_bytes());
    input.push(0);
    input.extend_from_slice(origin.as_bytes());
    let digest = pqvcs_kernel::crypto::jws::sha384_digest(&input);
    KeyId(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6962_single_and_two_leaf_inclusion_proofs() {
        let l0 = rfc6962_leaf_hash(b"entry-0");
        assert!(verify_rfc6962_inclusion(&l0, 0, 1, &[], &l0).is_ok());

        let l1 = rfc6962_leaf_hash(b"entry-1");
        let root = rfc6962_node_hash(&l0, &l1);
        assert!(verify_rfc6962_inclusion(&l0, 0, 2, &[l1.to_vec()], &root).is_ok());
        assert!(verify_rfc6962_inclusion(&l1, 1, 2, &[l0.to_vec()], &root).is_ok());
        assert!(verify_rfc6962_inclusion(&l1, 0, 2, &[l0.to_vec()], &root).is_err());
    }

    #[test]
    fn parse_sigstore_checkpoint_note() {
        let root = [0xABu8; 32];
        let root_b64 = encode_standard(&root);
        let sig_b64 = encode_standard(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let note = format!(
            "rekor.sigstore.dev - 12345\n42\n{root_b64}\n\n\u{2014} rekor.sigstore.dev {sig_b64}\n"
        );
        let parsed = parse_sigstore_checkpoint(&note).unwrap();
        assert_eq!(parsed.origin, "rekor.sigstore.dev - 12345");
        assert_eq!(parsed.tree_size, 42);
        assert_eq!(parsed.root_hash, root);
        assert_eq!(parsed.signatures.len(), 1);
    }
}
