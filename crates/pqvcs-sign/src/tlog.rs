//! Transparency log client and offline Merkle inclusion proof verifier
//! (`ordinality.tlog-proof.v1`).
//!
//! Records canonical `.pqsig` statements in a transparency log without
//! re-signing artifacts, attaches post-quantum signed checkpoints and RFC 9162
//! Merkle inclusion proofs (`<FILE>.pqsig.tlog.json`), and verifies them
//! offline via `pqvcs_kernel::merkle::verify_inclusion`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::crypto::{KeyId, PublicKey, Signature};
use pqvcs_kernel::encoding::{Canonical, DomainTag};
use pqvcs_kernel::hash::HashAlgorithm;

use crate::base64::encode_standard;
use crate::display::escape;
use crate::error::ToolError;
use crate::https::https_post_json_utf8;
use crate::json::{parse_json, Json, JsonValue};
use crate::keys::create_temp;
use crate::regular_file::open_regular_file;
use crate::rekor::key_cache::RekorPublicKeyCache;
use crate::verify::BatchVerifyCache;

mod verify;

#[cfg(test)]
pub(crate) use verify::verify_tlog_proof_json;
pub(crate) use verify::{
    verify_tlog_proof_file, verify_tlog_proof_file_cached, verify_tlog_proof_value,
    verify_tlog_proof_value_for_statement, verify_tlog_proof_value_unpinned,
};

/// Schema identifier for transparency log proof sidecar files.
pub(crate) const TLOG_PROOF_SCHEMA: &str = "ordinality.tlog-proof.v1";
/// Environment variable specifying an HTTPS transparency log URL for `sign`.
pub(crate) const TLOG_URL_VAR: &str = "PQVCS_TLOG_URL";
/// Sidecar suffix for per-signature transparency log proof files.
pub(crate) const TLOG_PROOF_SUFFIX: &str = ".tlog.json";
/// Maximum transparency log proof or HTTP response size (128 KiB).
const MAX_TLOG_PROOF_LEN: usize = 128 * 1024;

/// Verified transparency log inclusion proof and signed checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedTlogProof {
    /// Log origin identifier.
    pub origin: String,
    /// Zero-based leaf index in the transparency log.
    pub log_index: u64,
    /// Checkpoint tree size.
    pub tree_size: u64,
    /// Witnessed integration timestamp in milliseconds since Unix epoch.
    pub integrated_time_ms: u64,
    /// Checkpoint timestamp in milliseconds since Unix epoch.
    pub checkpoint_time_ms: u64,
    /// Hex-encoded checkpoint Merkle root hash.
    pub root_hash_hex: String,
    /// Transparency log operator Key_ID.
    pub log_key_id: KeyId,
}

/// Verified transparency log proof returned from an online submission,
/// retaining both the raw JSON sidecar text and its already-parsed [`JsonValue`]
/// tree so bundle callers can embed it without re-parsing.
#[derive(Debug, Clone)]
pub(crate) struct SubmittedTlogProof {
    pub(crate) proof_json: String,
    pub(crate) proof_value: Option<JsonValue>,
    pub(crate) verified: VerifiedTlogProof,
}

impl SubmittedTlogProof {
    pub(crate) fn new(
        proof_json: String,
        proof_value: JsonValue,
        verified: VerifiedTlogProof,
    ) -> Self {
        Self {
            proof_json,
            proof_value: Some(proof_value),
            verified,
        }
    }
}

/// Batch-scoped caches shared across worker threads during transparency log
/// submission (`sign --tlog-url`).
///
/// Lifetime is strictly bound to a single signing batch invocation with zero
/// global mutable state.
#[derive(Debug, Default)]
pub(crate) struct TlogSubmissionContext {
    rekor_keys: RekorPublicKeyCache,
    verify_cache: BatchVerifyCache,
}

impl TlogSubmissionContext {
    /// Returns the batch-scoped single-flight Rekor public key cache.
    pub(crate) fn rekor_keys(&self) -> &RekorPublicKeyCache {
        &self.rekor_keys
    }

    /// Returns the batch-scoped checkpoint verification cache.
    pub(crate) fn verify_cache(&self) -> &BatchVerifyCache {
        &self.verify_cache
    }
}

/// Computes the canonical transparency log leaf payload binding `statement_bytes`
/// and `integrated_time_ms`.
pub fn tlog_leaf_payload(statement_bytes: &[u8], integrated_time_ms: u64) -> Vec<u8> {
    let tag = DomainTag::TLOG_LEAF.name().as_bytes();
    let mut out = Vec::with_capacity(
        tag.len()
            .saturating_add(1)
            .saturating_add(4)
            .saturating_add(statement_bytes.len())
            .saturating_add(8),
    );
    out.extend_from_slice(tag);
    out.push(0);
    let len = u32::try_from(statement_bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(statement_bytes);
    out.extend_from_slice(&integrated_time_ms.to_be_bytes());
    out
}

/// Computes the canonical payload signed by a transparency log checkpoint key.
pub fn tlog_checkpoint_payload(
    origin: &str,
    tree_size: u64,
    hash_alg: HashAlgorithm,
    root_hash: &[u8],
    checkpoint_time_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(DomainTag::TLOG_CHECKPOINT.name().as_bytes());
    out.push(0);
    push_len_bytes(&mut out, origin.as_bytes());
    out.extend_from_slice(&tree_size.to_be_bytes());
    push_len_bytes(&mut out, hash_alg.name().as_bytes());
    push_len_bytes(&mut out, root_hash);
    out.extend_from_slice(&checkpoint_time_ms.to_be_bytes());
    out
}

fn push_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

/// Resolves the transparency log proof path for `sig_path`:
/// returns `Some(path)` if `--tlog-proof` was passed or if `<sig_path>.tlog.json`
/// exists on disk.
pub(crate) fn resolve_tlog_proof_path(sig_path: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let mut sidecar = sig_path.as_os_str().to_os_string();
    sidecar.push(TLOG_PROOF_SUFFIX);
    let candidate = PathBuf::from(sidecar);
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// Returns the default sidecar path `<sig_path>.tlog.json`.
pub(crate) fn default_tlog_proof_path(sig_path: &Path) -> PathBuf {
    let mut sidecar = sig_path.as_os_str().to_os_string();
    sidecar.push(TLOG_PROOF_SUFFIX);
    PathBuf::from(sidecar)
}

/// Trust policy for transparency log checkpoint verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlogTrustMode {
    /// Offline verification: requires at least one pinned trust anchor
    /// (`--tlog-key` or a non-empty `--tlog-root`).
    RequirePinnedAnchor,
    /// Online HTTPS submission (`sign --tlog-url`): transport is authenticated
    /// by TLS to the caller-specified `--tlog-url`.
    AllowUnpinnedOnlineSubmission,
}

fn validate_tlog_trust_anchors<'a>(
    pinned_log_key: Option<&KeyId>,
    pinned_root_hex: Option<&'a str>,
    mode: TlogTrustMode,
) -> Result<Option<&'a str>, ToolError> {
    let pinned_root = match pinned_root_hex {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ToolError::TlogVerification(
                    "pinned --tlog-root must not be empty".to_owned(),
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    if mode == TlogTrustMode::RequirePinnedAnchor
        && pinned_log_key.is_none()
        && pinned_root.is_none()
    {
        return Err(ToolError::TlogVerification(
            "offline transparency log verification requires a pinned trust anchor (--tlog-key or --tlog-root)"
                .to_owned(),
        ));
    }
    Ok(pinned_root)
}

/// Submits a canonical `.pqsig` statement to an HTTPS transparency log endpoint
/// (`POST <tlog_url>/v1/entries`), verifies the returned inclusion proof and
/// checkpoint signature immediately, and returns the raw proof JSON and verified
/// metadata.
pub(crate) fn submit_statement_to_tlog(
    tlog_url: &str,
    sig_bytes: &[u8],
    ca_bundle: Option<&Path>,
    ctx: &TlogSubmissionContext,
) -> Result<SubmittedTlogProof, ToolError> {
    if crate::rekor::should_use_rekor(tlog_url) {
        return crate::rekor::submit_statement_to_rekor(tlog_url, sig_bytes, ca_bundle, ctx);
    }
    let sig_file = SignatureFile::decode(sig_bytes)
        .map_err(|e| ToolError::TlogVerification(format!("cannot decode .pqsig: {e}")))?;
    let statement_id = sig_file
        .statement_id()
        .map_err(|e| ToolError::TlogVerification(format!("cannot compute statement_id: {e}")))?;
    let statement_b64 = encode_standard(&sig_file.signed.payload);
    let endpoint = format!("{}/v1/entries", tlog_url.trim_end_matches('/'));
    let req_json = Json::Object(vec![
        ("statement_id", Json::text(statement_id.to_string())),
        ("statement_b64", Json::text(statement_b64)),
    ])
    .render();
    let resp_json = https_post_json_utf8(&endpoint, &req_json, MAX_TLOG_PROOF_LEN, ca_bundle, None)
        .map_err(|e| ToolError::TlogVerification(format!("tlog submission failed: {e}")))?;
    let proof_value = parse_json(&resp_json).map_err(|e| {
        ToolError::TlogVerification(format!("invalid transparency log proof JSON: {e}"))
    })?;
    let verified = verify::verify_tlog_proof_value_inner(
        &proof_value,
        &sig_file.signed.payload,
        &statement_id,
        None,
        None,
        TlogTrustMode::AllowUnpinnedOnlineSubmission,
        Some(ctx.verify_cache()),
    )?;
    Ok(SubmittedTlogProof::new(resp_json, proof_value, verified))
}

/// Writes a formatted transparency log proof JSON document to a new temporary
/// file in `out_path`'s parent directory without calling `file.sync_all()` or
/// renaming it into place. Returns the temporary file path so batch callers can
/// flush all staged proofs with a shared barrier before renaming.
pub(crate) fn stage_tlog_proof_nosync(
    out_path: &Path,
    json_text: &str,
) -> Result<PathBuf, ToolError> {
    let dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(out_path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    let mut rendered = json_text.trim_end().to_owned();
    rendered.push('\n');
    if let Err(source) = file.write_all(rendered.as_bytes()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    Ok(tmp)
}

/// Atomically writes a transparency log proof JSON document to `out_path`
/// (temp-file write, `file.sync_all`, and atomic rename) without calling
/// `sync_dir`. Callers writing a batch of proofs should call `sync_dir` once
/// per unique output directory afterward.
pub(crate) fn write_tlog_proof_atomic_nosync(
    out_path: &Path,
    json_text: &str,
) -> Result<(), ToolError> {
    let dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|source| ToolError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    }
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(out_path.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(dir, &prefix, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    });
    let mut file = file.map_err(|source| ToolError::Io {
        path: tmp.clone(),
        source,
    })?;
    let mut rendered = json_text.trim_end().to_owned();
    rendered.push('\n');
    if let Err(source) = file
        .write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io { path: tmp, source });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, out_path) {
        let _ = fs::remove_file(&tmp);
        return Err(ToolError::Io {
            path: out_path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn read_tlog_proof_file(path: &Path) -> Result<String, ToolError> {
    let file = open_regular_file(path).map_err(|e| match e {
        ToolError::NotRegularFile(p) => ToolError::TlogVerification(format!(
            "transparency log proof {} is not a regular file",
            p.display()
        )),
        ToolError::Io { path, source } => ToolError::TlogVerification(format!(
            "transparency log proof {}: {source}",
            path.display()
        )),
        other => other,
    })?;
    let max_bytes = u64::try_from(MAX_TLOG_PROOF_LEN).unwrap_or(u64::MAX);
    let bytes = pqvcs_kernel::regular_file::read_bounded_from_file(file, None, max_bytes)
        .map_err(|source| {
            ToolError::TlogVerification(format!(
                "transparency log proof {}: {source}",
                path.display()
            ))
        })?
        .ok_or_else(|| {
            ToolError::TlogVerification(format!(
                "transparency log proof {} is larger than 128 KiB",
                path.display()
            ))
        })?;
    String::from_utf8(bytes).map_err(|_| {
        ToolError::TlogVerification(format!(
            "transparency log proof {} is not valid UTF-8",
            path.display()
        ))
    })
}

/// Renders a `ordinality.tlog-proof.v1` JSON document from its signed components
/// (used by tests and local log witnesses).
#[allow(clippy::too_many_arguments)]
pub fn render_tlog_proof_json(
    statement_id: &str,
    log_index: u64,
    integrated_time_ms: u64,
    inclusion_proof: &[Vec<u8>],
    origin: &str,
    tree_size: u64,
    hash_alg: HashAlgorithm,
    root_hash: &[u8],
    checkpoint_time_ms: u64,
    log_pk: &PublicKey,
    checkpoint_sig: &Signature,
) -> String {
    let checkpoint = Json::Object(vec![
        ("origin", Json::text(origin)),
        ("tree_size", Json::Number(tree_size)),
        ("hash_algorithm", Json::text(hash_alg.name())),
        ("root_hash", Json::text(hex::encode(root_hash))),
        ("checkpoint_time_ms", Json::Number(checkpoint_time_ms)),
        (
            "log_key_id",
            Json::text(hex::encode(log_pk.key_id().as_bytes())),
        ),
        ("log_algorithm", Json::text(escape(log_pk.alg().id()))),
        ("log_public_key", Json::text(hex::encode(log_pk.encode()))),
        (
            "checkpoint_signature",
            Json::text(hex::encode(checkpoint_sig.bytes())),
        ),
    ]);
    let doc = Json::Object(vec![
        ("schema", Json::text(TLOG_PROOF_SCHEMA)),
        ("statement_id", Json::text(statement_id)),
        ("log_index", Json::Number(log_index)),
        ("integrated_time_ms", Json::Number(integrated_time_ms)),
        (
            "inclusion_proof",
            Json::Array(
                inclusion_proof
                    .iter()
                    .map(|h| Json::text(hex::encode(h)))
                    .collect(),
            ),
        ),
        ("checkpoint", checkpoint),
    ]);
    doc.render()
}

#[cfg(test)]
mod tests;
