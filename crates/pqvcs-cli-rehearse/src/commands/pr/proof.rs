//! Offline `.ocp` change proof discovery, verification, and receipt formatting for `ord pr`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_cli_runtime::trust_anchors::{
    load_repo_signers, load_trust_anchor_path, TrustAnchorLoadError,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    self, evaluate_decoded_verified_with_objects, missing_dependencies_with_capsule_index,
    MissingDependency, ProofEnvelope, ProofTrustAnchors, ProofVerdict, RecordKind, TrustedProofKey,
    PCC_MAX_BYTES,
};
use pqvcs_wire_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use crate::error::CliError;

/// Verified summary extracted from an offline `.ocp` change proof bundle.
#[derive(Debug, Clone)]
pub struct ProofReceiptSummary {
    /// Proof schema identifier (for example `pqvcs/change-proof/v1`).
    pub schema: String,
    /// Canonical transport digest (`sha384:...`).
    pub proof_digest: String,
    /// Bundle ID hex string.
    pub bundle_id: String,
    /// Change ID hex string.
    pub change_id: String,
    /// Proposal digest hex string.
    pub proposal_digest: String,
    /// Capsule digest hex string.
    pub capsule_digest: String,
    /// Repository-relative or caller-provided path to the `.ocp` file.
    pub display_path: String,
}

/// Result of checking for and verifying a matching offline `.ocp` proof bundle.
#[derive(Debug, Clone)]
pub enum ProofCheckOutcome {
    /// A matching `.ocp` proof bundle was found and verified offline.
    Verified(ProofReceiptSummary),
    /// No matching `.ocp` proof bundle was found in `.ord/proofs/`.
    Missing,
    /// A `.ocp` proof bundle was found but refused offline verification.
    Refused {
        /// Path to the refused `.ocp` bundle.
        path: String,
        /// Refusal reason code.
        code: String,
        /// Field name reported by the verifier.
        field: String,
        /// Human-readable refusal summary.
        message: String,
    },
    /// A `.ocp` proof bundle could not be verified due to missing inputs or local objects.
    Incomplete {
        /// Path to the `.ocp` bundle.
        path: String,
        /// Human-readable incompleteness summary.
        message: String,
    },
}

const PROOF_BEGIN_MARKER: &str = "<!-- ord-proof:begin -->";
const PROOF_END_MARKER: &str = "<!-- ord-proof:end -->";
const LEGACY_PROOF_HEADER: &str = "---\nOrdinality Proof Receipt (.ocp)";

/// Returns true when `body` already contains a marker-delimited or legacy
/// Ordinality `.ocp` proof receipt block.
pub(super) fn has_proof_block(body: &str) -> bool {
    body.contains(PROOF_BEGIN_MARKER) || body.contains(LEGACY_PROOF_HEADER)
}

pub(super) fn format_proof_block(summary: &ProofReceiptSummary) -> String {
    let mut block = String::new();
    let _ = writeln!(block, "{PROOF_BEGIN_MARKER}");
    let _ = writeln!(block, "---");
    let _ = writeln!(block, "Ordinality Proof Receipt (.ocp)");
    let _ = writeln!(block, "Status: verified offline");
    let _ = writeln!(block, "Schema: {}", summary.schema);
    let _ = writeln!(block, "Proof Digest: {}", summary.proof_digest);
    if !summary.bundle_id.is_empty() {
        let _ = writeln!(block, "Bundle ID: {}", summary.bundle_id);
    }
    if !summary.change_id.is_empty() {
        let _ = writeln!(block, "Change ID: {}", summary.change_id);
    }
    if !summary.proposal_digest.is_empty() {
        let _ = writeln!(block, "Proposal Digest: {}", summary.proposal_digest);
    }
    if !summary.capsule_digest.is_empty() {
        let _ = writeln!(block, "Capsule Digest: {}", summary.capsule_digest);
    }
    let _ = writeln!(block, "Artifact: {}", summary.display_path);
    let _ = write!(block, "{PROOF_END_MARKER}");
    block
}

pub(super) fn upsert_proof_summary(body: &mut String, summary: &ProofReceiptSummary) {
    let block = format_proof_block(summary);
    if let Some(start) = body.find(PROOF_BEGIN_MARKER)
        && let Some(end_rel) = body.get(start..).and_then(|s| s.find(PROOF_END_MARKER))
    {
        let end = start
            .saturating_add(end_rel)
            .saturating_add(PROOF_END_MARKER.len());
        body.replace_range(start..end, &block);
        return;
    }
    if let Some(legacy_start) = body.find(LEGACY_PROOF_HEADER) {
        let prefix = body.get(..legacy_start).unwrap_or_default().trim_end();
        let mut rebuilt = String::new();
        if !prefix.is_empty() {
            rebuilt.push_str(prefix);
            rebuilt.push_str("\n\n");
        }
        rebuilt.push_str(&block);
        *body = rebuilt;
        return;
    }
    if !body.trim().is_empty() {
        let trimmed = body.trim_end().to_owned();
        *body = trimmed;
        body.push_str("\n\n");
    }
    body.push_str(&block);
}

pub(super) fn append_proof_summary(body: &mut String, summary: &ProofReceiptSummary) {
    upsert_proof_summary(body, summary);
}

pub(super) fn load_and_verify_proof_for_branch(
    repo_root: &Path,
    branch: &str,
    head_rev: Option<&ObjectId>,
    git_head: Option<&str>,
    explicit_path: Option<&Path>,
) -> Result<ProofReceiptSummary, CliError> {
    if let Some(path) = explicit_path {
        let display = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        return verify_proof_file(repo_root, path, display);
    }

    let proofs_dir = repo_root.join(".ord").join("proofs");
    let entries = match fs::read_dir(&proofs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CliError::Forge(
                "no `.ocp` proof bundles found in `.ord/proofs/`; run `ord proof create` first or pass `--proof <PATH>`"
                    .to_owned(),
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: proofs_dir,
                source,
            });
        }
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(OsStr::to_str) == Some("ocp"))
        .collect();
    paths.sort();

    let expected_ref = format!("refs/heads/{branch}");
    let mut best_match: Option<(u8, u64, PathBuf)> = None;

    for path in paths {
        let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded(&path, PCC_MAX_BYTES as u64)
        else {
            continue;
        };
        let Ok(envelope) = change_proof::decode(&bytes) else {
            continue;
        };
        let timestamp = envelope
            .record(RecordKind::Header)
            .and_then(|r| r.uint(7))
            .unwrap_or(0);
        let pub_rec = envelope.record(RecordKind::Publication);
        let matches_rev = head_rev.is_some_and(|rev| {
            pub_rec
                .and_then(|r| r.bytes(6))
                .is_some_and(|b| b == rev.digest())
        });
        let matches_git = git_head.is_some_and(|hex_oid| {
            pub_rec
                .and_then(|r| r.bytes(4))
                .is_some_and(|b| hex::encode(b).eq_ignore_ascii_case(hex_oid))
        });
        let matches_branch = pub_rec
            .and_then(|r| r.bytes(2))
            .is_some_and(|b| b == expected_ref.as_bytes());
        let score = if matches_rev || matches_git {
            3
        } else if matches_branch {
            2
        } else {
            1
        };
        let replace = match &best_match {
            None => true,
            Some((best_score, best_ts, _)) => {
                score > *best_score || (score == *best_score && timestamp >= *best_ts)
            }
        };
        if replace {
            best_match = Some((score, timestamp, path));
        }
    }

    let (_, _, chosen) = best_match.ok_or_else(|| {
        CliError::Forge(
            "no valid `.ocp` proof bundles found in `.ord/proofs/`; run `ord proof create` first or pass `--proof <PATH>`"
                .to_owned(),
        )
    })?;
    let display = chosen
        .strip_prefix(repo_root)
        .unwrap_or(&chosen)
        .to_string_lossy()
        .into_owned();
    verify_proof_file(repo_root, &chosen, display)
}

/// Checks for a matching offline `.ocp` proof bundle in `.ord/proofs/` (or at
/// `explicit_path`) and evaluates it without mutating the repository.
pub fn check_proof_for_branch(
    repo_root: &Path,
    branch: &str,
    head_rev: Option<&ObjectId>,
    git_head: Option<&str>,
    explicit_path: Option<&Path>,
) -> Result<ProofCheckOutcome, CliError> {
    if let Some(path) = explicit_path {
        let display = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        return check_proof_file(repo_root, path, display);
    }

    let proofs_dir = repo_root.join(".ord").join("proofs");
    let entries = match fs::read_dir(&proofs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ProofCheckOutcome::Missing);
        }
        Err(source) => {
            return Err(CliError::Io {
                path: proofs_dir,
                source,
            });
        }
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(OsStr::to_str) == Some("ocp"))
        .collect();
    paths.sort();

    let expected_ref = format!("refs/heads/{branch}");
    let mut best_match: Option<(u8, u64, PathBuf)> = None;

    for path in paths {
        let Ok(BoundedFile::Bytes(bytes)) = regular_file::read_bounded(&path, PCC_MAX_BYTES as u64)
        else {
            continue;
        };
        let Ok(envelope) = change_proof::decode(&bytes) else {
            continue;
        };
        let timestamp = envelope
            .record(RecordKind::Header)
            .and_then(|r| r.uint(7))
            .unwrap_or(0);
        let pub_rec = envelope.record(RecordKind::Publication);
        let matches_rev = head_rev.is_some_and(|rev| {
            pub_rec
                .and_then(|r| r.bytes(6))
                .is_some_and(|b| b == rev.digest())
        });
        let matches_git = git_head.is_some_and(|hex_oid| {
            pub_rec
                .and_then(|r| r.bytes(4))
                .is_some_and(|b| hex::encode(b).eq_ignore_ascii_case(hex_oid))
        });
        let matches_branch = pub_rec
            .and_then(|r| r.bytes(2))
            .is_some_and(|b| b == expected_ref.as_bytes());
        let score = if matches_rev || matches_git {
            3
        } else if matches_branch {
            2
        } else {
            0
        };
        if score == 0 {
            continue;
        }
        let replace = match &best_match {
            None => true,
            Some((best_score, best_ts, _)) => {
                score > *best_score || (score == *best_score && timestamp >= *best_ts)
            }
        };
        if replace {
            best_match = Some((score, timestamp, path));
        }
    }

    let Some((_, _, chosen)) = best_match else {
        return Ok(ProofCheckOutcome::Missing);
    };
    let display = chosen
        .strip_prefix(repo_root)
        .unwrap_or(&chosen)
        .to_string_lossy()
        .into_owned();
    check_proof_file(repo_root, &chosen, display)
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

enum AnchorLoadResult {
    Loaded(ProofTrustAnchors),
    Refused {
        code: String,
        field: String,
        message: String,
    },
}

fn load_pr_trust_anchors(
    repo_root: &Path,
    explicit_trust_anchors: &[PathBuf],
) -> Result<AnchorLoadResult, CliError> {
    let mut raw_keys = Vec::new();
    let load_res = if explicit_trust_anchors.is_empty() {
        load_repo_signers(repo_root, &mut raw_keys)
    } else {
        let mut res = Ok(());
        for anchor in explicit_trust_anchors {
            res = load_trust_anchor_path(anchor, &mut raw_keys);
            if res.is_err() {
                break;
            }
        }
        res
    };

    if let Err(err) = load_res {
        match err {
            TrustAnchorLoadError::Io(CliError::Io { source, .. })
                if explicit_trust_anchors.is_empty()
                    && source.kind() == io::ErrorKind::NotFound =>
            {
                // Missing `.ord/signers/` fails closed via empty trust anchors.
            }
            TrustAnchorLoadError::Io(io_err) => return Err(io_err),
            TrustAnchorLoadError::TooLarge { field, detail, .. } => {
                return Ok(AnchorLoadResult::Refused {
                    code: "ERR_PCC_RESOURCE_LIMIT".to_owned(),
                    field: field.to_owned(),
                    message: format!("trust anchors refused offline verification: {detail}"),
                });
            }
            TrustAnchorLoadError::Symlink { field, detail }
            | TrustAnchorLoadError::NotRegular { field, detail }
            | TrustAnchorLoadError::NotDirectory { field, detail }
            | TrustAnchorLoadError::Malformed { field, detail } => {
                return Ok(AnchorLoadResult::Refused {
                    code: "ERR_PCC_NONCANONICAL".to_owned(),
                    field: field.to_owned(),
                    message: format!("trust anchors refused offline verification: {detail}"),
                });
            }
        }
    }

    let mut trusted_keys = Vec::with_capacity(raw_keys.len());
    for key in raw_keys {
        let alg = key.alg().id().to_vec();
        let pk = key.encode();
        match TrustedProofKey::new(alg, pk) {
            Ok(entry) => trusted_keys.push(entry),
            Err(refusal) => {
                return Ok(AnchorLoadResult::Refused {
                    code: refusal.code_str().to_owned(),
                    field: refusal.field.to_owned(),
                    message: format!(
                        "trust anchors refused offline verification: {} at {}",
                        refusal.code_str(),
                        refusal.field
                    ),
                });
            }
        }
    }

    let anchors = if trusted_keys.is_empty() {
        ProofTrustAnchors::empty()
    } else {
        match ProofTrustAnchors::new(trusted_keys) {
            Ok(anchors) => anchors,
            Err(refusal) => {
                return Ok(AnchorLoadResult::Refused {
                    code: refusal.code_str().to_owned(),
                    field: refusal.field.to_owned(),
                    message: format!(
                        "trust anchors refused offline verification: {} at {}",
                        refusal.code_str(),
                        refusal.field
                    ),
                });
            }
        }
    };
    Ok(AnchorLoadResult::Loaded(anchors.with_verifier(
        pqvcs_proof_verifier::shared_kernel_proof_verifier(),
    )))
}

fn check_proof_file(
    repo_root: &Path,
    path: &Path,
    display_path: String,
) -> Result<ProofCheckOutcome, CliError> {
    check_proof_file_with_options(repo_root, path, display_path, None, &[])
}

pub(crate) fn check_proof_file_with_options(
    repo_root: &Path,
    path: &Path,
    display_path: String,
    evaluation_time: Option<u64>,
    explicit_trust_anchors: &[PathBuf],
) -> Result<ProofCheckOutcome, CliError> {
    let bytes = match regular_file::read_bounded(path, PCC_MAX_BYTES as u64) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::TooLarge) => {
            return Ok(ProofCheckOutcome::Refused {
                path: display_path,
                code: "size_limit".to_owned(),
                field: "bundle".to_owned(),
                message: "proof bundle exceeds canonical byte limit".to_owned(),
            });
        }
        Ok(BoundedFile::NotFound) => {
            return Ok(ProofCheckOutcome::Incomplete {
                path: display_path,
                message: "explicit proof bundle path was not found".to_owned(),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Ok(ProofCheckOutcome::Refused {
                path: display_path,
                code: "not_regular".to_owned(),
                field: "bundle".to_owned(),
                message: "proof bundle path is not a regular file".to_owned(),
            });
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let mut source = SliceBundleBytes::new(&bytes);
    let bundle = match read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()) {
        Ok(bundle) => bundle,
        Err(err) => {
            return Ok(ProofCheckOutcome::Refused {
                path: display_path,
                code: "invalid_bundle".to_owned(),
                field: "bundle".to_owned(),
                message: format!("invalid `.ocp` proof bundle: {err}"),
            });
        }
    };

    let trust_anchors = match load_pr_trust_anchors(repo_root, explicit_trust_anchors)? {
        AnchorLoadResult::Loaded(anchors) => anchors,
        AnchorLoadResult::Refused {
            code,
            field,
            message,
        } => {
            return Ok(ProofCheckOutcome::Refused {
                path: display_path,
                code,
                field,
                message,
            });
        }
    };

    let mut objects = BTreeMap::new();
    let initial_missing = missing_dependencies_with_capsule_index(
        &bundle.envelope,
        &bundle.capsule,
        &BTreeSet::new(),
    );
    let objects_dir = repo_root.join(".ord").join("objects");
    if !initial_missing.is_empty() && objects_dir.is_dir() {
        for dep in initial_missing {
            if let MissingDependency::Object { object_id, .. } = dep {
                let hex_id = hex::encode(&object_id);
                if hex_id.len() == 96 {
                    let shard = hex_id.get(..2).unwrap_or_default();
                    let rest = hex_id.get(2..).unwrap_or_default();
                    let candidate = objects_dir.join("sha384").join(shard).join(rest);
                    if let Ok(BoundedFile::Bytes(obj_bytes)) =
                        regular_file::read_bounded(&candidate, PCC_MAX_BYTES as u64)
                        && let Ok(decoded) =
                            pqvcs_kernel_store::decode_loose_sha384_hex(&hex_id, obj_bytes)
                    {
                        objects.insert(object_id, decoded);
                    }
                }
            }
        }
    }

    let eval_time = evaluation_time.unwrap_or_else(current_time_ms);
    match evaluate_decoded_verified_with_objects(
        &bundle.envelope,
        eval_time,
        &objects,
        &trust_anchors,
    ) {
        ProofVerdict::Accepted(_) => Ok(ProofCheckOutcome::Verified(extract_proof_summary(
            &bundle.envelope,
            display_path,
        ))),
        ProofVerdict::Refused(refusal) => Ok(ProofCheckOutcome::Refused {
            path: display_path,
            code: refusal.code_str().to_owned(),
            field: refusal.field.to_owned(),
            message: format!(
                "proof bundle refused offline verification: {} at {}",
                refusal.code_str(),
                refusal.field
            ),
        }),
        ProofVerdict::Incomplete(_) => Ok(ProofCheckOutcome::Incomplete {
            path: display_path,
            message: "proof bundle is incomplete (missing local objects)".to_owned(),
        }),
    }
}

fn verify_proof_file(
    repo_root: &Path,
    path: &Path,
    display_path: String,
) -> Result<ProofReceiptSummary, CliError> {
    if let Err(source) = fs::symlink_metadata(path)
        && source.kind() == io::ErrorKind::NotFound
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    match check_proof_file(repo_root, path, display_path)? {
        ProofCheckOutcome::Verified(summary) => Ok(summary),
        ProofCheckOutcome::Refused {
            code,
            field,
            message,
            ..
        } => Err(CliError::Forge(format!(
            "refusing to attach unverified proof bundle: {code} at {field} ({message})"
        ))),
        ProofCheckOutcome::Incomplete { message, .. } => Err(CliError::Forge(format!(
            "refusing to attach incomplete proof bundle ({message})"
        ))),
        ProofCheckOutcome::Missing => Err(CliError::Forge(
            "refusing to attach missing proof bundle".to_owned(),
        )),
    }
}

fn extract_proof_summary(envelope: &ProofEnvelope, display_path: String) -> ProofReceiptSummary {
    let header = envelope.record(RecordKind::Header);
    let proposal = envelope.record(RecordKind::Proposal);
    let capsule = envelope.record(RecordKind::Capsule);
    let hex_field = |rec: Option<&change_proof::ProofRecord>, id: u64| -> String {
        rec.and_then(|r| r.bytes(id))
            .map(hex::encode)
            .unwrap_or_default()
    };
    let schema = header
        .and_then(|r| r.bytes(1))
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "pqvcs/change-proof/v1".to_owned());
    ProofReceiptSummary {
        schema,
        proof_digest: format!("sha384:{}", hex::encode(envelope.transport_digest)),
        bundle_id: hex_field(header, 2),
        change_id: hex_field(proposal, 1),
        proposal_digest: hex_field(proposal, 9),
        capsule_digest: hex_field(capsule, 5),
        display_path,
    }
}

#[cfg(test)]
mod tests;
