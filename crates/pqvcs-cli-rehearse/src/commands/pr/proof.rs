//! Offline `.ocp` change proof discovery, verification, and receipt formatting for `ord pr`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    self, evaluate_at_with_objects_and_witness, missing_dependencies, MissingDependency,
    ProofEnvelope, ProofVerdict, RecordKind, PCC_MAX_BYTES,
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

fn check_proof_file(
    repo_root: &Path,
    path: &Path,
    display_path: String,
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
                message: format!("invalid `.ocp` proof bundle: {err:?}"),
            });
        }
    };

    let mut objects = BTreeMap::new();
    let initial_missing = missing_dependencies(&bundle.envelope, &BTreeSet::new());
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
                            pqvcs_kernel::store::decode_loose_sha384_hex(&hex_id, obj_bytes)
                    {
                        objects.insert(object_id, decoded);
                    }
                }
            }
        }
    }

    match evaluate_at_with_objects_and_witness(&bytes, None, &objects, None) {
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
    let bytes = match regular_file::read_bounded(path, PCC_MAX_BYTES as u64) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::Forge(
                "proof bundle exceeds canonical byte limit".to_owned(),
            ));
        }
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Forge(
                "proof bundle path is not a regular file".to_owned(),
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let mut source = SliceBundleBytes::new(&bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|err| CliError::Forge(format!("invalid `.ocp` proof bundle: {err:?}")))?;

    // Resolve any required objects from the local `.ord/objects` directory.
    let mut objects = BTreeMap::new();
    let initial_missing = missing_dependencies(&bundle.envelope, &BTreeSet::new());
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
                            pqvcs_kernel::store::decode_loose_sha384_hex(&hex_id, obj_bytes)
                    {
                        objects.insert(object_id, decoded);
                    }
                }
            }
        }
    }

    let verdict = evaluate_at_with_objects_and_witness(&bytes, None, &objects, None);
    match verdict {
        ProofVerdict::Accepted(_) => Ok(extract_proof_summary(&bundle.envelope, display_path)),
        ProofVerdict::Refused(refusal) => Err(CliError::Forge(format!(
            "refusing to attach unverified proof bundle: {} at {}",
            refusal.code_str(),
            refusal.field
        ))),
        ProofVerdict::Incomplete(_) => Err(CliError::Forge(
            "refusing to attach incomplete proof bundle (missing local objects)".to_owned(),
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
