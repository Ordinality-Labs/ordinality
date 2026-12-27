//! Offline proof verification command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    evaluate_verified_with_objects, missing_dependencies, IncompleteProof, MissingDependency,
    PccRefusal, ProofVerdict, ProofVersion, RecordKind, RefusalCode, PCC_MAX_BYTES, W_PATHS,
    W_PRESENT,
};
use pqvcs_wire_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, OfflineBundleError, SliceBundleBytes,
};
use pqvcs_wire_proofs::protected_proof::{WitnessTrustAnchors, MAX_TRUST_ANCHORS_BYTES};

use super::proof_output;
use super::proof_trust;
use super::proof_verify_decode::{
    decode_object_root_bytes, detect_proof_version, load_verify_repo_config,
    load_verify_witness_trust_anchors, map_bundle_decode_error, map_trust_anchor_load_error,
    VerifyRefusalContext,
};
use super::RunContext;
use crate::error::CliError;
use crate::repo::Config;

/// Arguments for the proof verifier.
#[derive(Debug, Args)]
pub struct ProofVerifyArgs {
    /// Canonical `.ocp` proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path whose `.ord/signers` directory supplies trust anchors.
    #[arg(long = "repo")]
    pub repo: Option<PathBuf>,
    /// Explicit trusted signer public key file or directory (such as `.ord/signers`); repeatable.
    #[arg(long = "trust-anchors", value_name = "PATH")]
    pub trust_anchors: Vec<PathBuf>,
    /// Explicit read-only content-addressed object root.
    #[arg(long = "object-root", value_name = "PATH")]
    pub object_roots: Vec<PathBuf>,
    /// Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
    #[arg(long = "witness-trust-anchors", value_name = "PATH")]
    pub witness_trust_anchors: Option<PathBuf>,
    /// Logical evaluation time for warrant predicates.
    #[arg(long)]
    pub evaluation_time: Option<u64>,
}

const MAX_OBJECT_ROOT_FILE_BYTES: u64 = 256 << 20;
const MAX_OBJECT_ROOT_FILES: usize = 4_096;
const MAX_OBJECT_ROOT_TOTAL_BYTES: u64 = 256 << 20;
pub(crate) const MAX_REPO_CONFIG_BYTES: u64 = 4096;

/// Reads and decodes a bounded canonical `pqvcs/witness-trust-anchors/v1` file.
pub(crate) fn load_witness_trust_anchors(path: &Path) -> Result<WitnessTrustAnchors, CliError> {
    let bytes = match regular_file::read_bounded(path, MAX_TRUST_ANCHORS_BYTES as u64) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "witness trust anchors path is not a regular file",
                ),
            });
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::Proof(
                "witness trust anchors file exceeds maximum byte limit".to_owned(),
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    WitnessTrustAnchors::decode(&bytes)
        .map_err(|err| CliError::Proof(format!("invalid witness trust anchors: {err:?}")))
}

fn validate_read_only(path: &Path) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
    }
    let _ = fs::read_dir(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

pub(crate) fn read_repo_config(repo: &Path) -> Result<Option<Config>, CliError> {
    let config_path = repo.join(".ord").join("config");
    let bytes = match regular_file::read_bounded(&config_path, MAX_REPO_CONFIG_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path: config_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "repository config path is not a regular file",
                ),
            });
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::Config {
                key: "config".to_owned(),
                value: "too large".to_owned(),
            });
        }
        Err(source) => {
            return Err(CliError::Io {
                path: config_path,
                source,
            });
        }
    };
    Config::parse(&bytes).map(Some)
}

#[derive(Debug, Clone, Copy)]
struct ObjectRootBudget {
    max_file_bytes: u64,
    max_files: usize,
    max_total_bytes: u64,
}

impl Default for ObjectRootBudget {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_OBJECT_ROOT_FILE_BYTES,
            max_files: MAX_OBJECT_ROOT_FILES,
            max_total_bytes: MAX_OBJECT_ROOT_TOTAL_BYTES,
        }
    }
}

fn read_object_root_file(
    path: &Path,
    max_file_bytes: u64,
    total_bytes: u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, CliError> {
    let file = regular_file::open_read_only(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if file_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
            ),
        });
    }
    if total_bytes
        .checked_add(file_len)
        .is_none_or(|sum| sum > max_total_bytes)
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    let remaining = max_total_bytes.saturating_sub(total_bytes);
    let max_read = max_file_bytes.min(remaining);
    let bytes = match regular_file::read_bounded_from_file(file, Some(file_len), max_read).map_err(
        |source| CliError::Io {
            path: path.to_path_buf(),
            source,
        },
    )? {
        Some(bytes) => bytes,
        None if max_file_bytes <= remaining => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
                ),
            });
        }
        None => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
                ),
            });
        }
    };
    let actual_len = u64::try_from(bytes.len()).map_err(|_| CliError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
        ),
    })?;
    if actual_len > max_file_bytes {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file exceeds per-file limit of {max_file_bytes} bytes"),
            ),
        });
    }
    if total_bytes
        .checked_add(actual_len)
        .is_none_or(|sum| sum > max_total_bytes)
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root total bytes exceed budget of {max_total_bytes} bytes"),
            ),
        });
    }
    Ok(bytes)
}

fn increment_files_seen(
    files_seen: &mut usize,
    max_files: usize,
    path: &Path,
) -> Result<(), CliError> {
    let next = files_seen.checked_add(1).ok_or_else(|| CliError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("object root file count exceeds budget of {max_files} files"),
        ),
    })?;
    if next > max_files {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("object root file count exceeds budget of {max_files} files"),
            ),
        });
    }
    *files_seen = next;
    Ok(())
}

fn parse_object_id_hex(name: &str) -> Option<[u8; 48]> {
    let mut object_id = [0u8; 48];
    hex::decode_to_slice(name, &mut object_id).ok()?;
    Some(object_id)
}

fn candidate_object_id(path: &Path) -> Option<[u8; 48]> {
    let name = path.file_name()?.to_str()?;
    if name.len() == 96 {
        return parse_object_id_hex(name);
    }
    if name.len() == 94 {
        let shard = path.parent()?.file_name()?.to_str()?;
        if shard.len() == 2 {
            let mut full = String::with_capacity(96);
            full.push_str(shard);
            full.push_str(name);
            return parse_object_id_hex(&full);
        }
    }
    None
}

fn verify_object_candidate(
    path: &Path,
    expected_id: &[u8; 48],
    budget: ObjectRootBudget,
    files_seen: &mut usize,
    total_bytes: &mut u64,
) -> Result<Option<Vec<u8>>, CliError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(source)
            if matches!(
                source.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if !metadata.is_file() {
        return Ok(None);
    }
    increment_files_seen(files_seen, budget.max_files, path)?;
    let raw_bytes = read_object_root_file(
        path,
        budget.max_file_bytes,
        *total_bytes,
        budget.max_total_bytes,
    )?;
    decode_object_root_bytes(
        path,
        expected_id,
        raw_bytes,
        budget.max_file_bytes,
        budget.max_total_bytes,
        total_bytes,
    )
}

fn resolve_objects_from_roots_with_budget(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
    budget: ObjectRootBudget,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    let mut objects = BTreeMap::new();
    let mut remaining = required.clone();
    let mut files_seen = 0usize;
    let mut total_bytes = 0u64;

    for object_id in required {
        let object_hex = hex::encode(object_id);
        let (Some(prefix_1), Some(prefix_2), Some(rest_94)) = (
            object_hex.get(..2),
            object_hex.get(2..4),
            object_hex.get(2..),
        ) else {
            continue;
        };
        let mut found = false;
        for root in roots {
            let candidates = [
                root.join(&object_hex),
                root.join(prefix_1).join(&object_hex),
                root.join(prefix_1).join(prefix_2).join(&object_hex),
                root.join("sha384").join(prefix_1).join(rest_94),
                root.join(prefix_1).join(rest_94),
            ];
            for candidate in candidates {
                if let Some(object_bytes) = verify_object_candidate(
                    &candidate,
                    object_id,
                    budget,
                    &mut files_seen,
                    &mut total_bytes,
                )? {
                    objects.insert(object_id.to_vec(), object_bytes);
                    remaining.remove(object_id);
                    found = true;
                    break;
                }
            }
            if found {
                break;
            }
        }
    }

    if remaining.is_empty() {
        return Ok(objects);
    }

    let mut pending = roots.to_vec();
    while let Some(path) = pending.pop() {
        if remaining.is_empty() {
            break;
        }
        for entry in fs::read_dir(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            let child = entry.path();
            let metadata = fs::symlink_metadata(&child).map_err(|source| CliError::Io {
                path: child.clone(),
                source,
            })?;
            if metadata.is_dir() {
                pending.push(child);
            } else if metadata.is_file() {
                increment_files_seen(&mut files_seen, budget.max_files, &child)?;
                if let Some(object_id) = candidate_object_id(&child)
                    && remaining.contains(&object_id)
                {
                    let raw_bytes = read_object_root_file(
                        &child,
                        budget.max_file_bytes,
                        total_bytes,
                        budget.max_total_bytes,
                    )?;
                    if let Some(object_bytes) = decode_object_root_bytes(
                        &child,
                        &object_id,
                        raw_bytes,
                        budget.max_file_bytes,
                        budget.max_total_bytes,
                        &mut total_bytes,
                    )? {
                        objects.insert(object_id.to_vec(), object_bytes);
                        remaining.remove(&object_id);
                        if remaining.is_empty() {
                            return Ok(objects);
                        }
                    }
                }
            }
        }
    }
    Ok(objects)
}

fn objects_from_roots_with_budget(
    roots: &[PathBuf],
    budget: ObjectRootBudget,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    let mut objects = BTreeMap::new();
    let mut pending = roots.to_vec();
    let mut files_seen = 0usize;
    let mut total_bytes = 0u64;
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(&path).map_err(|source| CliError::Io {
            path: path.clone(),
            source,
        })? {
            let entry = entry.map_err(|source| CliError::Io {
                path: path.clone(),
                source,
            })?;
            let child = entry.path();
            let metadata = fs::symlink_metadata(&child).map_err(|source| CliError::Io {
                path: child.clone(),
                source,
            })?;
            if metadata.is_dir() {
                pending.push(child);
            } else if metadata.is_file() {
                increment_files_seen(&mut files_seen, budget.max_files, &child)?;
                if let Some(object_id) = candidate_object_id(&child) {
                    let raw_bytes = read_object_root_file(
                        &child,
                        budget.max_file_bytes,
                        total_bytes,
                        budget.max_total_bytes,
                    )?;
                    if let Some(object_bytes) = decode_object_root_bytes(
                        &child,
                        &object_id,
                        raw_bytes,
                        budget.max_file_bytes,
                        budget.max_total_bytes,
                        &mut total_bytes,
                    )? {
                        objects.insert(object_id.to_vec(), object_bytes);
                    }
                }
            }
        }
    }
    Ok(objects)
}

pub(crate) fn objects_from_roots(
    roots: &[PathBuf],
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    objects_from_roots_with_budget(roots, ObjectRootBudget::default())
}

fn resolve_objects_from_roots(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    resolve_objects_from_roots_with_budget(roots, required, ObjectRootBudget::default())
}

fn object_ids(objects: &BTreeMap<Vec<u8>, Vec<u8>>) -> BTreeSet<Vec<u8>> {
    objects.keys().cloned().collect()
}

/// Verify a proof bundle without repository writes, locks, network, or clock access.
pub fn verify(args: &ProofVerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut progress = pqvcs_cli_runtime::term::ProgressReporter::new(ctx);
    progress.phase("reading proof bundle...");
    let resolved_repo = args.repo.as_deref().map(|repo| ctx.resolve_external(repo));
    if let Some(repo) = &resolved_repo {
        validate_read_only(repo)?;
    }
    let object_roots: Vec<PathBuf> = args
        .object_roots
        .iter()
        .map(|root| ctx.resolve_external(root))
        .collect();
    for root in &object_roots {
        validate_read_only(root)?;
    }
    let style = ctx.presentation().style();
    let bundle_path = ctx.resolve_external(&args.path);
    let bytes = match regular_file::read_bounded(&bundle_path, PCC_MAX_BYTES as u64) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::Io {
                path: bundle_path,
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path: bundle_path,
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "proof bundle path is not a regular file",
                ),
            });
        }
        Ok(BoundedFile::TooLarge) => {
            let actual = fs::metadata(&bundle_path)
                .map(|metadata| metadata.len())
                .unwrap_or((PCC_MAX_BYTES as u64).saturating_add(1));
            return Err(map_bundle_decode_error(
                OfflineBundleError::ResourceLimit {
                    resource: "change-proof bytes",
                    limit: PCC_MAX_BYTES as u64,
                    actual,
                },
                &[],
                args.evaluation_time,
                ProofVersion::V1,
                ctx.is_json(),
                style,
            ));
        }
        Err(source) => {
            return Err(CliError::Io {
                path: bundle_path,
                source,
            });
        }
    };
    let detected_version = detect_proof_version(&bytes);
    let mut source = SliceBundleBytes::new(&bytes);
    let bundle =
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).map_err(|err| {
            map_bundle_decode_error(
                err,
                &bytes,
                args.evaluation_time,
                detected_version,
                ctx.is_json(),
                style,
            )
        })?;
    let version = bundle.envelope.version;
    let refusal_ctx = VerifyRefusalContext {
        evaluation_time: args.evaluation_time,
        version,
        json: ctx.is_json(),
        style,
    };
    let mut effective_roots = object_roots;
    if let Some(repo) = &resolved_repo {
        if let Some(config) = load_verify_repo_config(repo, refusal_ctx)?
            && let Some(bundle_repo_id) = bundle
                .envelope
                .record(RecordKind::Repository)
                .and_then(|record| record.bytes(2))
            && bundle_repo_id != config.repository.as_slice()
        {
            let refusal = PccRefusal::new(
                RefusalCode::PccRepositoryMismatch,
                "repository.repositoryId",
            );
            return Err(proof_output::verify_error(
                proof_output::format_verify_refusal_styled(
                    &refusal,
                    None,
                    None,
                    args.evaluation_time,
                    version,
                    ctx.is_json(),
                    style,
                ),
                1,
                ctx.is_json(),
            ));
        }
        let objects_dir = repo.join(".ord").join("objects");
        match fs::metadata(&objects_dir) {
            Ok(_) => {
                validate_read_only(&objects_dir)?;
                effective_roots.push(objects_dir);
            }
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: objects_dir,
                    source,
                });
            }
        }
    }

    let objects = if effective_roots.is_empty() {
        BTreeMap::new()
    } else {
        let initial_missing = missing_dependencies(&bundle.envelope, &BTreeSet::new());
        let required: BTreeSet<[u8; 48]> = initial_missing
            .iter()
            .filter_map(|item| match item {
                MissingDependency::Object { object_id, .. } => object_id.as_slice().try_into().ok(),
                _ => None,
            })
            .collect();
        if required.is_empty() {
            BTreeMap::new()
        } else {
            progress.phase_with_count(
                "resolving proof objects...",
                u64::try_from(required.len()).unwrap_or(u64::MAX),
                None,
            );
            resolve_objects_from_roots(&effective_roots, &required)?
        }
    };
    progress.phase("verifying proof signatures and envelope...");
    let loaded_witness_anchors = match &args.witness_trust_anchors {
        Some(path) => {
            let resolved = ctx.resolve_external(path);
            Some(load_verify_witness_trust_anchors(&resolved, refusal_ctx)?)
        }
        None => None,
    };
    let mut trust_anchors =
        proof_trust::load_verify_trust_anchors(&args.trust_anchors, resolved_repo.as_deref(), ctx)
            .map_err(|err| map_trust_anchor_load_error(err, refusal_ctx))?;
    if let Some(witness_anchors) = loaded_witness_anchors {
        trust_anchors = trust_anchors.with_witness_anchors(witness_anchors);
    }
    let warrant_present = bundle
        .envelope
        .record(RecordKind::Warrant)
        .and_then(|record| record.bool(W_PRESENT))
        .unwrap_or(false);
    let evaluation_time = args.evaluation_time.unwrap_or(0);
    let mut verdict =
        evaluate_verified_with_objects(&bytes, evaluation_time, &objects, &trust_anchors);
    if matches!(verdict, ProofVerdict::Accepted(_))
        && warrant_present
        && args.evaluation_time.is_none()
    {
        verdict = ProofVerdict::Refused(PccRefusal::new(
            RefusalCode::AcwNotYetValid,
            "warrant.notBefore",
        ));
    }
    if matches!(verdict, ProofVerdict::Accepted(_))
        && (resolved_repo.is_some() || !effective_roots.is_empty())
    {
        let available = object_ids(&objects);
        let missing = missing_dependencies(&bundle.envelope, &available);
        if !missing.is_empty() {
            verdict = ProofVerdict::Incomplete(IncompleteProof { missing });
        }
    }
    progress.finish();
    match verdict {
        ProofVerdict::Accepted(proof) => {
            let witness_required = bundle
                .envelope
                .record(RecordKind::Publication)
                .and_then(|record| record.bool(11))
                .unwrap_or(false);
            let witness_quorum = if version == ProofVersion::V2 || witness_required {
                proof_output::WitnessQuorumState::Verified
            } else {
                proof_output::WitnessQuorumState::NotRequired
            };
            let output = proof_output::format_verify_accepted_styled(
                &proof.digests,
                witness_quorum,
                args.evaluation_time,
                version,
                ctx.is_json(),
                style,
            );
            if ctx.is_json() {
                ctx.print_stdout(&output)?;
            } else {
                ctx.print_human(&output)?;
            }
            Ok(())
        }
        ProofVerdict::Refused(refusal) => {
            let expected_scope = (refusal.code == RefusalCode::AcwScope)
                .then(|| {
                    bundle
                        .envelope
                        .record(RecordKind::Warrant)
                        .and_then(|record| record.bytes_list(W_PATHS))
                })
                .flatten();
            let missing_trust_hint = (trust_anchors.is_empty()
                && matches!(
                    refusal.code,
                    RefusalCode::PccActionSignatureInvalid | RefusalCode::AcwSignatureInvalid
                ))
            .then_some(
                if args.trust_anchors.is_empty() && resolved_repo.is_none() {
                    "trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>"
                } else {
                    "trust anchors are empty; supply at least one trusted signer public key via --trust-anchors <PATH> or --repo <PATH>"
                },
            );
            Err(proof_output::verify_error(
                proof_output::format_verify_refusal_with_next_action_styled(
                    &refusal,
                    expected_scope,
                    None,
                    args.evaluation_time,
                    version,
                    ctx.is_json(),
                    style,
                    missing_trust_hint,
                ),
                1,
                ctx.is_json(),
            ))
        }
        ProofVerdict::Incomplete(incomplete) => Err(proof_output::verify_error(
            proof_output::format_verify_incomplete_styled(
                &incomplete,
                args.evaluation_time,
                version,
                ctx.is_json(),
                style,
            ),
            3,
            ctx.is_json(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = crate::test_tmp::temp_root()
                .join(format!("pqvcs-proof-verify-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_object(dir: &Path, body: &[u8]) -> [u8; 48] {
        let id = pqvcs_wire_proofs::change_proof::sha384(body);
        fs::write(dir.join(hex::encode(id)), body).unwrap();
        id
    }

    #[test]
    fn proof_verify_output_shape_is_stable() {
        let refusal = PccRefusal::new(RefusalCode::PccSchemaUnsupported, "header.schema");
        let output = proof_output::format_verify_refusal_styled(
            &refusal,
            None,
            None,
            None,
            ProofVersion::V1,
            true,
            crate::term::Style::plain(),
        );
        assert!(output.contains("\"schema\":\"ordinality.cli.v1\""));
        assert!(output.contains("\"ok\":false"));
        assert!(output.contains("\"kind\":\"proof_refused\""));
        assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
        assert!(output.contains("\"cause\":null"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn candidate_object_id_accepts_flat_and_sharded_layouts() {
        let digest = pqvcs_wire_proofs::change_proof::sha384(b"hello");
        let hex_digest = hex::encode(digest);
        let flat = PathBuf::from("/tmp/root").join(&hex_digest);
        assert_eq!(candidate_object_id(&flat), Some(digest));

        let (shard, rest) = hex_digest.split_at(2);
        let sharded = PathBuf::from("/tmp/repo/.ord/objects/sha384")
            .join(shard)
            .join(rest);
        assert_eq!(candidate_object_id(&sharded), Some(digest));
    }

    #[test]
    fn object_ids_from_roots_rejects_when_file_count_budget_exceeded() {
        let dir = TempDir::new("file-count");
        let id1 = write_object(&dir.0, b"alpha");
        let id2 = write_object(&dir.0, b"beta");
        let id3 = write_object(&dir.0, b"gamma");
        let required = BTreeSet::from([id1, id2, id3]);
        let err = resolve_objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            &required,
            ObjectRootBudget {
                max_file_bytes: 1024,
                max_files: 2,
                max_total_bytes: 1024,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("file count exceeds budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn object_ids_from_roots_rejects_when_total_byte_budget_exceeded() {
        let dir = TempDir::new("total-bytes");
        let id1 = write_object(&dir.0, &[1u8; 20]);
        let id2 = write_object(&dir.0, &[2u8; 20]);
        let required = BTreeSet::from([id1, id2]);
        let err = resolve_objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            &required,
            ObjectRootBudget {
                max_file_bytes: 32,
                max_files: 10,
                max_total_bytes: 32,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("total bytes exceed budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn object_ids_from_roots_accepts_within_budget_and_counts_all_files() {
        let dir = TempDir::new("within-and-nonhex");
        let id1 = write_object(&dir.0, b"one");
        let id2 = write_object(&dir.0, b"two");
        let required = BTreeSet::from([id1, id2]);
        let found = resolve_objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            &required,
            ObjectRootBudget {
                max_file_bytes: 16,
                max_files: 2,
                max_total_bytes: 6,
            },
        )
        .unwrap();
        assert_eq!(
            object_ids(&found),
            BTreeSet::from([id1.to_vec(), id2.to_vec()])
        );

        // Non-hex files are counted against max_files when a fallback walk is triggered.
        fs::write(dir.0.join("notes.txt"), b"x").unwrap();
        let missing_id = pqvcs_wire_proofs::change_proof::sha384(b"missing");
        let err = resolve_objects_from_roots_with_budget(
            std::slice::from_ref(&dir.0),
            &BTreeSet::from([missing_id]),
            ObjectRootBudget {
                max_file_bytes: 16,
                max_files: 2,
                max_total_bytes: 64,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("file count exceeds budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn read_repo_config_returns_none_when_missing_and_rejects_oversized() {
        let dir = TempDir::new("repo-config");
        assert!(read_repo_config(&dir.0).unwrap().is_none());

        let ord_dir = dir.0.join(".ord");
        fs::create_dir_all(&ord_dir).unwrap();
        fs::write(
            ord_dir.join("config"),
            vec![b'a'; (MAX_REPO_CONFIG_BYTES + 1) as usize],
        )
        .unwrap();
        assert!(matches!(
            read_repo_config(&dir.0),
            Err(CliError::Config { ref key, ref value }) if key == "config" && value == "too large"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn auxiliary_loaders_reject_fifos_and_symlinks_without_blocking() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("unix-nonregular");
        let regular = dir.0.join("regular");
        fs::write(&regular, b"data").unwrap();

        let fifo = dir.0.join("input.fifo");
        crate::mkfifo_for_test(&fifo, "0600");
        let link = dir.0.join("input.link");
        symlink(&regular, &link).unwrap();

        // Witness trust anchors reject FIFO and symlink without blocking.
        assert!(matches!(
            load_witness_trust_anchors(&fifo),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            load_witness_trust_anchors(&link),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
        ));

        // Object root reader rejects FIFO and symlink without blocking.
        assert!(matches!(
            read_object_root_file(&fifo, 1024, 0, 1024),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            read_object_root_file(&link, 1024, 0, 1024),
            Err(CliError::Io { .. })
        ));

        // `.ord/config` rejects FIFO and symlink without blocking.
        let repo = dir.0.join("repo");
        let ord_dir = repo.join(".ord");
        fs::create_dir_all(&ord_dir).unwrap();
        let cfg = ord_dir.join("config");
        crate::mkfifo_for_test(&cfg, "0600");
        assert!(matches!(
            read_repo_config(&repo),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
        ));
        fs::remove_file(&cfg).unwrap();

        symlink(&regular, &cfg).unwrap();
        assert!(matches!(
            read_repo_config(&repo),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData
        ));
    }
}
