//! Offline proof verification command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire::change_proof::{
    evaluate_at_with_objects_and_witness, missing_dependencies, sha384, IncompleteProof,
    MissingDependency, PccRefusal, ProofVerdict, ProofVersion, RecordKind, RefusalCode,
    CHANGE_PROOF_TAG_V2, PCC_MAX_BYTES, W_PATHS,
};
use pqvcs_wire::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, OfflineBundleError, SliceBundleBytes,
};
use pqvcs_wire::protected_proof::{
    AwsLcWitnessVerifiers, WitnessTrustAnchors, MAX_TRUST_ANCHORS_BYTES,
};
use pqvcs_wire::wire::WireErrorKind;

use super::proof_output;
use super::RunContext;
use crate::error::CliError;
use crate::json::Json;
use crate::repo::Config;

/// Arguments for the proof verifier.
#[derive(Debug, Args)]
pub struct ProofVerifyArgs {
    /// Canonical `.ocp` proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path.
    #[arg(long = "repo")]
    pub repo: Option<PathBuf>,
    /// Explicit read-only content-addressed object root.
    #[arg(long = "object-root", value_name = "PATH")]
    pub object_roots: Vec<PathBuf>,
    /// Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
    #[arg(long = "witness-trust-anchors", value_name = "PATH")]
    pub witness_trust_anchors: Option<PathBuf>,
    /// Logical evaluation time for warrant predicates.
    #[arg(long)]
    pub evaluation_time: Option<u64>,
    /// Emit the stable JSON result projection (`pqvcs/proof-verify-result/v1`).
    #[arg(long)]
    pub json: bool,
}

const MAX_OBJECT_ROOT_FILE_BYTES: u64 = 256 << 20;
const MAX_OBJECT_ROOT_FILES: usize = 4_096;
const MAX_OBJECT_ROOT_TOTAL_BYTES: u64 = 256 << 20;
const MAX_REPO_CONFIG_BYTES: u64 = 4096;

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

fn read_repo_config(repo: &Path) -> Result<Option<Config>, CliError> {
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
    let mut bytes = Vec::new();
    file.take(max_read.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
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
    if name.len() != 96 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut object_id = [0u8; 48];
    let (pairs, _) = name.as_bytes().as_chunks::<2>();
    for (slot, &[high_byte, low_byte]) in object_id.iter_mut().zip(pairs) {
        let high = (high_byte as char).to_digit(16)?;
        let low = (low_byte as char).to_digit(16)?;
        *slot = ((high << 4) | low) as u8;
    }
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
    let object_bytes = read_object_root_file(
        path,
        budget.max_file_bytes,
        *total_bytes,
        budget.max_total_bytes,
    )?;
    *total_bytes =
        total_bytes.saturating_add(u64::try_from(object_bytes.len()).unwrap_or(u64::MAX));
    if sha384(&object_bytes) == *expected_id {
        Ok(Some(object_bytes))
    } else {
        Ok(None)
    }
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
                if let Some(object_id) = candidate_object_id(&child) {
                    if remaining.contains(&object_id) {
                        let object_bytes = read_object_root_file(
                            &child,
                            budget.max_file_bytes,
                            total_bytes,
                            budget.max_total_bytes,
                        )?;
                        total_bytes = total_bytes
                            .saturating_add(u64::try_from(object_bytes.len()).unwrap_or(u64::MAX));
                        if sha384(&object_bytes) == object_id {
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
                    let object_bytes = read_object_root_file(
                        &child,
                        budget.max_file_bytes,
                        total_bytes,
                        budget.max_total_bytes,
                    )?;
                    total_bytes = total_bytes
                        .saturating_add(u64::try_from(object_bytes.len()).unwrap_or(u64::MAX));
                    if sha384(&object_bytes) == object_id {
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

fn detect_proof_version(bytes: &[u8]) -> ProofVersion {
    if bytes.starts_with(CHANGE_PROOF_TAG_V2) {
        ProofVersion::V2
    } else {
        ProofVersion::V1
    }
}

fn looks_like_json_projection(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'{')
}

fn map_bundle_decode_error(
    error: OfflineBundleError,
    bytes: &[u8],
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> CliError {
    match error {
        OfflineBundleError::IncompleteEvidence {
            field: "capsule.strict_head_section",
            ..
        } => {
            let incomplete = IncompleteProof {
                missing: BTreeSet::from([MissingDependency::CapsuleSection(11)]),
            };
            proof_output::verify_error(
                proof_output::format_verify_incomplete(&incomplete, evaluation_time, version, json),
                2,
            )
        }
        OfflineBundleError::IncompleteEvidence { field, offset } => {
            let refusal = PccRefusal::at_offset(RefusalCode::PccCapsuleIncomplete, field, offset);
            let cause = Json::Object(vec![
                ("category", Json::text("wire")),
                ("code", Json::text("ERR_INCOMPLETE_EVIDENCE")),
                ("field", Json::text(field)),
                ("offset", Json::Number(offset as u64)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::ResourceLimit {
            resource,
            limit,
            actual,
        } => {
            let field = if resource.contains("capsule") {
                "capsule.bytes"
            } else {
                "envelope.bytes"
            };
            let refusal = PccRefusal::new(RefusalCode::PccResourceLimit, field);
            let cause = Json::Object(vec![
                ("category", Json::text("resource_limit")),
                ("code", Json::text("ERR_RESOURCE_LIMIT")),
                ("resource", Json::text(resource)),
                ("limit", Json::Number(limit)),
                ("actual", Json::Number(actual)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::Wire(wire_err) => {
            let code = match wire_err.kind {
                WireErrorKind::UnknownRecord | WireErrorKind::NotEnabled => {
                    RefusalCode::PccSchemaUnsupported
                }
                WireErrorKind::Truncated => RefusalCode::PccTruncated,
                WireErrorKind::TrailingBytes => RefusalCode::PccTrailingBytes,
                WireErrorKind::Malformed
                | WireErrorKind::InvalidValue
                | WireErrorKind::ScopeMismatch
                | WireErrorKind::MonotonicityViolation
                | WireErrorKind::NonAdjacentSeal => RefusalCode::PccCapsuleMalformed,
            };
            let refusal = PccRefusal::at_offset(code, wire_err.field, wire_err.offset);
            let cause = Json::Object(vec![
                ("category", Json::text("wire")),
                ("code", Json::text(wire_err.kind.code())),
                ("field", Json::text(wire_err.field)),
                ("offset", Json::Number(wire_err.offset as u64)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::Proof(mut refusal) => {
            if refusal.code == RefusalCode::PccSchemaUnsupported && refusal.offset.is_none() {
                refusal.offset = Some(0);
            }
            let mut cause_fields = vec![
                (
                    "category",
                    Json::text(if refusal.code == RefusalCode::PccResourceLimit {
                        "resource_limit"
                    } else {
                        "wire"
                    }),
                ),
                ("code", Json::text(refusal.code_str())),
                ("field", Json::text(refusal.field)),
            ];
            if refusal.code == RefusalCode::PccSchemaUnsupported
                && looks_like_json_projection(bytes)
            {
                cause_fields.push(("detail", Json::text("json_projection")));
            }
            if let Some(offset) = refusal.offset {
                cause_fields.push(("offset", Json::Number(offset as u64)));
            }
            let cause = Json::Object(cause_fields);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::InvalidInput(detail) => {
            let refusal =
                PccRefusal::at_offset(RefusalCode::PccSchemaUnsupported, "envelope.bytes", 0);
            let cause = Json::Object(vec![
                ("category", Json::text("wire")),
                ("code", Json::text("ERR_WIRE_INVALID_VALUE")),
                ("detail", Json::text(detail)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::Storage(failure) => {
            let refusal = PccRefusal::new(RefusalCode::PccCapsuleMalformed, "envelope.bytes");
            let cause = Json::Object(vec![
                ("category", Json::text("storage")),
                ("code", Json::text(failure.code())),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::SpoolDigestMismatch { .. } => {
            let refusal = PccRefusal::new(RefusalCode::PccDigestMismatch, "envelope.bytes");
            let cause = Json::Object(vec![
                ("category", Json::text("storage")),
                ("code", Json::text("ERR_STORAGE_CORRUPTED")),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
        OfflineBundleError::PublicationIndeterminate { stage, failure } => {
            let refusal = PccRefusal::new(RefusalCode::PccPublicationIndeterminate, stage);
            let cause = Json::Object(vec![
                ("category", Json::text("storage")),
                ("code", Json::text(failure.code())),
                ("stage", Json::text(stage)),
            ]);
            proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    None,
                    Some(cause),
                    evaluation_time,
                    version,
                    json,
                ),
                1,
            )
        }
    }
}

/// Verify a proof bundle without repository writes, locks, network, or clock access.
pub fn verify(args: &ProofVerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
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
    let bundle_path = ctx.resolve_external(&args.path);
    if let Ok(metadata) = fs::metadata(&bundle_path) {
        if metadata.is_file() && metadata.len() > PCC_MAX_BYTES as u64 {
            return Err(map_bundle_decode_error(
                OfflineBundleError::ResourceLimit {
                    resource: "change-proof bytes",
                    limit: PCC_MAX_BYTES as u64,
                    actual: metadata.len(),
                },
                &[],
                args.evaluation_time,
                ProofVersion::V1,
                args.json,
            ));
        }
    }
    let bytes = fs::read(&bundle_path).map_err(|source| CliError::Io {
        path: bundle_path,
        source,
    })?;
    let detected_version = detect_proof_version(&bytes);
    let mut source = SliceBundleBytes::new(&bytes);
    let bundle =
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).map_err(|err| {
            map_bundle_decode_error(
                err,
                &bytes,
                args.evaluation_time,
                detected_version,
                args.json,
            )
        })?;
    let version = bundle.envelope.version;
    let mut effective_roots = object_roots;
    if let Some(repo) = &resolved_repo {
        if let Some(config) = read_repo_config(repo)? {
            if let Some(bundle_repo_id) = bundle
                .envelope
                .record(RecordKind::Repository)
                .and_then(|record| record.bytes(2))
            {
                if bundle_repo_id != config.repository.as_slice() {
                    let refusal = PccRefusal::new(
                        RefusalCode::PccRepositoryMismatch,
                        "repository.repositoryId",
                    );
                    return Err(proof_output::verify_error(
                        proof_output::format_verify_refusal(
                            &refusal,
                            None,
                            None,
                            args.evaluation_time,
                            version,
                            args.json,
                        ),
                        1,
                    ));
                }
            }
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
            resolve_objects_from_roots(&effective_roots, &required)?
        }
    };
    let loaded_witness_anchors = match &args.witness_trust_anchors {
        Some(path) => {
            let resolved = ctx.resolve_external(path);
            Some(load_witness_trust_anchors(&resolved)?)
        }
        None => None,
    };
    let witness_verifiers = loaded_witness_anchors
        .as_ref()
        .map(AwsLcWitnessVerifiers::new);
    let witness_context = witness_verifiers
        .as_ref()
        .map(AwsLcWitnessVerifiers::context);
    let mut verdict = evaluate_at_with_objects_and_witness(
        &bytes,
        args.evaluation_time,
        &objects,
        witness_context.as_ref(),
    );
    if matches!(verdict, ProofVerdict::Accepted(_))
        && (resolved_repo.is_some() || !effective_roots.is_empty())
    {
        let available = object_ids(&objects);
        let missing = missing_dependencies(&bundle.envelope, &available);
        if !missing.is_empty() {
            verdict = ProofVerdict::Incomplete(IncompleteProof { missing });
        }
    }
    match verdict {
        ProofVerdict::Accepted(proof) => {
            let output = proof_output::format_verify_accepted(
                &proof.digests,
                proof.witness_quorum,
                args.evaluation_time,
                version,
                args.json,
            );
            print!("{output}");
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
            Err(proof_output::verify_error(
                proof_output::format_verify_refusal(
                    &refusal,
                    expected_scope,
                    None,
                    args.evaluation_time,
                    version,
                    args.json,
                ),
                1,
            ))
        }
        ProofVerdict::Incomplete(incomplete) => Err(proof_output::verify_error(
            proof_output::format_verify_incomplete(
                &incomplete,
                args.evaluation_time,
                version,
                args.json,
            ),
            2,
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
        let id = sha384(body);
        fs::write(dir.join(hex::encode(id)), body).unwrap();
        id
    }

    #[test]
    fn proof_verify_output_shape_is_stable() {
        let refusal = PccRefusal::new(RefusalCode::PccSchemaUnsupported, "header.schema");
        let output =
            proof_output::format_verify_refusal(&refusal, None, None, None, ProofVersion::V1, true);
        assert!(output.contains("pqvcs/proof-refusal/v1"));
        assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
        assert!(output.contains("\"cause\":null"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn candidate_object_id_accepts_flat_and_sharded_layouts() {
        let digest = sha384(b"hello");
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
        let missing_id = sha384(b"missing");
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
