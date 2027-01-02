//! Offline proof verification command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_kernel_store::pack_cache::{PackCache, PackIndexSnapshot, PackReadSnapshot};
use pqvcs_wire_proofs::change_proof::{
    evaluate_decoded_verified_with_objects, missing_dependencies_with_capsule_index,
    IncompleteProof, MissingDependency, PccRefusal, ProofVerdict, ProofVersion, RecordKind,
    RefusalCode, PCC_MAX_BYTES, W_EXPIRY, W_NOT_BEFORE, W_PATHS, W_PRESENT,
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
    verify_packed_object_candidate, VerifyRefusalContext,
};
use super::RunContext;
use crate::error::CliError;
use crate::repo::{Config, Repo};

/// Arguments for the proof verifier.
#[derive(Debug)]
pub struct ProofVerifyArgs {
    /// Canonical `.ocp` proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path whose `.ord/signers` directory supplies trust anchors.
    pub repo: Option<PathBuf>,
    /// Disable automatic enclosing `.ord` repository discovery when `--repo` and `--trust-anchors` are omitted.
    pub no_auto_repo: bool,
    /// Explicit trusted signer public key file or directory (such as `.ord/signers`); repeatable.
    pub trust_anchors: Vec<PathBuf>,
    /// Explicit read-only content-addressed object root.
    pub object_roots: Vec<PathBuf>,
    /// Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
    pub witness_trust_anchors: Option<PathBuf>,
    /// Logical evaluation time for warrant predicates.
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
            return Err(CliError::WitnessTrustAnchors(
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
    WitnessTrustAnchors::decode(&bytes).map_err(|err| {
        CliError::WitnessTrustAnchors(format!("invalid witness trust anchors: {err}"))
    })
}

pub(crate) fn validate_read_only(path: &Path) -> Result<(), CliError> {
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
pub(super) struct ObjectRootBudget {
    pub(super) max_file_bytes: u64,
    pub(super) max_files: usize,
    pub(super) max_total_bytes: u64,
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

pub(super) fn increment_files_seen(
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
    let mut files_seen = 0usize;
    let mut total_bytes = 0u64;
    let pack_caches: Vec<Option<PackCache>> = roots
        .iter()
        .map(|root| {
            let packs_dir = root.join("packs");
            match fs::symlink_metadata(&packs_dir) {
                Ok(metadata) if metadata.is_dir() => Some(PackCache::new(packs_dir)),
                _ => None,
            }
        })
        .collect();
    let mut pack_snapshots: Vec<Option<(PackIndexSnapshot, PackReadSnapshot<'_>)>> =
        (0..roots.len()).map(|_| None).collect();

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
        for (root_idx, root) in roots.iter().enumerate() {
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
                    found = true;
                    break;
                }
            }
            if !found
                && let Some(pack_snapshot) = pack_snapshots.get_mut(root_idx)
                && let Some(object_bytes) = verify_packed_object_candidate(
                    root,
                    pack_caches.get(root_idx).and_then(Option::as_ref),
                    pack_snapshot,
                    object_id,
                    budget,
                    &mut files_seen,
                    &mut total_bytes,
                )?
            {
                objects.insert(object_id.to_vec(), object_bytes);
                found = true;
            }
            if found {
                break;
            }
        }
    }

    Ok(objects)
}

pub(crate) fn resolve_objects_from_roots(
    roots: &[PathBuf],
    required: &BTreeSet<[u8; 48]>,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CliError> {
    resolve_objects_from_roots_with_budget(roots, required, ObjectRootBudget::default())
}

fn object_ids(objects: &BTreeMap<Vec<u8>, Vec<u8>>) -> BTreeSet<Vec<u8>> {
    objects.keys().cloned().collect()
}

fn discover_matching_repo(ctx: &RunContext, bundle_repo_id: &[u8]) -> Option<PathBuf> {
    let discovered = Repo::discover_repo(ctx.work_dir()).ok()??;
    let candidate = discovered
        .repo_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or(discovered.root);
    let config = read_repo_config(&candidate).ok()??;
    if config.repository.as_slice() != bundle_repo_id {
        return None;
    }
    validate_read_only(&candidate).ok()?;
    Some(candidate)
}

/// Verify a proof bundle without repository writes, locks, or network access.
pub fn verify(args: &ProofVerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let mut progress = pqvcs_cli_runtime::term::ProgressReporter::new(ctx);
    progress.phase("reading proof bundle...");
    let mut resolved_repo = args.repo.as_deref().map(|repo| ctx.resolve_external(repo));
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
    let mut auto_discovered_repo = false;
    if resolved_repo.is_none()
        && args.trust_anchors.is_empty()
        && !args.no_auto_repo
        && let Some(bundle_repo_id) = bundle
            .envelope
            .record(RecordKind::Repository)
            .and_then(|record| record.bytes(2))
        && let Some(discovered) = discover_matching_repo(ctx, bundle_repo_id)
    {
        resolved_repo = Some(discovered);
        auto_discovered_repo = true;
    }
    if let Some(repo) = &resolved_repo {
        if !auto_discovered_repo
            && let Some(config) = load_verify_repo_config(repo, refusal_ctx)?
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
        let initial_missing = missing_dependencies_with_capsule_index(
            &bundle.envelope,
            &bundle.capsule,
            &BTreeSet::new(),
        );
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
    let reported_evaluation_time = match args.evaluation_time {
        Some(ts) => Some(ts),
        None if warrant_present => Some(SystemClock.now()),
        None => None,
    };
    let evaluation_time = reported_evaluation_time.unwrap_or(0);
    let mut verdict = evaluate_decoded_verified_with_objects(
        &bundle.envelope,
        evaluation_time,
        &objects,
        &trust_anchors,
    );
    if matches!(verdict, ProofVerdict::Accepted(_))
        && (resolved_repo.is_some() || !effective_roots.is_empty())
    {
        let available = object_ids(&objects);
        let missing =
            missing_dependencies_with_capsule_index(&bundle.envelope, &bundle.capsule, &available);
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
                reported_evaluation_time,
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
            let warrant_window_hint = matches!(
                refusal.code,
                RefusalCode::AcwNotYetValid | RefusalCode::AcwExpired
            )
            .then(|| {
                let warrant = bundle.envelope.record(RecordKind::Warrant)?;
                let not_before = warrant.uint(W_NOT_BEFORE)?;
                let expiry = warrant.uint(W_EXPIRY)?;
                Some(if refusal.code == RefusalCode::AcwNotYetValid {
                    format!(
                        "warrant validity window is [{not_before}, {expiry}] ms (evaluated at {evaluation_time} ms); pass --evaluation-time within this window or reissue the warrant"
                    )
                } else {
                    format!(
                        "warrant validity window is [{not_before}, {expiry}] ms (evaluated at {evaluation_time} ms); pass --evaluation-time within this window to audit historically or reissue the warrant"
                    )
                })
            })
            .flatten();
            let next_action_detail = missing_trust_hint.or(warrant_window_hint.as_deref());
            Err(proof_output::verify_error(
                proof_output::format_verify_refusal_with_next_action_styled(
                    &refusal,
                    expected_scope,
                    None,
                    reported_evaluation_time,
                    version,
                    ctx.is_json(),
                    style,
                    next_action_detail,
                ),
                1,
                ctx.is_json(),
            ))
        }
        ProofVerdict::Incomplete(incomplete) => Err(proof_output::verify_error(
            proof_output::format_verify_incomplete_styled(
                &incomplete,
                reported_evaluation_time,
                version,
                ctx.is_json(),
                style,
            ),
            3,
            ctx.is_json(),
        )),
    }
}

impl clap::Args for ProofVerifyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Canonical `.ocp` proof bundle"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("repo").long("repo").value_name("REPO").help("Optional read-only repository path whose `.ord/signers` directory supplies trust anchors"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_auto_repo")
                .long("no-auto-repo")
                .help("Disable automatic enclosing `.ord` repository discovery"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("trust_anchors").long("trust-anchors").value_name("PATH").help("Explicit trusted signer public key file or directory (such as `.ord/signers`); repeatable"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("object_roots")
                .long("object-root")
                .value_name("PATH")
                .help("Explicit read-only content-addressed object root"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("witness_trust_anchors")
                .long("witness-trust-anchors")
                .value_name("PATH")
                .help("Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("evaluation_time")
                .long("evaluation-time")
                .value_name("EVALUATION_TIME")
                .help("Logical evaluation time for warrant predicates"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ProofVerifyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
            repo: pqvcs_cli_runtime::cli_args::take_opt(matches, "repo")?,
            no_auto_repo: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_auto_repo"),
            trust_anchors: pqvcs_cli_runtime::cli_args::take_vec(matches, "trust_anchors")?,
            object_roots: pqvcs_cli_runtime::cli_args::take_vec(matches, "object_roots")?,
            witness_trust_anchors: pqvcs_cli_runtime::cli_args::take_opt(
                matches,
                "witness_trust_anchors",
            )?,
            evaluation_time: pqvcs_cli_runtime::cli_args::take_opt(matches, "evaluation_time")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
