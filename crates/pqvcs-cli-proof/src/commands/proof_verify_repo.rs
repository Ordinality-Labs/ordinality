//! Trust-anchored offline `.ocp` change proof verification against a local repository.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_wire_proofs::change_proof::{
    evaluate_verified_with_objects, missing_dependencies, IncompleteProof, MissingDependency,
    PccRefusal, ProofEnvelope, ProofVerdict, RecordKind, RefusalCode, W_PRESENT,
};
use pqvcs_wire_proofs::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use super::proof_trust;
use super::proof_verify::{
    load_witness_trust_anchors, object_ids, resolve_objects_from_roots, validate_read_only,
};
use super::RunContext;
use crate::error::CliError;

/// Options for trust-anchored offline proof verification against a local repository.
#[derive(Debug, Clone, Default)]
pub struct RepoProofVerifyOptions<'a> {
    /// Explicit trusted signer public key files or directories (in addition to `.ord/signers`).
    pub trust_anchors: &'a [PathBuf],
    /// Optional pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
    pub witness_trust_anchors: Option<&'a Path>,
    /// Optional logical evaluation time for warrant predicates.
    pub evaluation_time: Option<u64>,
}

fn map_proof_error_to_pr_proof(err: CliError) -> CliError {
    match err {
        CliError::Proof(msg) => CliError::PrProof(msg),
        other => other,
    }
}

/// Decodes and cryptographically verifies an `.ocp` change proof bundle against
/// a local repository's `.ord/config`, `.ord/objects`, and `.ord/signers` using
/// the same fail-closed trust-anchored pipeline as `ord proof verify`.
pub fn verify_bundle_bytes_for_repo(
    repo_root: &Path,
    expected_repo_id: &[u8],
    bytes: &[u8],
    options: &RepoProofVerifyOptions<'_>,
    ctx: &RunContext,
) -> Result<ProofEnvelope, CliError> {
    let mut source = SliceBundleBytes::new(bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|err| CliError::PrProof(format!("invalid `.ocp` proof bundle: {err}")))?;

    if let Some(bundle_repo_id) = bundle
        .envelope
        .record(RecordKind::Repository)
        .and_then(|record| record.bytes(2))
        && bundle_repo_id != expected_repo_id
    {
        let refusal = PccRefusal::new(
            RefusalCode::PccRepositoryMismatch,
            "repository.repositoryId",
        );
        return Err(CliError::PrProof(format!(
            "refusing to attach unverified proof bundle: {refusal}"
        )));
    }

    let objects_dir = repo_root.join(".ord").join("objects");
    let effective_roots = match fs::metadata(&objects_dir) {
        Ok(_) => {
            validate_read_only(&objects_dir)?;
            vec![objects_dir]
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(source) => {
            return Err(CliError::Io {
                path: objects_dir,
                source,
            });
        }
    };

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

    let loaded_witness_anchors = match options.witness_trust_anchors {
        Some(path) => {
            let resolved = ctx.resolve_external(path);
            Some(load_witness_trust_anchors(&resolved).map_err(map_proof_error_to_pr_proof)?)
        }
        None => None,
    };
    let mut trust_anchors =
        proof_trust::load_verify_trust_anchors(options.trust_anchors, Some(repo_root), ctx)
            .map_err(|err| map_proof_error_to_pr_proof(err.into_cli_error()))?;
    if let Some(witness_anchors) = loaded_witness_anchors {
        trust_anchors = trust_anchors.with_witness_anchors(witness_anchors);
    }

    let warrant_present = bundle
        .envelope
        .record(RecordKind::Warrant)
        .and_then(|record| record.bool(W_PRESENT))
        .unwrap_or(false);
    let evaluation_time = options.evaluation_time.unwrap_or(0);
    let mut verdict =
        evaluate_verified_with_objects(bytes, evaluation_time, &objects, &trust_anchors);
    if matches!(verdict, ProofVerdict::Accepted(_))
        && warrant_present
        && options.evaluation_time.is_none()
    {
        verdict = ProofVerdict::Refused(PccRefusal::new(
            RefusalCode::AcwNotYetValid,
            "warrant.notBefore",
        ));
    }
    if matches!(verdict, ProofVerdict::Accepted(_)) {
        let available = object_ids(&objects);
        let missing = missing_dependencies(&bundle.envelope, &available);
        if !missing.is_empty() {
            verdict = ProofVerdict::Incomplete(IncompleteProof { missing });
        }
    }

    match verdict {
        ProofVerdict::Accepted(_) => Ok(bundle.envelope),
        ProofVerdict::Refused(refusal) => Err(CliError::PrProof(format!(
            "refusing to attach unverified proof bundle: {refusal}"
        ))),
        ProofVerdict::Incomplete(incomplete) => Err(CliError::PrProof(format!(
            "refusing to attach incomplete proof bundle ({} missing local object or dependency)",
            incomplete.missing.len()
        ))),
    }
}
