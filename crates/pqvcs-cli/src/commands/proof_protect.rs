//! `ord proof protect`: compose an offline protected v2 proof.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Args;
use pqvcs_kernel::crypto::{verify_signature, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_wire::change_proof::{
    ProofSignatureVerifier, ProofTrustAnchors, SignatureVerificationRefusal, TrustedProofKey,
    PCC_V2_MAX_BYTES,
};

use super::RunContext;
use crate::protected_compose::{compose_protected_v2, ProtectedComposeInput};
use crate::CliError;

const MAX_TRUST_ANCHOR_FILE_BYTES: u64 = 65_536;

/// Arguments of `ord proof protect`.
#[derive(Debug, Args)]
pub struct ProofProtectArgs {
    /// Verified canonical v1 proof produced by `ord proof create`.
    pub proof: PathBuf,
    /// Canonical witness evidence descriptor (`witnessevidence/v1`).
    #[arg(long)]
    pub descriptor: PathBuf,
    /// Canonical witness/intake reconciliation state.
    #[arg(long)]
    pub reconciliation: PathBuf,
    /// Explicit logical evaluation time in milliseconds.
    #[arg(long)]
    pub evaluation_time: u64,
    /// Content-addressed evidence object root; repeat for disjoint roots.
    #[arg(long = "object-root")]
    pub object_roots: Vec<PathBuf>,
    /// Explicit trusted signer public key file or directory (such as `.ord/signers`); repeatable.
    #[arg(long = "trust-anchors", value_name = "PATH")]
    pub trust_anchors: Vec<PathBuf>,
    /// Optional read-only repository path whose `.ord/signers` directory supplies trust anchors.
    #[arg(long = "repo", value_name = "PATH")]
    pub repo: Option<PathBuf>,
    /// Output path for the protected v2 proof; must not already exist.
    #[arg(long)]
    pub output: PathBuf,
    /// Pinned witness trust anchors file (`pqvcs/witness-trust-anchors/v1`).
    #[arg(long = "witness-trust-anchors", value_name = "PATH")]
    pub witness_trust_anchors: Option<PathBuf>,
    /// Compose non-strict protected evidence when policy permits it.
    #[arg(long)]
    pub non_strict_witness: bool,
}

#[derive(Debug)]
struct KernelProofSignatureVerifier;

impl ProofSignatureVerifier for KernelProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key_bytes: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        let alg = SigAlgorithm::from_id(algorithm)
            .ok_or(SignatureVerificationRefusal::UnsupportedAlgorithm)?;
        let pk = PublicKey::from_encoded(alg, public_key_bytes)
            .map_err(|_| SignatureVerificationRefusal::Malformed)?;
        let sig = Signature::new(alg, signature.to_vec());
        verify_signature(&pk, payload, &sig).map_err(|_| SignatureVerificationRefusal::Invalid)
    }
}

fn read_bounded_limit(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>, CliError> {
    let file = File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > limit) {
        return Err(CliError::Proof(format!(
            "{what} exceeds the input byte limit"
        )));
    }
    Ok(bytes)
}

fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, CliError> {
    let file = File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take((PCC_V2_MAX_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > PCC_V2_MAX_BYTES {
        return Err(CliError::Proof(format!(
            "{what} exceeds the protected proof input byte limit"
        )));
    }
    Ok(bytes)
}

fn load_trust_anchor_file(path: &Path) -> Result<TrustedProofKey, CliError> {
    let bytes = read_bounded_limit(path, MAX_TRUST_ANCHOR_FILE_BYTES, "trust anchor file")?;
    let pk_file = PublicKeyFile::decode(&bytes).map_err(|error| {
        CliError::Proof(format!(
            "invalid trust anchor file {}: {error}",
            path.display()
        ))
    })?;
    let alg = pk_file.key.alg().id().to_vec();
    let pk = pk_file.key.encode();
    TrustedProofKey::new(alg, pk).map_err(|error| {
        CliError::Proof(format!(
            "invalid trust anchor key in {}: {} at {}",
            path.display(),
            error.code_str(),
            error.field
        ))
    })
}

fn load_trust_anchor_path(path: &Path, keys: &mut Vec<TrustedProofKey>) -> Result<(), CliError> {
    let metadata = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.is_file() {
        keys.push(load_trust_anchor_file(path)?);
        return Ok(());
    }
    if metadata.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(path)
            .map_err(|source| CliError::Io {
                path: path.to_path_buf(),
                source,
            })?
            .map(|entry| {
                entry.map(|e| e.path()).map_err(|source| CliError::Io {
                    path: path.to_path_buf(),
                    source,
                })
            })
            .collect::<Result<_, _>>()?;
        entries.sort();
        for entry in entries {
            let entry_meta = fs::metadata(&entry).map_err(|source| CliError::Io {
                path: entry.clone(),
                source,
            })?;
            if entry_meta.is_file() {
                keys.push(load_trust_anchor_file(&entry)?);
            }
        }
        return Ok(());
    }
    Err(CliError::Proof(format!(
        "trust anchor path {} is neither a file nor a directory",
        path.display()
    )))
}

fn load_trust_anchors(
    args: &ProofProtectArgs,
    ctx: &RunContext,
) -> Result<ProofTrustAnchors, CliError> {
    if args.trust_anchors.is_empty() && args.repo.is_none() {
        return Err(CliError::Proof(
            "trust anchors are required: pass --trust-anchors <PATH> or --repo <PATH>".to_owned(),
        ));
    }
    let mut keys = Vec::new();
    for anchor_path in &args.trust_anchors {
        let resolved = ctx.resolve_external(anchor_path);
        load_trust_anchor_path(&resolved, &mut keys)?;
    }
    if let Some(repo) = &args.repo {
        let signers_dir = ctx.resolve_external(repo).join(".ord").join("signers");
        let meta = fs::metadata(&signers_dir).map_err(|source| CliError::Io {
            path: signers_dir.clone(),
            source,
        })?;
        if !meta.is_dir() {
            return Err(CliError::Proof(format!(
                "repository trust store {} is not a directory",
                signers_dir.display()
            )));
        }
        load_trust_anchor_path(&signers_dir, &mut keys)?;
    }
    if keys.is_empty() {
        return Err(CliError::Proof(
            "trust anchors are empty; at least one trusted signer public key is required"
                .to_owned(),
        ));
    }
    let anchors = ProofTrustAnchors::new(keys).map_err(|error| {
        CliError::Proof(format!(
            "trust anchors rejected: {} at {}",
            error.code_str(),
            error.field
        ))
    })?;
    Ok(anchors.with_verifier(Arc::new(KernelProofSignatureVerifier)))
}

/// Compose a protected proof without network access or repository mutation.
pub fn protect(args: &ProofProtectArgs, ctx: &RunContext) -> Result<(), CliError> {
    let trust_anchors = load_trust_anchors(args, ctx)?;
    let proof_path = ctx.resolve_external(&args.proof);
    let descriptor_path = ctx.resolve_external(&args.descriptor);
    let reconciliation_path = ctx.resolve_external(&args.reconciliation);
    let output_path = ctx.resolve_external(&args.output);
    let object_roots: Vec<PathBuf> = args
        .object_roots
        .iter()
        .map(|root| ctx.resolve_external(root))
        .collect();

    let v1 = read_bounded(&proof_path, "source proof")?;
    let descriptor = read_bounded(&descriptor_path, "witness evidence descriptor")?;
    let reconciliation = read_bounded(&reconciliation_path, "reconciliation state")?;
    let objects = super::proof_verify::objects_from_roots(&object_roots)?;
    let witness_anchors = match &args.witness_trust_anchors {
        Some(path) => {
            let resolved = ctx.resolve_external(path);
            Some(super::proof_verify::load_witness_trust_anchors(&resolved)?)
        }
        None => None,
    };
    let protected = compose_protected_v2(
        ProtectedComposeInput {
            v1_proof: &v1,
            witness_descriptor: &descriptor,
            reconciliation: &reconciliation,
            witness_trust_anchors: witness_anchors.as_ref(),
            evaluation_time: args.evaluation_time,
            strict_witness: !args.non_strict_witness,
        },
        &objects,
        &trust_anchors,
    )
    .map_err(CliError::Proof)?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
        .map_err(|source| CliError::Io {
            path: output_path.clone(),
            source,
        })?;
    output
        .write_all(&protected)
        .map_err(|source| CliError::Io {
            path: output_path.clone(),
            source,
        })?;
    output.sync_all().map_err(|source| CliError::Io {
        path: output_path,
        source,
    })?;
    println!("protected proof written");
    Ok(())
}
