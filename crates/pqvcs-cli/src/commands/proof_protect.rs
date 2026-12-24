//! `ord proof protect`: compose an offline protected v2 proof.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Args;
use pqvcs_kernel::crypto::{verify_signature, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_kernel::regular_file::{self, BoundedFile};
use pqvcs_wire_proofs::change_proof::{
    ProofSignatureVerifier, ProofTrustAnchors, SignatureVerificationRefusal, TrustedProofKey,
    PCC_V2_MAX_BYTES,
};

use super::RunContext;
use crate::json::{self, Json};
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
    #[arg(short = 'o', long, value_name = "PATH")]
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
    read_bounded_with_limit_message(path, limit, what, "exceeds the input byte limit")
}

fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, CliError> {
    read_bounded_with_limit_message(
        path,
        PCC_V2_MAX_BYTES as u64,
        what,
        "exceeds the protected proof input byte limit",
    )
}

fn read_bounded_with_limit_message(
    path: &Path,
    limit: u64,
    what: &str,
    too_large_detail: &str,
) -> Result<Vec<u8>, CliError> {
    match regular_file::read_bounded(path, limit) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::NotFound) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::from(io::ErrorKind::NotFound),
        }),
        Ok(BoundedFile::NotRegular) => Err(CliError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{what} is not a regular file"),
            ),
        }),
        Ok(BoundedFile::TooLarge) => Err(CliError::Proof(format!("{what} {too_large_detail}"))),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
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
    let metadata = fs::symlink_metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        return Err(CliError::Proof(format!(
            "trust anchor path {} must not be a symlink",
            path.display()
        )));
    }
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
            let entry_meta = fs::symlink_metadata(&entry).map_err(|source| CliError::Io {
                path: entry.clone(),
                source,
            })?;
            if entry_meta.file_type().is_symlink() {
                return Err(CliError::Proof(format!(
                    "trust anchor entry {} must not be a symlink",
                    entry.display()
                )));
            }
            if !entry_meta.is_file() {
                return Err(CliError::Proof(format!(
                    "trust anchor entry {} is not a regular file",
                    entry.display()
                )));
            }
            keys.push(load_trust_anchor_file(&entry)?);
        }
        return Ok(());
    }
    Err(CliError::Proof(format!(
        "trust anchor path {} is neither a regular file nor a directory",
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
        let ord_dir = ctx.resolve_external(repo).join(".ord");
        let ord_meta = fs::symlink_metadata(&ord_dir).map_err(|source| CliError::Io {
            path: ord_dir.clone(),
            source,
        })?;
        if ord_meta.file_type().is_symlink() {
            return Err(CliError::Proof(format!(
                "repository metadata directory {} must not be a symlink",
                ord_dir.display()
            )));
        }
        if !ord_meta.is_dir() {
            return Err(CliError::Proof(format!(
                "repository metadata directory {} is not a directory",
                ord_dir.display()
            )));
        }
        let signers_dir = ord_dir.join("signers");
        let meta = fs::symlink_metadata(&signers_dir).map_err(|source| CliError::Io {
            path: signers_dir.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(CliError::Proof(format!(
                "repository trust store {} must not be a symlink",
                signers_dir.display()
            )));
        }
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
        path: output_path.clone(),
        source,
    })?;
    if ctx.json() {
        let body = json::success(
            "proof protect",
            Json::Object(vec![
                ("output", Json::text(output_path.display().to_string())),
                (
                    "bytes",
                    Json::Number(u64::try_from(protected.len()).unwrap_or(u64::MAX)),
                ),
                ("evaluation_time", Json::Number(args.evaluation_time)),
                ("strict_witness", Json::Bool(!args.non_strict_witness)),
            ]),
        );
        crate::term::print_direct(&body)?;
    } else {
        crate::term::print_human("protected proof written\n", ctx.presentation())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = crate::test_tmp::temp_root().join(format!(
                "pqvcs-proof-protect-{}-{label}-{id}",
                std::process::id()
            ));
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

    #[test]
    fn read_bounded_rejects_oversized_and_missing_files() {
        let dir = TempDir::new("bounded");
        let missing = dir.0.join("missing");
        assert!(matches!(
            read_bounded_limit(&missing, 16, "test file"),
            Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
        ));

        let oversized = dir.0.join("oversized");
        fs::write(&oversized, vec![b'a'; 17]).unwrap();
        let err = read_bounded_limit(&oversized, 16, "trust anchor file").unwrap_err();
        assert!(
            matches!(err, CliError::Proof(ref msg) if msg == "trust anchor file exceeds the input byte limit"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_and_trust_anchors_reject_fifos_and_symlinks_without_blocking() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("unix-nonregular");
        let regular = dir.0.join("regular.bin");
        fs::write(&regular, b"regular").unwrap();

        let fifo = dir.0.join("input.fifo");
        crate::mkfifo_for_test(&fifo, "0600");

        assert!(matches!(
            read_bounded(&fifo, "source proof"),
            Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            read_bounded_limit(&fifo, 64, "trust anchor file"),
            Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));

        let link = dir.0.join("regular.link");
        symlink(&regular, &link).unwrap();
        assert!(matches!(
            read_bounded(&link, "source proof"),
            Err(CliError::Io { source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));

        // Direct symlink trust-anchor path is rejected.
        let mut keys = Vec::new();
        let err = load_trust_anchor_path(&link, &mut keys).unwrap_err();
        assert!(
            matches!(err, CliError::Proof(ref msg) if msg.contains("must not be a symlink")),
            "unexpected error: {err}"
        );

        // Symlinked entry inside a trust-anchor directory is rejected.
        let anchor_dir = dir.0.join("anchors");
        fs::create_dir(&anchor_dir).unwrap();
        symlink(&regular, anchor_dir.join("linked.pub")).unwrap();
        let err = load_trust_anchor_path(&anchor_dir, &mut keys).unwrap_err();
        assert!(
            matches!(err, CliError::Proof(ref msg) if msg.contains("must not be a symlink")),
            "unexpected error: {err}"
        );
        fs::remove_file(anchor_dir.join("linked.pub")).unwrap();

        // FIFO entry inside a trust-anchor directory is rejected without blocking.
        crate::mkfifo_for_test(&anchor_dir.join("entry.fifo"), "0600");
        let err = load_trust_anchor_path(&anchor_dir, &mut keys).unwrap_err();
        assert!(
            matches!(err, CliError::Proof(ref msg) if msg.contains("not a regular file")),
            "unexpected error: {err}"
        );

        // Symlinked `.ord/signers` in `--repo` is rejected.
        let repo_dir = dir.0.join("repo");
        fs::create_dir_all(repo_dir.join(".ord")).unwrap();
        let external_dir = dir.0.join("external-signers");
        fs::create_dir(&external_dir).unwrap();
        symlink(&external_dir, repo_dir.join(".ord").join("signers")).unwrap();
        let args = ProofProtectArgs {
            proof: regular.clone(),
            descriptor: regular.clone(),
            reconciliation: regular,
            evaluation_time: 1,
            object_roots: Vec::new(),
            trust_anchors: Vec::new(),
            repo: Some(repo_dir),
            output: dir.0.join("out.ocp"),
            witness_trust_anchors: None,
            non_strict_witness: false,
        };
        let ctx = RunContext::resolve_from(&dir.0, &[], None).unwrap();
        let err = load_trust_anchors(&args, &ctx).unwrap_err();
        assert!(
            matches!(err, CliError::Proof(ref msg) if msg.contains("must not be a symlink")),
            "unexpected error: {err}"
        );
    }
}
