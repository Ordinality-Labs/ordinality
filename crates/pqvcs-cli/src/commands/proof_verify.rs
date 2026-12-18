//! Offline proof verification command.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_server_core::change_proof::{
    evaluate_at, missing_dependencies, sha384, IncompleteProof, PccRefusal, ProofVerdict,
    RecordKind, RefusalCode,
};
use pqvcs_server_core::offline_bundle::{
    read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
};

use super::proof_output;
use crate::error::CliError;
use crate::repo::Config;

/// Arguments for the proof verifier.
#[derive(Debug, Args)]
pub struct ProofVerifyArgs {
    /// Canonical .ocp proof bundle.
    pub path: PathBuf,
    /// Optional read-only repository path.
    #[arg(long = "repo")]
    pub repo: Option<PathBuf>,
    /// Explicit read-only content-addressed object root.
    #[arg(long = "object-root", value_name = "PATH")]
    pub object_roots: Vec<PathBuf>,
    /// Logical evaluation time for warrant predicates.
    #[arg(long)]
    pub evaluation_time: Option<u64>,
    /// Emit the stable JSON result projection.
    #[arg(long)]
    pub json: bool,
}

const MAX_OBJECT_ROOT_FILE_BYTES: u64 = 256 << 20;
const MAX_REPO_CONFIG_BYTES: u64 = 4096;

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
    let config_path = repo.join(".sor").join("config");
    let file = match fs::File::open(&config_path) {
        Ok(file) => file,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(CliError::Io {
                path: config_path,
                source,
            });
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_REPO_CONFIG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: config_path,
            source,
        })?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_REPO_CONFIG_BYTES) {
        return Err(CliError::Config {
            key: "config".to_owned(),
            value: "too large".to_owned(),
        });
    }
    Config::parse(&bytes).map(Some)
}

fn read_object_root_file(path: &Path) -> Result<Vec<u8>, CliError> {
    let file = fs::File::open(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if file
        .metadata()
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len()
        > MAX_OBJECT_ROOT_FILE_BYTES
    {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidData),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_OBJECT_ROOT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_OBJECT_ROOT_FILE_BYTES) {
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidData),
        });
    }
    Ok(bytes)
}

fn parse_hex_object_id(hex_str: &str) -> Option<Vec<u8>> {
    if hex_str.len() != 96 || !hex_str.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut object_id = Vec::with_capacity(48);
    let (pairs, _) = hex_str.as_bytes().as_chunks::<2>();
    for &[high_byte, low_byte] in pairs {
        let high = (high_byte as char).to_digit(16)?;
        let low = (low_byte as char).to_digit(16)?;
        object_id.push(((high << 4) | low) as u8);
    }
    Some(object_id)
}

fn candidate_object_id(path: &Path) -> Option<Vec<u8>> {
    let name = path.file_name()?.to_str()?;
    if name.len() == 96 {
        return parse_hex_object_id(name);
    }
    if name.len() == 94 {
        let shard = path.parent()?.file_name()?.to_str()?;
        if shard.len() == 2 {
            let mut full = String::with_capacity(96);
            full.push_str(shard);
            full.push_str(name);
            return parse_hex_object_id(&full);
        }
    }
    None
}

fn object_ids_from_roots(roots: &[PathBuf]) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut ids = BTreeSet::new();
    let mut pending = roots.to_vec();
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
            let metadata = entry.metadata().map_err(|source| CliError::Io {
                path: child.clone(),
                source,
            })?;
            if metadata.is_dir() {
                pending.push(child);
            } else if metadata.is_file() {
                if let Some(object_id) = candidate_object_id(&child) {
                    let object_bytes = read_object_root_file(&child)?;
                    if sha384(&object_bytes).as_slice() == object_id.as_slice() {
                        ids.insert(object_id);
                    }
                }
            }
        }
    }
    Ok(ids)
}

/// Verify a proof bundle without repository writes, locks, network, or clock access.
pub fn verify(args: &ProofVerifyArgs) -> Result<(), CliError> {
    if let Some(repo) = &args.repo {
        validate_read_only(repo)?;
    }
    for root in &args.object_roots {
        validate_read_only(root)?;
    }
    let bytes = fs::read(&args.path).map_err(|source| CliError::Io {
        path: args.path.clone(),
        source,
    })?;
    let mut source = SliceBundleBytes::new(&bytes);
    let bundle =
        read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).map_err(|_| {
            let refusal = PccRefusal::new(RefusalCode::PccCapsuleMismatch, "envelope.bytes");
            proof_output::verify_error(
                proof_output::format_verify_refusal(&refusal, args.evaluation_time, args.json),
                1,
            )
        })?;

    let mut effective_roots = args.object_roots.clone();
    if let Some(repo) = &args.repo {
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
                            args.evaluation_time,
                            args.json,
                        ),
                        1,
                    ));
                }
            }
        }
        let objects_dir = repo.join(".sor").join("objects");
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

    if args.repo.is_some() || !effective_roots.is_empty() {
        let available = object_ids_from_roots(&effective_roots)?;
        let missing = missing_dependencies(&bundle.envelope, &available);
        if !missing.is_empty() {
            let output = proof_output::format_verify_incomplete(
                &IncompleteProof { missing },
                args.evaluation_time,
                args.json,
            );
            return Err(proof_output::verify_error(output, 2));
        }
    }

    match evaluate_at(&bytes, args.evaluation_time) {
        ProofVerdict::Accepted(proof) => {
            let output = proof_output::format_verify_accepted(
                &proof.digests,
                args.evaluation_time,
                args.json,
            );
            print!("{output}");
            Ok(())
        }
        ProofVerdict::Refused(refusal) => Err(proof_output::verify_error(
            proof_output::format_verify_refusal(&refusal, args.evaluation_time, args.json),
            1,
        )),
        ProofVerdict::Incomplete(incomplete) => Err(proof_output::verify_error(
            proof_output::format_verify_incomplete(&incomplete, args.evaluation_time, args.json),
            2,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_verify_output_shape_is_stable() {
        let refusal = PccRefusal::new(RefusalCode::PccSchemaUnsupported, "header.schema");
        let output = proof_output::format_verify_refusal(&refusal, None, true);
        assert!(output.contains("pqvcs/proof-refusal/v1"));
        assert!(output.contains("ERR_PCC_SCHEMA_UNSUPPORTED"));
        assert!(output.ends_with('\n'));
    }

    #[test]
    fn candidate_object_id_accepts_flat_and_sharded_layouts() {
        let digest = sha384(b"hello");
        let hex_digest = hex::encode(digest);
        let flat = PathBuf::from("/tmp/root").join(&hex_digest);
        assert_eq!(candidate_object_id(&flat), Some(digest.to_vec()));

        let (shard, rest) = hex_digest.split_at(2);
        let sharded = PathBuf::from("/tmp/repo/.sor/objects/sha384")
            .join(shard)
            .join(rest);
        assert_eq!(candidate_object_id(&sharded), Some(digest.to_vec()));
    }
}
