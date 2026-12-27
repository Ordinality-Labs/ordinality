//! `ord proof protect`: compose an offline protected v2 proof.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Args;
use pqvcs_wire_proofs::change_proof::PCC_V2_MAX_BYTES;

use super::proof_trust;
use super::RunContext;
use crate::json;
use crate::protected_compose::{compose_protected_v2, ProtectedComposeInput};
use crate::CliError;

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

fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, CliError> {
    proof_trust::read_bounded_with_limit_message(
        path,
        PCC_V2_MAX_BYTES as u64,
        what,
        "exceeds the protected proof input byte limit",
    )
}

/// Compose a protected proof without network access or repository mutation.
pub fn protect(args: &ProofProtectArgs, ctx: &RunContext) -> Result<(), CliError> {
    let trust_anchors =
        proof_trust::load_required_trust_anchors(&args.trust_anchors, args.repo.as_deref(), ctx)?;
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
    if ctx.is_json() {
        let output_str = output_path.display().to_string();
        let byte_len = u64::try_from(protected.len()).unwrap_or(u64::MAX);
        json::print_success_stream(ctx, "proof protect", |w| {
            w.object(|obj| {
                obj.field_str("output", &output_str);
                obj.field_u64("bytes", byte_len);
                obj.field_u64("evaluation_time", args.evaluation_time);
                obj.field_bool("strict_witness", !args.non_strict_witness);
            });
        })?;
    } else {
        ctx.print_human("protected proof written\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::proof_trust::read_bounded_limit;
    use super::*;
    use std::io;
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
        use super::proof_trust::{load_required_trust_anchors, load_trust_anchor_path};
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
        let err = load_required_trust_anchors(&args.trust_anchors, args.repo.as_deref(), &ctx)
            .unwrap_err();
        assert!(
            matches!(err, CliError::Proof(ref msg) if msg.contains("must not be a symlink")),
            "unexpected error: {err}"
        );
    }
}
