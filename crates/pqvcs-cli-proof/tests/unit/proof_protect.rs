use pqvcs_cli_core::error::CliError;
#[cfg(unix)]
use pqvcs_cli_engine::commands::RunContext;
#[cfg(unix)]
use pqvcs_cli_proof::commands::proof_protect::{read_bounded, ProofProtectArgs};
use pqvcs_cli_proof::commands::proof_trust::read_bounded_limit;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!(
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
    use pqvcs_cli_proof::commands::proof_trust::{
        load_required_trust_anchors, load_trust_anchor_path,
    };
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("unix-nonregular");
    let regular = dir.0.join("regular.bin");
    fs::write(&regular, b"regular").unwrap();

    let fifo = dir.0.join("input.fifo");
    pqvcs_cli_core::mkfifo_for_test(&fifo, "0600");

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
    pqvcs_cli_core::mkfifo_for_test(&anchor_dir.join("entry.fifo"), "0600");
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
    let err =
        load_required_trust_anchors(&args.trust_anchors, args.repo.as_deref(), &ctx).unwrap_err();
    assert!(
        matches!(err, CliError::Proof(ref msg) if msg.contains("must not be a symlink")),
        "unexpected error: {err}"
    );
}
