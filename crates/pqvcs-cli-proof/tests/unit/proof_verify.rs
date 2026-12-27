use pqvcs_cli_core::error::CliError;
use pqvcs_cli_proof::commands::proof_output;
use pqvcs_cli_proof::commands::proof_verify::{
    candidate_object_id, object_ids, read_repo_config, resolve_objects_from_roots_with_budget,
    ObjectRootBudget, MAX_REPO_CONFIG_BYTES,
};
#[cfg(unix)]
use pqvcs_cli_proof::commands::proof_verify::{load_witness_trust_anchors, read_object_root_file};
use pqvcs_wire::sha384;
use pqvcs_wire_proofs::change_proof::{PccRefusal, ProofVersion, RefusalCode};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = pqvcs_cli_core::test_tmp::temp_root()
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
    assert!(output.contains("\"schema\":\"ordinality.cli.v1\""));
    assert!(output.contains("\"ok\":false"));
    assert!(output.contains("\"kind\":\"proof_refused\""));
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
    pqvcs_cli_core::mkfifo_for_test(&fifo, "0600");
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
    pqvcs_cli_core::mkfifo_for_test(&cfg, "0600");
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
