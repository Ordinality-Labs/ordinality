use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_wire_proofs::change_proof::{PccRefusal, ProofVersion, RefusalCode};

use super::{
    object_ids, proof_output, read_repo_config, resolve_objects_from_roots,
    resolve_objects_from_roots_with_budget, ObjectRootBudget, MAX_OBJECT_ROOT_FILES,
    MAX_REPO_CONFIG_BYTES,
};
use crate::error::CliError;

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
fn resolve_objects_probes_all_five_canonical_layouts() {
    let dir = TempDir::new("canonical-layouts");
    let bodies: [&[u8]; 5] = [
        b"flat",
        b"shard1",
        b"shard2",
        b"sha384-rest",
        b"prefix-rest",
    ];
    let mut required = BTreeSet::new();
    let mut ids = Vec::new();
    for (idx, body) in bodies.iter().enumerate() {
        let id = pqvcs_wire_proofs::change_proof::sha384(body);
        let hex_id = hex::encode(id);
        let prefix_1 = &hex_id[..2];
        let prefix_2 = &hex_id[2..4];
        let rest_94 = &hex_id[2..];
        let path = match idx {
            0 => dir.0.join(&hex_id),
            1 => dir.0.join(prefix_1).join(&hex_id),
            2 => dir.0.join(prefix_1).join(prefix_2).join(&hex_id),
            3 => dir.0.join("sha384").join(prefix_1).join(rest_94),
            _ => dir.0.join(prefix_1).join(rest_94),
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        required.insert(id);
        ids.push((id, *body));
    }

    let found = resolve_objects_from_roots(std::slice::from_ref(&dir.0), &required).unwrap();
    for (id, body) in ids {
        assert_eq!(found.get(id.as_slice()).map(Vec::as_slice), Some(body));
    }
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
fn resolve_objects_ignores_unrelated_files_and_does_not_open_them() {
    let dir = TempDir::new("unrelated-ignored");
    let id1 = write_object(&dir.0, b"one");
    let id2 = write_object(&dir.0, b"two");
    let required = BTreeSet::from([id1, id2]);
    fs::write(dir.0.join("notes.txt"), b"x").unwrap();
    // Oversized unrelated file that would fail max_file_bytes if opened.
    let unrelated_oversized = pqvcs_wire_proofs::change_proof::sha384(b"unrelated-oversized");
    fs::write(dir.0.join(hex::encode(unrelated_oversized)), vec![b'z'; 64]).unwrap();
    #[cfg(unix)]
    {
        // Unrelated FIFO whose name is a valid 96-hex object ID would fail or block if opened.
        let unrelated_fifo_id = pqvcs_wire_proofs::change_proof::sha384(b"unrelated-fifo");
        crate::mkfifo_for_test(&dir.0.join(hex::encode(unrelated_fifo_id)), "0600");
    }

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

    // When a required object is absent, unrelated files must neither count against
    // max_files nor trigger a recursive walk.
    let missing_id = pqvcs_wire_proofs::change_proof::sha384(b"missing");
    let missing_found = resolve_objects_from_roots_with_budget(
        std::slice::from_ref(&dir.0),
        &BTreeSet::from([missing_id]),
        ObjectRootBudget {
            max_file_bytes: 16,
            max_files: 2,
            max_total_bytes: 64,
        },
    )
    .unwrap();
    assert!(missing_found.is_empty());
}

#[test]
fn resolve_objects_succeeds_and_reports_missing_above_4096_unrelated_files() {
    let dir = TempDir::new("over-4096-unrelated");
    let target = write_object(&dir.0, b"required-proof-object");
    let unrelated_count = MAX_OBJECT_ROOT_FILES.saturating_add(32);
    for idx in 0..unrelated_count {
        let name = format!("unrelated-{idx:05}");
        fs::write(dir.0.join(name), b"u").unwrap();
    }

    let found = resolve_objects_from_roots(std::slice::from_ref(&dir.0), &BTreeSet::from([target]))
        .unwrap();
    assert_eq!(
        found.get(target.as_slice()).map(Vec::as_slice),
        Some(b"required-proof-object".as_slice())
    );

    let missing_id = pqvcs_wire_proofs::change_proof::sha384(b"absent-object");
    let missing =
        resolve_objects_from_roots(std::slice::from_ref(&dir.0), &BTreeSet::from([missing_id]))
            .unwrap();
    assert!(missing.is_empty());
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

    use super::{load_witness_trust_anchors, read_object_root_file};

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
