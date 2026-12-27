use pqvcs_cli_proof::commands::proof_create::{validate_output_target, write_atomic};
use pqvcs_kernel::history::ChangeId;
use std::fs;
use std::path::PathBuf;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = pqvcs_cli_core::test_tmp::temp_root().join(format!(
        "pqvcs-proof-create-{label}-{}",
        hex::encode(ChangeId::random().unwrap().0)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn write_atomic_reuses_identical_warrant_and_rejects_mismatched_bytes() {
    let dir = unique_temp_dir("warrant-reuse");
    let warrant_path = dir.join("warrant.acw");
    let bytes = b"canonical-warrant-bytes";

    write_atomic(&warrant_path, bytes, true).unwrap();
    // Reusing an existing matching warrant file succeeds without error.
    write_atomic(&warrant_path, bytes, true).unwrap();
    assert_eq!(fs::read(&warrant_path).unwrap(), bytes);

    // Existing file with differing bytes is still rejected.
    let err = write_atomic(&warrant_path, b"different-warrant-bytes", true).unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");

    // Non-idempotent writes (proof bundles) reject even identical bytes.
    let err = write_atomic(&warrant_path, bytes, false).unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn validate_output_target_rejects_existing_file_and_allows_missing() {
    let dir = unique_temp_dir("output-target");
    let missing = dir.join("nested").join("proof.ocp");
    validate_output_target(&missing).unwrap();

    let existing = dir.join("existing.ocp");
    fs::write(&existing, b"existing").unwrap();
    let err = validate_output_target(&existing).unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}
