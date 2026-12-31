use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::{
    fs, BisectState, BisectStep, CliError, ObjectId, Repo, StepVerdict, MAX_STATE_BYTES,
    STATE_SCHEMA,
};

fn oid(seed: u8) -> ObjectId {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let bytes = Blob {
        content: vec![seed],
    }
    .encode()
    .unwrap();
    store.put(&bytes).unwrap()
}

#[test]
fn state_json_round_trip() {
    let state = BisectState {
        original_revision: oid(1),
        original_tree: oid(2),
        checked_out_tree: oid(3),
        bad: oid(4),
        good: vec![oid(5), oid(6)],
        skipped: vec![oid(7)],
        paths: vec!["crates/a/src/lib.rs".to_owned(), "crates/b".to_owned()],
        current: Some(oid(8)),
        culprit: None,
        steps: vec![
            BisectStep {
                revision: oid(5),
                verdict: StepVerdict::Good,
                exit_code: Some(0),
            },
            BisectStep {
                revision: oid(7),
                verdict: StepVerdict::Skip,
                exit_code: Some(125),
            },
            BisectStep {
                revision: oid(4),
                verdict: StepVerdict::Bad,
                exit_code: None,
            },
        ],
    };
    let rendered = state.to_json_string();
    assert!(rendered.contains(r#""paths":["crates/a/src/lib.rs","crates/b"]"#));
    let parsed = BisectState::from_json_str(&rendered).unwrap();
    assert_eq!(parsed, state);
    assert_eq!(
        parsed.path_segments(),
        vec![
            vec![
                b"crates".to_vec(),
                b"a".to_vec(),
                b"src".to_vec(),
                b"lib.rs".to_vec(),
            ],
            vec![b"crates".to_vec(), b"b".to_vec()],
        ]
    );
}

#[test]
fn legacy_state_without_or_null_paths_defaults_to_empty() {
    let orig = oid(1).render();
    let orig_tree = oid(2).render();
    let checked_tree = oid(3).render();
    let bad = oid(4).render();
    let good = oid(5).render();

    let legacy_missing = format!(
        r#"{{"schema":"{STATE_SCHEMA}","original_revision":"{orig}","original_tree":"{orig_tree}","checked_out_tree":"{checked_tree}","bad":"{bad}","good":["{good}"],"skipped":[],"current":null,"culprit":null,"steps":[]}}"#
    );
    let parsed_missing = BisectState::from_json_str(&legacy_missing).unwrap();
    assert!(parsed_missing.paths.is_empty());

    let legacy_null = format!(
        r#"{{"schema":"{STATE_SCHEMA}","original_revision":"{orig}","original_tree":"{orig_tree}","checked_out_tree":"{checked_tree}","bad":"{bad}","good":["{good}"],"skipped":[],"paths":null,"current":null,"culprit":null,"steps":[]}}"#
    );
    let parsed_null = BisectState::from_json_str(&legacy_null).unwrap();
    assert!(parsed_null.paths.is_empty());
}

#[test]
fn rejects_non_string_or_non_array_paths() {
    let orig = oid(1).render();
    let orig_tree = oid(2).render();
    let checked_tree = oid(3).render();
    let bad = oid(4).render();
    let good = oid(5).render();

    let bad_type = format!(
        r#"{{"schema":"{STATE_SCHEMA}","original_revision":"{orig}","original_tree":"{orig_tree}","checked_out_tree":"{checked_tree}","bad":"{bad}","good":["{good}"],"skipped":[],"paths":"crates/a","current":null,"culprit":null,"steps":[]}}"#
    );
    assert!(matches!(
        BisectState::from_json_str(&bad_type).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));

    let bad_elem = format!(
        r#"{{"schema":"{STATE_SCHEMA}","original_revision":"{orig}","original_tree":"{orig_tree}","checked_out_tree":"{checked_tree}","bad":"{bad}","good":["{good}"],"skipped":[],"paths":[42],"current":null,"culprit":null,"steps":[]}}"#
    );
    assert!(matches!(
        BisectState::from_json_str(&bad_elem).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));
}

#[test]
fn rejects_unknown_schema_version() {
    let bad = r#"{"schema":"pqvcs/bisect-state/v99"}"#;
    let err = BisectState::from_json_str(bad).unwrap_err();
    assert!(matches!(err, CliError::CorruptLocalMetadata { .. }));
    assert!(err.to_string().contains("unsupported bisect state schema"));
}

#[test]
fn rejects_corrupt_json() {
    let err = BisectState::from_json_str("{not valid json").unwrap_err();
    assert!(matches!(err, CliError::CorruptLocalMetadata { .. }));
    assert!(err.to_string().contains("corrupt bisect state file"));
}

#[test]
fn load_classifies_oversized_non_utf8_and_directory_as_corrupt_local_metadata() {
    let dir = pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("ord-bisect-state-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let repo = Repo::init(
        &dir,
        HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::keys::Profile::Default,
    )
    .unwrap();
    let path = BisectState::path(&repo);

    // Non-UTF-8 bytes.
    fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
    assert!(matches!(
        BisectState::load(&repo).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));

    // Oversized (>4 MiB).
    fs::write(&path, vec![b' '; (MAX_STATE_BYTES as usize) + 1]).unwrap();
    assert!(matches!(
        BisectState::load(&repo).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));
    BisectState::remove_force(&repo).unwrap();
    assert!(!path.exists());

    // Non-regular directory.
    fs::create_dir(&path).unwrap();
    assert!(matches!(
        BisectState::load(&repo).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));
    BisectState::remove_force(&repo).unwrap();
    assert!(!path.exists());

    drop(repo);
    let _ = fs::remove_dir_all(&dir);
}
