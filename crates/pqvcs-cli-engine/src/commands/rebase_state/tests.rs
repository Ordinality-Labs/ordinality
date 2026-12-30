use std::fs;

use pqvcs_kernel::hash::HashAlgorithm;

use super::{load_state_optional, remove_state_force, state_path, MAX_STATE_BYTES};
use crate::error::CliError;
use crate::repo::Repo;

#[test]
fn load_and_remove_force_handle_corrupt_oversized_directory_and_symlink() {
    let dir = pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("ord-rebase-state-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let repo = Repo::init(
        &dir,
        HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::keys::Profile::Default,
    )
    .unwrap();
    let path = state_path(&repo);

    // Non-UTF-8 bytes.
    fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
    assert!(matches!(
        load_state_optional(&repo).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));

    // Oversized (>4 MiB).
    fs::write(&path, vec![b' '; (MAX_STATE_BYTES as usize) + 1]).unwrap();
    assert!(matches!(
        load_state_optional(&repo).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));
    remove_state_force(&repo).unwrap();
    assert!(!path.exists());

    // Non-regular directory.
    fs::create_dir(&path).unwrap();
    fs::write(path.join("nested"), b"data").unwrap();
    assert!(matches!(
        load_state_optional(&repo).unwrap_err(),
        CliError::CorruptLocalMetadata { .. }
    ));
    remove_state_force(&repo).unwrap();
    assert!(!path.exists());

    // Symlink to external file: must be rejected on load and unlinked without deleting target.
    #[cfg(unix)]
    {
        let outside = dir.join("outside-target.txt");
        fs::write(&outside, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(matches!(
            load_state_optional(&repo).unwrap_err(),
            CliError::CorruptLocalMetadata { .. }
        ));
        remove_state_force(&repo).unwrap();
        assert!(fs::symlink_metadata(&path).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"keep-me");
    }

    // Idempotent when absent.
    remove_state_force(&repo).unwrap();

    drop(repo);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rebase_state_round_trips_no_reuse_resolutions_and_defaults_false_when_omitted() {
    use std::collections::{HashMap, VecDeque};

    use pqvcs_kernel::hash::ObjectId;

    use super::{parse_state_str, save_state, RebaseState, REBASE_STATE_SCHEMA};

    let dir = pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("ord-rebase-state-no-reuse-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let repo = Repo::init(
        &dir,
        HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::keys::Profile::Default,
    )
    .unwrap();

    let oid1 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"view-1");
    let oid2 = ObjectId::of_encoded(HashAlgorithm::Sha384, b"head-1");

    // 1. Round-trip with `no_reuse_resolutions: true`.
    let state_true = RebaseState {
        original_view_id: oid1.clone(),
        current_head: oid2.clone(),
        had_commit_step: false,
        trailing_empty_wc: None,
        rewritten: HashMap::new(),
        created: Vec::new(),
        remaining: VecDeque::new(),
        no_reuse_resolutions: true,
    };
    save_state(&repo, &state_true).unwrap();
    let raw_true = fs::read_to_string(state_path(&repo)).unwrap();
    assert!(
        raw_true.contains("no_reuse_resolutions=true\n"),
        "expected no_reuse_resolutions=true in saved state:\n{raw_true}"
    );
    let loaded_true = load_state_optional(&repo).unwrap().unwrap();
    assert!(loaded_true.no_reuse_resolutions);

    // 2. Round-trip with `no_reuse_resolutions: false` omits the key.
    let state_false = RebaseState {
        no_reuse_resolutions: false,
        ..state_true
    };
    save_state(&repo, &state_false).unwrap();
    let raw_false = fs::read_to_string(state_path(&repo)).unwrap();
    assert!(
        !raw_false.contains("no_reuse_resolutions="),
        "expected no_reuse_resolutions to be omitted when false:\n{raw_false}"
    );
    let loaded_false = load_state_optional(&repo).unwrap().unwrap();
    assert!(!loaded_false.no_reuse_resolutions);

    // 3. Legacy v1 payload without `no_reuse_resolutions` parses cleanly and defaults to false.
    let legacy = format!(
        "schema={REBASE_STATE_SCHEMA}\noriginal_view={}\ncurrent_head={}\nhad_commit_step=false\n",
        oid1.render(),
        oid2.render(),
    );
    let parsed_legacy = parse_state_str(&state_path(&repo), &legacy).unwrap();
    assert!(!parsed_legacy.no_reuse_resolutions);

    drop(repo);
    let _ = fs::remove_dir_all(&dir);
}
