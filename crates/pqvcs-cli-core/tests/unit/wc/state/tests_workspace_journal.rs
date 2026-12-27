use std::fs;

use pqvcs_cli_core::ops::test_support::TestDir;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::journal::JOURNAL_FILE_NAME;
use pqvcs_cli_core::wc::state::{journal_path, path, WcState, WcStateDelta, FILE_NAME};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::tests::populated_state;

#[test]
fn secondary_workspace_journal_path_and_save_with_delta_stay_in_workspace_dir() {
    let primary_root = TestDir::new();
    let primary_repo = Repo::init(
        &primary_root.0,
        HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::Profile::Default,
    )
    .unwrap();
    let primary_ord = primary_repo.dir().to_path_buf();
    let primary_state = populated_state(60, 1_000);
    primary_state.save(&primary_repo).unwrap();
    let primary_base_bytes = fs::read(path(&primary_repo)).unwrap();
    assert!(!journal_path(&primary_repo).exists());

    let ws2_root = TestDir::new();
    let dummy_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"ws2-rev");
    let ws2_repo =
        Repo::init_secondary_workspace(&ws2_root.0, "ws2", &primary_ord, &dummy_rev).unwrap();

    assert_eq!(path(&ws2_repo), ws2_repo.workspace_dir().join(FILE_NAME));
    assert_eq!(
        journal_path(&ws2_repo),
        ws2_repo.workspace_dir().join(JOURNAL_FILE_NAME)
    );
    assert_ne!(journal_path(&ws2_repo), primary_ord.join(JOURNAL_FILE_NAME));

    let ws2_base = populated_state(60, 2_000);
    ws2_base.save(&ws2_repo).unwrap();
    let ws2_base_bytes = fs::read(path(&ws2_repo)).unwrap();

    let mut ws2_loaded = WcState::load(&ws2_repo).unwrap();
    assert!(ws2_loaded.has_on_disk_base());
    assert!(!WcState::default().has_on_disk_base());
    let delta = WcStateDelta::TimestampOnly { written_ms: 3_000 };
    ws2_loaded.written_ms = 3_000;
    ws2_loaded.save_with_delta(&ws2_repo, Some(&delta)).unwrap();

    assert!(journal_path(&ws2_repo).exists());
    assert!(!primary_ord.join(JOURNAL_FILE_NAME).exists());
    assert_eq!(fs::read(path(&ws2_repo)).unwrap(), ws2_base_bytes);
    assert_eq!(fs::read(path(&primary_repo)).unwrap(), primary_base_bytes);
    assert_eq!(WcState::load(&ws2_repo).unwrap(), ws2_loaded);
    assert_eq!(WcState::load(&primary_repo).unwrap(), primary_state);
}
