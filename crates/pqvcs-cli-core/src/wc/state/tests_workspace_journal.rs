use std::fs;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::tests::populated_state;
use super::{journal_path, path, WcState, WcStateDelta, FILE_NAME, JOURNAL_FILE_NAME};
use crate::ops::test_support::TestDir;
use crate::repo::Repo;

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

#[test]
fn journal_creation_after_journal_less_load_resolves_base_crc_lazily() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let initial = populated_state(60, 10_000);
    initial.save_to(&dir.0).unwrap();
    let base_bytes = fs::read(&base_path).unwrap();
    let expected_crc = pqvcs_kernel::crc32c(&base_bytes);

    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded, initial);
    assert_eq!(
        loaded.journal_meta.and_then(|meta| meta.base_crc32c),
        None,
        "journal-less load must defer base CRC32C computation"
    );

    let delta = WcStateDelta::TimestampOnly { written_ms: 12_000 };
    loaded.written_ms = 12_000;
    loaded.save_with_delta_to(&dir.0, Some(&delta)).unwrap();

    assert!(jpath.exists(), "first delta must create journal");
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes, "base untouched");
    assert_eq!(
        loaded.journal_meta.and_then(|meta| meta.base_crc32c),
        Some(expected_crc),
        "first delta must cache lazily computed base CRC32C"
    );

    let reloaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(reloaded, loaded);
    assert_eq!(
        reloaded.journal_meta.and_then(|meta| meta.base_crc32c),
        Some(expected_crc),
        "load with active journal must compute and store base CRC32C"
    );
}

#[test]
fn first_delta_falls_back_to_compaction_when_base_missing_or_resized() {
    // 1. Base file disappears before the first delta.
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let initial = populated_state(60, 10_000);
    initial.save_to(&dir.0).unwrap();
    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded.journal_meta.and_then(|m| m.base_crc32c), None);

    fs::remove_file(&base_path).unwrap();
    let delta = WcStateDelta::TimestampOnly { written_ms: 15_000 };
    loaded.written_ms = 15_000;
    loaded.save_with_delta_to(&dir.0, Some(&delta)).unwrap();

    assert!(base_path.exists(), "fallback compaction must recreate base");
    assert!(
        !jpath.exists(),
        "fallback compaction must not leave journal"
    );
    assert_eq!(
        loaded.journal_meta.and_then(|m| m.base_crc32c),
        None,
        "compacted base leaves base_crc32c deferred"
    );
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // 2. Base file is replaced with a different length before the first delta.
    let dir2 = TestDir::new();
    let base_path2 = dir2.0.join(FILE_NAME);
    let jpath2 = dir2.0.join(JOURNAL_FILE_NAME);

    initial.save_to(&dir2.0).unwrap();
    let mut loaded2 = WcState::load_from(&base_path2).unwrap();
    assert_eq!(loaded2.journal_meta.and_then(|m| m.base_crc32c), None);

    let resized_base = populated_state(10, 11_000);
    resized_base.save_to(&dir2.0).unwrap();
    assert_ne!(
        fs::metadata(&base_path2).unwrap().len(),
        loaded2.journal_meta.unwrap().base_len
    );

    let delta2 = WcStateDelta::TimestampOnly { written_ms: 16_000 };
    loaded2.written_ms = 16_000;
    loaded2.save_with_delta_to(&dir2.0, Some(&delta2)).unwrap();

    assert!(!jpath2.exists(), "resized base must trigger compaction");
    assert_eq!(loaded2.journal_meta.and_then(|m| m.base_crc32c), None);
    assert_eq!(WcState::load_from(&base_path2).unwrap(), loaded2);
}

#[test]
fn save_to_and_full_compaction_reload_equivalently_and_reuse_stale_journal_crc() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    // Full save_to reload equivalence without journal.
    let mut state = populated_state(60, 1_000);
    state.save_to(&dir.0).unwrap();
    assert!(!jpath.exists());
    assert_eq!(WcState::load_from(&base_path).unwrap(), state);

    // save_with_delta_to(..., None) compacts without computing base_crc32c,
    // and a subsequent delta lazily hashes the compacted base.
    state.written_ms = 2_000;
    state.save_with_delta_to(&dir.0, None).unwrap();
    assert_eq!(state.journal_meta.and_then(|m| m.base_crc32c), None);
    let base_bytes = fs::read(&base_path).unwrap();
    let expected_crc = pqvcs_kernel::crc32c(&base_bytes);

    let delta = WcStateDelta::TimestampOnly { written_ms: 3_000 };
    state.written_ms = 3_000;
    state.save_with_delta_to(&dir.0, Some(&delta)).unwrap();
    assert!(jpath.exists());
    assert_eq!(
        state.journal_meta.and_then(|m| m.base_crc32c),
        Some(expected_crc)
    );
    assert_eq!(WcState::load_from(&base_path).unwrap(), state);

    // Stale journal on disk during load computes Some(crc) for the current base
    // and reuses it on the next delta.
    let stale_journal = fs::read(&jpath).unwrap();
    let g2 = populated_state(60, 5_000);
    g2.save_to(&dir.0).unwrap();
    let g2_crc = pqvcs_kernel::crc32c(&fs::read(&base_path).unwrap());
    fs::write(&jpath, &stale_journal).unwrap();

    let mut loaded_g2 = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded_g2, g2);
    assert_eq!(
        loaded_g2.journal_meta.and_then(|m| m.base_crc32c),
        Some(g2_crc)
    );
    let delta_g2 = WcStateDelta::TimestampOnly { written_ms: 6_000 };
    loaded_g2.written_ms = 6_000;
    loaded_g2
        .save_with_delta_to(&dir.0, Some(&delta_g2))
        .unwrap();
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded_g2);
}
