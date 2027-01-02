use std::fs;
use std::io;

use crate::error::CliError;
use crate::ops::test_support::TestDir;

use super::journal::{WcStateDelta, JOURNAL_FILE_NAME};
use super::tests::populated_state;
use super::{WcState, FILE_NAME};

#[test]
fn staged_wc_state_sync_file_commit_nosync_and_drop_cleanup() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    // 1. Staged base write: writable handle in sync_file(), no dir flush in
    //    commit_nosync(), and deferred base_crc32c stays None.
    let mut initial = populated_state(60, 10_000);
    let staged = initial.stage_with_delta_to(&dir.0, None).unwrap().unwrap();
    assert!(!base_path.exists(), "staging must not rename target");
    assert!(staged.temp.exists(), "staging must create temp file");

    // Verify sync_file() opens the temp file with write access (required for
    // Windows FlushFileBuffers).
    let mut perms = fs::metadata(&staged.temp).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&staged.temp, perms).unwrap();
    let err = staged.sync_file().unwrap_err();
    assert!(
        matches!(err, CliError::Io { ref source, .. } if source.kind() == io::ErrorKind::PermissionDenied),
        "expected PermissionDenied when opening read-only temp for write+sync, got: {err:?}"
    );
    let mut writable = fs::metadata(&staged.temp).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        writable.set_mode(0o600);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        writable.set_readonly(false);
    }
    fs::set_permissions(&staged.temp, writable).unwrap();

    let _ = crate::repo::dir_flush_log::take();
    staged.sync_file().unwrap();
    staged.commit_nosync(&mut initial).unwrap();
    assert!(
        crate::repo::dir_flush_log::take().is_empty(),
        "commit_nosync must not flush parent dir"
    );
    assert!(base_path.exists());
    assert_eq!(initial.journal_meta.unwrap().base_crc32c, None);
    assert_eq!(WcState::load_from(&base_path).unwrap(), initial);

    // 2. Dropping an uncommitted staged new-journal file cleans up the temp file.
    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded.journal_meta.unwrap().base_crc32c, None);
    let delta1 = WcStateDelta::TimestampOnly { written_ms: 11_000 };
    loaded.written_ms = 11_000;
    let staged_j = loaded
        .stage_with_delta_to(&dir.0, Some(&delta1))
        .unwrap()
        .unwrap();
    let staged_j_temp = staged_j.temp.clone();
    assert!(staged_j_temp.exists());
    assert!(!jpath.exists());
    drop(staged_j);
    assert!(
        !staged_j_temp.exists(),
        "dropping StagedWcState must remove temp file"
    );
    assert!(!jpath.exists());

    // 3. Committing staged new-journal updates JournalMeta, then subsequent
    //    delta returns Ok(None) for in-place append.
    let staged_j = loaded
        .stage_with_delta_to(&dir.0, Some(&delta1))
        .unwrap()
        .unwrap();
    let _ = crate::repo::dir_flush_log::take();
    staged_j.sync_file().unwrap();
    staged_j.commit_nosync(&mut loaded).unwrap();
    assert!(crate::repo::dir_flush_log::take().is_empty());
    assert!(jpath.exists());
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    let delta2 = WcStateDelta::TimestampOnly { written_ms: 12_000 };
    loaded.written_ms = 12_000;
    assert!(
        loaded
            .stage_with_delta_to(&dir.0, Some(&delta2))
            .unwrap()
            .is_none(),
        "existing journal append must return Ok(None) from stage_with_delta_to"
    );
}
