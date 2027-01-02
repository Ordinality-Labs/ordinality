use std::fs;
use std::io;

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{read, stage_transition, LocalHead};
use crate::error::CliError;
use crate::ops::test_support::TestDir;
use crate::repo::Repo;

#[test]
fn staged_head_sync_file_opens_writable_handle_for_windows_flush() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let op_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &[0x42]);
    let staged =
        stage_transition(&repo, &op_id, None, &LocalHead::Attached(b"main".to_vec())).unwrap();

    // Making the staged temp file read-only verifies `sync_file()` opens it
    // with write access (required by Windows `FlushFileBuffers`; `File::open`
    // opens read-only and fails on Windows with `ERROR_ACCESS_DENIED`).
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

    staged.sync_file().unwrap();
    staged.commit_nosync().unwrap();
    assert_eq!(
        read(&repo).unwrap(),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
}
