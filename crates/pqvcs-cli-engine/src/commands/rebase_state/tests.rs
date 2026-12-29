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
