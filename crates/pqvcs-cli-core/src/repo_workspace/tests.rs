use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use crate::error::CliError;
use crate::repo::{LockMode, Repo};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p =
            crate::test_tmp::temp_root().join(format!("pqvcs-cli-ws-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rename_active_workspace_updates_pointer_and_handle_and_enforces_preconditions() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    fs::create_dir(&primary_root).unwrap();
    let mut primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Primary default workspace cannot be renamed in place.
    let err = primary.rename_active_workspace("renamed").unwrap_err();
    assert!(
        matches!(err, CliError::Workspace(ref msg) if msg.contains("default")),
        "expected default workspace rejection, got: {err:?}"
    );
    assert_eq!(primary.workspace_name(), Repo::DEFAULT_WORKSPACE_NAME);

    let ws_root = dir.0.join("secondary");
    fs::create_dir(&ws_root).unwrap();
    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"ws-init-rev");
    let mut secondary =
        Repo::init_secondary_workspace(&ws_root, "alpha", primary.dir(), &initial_rev).unwrap();
    assert_eq!(secondary.workspace_name(), "alpha");

    // Invalid workspace name leaves workspace_name and pointer unchanged.
    let err = secondary.rename_active_workspace("bad/name").unwrap_err();
    assert!(matches!(err, CliError::Workspace(_)), "{err:?}");
    assert_eq!(secondary.workspace_name(), "alpha");
    let pointer = fs::read_to_string(ws_root.join(".ord/workspace")).unwrap();
    assert!(pointer.contains("name = alpha\n"), "{pointer}");

    // Valid rename updates both pointer file and in-memory workspace_name while holding write lock.
    secondary.rename_active_workspace("beta").unwrap();
    assert_eq!(secondary.workspace_name(), "beta");
    let pointer = fs::read_to_string(ws_root.join(".ord/workspace")).unwrap();
    assert!(pointer.contains("name = beta\n"), "{pointer}");
    drop(secondary);

    // Read-locked secondary handle cannot rename in place.
    let mut read_only = Repo::open(&ws_root, LockMode::Read).unwrap();
    assert_eq!(read_only.workspace_name(), "beta");
    let err = read_only.rename_active_workspace("gamma").unwrap_err();
    assert!(
        matches!(err, CliError::Workspace(ref msg) if msg.contains("write lock")),
        "expected write lock rejection, got: {err:?}"
    );
    assert_eq!(read_only.workspace_name(), "beta");
    let pointer = fs::read_to_string(ws_root.join(".ord/workspace")).unwrap();
    assert!(pointer.contains("name = beta\n"), "{pointer}");
}
