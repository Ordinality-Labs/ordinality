use super::{DiscoveredRepo, Repo};
use crate::error::CliError;
use crate::repo::tests::TestDir;
use crate::repo::{LockMode, DEFAULT_WORKSPACE_NAME};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::fs;

#[test]
fn open_discovered_primary_workspace_reuses_verified_metadata() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let expected_root = repo.root().to_path_buf();
    let expected_dir = repo.dir().to_path_buf();
    drop(repo);

    let discovered = Repo::discover_repo(&expected_root)
        .unwrap()
        .expect("primary repo should be discovered");
    assert!(discovered.verified.is_some());
    assert_eq!(discovered.root, expected_root);
    assert_eq!(discovered.workspace_dir, expected_dir);
    assert_eq!(discovered.repo_dir, expected_dir);

    let mut selected_dir = None;
    let reopened = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &discovered,
        |ws_dir| {
            selected_dir = Some(ws_dir.to_path_buf());
            LockMode::Read
        },
        None,
        None,
    )
    .unwrap();
    assert_eq!(selected_dir.as_deref(), Some(expected_dir.as_path()));
    assert_eq!(reopened.root(), expected_root.as_path());
    assert_eq!(reopened.dir(), expected_dir.as_path());
    assert_eq!(reopened.workspace_dir(), expected_dir.as_path());
    assert_eq!(reopened.workspace_name(), DEFAULT_WORKSPACE_NAME);
    assert_eq!(reopened.lock_mode(), LockMode::Read);
}

#[test]
fn open_discovered_secondary_workspace_preserves_name_and_paths() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-init");
    let ws =
        Repo::init_secondary_workspace(&ws_root, "feature-ws", &primary_dir, &initial_rev).unwrap();
    let expected_ws_root = ws.root().to_path_buf();
    let expected_ws_dir = ws.workspace_dir().to_path_buf();
    drop(ws);

    let discovered = Repo::discover_repo(&expected_ws_root)
        .unwrap()
        .expect("secondary workspace should be discovered");
    assert!(discovered.verified.is_some());
    assert_eq!(discovered.root, expected_ws_root);
    assert_eq!(discovered.workspace_dir, expected_ws_dir);
    assert_eq!(discovered.repo_dir, primary_dir);

    let mut selected_dir = None;
    let reopened = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &discovered,
        |ws_dir| {
            selected_dir = Some(ws_dir.to_path_buf());
            LockMode::Read
        },
        None,
        None,
    )
    .unwrap();
    assert_eq!(selected_dir.as_deref(), Some(expected_ws_dir.as_path()));
    assert_eq!(reopened.root(), expected_ws_root.as_path());
    assert_eq!(reopened.workspace_dir(), expected_ws_dir.as_path());
    assert_eq!(reopened.dir(), primary_dir.as_path());
    assert_eq!(reopened.workspace_name(), "feature-ws");
}

#[test]
fn open_discovered_unverified_falls_back_to_root_open() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    let unverified = DiscoveredRepo::new(root.clone(), repo_dir.clone(), repo_dir.clone());
    assert!(unverified.verified.is_none());

    let reopened = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &unverified,
        |_| LockMode::Read,
        None,
        None,
    )
    .unwrap();
    assert_eq!(reopened.root(), root.as_path());
    assert_eq!(reopened.dir(), repo_dir.as_path());
}

#[cfg(unix)]
#[test]
fn open_discovered_rejects_symlinked_config_after_discovery() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let config_path = repo.dir().join("config");
    drop(repo);

    let discovered = Repo::discover_repo(&root)
        .unwrap()
        .expect("repo should be discovered");

    let external_config = dir.0.join("external-config");
    fs::copy(&config_path, &external_config).unwrap();
    fs::remove_file(&config_path).unwrap();
    std::os::unix::fs::symlink(&external_config, &config_path).unwrap();

    let err = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &discovered,
        |_| LockMode::Read,
        None,
        None,
    )
    .expect_err("symlinked .ord/config must be rejected");
    assert!(matches!(err, CliError::Io { .. }), "{err:?}");
}

#[test]
fn open_discovered_falls_back_when_ord_dir_deleted() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let ord_dir = repo.dir().to_path_buf();
    drop(repo);

    let discovered = Repo::discover_repo(&root)
        .unwrap()
        .expect("repo should be discovered");
    fs::remove_dir_all(&ord_dir).unwrap();

    let err = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &discovered,
        |_| LockMode::Read,
        None,
        None,
    )
    .expect_err("deleted .ord directory should fail");
    assert!(matches!(err, CliError::NoRepository), "{err:?}");
}
