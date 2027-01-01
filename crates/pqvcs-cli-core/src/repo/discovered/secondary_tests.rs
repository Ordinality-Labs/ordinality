use super::tests::test_hooks;
use super::Repo;
use crate::error::CliError;
use crate::repo::tests::TestDir;
use crate::repo::{LockMode, OwnerCheckSubject};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

#[test]
fn discover_secondary_workspace_checks_only_dirs_pointer_and_config() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-scope");
    let ws =
        Repo::init_secondary_workspace(&ws_root, "scope-ws", &primary_dir, &initial_rev).unwrap();
    let ws_root = ws.root().to_path_buf();
    let ws_dir = ws.workspace_dir().to_path_buf();
    drop(ws);

    #[cfg(windows)]
    crate::repo::owner_tests::security_handle_log::reset();

    let mut checked_paths: Vec<PathBuf> = Vec::new();
    let discovered = Repo::discover_repo_checked(&ws_root, |path, _| {
        checked_paths.push(path.to_path_buf());
        Ok(())
    })
    .unwrap()
    .expect("secondary workspace should be discovered");

    assert_eq!(discovered.root, ws_root);
    assert_eq!(discovered.workspace_dir, ws_dir);
    assert_eq!(discovered.repo_dir, primary_dir);
    assert_eq!(
        checked_paths,
        vec![
            ws_dir.clone(),
            ws_dir.join("workspace"),
            primary_dir.clone(),
            primary_dir.join("config"),
        ],
        "secondary discovery must check only secondary .ord, .ord/workspace, primary .ord, and primary .ord/config"
    );
    #[cfg(windows)]
    assert_eq!(
        crate::repo::owner_tests::security_handle_log::count(),
        2,
        "Windows secondary discovery should open only 2 directory security handles (no lock/oplog SecurityOnly handles)"
    );
}

#[test]
fn read_discovered_config_secondary_workspace_skips_lock_and_oplog() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    let expected_cfg = primary.config().clone();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-config-skip");
    let ws = Repo::init_secondary_workspace(&ws_root, "cfg-skip-ws", &primary_dir, &initial_rev)
        .unwrap();
    let ws_root = ws.root().to_path_buf();
    let ws_dir = ws.workspace_dir().to_path_buf();
    drop(ws);

    // Missing secondary `.ord/lock` must not block or be recreated by config-only reads.
    let ws_lock = ws_dir.join("lock");
    fs::remove_file(&ws_lock).unwrap();

    let (discovered, handoff) = Repo::discover_repo_with_handoff(&ws_root)
        .unwrap()
        .expect("secondary workspace should be discovered without .ord/lock");

    let mut checked_with_handoff: Vec<PathBuf> = Vec::new();
    let cfg = Repo::read_discovered_config_with_checker(
        &discovered,
        Some(handoff),
        &mut |path: &Path, _: &OwnerCheckSubject| {
            checked_with_handoff.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(cfg, expected_cfg);
    assert!(
        checked_with_handoff.is_empty(),
        "verified secondary config read should not re-check any paths: {checked_with_handoff:?}"
    );

    let mut checked_without_handoff: Vec<PathBuf> = Vec::new();
    let cfg = Repo::read_discovered_config_with_checker(
        &discovered,
        None,
        &mut |path: &Path, _: &OwnerCheckSubject| {
            checked_without_handoff.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(cfg, expected_cfg);
    assert!(
        !checked_without_handoff.contains(&ws_lock)
            && !checked_without_handoff.contains(&primary_dir.join("oplog")),
        "unverified secondary config read must never touch .ord/lock or primary .ord/oplog: {checked_without_handoff:?}"
    );
    assert!(
        !ws_lock.exists(),
        "lock-free secondary config read must not recreate .ord/lock"
    );
}

#[test]
fn open_discovered_secondary_workspace_checks_lock_once_and_defers_oplog() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-defer-oplog");
    let ws =
        Repo::init_secondary_workspace(&ws_root, "defer-ws", &primary_dir, &initial_rev).unwrap();
    let ws_root = ws.root().to_path_buf();
    let ws_dir = ws.workspace_dir().to_path_buf();
    drop(ws);

    let (discovered, handoff) = Repo::discover_repo_with_handoff(&ws_root)
        .unwrap()
        .expect("secondary workspace should be discovered");

    let mut checked_paths: Vec<PathBuf> = Vec::new();
    let repo = Repo::open_discovered_with_checker(
        &discovered,
        Some(handoff),
        |_, _| LockMode::Read,
        None,
        None,
        &mut |path: &Path, _: &OwnerCheckSubject| {
            checked_paths.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        checked_paths,
        vec![ws_dir.join("lock")],
        "secondary handoff open should check only workspace .ord/lock once"
    );
    assert!(
        !repo.oplog_owner_checked.load(Ordering::Acquire),
        "secondary handoff open must defer primary .ord/oplog verification"
    );
    repo.verify_oplog_owner().unwrap();
    assert!(
        repo.oplog_owner_checked.load(Ordering::Acquire),
        "verify_oplog_owner must mark oplog verified"
    );
    drop(repo);

    #[cfg(unix)]
    {
        let oplog = primary_dir.join("oplog");
        let target = dir.0.join("real-oplog");
        pqvcs_kernel::atomic_rename::rename_with_retry(&oplog, &target).unwrap();
        std::os::unix::fs::symlink(&target, &oplog).unwrap();

        let (discovered, handoff) = Repo::discover_repo_with_handoff(&ws_root)
            .unwrap()
            .expect("secondary discovery should not touch symlinked oplog");
        let repo = Repo::open_discovered_without_oplog_check_with_mode_selector(
            &discovered,
            Some(handoff),
            |_, _| LockMode::Read,
            None,
            None,
        )
        .unwrap();
        let err = repo
            .verify_oplog_owner()
            .expect_err("deferred verify_oplog_owner must reject symlinked primary oplog");
        assert!(
            matches!(
                err,
                CliError::Io { ref path, ref source }
                    if path == &oplog && source.kind() == io::ErrorKind::InvalidData
            ),
            "{err:?}"
        );
    }
}

#[test]
fn open_discovered_read_only_nonblocking_secondary_rejects_untrusted_and_symlinked_oplog() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-nonblocking");
    let ws = Repo::init_secondary_workspace(&ws_root, "nb-ws", &primary_dir, &initial_rev).unwrap();
    let ws_root = ws.root().to_path_buf();
    drop(ws);

    let oplog = primary_dir.join("oplog");
    let (discovered, handoff) = Repo::discover_repo_with_handoff(&ws_root)
        .unwrap()
        .expect("secondary workspace should be discovered");

    let err = Repo::open_discovered_read_only_nonblocking_with_checker(
        &discovered,
        Some(handoff),
        &mut |path: &Path, _: &OwnerCheckSubject| {
            if path == oplog {
                Err(CliError::io(
                    path,
                    io::Error::new(io::ErrorKind::PermissionDenied, "foreign-owned oplog"),
                ))
            } else {
                Ok(())
            }
        },
    )
    .expect_err("nonblocking secondary open must reject foreign-owned primary oplog");
    assert!(
        matches!(
            err,
            CliError::Io { ref path, ref source }
                if path == &oplog && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "{err:?}"
    );

    #[cfg(unix)]
    {
        let target = dir.0.join("real-nb-oplog");
        pqvcs_kernel::atomic_rename::rename_with_retry(&oplog, &target).unwrap();
        std::os::unix::fs::symlink(&target, &oplog).unwrap();

        let (discovered, handoff) = Repo::discover_repo_with_handoff(&ws_root)
            .unwrap()
            .expect("secondary discovery should succeed with symlinked oplog");
        let err = Repo::open_discovered_read_only_nonblocking(&discovered, Some(handoff))
            .expect_err("nonblocking secondary open must reject symlinked primary oplog");
        assert!(
            matches!(
                err,
                CliError::Io { ref path, ref source }
                    if path == &oplog && source.kind() == io::ErrorKind::InvalidData
            ),
            "{err:?}"
        );
    }
}

#[test]
fn init_secondary_workspace_opens_directly_without_reprobing() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    let expected_cfg = primary.config().clone();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"direct-secondary-init");
    test_hooks::reset();
    let ws =
        Repo::init_secondary_workspace(&ws_root, "direct-ws", &primary_dir, &initial_rev).unwrap();
    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        0,
        "init_secondary_workspace must open directly without calling probe_repo_dir"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        0,
        "init_secondary_workspace must open directly without re-reading .ord/workspace"
    );
    assert_eq!(ws.dir(), primary_dir.as_path());
    assert_eq!(ws.workspace_name(), "direct-ws");
    assert_eq!(ws.lock_mode(), LockMode::Write);
    assert_eq!(ws.config(), &expected_cfg);
    assert!(ws.oplog_owner_checked.load(Ordering::Acquire));
}
