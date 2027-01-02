use super::{DiscoveredRepo, Repo};
use crate::error::CliError;
use crate::repo::tests::TestDir;
use crate::repo::{LockMode, OwnerCheckSubject, DEFAULT_WORKSPACE_NAME};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static PROBE_REPO_DIR_CALLS: Cell<usize> = const { Cell::new(0) };
        static WORKSPACE_POINTER_PROBES: Cell<usize> = const { Cell::new(0) };
        static WORKSPACE_POINTER_READS: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn record_probe_repo_dir() {
        PROBE_REPO_DIR_CALLS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(crate) fn record_workspace_pointer_probe() {
        WORKSPACE_POINTER_PROBES.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(crate) fn record_workspace_pointer_read() {
        WORKSPACE_POINTER_READS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(in crate::repo) fn reset() {
        PROBE_REPO_DIR_CALLS.with(|c| c.set(0));
        WORKSPACE_POINTER_PROBES.with(|c| c.set(0));
        WORKSPACE_POINTER_READS.with(|c| c.set(0));
    }

    pub(in crate::repo) fn probe_repo_dir_calls() -> usize {
        PROBE_REPO_DIR_CALLS.with(Cell::get)
    }

    pub(in crate::repo) fn workspace_pointer_probes() -> usize {
        WORKSPACE_POINTER_PROBES.with(Cell::get)
    }

    pub(in crate::repo) fn workspace_pointer_reads() -> usize {
        WORKSPACE_POINTER_READS.with(Cell::get)
    }
}

#[test]
fn open_discovered_primary_workspace_reuses_verified_handoff_without_reprobing() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let expected_root = repo.root().to_path_buf();
    let expected_dir = repo.dir().to_path_buf();
    drop(repo);

    test_hooks::reset();
    #[cfg(windows)]
    crate::repo::owner_tests::security_handle_log::reset();

    let (discovered, handoff) = Repo::discover_repo_with_handoff(&expected_root)
        .unwrap()
        .expect("primary repo should be discovered");
    assert_eq!(discovered.root, expected_root);
    assert_eq!(discovered.workspace_dir, expected_dir);
    assert_eq!(discovered.repo_dir, expected_dir);
    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        1,
        "discovery should probe .ord once"
    );
    #[cfg(windows)]
    assert_eq!(
        crate::repo::owner_tests::security_handle_log::count(),
        1,
        "Windows discovery should open one security handle for .ord"
    );

    test_hooks::reset();
    #[cfg(windows)]
    crate::repo::owner_tests::security_handle_log::reset();

    let mut checked_paths: Vec<PathBuf> = Vec::new();
    let mut selected_dirs = None;
    let reopened = Repo::open_discovered_with_checker(
        &discovered,
        Some(handoff),
        |primary_dir, ws_dir| {
            selected_dirs = Some((primary_dir.to_path_buf(), ws_dir.to_path_buf()));
            LockMode::Read
        },
        None,
        None,
        &mut |path: &Path, _: &OwnerCheckSubject| {
            checked_paths.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        0,
        "opening with verified handoff must not call probe_repo_dir again"
    );
    assert!(
        !checked_paths.contains(&expected_dir),
        "opening with verified handoff must not re-check .ord owner: {checked_paths:?}"
    );
    assert!(
        !checked_paths.contains(&expected_dir.join("config")),
        "verified handoff should reuse opened .ord/config handle: {checked_paths:?}"
    );
    assert!(
        checked_paths.contains(&expected_dir.join("lock")),
        "opening must still verify .ord/lock owner: {checked_paths:?}"
    );
    #[cfg(windows)]
    assert_eq!(
        crate::repo::owner_tests::security_handle_log::count(),
        0,
        "Windows open with verified handoff must not open another .ord security handle"
    );
    assert_eq!(
        selected_dirs,
        Some((expected_dir.clone(), expected_dir.clone()))
    );
    assert_eq!(reopened.root(), expected_root.as_path());
    assert_eq!(reopened.dir(), expected_dir.as_path());
    assert_eq!(reopened.workspace_dir(), expected_dir.as_path());
    assert_eq!(reopened.workspace_name(), DEFAULT_WORKSPACE_NAME);
    assert_eq!(reopened.lock_mode(), LockMode::Read);
}

#[test]
fn open_discovered_secondary_workspace_reads_pointer_once_and_preserves_identity() {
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

    test_hooks::reset();
    let (discovered, handoff) = Repo::discover_repo_with_handoff(&expected_ws_root)
        .unwrap()
        .expect("secondary workspace should be discovered");
    assert_eq!(discovered.root, expected_ws_root);
    assert_eq!(discovered.workspace_dir, expected_ws_dir);
    assert_eq!(discovered.repo_dir, primary_dir);
    assert_eq!(
        test_hooks::workspace_pointer_probes(),
        1,
        ".ord/workspace should be probed once during secondary discovery"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        1,
        ".ord/workspace should be read once during discovery"
    );
    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        2,
        "discovery should probe secondary .ord and primary .ord once each"
    );

    let mut checked_paths: Vec<PathBuf> = Vec::new();
    let mut selected_dirs = None;
    let reopened = Repo::open_discovered_with_checker(
        &discovered,
        Some(handoff),
        |primary_dir, ws_dir| {
            selected_dirs = Some((primary_dir.to_path_buf(), ws_dir.to_path_buf()));
            LockMode::Read
        },
        None,
        None,
        &mut |path: &Path, _: &OwnerCheckSubject| {
            checked_paths.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        test_hooks::workspace_pointer_probes(),
        1,
        ".ord/workspace must not be probed a second time on open"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        1,
        ".ord/workspace must not be read a second time on open"
    );
    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        2,
        "opening secondary workspace with verified handoff must not probe .ord again"
    );
    assert!(
        !checked_paths.contains(&expected_ws_dir) && !checked_paths.contains(&primary_dir),
        "secondary open with verified handoff must not re-check .ord dirs: {checked_paths:?}"
    );
    assert!(
        !checked_paths.contains(&primary_dir.join("config")),
        "secondary open with verified handoff should reuse opened primary .ord/config: {checked_paths:?}"
    );
    assert!(
        checked_paths.contains(&expected_ws_dir.join("lock")),
        "secondary open must still verify workspace .ord/lock: {checked_paths:?}"
    );
    assert_eq!(
        selected_dirs,
        Some((primary_dir.clone(), expected_ws_dir.clone()))
    );
    assert_eq!(reopened.root(), expected_ws_root.as_path());
    assert_eq!(reopened.workspace_dir(), expected_ws_dir.as_path());
    assert_eq!(reopened.dir(), primary_dir.as_path());
    assert_eq!(reopened.workspace_name(), "feature-ws");
}

#[test]
fn discover_secondary_workspace_rejects_untrusted_primary_or_secondary_dir() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-untrusted");
    let ws = Repo::init_secondary_workspace(&ws_root, "untrusted-ws", &primary_dir, &initial_rev)
        .unwrap();
    let ws_root = ws.root().to_path_buf();
    let ws_dir = ws.workspace_dir().to_path_buf();
    drop(ws);

    // Reject untrusted secondary `.ord` directory.
    let err = Repo::discover_repo_checked(&ws_root, |path, _| {
        if path == ws_dir {
            Err(CliError::io(
                path,
                io::Error::new(io::ErrorKind::PermissionDenied, "untrusted secondary .ord"),
            ))
        } else {
            Ok(())
        }
    })
    .expect_err("untrusted secondary .ord must be rejected");
    assert!(
        matches!(err, CliError::Io { ref path, ref source } if path == &ws_dir && source.kind() == io::ErrorKind::PermissionDenied),
        "{err:?}"
    );

    // Reject untrusted primary `.ord` directory.
    let err = Repo::discover_repo_checked(&ws_root, |path, _| {
        if path == primary_dir {
            Err(CliError::io(
                path,
                io::Error::new(io::ErrorKind::PermissionDenied, "untrusted primary .ord"),
            ))
        } else {
            Ok(())
        }
    })
    .expect_err("untrusted primary .ord must be rejected");
    assert!(
        matches!(err, CliError::Io { ref path, ref source } if path == &primary_dir && source.kind() == io::ErrorKind::PermissionDenied),
        "{err:?}"
    );
}

#[test]
fn open_discovered_without_handoff_falls_back_to_root_open() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let repo_dir = repo.dir().to_path_buf();
    drop(repo);

    let unverified = DiscoveredRepo::new(root.clone(), repo_dir.clone(), repo_dir.clone());

    test_hooks::reset();
    let reopened = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &unverified,
        None,
        |_, _| LockMode::Read,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        1,
        "unverified open must fall back to full try_open_at_root"
    );
    assert_eq!(reopened.root(), root.as_path());
    assert_eq!(reopened.dir(), repo_dir.as_path());
}

#[cfg(unix)]
#[test]
fn open_discovered_without_handoff_rejects_symlinked_config_after_discovery() {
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
        None,
        |_, _| LockMode::Read,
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

    let (discovered, handoff) = Repo::discover_repo_with_handoff(&root)
        .unwrap()
        .expect("repo should be discovered");
    fs::remove_dir_all(&ord_dir).unwrap();

    let err = Repo::open_discovered_without_oplog_check_with_mode_selector(
        &discovered,
        Some(handoff),
        |_, _| LockMode::Read,
        None,
        None,
    )
    .expect_err("deleted .ord directory should fail");
    assert!(matches!(err, CliError::NoRepository), "{err:?}");
}

#[test]
fn read_discovered_config_primary_reuses_handoff_without_touching_lock() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let expected_root = repo.root().to_path_buf();
    let expected_dir = repo.dir().to_path_buf();
    let expected_cfg = repo.config().clone();
    drop(repo);

    let (discovered, handoff) = Repo::discover_repo_with_handoff(&expected_root)
        .unwrap()
        .expect("primary repo should be discovered");

    test_hooks::reset();
    let mut checked_paths: Vec<PathBuf> = Vec::new();
    let cfg = Repo::read_discovered_config_with_checker(
        &discovered,
        Some(handoff),
        &mut |path: &Path, _: &OwnerCheckSubject| {
            checked_paths.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(cfg, expected_cfg);
    assert_eq!(
        test_hooks::probe_repo_dir_calls(),
        0,
        "reading config with verified handoff must not call probe_repo_dir again"
    );
    assert!(
        !checked_paths.contains(&expected_dir),
        "reading config with verified handoff must not re-check .ord owner: {checked_paths:?}"
    );
    assert!(
        !checked_paths.contains(&expected_dir.join("lock")),
        "lock-free config read must never touch .ord/lock: {checked_paths:?}"
    );
    #[cfg(not(windows))]
    assert!(
        !checked_paths.contains(&expected_dir.join("config")),
        "Unix verified handoff should reuse opened .ord/config handle: {checked_paths:?}"
    );
}

#[test]
fn read_discovered_config_succeeds_with_missing_or_exclusively_locked_lock_file() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let ord_dir = repo.dir().to_path_buf();
    let expected_cfg = repo.config().clone();
    drop(repo);

    // Missing `.ord/lock` must succeed and must not recreate `.ord/lock`.
    let lock_path = ord_dir.join("lock");
    fs::remove_file(&lock_path).unwrap();
    assert!(!lock_path.exists());

    let (discovered, handoff) = Repo::discover_repo_with_handoff(&root)
        .unwrap()
        .expect("repo should be discovered without .ord/lock");
    assert_eq!(
        Repo::read_discovered_config(&discovered, Some(handoff)).unwrap(),
        expected_cfg
    );
    assert_eq!(
        Repo::read_discovered_config(&discovered, None).unwrap(),
        expected_cfg
    );
    assert!(
        !lock_path.exists(),
        "lock-free config read must not create .ord/lock"
    );

    // Exclusive write lock held on `.ord/lock` must not block lock-free config reads.
    let held = Repo::open_with_options(&root, LockMode::Write, None, Some("writer")).unwrap();
    let (discovered, handoff) = Repo::discover_repo_with_handoff(&root)
        .unwrap()
        .expect("repo should be discovered under write lock");
    assert_eq!(
        Repo::read_discovered_config(&discovered, Some(handoff)).unwrap(),
        expected_cfg
    );
    assert_eq!(
        Repo::read_discovered_config(&discovered, None).unwrap(),
        expected_cfg
    );
    drop(held);
}

#[test]
fn read_discovered_config_secondary_workspace_succeeds_under_write_lock() {
    let dir = TestDir::new();
    let primary_root = dir.0.join("primary");
    let ws_root = dir.0.join("secondary");
    fs::create_dir_all(&primary_root).unwrap();
    fs::create_dir_all(&ws_root).unwrap();

    let primary = Repo::init(&primary_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let primary_dir = primary.dir().to_path_buf();
    let expected_cfg = primary.config().clone();
    drop(primary);

    let initial_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"secondary-config-read");
    let ws =
        Repo::init_secondary_workspace(&ws_root, "cfg-ws", &primary_dir, &initial_rev).unwrap();
    let ws_root = ws.root().to_path_buf();
    drop(ws);

    let held = Repo::open_with_options(&ws_root, LockMode::Write, None, Some("ws-writer")).unwrap();
    let (discovered, handoff) = Repo::discover_repo_with_handoff(&ws_root)
        .unwrap()
        .expect("secondary workspace should be discovered");
    assert_eq!(discovered.repo_dir, primary_dir);
    assert_eq!(
        Repo::read_discovered_config(&discovered, Some(handoff)).unwrap(),
        expected_cfg
    );
    assert_eq!(
        Repo::read_discovered_config(&discovered, None).unwrap(),
        expected_cfg
    );
    drop(held);
}

#[test]
fn read_discovered_config_without_handoff_enforces_ownership_and_empty_ord() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let ord_dir = repo.dir().to_path_buf();
    let config_path = ord_dir.join("config");
    drop(repo);

    let discovered = DiscoveredRepo::new(root.clone(), ord_dir.clone(), ord_dir.clone());

    // Untrusted `.ord` directory owner must be rejected.
    let err = Repo::read_discovered_config_with_checker(&discovered, None, &mut |path, _| {
        if path == ord_dir {
            Err(CliError::io(
                path,
                io::Error::new(io::ErrorKind::PermissionDenied, "untrusted .ord"),
            ))
        } else {
            Ok(())
        }
    })
    .expect_err("untrusted .ord owner must be rejected");
    assert!(
        matches!(err, CliError::Io { ref path, ref source } if path == &ord_dir && source.kind() == io::ErrorKind::PermissionDenied),
        "{err:?}"
    );

    // Untrusted `.ord/config` owner must be rejected.
    let err = Repo::read_discovered_config_with_checker(&discovered, None, &mut |path, _| {
        if path == config_path {
            Err(CliError::io(
                path,
                io::Error::new(io::ErrorKind::PermissionDenied, "untrusted config"),
            ))
        } else {
            Ok(())
        }
    })
    .expect_err("untrusted .ord/config owner must be rejected");
    assert!(
        matches!(err, CliError::Io { ref path, ref source } if path == &config_path && source.kind() == io::ErrorKind::PermissionDenied),
        "{err:?}"
    );

    // Empty `.ord` directory must return NoRepository.
    fs::remove_dir_all(&ord_dir).unwrap();
    fs::create_dir(&ord_dir).unwrap();
    let err = Repo::read_discovered_config(&discovered, None)
        .expect_err("empty .ord directory should return NoRepository");
    assert!(matches!(err, CliError::NoRepository), "{err:?}");

    // Deleted `.ord` directory must return NoRepository.
    fs::remove_dir_all(&ord_dir).unwrap();
    let err = Repo::read_discovered_config(&discovered, None)
        .expect_err("deleted .ord directory should return NoRepository");
    assert!(matches!(err, CliError::NoRepository), "{err:?}");
}

#[cfg(unix)]
#[test]
fn read_discovered_config_without_handoff_rejects_symlinked_config() {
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

    let err = Repo::read_discovered_config(&discovered, None)
        .expect_err("symlinked .ord/config must be rejected");
    assert!(matches!(err, CliError::Io { .. }), "{err:?}");
}

#[test]
fn primary_repo_discovery_and_open_skip_workspace_pointer_probes() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let root = repo.root().to_path_buf();
    let expected_cfg = repo.config().clone();
    drop(repo);

    // 1. Primary discovery (`discover_repo_with_handoff`).
    test_hooks::reset();
    let (discovered, handoff) = Repo::discover_repo_with_handoff(&root)
        .unwrap()
        .expect("primary repo should be discovered");
    assert_eq!(
        test_hooks::workspace_pointer_probes(),
        0,
        "primary discovery must not probe .ord/workspace"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        0,
        "primary discovery must not read .ord/workspace"
    );
    drop(handoff);

    // 2. Unverified lock-free config read (`try_read_config_at_root`).
    test_hooks::reset();
    let cfg = Repo::read_discovered_config(&discovered, None).unwrap();
    assert_eq!(cfg, expected_cfg);
    assert_eq!(
        test_hooks::workspace_pointer_probes(),
        0,
        "primary config read must not probe .ord/workspace"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        0,
        "primary config read must not read .ord/workspace"
    );

    // 3. Direct primary open (`try_open_at_root`).
    test_hooks::reset();
    let opened = Repo::open(&root, LockMode::Read).unwrap();
    assert_eq!(opened.workspace_name(), DEFAULT_WORKSPACE_NAME);
    drop(opened);
    assert_eq!(
        test_hooks::workspace_pointer_probes(),
        0,
        "primary open must not probe .ord/workspace"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        0,
        "primary open must not read .ord/workspace"
    );

    // 4. Nonblocking read-only open (`try_open_at_root_read_only_nonblocking`).
    test_hooks::reset();
    let (nb_repo, _) = Repo::open_read_only_nonblocking(&root).unwrap();
    assert_eq!(nb_repo.workspace_name(), DEFAULT_WORKSPACE_NAME);
    drop(nb_repo);
    assert_eq!(
        test_hooks::workspace_pointer_probes(),
        0,
        "primary nonblocking open must not probe .ord/workspace"
    );
    assert_eq!(
        test_hooks::workspace_pointer_reads(),
        0,
        "primary nonblocking open must not read .ord/workspace"
    );
}
