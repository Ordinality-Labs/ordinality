use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::{colocate, MAX_GIT_CONFIG_BYTES};
use pqvcs_cli_git::hooks::{detect_git_hooks, detect_git_hooks_in, resolve_git_hook};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

fn write_executable_hook(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        fs::write(path, "@echo off\r\nexit /b 0\r\n").unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn setup_primary_and_linked_worktree(name: &str) -> (TestDir, EnvGuard, PathBuf, PathBuf) {
    let dir = TestDir::new(name);
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");

    let primary = dir.path().join("primary");
    fs::create_dir_all(&primary).unwrap();
    let init = real_git(&primary, &["init", "--quiet", "--template=", "-b", "main"]);
    assert!(init.status.success(), "{init:?}");
    fs::write(primary.join("base.txt"), b"hello\n").unwrap();
    let add = real_git(&primary, &["add", "base.txt"]);
    assert!(add.status.success(), "{add:?}");
    let commit = real_git(&primary, &["commit", "-m", "initial"]);
    assert!(commit.status.success(), "{commit:?}");

    let wt = dir.path().join("linked-wt");
    let wt_add = real_git(
        &primary,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt.to_str().unwrap(),
            "HEAD",
        ],
    );
    assert!(wt_add.status.success(), "{wt_add:?}");
    (dir, env, primary, wt)
}

#[test]
fn linked_worktree_hooks_resolve_and_detect_across_unset_custom_and_disabled() {
    let (dir, _env, _primary, wt) = setup_primary_and_linked_worktree("wt-hooks");

    // Colocate ord directly inside the linked worktree.
    let wt_repo = Repo::init(&wt, HashAlgorithm::Sha384, Profile::Default).unwrap();
    colocate::colocate(&wt_repo).unwrap();

    let git = Git::find(&wt).unwrap();
    assert_ne!(git.git_dir(), git.common_dir());

    // 1. core.hooksPath unset -> resolves and detects shared common_dir/hooks/pre-commit.
    #[cfg(windows)]
    let shared_hook = git.hooks_dir().join("pre-commit.cmd");
    #[cfg(not(windows))]
    let shared_hook = git.hooks_dir().join("pre-commit");
    write_executable_hook(&shared_hook);

    let resolved = resolve_git_hook(&wt, "pre-commit").unwrap();
    assert_eq!(resolved.as_deref(), Some(shared_hook.as_path()));
    assert_eq!(detect_git_hooks(&wt), vec!["pre-commit"]);
    assert_eq!(
        detect_git_hooks_in(&wt, git.common_dir(), None),
        vec!["pre-commit"]
    );

    // 2. core.hooksPath set to a custom directory -> resolves custom hook.
    let custom_dir = dir.path().join("custom-hooks");
    #[cfg(windows)]
    let custom_hook = custom_dir.join("pre-commit.cmd");
    #[cfg(not(windows))]
    let custom_hook = custom_dir.join("pre-commit");
    write_executable_hook(&custom_hook);
    let set_custom = real_git(
        &wt,
        &["config", "core.hooksPath", custom_dir.to_str().unwrap()],
    );
    assert!(set_custom.status.success(), "{set_custom:?}");

    let resolved_custom = resolve_git_hook(&wt, "pre-commit").unwrap();
    assert_eq!(resolved_custom.as_deref(), Some(custom_hook.as_path()));
    assert_eq!(detect_git_hooks(&wt), vec!["pre-commit"]);

    // 3. core.hooksPath explicitly empty -> disabled.
    let disable = real_git(&wt, &["config", "core.hooksPath", ""]);
    assert!(disable.status.success(), "{disable:?}");

    let resolved_disabled = resolve_git_hook(&wt, "pre-commit").unwrap();
    assert_eq!(resolved_disabled, None);
    assert!(detect_git_hooks(&wt).is_empty());
}

#[test]
fn secondary_workspace_rejects_oversized_fifo_and_missing_common_dir_config() {
    let (_dir, _env, primary, ws) = setup_primary_and_linked_worktree("ws-config-guard");

    // Colocate the primary repo, leaving the linked worktree without its own
    // `.ord/git/config` (matching a secondary workspace created by `ord workspace add`).
    let primary_repo = Repo::init(&primary, HashAlgorithm::Sha384, Profile::Default).unwrap();
    colocate::colocate(&primary_repo).unwrap();
    assert!(!ws.join(".ord").join("git").join("config").exists());

    let git = Git::find(&ws).unwrap();
    assert_ne!(git.git_dir(), git.common_dir());
    let common_cfg = git.config_path();
    let original_cfg = fs::read(&common_cfg).unwrap();

    // Oversized common_dir/config must be rejected instead of skipped.
    fs::remove_file(&common_cfg).unwrap();
    File::create(&common_cfg)
        .unwrap()
        .set_len(MAX_GIT_CONFIG_BYTES + 1)
        .unwrap();
    let err = resolve_git_hook(&ws, "pre-commit").unwrap_err();
    assert!(
        matches!(err, CliError::GitData(".git/config exceeds size limit")),
        "expected size-limit error, got {err:?}"
    );

    // On Unix, a FIFO at common_dir/config must be rejected without blocking.
    #[cfg(unix)]
    {
        fs::remove_file(&common_cfg).unwrap();
        pqvcs_cli_git::mkfifo_for_test(&common_cfg, "0600");
        let err = resolve_git_hook(&ws, "pre-commit").unwrap_err();
        assert!(
            matches!(err, CliError::GitData(".git/config is not a regular file")),
            "expected non-regular error, got {err:?}"
        );
    }

    // Missing common_dir/config in a linked worktree / secondary workspace must also fail closed.
    fs::remove_file(&common_cfg).unwrap();
    let err = resolve_git_hook(&ws, "pre-commit").unwrap_err();
    assert!(
        matches!(err, CliError::GitData(".git/config is missing")),
        "expected missing-config error, got {err:?}"
    );

    // Restore valid config and verify resolution succeeds again.
    fs::write(&common_cfg, original_cfg).unwrap();
    assert_eq!(resolve_git_hook(&ws, "pre-commit").unwrap(), None);
}

#[test]
fn config_read_and_read_uncached_fail_closed_when_common_dir_config_missing() {
    use pqvcs_cli_git::git::config;

    let (_dir, _env, primary, ws) = setup_primary_and_linked_worktree("ws-config-read-guard");

    // Colocate the primary repo, leaving the linked worktree without its own
    // `.ord/git/config` (matching a secondary workspace created by `ord workspace add`).
    let primary_repo = Repo::init(&primary, HashAlgorithm::Sha384, Profile::Default).unwrap();
    colocate::colocate(&primary_repo).unwrap();
    assert!(!ws.join(".ord").join("git").join("config").exists());

    // Also attach a colocated linked worktree Repo so we test `config::read`
    // and `config::find_and_read*` with a `Repo` handle.
    let ws_repo = Repo::init(&ws, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let git = Git::find(&ws).unwrap();
    assert_ne!(git.git_dir(), git.common_dir());
    let common_cfg = git.config_path();
    let original_cfg = fs::read(&common_cfg).unwrap();

    // Remove common_dir/config: both `read_uncached` and `read` (and `find_and_read*`)
    // must fail closed with `CliError::GitData(".git/config is missing")`.
    fs::remove_file(&common_cfg).unwrap();

    let err = config::read_uncached(&git).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(".git/config is missing")),
        "read_uncached must fail closed when common_dir/config is missing, got {err:?}"
    );

    let err = config::read(&git, &ws_repo).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(".git/config is missing")),
        "config::read must fail closed when common_dir/config is missing, got {err:?}"
    );

    let err = config::find_and_read(&ws_repo).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(".git/config is missing")),
        "find_and_read must fail closed when common_dir/config is missing, got {err:?}"
    );

    let err = config::find_and_read_read_only(&ws_repo).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(".git/config is missing")),
        "find_and_read_read_only must fail closed when common_dir/config is missing, got {err:?}"
    );

    // Restore valid config and verify reads succeed again.
    fs::write(&common_cfg, original_cfg).unwrap();
    config::read_uncached(&git).unwrap();
    config::read(&git, &ws_repo).unwrap();
}
