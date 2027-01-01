use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_git::git::binary::test_support::{fake_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::{clear_process_caches, user_version_cache_path, Git};

fn make_counting_git(dir: &Path, name: &str, version: &str, log: &Path) -> PathBuf {
    #[cfg(not(windows))]
    {
        let log_quoted = pqvcs_cli_git::git::binary::test_support::shell_quote(log);
        fake_git(
            dir,
            name,
            &format!("#!/bin/sh\necho x >> {log_quoted}\necho 'git version {version}'\n"),
            "",
        )
    }
    #[cfg(windows)]
    {
        let log_str = log.to_string_lossy();
        fake_git(
            dir,
            name,
            "",
            &format!("@echo off\r\necho x>>\"{log_str}\"\r\necho git version {version}\r\n"),
        )
    }
}

fn spawn_count(log: &Path) -> usize {
    fs::read_to_string(log)
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[test]
fn user_cache_hits_across_cold_starts_and_invalidates_on_env_and_binary_changes() {
    let dir = TestDir::new("user-git-version-cache");
    let root = dir.path().join("repo");
    let cfg_home = dir.path().join("cfg-home");
    let bin_a = dir.path().join("bin-a");
    let bin_b = dir.path().join("bin-b");
    for d in [&root, &cfg_home, &bin_a, &bin_b] {
        fs::create_dir_all(d).unwrap();
    }

    let log_a = dir.path().join("count-a");
    let log_b = dir.path().join("count-b");
    let git_a = make_counting_git(&bin_a, "git", "2.41.0", &log_a);
    let git_b = make_counting_git(&bin_b, "git", "2.42.3", &log_b);

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    env.remove("ORD_GIT");
    env.set("PATH", &bin_a);
    env.set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    env.remove("MSYSTEM");

    // 1. Cold miss probes git_a once and writes user-level cache under ORD_CONFIG_HOME.
    clear_process_caches();
    let first = Git::find(&root).unwrap();
    assert_eq!(first.version(), (2, 41, 0));
    assert_eq!(spawn_count(&log_a), 1);
    let cache_path = user_version_cache_path().unwrap();
    assert_eq!(cache_path, cfg_home.join("git-version-cache"));
    assert!(cache_path.is_file(), "user version cache should be written");
    assert!(
        !root.join(".ord").exists(),
        "Git::find must never create .ord/ in a plain repository"
    );

    // 2. Simulated cold process hits user-level cache with 0 git spawns.
    clear_process_caches();
    let second = Git::find(&root).unwrap();
    assert_eq!(second.version(), (2, 41, 0));
    assert_eq!(
        spawn_count(&log_a),
        1,
        "warm user cache hit must not spawn git version"
    );

    // 3. Changing PATH to a different git binary invalidates cache and probes git_b.
    env.set("PATH", &bin_b);
    clear_process_caches();
    let third = Git::find(&root).unwrap();
    assert_eq!(third.version(), (2, 42, 3));
    assert_eq!(spawn_count(&log_b), 1);

    // 4. Setting ORD_GIT invalidates cache and probes git_a.
    env.set("ORD_GIT", &git_a);
    clear_process_caches();
    let fourth = Git::find(&root).unwrap();
    assert_eq!(fourth.version(), (2, 41, 0));
    assert_eq!(spawn_count(&log_a), 2);

    // 5. Changing PATHEXT with a different binary invalidates verbatim cache
    //    (keep .BAT so fake_git's git.bat remains resolvable on Windows).
    env.remove("ORD_GIT");
    env.set("PATH", &bin_b);
    env.set("PATHEXT", ".EXE;.BAT");
    clear_process_caches();
    let fifth = Git::find(&root).unwrap();
    assert_eq!(fifth.version(), (2, 42, 3));
    assert_eq!(spawn_count(&log_b), 2);

    // 6. Changing MSYSTEM invalidates cache (must re-probe even for same binary).
    env.set("MSYSTEM", "MINGW64");
    clear_process_caches();
    let sixth = Git::find(&root).unwrap();
    assert_eq!(sixth.version(), (2, 42, 3));
    assert_eq!(
        spawn_count(&log_b),
        3,
        "changing MSYSTEM must invalidate cached version"
    );

    // 7. Modifying the binary's size/mtime invalidates cache and picks up the new version.
    let updated_log_b = dir.path().join("count-b-updated");
    let _ = make_counting_git(&bin_b, "git", "2.44.99", &updated_log_b);
    assert!(git_b.is_file());
    clear_process_caches();
    let seventh = Git::find(&root).unwrap();
    assert_eq!(seventh.version(), (2, 44, 99));
    assert_eq!(spawn_count(&updated_log_b), 1);
}

#[test]
fn user_cache_falls_back_gracefully_on_corrupt_oversized_unwritable_and_symlink_paths() {
    let dir = TestDir::new("user-git-version-cache-fallback");
    let root = dir.path().join("repo");
    let cfg_home = dir.path().join("cfg-home");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&cfg_home).unwrap();

    let log = dir.path().join("count");
    let fake = make_counting_git(dir.path(), "git-fb", "2.43.1", &log);

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    env.set("ORD_GIT", &fake);

    let cache_path = cfg_home.join("git-version-cache");

    // 1. Corrupt cache content falls back to probing and repairs cache.
    fs::write(&cache_path, b"format = 1\ngarbage = yes\n").unwrap();
    clear_process_caches();
    let git = Git::find(&root).unwrap();
    assert_eq!(git.version(), (2, 43, 1));
    assert_eq!(spawn_count(&log), 1);

    // 2. Oversized cache file (> 64 KiB) is rejected safely and falls back.
    fs::write(&cache_path, vec![b'a'; 70 * 1024]).unwrap();
    clear_process_caches();
    let git = Git::find(&root).unwrap();
    assert_eq!(git.version(), (2, 43, 1));
    assert_eq!(spawn_count(&log), 2);

    // 3. Unwritable cache path (parent is a regular file) falls back without error.
    let blocking_file = dir.path().join("not-a-dir");
    fs::write(&blocking_file, b"occupied").unwrap();
    env.set("ORD_CONFIG_HOME", &blocking_file);
    clear_process_caches();
    let git = Git::find(&root).unwrap();
    assert_eq!(git.version(), (2, 43, 1));
    assert_eq!(spawn_count(&log), 3);

    // 4. Symlink at cache path is never followed for reads or overwritten on writes.
    #[cfg(unix)]
    {
        let sym_cfg = dir.path().join("sym-cfg");
        fs::create_dir_all(&sym_cfg).unwrap();
        let target = dir.path().join("sensitive-target");
        fs::write(&target, b"do-not-touch").unwrap();
        let sym_cache = sym_cfg.join("git-version-cache");
        std::os::unix::fs::symlink(&target, &sym_cache).unwrap();

        env.set("ORD_CONFIG_HOME", &sym_cfg);
        clear_process_caches();
        let git = Git::find(&root).unwrap();
        assert_eq!(git.version(), (2, 43, 1));
        assert_eq!(spawn_count(&log), 4);
        assert!(
            fs::symlink_metadata(&sym_cache)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink cache path must not be replaced"
        );
        assert_eq!(
            fs::read(&target).unwrap(),
            b"do-not-touch",
            "symlink target must never be modified"
        );
    }
}

#[test]
fn user_cache_path_respects_platform_env_precedence() {
    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", "/tmp/ord-cfg-test");
    assert_eq!(
        user_version_cache_path(),
        Some(PathBuf::from("/tmp/ord-cfg-test").join("git-version-cache"))
    );

    env.remove("ORD_CONFIG_HOME");
    #[cfg(not(windows))]
    {
        env.set("XDG_CACHE_HOME", "/tmp/xdg-cache-test");
        env.set("HOME", "/tmp/home-test");
        assert_eq!(
            user_version_cache_path(),
            Some(
                PathBuf::from("/tmp/xdg-cache-test")
                    .join("ord")
                    .join("git-version-cache")
            )
        );

        env.remove("XDG_CACHE_HOME");
        assert_eq!(
            user_version_cache_path(),
            Some(
                PathBuf::from("/tmp/home-test")
                    .join(".cache")
                    .join("ord")
                    .join("git-version-cache")
            )
        );
    }
    #[cfg(windows)]
    {
        env.set("LOCALAPPDATA", r"C:\Users\test\AppData\Local");
        assert_eq!(
            user_version_cache_path(),
            Some(
                PathBuf::from(r"C:\Users\test\AppData\Local")
                    .join("ord")
                    .join("git-version-cache")
            )
        );
    }
}
