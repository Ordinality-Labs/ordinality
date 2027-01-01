use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::binary::test_support::{fake_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::{
    clear_process_caches, resolved_path, selected_executable, user_version_cache_path, Git,
};
use pqvcs_cli_git::git::config::{read, read_cache_valid_at};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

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
        let log_str = batch_path(log);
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

    // 5. Changing PATHEXT misses verbatim lookup, but multi-entry cache retains
    //    step 3's bin_b entry so lookup_for_resolved reuses git_b's version
    //    without spawning git_b and records the new PATHEXT verbatim entry
    //    (keep .BAT so fake_git's git.bat remains resolvable on Windows).
    env.remove("ORD_GIT");
    env.set("PATH", &bin_b);
    env.set("PATHEXT", ".EXE;.BAT");
    clear_process_caches();
    let fifth = Git::find(&root).unwrap();
    assert_eq!(fifth.version(), (2, 42, 3));
    assert_eq!(
        spawn_count(&log_b),
        1,
        "multi-entry cache retains git_b across ORD_GIT switch and avoids re-spawning"
    );

    // 6. Changing MSYSTEM invalidates cache (must re-probe even for same binary).
    env.set("MSYSTEM", "MINGW64");
    clear_process_caches();
    let sixth = Git::find(&root).unwrap();
    assert_eq!(sixth.version(), (2, 42, 3));
    assert_eq!(
        spawn_count(&log_b),
        2,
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

fn count_cache_entries(cache_path: &Path) -> usize {
    fs::read_to_string(cache_path)
        .unwrap_or_default()
        .lines()
        .filter(|line| *line == "entry = 1")
        .count()
}

#[test]
fn multi_entry_cache_alternating_paths_and_mru_eviction() {
    let dir = TestDir::new("user-git-version-cache-mru");
    let root = dir.path().join("repo");
    let cfg_home = dir.path().join("cfg-home");
    let bin_a = dir.path().join("bin-a");
    let bin_b = dir.path().join("bin-b");
    for d in [&root, &cfg_home, &bin_a, &bin_b] {
        fs::create_dir_all(d).unwrap();
    }

    let log_a = dir.path().join("count-a");
    let log_b = dir.path().join("count-b");
    let _git_a = make_counting_git(&bin_a, "git", "2.41.0", &log_a);
    let _git_b = make_counting_git(&bin_b, "git", "2.42.0", &log_b);

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    env.remove("ORD_GIT");
    env.remove("MSYSTEM");
    env.set("PATHEXT", ".EXE;.BAT");

    // 1. Alternating between two distinct PATH environments warms each once and
    //    then hits verbatim on every subsequent cold start without thrashing.
    let path_1 = std::env::join_paths([dir.path().join("empty-1"), bin_a.clone()]).unwrap();
    let path_2 = std::env::join_paths([dir.path().join("empty-2"), bin_b.clone()]).unwrap();

    env.set("PATH", &path_1);
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().version(), (2, 41, 0));
    assert_eq!(spawn_count(&log_a), 1);

    env.set("PATH", &path_2);
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().version(), (2, 42, 0));
    assert_eq!(spawn_count(&log_b), 1);

    for _ in 0..3 {
        env.set("PATH", &path_1);
        clear_process_caches();
        assert_eq!(Git::find(&root).unwrap().version(), (2, 41, 0));
        env.set("PATH", &path_2);
        clear_process_caches();
        assert_eq!(Git::find(&root).unwrap().version(), (2, 42, 0));
    }
    assert_eq!(spawn_count(&log_a), 1);
    assert_eq!(spawn_count(&log_b), 1);

    // 2. Entry cap (16) evicts oldest entries in MRU order.
    let cache_path = cfg_home.join("git-version-cache");
    for i in 0..16usize {
        let extra = dir.path().join(format!("slot-{i}"));
        let p = std::env::join_paths([extra, bin_b.clone()]).unwrap();
        env.set("PATH", &p);
        clear_process_caches();
        assert_eq!(Git::find(&root).unwrap().version(), (2, 42, 0));
    }
    assert_eq!(count_cache_entries(&cache_path), 16);
    assert_eq!(
        spawn_count(&log_b),
        1,
        "all 16 slots resolve to git_b and reuse its cached version without spawning"
    );

    // path_1 (bin_a) was older than the 16 newest entries and must be evicted,
    // so probing path_1 again spawns git_a once and promotes path_1 to MRU.
    env.set("PATH", &path_1);
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().version(), (2, 41, 0));
    assert_eq!(spawn_count(&log_a), 2, "evicted path_1 must re-probe git_a");
    assert_eq!(count_cache_entries(&cache_path), 16);
}

#[test]
fn user_cache_enforces_byte_size_bound_and_upgrades_format_1() {
    let dir = TestDir::new("user-git-version-cache-bounds");
    let root = dir.path().join("repo");
    let cfg_home = dir.path().join("cfg-home");
    let bin_dir = dir.path().join("bin");
    for d in [&root, &cfg_home, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let log = dir.path().join("count");
    let _git = make_counting_git(&bin_dir, "git", "2.43.0", &log);
    let cache_path = cfg_home.join("git-version-cache");

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    env.remove("ORD_GIT");
    env.remove("MSYSTEM");
    env.set("PATHEXT", ".EXE;.BAT");
    env.set("PATH", &bin_dir);

    // 1. Legacy format = 1 file falls back to one-time probe and upgrades to format = 2.
    fs::write(
        &cache_path,
        "format = 1\nversion = 2.43.0\nbinary = 1 1 /bin/git\nbinary_id = none\nord_git = none\npath = none\npathext = none\nmsystem = none\nend = 1\n",
    )
    .unwrap();
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().version(), (2, 43, 0));
    assert_eq!(spawn_count(&log), 1);
    let upgraded = fs::read_to_string(&cache_path).unwrap();
    assert!(
        upgraded.starts_with("format = 2\n"),
        "cache should atomically upgrade to format = 2"
    );

    // 2. Large PATH entries are evicted to stay strictly within 64 KiB.
    let seg = "a".repeat(200);
    for i in 0..6usize {
        let mut dirs: Vec<PathBuf> = (0..80)
            .map(|j| dir.path().join(format!("pad-{i}-{j}-{seg}")))
            .collect();
        dirs.push(bin_dir.clone());
        let big_path = std::env::join_paths(dirs).unwrap();
        env.set("PATH", &big_path);
        clear_process_caches();
        assert_eq!(Git::find(&root).unwrap().version(), (2, 43, 0));
        let size = fs::metadata(&cache_path).unwrap().len();
        assert!(
            size <= 64 * 1024,
            "cache file size {size} exceeded 64 KiB bound"
        );
    }
    let retained = count_cache_entries(&cache_path);
    assert!(
        (1..6).contains(&retained),
        "byte-size cap should evict older large entries (retained={retained})"
    );

    // 3. A single entry larger than 64 KiB is not written and preserves existing cache.
    let before = fs::read(&cache_path).unwrap();
    let mut huge_dirs: Vec<PathBuf> = (0..350)
        .map(|j| dir.path().join(format!("huge-{j}-{seg}")))
        .collect();
    huge_dirs.push(bin_dir.clone());
    let huge_path = std::env::join_paths(huge_dirs).unwrap();
    env.set("PATH", &huge_path);
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().version(), (2, 43, 0));
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        before,
        "oversized single entry must not overwrite existing valid cache"
    );
}

#[test]
fn selected_executable_uses_user_cache_and_skips_relative_path_envs() {
    let dir = TestDir::new("selected-exe-user-cache");
    let root = dir.path().join("repo");
    let cfg_home = dir.path().join("cfg-home");
    let first_dir = dir.path().join("first");
    let second_dir = dir.path().join("second");
    for d in [&root, &cfg_home, &first_dir, &second_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let log = dir.path().join("count");
    let git_second = make_counting_git(&second_dir, "git", "2.44.0", &log);
    let expected_second = resolved_path(&git_second);

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    env.remove("ORD_GIT");
    env.remove("MSYSTEM");
    env.set("PATHEXT", ".EXE;.BAT");

    let path_env = std::env::join_paths([first_dir.as_path(), second_dir.as_path()]).unwrap();
    env.set("PATH", &path_env);

    // Warm user cache via Git::find.
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().exe(), expected_second.as_path());

    // Add a shadowing git in first_dir; selected_executable on a cold process
    // hits the user cache verbatim without scanning PATH.
    let git_first = make_counting_git(&first_dir, "git", "2.45.0", &log);
    let expected_first = resolved_path(&git_first);
    clear_process_caches();
    assert_eq!(
        selected_executable(),
        Some(expected_second.clone()),
        "selected_executable must reuse user cache without scanning PATH"
    );

    // Removing the cached binary invalidates stat_binary_key and triggers a fresh PATH scan.
    fs::remove_file(&git_second).unwrap();
    clear_process_caches();
    assert_eq!(
        selected_executable(),
        Some(expected_first),
        "selected_executable must fall back to PATH scan when cached binary disappears"
    );

    // Relative PATH segments must never be cached in git-version-cache.
    let rel_cfg = dir.path().join("rel-cfg");
    fs::create_dir_all(&rel_cfg).unwrap();
    env.set("ORD_CONFIG_HOME", &rel_cfg);
    let rel_path = std::env::join_paths([Path::new("."), first_dir.as_path()]).unwrap();
    env.set("PATH", &rel_path);
    clear_process_caches();
    assert_eq!(Git::find(&root).unwrap().version(), (2, 45, 0));
    assert!(
        !rel_cfg.join("git-version-cache").exists(),
        "environments with relative PATH segments must not be written to user cache"
    );
}

#[test]
fn warm_config_cache_mismatched_path_populates_user_cache_without_writing_config_cache() {
    let dir = TestDir::new("warm-cache-populates-user-cache");
    let root = dir.path().join("repo");
    let cfg_home = dir.path().join("cfg-home");
    let orig_bin = dir.path().join("orig-bin");
    let alt_dir_1 = dir.path().join("alt-1");
    let alt_dir_2 = dir.path().join("alt-2");
    let other_bin = dir.path().join("other-bin");
    for d in [
        &root, &cfg_home, &orig_bin, &alt_dir_1, &alt_dir_2, &other_bin,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let mut env = EnvGuard::new();
    env.set("ORD_CONFIG_HOME", &cfg_home);
    env.remove("ORD_GIT");
    env.remove("MSYSTEM");
    env.set("PATHEXT", ".EXE;.CMD;.BAT");
    env.set("HOME", dir.path());
    env.set("USERPROFILE", dir.path());
    env.set("XDG_CONFIG_HOME", dir.path().join("xdg-config"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");

    // Create colocated repo using real git first.
    let real_git = Git::find(&root).unwrap().exe().to_path_buf();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let status = std::process::Command::new(&real_git)
        .args(["init", "-q"])
        .arg(&root)
        .status()
        .unwrap();
    assert!(status.success());

    // Build two distinct wrappers around real_git.
    let make_wrapper = |bin: &Path, log: &Path| {
        #[cfg(not(windows))]
        {
            let real_q = pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git);
            let log_q = pqvcs_cli_git::git::binary::test_support::shell_quote(log);
            fake_git(
                bin,
                "git",
                &format!("#!/bin/sh\necho x >> {log_q}\nexec {real_q} \"$@\"\n"),
                "",
            )
        }
        #[cfg(windows)]
        {
            fake_git(
                bin,
                "git",
                "",
                &format!(
                    "@echo off\r\necho x>>\"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
                    batch_path(log),
                    batch_path(&real_git)
                ),
            )
        }
    };

    let orig_log = dir.path().join("orig-log");
    let other_log = dir.path().join("other-log");
    let _orig_git = make_wrapper(&orig_bin, &orig_log);
    let _other_git = make_wrapper(&other_bin, &other_log);

    // Populate .ord/git/config-cache under orig_bin.
    env.set("PATH", &orig_bin);
    clear_process_caches();
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let config_cache_path = repo.dir().join("git").join("config-cache");
    let initial_config_bytes = fs::read(&config_cache_path).unwrap();
    let initial_config_mtime = fs::metadata(&config_cache_path)
        .unwrap()
        .modified()
        .unwrap();
    let spawns_after_setup = spawn_count(&orig_log);

    // Clear user cache so read_cache_valid_at starts with a cold user cache.
    let user_cache_path = cfg_home.join("git-version-cache");
    let _ = fs::remove_file(&user_cache_path);

    let path_alt_1 = std::env::join_paths([alt_dir_1.as_path(), orig_bin.as_path()]).unwrap();
    let path_alt_2 = std::env::join_paths([alt_dir_2.as_path(), orig_bin.as_path()]).unwrap();

    // 1. First read-only run under path_alt_1 populates user cache without spawning git
    //    or touching .ord/git/config-cache.
    env.set("PATH", &path_alt_1);
    clear_process_caches();
    assert!(read_cache_valid_at(&root).unwrap().is_some());
    assert_eq!(spawn_count(&orig_log), spawns_after_setup);
    assert_eq!(count_cache_entries(&user_cache_path), 1);
    assert_eq!(fs::read(&config_cache_path).unwrap(), initial_config_bytes);
    assert_eq!(
        fs::metadata(&config_cache_path)
            .unwrap()
            .modified()
            .unwrap(),
        initial_config_mtime
    );

    // 2. Second cold run under path_alt_1 hits user cache verbatim without rewriting it.
    let user_cache_bytes_1 = fs::read(&user_cache_path).unwrap();
    let user_cache_mtime_1 = fs::metadata(&user_cache_path).unwrap().modified().unwrap();
    clear_process_caches();
    assert!(read_cache_valid_at(&root).unwrap().is_some());
    assert_eq!(fs::read(&user_cache_path).unwrap(), user_cache_bytes_1);
    assert_eq!(
        fs::metadata(&user_cache_path).unwrap().modified().unwrap(),
        user_cache_mtime_1
    );

    // 3. Warming path_alt_2 retains both environments in the user cache.
    env.set("PATH", &path_alt_2);
    clear_process_caches();
    assert!(read_cache_valid_at(&root).unwrap().is_some());
    assert_eq!(spawn_count(&orig_log), spawns_after_setup);
    assert_eq!(count_cache_entries(&user_cache_path), 2);

    // Alternating path_alt_1 and path_alt_2 hits without rewriting user cache.
    let user_cache_bytes_2 = fs::read(&user_cache_path).unwrap();
    let user_cache_mtime_2 = fs::metadata(&user_cache_path).unwrap().modified().unwrap();
    for p in [&path_alt_1, &path_alt_2, &path_alt_1] {
        env.set("PATH", p);
        clear_process_caches();
        assert!(read_cache_valid_at(&root).unwrap().is_some());
    }
    assert_eq!(fs::read(&user_cache_path).unwrap(), user_cache_bytes_2);
    assert_eq!(
        fs::metadata(&user_cache_path).unwrap().modified().unwrap(),
        user_cache_mtime_2
    );

    // 4. A PATH resolving to a different git binary detects the change and misses warm cache.
    env.set("PATH", &other_bin);
    clear_process_caches();
    assert!(
        read_cache_valid_at(&root).unwrap().is_none(),
        "different git binary must invalidate warm config-cache"
    );
    assert_eq!(spawn_count(&other_log), 0);

    // 5. Unwritable user cache directory still succeeds and leaves config-cache untouched.
    let blocking_file = dir.path().join("blocked-cfg-home");
    fs::write(&blocking_file, b"occupied").unwrap();
    env.set("ORD_CONFIG_HOME", &blocking_file);
    env.set("PATH", &path_alt_1);
    clear_process_caches();
    assert!(read_cache_valid_at(&root).unwrap().is_some());
    assert_eq!(fs::read(&config_cache_path).unwrap(), initial_config_bytes);
    assert_eq!(
        fs::metadata(&config_cache_path)
            .unwrap()
            .modified()
            .unwrap(),
        initial_config_mtime
    );
}
