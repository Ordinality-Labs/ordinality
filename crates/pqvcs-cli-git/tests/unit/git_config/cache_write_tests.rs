#[cfg(unix)]
use super::Path;
use super::{
    fs, init_repos, isolate_git_env, parse_cache, read, read_cache, read_cache_valid, render_cache,
    sample_cache, write_cache, CandidateFile, EnvGuard, FileKey, Git, HashAlgorithm, PathBuf,
    Profile, RefStorage, Repo, TestDir,
};

#[test]
fn config_candidates_deduplicates_paths_present_in_config_files() {
    let dir = TestDir::new("config-candidates-dedup");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let gitconfig = dir.path().join(".gitconfig");
    fs::write(&gitconfig, b"[user]\n\tname = Dedup Tester\n").unwrap();

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let cache_path = repo.dir().join("git").join("config-cache");
    let cache = read_cache(&cache_path).expect("config-cache should be written and parseable");
    assert!(
        cache.files.iter().any(|f| f.path == gitconfig),
        "~/.gitconfig should be recorded in config files: {:?}",
        cache.files
    );
    assert!(
        !cache.candidates.iter().any(|c| c.path == gitconfig),
        "~/.gitconfig already in config_files must not be duplicated in candidates: {:?}",
        cache.candidates
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn write_cache_retries_transient_busy_errors_and_cleans_up_temp_on_failure() {
    use std::cell::Cell;
    use std::io;
    use std::rc::Rc;

    use pqvcs_cli_git::git::atomic_write::TestRenameHookGuard;

    let dir = TestDir::new("config-cache-busy");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let cache_path = repo.dir().join("git").join("config-cache");
    let cache = read_cache(&cache_path).expect("initial cache");
    let initial_bytes = fs::read(&cache_path).unwrap();

    // Transient busy errors are retried and atomically replace config-cache.
    let attempts = Rc::new(Cell::new(0usize));
    let attempts_hook = Rc::clone(&attempts);
    let guard = TestRenameHookGuard::install(move |from, to| {
        let n = attempts_hook.get() + 1;
        attempts_hook.set(n);
        if n <= 2 {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            fs::rename(from, to)
        }
    });
    write_cache(&cache_path, &cache).unwrap();
    drop(guard);
    assert_eq!(attempts.get(), 3);
    assert_eq!(fs::read(&cache_path).unwrap(), initial_bytes);

    // Persistent busy error preserves existing config-cache and removes temp files.
    let guard =
        TestRenameHookGuard::install(|_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(write_cache(&cache_path, &cache).is_err());
    drop(guard);
    assert_eq!(fs::read(&cache_path).unwrap(), initial_bytes);
    let leftover: Vec<_> = fs::read_dir(cache_path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}

#[test]
fn write_cache_performs_no_file_sync_or_dir_flush() {
    use pqvcs_cli_git::git::atomic_write::file_sync_log;

    let dir = TestDir::new("config-cache-no-sync");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let cache_path = repo.dir().join("git").join("config-cache");

    file_sync_log::take();
    pqvcs_cli_core::repo::dir_flush_log::take();
    read(&git, &repo).unwrap();
    assert!(cache_path.exists());
    assert!(file_sync_log::take().is_empty());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());

    let cache = read_cache(&cache_path).expect("written config-cache");
    write_cache(&cache_path, &cache).unwrap();
    assert!(file_sync_log::take().is_empty());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
}

#[test]
fn config_cache_rejects_empty_zero_filled_legacy_and_tail_truncated_inputs() {
    let mut cache = sample_cache();
    cache.files.push(FileKey {
        path: PathBuf::from("/tmp/repo/.git/config"),
        size: 100,
        mtime_ns: 12345,
    });
    cache.candidates.push(CandidateFile {
        path: PathBuf::from("/tmp/example/.gitconfig"),
        key: None,
    });
    let rendered = render_cache(&cache);
    assert!(rendered.starts_with("format = 14\n") && rendered.ends_with("end = 1\n"));
    assert!(parse_cache(rendered.as_bytes()).is_some());

    // Round-trip every Normalization variant through format 14.
    for norm in [
        pqvcs_cli_core::wc::portable::Normalization::None,
        pqvcs_cli_core::wc::portable::Normalization::Canonical,
        pqvcs_cli_core::wc::portable::Normalization::Hfs,
    ] {
        cache.config.normalization = norm;
        let text = render_cache(&cache);
        let parsed = parse_cache(text.as_bytes()).expect("format 14 round-trip");
        assert_eq!(parsed.config.normalization, norm);
    }
    cache.config.normalization = pqvcs_cli_core::wc::portable::Normalization::None;

    // Round-trip every sparse_checkout_cone variant through format 14.
    for cone in [None, Some(true), Some(false)] {
        cache.config.sparse_checkout_cone = cone;
        let text = render_cache(&cache);
        let parsed = parse_cache(text.as_bytes()).expect("format 14 sparse_checkout_cone");
        assert_eq!(parsed.config.sparse_checkout_cone, cone);
    }
    cache.config.sparse_checkout_cone = None;
    let missing_cone = rendered
        .lines()
        .filter(|line| !line.starts_with("sparse_checkout_cone = "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    assert_ne!(missing_cone, rendered);
    assert!(parse_cache(missing_cone.as_bytes()).is_none());

    // Empty, zero-filled, and legacy format-4..format-13 inputs are rejected.
    assert!(parse_cache(b"").is_none());
    assert!(parse_cache(&vec![0u8; rendered.len()]).is_none());
    assert!(parse_cache(b"\0\0\0\n").is_none());
    let legacy_v4 = rendered
        .replacen("format = 14\n", "format = 4\n", 1)
        .replacen("end = 1\n", "", 1);
    assert!(parse_cache(legacy_v4.as_bytes()).is_none());
    for legacy in ["5", "6", "7", "8", "9", "10", "11", "12", "13"] {
        let legacy_text = rendered.replacen("format = 14\n", &format!("format = {legacy}\n"), 1);
        assert!(
            parse_cache(legacy_text.as_bytes()).is_none(),
            "legacy format {legacy} must be rejected"
        );
    }

    // Tail truncation right after msystem, file, or candidate is rejected.
    for marker in ["msystem = none\n", "file = ", "candidate = "] {
        let pos = rendered.find(marker).expect("marker present");
        let nl = rendered.get(pos..).and_then(|s| s.find('\n')).unwrap();
        let cut = pos.saturating_add(nl).saturating_add(1);
        assert!(parse_cache(rendered.get(..cut).unwrap().as_bytes()).is_none());
    }

    // End-to-end: read_with_discovery falls back to read_fresh on empty, zero-filled,
    // and tail-truncated config-cache files and rewrites a valid format-5 cache.
    let dir = TestDir::new("config-cache-power-loss");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let expected = read(&git, &repo).unwrap();
    let cache_path = repo.dir().join("git").join("config-cache");
    let good = fs::read_to_string(&cache_path).unwrap();
    let pos = good.find("msystem = ").expect("msystem line");
    let nl = good.get(pos..).and_then(|s| s.find('\n')).unwrap();
    let cut = pos.saturating_add(nl).saturating_add(1);
    let tail_truncated = good.get(..cut).unwrap().as_bytes().to_vec();

    for corrupt in [Vec::new(), vec![0u8; good.len()], tail_truncated] {
        fs::write(&cache_path, &corrupt).unwrap();
        assert!(read_cache(&cache_path).is_none());
        let recovered = read(&git, &repo).unwrap();
        assert_eq!(format!("{recovered:?}"), format!("{expected:?}"));
        assert!(read_cache(&cache_path).is_some());
    }
}

#[cfg(unix)]
#[test]
fn unix_standard_usr_bin_git_omits_redundant_usr_etc_gitconfig_candidate() {
    if !Path::new("/usr/bin/git").exists() || Path::new("/usr/etc/gitconfig").exists() {
        return;
    }
    let dir = TestDir::new("config-candidates-usr-etc");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("GIT_CONFIG_NOSYSTEM");
    env.set("ORD_GIT", "/usr/bin/git");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let cache_path = repo.dir().join("git").join("config-cache");
    let cache = read_cache(&cache_path).expect("config-cache should be written");
    assert!(
        !cache
            .candidates
            .iter()
            .any(|c| c.path == Path::new("/usr/etc/gitconfig")),
        "standard /usr/bin/git must not record redundant /usr/etc/gitconfig candidate: {:?}",
        cache.candidates
    );
}

#[test]
fn config_cache_tracks_external_and_info_attributes_and_invalidates_on_creation() {
    let dir = TestDir::new("config-cache-attrs");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let cfg = read(&git, &repo).unwrap();
    assert!(!cfg.attributes_file_exists);
    assert!(!cfg.info_attributes_exists);
    assert!(!cfg.has_external_attributes());

    // Warm cache should hit while both attribute files remain absent.
    let (_, warm_cfg) = read_cache_valid(&repo)
        .unwrap()
        .expect("warm config-cache should hit");
    assert!(!warm_cfg.has_external_attributes());

    // Creating .git/info/attributes invalidates the warm cache immediately.
    let info_attrs = root.join(".git").join("info").join("attributes");
    fs::create_dir_all(info_attrs.parent().unwrap()).unwrap();
    fs::write(&info_attrs, b"*.bin filter=lfs\n").unwrap();
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "creating .git/info/attributes must invalidate config-cache immediately"
    );

    let cfg_with_info = read(&git, &repo).unwrap();
    assert!(!cfg_with_info.attributes_file_exists);
    assert!(cfg_with_info.info_attributes_exists);
    assert!(cfg_with_info.has_external_attributes());

    // Remove .git/info/attributes and re-warm.
    fs::remove_file(&info_attrs).unwrap();
    assert!(read_cache_valid(&repo).unwrap().is_none());
    let cfg_clean = read(&git, &repo).unwrap();
    assert!(!cfg_clean.has_external_attributes());

    // Creating the default global attributes file invalidates the warm cache immediately.
    let global_attrs = cfg_clean
        .attributes_file
        .clone()
        .expect("default global attributes_file should be set");
    fs::create_dir_all(global_attrs.parent().unwrap()).unwrap();
    fs::write(&global_attrs, b"*.bin filter=lfs\n").unwrap();
    assert!(
        read_cache_valid(&repo).unwrap().is_none(),
        "creating default global attributes file must invalidate config-cache immediately"
    );

    let cfg_with_global = read(&git, &repo).unwrap();
    assert!(cfg_with_global.attributes_file_exists);
    assert!(!cfg_with_global.info_attributes_exists);
    assert!(cfg_with_global.has_external_attributes());
}

#[cfg(unix)]
#[test]
fn config_probe_handles_read_only_git_dir_gracefully() {
    use std::os::unix::fs::PermissionsExt;

    struct RestorePerms(PathBuf, u32);
    impl Drop for RestorePerms {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    let dir = TestDir::new("config-probe-readonly");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let git_dir = root.join(".git");
    let orig_mode = fs::metadata(&git_dir).unwrap().permissions().mode();
    let _restore = RestorePerms(git_dir.clone(), orig_mode);

    fs::set_permissions(&git_dir, fs::Permissions::from_mode(0o555)).unwrap();

    // Reading config with a read-only .git directory must succeed without error
    // and fall back to Normalization::None (on non-root Unix where probe write fails).
    let cfg = read(&git, &repo).unwrap();
    assert!(matches!(cfg.ref_storage, RefStorage::Files));
    assert_eq!(
        cfg.normalization,
        pqvcs_cli_core::wc::portable::Normalization::None
    );
}

#[test]
fn config_probe_skips_normalization_for_reftable_storage() {
    let dir = TestDir::new("config-probe-reftable");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    fs::create_dir_all(&root).unwrap();
    let init = std::process::Command::new("git")
        .arg("init")
        .arg("--quiet")
        .arg("--ref-format=reftable")
        .arg(&root)
        .output()
        .unwrap();
    if !init.status.success() {
        // Older Git without reftable support; skip gracefully.
        return;
    }
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let git = Git::find(&root).unwrap();
    let cfg = read(&git, &repo).unwrap();
    assert!(matches!(cfg.ref_storage, RefStorage::Reftable));
    assert_eq!(
        cfg.normalization,
        pqvcs_cli_core::wc::portable::Normalization::None
    );
}

fn test_file_key(path: &std::path::Path) -> FileKey {
    let metadata = fs::metadata(path).unwrap();
    let mtime_ns = metadata
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    FileKey {
        path: path.to_path_buf(),
        size: metadata.len(),
        mtime_ns,
    }
}

fn logging_git(
    dir: &std::path::Path,
    name: &str,
    real: &std::path::Path,
    log_path: &std::path::Path,
) -> PathBuf {
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        pqvcs_cli_git::git::binary::test_support::shell_quote(log_path),
        pqvcs_cli_git::git::binary::test_support::shell_quote(real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        super::batch_path(log_path),
        super::batch_path(real)
    );
    pqvcs_cli_git::git::binary::test_support::fake_git(dir, name, &unix, &windows)
}

fn parse_logged_subcommand(line: &str) -> Option<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    let mut skip = false;
    for token in tokens {
        if skip {
            skip = false;
            continue;
        }
        if matches!(token.as_str(), "-c" | "-C") {
            skip = true;
            continue;
        }
        if token.starts_with('-') {
            continue;
        }
        return Some(token);
    }
    None
}

fn read_logged_subcommands(log_path: &std::path::Path) -> Vec<String> {
    if !log_path.exists() {
        return Vec::new();
    }
    fs::read_to_string(log_path)
        .unwrap()
        .lines()
        .filter_map(parse_logged_subcommand)
        .collect()
}

fn rebind_cache_to_fresh_wrapper(repo: &Repo, wrapper: &std::path::Path) {
    let cache_path = repo.dir().join("git").join("config-cache");
    let mut cache = read_cache(&cache_path).expect("config-cache should exist");
    let resolved = pqvcs_cli_git::git::binary::resolved_path(wrapper);
    cache.binary = test_file_key(&resolved);
    cache.ord_git = Some(wrapper.as_os_str().as_encoded_bytes().to_vec());
    write_cache(&cache_path, &cache).unwrap();
}

#[test]
fn config_edit_reuses_cached_version_and_best_effort_refreshes_cache() {
    use pqvcs_cli_git::git::binary::test_support::real_git;
    use pqvcs_cli_git::git::colocate;
    use pqvcs_cli_git::git::config::{find_and_read_best_effort, FoundGitConfig};
    use pqvcs_cli_git::git_wc_rules_read_only;

    let dir = TestDir::new("config-cache-best-effort-refresh");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    colocate::colocate(&repo).unwrap();
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let log_path = dir.path().join("git-spawns.log");
    let fresh_wrapper = logging_git(&bin_dir, "git-fresh-best-effort", &real, &log_path);
    rebind_cache_to_fresh_wrapper(&repo, &fresh_wrapper);
    env.set("ORD_GIT", &fresh_wrapper);

    // Edit `.git/config` so config inputs miss while the cached binary stays valid.
    let edit = real_git(&root, &["config", "--local", "user.name", "Alice"]);
    assert!(edit.status.success(), "{edit:?}");

    // First best-effort lookup: skips `git version` (<= 2 spawns: rev-parse + config)
    // and refreshes `.ord/git/config-cache`.
    let found = find_and_read_best_effort(&repo).unwrap();
    let FoundGitConfig::Ready(_, cfg) = found else {
        panic!("expected Ready config, got {found:?}");
    };
    assert_eq!(cfg.name.as_deref(), Some(b"Alice".as_slice()));

    let first_spawns = read_logged_subcommands(&log_path);
    assert!(
        !first_spawns.iter().any(|cmd| cmd == "version"),
        "config-only miss must not spawn `git version`: {first_spawns:?}"
    );
    assert!(
        first_spawns.len() <= 2,
        "first miss after .git/config edit should spawn at most 2 Git processes: {first_spawns:?}"
    );
    assert_eq!(first_spawns, vec!["rev-parse", "config"]);

    // Second lookup via both `find_and_read_best_effort` and `git_wc_rules_read_only`
    // must hit the refreshed cache with 0 additional Git spawns.
    let _ = fs::remove_file(&log_path);
    let found_again = find_and_read_best_effort(&repo).unwrap();
    let FoundGitConfig::Ready(_, cfg_again) = found_again else {
        panic!("expected Ready config on second call, got {found_again:?}");
    };
    assert_eq!(cfg_again.name.as_deref(), Some(b"Alice".as_slice()));

    let rules = git_wc_rules_read_only(&repo).unwrap();
    assert!(rules.excludes.is_some());

    let second_spawns = read_logged_subcommands(&log_path);
    assert!(
        second_spawns.is_empty(),
        "subsequent read-only lookups must hit refreshed cache with 0 Git spawns: {second_spawns:?}"
    );
}

#[test]
fn strict_read_only_and_git_find_reuse_cached_version_without_writing_cache() {
    use pqvcs_cli_git::git::binary::test_support::real_git;
    use pqvcs_cli_git::git::config::{find_and_read_read_only, FoundGitConfig};

    let dir = TestDir::new("config-cache-strict-ro-version");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let log_path = dir.path().join("git-spawns-ro.log");
    let fresh_wrapper = logging_git(&bin_dir, "git-fresh-strict-ro", &real, &log_path);
    rebind_cache_to_fresh_wrapper(&repo, &fresh_wrapper);
    env.set("ORD_GIT", &fresh_wrapper);

    let cache_path = repo.dir().join("git").join("config-cache");
    let before_bytes = fs::read(&cache_path).unwrap();

    let edit = real_git(&root, &["config", "--local", "user.name", "Bob"]);
    assert!(edit.status.success(), "{edit:?}");

    // Strict zero-write `find_and_read_read_only` must skip `git version` AND
    // leave `.ord/git/config-cache` untouched.
    let found = find_and_read_read_only(&repo).unwrap();
    let FoundGitConfig::Ready(_, cfg) = found else {
        panic!("expected Ready config, got {found:?}");
    };
    assert_eq!(cfg.name.as_deref(), Some(b"Bob".as_slice()));
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        before_bytes,
        "find_and_read_read_only must not modify config-cache on miss"
    );
    let spawns = read_logged_subcommands(&log_path);
    assert_eq!(
        spawns,
        vec!["rev-parse", "config"],
        "strict read-only miss must skip `git version`: {spawns:?}"
    );

    // `Git::find` (via `config::cached_version`) on a second uncached wrapper
    // must also reuse `cache.version` after `.git/config` changed with 0 spawns.
    // On Unix, route `ORD_GIT` through a symlinked directory so this test
    // exercises non-canonical `ORD_GIT` vs canonical `cache.binary.path` even
    // on Linux (matching macOS `/var` -> `/private/var` and Windows `\\?\`).
    let log_path_find = dir.path().join("git-spawns-find.log");
    let find_wrapper = logging_git(&bin_dir, "git-fresh-find", &real, &log_path_find);
    #[cfg(unix)]
    let find_wrapper = {
        let bin_link = dir.path().join("bin-link");
        std::os::unix::fs::symlink(&bin_dir, &bin_link).unwrap();
        bin_link.join(find_wrapper.file_name().unwrap())
    };
    rebind_cache_to_fresh_wrapper(&repo, &find_wrapper);
    env.set("ORD_GIT", &find_wrapper);

    let found_git = Git::find(&root).unwrap();
    assert_eq!(found_git.version(), git.version());
    let find_spawns = read_logged_subcommands(&log_path_find);
    assert!(
        find_spawns.is_empty(),
        "Git::find must reuse cached binary version even after .git/config changed: {find_spawns:?}"
    );
}

#[cfg(unix)]
#[test]
fn best_effort_succeeds_on_read_only_ord_git_dir_without_temp_files() {
    use std::os::unix::fs::PermissionsExt;

    use pqvcs_cli_git::git::binary::test_support::real_git;
    use pqvcs_cli_git::git::colocate;
    use pqvcs_cli_git::git::config::{find_and_read_best_effort, FoundGitConfig};
    use pqvcs_cli_git::git_wc_rules_read_only;

    struct RestoreDirMode {
        path: PathBuf,
        mode: u32,
    }
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
        }
    }

    let dir = TestDir::new("config-cache-ro-mount");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    colocate::colocate(&repo).unwrap();
    let real = Git::find(&root).unwrap().exe().to_path_buf();
    let git = Git::find(&root).unwrap();
    read(&git, &repo).unwrap();

    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let log_path = dir.path().join("git-spawns-ro-mount.log");
    let fresh_wrapper = logging_git(&bin_dir, "git-fresh-ro-mount", &real, &log_path);
    rebind_cache_to_fresh_wrapper(&repo, &fresh_wrapper);
    env.set("ORD_GIT", &fresh_wrapper);

    let edit = real_git(&root, &["config", "--local", "user.name", "ReadOnlyMount"]);
    assert!(edit.status.success(), "{edit:?}");

    let ord_git_dir = repo.dir().join("git");
    let orig_mode = fs::metadata(&ord_git_dir).unwrap().permissions().mode();
    fs::set_permissions(&ord_git_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let _restore = RestoreDirMode {
        path: ord_git_dir.clone(),
        mode: orig_mode,
    };

    let found = find_and_read_best_effort(&repo).unwrap();
    let FoundGitConfig::Ready(_, cfg) = found else {
        panic!("expected Ready config on read-only .ord/git, got {found:?}");
    };
    assert_eq!(cfg.name.as_deref(), Some(b"ReadOnlyMount".as_slice()));

    let rules = git_wc_rules_read_only(&repo).unwrap();
    assert!(rules.excludes.is_some());

    let spawns = read_logged_subcommands(&log_path);
    assert!(
        !spawns.iter().any(|cmd| cmd == "version"),
        "read-only .ord/git miss must still skip `git version`: {spawns:?}"
    );

    let leftover: Vec<String> = fs::read_dir(&ord_git_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(
        leftover.is_empty(),
        "read-only .ord/git must not leave temp files behind: {leftover:?}"
    );
}

#[test]
fn concurrent_best_effort_refreshes_never_corrupt_config_cache() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use pqvcs_cli_core::repo::LockMode;
    use pqvcs_cli_git::git::binary::test_support::real_git;
    use pqvcs_cli_git::git::colocate;
    use pqvcs_cli_git::git::config::{find_and_read, find_and_read_best_effort, FoundGitConfig};
    use pqvcs_cli_git::git_wc_rules_read_only;

    let dir = TestDir::new("config-cache-concurrent-refresh");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    colocate::colocate(&repo).unwrap();
    let FoundGitConfig::Ready(_, _) = find_and_read(&repo).unwrap() else {
        panic!("expected Ready initial config");
    };

    let cache_path = repo.dir().join("git").join("config-cache");
    // Release the initial write lock so concurrent read-only handles can open `.ord/`.
    drop(repo);

    // Invalidate `.git/config` so every reader races to refresh `.ord/git/config-cache`.
    let edit = real_git(&root, &["config", "--local", "user.name", "Concurrent"]);
    assert!(edit.status.success(), "{edit:?}");

    let thread_count: usize = 6;
    let barrier = Arc::new(Barrier::new(thread_count));
    let root_arc = Arc::new(root);

    let handles: Vec<_> = (0..thread_count)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            let root = Arc::clone(&root_arc);
            thread::spawn(move || {
                let repo = Repo::open(&root, LockMode::Read).unwrap();
                barrier.wait();
                for _ in 0..4 {
                    let found = find_and_read_best_effort(&repo).unwrap();
                    let FoundGitConfig::Ready(_, cfg) = found else {
                        panic!("expected Ready config under concurrency, got {found:?}");
                    };
                    assert_eq!(cfg.name.as_deref(), Some(b"Concurrent".as_slice()));
                    let rules = git_wc_rules_read_only(&repo).unwrap();
                    assert!(rules.excludes.is_some());
                }
            })
        })
        .collect();

    for handle in handles {
        handle.join().expect("reader thread panicked");
    }

    let parsed = read_cache(&cache_path)
        .expect("config-cache must remain valid and parseable after concurrent refreshes");
    assert_eq!(
        parsed.config.name.as_deref(),
        Some(b"Concurrent".as_slice())
    );

    let leftover: Vec<String> = fs::read_dir(cache_path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(
        leftover.is_empty(),
        "concurrent refreshes must not leave temp files behind: {leftover:?}"
    );
}

#[test]
fn read_read_only_hits_warm_cache_and_never_writes_on_miss() {
    use pqvcs_cli_git::git::binary::test_support::real_git;
    use pqvcs_cli_git::git::config::read_read_only;

    let dir = TestDir::new("config-read-read-only");
    let root = dir.path().join("repo");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");

    let repo = init_repos(&root);
    let git = Git::find(&root).unwrap();
    let cache_path = repo.dir().join("git").join("config-cache");
    assert!(!cache_path.exists());

    // Cold miss: reads config without creating `.ord/git/config-cache`.
    let cold = read_read_only(&git, &repo).unwrap();
    assert!(
        !cache_path.exists(),
        "read_read_only must not create config-cache on miss"
    );

    // Warm the cache via `read`, then point a logging wrapper at the warm cache.
    let real = git.exe().to_path_buf();
    read(&git, &repo).unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let log_path = dir.path().join("git-spawns-rro.log");
    let wrapper = logging_git(&bin_dir, "git-rro", &real, &log_path);
    rebind_cache_to_fresh_wrapper(&repo, &wrapper);
    env.set("ORD_GIT", &wrapper);
    let wrapped_git = Git::find(&root).unwrap();
    let _ = fs::remove_file(&log_path);

    // Warm hit: zero Git spawns and matches cold config.
    let warm = read_read_only(&wrapped_git, &repo).unwrap();
    assert_eq!(warm.object_format, cold.object_format);
    assert!(
        read_logged_subcommands(&log_path).is_empty(),
        "warm read_read_only must not spawn git"
    );

    // Stale cache miss: falls back to uncached probing without modifying config-cache.
    let before_bytes = fs::read(&cache_path).unwrap();
    let edit = real_git(&root, &["config", "--local", "user.name", "ReadOnlyStale"]);
    assert!(edit.status.success(), "{edit:?}");
    let stale = read_read_only(&wrapped_git, &repo).unwrap();
    assert_eq!(stale.name.as_deref(), Some(b"ReadOnlyStale".as_slice()));
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        before_bytes,
        "read_read_only must not modify config-cache on stale miss"
    );
}
