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
    assert!(rendered.starts_with("format = 10\n") && rendered.ends_with("end = 1\n"));
    assert!(parse_cache(rendered.as_bytes()).is_some());

    // Round-trip every Normalization variant through format 10.
    for norm in [
        pqvcs_cli_core::wc::portable::Normalization::None,
        pqvcs_cli_core::wc::portable::Normalization::Canonical,
        pqvcs_cli_core::wc::portable::Normalization::Hfs,
    ] {
        cache.config.normalization = norm;
        let text = render_cache(&cache);
        let parsed = parse_cache(text.as_bytes()).expect("format 10 round-trip");
        assert_eq!(parsed.config.normalization, norm);
    }
    cache.config.normalization = pqvcs_cli_core::wc::portable::Normalization::None;

    // Empty, zero-filled, and legacy format-4..format-9 inputs are rejected.
    assert!(parse_cache(b"").is_none());
    assert!(parse_cache(&vec![0u8; rendered.len()]).is_none());
    assert!(parse_cache(b"\0\0\0\n").is_none());
    let legacy_v4 = rendered
        .replacen("format = 10\n", "format = 4\n", 1)
        .replacen("end = 1\n", "", 1);
    assert!(parse_cache(legacy_v4.as_bytes()).is_none());
    let legacy_v5 = rendered.replacen("format = 10\n", "format = 5\n", 1);
    assert!(parse_cache(legacy_v5.as_bytes()).is_none());
    let legacy_v6 = rendered.replacen("format = 10\n", "format = 6\n", 1);
    assert!(parse_cache(legacy_v6.as_bytes()).is_none());
    let legacy_v7 = rendered.replacen("format = 10\n", "format = 7\n", 1);
    assert!(parse_cache(legacy_v7.as_bytes()).is_none());
    let legacy_v8 = rendered.replacen("format = 10\n", "format = 8\n", 1);
    assert!(parse_cache(legacy_v8.as_bytes()).is_none());
    let legacy_v9 = rendered.replacen("format = 10\n", "format = 9\n", 1);
    assert!(parse_cache(legacy_v9.as_bytes()).is_none());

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
