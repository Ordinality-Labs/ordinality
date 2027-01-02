use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::Repo;
#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{
    fake_git, isolate_git_env, real_git, EnvGuard, TestDir,
};
use pqvcs_cli_git::git::config::{find_and_read, read_cache_valid_at, FoundGitConfig};
use pqvcs_cli_git::hooks::{
    detect_git_hooks, detect_git_hooks_in, has_git_hook, resolve_git_hook, validate_git_hook,
};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

fn write_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

/// Wrapper around the real Git binary that fails loudly once `disable_marker`
/// exists, proving whether hook resolution spawned `git`.
fn probe_git_wrapper(dir: &Path, real: &Path, disable_marker: &Path) -> PathBuf {
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nif [ -e {} ]; then\n    echo 'unexpected git spawn' >&2\n    exit 42\nfi\nexec {} \"$@\"\n",
        shell_quote(disable_marker),
        shell_quote(real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\nif exist \"{}\" (\r\n  echo unexpected git spawn 1>&2\r\n  exit /b 42\r\n)\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(disable_marker),
        batch_path(real)
    );
    fake_git(dir, "git-hook-probe", &unix, &windows)
}

/// Wrapper around the real Git binary that logs every invocation's arguments
/// to `log_file` before delegating to `real`.
fn logging_git_wrapper(dir: &Path, real: &Path, log_file: &Path) -> PathBuf {
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(log_file),
        shell_quote(real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %*>> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log_file),
        batch_path(real)
    );
    fake_git(dir, "git-hook-log", &unix, &windows)
}

fn warm_config_cache(repo: &Repo) {
    match find_and_read(repo).unwrap() {
        FoundGitConfig::Ready(_, _) => {}
        FoundGitConfig::Unavailable(u) => panic!("expected git to be ready, got {u:?}"),
    }
    assert!(
        read_cache_valid_at(repo.root()).unwrap().is_some(),
        "expected warm config-cache at {}",
        repo.root().display()
    );
}

#[test]
fn warm_cache_resolves_default_empty_relative_and_tilde_hooks_without_spawning_git() {
    let dir = TestDir::new("hook-warm-cache");
    let home = TestDir::new("hook-warm-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let real_exe = pqvcs_cli_git::git::binary::selected_executable().expect("real git on PATH");
    let disable_marker = dir.path().join("disable-git");
    let wrapper = probe_git_wrapper(dir.path(), &real_exe, &disable_marker);
    env.set("ORD_GIT", &wrapper);

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    assert!(real_git(&root, &["init", "--quiet", "--template="])
        .status
        .success());
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    #[cfg(windows)]
    let hook_file = "pre-commit.cmd";
    #[cfg(not(windows))]
    let hook_file = "pre-commit";

    // 1. Unset core.hooksPath -> .git/hooks/pre-commit with zero git spawns.
    let default_hook = root.join(".git").join("hooks").join(hook_file);
    write_hook(
        &default_hook,
        "#!/bin/sh\nexit 0\n",
        "@echo off\r\nexit /b 0\r\n",
    );
    warm_config_cache(&repo);
    fs::write(&disable_marker, b"1").unwrap();

    assert_eq!(
        resolve_git_hook(&root, "pre-commit").unwrap(),
        Some(default_hook.clone())
    );
    assert!(has_git_hook(&root, "pre-commit"));
    validate_git_hook(&root, "pre-commit").unwrap();
    assert_eq!(detect_git_hooks(&root), vec!["pre-commit"]);

    // 2. Empty core.hooksPath -> disabled with zero git spawns.
    fs::remove_file(&disable_marker).unwrap();
    assert!(real_git(&root, &["config", "core.hooksPath", ""])
        .status
        .success());
    warm_config_cache(&repo);
    fs::write(&disable_marker, b"1").unwrap();

    assert_eq!(resolve_git_hook(&root, "pre-commit").unwrap(), None);
    assert!(!has_git_hook(&root, "pre-commit"));
    assert!(detect_git_hooks(&root).is_empty());

    // 3. Relative core.hooksPath -> repo_root-relative with zero git spawns.
    fs::remove_file(&disable_marker).unwrap();
    let rel_hook = root.join(".githooks").join(hook_file);
    write_hook(
        &rel_hook,
        "#!/bin/sh\nexit 0\n",
        "@echo off\r\nexit /b 0\r\n",
    );
    assert!(real_git(&root, &["config", "core.hooksPath", ".githooks"])
        .status
        .success());
    warm_config_cache(&repo);
    fs::write(&disable_marker, b"1").unwrap();

    assert_eq!(
        resolve_git_hook(&root, "pre-commit").unwrap(),
        Some(rel_hook)
    );
    assert_eq!(detect_git_hooks(&root), vec!["pre-commit"]);

    // 4. `~/` core.hooksPath -> expanded home path with zero git spawns.
    fs::remove_file(&disable_marker).unwrap();
    let tilde_hook = home.path().join("my-hooks").join(hook_file);
    write_hook(
        &tilde_hook,
        "#!/bin/sh\nexit 0\n",
        "@echo off\r\nexit /b 0\r\n",
    );
    assert!(real_git(&root, &["config", "core.hooksPath", "~/my-hooks"])
        .status
        .success());
    warm_config_cache(&repo);
    fs::write(&disable_marker, b"1").unwrap();

    assert_eq!(
        resolve_git_hook(&root, "pre-commit").unwrap(),
        Some(tilde_hook)
    );
    assert_eq!(detect_git_hooks(&root), vec!["pre-commit"]);
}

#[test]
fn stale_cache_on_local_or_global_config_change_falls_back_without_mutating_cache() {
    let dir = TestDir::new("hook-stale-cache");
    let home = TestDir::new("hook-stale-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let real_exe = pqvcs_cli_git::git::binary::selected_executable().expect("real git on PATH");
    let log_file = dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(dir.path(), &real_exe, &log_file);
    env.set("ORD_GIT", &wrapper);

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    assert!(real_git(&root, &["init", "--quiet", "--template="])
        .status
        .success());
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    #[cfg(windows)]
    let hook_file = "pre-commit.cmd";
    #[cfg(not(windows))]
    let hook_file = "pre-commit";

    warm_config_cache(&repo);
    let cache_path = root.join(".ord").join("git").join("config-cache");
    let cache_before = fs::read(&cache_path).unwrap();

    // 1. Modify .git/config to add core.hooksPath -> cache becomes stale, falls back to git.
    let local_hook = root.join("local-hooks").join(hook_file);
    write_hook(
        &local_hook,
        "#!/bin/sh\nexit 0\n",
        "@echo off\r\nexit /b 0\r\n",
    );
    assert!(
        real_git(&root, &["config", "core.hooksPath", "local-hooks"])
            .status
            .success()
    );
    let _ = fs::remove_file(&log_file);

    assert_eq!(
        resolve_git_hook(&root, "pre-commit").unwrap(),
        Some(local_hook)
    );
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log.contains("core.hooksPath"),
        "expected fallback to git config --get core.hooksPath, log={log:?}"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "resolve_git_hook must not mutate .ord/git/config-cache"
    );

    // 2. Re-warm cache without local core.hooksPath, then create ~/.gitconfig -> stale cache.
    assert!(real_git(&root, &["config", "--unset", "core.hooksPath"])
        .status
        .success());
    warm_config_cache(&repo);
    let cache_before_global = fs::read(&cache_path).unwrap();

    let global_hooks_dir = dir.path().join("global-hooks");
    let global_hook = global_hooks_dir.join(hook_file);
    write_hook(
        &global_hook,
        "#!/bin/sh\nexit 0\n",
        "@echo off\r\nexit /b 0\r\n",
    );
    let global_cfg = home.path().join(".gitconfig");
    let cfg_value = global_hooks_dir.to_string_lossy().replace('\\', "/");
    fs::write(&global_cfg, format!("[core]\n\thooksPath = {cfg_value}\n")).unwrap();
    let _ = fs::remove_file(&log_file);

    assert_eq!(
        resolve_git_hook(&root, "pre-commit").unwrap(),
        Some(global_hook)
    );
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log.contains("core.hooksPath"),
        "expected fallback after global gitconfig change, log={log:?}"
    );
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        cache_before_global,
        "resolve_git_hook must not mutate .ord/git/config-cache after global config change"
    );
}

#[test]
fn hooks_path_with_prefix_or_tilde_user_caches_resolved_path_and_falls_back_on_unknown_user() {
    let dir = TestDir::new("hook-git-expansion-cache");
    let home = TestDir::new("hook-git-expansion-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let real_exe = pqvcs_cli_git::git::binary::selected_executable().expect("real git on PATH");
    let log_file = dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(dir.path(), &real_exe, &log_file);
    env.set("ORD_GIT", &wrapper);

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    assert!(real_git(&root, &["init", "--quiet", "--template="])
        .status
        .success());
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // 1. `%(prefix)/...` is resolved once during `config-cache` population
    //    (without repeating `rev-parse --absolute-git-dir`), so warm lookups
    //    spawn 0 `git` processes.
    assert!(real_git(
        &root,
        &[
            "config",
            "core.hooksPath",
            "%(prefix)/ord-nonexistent-hooks"
        ]
    )
    .status
    .success());
    let _ = fs::remove_file(&log_file);
    warm_config_cache(&repo);
    let warm_log = fs::read_to_string(&log_file).unwrap_or_default();
    assert_eq!(
        warm_log
            .lines()
            .filter(|line| line.contains("--get core.hooksPath"))
            .count(),
        1,
        "expected config-cache population to resolve %(prefix)/ once, log={warm_log:?}"
    );
    assert_eq!(
        warm_log
            .lines()
            .filter(|line| line.contains("--absolute-git-dir"))
            .count(),
        1,
        "expected no redundant check_discovery when resolving interpolated hooksPath, log={warm_log:?}"
    );

    let _ = fs::remove_file(&log_file);
    assert_eq!(resolve_git_hook(&root, "pre-commit").unwrap(), None);
    assert!(detect_git_hooks(&root).is_empty());
    let warm_lookup_log = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        warm_lookup_log.is_empty(),
        "expected warm lookups for %(prefix)/ to spawn 0 git processes, log={warm_lookup_log:?}"
    );

    // 2. Unknown `~user/...` does not break `find_and_read`, and falls back to
    //    `git config --path -z --get core.hooksPath` when hooks are resolved.
    assert!(real_git(
        &root,
        &["config", "core.hooksPath", "~ordnonexistentuser99999/hooks"]
    )
    .status
    .success());
    warm_config_cache(&repo);
    let _ = fs::remove_file(&log_file);

    let res = resolve_git_hook(&root, "pre-commit");
    assert!(
        res.is_err(),
        "expected unknown ~user to fail on hook lookup"
    );
    let log = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log.contains("core.hooksPath"),
        "expected unknown ~user/ to fall back to git config --path (res={res:?}), log={log:?}"
    );
}

#[test]
fn git_hook_resolver_reuses_cold_cache_hooks_path_across_stages() {
    let dir = TestDir::new("hook-resolver-cold-reuse");
    let home = TestDir::new("hook-resolver-cold-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let real_exe = pqvcs_cli_git::git::binary::selected_executable().expect("real git on PATH");
    let log_file = dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(dir.path(), &real_exe, &log_file);
    env.set("ORD_GIT", &wrapper);

    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    assert!(real_git(&root, &["init", "--quiet", "--template="])
        .status
        .success());
    let _repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    #[cfg(windows)]
    let pre_push_file = "pre-push.cmd";
    #[cfg(not(windows))]
    let pre_push_file = "pre-push";
    let hook = root.join(".githooks").join(pre_push_file);
    write_hook(&hook, "#!/bin/sh\nexit 0\n", "@echo off\r\nexit /b 0\r\n");
    assert!(real_git(&root, &["config", "core.hooksPath", ".githooks"])
        .status
        .success());

    // Cold cache: no .ord/git/config-cache exists yet.
    let _ = fs::remove_file(&log_file);
    let mut resolver = pqvcs_cli_git::hooks::GitHookResolver::new();
    assert_eq!(
        resolver.resolve_git_hook(&root, "pre-commit").unwrap(),
        None
    );
    assert_eq!(
        resolver
            .resolve_git_hook(&root, "prepare-commit-msg")
            .unwrap(),
        None
    );
    assert_eq!(
        resolver.resolve_git_hook(&root, "commit-msg").unwrap(),
        None
    );
    resolver.validate_git_hook(&root, "pre-push").unwrap();
    assert!(resolver.has_git_hook(&root, "pre-push"));

    let log = fs::read_to_string(&log_file).unwrap_or_default();
    let hooks_path_calls = log
        .lines()
        .filter(|line| line.contains("--get core.hooksPath"))
        .count();
    assert_eq!(
        hooks_path_calls, 1,
        "expected GitHookResolver to call core.hooksPath at most once across all stages, log={log:?}"
    );
}

#[test]
fn linked_worktree_resolves_default_hooks_from_common_dir_warm_cold_and_detect_in() {
    let dir = TestDir::new("hook-linked-worktree");
    let home = TestDir::new("hook-linked-wt-home");
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, home.path());
    env.remove("ORD_GIT");

    let real_exe = pqvcs_cli_git::git::binary::selected_executable().expect("real git on PATH");
    let disable_marker = dir.path().join("disable-git");
    let wrapper = probe_git_wrapper(dir.path(), &real_exe, &disable_marker);
    env.set("ORD_GIT", &wrapper);

    let main_root = dir.path().join("main");
    let wt_root = dir.path().join("linked-wt");
    fs::create_dir_all(&main_root).unwrap();
    assert!(real_git(&main_root, &["init", "--quiet", "--template="])
        .status
        .success());
    assert!(real_git(&main_root, &["config", "user.name", "Test"])
        .status
        .success());
    assert!(
        real_git(&main_root, &["config", "user.email", "test@example.com"])
            .status
            .success()
    );
    fs::write(main_root.join("a.txt"), b"hello\n").unwrap();
    assert!(real_git(&main_root, &["add", "a.txt"]).status.success());
    assert!(real_git(&main_root, &["commit", "-q", "-m", "init"])
        .status
        .success());
    assert!(real_git(
        &main_root,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt_root.to_str().unwrap(),
        ]
    )
    .status
    .success());

    let wt_repo = Repo::init(&wt_root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    pqvcs_cli_git::git::colocate::colocate(&wt_repo).unwrap();
    let dirs = pqvcs_cli_git::git::colocate::resolve_git_dirs(&wt_root).unwrap();
    assert!(dirs.is_linked_worktree);
    assert_ne!(dirs.git_dir, dirs.common_dir);

    #[cfg(windows)]
    let hook_file = "pre-commit.cmd";
    #[cfg(not(windows))]
    let hook_file = "pre-commit";
    let common_hook = dirs.common_dir.join("hooks").join(hook_file);
    write_hook(
        &common_hook,
        "#!/bin/sh\nexit 0\n",
        "@echo off\r\nexit /b 0\r\n",
    );

    // 1. `detect_git_hooks_in` uses common_dir when core.hooksPath is unset.
    assert_eq!(
        detect_git_hooks_in(&wt_root, &dirs.common_dir, None),
        vec!["pre-commit"]
    );

    // 2. Warm cache resolves from common_dir/hooks with zero git spawns.
    warm_config_cache(&wt_repo);
    fs::write(&disable_marker, b"1").unwrap();

    assert_eq!(
        resolve_git_hook(&wt_root, "pre-commit").unwrap(),
        Some(common_hook.clone())
    );
    assert_eq!(detect_git_hooks(&wt_root), vec!["pre-commit"]);

    // 3. Cold cache (missing config-cache) falls back to Git::read_hooks_path
    //    and still resolves from common_dir/hooks.
    fs::remove_file(&disable_marker).unwrap();
    fs::remove_file(wt_root.join(".ord").join("git").join("config-cache")).unwrap();
    assert_eq!(
        resolve_git_hook(&wt_root, "pre-commit").unwrap(),
        Some(common_hook)
    );
    assert_eq!(detect_git_hooks(&wt_root), vec!["pre-commit"]);
}
