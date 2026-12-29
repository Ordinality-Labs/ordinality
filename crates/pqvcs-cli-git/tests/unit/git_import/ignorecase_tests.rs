#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::git::{HeadState, ObjectFormat};

use super::{commit_empty, git, latest_sync, root, start_repo};
use pqvcs_cli_git::git::binary::find_on_path;
#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{fake_git, TestDir};
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::config::{self, FoundGitConfig};
use pqvcs_cli_git::git::import::fast_files::{fast_files_state_with_mapping, FastFilesRead};
use pqvcs_cli_git::git::import::{has_pending_import, import_with_summary};
use pqvcs_cli_git::git::refs;

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

fn logging_git_wrapper(bin_dir: &Path, log_path: &Path) -> PathBuf {
    let real_git = find_on_path().unwrap();
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(log_path),
        shell_quote(&real_git),
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log_path),
        batch_path(&real_git),
    );
    fake_git(bin_dir, "git-wrap", &unix, &windows)
}

fn set_ord_case_insensitive(f: &mut pqvcs_cli_core::ops::test_support::Fixture, value: bool) {
    let cfg_path = f.repo.dir().join("config");
    let text = fs::read_to_string(&cfg_path).unwrap();
    let updated: String = text
        .lines()
        .map(|line| {
            if line.starts_with("case_insensitive = ") {
                format!("case_insensitive = {value}")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&cfg_path, updated).unwrap();
    let repo_root = f.repo.root().to_path_buf();
    let old_cfg = f.repo.config();
    // Drop the existing Repo (and its `.ord/lock`) before reopening `repo_root`.
    let scratch = TestDir::new("reopen-scratch");
    f.repo = Repo::init(scratch.path(), old_cfg.hash, old_cfg.profile).unwrap();
    f.repo = Repo::open(&repo_root, LockMode::Write).unwrap();
    assert_eq!(f.repo.config().case_insensitive, value);
}

#[test]
fn ignorecase_true_with_case_sensitive_ord_config_resolves_head_and_shadows_packed_ref() {
    let (mut f, mut env) = start_repo("ignorecase-true-ord-false");
    let repo_root = root(&f);
    set_ord_case_insensitive(&mut f, false);

    let bin_dir = TestDir::new_executable("ic-true-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    env.set("ORD_GIT", &wrapper);

    git(&repo_root, &["config", "core.ignorecase", "true"]);
    let first_hex = commit_empty(&f, "first");
    git(&repo_root, &["pack-refs", "--all"]);

    colocate::colocate(&f.repo).unwrap();
    let initial = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(initial.commits, 1);

    // Create a second commit and write a differently-cased loose ref (`Main`)
    // that must shadow the packed `refs/heads/main`, plus a mixed-case symbolic HEAD.
    let second_hex = commit_empty(&f, "second");
    assert_ne!(first_hex, second_hex);
    git(&repo_root, &["pack-refs", "--all"]);
    // Re-point packed `refs/heads/main` back to first_hex, and create loose `refs/heads/Main` at second_hex.
    let packed_path = repo_root.join(".git/packed-refs");
    let packed = fs::read_to_string(&packed_path).unwrap();
    let rewritten = packed.replace(&second_hex, &first_hex);
    fs::write(&packed_path, rewritten).unwrap();
    let loose_main = repo_root.join(".git/refs/heads/main");
    if loose_main.exists() {
        fs::remove_file(&loose_main).unwrap();
    }
    fs::write(
        repo_root.join(".git/refs/heads/Main"),
        format!("{second_hex}\n"),
    )
    .unwrap();
    fs::write(repo_root.join(".git/HEAD"), "ref: refs/heads/MAIN\n").unwrap();

    // Fast path with warm config-cache must use ignorecase = true, match authoritative
    // read_state_with_known_commits, and spawn zero git subprocesses.
    let dirs = colocate::resolve_git_dirs(&repo_root).unwrap();
    fs::write(&log_path, "").unwrap();
    let FastFilesRead::State {
        state: fast_state,
        ignorecase,
    } = fast_files_state_with_mapping(&f.repo, &dirs, ObjectFormat::Sha1, None, None, None)
    else {
        panic!("expected FastFilesRead::State on warm config-cache");
    };
    assert_eq!(
        ignorecase,
        Some(true),
        "fast scan must record ignorecase = Some(true)"
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().is_empty(),
        "warm fast_files_state_with_mapping must not spawn git"
    );

    assert!(
        has_pending_import(&f.repo, &f.idx).unwrap(),
        "stale check must detect updated loose ref"
    );
    assert!(
        fs::read_to_string(&log_path).unwrap().is_empty(),
        "warm has_pending_import must not spawn git"
    );

    // Compare fast_state against authoritative refs::read_state_with_known_commits.
    let FoundGitConfig::Ready(git_handle, cfg) = config::find_and_read(&f.repo).unwrap() else {
        panic!("expected ready GitConfig");
    };
    assert!(cfg.ignorecase);
    let auth_state =
        refs::read_state_with_mapping(git_handle.git_dir(), &cfg, &git_handle, None).unwrap();
    assert_eq!(fast_state.head, auth_state.head);
    assert_eq!(fast_state.refs, auth_state.refs);
    assert!(
        matches!(fast_state.head, HeadState::Attached(_)),
        "mixed-case HEAD must resolve to HeadState::Attached, got {:?}",
        fast_state.head
    );
    let main_variants: Vec<_> = fast_state
        .refs
        .keys()
        .filter(|name| name.eq_ignore_ascii_case(b"refs/heads/main"))
        .collect();
    assert_eq!(
        main_variants.len(),
        1,
        "loose ref must shadow differently-cased packed ref without duplicates: {main_variants:?}"
    );

    // Import and verify persisted GitSyncRecord and subsequent zero-spawn warm reads.
    let imported = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(imported.commits, 1);
    let sync = latest_sync(&f);
    assert!(matches!(
        sync.head_for_workspace(f.repo.workspace_name().as_bytes()),
        Some(HeadState::Attached(_))
    ));
    let synced_main_variants: Vec<_> = sync
        .refs()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"refs/heads/main"))
        .collect();
    assert_eq!(synced_main_variants.len(), 1);

    // Remove ref-state-cache so the next checks exercise FastFilesRead::State directly.
    let ref_cache = f.repo.workspace_dir().join("git").join("ref-state-cache");
    let _ = fs::remove_file(&ref_cache);
    fs::write(&log_path, "").unwrap();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    let noop = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(noop.commits, 0);
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "warm synced checks via FastFilesRead::State must spawn 0 git processes; got:\n{logged}"
    );
}

#[test]
fn ignorecase_false_with_case_insensitive_ord_config_preserves_case_variant_refs() {
    let (mut f, mut env) = start_repo("ignorecase-false-ord-true");
    let repo_root = root(&f);
    // Probe whether the test filesystem itself is case-sensitive; skip if not.
    let probe_lower = repo_root.join(".case-probe");
    let probe_upper = repo_root.join(".CASE-PROBE");
    fs::write(&probe_lower, b"a").unwrap();
    let fs_case_sensitive = !probe_upper.exists();
    fs::remove_file(&probe_lower).unwrap();
    if !fs_case_sensitive {
        return;
    }

    set_ord_case_insensitive(&mut f, true);

    let bin_dir = TestDir::new_executable("ic-false-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    env.set("ORD_GIT", &wrapper);

    git(&repo_root, &["config", "core.ignorecase", "false"]);
    let c1 = commit_empty(&f, "c1");
    colocate::colocate(&f.repo).unwrap();
    import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();

    // Create distinct case-variant branches and tags pointing to different commits.
    let c2 = commit_empty(&f, "c2");
    git(&repo_root, &["update-ref", "refs/heads/Feature", &c1]);
    git(&repo_root, &["update-ref", "refs/heads/feature", &c2]);
    git(&repo_root, &["update-ref", "refs/tags/Release", &c1]);
    git(&repo_root, &["update-ref", "refs/tags/release", &c2]);

    let dirs = colocate::resolve_git_dirs(&repo_root).unwrap();
    fs::write(&log_path, "").unwrap();
    let FastFilesRead::State {
        state: fast_state,
        ignorecase,
    } = fast_files_state_with_mapping(&f.repo, &dirs, ObjectFormat::Sha1, None, None, None)
    else {
        panic!("expected FastFilesRead::State on warm config-cache");
    };
    assert_eq!(
        ignorecase,
        Some(false),
        "fast scan must record ignorecase = Some(false)"
    );
    assert!(fast_state
        .refs
        .contains_key(b"refs/heads/Feature".as_slice()));
    assert!(fast_state
        .refs
        .contains_key(b"refs/heads/feature".as_slice()));
    assert!(fast_state
        .refs
        .contains_key(b"refs/tags/Release".as_slice()));
    assert!(fast_state
        .refs
        .contains_key(b"refs/tags/release".as_slice()));
    assert_ne!(
        fast_state.refs[b"refs/heads/Feature".as_slice()],
        fast_state.refs[b"refs/heads/feature".as_slice()]
    );
    assert_ne!(
        fast_state.refs[b"refs/tags/Release".as_slice()],
        fast_state.refs[b"refs/tags/release".as_slice()]
    );

    assert!(has_pending_import(&f.repo, &f.idx).unwrap());
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "warm fast_files_state_with_mapping and has_pending_import must spawn 0 git processes; got:\n{logged}"
    );

    // Import and confirm all four distinct case-variant refs are persisted in GitSyncRecord.
    import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();
    let sync = latest_sync(&f);
    let synced_names: Vec<&[u8]> = sync.refs().iter().map(|(n, _)| n.as_slice()).collect();
    assert!(synced_names.contains(&b"refs/heads/Feature".as_slice()));
    assert!(synced_names.contains(&b"refs/heads/feature".as_slice()));
    assert!(synced_names.contains(&b"refs/tags/Release".as_slice()));
    assert!(synced_names.contains(&b"refs/tags/release".as_slice()));

    // Remove ref-state-cache and verify warm FastFilesRead::State reports synced with 0 spawns.
    let ref_cache = f.repo.workspace_dir().join("git").join("ref-state-cache");
    let _ = fs::remove_file(&ref_cache);
    fs::write(&log_path, "").unwrap();
    assert!(!has_pending_import(&f.repo, &f.idx).unwrap());
    let noop = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(noop.commits, 0);
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "warm synced checks via FastFilesRead::State must spawn 0 git processes; got:\n{logged}"
    );
}

#[test]
fn global_config_ignorecase_override_invalidates_cache_and_stays_read_only() {
    let (mut f, _env) = start_repo("ignorecase-global-override");
    let repo_root = root(&f);
    set_ord_case_insensitive(&mut f, false);

    // Ensure local config does not override global core.ignorecase.
    let _ = pqvcs_cli_git::git::binary::test_support::real_git(
        &repo_root,
        &["config", "--local", "--unset", "core.ignorecase"],
    );
    commit_empty(&f, "initial");
    colocate::colocate(&f.repo).unwrap();
    import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();

    let config_cache_path = f.repo.workspace_dir().join("git").join("config-cache");
    let cache_before = fs::read(&config_cache_path).unwrap();

    // Enable core.ignorecase = true in the isolated global gitconfig (HOME/.gitconfig)
    // and write a mixed-case symbolic HEAD referencing existing refs/heads/main.
    git(
        &repo_root,
        &["config", "--global", "core.ignorecase", "true"],
    );
    fs::write(repo_root.join(".git/HEAD"), "ref: refs/heads/Main\n").unwrap();

    let dirs = colocate::resolve_git_dirs(&repo_root).unwrap();
    assert!(
        matches!(
            fast_files_state_with_mapping(&f.repo, &dirs, ObjectFormat::Sha1, None, None, None),
            FastFilesRead::Skipped
        ),
        "global gitconfig edit must invalidate config-cache so fast path skips"
    );

    // Read-only staleness check falls back to find_and_read_read_only, resolves
    // mixed-case HEAD to Attached(refs/heads/main) (matching sync -> not stale),
    // and must NOT mutate .ord/git/config-cache.
    assert!(
        !has_pending_import(&f.repo, &f.idx).unwrap(),
        "with global core.ignorecase = true, mixed-case HEAD refs/heads/Main matches synced refs/heads/main"
    );
    let cache_after_ro = fs::read(&config_cache_path).unwrap();
    assert_eq!(
        cache_before, cache_after_ro,
        "has_pending_import must not write or mutate .ord/git/config-cache on cache miss"
    );

    // Running import refreshes config-cache so subsequent fast reads succeed with ignorecase = true.
    let noop = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(noop.commits, 0);
    let FastFilesRead::State { state, ignorecase } =
        fast_files_state_with_mapping(&f.repo, &dirs, ObjectFormat::Sha1, None, None, None)
    else {
        panic!("expected FastFilesRead::State after import refreshed config-cache");
    };
    assert_eq!(ignorecase, Some(true));
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
}
