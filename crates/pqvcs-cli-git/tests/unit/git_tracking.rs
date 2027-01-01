//! Unit tests for `pqvcs_cli_git::git::remotes` tracking config helpers:
//! `validate_upstream`, `set_branch_upstream`, `clear_branch_upstream`, and
//! `rename_branch_tracking_config`.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::remotes::{
    clear_branch_upstream, has_configured_branch_upstream, observe_all_upstreams,
    rename_branch_tracking_config, set_branch_upstream, validate_upstream,
};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-git-tracking-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn git_cmd(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

fn setup_repo_with_origin(label: &str) -> (PathBuf, PathBuf, Git) {
    let root = make_temp_dir(label);
    let remote = root.join("origin.git");
    let work = root.join("work");
    fs::create_dir_all(&remote).expect("remote dir");
    fs::create_dir_all(&work).expect("work dir");

    git_cmd(&remote, &["init", "--bare", "-b", "main"]);
    git_cmd(&work, &["init", "-b", "main"]);
    fs::write(work.join("README.md"), b"hello\n").expect("write readme");
    git_cmd(&work, &["add", "README.md"]);
    git_cmd(&work, &["commit", "-m", "initial"]);
    git_cmd(
        &work,
        &[
            "remote",
            "add",
            "origin",
            remote.to_str().expect("remote utf8"),
        ],
    );
    git_cmd(&work, &["push", "origin", "main"]);
    git_cmd(&work, &["fetch", "origin"]);

    let git = Git::find(&work).expect("find git");
    (root, work, git)
}

#[test]
fn validate_set_clear_and_rename_upstream_tracking() {
    let (root, _work, git) = setup_repo_with_origin("lifecycle");

    // Zero-child-process fast path is active before any tracking is configured.
    assert!(!has_configured_branch_upstream(git.common_dir()));

    // Invalid upstream formats and missing remotes/refs are rejected clearly.
    for bad in [
        "",
        "-leading",
        "main",
        "unknown/main",
        "origin/does-not-exist",
        "origin/HEAD",
    ] {
        assert!(
            validate_upstream(&git, bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }

    // Valid short and full ref forms resolve identically.
    let resolved = validate_upstream(&git, "origin/main").expect("valid origin/main");
    assert_eq!(resolved.remote, "origin");
    assert_eq!(resolved.merge, "refs/heads/main");
    assert_eq!(resolved.display, "origin/main");
    assert_eq!(resolved.full_ref, "refs/remotes/origin/main");

    let resolved_full =
        validate_upstream(&git, "refs/remotes/origin/main").expect("valid full ref");
    assert_eq!(resolved_full, resolved);

    // Setting tracking writes branch.main.{remote,merge} and is immediately visible.
    set_branch_upstream(&git, "main", &resolved).expect("set upstream");
    assert!(has_configured_branch_upstream(git.common_dir()));
    let upstreams = observe_all_upstreams(&git);
    let main_up = upstreams.get(b"main".as_slice()).expect("main upstream");
    assert_eq!(main_up.name, b"origin/main");
    assert!(!main_up.gone);

    // Renaming migrates [branch "main"] to [branch "feat/renamed"].
    let migrated = rename_branch_tracking_config(&git, "main", "feat/renamed", false)
        .expect("rename tracking");
    assert!(migrated);
    let remote_val = git
        .run(
            &[
                OsStr::new("config"),
                OsStr::new("--local"),
                OsStr::new("--get"),
                OsStr::new("branch.feat/renamed.remote"),
            ],
            b"",
        )
        .expect("new remote key");
    assert_eq!(String::from_utf8_lossy(&remote_val).trim(), "origin");
    assert!(
        git.run(
            &[
                OsStr::new("config"),
                OsStr::new("--local"),
                OsStr::new("--get"),
                OsStr::new("branch.main.remote"),
            ],
            b"",
        )
        .is_err(),
        "old branch section should be removed"
    );

    // Clearing tracking removes the empty [branch ...] section so the fast path is restored.
    let cleared = clear_branch_upstream(&git, "feat/renamed").expect("clear upstream");
    assert!(cleared);
    assert!(
        !has_configured_branch_upstream(git.common_dir()),
        "zero-child-process fast path should be restored after clearing the last tracked branch"
    );

    // Clearing again is a clean no-op.
    assert!(!clear_branch_upstream(&git, "feat/renamed").expect("second clear"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rename_tracking_handles_absent_source_and_dotted_branch_names() {
    let (root, _work, git) = setup_repo_with_origin("dots");

    // Renaming a branch with no tracking section is a clean no-op.
    assert!(!rename_branch_tracking_config(&git, "main", "other", false).expect("noop rename"));
    assert!(!has_configured_branch_upstream(git.common_dir()));

    // Configure tracking on `release.1` only; clearing `release` must not affect `release.1`.
    let resolved = validate_upstream(&git, "origin/main").expect("valid upstream");
    set_branch_upstream(&git, "release.1", &resolved).expect("set release.1");
    assert!(!clear_branch_upstream(&git, "release").expect("clear unrelated prefix"));
    assert!(has_configured_branch_upstream(git.common_dir()));

    // Overwriting `release.1` from an untracked branch removes stale `release.1` config.
    assert!(
        !rename_branch_tracking_config(&git, "untracked", "release.1", true)
            .expect("overwrite with untracked")
    );
    assert!(
        !has_configured_branch_upstream(git.common_dir()),
        "stale overwritten branch section should be removed"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn git_config_records_and_caches_local_tracking_branches_matching_git_local() {
    use std::collections::BTreeSet;

    use pqvcs_cli_core::env::EnvGuard;
    use pqvcs_cli_git::git::config;

    let root = make_temp_dir("local-tracking-cache");
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&home).expect("home dir");
    fs::create_dir_all(&work).expect("work dir");

    let mut env = EnvGuard::new();
    env.set("HOME", &home);
    env.set("XDG_CONFIG_HOME", root.join("xdg"));
    env.set("GIT_CONFIG_NOSYSTEM", "1");
    env.remove("GIT_CONFIG_GLOBAL");

    git_cmd(&work, &["init", "-b", "main"]);
    // Local normal tracking branch.
    git_cmd(
        &work,
        &["config", "--local", "branch.main.remote", "origin"],
    );
    git_cmd(
        &work,
        &["config", "--local", "branch.main.merge", "refs/heads/main"],
    );
    // Local empty remote and empty merge values must still be detected.
    git_cmd(
        &work,
        &["config", "--local", "branch.empty-remote.remote", ""],
    );
    git_cmd(
        &work,
        &["config", "--local", "branch.empty-merge.merge", ""],
    );
    // Quoted / special / case-sensitive branch names.
    git_cmd(
        &work,
        &[
            "config",
            "--local",
            "branch.Feature/Release.1=rc.remote",
            "upstream",
        ],
    );
    git_cmd(
        &work,
        &[
            "config",
            "--local",
            "branch.with space\"quote.merge",
            "refs/heads/main",
        ],
    );
    // Local branch section with unrelated key (no remote/merge) must NOT be included.
    git_cmd(
        &work,
        &["config", "--local", "branch.no-tracking.description", "hi"],
    );
    // Global [branch ...] section must be excluded from local_tracking_branches.
    fs::write(
        home.join(".gitconfig"),
        b"[branch \"global-only\"]\n\tremote = origin\n\tmerge = refs/heads/global-only\n",
    )
    .expect("write global gitconfig");

    let git = Git::find(&work).expect("find git");
    let cfg = config::read_uncached(&git).expect("read_uncached");

    let expected: BTreeSet<Vec<u8>> = [
        b"Feature/Release.1=rc".to_vec(),
        b"empty-merge".to_vec(),
        b"empty-remote".to_vec(),
        b"main".to_vec(),
        b"with space\"quote".to_vec(),
    ]
    .into_iter()
    .collect();
    assert_eq!(cfg.local_tracking_branches, expected);
    // Empty values still clear effective branch_remotes/branch_merges, while
    // global-only still appears in effective branch_remotes.
    assert!(!cfg.branch_remotes.contains_key(b"empty-remote".as_slice()));
    assert!(!cfg.branch_merges.contains_key(b"empty-merge".as_slice()));
    assert_eq!(
        cfg.branch_remotes.get(b"global-only".as_slice()),
        Some(&b"origin".to_vec())
    );

    // Round-trip through format-12 cache codec preserves local_tracking_branches.
    let cache = config::Cache {
        version: git.version(),
        binary: config::FileKey {
            path: git.exe().to_path_buf(),
            size: 1,
            mtime_ns: 2,
        },
        git_dir: git.git_dir().to_path_buf(),
        head_state: None,
        files: Vec::new(),
        candidates: Vec::new(),
        home: None,
        xdg_config_home: None,
        git_config_nosystem: None,
        userprofile: None,
        ord_git: None,
        path: None,
        pathext: None,
        msystem: None,
        config: cfg,
    };
    let rendered = config::render_cache(&cache);
    assert!(rendered.starts_with("format = 13\n"));
    let parsed = config::parse_cache(rendered.as_bytes()).expect("parse format 13 cache");
    assert_eq!(parsed.config.local_tracking_branches, expected);

    let _ = fs::remove_dir_all(&root);
}
