use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_git::git::binary::test_support::{
    fake_git, isolate_git_env, real_git, EnvGuard, TestDir,
};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::config::{self, RefStorage};
use pqvcs_cli_git::git::import;
use pqvcs_cli_git::git::remotes::{collect_stack_branches, RemoteContext};

#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

/// Wrapper around the real Git binary that fails loudly (exit 42) once `marker`
/// exists, proving zero Git subprocesses were spawned on warm cache.
fn fail_after_marker_git(dir: &Path, real: &Path, marker: &Path) -> PathBuf {
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nif [ -e {} ]; then\n    echo \"unexpected git spawn: $*\" >&2\n    exit 42\nfi\nexec {} \"$@\"\n",
        shell_quote(marker),
        shell_quote(real)
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\nif exist \"{}\" goto fail\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n:fail\r\necho unexpected git spawn 1>&2\r\nexit /b 42\r\n",
        batch_path(marker),
        batch_path(real)
    );
    fake_git(dir, "git-probe", &unix, &windows)
}

fn git_ok(root: &Path, args: &[&str]) -> String {
    let out = real_git(root, args);
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_git_with_identity(root: &Path, extra_init_args: &[&str]) {
    fs::create_dir_all(root).unwrap();
    let mut args = vec!["init", "--quiet", "--template=", "-b", "main"];
    args.extend_from_slice(extra_init_args);
    git_ok(root, &args);
    git_ok(root, &["config", "user.name", "Test User"]);
    git_ok(root, &["config", "user.email", "test@example.com"]);
}

fn commit_file(root: &Path, name: &str, content: &str, msg: &str) -> String {
    fs::write(root.join(name), content).unwrap();
    git_ok(root, &["add", name]);
    git_ok(root, &["commit", "--quiet", "-m", msg]);
    git_ok(root, &["rev-parse", "HEAD"])
}

fn new_colocated_fixture(extra_init_args: &[&str]) -> (Fixture, EnvGuard) {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);
    init_git_with_identity(f.repo.root(), extra_init_args);
    colocate::colocate(&f.repo).unwrap();
    (f, env)
}

fn sync_from_git(f: &mut Fixture) {
    import::import(&f.repo, &mut f.idx, &f.device).unwrap();
}

#[test]
fn remote_context_files_warm_cache_spawns_zero_git_subprocesses() {
    let (mut f, mut env) = new_colocated_fixture(&[]);
    let root = f.repo.root().to_path_buf();
    let dir = TestDir::new("remote-ctx-files-zero-spawn");

    let base_oid = commit_file(&root, "base.txt", "base\n", "base");

    // Set up remotes and branch tracking config.
    git_ok(
        &root,
        &["remote", "add", "origin", "git@github.com:acme/widgets.git"],
    );
    git_ok(
        &root,
        &[
            "remote",
            "add",
            "upstream",
            "https://gitlab.example/acme/widgets.git",
        ],
    );
    // Remote trunk: refs/remotes/origin/HEAD -> refs/remotes/origin/main
    git_ok(
        &root,
        &["update-ref", "refs/remotes/origin/main", &base_oid],
    );
    git_ok(
        &root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );

    // Branch 1: `b-uptodate` (local == remote -> skipped via OID fast path).
    git_ok(&root, &["checkout", "-q", "-b", "b-uptodate"]);
    let uptodate_oid = commit_file(&root, "u.txt", "u1\n", "uptodate");
    git_ok(
        &root,
        &[
            "update-ref",
            "refs/remotes/origin/b-uptodate",
            &uptodate_oid,
        ],
    );

    // Branch 2: `b-behind` (local is strict ancestor of remote -> skipped via in-process walk).
    git_ok(&root, &["checkout", "-q", "-b", "b-behind"]);
    let behind_local = commit_file(&root, "b.txt", "b1\n", "behind local");
    let behind_remote = commit_file(&root, "b.txt", "b2\n", "behind remote");
    git_ok(
        &root,
        &["update-ref", "refs/remotes/origin/b-behind", &behind_remote],
    );
    git_ok(&root, &["reset", "--hard", "-q", &behind_local]);

    // Branch 3: `b-ahead` (local is ahead of remote -> included via in-process walk).
    git_ok(&root, &["checkout", "-q", "-b", "b-ahead"]);
    let ahead_remote = commit_file(&root, "a.txt", "a1\n", "ahead remote");
    let ahead_local = commit_file(&root, "a.txt", "a2\n", "ahead local");
    git_ok(
        &root,
        &["update-ref", "refs/remotes/origin/b-ahead", &ahead_remote],
    );

    // Branch 4: `b-diverged` (local and remote diverged -> included via in-process walk).
    git_ok(&root, &["checkout", "-q", "-b", "b-diverged"]);
    let diverged_side = commit_file(&root, "d.txt", "remote-side\n", "diverged remote");
    git_ok(
        &root,
        &[
            "update-ref",
            "refs/remotes/origin/b-diverged",
            &diverged_side,
        ],
    );
    git_ok(&root, &["reset", "--hard", "-q", &ahead_local]);
    let diverged_local = commit_file(&root, "d.txt", "local-side\n", "diverged local");

    // Branch tracking config for `b-diverged`.
    git_ok(&root, &["config", "branch.b-diverged.remote", "upstream"]);
    git_ok(
        &root,
        &["config", "branch.b-diverged.merge", "refs/heads/custom-div"],
    );

    let real_exe = Git::find(&root).unwrap().exe().to_path_buf();
    let marker = dir.path().join("no-git-allowed");
    let wrapper = fail_after_marker_git(dir.path(), &real_exe, &marker);
    env.set("ORD_GIT", &wrapper);

    // Warm config-cache and import all branches into Ordinality.
    sync_from_git(&mut f);
    let _ = config::find_and_read(&f.repo).unwrap();

    // Arm the kill-switch: ANY git subprocess spawn from now on fails loudly!
    fs::write(&marker, b"armed").unwrap();

    let ctx = RemoteContext::load(&f.repo, "push").unwrap();

    assert_eq!(ctx.current_attached_branch().as_deref(), Some("b-diverged"));
    assert_eq!(
        ctx.resolve_push_remote(Some("explicit"), Some("b-diverged"))
            .unwrap(),
        "explicit"
    );
    assert_eq!(
        ctx.resolve_push_remote(None, Some("b-diverged")).unwrap(),
        "upstream"
    );
    assert_eq!(
        ctx.resolve_push_remote(None, Some("b-ahead")).unwrap(),
        "origin"
    );
    assert_eq!(
        ctx.resolve_upstream_branch("b-diverged", Some("override")),
        "override"
    );
    assert_eq!(
        ctx.resolve_upstream_branch("b-diverged", None),
        "custom-div"
    );
    assert_eq!(ctx.resolve_upstream_branch("b-ahead", None), "b-ahead");
    assert_eq!(ctx.resolve_remote_trunk("origin").as_deref(), Some("main"));
    assert_eq!(ctx.resolve_remote_trunk("upstream"), None);
    assert_eq!(
        ctx.remote_url("origin").unwrap(),
        "git@github.com:acme/widgets.git"
    );
    assert_eq!(
        ctx.remote_url("upstream").unwrap(),
        "https://gitlab.example/acme/widgets.git"
    );
    assert_eq!(
        ctx.branch_head_hex("b-diverged", None).unwrap().as_deref(),
        Some(diverged_local.as_str())
    );

    let stack = collect_stack_branches(&f.repo, &f.idx, &ctx, "origin", false).unwrap();
    assert_eq!(
        stack,
        vec!["b-ahead".to_owned(), "b-diverged".to_owned()],
        "up-to-date and behind branches must be skipped; ahead and diverged must be included"
    );
}

#[test]
fn remote_context_detached_head_returns_none_in_process() {
    let (mut f, mut env) = new_colocated_fixture(&[]);
    let root = f.repo.root().to_path_buf();
    let dir = TestDir::new("remote-ctx-detached-head");

    let oid = commit_file(&root, "f.txt", "v1\n", "initial");
    git_ok(&root, &["checkout", "--detach", "-q", &oid]);
    git_ok(
        &root,
        &["remote", "add", "solo", "https://github.com/a/b.git"],
    );

    let real_exe = Git::find(&root).unwrap().exe().to_path_buf();
    let marker = dir.path().join("no-git-allowed");
    let wrapper = fail_after_marker_git(dir.path(), &real_exe, &marker);
    env.set("ORD_GIT", &wrapper);

    sync_from_git(&mut f);
    let _ = config::find_and_read(&f.repo).unwrap();

    fs::write(&marker, b"armed").unwrap();
    let ctx = RemoteContext::load(&f.repo, "push").unwrap();
    assert_eq!(ctx.current_attached_branch(), None);
    // Single non-origin remote is selected when HEAD is detached.
    assert_eq!(ctx.resolve_push_remote(None, None).unwrap(), "solo");
}

#[test]
fn remote_context_reftable_resolves_head_trunk_and_stack() {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);
    let root = f.repo.root().to_path_buf();

    let init_out = real_git(
        &root,
        &[
            "init",
            "--quiet",
            "--template=",
            "--ref-format=reftable",
            "-b",
            "main",
        ],
    );
    if !init_out.status.success() {
        // Older Git without reftable support.
        return;
    }
    git_ok(&root, &["config", "user.name", "Test User"]);
    git_ok(&root, &["config", "user.email", "test@example.com"]);
    colocate::colocate(&f.repo).unwrap();

    let main_oid = commit_file(&root, "base.txt", "base\n", "base");
    git_ok(
        &root,
        &["remote", "add", "origin", "https://github.com/a/b.git"],
    );
    git_ok(
        &root,
        &["update-ref", "refs/remotes/origin/main", &main_oid],
    );
    git_ok(
        &root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git_ok(&root, &["checkout", "-q", "-b", "feat-rt"]);
    let feat_oid = commit_file(&root, "rt.txt", "rt\n", "feat reftable");

    sync_from_git(&mut f);
    let ctx = RemoteContext::load(&f.repo, "push").unwrap();
    assert_eq!(ctx.current_attached_branch().as_deref(), Some("feat-rt"));
    assert_eq!(ctx.resolve_remote_trunk("origin").as_deref(), Some("main"));
    assert_eq!(
        ctx.branch_head_hex("feat-rt", None).unwrap().as_deref(),
        Some(feat_oid.as_str())
    );
    let stack = collect_stack_branches(&f.repo, &f.idx, &ctx, "origin", false).unwrap();
    assert_eq!(stack, vec!["feat-rt".to_owned()]);
}

#[test]
fn remote_context_url_instead_of_falls_back_to_git_remote_get_url() {
    let (mut f, _env) = new_colocated_fixture(&[]);
    let root = f.repo.root().to_path_buf();

    commit_file(&root, "f.txt", "v1\n", "initial");
    git_ok(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://orig.example/acme/app.git",
        ],
    );
    git_ok(
        &root,
        &[
            "config",
            "url.https://rewritten.example/.insteadOf",
            "https://orig.example/",
        ],
    );

    sync_from_git(&mut f);
    let ctx = RemoteContext::load(&f.repo, "git").unwrap();
    assert_eq!(
        ctx.remote_url("origin").unwrap(),
        "https://rewritten.example/acme/app.git"
    );
}

fn file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = stripped.replace('\\', "/");
    format!("file:///{}", normalized.trim_start_matches('/'))
}

#[test]
fn remote_context_shallow_clone_falls_back_to_git_merge_base() {
    let dir = TestDir::new("remote-ctx-shallow");
    let upstream = dir.path().join("upstream");
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("test-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    env.remove("ORD_GIT");
    init(&mut f);

    init_git_with_identity(&upstream, &[]);
    commit_file(&upstream, "f.txt", "v1\n", "c1");
    commit_file(&upstream, "f.txt", "v2\n", "c2");
    commit_file(&upstream, "f.txt", "v3\n", "c3");

    // Populate the fixture repo via a shallow `--depth=1` fetch so `.git/shallow`
    // exists without relying on platform-specific shell tools.
    let root = f.repo.root().to_path_buf();
    init_git_with_identity(&root, &[]);
    let upstream_url = file_url(&upstream);
    git_ok(&root, &["remote", "add", "origin", &upstream_url]);
    git_ok(&root, &["fetch", "--quiet", "--depth=1", "origin", "main"]);
    git_ok(&root, &["checkout", "--quiet", "-B", "main", "FETCH_HEAD"]);
    assert!(
        root.join(".git").join("shallow").exists(),
        "shallow fetch must create .git/shallow"
    );

    colocate::colocate(&f.repo).unwrap();

    git_ok(&root, &["checkout", "-q", "-b", "feat-shallow"]);
    let feat_base = commit_file(&root, "s.txt", "s1\n", "shallow feat 1");
    let feat_tip = commit_file(&root, "s.txt", "s2\n", "shallow feat 2");
    git_ok(
        &root,
        &["update-ref", "refs/remotes/origin/feat-shallow", &feat_base],
    );
    assert_ne!(feat_base, feat_tip);

    sync_from_git(&mut f);
    let ctx = RemoteContext::load(&f.repo, "push").unwrap();
    let stack = collect_stack_branches(&f.repo, &f.idx, &ctx, "origin", false).unwrap();
    assert_eq!(stack, vec!["feat-shallow".to_owned()]);
}

#[test]
fn remote_context_bounded_walk_falls_back_on_deep_history() {
    let (mut f, _env) = new_colocated_fixture(&[]);
    let root = f.repo.root().to_path_buf();
    git_ok(
        &root,
        &["remote", "add", "origin", "https://github.com/a/b.git"],
    );

    // Build a 4105-commit linear chain via `git fast-import` (> 4096 walk cap).
    let mut script = String::with_capacity(4105 * 140);
    for i in 1..=4105usize {
        let msg = format!("c{i}\n");
        script.push_str(&format!(
            "commit refs/remotes/origin/deep\nmark :{i}\ncommitter Test User <test@example.com> {} +0000\ndata {}\n{msg}",
            1_700_000_000usize.saturating_add(i),
            msg.len()
        ));
        if i > 1 {
            script.push_str(&format!("from :{}\n", i.saturating_sub(1)));
        }
    }
    // Point local `deep` to commit :1 (strict ancestor > 4096 steps behind remote).
    script.push_str("reset refs/heads/deep\nfrom :1\n");
    script.push_str("reset refs/heads/main\nfrom :1\n");

    let git_exe = Git::find(&root).unwrap().exe().to_path_buf();
    let mut child = Command::new(&git_exe)
        .current_dir(&root)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let status = child.wait_with_output().unwrap();
    assert!(
        status.status.success(),
        "fast-import failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    git_ok(&root, &["checkout", "-q", "deep"]);

    sync_from_git(&mut f);
    let ctx = RemoteContext::load(&f.repo, "push").unwrap();
    assert!(matches!(
        config::read_uncached(ctx.git()).unwrap().ref_storage,
        RefStorage::Files
    ));
    let stack = collect_stack_branches(&f.repo, &f.idx, &ctx, "origin", false).unwrap();
    assert!(
        stack.is_empty(),
        "deep branch is an ancestor of origin/deep (>4096 commits behind) and must be skipped via fallback: {stack:?}"
    );
}

use pqvcs_cli_git::git::remotes::{has_configured_branch_upstream, parse_upstream_track};

#[test]
fn parse_upstream_track_handles_all_git_track_variants() {
    assert_eq!(parse_upstream_track(""), (0, 0, false));
    assert_eq!(parse_upstream_track("   "), (0, 0, false));
    assert_eq!(parse_upstream_track("gone"), (0, 0, true));
    assert_eq!(parse_upstream_track(" gone "), (0, 0, true));
    assert_eq!(parse_upstream_track("ahead 3"), (3, 0, false));
    assert_eq!(parse_upstream_track("behind 7"), (0, 7, false));
    assert_eq!(parse_upstream_track("ahead 2, behind 5"), (2, 5, false));
    assert_eq!(parse_upstream_track("behind 4, ahead 1"), (1, 4, false));
    // Malformed / unknown values do not panic and default safely.
    assert_eq!(parse_upstream_track("ahead nope"), (0, 0, false));
    assert_eq!(parse_upstream_track("something else"), (0, 0, false));
}

#[test]
fn has_configured_branch_upstream_preserves_fast_path_and_detects_tracking() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-git-remotes-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");

    // Missing config falls through to `true` so linked worktrees / unusual layouts are not skipped.
    assert!(has_configured_branch_upstream(&dir));

    // Config without `[branch ...]` section triggers zero-child-process fast path (`false`).
    std::fs::write(
        dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = /tmp/remote.git\n",
    )
    .expect("write config");
    assert!(!has_configured_branch_upstream(&dir));

    // Config with `[branch ...]` but no `merge` key also skips spawning Git.
    std::fs::write(
        dir.join("config"),
        "[core]\n\tbare = false\n[branch \"main\"]\n\tremote = origin\n",
    )
    .expect("write config");
    assert!(!has_configured_branch_upstream(&dir));

    // Config with both `[branch ...]` and `merge` (case-insensitive) returns `true`.
    std::fs::write(
        dir.join("config"),
        "[core]\n\tbare = false\n[Branch \"main\"]\n\tremote = origin\n\tMerge = refs/heads/main\n",
    )
    .expect("write config");
    assert!(has_configured_branch_upstream(&dir));

    let _ = std::fs::remove_dir_all(&dir);
}
