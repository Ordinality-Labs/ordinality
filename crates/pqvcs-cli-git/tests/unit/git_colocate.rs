use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::MAX_BRIDGE_CONFIG_BYTES;
use pqvcs_kernel::git::ObjectFormat;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
#[cfg(unix)]
use pqvcs_cli_git::git::colocate::colocate_with_preflight;
use pqvcs_cli_git::git::colocate::{
    add_exclude_for_root, colocate, config_path, is_colocated, parse_config, preflight_init,
    read_config, render_config, resolve_git_dirs, validate_dot_git, write_config, BridgeConfig,
    EXCLUDE_LINE, MAX_EXCLUDE_BYTES,
};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;
use std::collections::BTreeMap;

/// Every file and directory under `path` (or `path` itself, if a file).
fn tree(path: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    if path.is_file() {
        out.insert(PathBuf::new(), Some(fs::read(path).unwrap()));
        return out;
    }
    let mut pending = vec![path.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let entry = entry.unwrap().path();
            let relative = entry.strip_prefix(path).unwrap().to_path_buf();
            if entry.is_dir() {
                out.insert(relative, None);
                pending.push(entry);
            } else {
                out.insert(relative, Some(fs::read(&entry).unwrap()));
            }
        }
    }
    out
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = real_git(dir, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn ord_repo(root: &Path) -> Repo {
    fs::create_dir_all(root).unwrap();
    Repo::init(root, HashAlgorithm::Sha384, Profile::Default).unwrap()
}

fn isolated(name: &str) -> (TestDir, EnvGuard) {
    let dir = TestDir::new(name);
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, dir.path());
    env.remove("ORD_GIT");
    for (key, value) in [
        ("gc.auto", "0"),
        ("core.fsmonitor", "false"),
        ("maintenance.auto", "false"),
    ] {
        git_ok(dir.path(), &["config", "--global", key, value]);
    }
    (dir, env)
}

fn assert_set_up(repo: &Repo, format: &str) {
    let root = repo.root();
    assert!(is_colocated(repo));
    assert_eq!(
        fs::read(config_path(repo)).unwrap(),
        format!("format = 1\nobject_format = {format}\n").into_bytes()
    );
    assert!(!repo.dir().join("git").join("config.tmp").exists());
    let no_hooks = repo.dir().join("git").join("no-hooks");
    assert!(fs::read_dir(no_hooks).unwrap().next().is_none());
    let marker = repo.dir().join(".git");
    let bare = git_ok(&marker, &["rev-parse", "--is-bare-repository"]);
    assert_eq!(bare.trim(), "true");
    assert!(
        !marker.join("hooks").exists(),
        "marker has no template hooks"
    );
    let exclude = fs::read(root.join(".git").join("info").join("exclude")).unwrap();
    let lines = exclude
        .split(|&b| b == b'\n')
        .filter(|line| *line == EXCLUDE_LINE)
        .count();
    assert_eq!(lines, 1, "{}", String::from_utf8_lossy(&exclude));
    assert_eq!(git_ok(root, &["status", "--porcelain"]), "");
    let ignored = git_ok(root, &["status", "--porcelain", "--ignored"]);
    assert_eq!(
        ignored,
        "!! .ord/
"
    );
    assert_eq!(git_ok(root, &["clean", "-ndx"]), "");
    assert_eq!(git_ok(root, &["clean", "-ndX"]), "");
}

#[test]
fn a_missing_git_is_created_and_set_up() {
    let (dir, _env) = isolated("colocate-missing");
    let repo = ord_repo(&dir.path().join("repo"));
    assert!(!is_colocated(&repo));
    assert_eq!(read_config(&repo).unwrap(), None);

    let bridge = colocate(&repo).unwrap();
    assert_eq!(bridge.object_format, ObjectFormat::Sha1);
    assert!(repo.root().join(".git").join("HEAD").is_file());
    assert_set_up(&repo, "sha1");
    assert_eq!(read_config(&repo).unwrap(), Some(bridge));
}

#[test]
fn git_init_honors_the_users_default_object_format() {
    let (dir, _env) = isolated("colocate-sha256-default");
    git_ok(
        dir.path(),
        &["config", "--global", "init.defaultObjectFormat", "sha256"],
    );
    // Git before 2.42 has no `init.defaultObjectFormat`, so there is no
    // user default to honor (the bridge supports Git 2.34 and later).
    let probe = dir.path().join("probe");
    git_ok(dir.path(), &["init", "-q", probe.to_str().unwrap()]);
    if git_ok(&probe, &["rev-parse", "--show-object-format"]).trim() != "sha256" {
        return;
    }
    let repo = ord_repo(&dir.path().join("repo"));

    assert_eq!(colocate(&repo).unwrap().object_format, ObjectFormat::Sha256);
    assert_set_up(&repo, "sha256");
}

#[test]
fn an_existing_empty_git_is_used_and_the_exclude_line_added_once() {
    let (dir, _env) = isolated("colocate-existing");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git_ok(&root, &["init", "--quiet", "--object-format=sha256"]);
    let exclude = root.join(".git").join("info").join("exclude");
    fs::write(&exclude, b"# mine\r\n*.log").unwrap();
    let git_config = fs::read(root.join(".git").join("config")).unwrap();
    let hooks = tree(&root.join(".git").join("hooks"));
    let repo = ord_repo(&root);

    assert_eq!(colocate(&repo).unwrap().object_format, ObjectFormat::Sha256);
    assert_set_up(&repo, "sha256");
    let expected = b"# mine\r\n*.log\n/.ord/\n";
    assert_eq!(fs::read(&exclude).unwrap(), expected);
    assert_eq!(
        fs::read(root.join(".git").join("config")).unwrap(),
        git_config
    );
    assert_eq!(tree(&root.join(".git").join("hooks")), hooks);

    // Already colocated: nothing is redone.
    let before = tree(&root.join(".git"));
    colocate(&repo).unwrap();
    assert_eq!(tree(&root.join(".git")), before);

    // A setup that stopped before writing `.ord/git/config` is redone
    // without a second exclude line.
    fs::remove_file(config_path(&repo)).unwrap();
    colocate(&repo).unwrap();
    assert_set_up(&repo, "sha256");
    assert_eq!(fs::read(&exclude).unwrap(), expected);
}

type Layout = fn(&Path, &Path);

fn gitfile(root: &Path, elsewhere: &Path) {
    fs::write(
        root.join(".git"),
        format!("gitdir: {}\n", elsewhere.display()),
    )
    .unwrap();
}

fn bare(root: &Path, _: &Path) {
    git_ok(root, &["init", "--quiet", "--bare", ".git"]);
}

fn worktree(root: &Path, elsewhere: &Path) {
    git_ok(root, &["init", "--quiet"]);
    git_ok(
        root,
        &["config", "core.worktree", elsewhere.to_str().unwrap()],
    );
}

fn commits(root: &Path, _: &Path) {
    git_ok(root, &["init", "--quiet"]);
    git_ok(root, &["commit", "--quiet", "--allow-empty", "-m", "first"]);
}

#[test]
fn unsupported_layouts_are_refused_with_git_unchanged() {
    let (dir, _env) = isolated("colocate-refused");
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let cases: [(&str, Layout, &str); 3] = [
        (
            "gitfile",
            gitfile,
            "cannot colocate with Git: .git is a file",
        ),
        (
            "bare",
            bare,
            "cannot colocate with Git: the Git repository is bare",
        ),
        (
            "worktree",
            worktree,
            "cannot colocate with Git: the Git repository sets core.worktree",
        ),
    ];
    for (name, layout, reason) in cases {
        let root = dir.path().join(name);
        fs::create_dir_all(&root).unwrap();
        layout(&root, &elsewhere);
        let before = tree(&root.join(".git"));
        let repo = ord_repo(&root);

        let error = colocate(&repo).unwrap_err();
        assert!(error.to_string().contains(reason), "{name}: {error}");
        assert_eq!(tree(&root.join(".git")), before, "{name}: .git changed");
        assert!(!is_colocated(&repo), "{name}");
        assert!(!repo.dir().join(".git").exists(), "{name}: marker written");
        assert!(!repo.dir().join("git").join("no-hooks").exists(), "{name}");
    }
}

fn worktree_with_commits(root: &Path, elsewhere: &Path) {
    commits(root, elsewhere);
    git_ok(root, &["config", "core.worktree", root.to_str().unwrap()]);
}

fn bare_with_commits(root: &Path, elsewhere: &Path) {
    commits(root, elsewhere);
    git_ok(root, &["config", "core.bare", "true"]);
}

#[test]
fn preflight_names_an_unsupported_layout_before_existing_history() {
    let (dir, _env) = isolated("preflight-layout");
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let cases: [(&str, Layout, &str); 2] = [
        ("bare", bare_with_commits, "the Git repository is bare"),
        (
            "worktree",
            worktree_with_commits,
            "the Git repository sets core.worktree",
        ),
    ];
    for (name, layout, reason) in cases {
        let root = dir.path().join(name);
        fs::create_dir_all(&root).unwrap();
        layout(&root, &elsewhere);
        let before = tree(&root.join(".git"));

        let error = preflight_init(&root).unwrap_err();
        let message = error.to_string();
        assert!(message.contains(reason), "{name}: {message}");
        assert!(message.contains("ord init --no-git"), "{name}: {message}");
        assert_eq!(tree(&root.join(".git")), before, "{name}: .git changed");
    }
}

#[cfg(not(windows))]
#[test]
fn preflight_ownership_refusal_stops_before_the_history_probe() {
    use pqvcs_cli_git::git::binary::test_support::{fake_git, shell_quote};
    let (dir, mut env) = isolated("preflight-ownership");
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join(".git")).unwrap();
    let probe = dir.path().join("probe-invoked");
    let script = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: unsafe repository' >&2\n        exit 128\n    fi\n    if [ \"$arg\" = config ] || [ \"$arg\" = rev-list ]; then\n        echo reached > {}\n        exit 0\n    fi\ndone\nexit 0\n",
        shell_quote(&probe)
    );
    let bin_dir = TestDir::new_executable("preflight-ownership-git");
    env.set("ORD_GIT", fake_git(bin_dir.path(), "git", &script, ""));

    match preflight_init(&root) {
        Err(CliError::Git { command, .. }) => assert_eq!(command, "rev-parse"),
        other => panic!("expected ownership discovery failure, got {other:?}"),
    }
    assert!(
        !probe.exists(),
        "Git config or history ran before the ownership check"
    );
}

#[test]
fn unavailable_git_is_refused_before_git_init() {
    let (dir, mut env) = isolated("colocate-no-git");
    env.set("ORD_GIT", dir.path().join("missing-git"));
    let repo = ord_repo(&dir.path().join("repo"));

    let error = colocate(&repo).unwrap_err();
    assert!(matches!(error, CliError::NotColocatable(_)), "{error}");
    assert!(!repo.root().join(".git").exists());
    assert!(!is_colocated(&repo));
}

#[test]
fn bridge_config_round_trips_and_refuses_anything_else() {
    for object_format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let bridge = BridgeConfig { object_format };
        assert_eq!(
            parse_config(render_config(&bridge).as_bytes()).unwrap(),
            bridge
        );
    }
    let malformed: [&[u8]; 11] = [
        b"",
        b"format = 1\nobject_format = sha1",
        b"format = 1\r\nobject_format = sha1\r\n",
        b"object_format = sha1\nformat = 1\n",
        b"format = 1\nformat = 1\nobject_format = sha1\n",
        b"format = 1\nobject_format = sha1\nobject_format = sha1\n",
        b"format = 1\nobject_format = sha1\nextra = 1\n",
        b"format = 1\nobject_format = md5\n",
        b"format = 1\n",
        b"format = 2\nobject_format = sha1\n",
        b"format=1\nobject_format=sha1\n",
    ];
    for bad in malformed {
        let result = parse_config(bad);
        let shown = String::from_utf8_lossy(bad);
        assert!(matches!(result, Err(CliError::GitData(_))), "{shown}");
    }
}

#[test]
fn a_malformed_bridge_config_is_an_error_not_off() {
    let (dir, _env) = isolated("colocate-malformed");
    let repo = ord_repo(&dir.path().join("repo"));
    fs::create_dir_all(repo.dir().join("git")).unwrap();
    fs::write(config_path(&repo), b"format = 9\n").unwrap();
    assert!(is_colocated(&repo));
    assert!(matches!(read_config(&repo), Err(CliError::GitData(_))));
    assert!(matches!(colocate(&repo), Err(CliError::GitData(_))));
}

#[test]
fn read_config_rejects_oversized_and_non_regular_files() {
    let (dir, _env) = isolated("colocate-bounded");
    let repo = ord_repo(&dir.path().join("repo"));
    fs::create_dir_all(repo.dir().join("git")).unwrap();
    let path = config_path(&repo);

    // Oversized .ord/git/config fails closed.
    File::create(&path)
        .unwrap()
        .set_len(MAX_BRIDGE_CONFIG_BYTES + 1)
        .unwrap();
    assert!(matches!(read_config(&repo), Err(CliError::GitData(_))));
    fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // FIFO does not block and fails closed.
        pqvcs_cli_git::mkfifo_for_test(&path, "0600");
        assert!(matches!(read_config(&repo), Err(CliError::GitData(_))));
        fs::remove_file(&path).unwrap();

        // Symlink to /dev/null fails closed.
        symlink("/dev/null", &path).unwrap();
        assert!(matches!(read_config(&repo), Err(CliError::GitData(_))));
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn colocate_creates_missing_info_dir_and_exclude_file() {
    let (dir, _env) = isolated("colocate-missing-info");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git_ok(&root, &["init", "--quiet"]);
    let info = root.join(".git").join("info");
    if info.exists() {
        fs::remove_dir_all(&info).unwrap();
    }
    let repo = ord_repo(&root);

    colocate(&repo).unwrap();
    assert_set_up(&repo, "sha1");
    assert_eq!(fs::read(info.join("exclude")).unwrap(), b"/.ord/\n");
}

#[test]
fn colocate_refuses_oversized_exclude_file() {
    let (dir, _env) = isolated("colocate-oversized-exclude");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git_ok(&root, &["init", "--quiet"]);
    let exclude = root.join(".git").join("info").join("exclude");
    let oversized = vec![b'a'; MAX_EXCLUDE_BYTES + 1];
    fs::write(&exclude, &oversized).unwrap();
    let repo = ord_repo(&root);

    let err = colocate(&repo).unwrap_err();
    assert!(matches!(err, CliError::Io { .. }), "{err}");
    assert!(!is_colocated(&repo));
    assert_eq!(fs::read(&exclude).unwrap(), oversized);
}

#[cfg(unix)]
#[test]
fn colocate_refuses_symlinked_exclude_file() {
    use std::os::unix::fs::symlink;

    let (dir, _env) = isolated("colocate-symlink-exclude");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git_ok(&root, &["init", "--quiet"]);
    let outside = dir.path().join("outside-marker");
    fs::write(&outside, b"initial\n").unwrap();
    let exclude = root.join(".git").join("info").join("exclude");
    let _ = fs::remove_file(&exclude);
    symlink(&outside, &exclude).unwrap();
    let repo = ord_repo(&root);

    let err = colocate(&repo).unwrap_err();
    assert!(matches!(err, CliError::Io { .. }), "{err}");
    assert!(!is_colocated(&repo));
    assert_eq!(fs::read(&outside).unwrap(), b"initial\n");
}

#[cfg(unix)]
#[test]
fn colocate_refuses_symlinked_info_dir() {
    use std::os::unix::fs::symlink;

    let (dir, _env) = isolated("colocate-symlink-info");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git_ok(&root, &["init", "--quiet"]);
    let outside_info = dir.path().join("outside-info");
    fs::create_dir_all(&outside_info).unwrap();
    let info = root.join(".git").join("info");
    if info.exists() {
        fs::remove_dir_all(&info).unwrap();
    }
    symlink(&outside_info, &info).unwrap();
    let repo = ord_repo(&root);

    let err = colocate(&repo).unwrap_err();
    assert!(matches!(err, CliError::Io { .. }), "{err}");
    assert!(!is_colocated(&repo));
    assert!(!outside_info.join("exclude").exists());
}

#[cfg(unix)]
#[test]
fn colocate_refuses_fifo_exclude_file() {
    let (dir, _env) = isolated("colocate-fifo-exclude");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    git_ok(&root, &["init", "--quiet"]);
    let exclude = root.join(".git").join("info").join("exclude");
    let _ = fs::remove_file(&exclude);
    pqvcs_cli_git::mkfifo_for_test(&exclude, "0600");
    let repo = ord_repo(&root);

    let err = colocate(&repo).unwrap_err();
    assert!(matches!(err, CliError::Io { .. }), "{err}");
    assert!(!is_colocated(&repo));
}

#[test]
fn validate_dot_git_rejects_missing_gitfile_and_symlink() {
    let dir = TestDir::new("validate-dot-git");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();

    // Missing .git fails closed with NotColocatable.
    let err = validate_dot_git(&root).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");
    assert_eq!(err.stable_kind(), "not_colocatable");

    // Regular gitfile fails closed with NotColocatable.
    fs::write(root.join(".git"), b"gitdir: ../elsewhere\n").unwrap();
    let err = validate_dot_git(&root).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");
    assert_eq!(err.stable_kind(), "not_colocatable");
    fs::remove_file(root.join(".git")).unwrap();

    // Real directory succeeds.
    fs::create_dir(root.join(".git")).unwrap();
    assert_eq!(validate_dot_git(&root).unwrap(), root.join(".git"));
    fs::remove_dir(root.join(".git")).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let foreign = dir.path().join("foreign-git");
        fs::create_dir(&foreign).unwrap();
        symlink(&foreign, root.join(".git")).unwrap();
        let err = validate_dot_git(&root).unwrap_err();
        assert!(matches!(err, CliError::NotColocatable(_)), "{err}");
        assert_eq!(err.stable_kind(), "not_colocatable");
    }
}

#[test]
fn resolve_git_dirs_accepts_linked_worktree_and_updates_common_exclude() {
    let (dir, _env) = isolated("colocate-linked-worktree");
    let primary = dir.path().join("primary");
    let worktree = dir.path().join("wt1");
    fs::create_dir_all(&primary).unwrap();
    git_ok(&primary, &["init", "--quiet"]);
    git_ok(&primary, &["config", "user.name", "Test"]);
    git_ok(&primary, &["config", "user.email", "test@example.com"]);
    fs::write(primary.join("README.md"), b"hello\n").unwrap();
    git_ok(&primary, &["add", "README.md"]);
    git_ok(&primary, &["commit", "--quiet", "-m", "init"]);
    git_ok(
        &primary,
        &[
            "worktree",
            "add",
            "--detach",
            worktree.to_str().unwrap(),
            "HEAD",
        ],
    );

    let resolved = resolve_git_dirs(&worktree).unwrap();
    assert!(resolved.is_linked_worktree);
    assert!(
        !resolved.git_dir.to_string_lossy().starts_with(r"\\?\"),
        "resolved linked-worktree git_dir must not have a Windows verbatim prefix: {}",
        resolved.git_dir.display()
    );
    assert!(
        !resolved.common_dir.to_string_lossy().starts_with(r"\\?\"),
        "resolved linked-worktree common_dir must not have a Windows verbatim prefix: {}",
        resolved.common_dir.display()
    );
    assert_eq!(
        fs::canonicalize(&resolved.common_dir).unwrap(),
        fs::canonicalize(primary.join(".git")).unwrap()
    );
    assert!(resolved
        .git_dir
        .starts_with(resolved.common_dir.join("worktrees")));

    // Git commands (e.g., `for-each-ref` during `ord save`) must accept the
    // resolved linked-worktree `--git-dir` on all platforms including Windows.
    let git = pqvcs_cli_git::git::binary::Git::find(&worktree).unwrap();
    let refs_out = git.run(&[OsStr::new("for-each-ref")], b"").unwrap();
    assert!(!refs_out.is_empty(), "for-each-ref should list refs");

    // add_exclude_for_root writes /.ord/ to the shared common_dir/info/exclude.
    add_exclude_for_root(&worktree).unwrap();
    let exclude = fs::read_to_string(primary.join(".git/info/exclude")).unwrap();
    assert!(exclude.lines().any(|l| l == "/.ord/"), "{exclude}");
}

#[test]
fn resolve_git_dirs_rejects_submodule_and_mismatched_worktree_gitfile() {
    let (dir, _env) = isolated("colocate-bad-gitfiles");
    let primary = dir.path().join("primary");
    fs::create_dir_all(primary.join(".git/modules/sub")).unwrap();
    fs::create_dir_all(primary.join(".git/worktrees/bad")).unwrap();

    // Submodule layout (gitdir under .git/modules/...) is rejected.
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(
        sub.join(".git"),
        format!("gitdir: {}\n", primary.join(".git/modules/sub").display()),
    )
    .unwrap();
    let err = resolve_git_dirs(&sub).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");

    // Linked worktree with mismatched back-pointer is rejected.
    let bad_wt = dir.path().join("bad-wt");
    fs::create_dir_all(&bad_wt).unwrap();
    let wt_admin = primary.join(".git/worktrees/bad");
    fs::write(wt_admin.join("commondir"), b"../..\n").unwrap();
    fs::write(wt_admin.join("gitdir"), b"/nonexistent/other/.git\n").unwrap();
    fs::write(
        bad_wt.join(".git"),
        format!("gitdir: {}\n", wt_admin.display()),
    )
    .unwrap();
    let err = resolve_git_dirs(&bad_wt).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");
}

#[test]
fn resolve_git_dirs_rejects_oversized_and_symlink_worktree_metadata() {
    let (dir, _env) = isolated("colocate-worktree-edge-cases");
    let primary = dir.path().join("primary");
    let wt_admin = primary.join(".git/worktrees/wt1");
    let wt = dir.path().join("wt1");
    fs::create_dir_all(&wt_admin).unwrap();
    fs::create_dir_all(&wt).unwrap();

    // Oversized .git file (> 4096 bytes) is rejected as NotColocatable.
    fs::write(wt.join(".git"), vec![b'x'; 5000]).unwrap();
    let err = resolve_git_dirs(&wt).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");

    // Oversized commondir is rejected as NotColocatable.
    fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_admin.display())).unwrap();
    fs::write(wt_admin.join("commondir"), vec![b'.'; 5000]).unwrap();
    fs::write(
        wt_admin.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .unwrap();
    let err = resolve_git_dirs(&wt).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlink commondir file is rejected as NotColocatable.
        let real_commondir = dir.path().join("real-commondir");
        fs::write(&real_commondir, b"../..\n").unwrap();
        fs::remove_file(wt_admin.join("commondir")).unwrap();
        symlink(&real_commondir, wt_admin.join("commondir")).unwrap();
        let err = resolve_git_dirs(&wt).unwrap_err();
        assert!(matches!(err, CliError::NotColocatable(_)), "{err}");
    }
}

#[test]
fn add_exclude_for_root_validates_info_dir_and_exclude_file() {
    let (dir, _env) = isolated("colocate-exclude-validation");
    let root = dir.path().join("repo");
    fs::create_dir_all(root.join(".git")).unwrap();

    // Creates .git/info and .git/info/exclude on demand and is idempotent.
    add_exclude_for_root(&root).unwrap();
    add_exclude_for_root(&root).unwrap();
    let exclude = fs::read_to_string(root.join(".git/info/exclude")).unwrap();
    assert_eq!(exclude.lines().filter(|&l| l == "/.ord/").count(), 1);

    // Rejects when .git/info is a regular file instead of a directory.
    let bad_info_root = dir.path().join("bad-info");
    fs::create_dir_all(bad_info_root.join(".git")).unwrap();
    fs::write(bad_info_root.join(".git/info"), b"not a dir\n").unwrap();
    let err = add_exclude_for_root(&bad_info_root).unwrap_err();
    assert!(matches!(err, CliError::Io { .. }), "{err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let sym_exclude_root = dir.path().join("sym-exclude");
        fs::create_dir_all(sym_exclude_root.join(".git/info")).unwrap();
        let target = dir.path().join("outside-exclude");
        fs::write(&target, b"untouched\n").unwrap();
        symlink(&target, sym_exclude_root.join(".git/info/exclude")).unwrap();
        let err = add_exclude_for_root(&sym_exclude_root).unwrap_err();
        assert!(matches!(err, CliError::Io { .. }), "{err}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched\n");
    }
}

#[cfg(not(windows))]
#[test]
fn preflight_missing_dot_git_reuses_git_handle_and_skips_rev_parse_after_init() {
    use pqvcs_cli_git::git::binary::test_support::{fake_git, shell_quote};
    let (dir, mut env) = isolated("preflight-missing-git-reuse");
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let log = dir.path().join("git-invocations.log");
    let real_git = pqvcs_cli_git::git::binary::Git::find(&root)
        .unwrap()
        .exe()
        .to_path_buf();
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(&log),
        shell_quote(&real_git),
    );
    let bin_dir = TestDir::new_executable("preflight-missing-git-bin");
    env.set("ORD_GIT", fake_git(bin_dir.path(), "git", &script, ""));

    let preflight = preflight_init(&root).unwrap();
    assert!(
        preflight.is_some(),
        "preflight_init must preserve the discovered Git handle even when .git is absent"
    );
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (bridge, git, config) = colocate_with_preflight(&repo, preflight).unwrap();
    assert!(git.is_some());
    assert!(config.is_some());
    assert!(is_colocated(&repo));
    assert_eq!(read_config(&repo).unwrap(), Some(bridge));

    let calls = fs::read_to_string(&log).unwrap();
    let version_calls = calls
        .lines()
        .filter(|line| line.split_whitespace().any(|arg| arg == "version"))
        .count();
    assert_eq!(
        version_calls, 1,
        "expected a single git version invocation, got:\n{calls}"
    );
    assert!(
        !calls.lines().any(|line| line.contains("rev-parse")),
        "expected no git rev-parse after local git init, got:\n{calls}"
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn write_config_retries_transient_busy_errors_and_cleans_up_temp_on_failure() {
    use std::cell::Cell;
    use std::io;
    use std::rc::Rc;

    use pqvcs_cli_git::git::atomic_write::TestRenameHookGuard;

    let dir = TestDir::new("colocate-config-busy");
    let bridge = BridgeConfig {
        object_format: ObjectFormat::Sha1,
    };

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
    write_config(dir.path(), &bridge).unwrap();
    drop(guard);
    assert_eq!(attempts.get(), 3);
    let initial = fs::read(dir.path().join("config")).unwrap();
    assert_eq!(initial, b"format = 1\nobject_format = sha1\n");

    let guard =
        TestRenameHookGuard::install(|_, _| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    assert!(write_config(
        dir.path(),
        &BridgeConfig {
            object_format: ObjectFormat::Sha256,
        }
    )
    .is_err());
    drop(guard);
    assert_eq!(fs::read(dir.path().join("config")).unwrap(), initial);
    let leftover: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover temp files: {leftover:?}");
}
