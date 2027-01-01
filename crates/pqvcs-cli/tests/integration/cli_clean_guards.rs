//! Integration tests for `ord clean` Git synchronization and safety guards.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli_test_support::git::git_ok;
use pqvcs_cli_test_support::{stderr, stdout};

use crate::cli_clean::{init_colocated, init_no_git, set_max_new_file_size};

#[test]
fn clean_force_imports_colocated_git_committed_ignored_and_oversized_files() {
    let ord = init_colocated("clean-colocated-commit-sync");
    set_max_new_file_size(&ord.work(), 15);
    fs::write(ord.work().join(".gitignore"), "*.log\nbuild/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Commit a force-added ignored file and an oversized file directly in Git.
    fs::create_dir_all(ord.work().join("build")).unwrap();
    fs::write(ord.work().join("build/committed.log"), "tracked-log\n").unwrap();
    fs::write(
        ord.work().join("committed_big.bin"),
        b"0123456789abcdefghij",
    )
    .unwrap();
    git_ok(
        &ord,
        &["add", "-f", "build/committed.log", "committed_big.bin"],
    );
    git_ok(&ord, &["commit", "-m", "commit ignored and oversized"]);

    // Add truly untracked ignored and oversized artifacts.
    fs::write(ord.work().join("build/disposable.log"), "junk\n").unwrap();
    fs::write(
        ord.work().join("untracked_big.bin"),
        b"abcdefghij0123456789",
    )
    .unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    let cj = stdout(&clean);
    assert!(cj.contains("\"removed\":2"), "{cj}");
    assert!(cj.contains("build/disposable.log"), "{cj}");
    assert!(cj.contains("untracked_big.bin"), "{cj}");

    assert_eq!(
        fs::read_to_string(ord.work().join("build/committed.log")).unwrap(),
        "tracked-log\n"
    );
    assert_eq!(
        fs::read(ord.work().join("committed_big.bin")).unwrap(),
        b"0123456789abcdefghij"
    );
    assert!(!ord.work().join("build/disposable.log").exists());
    assert!(!ord.work().join("untracked_big.bin").exists());

    // Verify `prepare_before_snapshot` imported the colocated Git commit into `.ord`.
    let log = ord.run_in_process(["log"]);
    assert_eq!(log.status.code(), Some(0), "{}", stderr(&log));
    assert!(
        stdout(&log).contains("commit ignored and oversized"),
        "{}",
        stdout(&log)
    );
}

#[test]
fn clean_dry_run_emits_preflight_warnings_without_mutating_ord() {
    let ord = init_colocated("clean-dry-run-preflight");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Create colocated Git ref drift without running any Ordinality command.
    fs::write(ord.work().join("git_only.txt"), "drift\n").unwrap();
    git_ok(&ord, &["add", "git_only.txt"]);
    git_ok(&ord, &["commit", "-m", "git drift"]);
    fs::write(ord.work().join("temp.log"), "ignored\n").unwrap();

    let oplog_path = ord.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Human dry-run emits preflight warning on stderr and stays read-only.
    let dry = ord.run_in_process(["clean", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let err = stderr(&dry);
    assert!(
        err.contains("colocated Git refs have changed since the last sync; real 'clean' will import them before snapshotting"),
        "{err}"
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
    assert!(ord.work().join("temp.log").exists());

    // JSON dry-run suppresses human preflight warnings and stays read-only.
    let dry_json = ord.run_in_process(["clean", "--dry-run", "--json"]);
    assert_eq!(dry_json.status.code(), Some(0), "{}", stderr(&dry_json));
    assert!(
        !stderr(&dry_json).contains("colocated Git refs have changed"),
        "{}",
        stderr(&dry_json)
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn clean_dry_run_and_force_refuse_active_git_rebase_and_bisect() {
    let ord = init_colocated("clean-rebase-bisect-dry-run");
    fs::write(ord.work().join(".gitignore"), "*.log\n").unwrap();
    fs::write(ord.work().join("keep.txt"), "v1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "good"]);
    assert_eq!(save1.status.code(), Some(0), "{}", stderr(&save1));

    fs::write(ord.work().join("keep.txt"), "v2\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "bad"]);
    assert_eq!(save2.status.code(), Some(0), "{}", stderr(&save2));
    fs::write(ord.work().join("debug.log"), "ignored\n").unwrap();

    // Active Git rebase blocks both dry-run and `--force`.
    let rebase_dir = ord.work().join(".git/rebase-merge");
    fs::create_dir_all(&rebase_dir).unwrap();
    for args in [
        &["clean", "--json"][..],
        &["clean", "--force", "--json"][..],
    ] {
        let out = ord.run_in_process(args.iter().copied());
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert!(
            stderr(&out).contains("\"kind\":\"git_in_progress\""),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(ord.work().join("debug.log").exists());
    }
    fs::remove_dir_all(&rebase_dir).unwrap();

    // Active `ord bisect` blocks both dry-run and `--force`.
    let bisect = ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@--"]);
    assert_eq!(bisect.status.code(), Some(0), "{}", stderr(&bisect));
    for args in [
        &["clean", "--json"][..],
        &["clean", "--force", "--json"][..],
    ] {
        let out = ord.run_in_process(args.iter().copied());
        assert_ne!(out.status.code(), Some(0), "{args:?}");
        assert!(
            stderr(&out).contains("\"kind\":\"bisect_in_progress\""),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(ord.work().join("debug.log").exists());
    }
}

#[test]
fn clean_preserves_nested_hfs_and_windows_repository_aliases() {
    let ord = init_no_git("clean-alias-nested-repos");
    fs::write(
        ord.work().join(".gitignore"),
        "ignored_dir/\nGIT~1/\n.\u{200c}git/\n",
    )
    .unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    let nested_cases: &[(&str, &str)] = &[
        ("ignored_dir/hfs_git", ".\u{200c}git"),
        ("ignored_dir/hfs_ord", ".\u{200c}ord"),
        ("ignored_dir/win_short", "GIT~1"),
        #[cfg(unix)]
        ("ignored_dir/win_dot", ".git."),
    ];
    for (parent, marker) in nested_cases {
        let marker_dir = ord.work().join(parent).join(marker);
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(marker_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(ord.work().join(parent).join("keep.txt"), "keep\n").unwrap();
    }

    // Direct top-level alias entries matching `.gitignore`.
    fs::create_dir_all(ord.work().join("GIT~1")).unwrap();
    fs::write(ord.work().join("GIT~1/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(ord.work().join(".\u{200c}git")).unwrap();
    fs::write(
        ord.work().join(".\u{200c}git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();

    // Disposable sibling entries inside `ignored_dir/`.
    fs::create_dir_all(ord.work().join("ignored_dir/clean_sub")).unwrap();
    fs::write(ord.work().join("ignored_dir/clean_sub/junk.tmp"), "junk\n").unwrap();
    fs::write(ord.work().join("ignored_dir/top.tmp"), "junk\n").unwrap();

    let clean = ord.run_in_process(["clean", "--force", "--ignored"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));

    assert!(!ord.work().join("ignored_dir/top.tmp").exists());
    assert!(!ord.work().join("ignored_dir/clean_sub").exists());
    for (parent, marker) in nested_cases {
        assert!(
            ord.work().join(parent).join(marker).join("HEAD").exists(),
            "expected {parent}/{marker}/HEAD to be preserved"
        );
        assert!(
            ord.work().join(parent).join("keep.txt").exists(),
            "expected {parent}/keep.txt to be preserved"
        );
    }
    assert!(ord.work().join("GIT~1/HEAD").exists());
    assert!(ord.work().join(".\u{200c}git/HEAD").exists());
}

#[test]
fn clean_collapses_clean_siblings_and_preserves_deep_nested_repos_aliases_and_unreadable_dirs() {
    let ord = init_no_git("clean-deep-nested-and-unreadable");
    fs::write(ord.work().join(".gitignore"), "ignored_tree/\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "gitignore"]);
    assert_eq!(save.status.code(), Some(0), "{}", stderr(&save));

    // Build a deep ignored tree with clean sibling directories at every level
    // and three protected leaves: a standard `.git` repo, an HFS alias, and a Windows alias.
    let mut cur = ord.work().join("ignored_tree");
    fs::create_dir_all(&cur).unwrap();
    for level in 0..12 {
        let sib = cur.join(format!("clean_sib_{level}/nested_junk"));
        fs::create_dir_all(&sib).unwrap();
        fs::write(sib.join("junk.tmp"), "junk\n").unwrap();
        cur = cur.join(format!("lvl_{level:02}"));
        fs::create_dir_all(&cur).unwrap();
    }

    let deep_git = cur.join("real_repo/.git");
    fs::create_dir_all(&deep_git).unwrap();
    fs::write(deep_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(cur.join("real_repo/keep.txt"), "keep\n").unwrap();

    let deep_hfs = cur.join("hfs_repo/.\u{200c}git");
    fs::create_dir_all(&deep_hfs).unwrap();
    fs::write(deep_hfs.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(cur.join("hfs_repo/keep.txt"), "keep\n").unwrap();

    let deep_win = cur.join("win_repo/GIT~1");
    fs::create_dir_all(&deep_win).unwrap();
    fs::write(deep_win.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(cur.join("win_repo/keep.txt"), "keep\n").unwrap();

    // Dry-run JSON should report every clean sibling directory as a collapsed directory candidate.
    let dry = ord.run_in_process(["clean", "--dry-run", "--json"]);
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let dj = stdout(&dry);
    for level in 0..12 {
        let expected_suffix = format!("clean_sib_{level}\",\"kind\":\"directory\"");
        assert!(
            dj.contains(&expected_suffix),
            "expected collapsed sibling directory {expected_suffix} in {dj}"
        );
    }
    assert!(!dj.contains("real_repo"), "{dj}");
    assert!(!dj.contains("hfs_repo"), "{dj}");
    assert!(!dj.contains("win_repo"), "{dj}");

    // `--force` removes all clean sibling directories while preserving all deeply nested repos.
    let clean = ord.run_in_process(["clean", "--force", "--json"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr(&clean));
    let cj = stdout(&clean);
    assert!(cj.contains("\"removed\":12"), "{cj}");

    let mut check_cur = ord.work().join("ignored_tree");
    for level in 0..12 {
        assert!(
            !check_cur.join(format!("clean_sib_{level}")).exists(),
            "expected clean_sib_{level} to be removed"
        );
        check_cur = check_cur.join(format!("lvl_{level:02}"));
    }
    assert!(cur.join("real_repo/.git/HEAD").exists());
    assert!(cur.join("real_repo/keep.txt").exists());
    assert!(cur.join("hfs_repo/.\u{200c}git/HEAD").exists());
    assert!(cur.join("hfs_repo/keep.txt").exists());
    assert!(cur.join("win_repo/GIT~1/HEAD").exists());
    assert!(cur.join("win_repo/keep.txt").exists());

    // On Unix (when not running as root), an unreadable directory inside an ignored tree
    // must fail closed: `ord clean` descends, reports an I/O error, and preserves the directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        struct RestorePerm(std::path::PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }

        let locked = ord.work().join("ignored_tree/unreadable_branch/locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("secret.txt"), "keep\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = RestorePerm(locked.clone());

        if fs::read_dir(&locked).is_err() {
            let out = ord.run_in_process(["clean", "--force", "--json"]);
            assert_ne!(
                out.status.code(),
                Some(0),
                "expected I/O error on unreadable dir"
            );
            assert!(
                locked.exists(),
                "unreadable directory must not be collapsed or deleted"
            );
        }
    }
}
