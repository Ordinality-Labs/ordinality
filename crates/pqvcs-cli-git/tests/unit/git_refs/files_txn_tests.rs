#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use pqvcs_kernel::git::{HeadState, ObjectFormat};

use super::{commit_file, git_ok, init_scratch, test_config};
#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{fake_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::{find_on_path, Git};
use pqvcs_cli_git::git::config::RefStorage;
use pqvcs_cli_git::git::refs::barriers::file_sync_log;
use pqvcs_cli_git::git::refs::{read_state, transaction, HeadUpdate, RefError, RefUpdate};

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

fn logging_git_wrapper(bin_dir: &Path, log_path: &Path) -> std::path::PathBuf {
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

#[test]
fn ignorecase_non_colliding_update_and_head_runs_in_process_without_git() {
    let scratch = init_scratch("files-txn-ignorecase-inproc");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);

    let bin_dir = TestDir::new_executable("files-txn-ic-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg.ignorecase = true;

    fs::write(&log_path, "").unwrap();
    let updates = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    transaction(&cfg, &git, &updates, Some(&head), "ic save").unwrap();

    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "non-colliding ignorecase update must not spawn git; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.refs.get(b"refs/heads/main".as_slice()), Some(&first));
    let head_log = fs::read_to_string(git.git_dir().join("logs/HEAD")).unwrap();
    assert!(head_log.contains("ord: ic save"));
    let ref_log = fs::read_to_string(git.git_dir().join("logs/refs/heads/main")).unwrap();
    assert!(ref_log.contains("ord: ic save"));

    // Create a new non-colliding branch and switch HEAD in process.
    fs::write(&log_path, "").unwrap();
    let create_and_switch = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let switch_head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/topic".to_vec()),
    };
    transaction(
        &cfg,
        &git,
        &create_and_switch,
        Some(&switch_head),
        "ic switch",
    )
    .unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "non-colliding ignorecase branch create + switch must not spawn git; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.head,
        HeadState::Attached(b"refs/heads/topic".to_vec())
    );
    assert_eq!(
        state.refs.get(b"refs/heads/topic".as_slice()),
        Some(&second)
    );
}

#[test]
fn linked_worktree_transaction_and_barriers_run_in_process_for_both_ignorecase_modes() {
    for ignorecase in [false, true] {
        let label = if ignorecase {
            "files-txn-wt-ic"
        } else {
            "files-txn-wt-cs"
        };
        let scratch = init_scratch(label);
        let first = commit_file(&scratch, "a.txt", "first");
        git_ok(&scratch, &["checkout", "-q", "-b", "feat"]);
        let second = commit_file(&scratch, "b.txt", "second");
        git_ok(&scratch, &["checkout", "-q", "main"]);
        if ignorecase {
            git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);
        }

        let wt_dir = scratch.work.parent().unwrap().join(format!("{label}-wt"));
        git_ok(
            &scratch,
            &["worktree", "add", "-q", wt_dir.to_str().unwrap(), "feat"],
        );

        let bin_dir = TestDir::new_executable(label);
        let log_path = bin_dir.path().join("git-spawns.log");
        let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);

        let git = Git::find(&wt_dir).unwrap();
        assert_ne!(git.git_dir(), git.common_dir());
        let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        cfg.ignorecase = ignorecase;

        fs::write(&log_path, "").unwrap();
        file_sync_log::take();
        let updates = [RefUpdate {
            name: b"refs/heads/feat".to_vec(),
            new: Some(first.clone()),
            old: Some(second.clone()),
        }];
        let head = HeadUpdate {
            old: HeadState::Attached(b"refs/heads/feat".to_vec()),
            new: HeadState::Attached(b"refs/heads/feat".to_vec()),
        };
        transaction(&cfg, &git, &updates, Some(&head), "wt save").unwrap();

        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "linked worktree (ignorecase={ignorecase}) must not spawn git; got:\n{logged}"
        );
        let synced = file_sync_log::take();
        let common_feat = git.common_dir().join("refs/heads/feat");
        let wt_head = git.git_dir().join("HEAD");
        assert!(
            synced.contains(&common_feat),
            "common_dir loose ref must be synced in linked worktree: {synced:?}"
        );
        assert!(
            synced.contains(&wt_head),
            "git_dir HEAD must be synced in linked worktree: {synced:?}"
        );
        assert!(
            !git.git_dir().join("refs/heads/feat").exists(),
            "shared branch ref must not be written inside worktree git_dir"
        );
        assert_eq!(
            fs::read_to_string(&common_feat).unwrap().trim(),
            hex::encode(first.bytes())
        );
        let wt_head_log = fs::read_to_string(git.git_dir().join("logs/HEAD")).unwrap();
        assert!(wt_head_log.contains("ord: wt save"));
        let common_ref_log =
            fs::read_to_string(git.common_dir().join("logs/refs/heads/feat")).unwrap();
        assert!(common_ref_log.contains("ord: wt save"));

        // Detach HEAD in linked worktree without affecting main repo HEAD.
        fs::write(&log_path, "").unwrap();
        let detach = HeadUpdate {
            old: HeadState::Attached(b"refs/heads/feat".to_vec()),
            new: HeadState::Detached(first.clone()),
        };
        transaction(&cfg, &git, &[], Some(&detach), "wt detach").unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "linked worktree HEAD detach must not spawn git; got:\n{logged}"
        );
        assert_eq!(
            fs::read_to_string(&wt_head).unwrap().trim(),
            hex::encode(first.bytes())
        );
        assert_eq!(
            fs::read_to_string(git.common_dir().join("HEAD"))
                .unwrap()
                .trim(),
            "ref: refs/heads/main"
        );
    }
}

#[test]
fn loose_only_deletion_with_packed_refs_present_runs_in_process() {
    for ignorecase in [false, true] {
        let label = if ignorecase {
            "files-txn-loose-del-ic"
        } else {
            "files-txn-loose-del-cs"
        };
        let scratch = init_scratch(label);
        let first = commit_file(&scratch, "a.txt", "first");
        git_ok(&scratch, &["pack-refs", "--all"]);
        assert!(scratch.git_dir().join("packed-refs").is_file());

        // Create a loose-only branch after packing.
        git_ok(
            &scratch,
            &["branch", "loose-only", &hex::encode(first.bytes())],
        );
        let loose_path = scratch.git_dir().join("refs/heads/loose-only");
        assert!(loose_path.is_file());
        let packed_before = fs::read_to_string(scratch.git_dir().join("packed-refs")).unwrap();
        assert!(!packed_before.contains("refs/heads/loose-only"));

        let bin_dir = TestDir::new_executable(label);
        let log_path = bin_dir.path().join("git-spawns.log");
        let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);

        let git = Git::find(&scratch.work).unwrap();
        let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        cfg.ignorecase = ignorecase;

        fs::write(&log_path, "").unwrap();
        let delete = [RefUpdate {
            name: b"refs/heads/loose-only".to_vec(),
            new: None,
            old: Some(first.clone()),
        }];
        transaction(&cfg, &git, &delete, None, "delete loose").unwrap();

        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "loose-only deletion with packed-refs (ignorecase={ignorecase}) must not spawn git; got:\n{logged}"
        );
        assert!(!loose_path.exists());
        assert!(!scratch
            .git_dir()
            .join("logs/refs/heads/loose-only")
            .exists());
        let packed_after = fs::read_to_string(scratch.git_dir().join("packed-refs")).unwrap();
        assert_eq!(packed_after, packed_before);
    }
}

#[test]
fn packed_ref_deletion_falls_back_to_git() {
    let scratch = init_scratch("files-txn-packed-del-fallback");
    let first = commit_file(&scratch, "a.txt", "first");
    git_ok(
        &scratch,
        &["branch", "packed-branch", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(scratch.git_dir().join("packed-refs").is_file());
    assert!(!scratch.git_dir().join("refs/heads/packed-branch").exists());

    let bin_dir = TestDir::new_executable("files-txn-packed-del-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    fs::write(&log_path, "").unwrap();
    let delete = [RefUpdate {
        name: b"refs/heads/packed-branch".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "delete packed").unwrap();

    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "deleting a packed ref must fall back to git update-ref; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert!(!state
        .refs
        .contains_key(b"refs/heads/packed-branch".as_slice()));
}

#[test]
fn ignorecase_case_collisions_and_mixed_case_head_fall_back_to_git() {
    let scratch = init_scratch("files-txn-ic-fallbacks");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);

    // Create a packed ref with mixed case `refs/heads/PackedCase`.
    git_ok(
        &scratch,
        &["branch", "PackedCase", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Create a loose ref with mixed case `refs/heads/LooseCase`.
    git_ok(
        &scratch,
        &["branch", "LooseCase", &hex::encode(first.bytes())],
    );

    let bin_dir = TestDir::new_executable("files-txn-ic-fb-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg.ignorecase = true;

    // 1. Two updates sharing a folded key in a single transaction -> fallback to Git.
    fs::write(&log_path, "").unwrap();
    let dup_folded = [
        RefUpdate {
            name: b"refs/heads/DupFold".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/dupfold".to_vec(),
            new: Some(second.clone()),
            old: None,
        },
    ];
    let _ = transaction(&cfg, &git, &dup_folded, None, "dup folded");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "duplicate folded keys must fall back to git update-ref; got:\n{logged}"
    );

    // 2. Loose ref exists with different on-disk casing -> fallback to Git.
    fs::write(&log_path, "").unwrap();
    let loose_collision = [RefUpdate {
        name: b"refs/heads/loosecase".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let _ = transaction(&cfg, &git, &loose_collision, None, "loose case collision");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "differently-cased loose ref must fall back to git update-ref; got:\n{logged}"
    );

    // 3. Differently-cased entry in packed-refs -> fallback to Git.
    fs::write(&log_path, "").unwrap();
    let packed_collision = [RefUpdate {
        name: b"refs/heads/packedcase".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let _ = transaction(&cfg, &git, &packed_collision, None, "packed case collision");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "differently-cased packed ref must fall back to git update-ref; got:\n{logged}"
    );

    // 4. Mixed-case HEAD spelling relative to head.old -> fallback to Git.
    fs::write(git.git_dir().join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    fs::write(&log_path, "").unwrap();
    let mixed_head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    let res = transaction(&cfg, &git, &[], Some(&mixed_head), "mixed head");
    assert!(
        res.is_ok() || matches!(res, Err(RefError::Moved)),
        "unexpected error on mixed-case HEAD: {res:?}"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("symbolic-ref") || logged.contains("update-ref"),
        "mixed-case HEAD must fall back to git; got:\n{logged}"
    );
}

#[test]
fn case_sensitive_loose_update_and_head_only_do_not_open_packed_refs() {
    let scratch = init_scratch("files-txn-lazy-packed");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["branch", "other", &hex::encode(first.bytes())]);

    // Write a malformed sentinel packed-refs file. Any attempt to load and
    // parse packed-refs returns FallbackToGit and spawns git.
    let packed_path = scratch.git_dir().join("packed-refs");
    fs::write(&packed_path, b"not-a-valid-oid refs/heads/sentinel\n").unwrap();

    let bin_dir = TestDir::new_executable("files-txn-lazy-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // 1. Loose-ref update with matching HEAD must succeed without opening packed-refs.
    fs::write(&log_path, "").unwrap();
    let updates = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let head_same = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    transaction(&cfg, &git, &updates, Some(&head_same), "lazy loose").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "loose-ref update on case-sensitive repo must not read packed-refs or spawn git; got:\n{logged}"
    );
    assert_eq!(
        fs::read_to_string(git.common_dir().join("refs/heads/main"))
            .unwrap()
            .trim(),
        hex::encode(first.bytes())
    );

    // 2. HEAD-only switch between existing loose branches must not open packed-refs.
    fs::write(&log_path, "").unwrap();
    let head_switch = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/other".to_vec()),
    };
    transaction(&cfg, &git, &[], Some(&head_switch), "lazy head switch").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "HEAD-only switch between loose refs must not read packed-refs or spawn git; got:\n{logged}"
    );
    assert_eq!(
        fs::read_to_string(git.git_dir().join("HEAD"))
            .unwrap()
            .trim(),
        "ref: refs/heads/other"
    );

    // 3. HEAD-only detach must not open packed-refs.
    fs::write(&log_path, "").unwrap();
    let head_detach = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/other".to_vec()),
        new: HeadState::Detached(first.clone()),
    };
    transaction(&cfg, &git, &[], Some(&head_detach), "lazy head detach").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "HEAD-only detach must not read packed-refs or spawn git; got:\n{logged}"
    );
    assert_eq!(
        fs::read_to_string(git.git_dir().join("HEAD"))
            .unwrap()
            .trim(),
        hex::encode(first.bytes())
    );
}

#[test]
fn packed_df_conflict_and_ignorecase_multi_ref_batch_behavior() {
    let scratch = init_scratch("files-txn-df-and-batch");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["branch", "foo", &hex::encode(first.bytes())]);
    git_ok(
        &scratch,
        &["branch", "dir/leaf", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    let bin_dir = TestDir::new_executable("files-txn-df-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg_cs = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Case-sensitive ancestor D/F conflict against packed ref -> falls back to git update-ref and fails.
    fs::write(&log_path, "").unwrap();
    let child_under_packed = [RefUpdate {
        name: b"refs/heads/foo/bar".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let err = transaction(&cfg_cs, &git, &child_under_packed, None, "df child").unwrap_err();
    assert!(
        matches!(err, RefError::Moved),
        "expected Moved, got {err:?}"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "packed ancestor D/F conflict must fall back to git update-ref; got:\n{logged}"
    );

    // Case-sensitive descendant D/F conflict against packed ref -> falls back to git update-ref and fails.
    fs::write(&log_path, "").unwrap();
    let parent_of_packed = [RefUpdate {
        name: b"refs/heads/dir".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let err = transaction(&cfg_cs, &git, &parent_of_packed, None, "df parent").unwrap_err();
    assert!(
        matches!(err, RefError::Moved),
        "expected Moved, got {err:?}"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "packed descendant D/F conflict must fall back to git update-ref; got:\n{logged}"
    );

    // Non-conflicting prefix edge case `refs/heads/foobar` succeeds in process.
    fs::write(&log_path, "").unwrap();
    let foobar = [RefUpdate {
        name: b"refs/heads/foobar".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    transaction(&cfg_cs, &git, &foobar, None, "prefix edge").unwrap();
    assert!(fs::read_to_string(&log_path).unwrap().is_empty());

    // Multi-ref batch under refs/heads on ignorecase=true succeeds in process.
    let mut cfg_ic = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg_ic.ignorecase = true;
    fs::write(&log_path, "").unwrap();
    let batch = [
        RefUpdate {
            name: b"refs/heads/batch-a".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/batch-b".to_vec(),
            new: Some(second.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/foobar".to_vec(),
            new: Some(first.clone()),
            old: Some(second.clone()),
        },
    ];
    transaction(&cfg_ic, &git, &batch, None, "ic batch").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "ignorecase multi-ref batch must not spawn git; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg_ic, &git).unwrap();
    assert_eq!(
        state.refs.get(b"refs/heads/batch-a".as_slice()),
        Some(&first)
    );
    assert_eq!(
        state.refs.get(b"refs/heads/batch-b".as_slice()),
        Some(&second)
    );
    assert_eq!(
        state.refs.get(b"refs/heads/foobar".as_slice()),
        Some(&first)
    );
}

#[test]
fn nested_loose_ref_deletion_prunes_empty_dirs_and_allows_in_process_parent_create() {
    let scratch = init_scratch("files-txn-prune-dirs");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");

    // Create nested branches: a solo branch, a deeply nested branch, and two sibling branches.
    git_ok(
        &scratch,
        &["branch", "foo/bar", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["branch", "a/b/c", &hex::encode(first.bytes())]);
    git_ok(
        &scratch,
        &["branch", "multi/one", &hex::encode(first.bytes())],
    );
    git_ok(
        &scratch,
        &["branch", "multi/two", &hex::encode(first.bytes())],
    );

    let bin_dir = TestDir::new_executable("files-txn-prune-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // 1. Delete refs/heads/foo/bar -> prunes refs/heads/foo and logs/refs/heads/foo in process.
    fs::write(&log_path, "").unwrap();
    let del_foo_bar = [RefUpdate {
        name: b"refs/heads/foo/bar".to_vec(),
        new: None,
        old: Some(first.clone()),
    }];
    transaction(&cfg, &git, &del_foo_bar, None, "del foo/bar").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "nested loose ref delete must run in process; got:\n{logged}"
    );
    assert!(!git.common_dir().join("refs/heads/foo").exists());
    assert!(!git.common_dir().join("logs/refs/heads/foo").exists());
    assert!(git.common_dir().join("refs/heads").is_dir());
    assert!(git.common_dir().join("logs/refs/heads").is_dir());

    // 2. Immediately create refs/heads/foo in process and verify valid reflog entry.
    fs::write(&log_path, "").unwrap();
    let create_foo = [RefUpdate {
        name: b"refs/heads/foo".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    transaction(&cfg, &git, &create_foo, None, "create foo").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "parent ref create after pruned nested delete must run in process; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.refs.get(b"refs/heads/foo".as_slice()), Some(&second));
    let ref_log = fs::read_to_string(git.common_dir().join("logs/refs/heads/foo")).unwrap();
    assert!(ref_log.contains("ord: create foo"));

    // 3. Delete deeply nested refs/heads/a/b/c -> prunes a/b and a, stops before refs/heads.
    fs::write(&log_path, "").unwrap();
    let del_deep = [RefUpdate {
        name: b"refs/heads/a/b/c".to_vec(),
        new: None,
        old: Some(first.clone()),
    }];
    transaction(&cfg, &git, &del_deep, None, "del a/b/c").unwrap();
    assert!(fs::read_to_string(&log_path).unwrap().is_empty());
    assert!(!git.common_dir().join("refs/heads/a").exists());
    assert!(!git.common_dir().join("logs/refs/heads/a").exists());
    assert!(git.common_dir().join("refs/heads").is_dir());

    // 4. Deleting one sibling preserves parent directory and remaining sibling;
    //    deleting the second sibling prunes the now-empty parent directory.
    fs::write(&log_path, "").unwrap();
    let del_one = [RefUpdate {
        name: b"refs/heads/multi/one".to_vec(),
        new: None,
        old: Some(first.clone()),
    }];
    transaction(&cfg, &git, &del_one, None, "del multi/one").unwrap();
    assert!(fs::read_to_string(&log_path).unwrap().is_empty());
    assert!(git.common_dir().join("refs/heads/multi").is_dir());
    assert!(git.common_dir().join("refs/heads/multi/two").is_file());
    assert!(git.common_dir().join("logs/refs/heads/multi").is_dir());

    let del_two = [RefUpdate {
        name: b"refs/heads/multi/two".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &del_two, None, "del multi/two").unwrap();
    assert!(fs::read_to_string(&log_path).unwrap().is_empty());
    assert!(!git.common_dir().join("refs/heads/multi").exists());
    assert!(!git.common_dir().join("logs/refs/heads/multi").exists());
}

#[test]
fn preexisting_empty_dirs_and_true_df_conflict_fall_back_to_git() {
    let scratch = init_scratch("files-txn-preexisting-empty-dir");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(
        &scratch,
        &["branch", "live/child", &hex::encode(first.bytes())],
    );

    // Simulate stale empty directories left behind by an older release or external tool.
    fs::create_dir_all(scratch.git_dir().join("refs/heads/stale-ref")).unwrap();
    fs::create_dir_all(scratch.git_dir().join("logs/refs/heads/stale-log")).unwrap();

    let bin_dir = TestDir::new_executable("files-txn-preexisting-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // 1. Pre-existing empty .git/refs/heads/stale-ref -> falls back to git update-ref and succeeds.
    fs::write(&log_path, "").unwrap();
    let create_stale_ref = [RefUpdate {
        name: b"refs/heads/stale-ref".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    transaction(&cfg, &git, &create_stale_ref, None, "create stale-ref").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "pre-existing empty ref directory must fall back to git update-ref; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.refs.get(b"refs/heads/stale-ref".as_slice()),
        Some(&second)
    );

    // 2. Pre-existing empty .git/logs/refs/heads/stale-log -> succeeds in process and writes reflog.
    fs::write(&log_path, "").unwrap();
    let create_stale_log = [RefUpdate {
        name: b"refs/heads/stale-log".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    transaction(&cfg, &git, &create_stale_log, None, "create stale-log").unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "stale empty log dir only must still succeed in process; got:\n{logged}"
    );
    let ref_log = fs::read_to_string(git.common_dir().join("logs/refs/heads/stale-log")).unwrap();
    assert!(ref_log.contains("ord: create stale-log"));

    // 3. True D/F conflict against non-empty child ref -> falls back to git update-ref and fails
    //    without corrupting or overwriting refs/heads/live/child.
    fs::write(&log_path, "").unwrap();
    let create_live = [RefUpdate {
        name: b"refs/heads/live".to_vec(),
        new: Some(second),
        old: None,
    }];
    let err = transaction(&cfg, &git, &create_live, None, "conflict live").unwrap_err();
    assert!(
        matches!(err, RefError::Moved | RefError::Cli(_)),
        "expected failure on true D/F conflict, got {err:?}"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "true D/F conflict must fall back to git update-ref; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.refs.get(b"refs/heads/live/child".as_slice()),
        Some(&first)
    );
    assert!(!state.refs.contains_key(b"refs/heads/live".as_slice()));
}
