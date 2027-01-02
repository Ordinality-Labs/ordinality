#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{commit_file, git_ok, init_scratch, logging_git_wrapper, output_text, test_config};
use pqvcs_cli_git::bridge_context::BridgeContext;
use pqvcs_cli_git::git::binary::test_support::{real_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::Git;
use pqvcs_cli_git::git::colocate;
use pqvcs_cli_git::git::config::{self, RefStorage};
use pqvcs_cli_git::git::import::import;
use pqvcs_cli_git::git::refs::barriers::file_sync_log;
use pqvcs_cli_git::git::refs::{read_state, transaction, HeadUpdate, RefError, RefUpdate};
use pqvcs_cli_git::git::sync::{try_stage_save_export, StagedSaveExportOutcome};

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
fn packed_ref_deletion_applies_in_process_without_spawning_git() {
    let scratch = init_scratch("files-txn-packed-del-in-process");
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
        logged.trim().is_empty(),
        "deleting a packed ref must apply in process without spawning git; got:\n{logged}"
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

fn spawn_pack_refs_loop(
    work_dir: std::path::PathBuf,
) -> (Arc<AtomicBool>, Arc<Barrier>, thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(2));
    let (stop_bg, barrier_bg) = (Arc::clone(&stop), Arc::clone(&barrier));
    let handle = thread::spawn(move || {
        barrier_bg.wait();
        while !stop_bg.load(Ordering::Relaxed) {
            let _ = real_git(&work_dir, &["pack-refs", "--all"]);
        }
    });
    (stop, barrier, handle)
}

#[test]
fn concurrent_pack_refs_never_resurrects_deleted_branches() {
    let scratch = init_scratch("files-txn-race-pack-delete");
    let head_id = commit_file(&scratch, "a.txt", "first");
    let head_hex = hex::encode(head_id.bytes());
    let branch_count = 24usize;
    for i in 0..branch_count {
        git_ok(&scratch, &["branch", &format!("del-{i:02}"), &head_hex]);
    }

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let (stop, barrier, packer) = spawn_pack_refs_loop(scratch.work.clone());

    barrier.wait();
    for i in 0..branch_count {
        let delete = [RefUpdate {
            name: format!("refs/heads/del-{i:02}").into_bytes(),
            new: None,
            old: Some(head_id.clone()),
        }];
        transaction(&cfg, &git, &delete, None, "race delete").unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    packer.join().unwrap();

    // Final pack-refs must not resurrect any deleted branch.
    git_ok(&scratch, &["pack-refs", "--all"]);
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.refs.get(b"refs/heads/main".as_slice()),
        Some(&head_id)
    );
    for i in 0..branch_count {
        let name = format!("refs/heads/del-{i:02}");
        assert!(
            !state.refs.contains_key(name.as_bytes()),
            "deleted branch {name} was resurrected after concurrent git pack-refs"
        );
    }
    let heads = output_text(&git_ok(&scratch, &["show-ref", "--heads"]));
    assert_eq!(heads, format!("{head_hex} refs/heads/main"));
    assert!(!git.common_dir().join("packed-refs.lock").exists());
}

#[test]
fn concurrent_pack_refs_preserves_cas_updates_and_creations() {
    let scratch = init_scratch("files-txn-race-pack-cas");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let first_hex = hex::encode(first.bytes());
    let branch_count = 16usize;
    for i in 0..branch_count {
        git_ok(&scratch, &["branch", &format!("cas-{i:02}"), &first_hex]);
    }

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let (stop, barrier, packer) = spawn_pack_refs_loop(scratch.work.clone());

    barrier.wait();
    for i in 0..branch_count {
        let existing = format!("refs/heads/cas-{i:02}").into_bytes();
        let bad_create = [RefUpdate {
            name: existing.clone(),
            new: Some(second.clone()),
            old: None,
        }];
        assert!(matches!(
            transaction(&cfg, &git, &bad_create, None, "bad create"),
            Err(RefError::Moved)
        ));

        let bad_cas = [RefUpdate {
            name: existing.clone(),
            new: Some(second.clone()),
            old: Some(second.clone()),
        }];
        assert!(matches!(
            transaction(&cfg, &git, &bad_cas, None, "bad cas"),
            Err(RefError::Moved)
        ));

        let good_cas = [RefUpdate {
            name: existing,
            new: Some(second.clone()),
            old: Some(first.clone()),
        }];
        transaction(&cfg, &git, &good_cas, None, "good cas").unwrap();

        let create_new = [RefUpdate {
            name: format!("refs/heads/new-{i:02}").into_bytes(),
            new: Some(second.clone()),
            old: None,
        }];
        transaction(&cfg, &git, &create_new, None, "create new").unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    packer.join().unwrap();

    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    for i in 0..branch_count {
        assert_eq!(
            state.refs.get(format!("refs/heads/cas-{i:02}").as_bytes()),
            Some(&second)
        );
        assert_eq!(
            state.refs.get(format!("refs/heads/new-{i:02}").as_bytes()),
            Some(&second)
        );
    }
    assert!(!git.common_dir().join("packed-refs.lock").exists());
}

#[test]
fn staged_save_export_deletion_under_concurrent_pack_refs_records_accurate_sync_state() {
    let mut f = fixture();
    let root = f.repo.root().to_path_buf();
    init(&mut f);
    assert!(real_git(&root, &["init", "-q", "-b", "main"])
        .status
        .success());
    colocate::colocate(&f.repo).unwrap();
    fs::write(root.join("a.txt"), b"hello\n").unwrap();
    assert!(real_git(&root, &["add", "a.txt"]).status.success());
    let commit = [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=t@e",
        "commit",
        "-q",
        "-m",
        "init",
    ];
    assert!(real_git(&root, &commit).status.success());
    let branch_count = 6usize;
    for i in 0..branch_count {
        let name = format!("drop-{i:02}");
        assert!(real_git(&root, &["branch", &name, "HEAD"]).status.success());
    }

    import(&f.repo, &mut f.idx, &f.device).unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &f.repo).unwrap();
    let wc_state = WcState::load(&f.repo).unwrap();
    let (stop, barrier, packer) = spawn_pack_refs_loop(root);

    barrier.wait();
    let mut view: View =
        View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    for i in 0..branch_count {
        let bm_name = format!("drop-{i:02}");
        let next_branches: Vec<_> = view
            .branches()
            .iter()
            .filter(|(name, _)| name.as_slice() != bm_name.as_bytes())
            .cloned()
            .collect();
        view = View::new(view.working_copy, next_branches).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::BRANCH,
            &view,
            &[],
            None,
        )
        .unwrap();
        let batch = f.repo.store().batch();
        let mut bridge = BridgeContext::default();
        let outcome = try_stage_save_export(
            &f.repo,
            &f.idx,
            &f.device,
            &batch,
            &view,
            &wc_state,
            &mut bridge,
        )
        .unwrap();
        let StagedSaveExportOutcome::Staged(mut staged) = outcome else {
            panic!("expected staged export for {bm_name}, got {outcome:?}");
        };
        staged.flush_with_batch(&f.repo, batch).unwrap();
        staged
            .finish(&f.repo, &mut f.idx, &f.device, &mut bridge)
            .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    packer.join().unwrap();

    let sync_id = f.idx.git_syncs().last().unwrap();
    let sync = GitSyncRecord::decode(&f.repo.store().get(sync_id).unwrap()).unwrap();
    let actual = read_state(git.git_dir(), &cfg, &git).unwrap();
    let sync_refs: std::collections::BTreeMap<Vec<u8>, _> = sync.refs().iter().cloned().collect();
    assert_eq!(sync_refs, actual.refs);
    for i in 0..branch_count {
        let ref_name = format!("refs/heads/drop-{i:02}");
        assert!(!actual.refs.contains_key(ref_name.as_bytes()));
        assert!(!sync_refs.contains_key(ref_name.as_bytes()));
    }
}
