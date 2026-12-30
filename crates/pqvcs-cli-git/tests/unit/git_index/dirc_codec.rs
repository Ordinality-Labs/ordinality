//! Roundtrip, spawn-regression, and fallback tests for the in-process DIRC
//! v2/v3 index codec.

use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::Path;

use pqvcs_kernel::git::ObjectFormat;
#[cfg(unix)]
use pqvcs_kernel::git::{git_index_checksum, GitObjectType};

#[cfg(unix)]
use super::{
    capture_staged_with, empty_tree, init_scratch, isolate, logging_git, CaptureOutcome, Command,
    Git, GitId, FAST,
};
use super::{
    find_git, git_ok, head_id, head_tree, output_text, reset_with, run_git, snapshot_index,
    test_config, write_tree, GitConfig, ResetOutcome, ResetPlan, ResetTarget, Scratch,
};
#[cfg(unix)]
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::index::dirc;
#[cfg(unix)]
use pqvcs_cli_git::git::index::{
    capture_staged_once_in_session, reset_to_head_in_session, IndexSession,
};
#[cfg(unix)]
use pqvcs_cli_git::git::objects::{parse_tree, CatFile};

fn init_scratch_format(name: &str, format: ObjectFormat) -> Option<Scratch> {
    let scratch = Scratch::new(name);
    let format_arg = match format {
        ObjectFormat::Sha1 => "--object-format=sha1",
        ObjectFormat::Sha256 => "--object-format=sha256",
    };
    let init = run_git(
        &scratch,
        &["init", "--quiet", "--template=", format_arg, "-b", "main"],
    );
    if !init.status.success() {
        eprintln!("skipping Git-dependent {format:?} index test: {init:?}");
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    Some(scratch)
}

fn config_for_format(format: ObjectFormat) -> GitConfig {
    let mut cfg = test_config(false);
    cfg.object_format = format;
    cfg
}

fn commit_path_bytes(scratch: &Scratch, rel: &str, bytes: &[u8]) {
    let target = scratch.work.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&target, bytes).unwrap();
    git_ok(scratch, &["add", "--", rel]);
    git_ok(scratch, &["commit", "--quiet", "-m", rel]);
}

/// Strips any extensions (such as `TREE`) from a DIRC v2/v3 index buffer and
/// recomputes the trailing checksum so we can test pure hierarchical hashing.
fn strip_extensions(format: ObjectFormat, buf: &[u8]) -> Vec<u8> {
    let parsed = dirc::parse_dirc(format, buf).expect("valid DIRC v2/v3 index");
    let entries: Vec<dirc::DircEntry> = parsed
        .entries
        .iter()
        .map(|entry| dirc::DircEntry {
            stat: entry.stat,
            mode: entry.mode,
            oid: entry.oid.to_vec(),
            skip_worktree: false,
            path: entry.path.to_vec(),
        })
        .collect();
    dirc::serialize_dirc(format, &entries).expect("serialize stripped DIRC")
}

fn status_tracked(scratch: &Scratch) -> String {
    output_text(&git_ok(
        scratch,
        &["status", "--porcelain", "--untracked-files=no"],
    ))
}

fn verify_roundtrip_for_format(format: ObjectFormat, name: &str) {
    let Some(scratch) = init_scratch_format(name, format) else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    commit_path_bytes(&scratch, "root.txt", b"root content\n");
    commit_path_bytes(&scratch, "dir/sub/nested.txt", b"nested\n");
    commit_path_bytes(&scratch, "dir-dash/file.txt", b"dash ordering\n");
    commit_path_bytes(&scratch, "dir0/file.txt", b"digit ordering\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let exec_path = scratch.work.join("bin/run.sh");
        fs::create_dir_all(exec_path.parent().unwrap()).unwrap();
        fs::write(&exec_path, b"#!/bin/sh\necho ok\n").unwrap();
        let mut perms = fs::metadata(&exec_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&exec_path, perms).unwrap();
        symlink("root.txt", scratch.work.join("link.txt")).unwrap();
        git_ok(&scratch, &["add", "bin/run.sh", "link.txt"]);
        git_ok(&scratch, &["commit", "--quiet", "-m", "exec-and-symlink"]);
    }

    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    // 1. Compare in-process staged tree ID (with TREE extension and without)
    // against `git write-tree`.
    let raw_index = fs::read(scratch.git_dir().join("index")).unwrap();
    let parsed_with_ext = dirc::parse_dirc(format, &raw_index).expect("parse DIRC with ext");
    assert_eq!(
        dirc::compute_staged_tree(&parsed_with_ext),
        Some(first_tree.clone()),
        "in-process staged tree with TREE extension must match git write-tree ({format:?})"
    );

    let stripped = strip_extensions(format, &raw_index);
    let parsed_no_ext = dirc::parse_dirc(format, &stripped).expect("parse DIRC without ext");
    assert!(parsed_no_ext.tree_extension.is_none());
    assert_eq!(
        dirc::compute_staged_tree(&parsed_no_ext),
        Some(first_tree.clone()),
        "in-process hierarchical tree hash must match git write-tree ({format:?})"
    );
    assert_eq!(
        write_tree(&scratch),
        first_tree,
        "git write-tree sanity check ({format:?})"
    );

    // 2. Make a second commit modifying one file and adding another, rewind
    // the index to first_head, then compare in-process reset against Git.
    commit_path_bytes(&scratch, "root.txt", b"updated root\n");
    commit_path_bytes(&scratch, "added/new.txt", b"brand new\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let cfg = config_for_format(format);
    let outcome = reset_with(
        &git,
        &cfg,
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        Some(&second_tree),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    // Verify no stale TREE or REUC extensions were written by in-process reset
    // (must be checked before `git status` or `git write-tree` rewrites the index).
    let reset_bytes = fs::read(scratch.git_dir().join("index")).unwrap();
    let parsed_reset = dirc::parse_dirc(format, &reset_bytes).expect("parse reset index");
    assert!(
        parsed_reset.tree_extension.is_none(),
        "in-process reset must not emit stale TREE extension"
    );

    assert_eq!(
        status_tracked(&scratch),
        "",
        "git status must be clean after in-process reset ({format:?})"
    );
    assert_eq!(
        write_tree(&scratch),
        second_tree,
        "reset index tree must match target commit tree ({format:?})"
    );

    // Compare entry list (mode, oid, path) with a fresh `git read-tree --reset`.
    let in_process_ls = output_text(&git_ok(&scratch, &["ls-files", "--stage"]));
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second_head.bytes())],
    );
    let git_ls = output_text(&git_ok(&scratch, &["ls-files", "--stage"]));
    assert_eq!(
        in_process_ls, git_ls,
        "in-process reset entries must match git read-tree --reset ({format:?})"
    );
}

#[test]
fn dirc_roundtrip_matches_git_for_sha1_and_sha256() {
    verify_roundtrip_for_format(ObjectFormat::Sha1, "dirc-roundtrip-sha1");
    verify_roundtrip_for_format(ObjectFormat::Sha256, "dirc-roundtrip-sha256");
}

#[cfg(unix)]
#[test]
fn standard_save_capture_and_reset_spawn_no_write_tree_or_read_tree() {
    let Some(scratch) = init_scratch("dirc-no-spawns") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"v1\n");
    commit_path_bytes(&scratch, "sub/b.txt", b"unchanged\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    commit_path_bytes(&scratch, "a.txt", b"v2\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    // Put index at first_head (simulating HEAD moving to second_head during ord save)
    // with no .ord/git/last-index-state cache yet (initial save).
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    git_ok(&scratch, &["status", "--porcelain"]);

    let log = scratch.root.join("save-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let cfg = test_config(false);
    let mut session = IndexSession::new();
    let mut cat_file: Option<CatFile> = None;

    let captured = match capture_staged_once_in_session(
        &mut session,
        &git,
        Some(&first_tree),
        Some(&second_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(captured) => captured,
        other => panic!("expected clean capture, got {other:?}"),
    };
    assert_eq!(captured.staged, first_tree);

    let reset = reset_to_head_in_session(
        &mut session,
        &git,
        &cfg,
        &ResetTarget::Commit(second_head.clone()),
        &captured.snapshot,
        Some(&second_tree),
        &mut cat_file,
    )
    .unwrap();
    assert_eq!(reset, ResetOutcome::Updated);
    drop(cat_file);

    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !spawns.contains("write-tree"),
        "standard capture must not spawn git write-tree: {spawns}"
    );
    assert!(
        !spawns.contains("read-tree"),
        "standard reset must not spawn git read-tree: {spawns}"
    );
    assert!(
        !spawns.contains("update-index"),
        "standard reset must not spawn git update-index: {spawns}"
    );
    assert_eq!(status_tracked(&scratch), "");

    // Second save after `git status` touches nothing or refreshes stats:
    // still zero write-tree / read-tree / update-index spawns.
    commit_path_bytes(&scratch, "a.txt", b"v3\n");
    let third_head = head_id(&scratch);
    let third_tree = head_tree(&scratch);
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second_head.bytes())],
    );
    let _ = fs::remove_file(&log);

    let mut session2 = IndexSession::new();
    let mut cat_file2: Option<CatFile> = None;
    let captured2 = match capture_staged_once_in_session(
        &mut session2,
        &git,
        Some(&second_tree),
        Some(&third_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(captured) => captured,
        other => panic!("expected clean capture on second save, got {other:?}"),
    };
    let reset2 = reset_to_head_in_session(
        &mut session2,
        &git,
        &cfg,
        &ResetTarget::Commit(third_head),
        &captured2.snapshot,
        Some(&third_tree),
        &mut cat_file2,
    )
    .unwrap();
    assert_eq!(reset2, ResetOutcome::Updated);
    drop(cat_file2);

    let spawns2 = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !spawns2.contains("write-tree"),
        "subsequent capture must not spawn git write-tree: {spawns2}"
    );
    assert!(
        !spawns2.contains("read-tree"),
        "subsequent reset must not spawn git read-tree: {spawns2}"
    );
    assert!(
        !spawns2.contains("update-index"),
        "subsequent reset must not spawn git update-index: {spawns2}"
    );
    assert_eq!(status_tracked(&scratch), "");
}

#[cfg(unix)]
#[test]
fn reset_empty_target_runs_in_process_without_git_spawns() {
    let Some(scratch) = init_scratch("dirc-reset-empty") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"hello\n");

    let log = scratch.root.join("empty-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let empty_id = empty_tree(ObjectFormat::Sha1);
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Empty,
        &expected,
        ResetPlan::Fresh,
        Some(&empty_id),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "ResetTarget::Empty must spawn no git subprocesses: {spawns}"
    );
    assert_eq!(output_text(&git_ok(&scratch, &["ls-files"])), "");

    let index_bytes = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(index_bytes.len(), 32);
    assert_eq!(
        index_bytes.get(0..12),
        Some(b"DIRC\0\0\0\x02\0\0\0\0".as_slice())
    );
    assert_eq!(
        git_index_checksum(ObjectFormat::Sha1, index_bytes.get(0..12).unwrap()).as_slice(),
        index_bytes.get(12..32).unwrap()
    );
}

#[cfg(unix)]
fn assert_tree_hierarchy_readable(git: &Git, root: &GitId) -> usize {
    let mut reader = CatFile::start_without_replacements(git).unwrap();
    let mut stack = vec![root.clone()];
    let mut trees_read = 0usize;
    while let Some(tree_id) = stack.pop() {
        let (kind, body) = reader
            .read(&tree_id)
            .unwrap()
            .expect("staged tree object must be present in Git object store");
        assert_eq!(kind, GitObjectType::Tree);
        trees_read += 1;
        for entry in parse_tree(tree_id.format(), &body).unwrap() {
            if entry.mode == 0o040000 {
                stack.push(entry.id);
            }
        }
    }
    trees_read
}

#[cfg(unix)]
#[test]
fn rescue_falls_back_to_write_tree_so_staged_tree_exists_in_git_odb() {
    let Some(scratch) = init_scratch("dirc-rescue-odb") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"base\n");
    let base_commit = head_id(&scratch);
    let base_tree = head_tree(&scratch);

    // Stage root, nested, and submodule gitlink (0o160000) index edits without
    // committing or running git write-tree.
    fs::write(scratch.work.join("a.txt"), b"staged-only\n").unwrap();
    fs::create_dir_all(scratch.work.join("nested/sub")).unwrap();
    fs::write(scratch.work.join("nested/sub/b.txt"), b"nested-staged\n").unwrap();
    git_ok(&scratch, &["add", "a.txt", "nested/sub/b.txt"]);
    let cacheinfo = format!("160000,{},submod", hex::encode(base_commit.bytes()));
    git_ok(
        &scratch,
        &["update-index", "--add", "--cacheinfo", &cacheinfo],
    );

    let log = scratch.root.join("rescue-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let captured = match capture_staged_with(&git, Some(&base_tree), None, &FAST).unwrap() {
        CaptureOutcome::Rescue(captured) => captured,
        other => panic!("expected rescue, got {other:?}"),
    };
    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "DIRC v2/v3 rescue must write staged trees in process without spawning git: {spawns}"
    );
    let trees_read = assert_tree_hierarchy_readable(&git, &captured.staged);
    assert_eq!(
        trees_read, 3,
        "root, nested, and nested/sub must all be in ODB"
    );
    assert_eq!(
        captured.staged,
        write_tree(&scratch),
        "in-process staged tree OID must match git write-tree"
    );
}

#[cfg(unix)]
#[test]
fn rescue_empty_index_writes_empty_tree_in_process() {
    let Some(scratch) = init_scratch("dirc-rescue-empty") else {
        return;
    };
    commit_path_bytes(&scratch, "dir/a.txt", b"base\n");
    let base_tree = head_tree(&scratch);

    git_ok(&scratch, &["rm", "-r", "--quiet", "dir"]);

    let log = scratch.root.join("rescue-empty-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let captured = match capture_staged_with(&git, Some(&base_tree), None, &FAST).unwrap() {
        CaptureOutcome::Rescue(captured) => captured,
        other => panic!("expected rescue for emptied index, got {other:?}"),
    };
    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "empty-index rescue must write empty tree in process without spawning git: {spawns}"
    );
    assert_eq!(captured.staged, empty_tree(ObjectFormat::Sha1));
    assert_eq!(assert_tree_hierarchy_readable(&git, &captured.staged), 1);
}

#[cfg(unix)]
#[test]
fn rescue_linked_worktree_writes_trees_to_common_objects_in_process() {
    let Some(scratch) = init_scratch("dirc-rescue-worktree") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"base\n");
    let base_tree = head_tree(&scratch);

    let linked_work = scratch.root.join("linked-wt");
    git_ok(
        &scratch,
        &[
            "worktree",
            "add",
            "--quiet",
            "-b",
            "wt-branch",
            linked_work.to_str().unwrap(),
        ],
    );
    fs::create_dir_all(linked_work.join("wt/sub")).unwrap();
    fs::write(linked_work.join("wt/sub/file.txt"), b"worktree-staged\n").unwrap();
    let mut add = Command::new("git");
    add.current_dir(&linked_work)
        .args(["add", "wt/sub/file.txt"]);
    isolate(&mut add, &scratch);
    let add_out = add.output().unwrap();
    assert!(add_out.status.success(), "{add_out:?}");

    let log = scratch.root.join("rescue-wt-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let git = Git::find(&linked_work).expect("linked worktree git");
    assert_ne!(
        git.git_dir(),
        git.common_dir(),
        "linked worktree must have distinct git_dir and common_dir"
    );
    let _ = fs::remove_file(&log);

    let captured = match capture_staged_with(&git, Some(&base_tree), None, &FAST).unwrap() {
        CaptureOutcome::Rescue(captured) => captured,
        other => panic!("expected rescue in linked worktree, got {other:?}"),
    };
    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "linked worktree rescue must write staged trees in process without spawning git: {spawns}"
    );
    assert_eq!(assert_tree_hierarchy_readable(&git, &captured.staged), 3);

    let hex_id = hex::encode(captured.staged.bytes());
    let loose_path = git
        .common_dir()
        .join("objects")
        .join(&hex_id[..2])
        .join(&hex_id[2..]);
    assert!(
        loose_path.exists(),
        "staged root tree must be written under common_dir/objects: {}",
        loose_path.display()
    );
}

#[cfg(unix)]
#[test]
fn rescue_sha256_writes_staged_trees_in_process() {
    let Some(scratch) = init_scratch_format("dirc-rescue-sha256", ObjectFormat::Sha256) else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"base\n");
    let base_tree = head_tree(&scratch);

    fs::create_dir_all(scratch.work.join("deep/dir")).unwrap();
    fs::write(scratch.work.join("deep/dir/c.txt"), b"sha256-staged\n").unwrap();
    git_ok(&scratch, &["add", "deep/dir/c.txt"]);

    let log = scratch.root.join("rescue-sha256-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let captured = match capture_staged_with(&git, Some(&base_tree), None, &FAST).unwrap() {
        CaptureOutcome::Rescue(captured) => captured,
        other => panic!("expected rescue in sha256 repo, got {other:?}"),
    };
    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "SHA-256 rescue must write staged trees in process without spawning git: {spawns}"
    );
    assert_eq!(captured.staged.format(), ObjectFormat::Sha256);
    assert_eq!(assert_tree_hierarchy_readable(&git, &captured.staged), 3);
    assert_eq!(captured.staged, write_tree(&scratch));
}

#[cfg(unix)]
#[test]
fn non_standard_indexes_and_replacement_refs_fall_back_to_git() {
    let Some(scratch) = init_scratch("dirc-fallbacks") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"one\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);
    commit_path_bytes(&scratch, "a.txt", b"two\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    let log = scratch.root.join("fallback-all.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // 1. DIRC v4 runs in process without spawning git write-tree or read-tree
    // and preserves index version 4 on rewrite.
    git_ok(&scratch, &["update-index", "--index-version", "4"]);
    let _ = fs::remove_file(&log);
    let cap_v4 = capture_staged_with(&git, Some(&second_tree), None, &FAST).unwrap();
    assert!(matches!(cap_v4, CaptureOutcome::Clean(_)));
    let v4_cap_spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !v4_cap_spawns.contains("write-tree"),
        "DIRC v4 capture must run in process without git write-tree: {v4_cap_spawns}"
    );

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    let v4_reset_spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !v4_reset_spawns.contains("read-tree") && !v4_reset_spawns.contains("update-index"),
        "DIRC v4 reset must run in process without git read-tree/update-index: {v4_reset_spawns}"
    );
    let rewritten_v4 = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(
        &rewritten_v4[4..8],
        &4u32.to_be_bytes(),
        "in-process reset must preserve DIRC v4 header version"
    );

    // Reset back to DIRC v2 for subsequent cases.
    git_ok(&scratch, &["update-index", "--index-version", "2"]);

    // 2. Split-index ("link") falls back to git write-tree and git read-tree --reset.
    git_ok(&scratch, &["update-index", "--split-index"]);
    let _ = fs::remove_file(&log);
    let cap_split = capture_staged_with(&git, Some(&second_tree), None, &FAST).unwrap();
    assert!(matches!(cap_split, CaptureOutcome::Clean(_)));
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
    git_ok(&scratch, &["update-index", "--no-split-index"]);

    // 3. Intent-to-add (`git add -N`) falls back to git write-tree and read-tree.
    fs::write(scratch.work.join("ita.txt"), b"intent\n").unwrap();
    git_ok(&scratch, &["add", "-N", "ita.txt"]);
    let _ = fs::remove_file(&log);
    let cap_ita = capture_staged_with(&git, Some(&second_tree), None, &FAST).unwrap();
    assert!(matches!(cap_ita, CaptureOutcome::Clean(_)));
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
    let _ = fs::remove_file(scratch.work.join("ita.txt"));

    // 4. Replacement refs fall back to git read-tree --reset.
    git_ok(
        &scratch,
        &[
            "replace",
            &hex::encode(second_head.bytes()),
            &hex::encode(first_head.bytes()),
        ],
    );
    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
    // Because `second_head` was replaced by `first_head`, `read-tree` installed `first_tree`.
    assert_eq!(write_tree(&scratch), first_tree);
    let replace_dir = scratch.git_dir().join("refs").join("replace");
    let _ = fs::remove_dir_all(Path::new(&replace_dir));

    // 5. Non-zero merge stage entries fall back to git write-tree and read-tree.
    let blob_id = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a.txt"]));
    let stage_info = format!("100644 {blob_id} 2\ta.txt\n");
    let mut update = Command::new("git");
    update
        .current_dir(&scratch.work)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    isolate(&mut update, &scratch);
    let mut child = update.spawn().unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stage_info.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");

    let _ = fs::remove_file(&log);
    let cap_stage = capture_staged_with(&git, Some(&second_tree), None, &FAST);
    assert!(
        cap_stage.is_err(),
        "unmerged stage-2 index must fail via git write-tree fallback: {cap_stage:?}"
    );
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
}
