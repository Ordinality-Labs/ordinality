//! CLI integration tests for `ord restore` (Requirements 11.5, 11.6).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::{object::Blob, record::op_type};
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::{Hist, Item};
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok, read_work as read,
    set_case_insensitive, stdout, write_work as write, OrdHarness,
};

fn save(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn saved_revisions(ord: &OrdHarness) -> Vec<(ObjectId, Change)> {
    inspect(ord, |repo, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::SAVE)
            .map(|op| {
                let id = op.created[0].clone();
                let change: Change = get(repo, &id);
                (id, change)
            })
            .collect()
    })
}

fn root_target(repo: &Repo, tree_id: &ObjectId, name: &[u8]) -> Option<ObjectId> {
    let tree: Tree = get(repo, tree_id);
    tree.entries()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.target.clone())
}

fn object_path(ord: &OrdHarness, id: &ObjectId) -> std::path::PathBuf {
    let hex = hex::encode(id.digest());
    let (shard, rest) = hex.split_at(2);
    ord.work()
        .join(".ord")
        .join("objects")
        .join(id.alg().name())
        .join(shard)
        .join(rest)
}

fn last_restore(ord: &OrdHarness) -> IndexedOp {
    inspect(ord, |_, idx| {
        idx.ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::RESTORE)
            .unwrap()
            .clone()
    })
}

fn two_save_history(ord: &OrdHarness) -> Vec<(ObjectId, Change)> {
    init_repo(ord);
    write(ord, "a", b"one");
    write(ord, "b", b"one");
    save(ord, "one");
    write(ord, "a", b"two");
    write(ord, "b", b"two");
    save(ord, "two");
    saved_revisions(ord)
}

#[test]
fn restore_defaults_to_parent_restores_everything_and_records_one_revision() {
    let ord = OrdHarness::shared("restore-default-all");
    two_save_history(&ord);
    write(&ord, "a", b"bad");
    write(&ord, "extra", b"extra");
    fs::remove_file(ord.work().join("b")).unwrap();

    let target_tree = saved_revisions(&ord)[1].1.tree.clone();
    let before = inspect(&ord, |_, idx| idx.ops().len());
    let out = ok(ord.run_in_process(["restore"]));
    assert_eq!(stdout(&out), "restored all paths\n");
    assert_eq!(read(&ord, "a"), b"two");
    assert_eq!(read(&ord, "b"), b"two");
    assert!(!ord.work().join("extra").exists());
    assert!(!ord.work().join(".ord/checkout-pending").exists());

    let op = last_restore(&ord);
    assert_eq!(op.created.len(), 1);
    assert_eq!(
        inspect(&ord, |_, idx| idx.ops().len()),
        before.checked_add(2).unwrap()
    );
    inspect(&ord, |repo, _| {
        let input_view: View = get(repo, op.input_view.as_ref().unwrap());
        let input_change: Change = get(repo, &input_view.working_copy);
        let restored: Change = get(repo, &op.created[0]);
        assert_eq!(restored.id, input_change.id);
        assert_eq!(restored.parents, input_change.parents);
        assert_eq!(
            restored.predecessors,
            std::slice::from_ref(&input_view.working_copy)
        );
        assert_eq!(restored.tree, target_tree);
    });
}

#[test]
fn restore_named_path_leaves_other_paths_alone() {
    let ord = OrdHarness::shared("restore-one-path");
    two_save_history(&ord);
    write(&ord, "a", b"bad a");
    write(&ord, "b", b"bad b");
    let out = ok(ord.run_in_process(["restore", "a"]));
    assert_eq!(stdout(&out), "restored a\n");
    assert_eq!(read(&ord, "a"), b"two");
    assert_eq!(read(&ord, "b"), b"bad b");
}

#[test]
fn restore_directory_from_a_change_prefix_replaces_that_subtree() {
    let ord = OrdHarness::shared("restore-directory-change");
    init_repo(&ord);
    write(&ord, "dir/a", b"one");
    write(&ord, "dir/sub/b", b"one");
    write(&ord, "other", b"one");
    save(&ord, "one");
    let first = saved_revisions(&ord)[0].clone();
    write(&ord, "dir/a", b"two");
    write(&ord, "dir/new", b"new");
    write(&ord, "other", b"two");
    save(&ord, "two");

    let prefix: String = first.1.id.render().chars().take(8).collect();
    ok(ord.run_in_process(["restore", "--from", &prefix, "dir"]));
    assert_eq!(read(&ord, "dir/a"), b"one");
    assert_eq!(read(&ord, "dir/sub/b"), b"one");
    assert!(!ord.work().join("dir/new").exists());
    assert_eq!(read(&ord, "other"), b"two");
}

#[test]
fn restore_accepts_at_minus_main_and_revision_digest_prefixes() {
    let ord = OrdHarness::shared("restore-revision-syntax");
    let saved = two_save_history(&ord);
    for expr in ["@-", "main"] {
        ok(ord.run_in_process(["restore", "--from", expr, "a"]));
        assert_eq!(read(&ord, "a"), b"two");
    }

    let hex = hex::encode(saved[0].0.digest());
    for expr in [hex[..8].to_owned(), format!("sha384:{}", &hex[..8])] {
        ok(ord.run_in_process(["restore", "--from", &expr, "a"]));
        assert_eq!(read(&ord, "a"), b"one");
        ok(ord.run_in_process(["restore", "--from", "main", "a"]));
        assert_eq!(read(&ord, "a"), b"two");
    }
}

#[test]
fn restore_output_escapes_printed_path_names() {
    let ord = OrdHarness::shared("restore-escaped-path");
    init_repo(&ord);
    write(&ord, "caf\u{e9}.txt", b"one");
    save(&ord, "one");
    let out = ok(ord.run_in_process(["restore", "caf\u{e9}.txt"]));
    assert_eq!(stdout(&out), "restored caf\u{e9}.txt\n");

    let bidi_missing = ord.run_in_process(["restore", "spoof\u{202e}txt"]);
    assert_eq!(bidi_missing.status.code(), Some(1));
    let bidi_stderr = String::from_utf8_lossy(&bidi_missing.stderr);
    assert!(
        bidi_stderr.contains("path not found: spoof\\xe2\\x80\\xaetxt"),
        "stderr: {bidi_stderr}"
    );

    let missing = ord.run_in_process(["restore", "line\nfeed"]);
    assert_eq!(missing.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "stderr: {stderr}");
    assert_eq!(lines[0], "ord: path not found: line\\x0afeed");
    assert!(lines[1].starts_with("hint: "), "stderr: {stderr}");
}

#[test]
fn restore_path_is_relative_to_the_command_directory() {
    let ord = OrdHarness::shared("restore-relative-subdir");
    init_repo(&ord);
    write(&ord, "dir/a", b"one");
    save(&ord, "one");
    write(&ord, "dir/a", b"bad");
    let cwd = ord.work().join("dir");
    ok(ord.run_in_process_in(&cwd, ["restore", "a"]));
    assert_eq!(read(&ord, "dir/a"), b"one");
}

#[test]
fn restore_unknown_from_revision_is_refused_without_recording_or_checking_out() {
    let ord = OrdHarness::shared("restore-unknown-from");
    two_save_history(&ord);
    let before = inspect(&ord, |_, idx| idx.ops().len());

    let out = ord.run_in_process(["restore", "--from", "deadbeef0000", "a"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("deadbeef0000"), "stderr: {stderr}");
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), before);
    assert_eq!(read(&ord, "a"), b"two");
}

#[test]
fn a_restore_checkout_failure_after_recording_reports_the_operation() {
    let ord = OrdHarness::shared("restore-recorded-then-failed");
    let saved = two_save_history(&ord);
    let missing = inspect(&ord, |repo, _| {
        root_target(repo, &saved[0].1.tree, b"a").unwrap()
    });
    fs::remove_file(object_path(&ord, &missing)).unwrap();
    let from = hex::encode(saved[0].0.digest());
    let from = &from[..12];

    let out = ord.run_in_process(["restore", "--from", from, "a"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("recorded operation sha384:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("run 'ord undo' to take it back"),
        "stderr: {stderr}"
    );
    inspect(&ord, |_, idx| {
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::RESTORE);
    });
}

#[test]
fn restore_case_ambiguity_is_refused_without_recording() {
    let ord = OrdHarness::shared("restore-case-ambiguity");
    init_repo(&ord);
    set_case_insensitive(&ord, true);
    {
        let mut hist = Hist::open_ord(&ord);
        let view = hist.view();
        let from_tree = hist.get::<Change>(&view.working_copy).tree;
        hist.snapshot(&[
            (b"Notes.txt".to_vec(), Item::File(b"upper".to_vec())),
            (b"notes.txt".to_vec(), Item::File(b"lower".to_vec())),
        ]);
        hist.save(b"case spellings");
        let target_tree = hist.get::<Change>(&hist.view().working_copy).tree;
        let repo = hist.repo.as_ref().unwrap();
        let idx = hist.idx.as_mut().unwrap();
        checkout::begin(repo, &from_tree, &target_tree).unwrap();
        let report = checkout::checkout(repo, idx, &hist.device, &from_tree, &target_tree).unwrap();
        assert_eq!(report.unmaterialized, vec![b"notes.txt".to_vec()]);
        hist.close();
    }
    let before = inspect(&ord, |_, idx| idx.ops().len());

    let out = ord.run_in_process(["restore", "NOTES.txt"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pass the exact spelling"),
        "stderr: {stderr}"
    );
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), before);
    assert_eq!(read(&ord, "Notes.txt"), b"upper");
    inspect(&ord, |repo, idx| {
        let view: View = get(repo, idx.current_view().unwrap());
        let wc: Change = get(repo, &view.working_copy);
        let upper_id = root_target(repo, &wc.tree, b"Notes.txt").expect("Notes.txt in tree");
        let lower_id = root_target(repo, &wc.tree, b"notes.txt").expect("notes.txt in tree");
        assert_eq!(get::<Blob>(repo, &upper_id).content, b"upper");
        assert_eq!(get::<Blob>(repo, &lower_id).content, b"lower");
    });
}

/// On an NTFS-like volume (case-insensitive, normalization-sensitive), a
/// targeted restore of `caf\u{e9}.txt` leaves an ignored `cafe\u{301}.txt`
/// beside it alone: the disk keeps the two spellings apart.
#[test]
fn restore_keeps_an_ignored_normalization_equivalent_sibling() {
    let ord = OrdHarness::shared("restore-nfd-sibling");
    init_repo(&ord);
    let (nfc, nfd) = ("caf\u{e9}.txt", "cafe\u{301}.txt");
    write(&ord, ".gitignore", format!("{nfd}\n").as_bytes());
    write(&ord, nfc, b"saved");
    save(&ord, "initial");
    write(&ord, nfd, b"ignored");
    if fs::read_dir(ord.work()).unwrap().count() < 4 || read(&ord, nfc) != b"saved" {
        // This disk folds the two spellings into one name.
        return;
    }
    write(&ord, nfc, b"edited");
    set_case_insensitive(&ord, true);
    let config = fs::read_to_string(ord.work().join(".ord/config")).unwrap();
    assert!(config.contains("normalization = none"), "{config}");

    let out = ok(ord.run_in_process(["restore", nfc]));

    assert_eq!(stdout(&out), "restored caf\u{e9}.txt\n");
    assert_eq!(read(&ord, nfc), b"saved");
    assert_eq!(read(&ord, nfd), b"ignored");
}

#[test]
fn restore_case_alias_follows_repo_case_sensitivity() {
    let ord = OrdHarness::shared("restore-case-alias");
    init_repo(&ord);
    write(&ord, "Notes.txt", b"original");
    write(&ord, "Dir/Item.txt", b"dir-original");
    save(&ord, "initial");

    write(&ord, "Notes.txt", b"edited");
    write(&ord, "Dir/Item.txt", b"dir-edited");

    set_case_insensitive(&ord, false);
    let restore_count_before = inspect(&ord, |_, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::RESTORE)
            .count()
    });
    let out = ord.run_in_process(["restore", "notes.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: notes.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(
        inspect(&ord, |_, idx| {
            idx.ops()
                .iter()
                .filter(|op| op.op_type == op_type::RESTORE)
                .count()
        }),
        restore_count_before
    );
    assert_eq!(read(&ord, "Notes.txt"), b"edited");

    set_case_insensitive(&ord, true);
    let out = ok(ord.run_in_process(["restore", "notes.txt"]));
    assert_eq!(stdout(&out), "restored Notes.txt\n");
    assert_eq!(read(&ord, "Notes.txt"), b"original");

    fs::remove_file(ord.work().join("Notes.txt")).unwrap();
    let out = ok(ord.run_in_process(["restore", "notes.txt"]));
    assert_eq!(stdout(&out), "restored Notes.txt\n");
    assert_eq!(read(&ord, "Notes.txt"), b"original");

    let out = ok(ord.run_in_process(["restore", "dir"]));
    assert_eq!(stdout(&out), "restored Dir\n");
    assert_eq!(read(&ord, "Dir/Item.txt"), b"dir-original");
}

#[cfg(windows)]
#[test]
fn restore_case_alias_works_on_ntfs_by_default() {
    let ord = OrdHarness::shared("restore-ntfs-case-alias");
    init_repo(&ord);
    write(&ord, "Notes.txt", b"saved");
    save(&ord, "initial");

    write(&ord, "Notes.txt", b"dirty");
    let out = ok(ord.run_in_process(["restore", "notes.txt"]));
    assert_eq!(stdout(&out), "restored Notes.txt\n");
    assert_eq!(read(&ord, "Notes.txt"), b"saved");
}

#[test]
fn restore_resolves_non_main_branches_and_ancestor_offsets() {
    let ord = OrdHarness::shared("restore-non-main-branch");
    init_repo(&ord);
    write(&ord, "a", b"v1");
    save(&ord, "v1");
    write(&ord, "a", b"v2");
    save(&ord, "v2");
    write(&ord, "a", b"v3");
    save(&ord, "v3");
    let saved = saved_revisions(&ord);

    // Record a view with non-main branches (including hyphenated and parked names).
    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
        let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let current_view: View = get(&repo, idx.current_view().unwrap());
        let mut branches = current_view.branches().to_vec();
        branches.push((b"topic".to_vec(), saved[2].0.clone()));
        branches.push((b"fix-auth".to_vec(), saved[1].0.clone()));
        branches.push((b"parked:HEAD:1".to_vec(), saved[0].0.clone()));
        let next_view = View::new(current_view.working_copy.clone(), branches).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::SNAPSHOT,
            &next_view,
            std::slice::from_ref(&current_view.working_copy),
            None,
        )
        .unwrap();
    }

    write(&ord, "a", b"dirty");
    ok(ord.run_in_process(["restore", "--from", "topic~2", "a"]));
    assert_eq!(read(&ord, "a"), b"v1");

    ok(ord.run_in_process(["restore", "--from", "fix-auth", "a"]));
    assert_eq!(read(&ord, "a"), b"v2");

    ok(ord.run_in_process(["restore", "--from", "parked:HEAD:1", "a"]));
    assert_eq!(read(&ord, "a"), b"v1");

    ok(ord.run_in_process(["restore", "--from", "topic", "a"]));
    assert_eq!(read(&ord, "a"), b"v3");
}

#[test]
fn restore_missing_path_fails_without_recording_and_preserves_undo_target() {
    let ord = OrdHarness::shared("restore-missing-preserves-undo");
    two_save_history(&ord);
    write(&ord, "a", b"edited");
    ok(ord.run_in_process(["restore", "a"]));
    assert_eq!(read(&ord, "a"), b"two");

    let undo_before = inspect(&ord, |_, idx| idx.undo_target().map(|op| op.position));
    let ops_before = inspect(&ord, |_, idx| idx.ops().len());

    let out = ord.run_in_process(["restore", "does-not-exist.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: does-not-exist.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_before);
    assert_eq!(
        inspect(&ord, |_, idx| idx.undo_target().map(|op| op.position)),
        undo_before
    );

    // `ord undo` still undoes the real `restore a` rather than a no-op restore.
    ok(ord.run_in_process(["undo"]));
    assert_eq!(read(&ord, "a"), b"edited");
}

#[test]
fn restore_missing_path_fails_on_case_insensitive_repo_without_recording() {
    let ord = OrdHarness::shared("restore-missing-case-insensitive");
    two_save_history(&ord);
    set_case_insensitive(&ord, true);
    let ops_before = inspect(&ord, |_, idx| idx.ops().len());

    let out = ord.run_in_process(["restore", "missing.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: missing.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_before);
}

#[test]
fn restore_multi_path_with_missing_is_atomic() {
    let ord = OrdHarness::shared("restore-multi-path-missing");
    two_save_history(&ord);
    write(&ord, "a", b"dirty");
    let restore_count_before = inspect(&ord, |_, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::RESTORE)
            .count()
    });

    let out = ord.run_in_process(["restore", "a", "missing.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: missing.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(read(&ord, "a"), b"dirty");
    assert_eq!(
        inspect(&ord, |_, idx| {
            idx.ops()
                .iter()
                .filter(|op| op.op_type == op_type::RESTORE)
                .count()
        }),
        restore_count_before
    );
}

#[test]
fn restore_dot_restores_all_paths() {
    let ord = OrdHarness::shared("restore-dot");
    two_save_history(&ord);
    write(&ord, "a", b"dirty");
    let out = ok(ord.run_in_process(["restore", "."]));
    assert_eq!(stdout(&out), "restored .\n");
    assert_eq!(read(&ord, "a"), b"two");
}

fn collect_dir_bytes(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_dir_bytes(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct StoreSnapshot {
    oplog: Vec<u8>,
    wc_state: Option<Vec<u8>>,
    objects: std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
}

fn store_snapshot(ord: &OrdHarness) -> StoreSnapshot {
    let ord_dir = ord.work().join(".ord");
    let oplog = fs::read(ord_dir.join("oplog")).unwrap();
    let wc_state = fs::read(ord_dir.join("wc-state")).ok();
    let mut objects = std::collections::BTreeMap::new();
    let objects_dir = ord_dir.join("objects");
    collect_dir_bytes(&objects_dir, &objects_dir, &mut objects);
    StoreSnapshot {
        oplog,
        wc_state,
        objects,
    }
}

#[test]
fn restore_dry_run_previews_changes_without_mutation() {
    let ord = OrdHarness::shared("restore-dry-run");
    two_save_history(&ord);
    // Unsaved edits: modify `a`, add `extra.txt`, delete `b`.
    write(&ord, "a", b"dirty\n");
    write(&ord, "extra.txt", b"untracked-edit\n");
    fs::remove_file(ord.work().join("b")).unwrap();

    let state_before = store_snapshot(&ord);

    for flag in ["--dry-run", "-n"] {
        let dry = ok(ord.run_in_process(["restore", flag]));
        let out = stdout(&dry);
        assert!(out.contains("would restore all paths from @-\n"), "{out}");
        assert!(out.contains("revert a\n"), "{out}");
        assert!(out.contains("restore b\n"), "{out}");
        assert!(out.contains("remove extra.txt\n"), "{out}");
        assert!(
            out.contains("3 paths to change: 1 revert, 1 remove, 1 restore\n"),
            "{out}"
        );
        assert_eq!(store_snapshot(&ord), state_before);
        assert_eq!(read(&ord, "a"), b"dirty\n");
        assert!(ord.work().join("extra.txt").exists());
        assert!(!ord.work().join("b").exists());
    }

    // Explicit path preview only shows that path.
    let single = ok(ord.run_in_process(["restore", "--dry-run", "a"]));
    let out = stdout(&single);
    assert!(out.contains("would restore 1 path from @-\n"), "{out}");
    assert!(out.contains("revert a\n"), "{out}");
    assert!(!out.contains("extra.txt"), "{out}");
    assert_eq!(store_snapshot(&ord), state_before);
}

#[test]
fn restore_from_working_copy_fails_early_without_mutating_oplog() {
    let ord = OrdHarness::shared("restore-from-working-copy");
    two_save_history(&ord);
    write(&ord, "a", b"dirty");

    let wc_prefix: String = inspect(&ord, |repo, idx| {
        let view: View = get(repo, idx.current_view().unwrap());
        let wc: Change = get(repo, &view.working_copy);
        wc.id.render().chars().take(8).collect()
    });
    let ops_before = inspect(&ord, |_, idx| idx.ops().len());
    let state_before = store_snapshot(&ord);

    for args in [
        vec!["restore", "--from", "@"],
        vec!["restore", "--from", "@", "a"],
        vec!["restore", "--from", &wc_prefix, "a"],
        vec!["restore", "--dry-run", "--from", "@"],
        vec!["restore", "--dry-run", "--from", "@", "a"],
    ] {
        let out = ord.run_in_process(&args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--from @-"),
            "expected @- hint for ord {args:?}, got: {stderr}"
        );
        assert_eq!(
            inspect(&ord, |_, idx| idx.ops().len()),
            ops_before,
            "oplog mutated for ord {args:?}"
        );
        assert_eq!(
            store_snapshot(&ord),
            state_before,
            "store mutated for ord {args:?}"
        );
        assert_eq!(read(&ord, "a"), b"dirty");
    }

    // Restoring from @- still works as expected.
    let out = ok(ord.run_in_process(["restore", "--from", "@-", "a"]));
    assert_eq!(stdout(&out), "restored a\n");
    assert_eq!(read(&ord, "a"), b"two");
}

#[cfg(unix)]
#[test]
fn restore_from_working_copy_fails_on_deleted_symlink_with_parent_hint() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::shared("restore-from-wc-deleted-symlink");
    init_repo(&ord);
    write(&ord, "target.txt", b"hello");
    symlink("target.txt", ord.work().join("link.txt")).unwrap();
    save(&ord, "add symlink");

    fs::remove_file(ord.work().join("link.txt")).unwrap();
    let ops_before = inspect(&ord, |_, idx| idx.ops().len());
    let state_before = store_snapshot(&ord);

    for args in [
        &["restore", "--from", "@", "link.txt"][..],
        &["restore", "--dry-run", "--from", "@", "link.txt"][..],
    ] {
        let out = ord.run_in_process(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(out.stdout.is_empty(), "ord {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--from @-"),
            "expected @- hint for ord {args:?}, got: {stderr}"
        );
        assert!(
            !stderr.contains("path not found"),
            "unexpected path not found for ord {args:?}: {stderr}"
        );
        assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_before);
        assert_eq!(store_snapshot(&ord), state_before);
    }

    let out = ok(ord.run_in_process(["restore", "--from", "@-", "link.txt"]));
    assert_eq!(stdout(&out), "restored link.txt\n");
    assert_eq!(
        fs::read_link(ord.work().join("link.txt")).unwrap(),
        std::path::PathBuf::from("target.txt")
    );
}

#[cfg(unix)]
#[test]
fn restore_readonly_directory_fails_fast_without_marking_in_use() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    if rustix::process::geteuid().is_root() {
        return;
    }

    struct RestoreMode(std::path::PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let ord = OrdHarness::shared("restore-readonly-dir-fail-fast");
    init_repo(&ord);
    write(&ord, "ro/a.txt", b"clean-a\n");
    write(&ord, "ro/b.txt", b"clean-b\n");
    save(&ord, "seed");

    write(&ord, "ro/a.txt", b"dirty-a\n");
    write(&ord, "ro/b.txt", b"dirty-b\n");

    let ro_dir = ord.work().join("ro");
    let _guard = RestoreMode(ro_dir.clone());
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let started = Instant::now();
    let out = ord.run_in_process(["restore", "ro/a.txt", "ro/b.txt"]);
    let elapsed = started.elapsed();

    drop(_guard);

    assert_ne!(
        out.status.code(),
        Some(0),
        "expected I/O permission failure on chmod 0555 dir, got stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        elapsed < Duration::from_millis(1_500),
        "ord restore stalled for {elapsed:?} on read-only directory (expected fail-fast without 1.55s/path backoff)"
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
    assert!(
        stderr.contains("permission denied"),
        "expected permission denied error, got: {stderr}"
    );
    assert!(
        !stderr.contains("in use") && !stderr.contains("pending"),
        "read-only directory failure must not be classified as pending/in-use: {stderr}"
    );
}

#[test]
fn restore_on_fresh_repo_falls_back_to_empty_tree_while_explicit_parent_still_fails() {
    let ord = OrdHarness::shared("restore-fresh-repo-empty-tree");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );
    write(&ord, "secret.txt", b"out-of-scope\n");
    write(&ord, "keep.txt", b"keep\n");

    let state_before = store_snapshot(&ord);

    // Dry-run previews removing the file from the empty tree without mutating the store.
    let dry = ok(ord.run_in_process(["restore", "--dry-run", "secret.txt"]));
    let dry_out = stdout(&dry);
    assert!(
        dry_out.contains("would restore 1 path from empty tree\n"),
        "{dry_out}"
    );
    assert!(dry_out.contains("remove secret.txt\n"), "{dry_out}");
    assert_eq!(store_snapshot(&ord), state_before);
    assert!(ord.work().join("secret.txt").exists());

    // Explicit `--from @-` on a fresh repository must still return UnknownRevision.
    let explicit_parent = ord.run_in_process(["restore", "--from", "@-", "secret.txt"]);
    assert_eq!(explicit_parent.status.code(), Some(1));
    let explicit_err = String::from_utf8_lossy(&explicit_parent.stderr);
    assert!(
        explicit_err.contains("unknown revision @-"),
        "expected unknown revision @-, got: {explicit_err}"
    );

    // Default `ord restore <file>` removes the file on a fresh repository.
    let one = ok(ord.run_in_process(["restore", "secret.txt"]));
    assert_eq!(stdout(&one), "restored secret.txt\n");
    assert!(!ord.work().join("secret.txt").exists());
    assert_eq!(read(&ord, "keep.txt"), b"keep\n");

    // Default `ord restore` removes remaining working-copy files.
    let all = ok(ord.run_in_process(["restore"]));
    assert_eq!(stdout(&all), "restored all paths\n");
    assert!(!ord.work().join("keep.txt").exists());
}

#[test]
fn single_file_restore_appends_wc_state_journal_without_rewriting_base() {
    let ord = OrdHarness::shared("restore-delta-journal");
    ok(ord.run_in_process(["init", "--no-git"]));
    for i in 0..60usize {
        write(
            &ord,
            &format!("f{i:03}.txt"),
            format!("v1-{i:03}\n").as_bytes(),
        );
    }
    ok(ord.run_in_process(["save", "-m", "base"]));

    let base_path = ord.work().join(".ord/wc-state");
    let jpath = ord.work().join(".ord/wc-state.journal");
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(
        !jpath.exists(),
        "initial save writes clean base without journal"
    );

    write(&ord, "f000.txt", b"dirty-edit\n");
    let out = ok(ord.run_in_process(["restore", "f000.txt"]));
    assert_eq!(stdout(&out), "restored f000.txt\n");
    assert_eq!(read(&ord, "f000.txt"), b"v1-000\n");

    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "single-file ord restore must not rewrite base .ord/wc-state"
    );
    assert!(
        jpath.exists(),
        "single-file ord restore must append to .ord/wc-state.journal"
    );
    ok(ord.run_in_process(["status"]));
    ok(ord.run_in_process(["verify"]));
}
