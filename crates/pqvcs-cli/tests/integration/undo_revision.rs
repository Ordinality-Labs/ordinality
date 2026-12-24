//! CLI integration tests for `ord undo --revision <REV>` (M9 Requirement R18 / SCRUM-352).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::record;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Conflict, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::common::fixture::ord_store_snapshot;
use pqvcs_cli_test_support::common::{
    inspect, load_change, load_view, read_work, with_write_repo, OrdHarness,
};

fn run_ok(ord: &OrdHarness, args: &[&str]) -> String {
    let out = ord.run(args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn save(ord: &OrdHarness, msg: &str) -> ObjectId {
    run_ok(ord, &["save", "-m", msg]);
    inspect(ord, |_, idx| {
        let save_op = idx
            .ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .expect("save op recorded");
        save_op.created[0].clone()
    })
}

fn short_hex(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn dir_snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                walk(base, &path, out);
            } else {
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn undo_revision_reverses_earlier_commit_and_keeps_later_independent_and_same_file_edits() {
    let ord = OrdHarness::new("undo-rev-basic");
    run_ok(&ord, &["init", "--no-git"]);

    // Base commit: shared.txt with 5 lines, keep.txt untouched later.
    fs::write(
        ord.work().join("shared.txt"),
        b"line1\nline2\nline3\nline4\nline5\n",
    )
    .unwrap();
    fs::write(ord.work().join("keep.txt"), b"keep\n").unwrap();
    save(&ord, "base");

    // Faulty commit: adds bad.txt and edits line1 of shared.txt.
    fs::write(ord.work().join("bad.txt"), b"mistake\n").unwrap();
    fs::write(
        ord.work().join("shared.txt"),
        b"LINE1_BAD\nline2\nline3\nline4\nline5\n",
    )
    .unwrap();
    let faulty_rev = save(&ord, "faulty");
    let faulty_hex = short_hex(&faulty_rev);

    // Later commit: adds later.txt and edits line5 of shared.txt (non-overlapping).
    fs::write(ord.work().join("later.txt"), b"later\n").unwrap();
    fs::write(
        ord.work().join("shared.txt"),
        b"LINE1_BAD\nline2\nline3\nline4\nLINE5_GOOD\n",
    )
    .unwrap();
    save(&ord, "later");

    // Preview with --dry-run using short flag -r.
    let dry = run_ok(&ord, &["undo", "-r", &faulty_hex, "--dry-run"]);
    assert!(dry.contains("remove bad.txt\n"), "{dry}");
    assert!(dry.contains("merge shared.txt\n"), "{dry}");
    assert!(!dry.contains("later.txt"), "{dry}");
    assert!(!dry.contains("keep.txt"), "{dry}");
    assert!(ord.work().join("bad.txt").exists());

    // Apply with --yes.
    let applied = run_ok(&ord, &["undo", "--revision", &faulty_hex, "--yes"]);
    assert!(
        applied.starts_with(&dry),
        "preview mismatch:\ndry:\n{dry}\napplied:\n{applied}"
    );
    assert!(
        applied.contains(&format!("undid revision sha384:{faulty_hex}")),
        "{applied}"
    );

    // bad.txt removed, later.txt and keep.txt preserved, shared.txt cleanly 3-way merged.
    assert!(!ord.work().join("bad.txt").exists());
    assert_eq!(read_work(&ord, "later.txt"), b"later\n");
    assert_eq!(read_work(&ord, "keep.txt"), b"keep\n");
    assert_eq!(
        read_work(&ord, "shared.txt"),
        b"line1\nline2\nline3\nline4\nLINE5_GOOD\n"
    );

    // Recorded as forward signed RESTORE op (code 5) and passes `ord verify`.
    inspect(&ord, |_, idx| {
        let last = idx.ops().last().unwrap();
        assert_eq!(last.op_type, op_type::RESTORE);
        assert!(last.second_input.is_none());
        assert_eq!(last.created.len(), 1);
    });
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_revision_resolves_change_id_tag_and_parent_revset() {
    let ord = OrdHarness::new("undo-rev-revsets");
    run_ok(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    let rev_a = save(&ord, "add a");
    let change_id_a = inspect(&ord, |repo, _| load_change(repo, &rev_a).id.render());

    fs::write(ord.work().join("b.txt"), b"b\n").unwrap();
    let rev_b = save(&ord, "add b");
    let rev_b_hex = short_hex(&rev_b);
    run_ok(&ord, &["tag", "set", "v-b", "-r", &rev_b_hex]);

    fs::write(ord.work().join("c.txt"), b"c\n").unwrap();
    save(&ord, "add c");

    // Undo rev_a by change ID.
    run_ok(&ord, &["undo", "-r", &change_id_a, "--yes"]);
    assert!(!ord.work().join("a.txt").exists());
    assert!(ord.work().join("b.txt").exists());
    assert!(ord.work().join("c.txt").exists());

    // Undo rev_b by tag name.
    run_ok(&ord, &["undo", "-r", "v-b", "--yes"]);
    assert!(!ord.work().join("b.txt").exists());
    assert!(ord.work().join("c.txt").exists());

    // Undo latest saved commit using @-.
    run_ok(&ord, &["undo", "-r", "@-", "--yes"]);
    assert!(!ord.work().join("c.txt").exists());

    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_revision_dry_run_is_byte_identical_in_colocated_git_repo() {
    let ord = OrdHarness::new("undo-rev-dry-run-colocated");
    pqvcs_cli_test_support::common::git::init_git(&ord, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = ord.command(args);
        pqvcs_cli_test_support::common::git::isolate_git(&mut cmd, &ord);
        cmd.output().unwrap()
    };

    assert!(run_isolated(&["init", "--git"]).status.success());
    fs::write(ord.work().join("one.txt"), b"one\n").unwrap();
    assert!(run_isolated(&["save", "-m", "one"]).status.success());
    let rev_one = inspect(&ord, |_, idx| {
        idx.ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::SAVE)
            .unwrap()
            .created[0]
            .clone()
    });
    let rev_one_hex = short_hex(&rev_one);

    fs::write(ord.work().join("two.txt"), b"two\n").unwrap();
    assert!(run_isolated(&["save", "-m", "two"]).status.success());
    // Also add an unsaved working-copy edit.
    fs::write(ord.work().join("unsaved.txt"), b"unsaved\n").unwrap();

    let ord_before = ord_store_snapshot(&ord);
    let git_before = dir_snapshot(&ord.work().join(".git"));
    let work_before = dir_snapshot(&ord.work());

    let dry = run_isolated(&["undo", "-r", &rev_one_hex, "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("remove one.txt\n"), "{dry_out}");

    assert_eq!(ord_store_snapshot(&ord), ord_before);
    assert_eq!(dir_snapshot(&ord.work().join(".git")), git_before);
    assert_eq!(dir_snapshot(&ord.work()), work_before);

    // Apply and verify preview matches exactly, while keeping two.txt and unsaved.txt.
    let apply = run_isolated(&["undo", "-r", &rev_one_hex, "--yes"]);
    assert_eq!(
        apply.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_out = String::from_utf8_lossy(&apply.stdout);
    assert!(apply_out.starts_with(dry_out.as_ref()), "{apply_out}");
    assert!(!ord.work().join("one.txt").exists());
    assert_eq!(read_work(&ord, "two.txt"), b"two\n");
    assert_eq!(read_work(&ord, "unsaved.txt"), b"unsaved\n");

    let verify = run_isolated(&["verify"]);
    assert_eq!(verify.status.code(), Some(0));
}

#[test]
fn undo_revision_records_first_class_conflicts_for_text_binary_and_shape_collisions() {
    let ord = OrdHarness::new("undo-rev-conflicts");
    run_ok(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("text.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("bin.dat"), b"\x00\x01\x02").unwrap();
    fs::write(ord.work().join("shape"), b"originally-file\n").unwrap();
    save(&ord, "base");

    // Target revision modifies text.txt, bin.dat, and removes `shape`.
    fs::write(ord.work().join("text.txt"), b"first\n").unwrap();
    fs::write(ord.work().join("bin.dat"), b"\x00\x01\x03").unwrap();
    fs::remove_file(ord.work().join("shape")).unwrap();
    let rev1 = save(&ord, "rev1");
    let rev1_hex = short_hex(&rev1);

    // Later revision overlaps text.txt, bin.dat, and creates directory `shape/child.txt`.
    fs::write(ord.work().join("text.txt"), b"second\n").unwrap();
    fs::write(ord.work().join("bin.dat"), b"\x00\x01\x04").unwrap();
    fs::create_dir_all(ord.work().join("shape")).unwrap();
    fs::write(ord.work().join("shape/child.txt"), b"child\n").unwrap();
    save(&ord, "rev2");

    let dry = run_ok(&ord, &["undo", "-r", &rev1_hex, "--dry-run"]);
    assert!(dry.contains("conflict bin.dat\n"), "{dry}");
    assert!(dry.contains("conflict shape\n"), "{dry}");
    assert!(dry.contains("conflict text.txt\n"), "{dry}");

    let applied = run_ok(&ord, &["undo", "-r", &rev1_hex, "--yes"]);
    assert!(applied.starts_with(&dry), "{applied}");
    assert!(applied.contains("ord resolve"), "{applied}");

    // All three are first-class pqvcs/conflict/v1 objects inspectable via `ord resolve --list`.
    let list = run_ok(&ord, &["resolve", "--list"]);
    assert!(list.contains("text.txt"), "{list}");
    assert!(list.contains("bin.dat"), "{list}");
    assert!(list.contains("shape"), "{list}");

    // Verify stored Tree entries are EntryKind::Conflict decoding as Conflict.
    inspect(&ord, |repo, idx| {
        let view = load_view(repo, idx.current_view().unwrap());
        let change = load_change(repo, &view.working_copy);
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        for name in [&b"text.txt"[..], &b"bin.dat"[..], &b"shape"[..]] {
            let entry = tree.get(name).expect("conflict entry present");
            assert_eq!(entry.kind, EntryKind::Conflict);
            Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
        }
    });

    // Resolve all three via `ord resolve --take` and verify repository integrity.
    run_ok(&ord, &["resolve", "--take", "current", "text.txt"]);
    run_ok(&ord, &["resolve", "--take", "before", "bin.dat"]);
    run_ok(&ord, &["resolve", "--take", "current", "shape"]);
    assert_eq!(read_work(&ord, "text.txt"), b"second\n");
    assert_eq!(read_work(&ord, "bin.dat"), b"\x00\x01\x02");
    assert_eq!(read_work(&ord, "shape/child.txt"), b"child\n");
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_revision_merge_requires_parent_and_reverses_selected_parent() {
    let ord = OrdHarness::new("undo-rev-merge");
    run_ok(&ord, &["init", "--no-git"]);

    // Construct a 2-parent merge revision directly in the object store so we can
    // deterministically test both --parent 1 and --parent 2.
    let merge_rev = with_write_repo(&ord, |repo, idx, signer| {
        let store = repo.store();
        let make_blob = |bytes: &[u8]| {
            let obj = pqvcs_kernel::object::Blob {
                content: bytes.to_vec(),
            };
            store.put(&obj.encode().unwrap()).unwrap()
        };
        let make_tree = |entries: Vec<(&[u8], ObjectId)>| {
            let tree = Tree::new(
                entries
                    .into_iter()
                    .map(|(name, target)| pqvcs_kernel::history::TreeEntry {
                        name: name.to_vec(),
                        kind: EntryKind::File,
                        target,
                    })
                    .collect(),
            )
            .unwrap();
            store.put(&tree.encode().unwrap()).unwrap()
        };

        let base_view = load_view(repo, idx.current_view().unwrap());
        let base_rev = base_view.working_copy.clone();

        let p1_tree = make_tree(vec![(b"p1.txt", make_blob(b"from-p1\n"))]);
        let p2_tree = make_tree(vec![(b"p2.txt", make_blob(b"from-p2\n"))]);
        let merge_tree = make_tree(vec![
            (b"p1.txt", make_blob(b"from-p1\n")),
            (b"p2.txt", make_blob(b"from-p2\n")),
        ]);

        let p1_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_rev.clone()],
            predecessors: Vec::new(),
            tree: p1_tree,
            description: b"p1".to_vec(),
            time: SystemClock.now(),
        };
        let p1_id = store.put(&p1_change.encode().unwrap()).unwrap();

        let p2_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_rev],
            predecessors: Vec::new(),
            tree: p2_tree,
            description: b"p2".to_vec(),
            time: SystemClock.now(),
        };
        let p2_id = store.put(&p2_change.encode().unwrap()).unwrap();

        let merge_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![p1_id.clone(), p2_id.clone()],
            predecessors: Vec::new(),
            tree: merge_tree.clone(),
            description: b"merge p1 and p2".to_vec(),
            time: SystemClock.now(),
        };
        let merge_id = store.put(&merge_change.encode().unwrap()).unwrap();

        let wc_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![merge_id.clone()],
            predecessors: Vec::new(),
            tree: merge_tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let wc_id = store.put(&wc_change.encode().unwrap()).unwrap();

        let next_view = View::new(wc_id.clone(), Vec::new()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::MERGE,
            &next_view,
            &[p1_id, p2_id, merge_id.clone(), wc_id],
            None,
        )
        .unwrap();
        let base_tree = load_change(repo, &base_view.working_copy).tree;
        pqvcs_cli::wc::checkout::checkout(repo, idx, signer, &base_tree, &merge_tree).unwrap();
        merge_id
    });
    let merge_hex = short_hex(&merge_rev);

    // Without --parent, CLI must refuse with an actionable message mentioning --parent.
    let no_parent = ord.run(["undo", "-r", &merge_hex, "--yes"]);
    assert_eq!(no_parent.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&no_parent.stderr);
    assert!(stderr.contains("--parent"), "stderr: {stderr}");

    // Out-of-range parent indices must fail cleanly.
    for bad in ["0", "3"] {
        let out = ord.run(["undo", "-r", &merge_hex, "--parent", bad, "--yes"]);
        assert_eq!(out.status.code(), Some(1), "parent {bad}");
    }

    // Reversing against --parent 1 removes p2.txt (what the merge brought in relative to p1).
    let dry_p1 = run_ok(
        &ord,
        &["undo", "-r", &merge_hex, "--parent", "1", "--dry-run"],
    );
    assert!(dry_p1.contains("remove p2.txt\n"), "{dry_p1}");
    assert!(!dry_p1.contains("p1.txt"), "{dry_p1}");

    // Reversing against --parent 2 removes p1.txt (what the merge brought in relative to p2).
    let dry_p2 = run_ok(
        &ord,
        &["undo", "-r", &merge_hex, "--parent", "2", "--dry-run"],
    );
    assert!(dry_p2.contains("remove p1.txt\n"), "{dry_p2}");
    assert!(!dry_p2.contains("p2.txt"), "{dry_p2}");

    run_ok(&ord, &["undo", "-r", &merge_hex, "--parent", "1", "--yes"]);
    assert!(ord.work().join("p1.txt").exists());
    assert!(!ord.work().join("p2.txt").exists());
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_revision_path_filters_exclude_and_case_insensitive_matching() {
    let ord = OrdHarness::new("undo-rev-paths");
    run_ok(&ord, &["init", "--no-git"]);

    fs::create_dir_all(ord.work().join("dir")).unwrap();
    fs::write(ord.work().join("dir/a.txt"), b"a\n").unwrap();
    fs::write(ord.work().join("dir/b.txt"), b"b\n").unwrap();
    fs::write(ord.work().join("other.txt"), b"other\n").unwrap();
    let rev = save(&ord, "add files");
    let rev_hex = short_hex(&rev);

    // Unknown path filter returns clear error naming revision.
    let missing = ord.run(["undo", "-r", &rev_hex, "--yes", "nonexistent.txt"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("was not changed by revision"),
        "{}",
        String::from_utf8_lossy(&missing.stderr)
    );

    // Filter to `dir` while excluding `dir/b.txt`: only `dir/a.txt` is removed.
    let applied = run_ok(
        &ord,
        &[
            "undo",
            "-r",
            &rev_hex,
            "--yes",
            "--exclude",
            "dir/b.txt",
            "dir",
        ],
    );
    assert!(applied.contains("remove dir/a.txt\n"), "{applied}");
    assert!(!applied.contains("dir/b.txt"), "{applied}");
    assert!(!applied.contains("other.txt"), "{applied}");
    assert!(!ord.work().join("dir/a.txt").exists());
    assert!(ord.work().join("dir/b.txt").exists());
    assert!(ord.work().join("other.txt").exists());

    // Enable case_insensitive in repo config and verify uppercase path filter matches `other.txt`.
    pqvcs_cli_test_support::common::set_case_insensitive(&ord, true);

    let ci_out = run_ok(&ord, &["undo", "-r", &rev_hex, "--yes", "OTHER.TXT"]);
    assert!(ci_out.contains("remove other.txt\n"), "{ci_out}");
    assert!(!ord.work().join("other.txt").exists());
    run_ok(&ord, &["verify"]);
}

#[test]
fn undo_revision_refuses_existing_conflict_without_mutating_state() {
    let ord = OrdHarness::new("undo-rev-existing-conflict");
    run_ok(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("f.txt"), b"v0\n").unwrap();
    save(&ord, "v0");
    fs::write(ord.work().join("f.txt"), b"v1\n").unwrap();
    let rev1 = save(&ord, "v1");
    let rev1_hex = short_hex(&rev1);
    fs::write(ord.work().join("f.txt"), b"v2\n").unwrap();
    save(&ord, "v2");

    // First reversal creates a conflict on f.txt.
    run_ok(&ord, &["undo", "-r", &rev1_hex, "--yes"]);

    let store_before = ord_store_snapshot(&ord);
    let wc_before = fs::read(ord.work().join("f.txt")).unwrap();

    // Second reversal touching the already-conflicted f.txt must refuse without writing.
    let refused_dry = ord.run(["undo", "-r", &rev1_hex, "--dry-run"]);
    assert_eq!(refused_dry.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused_dry.stdout).contains("refusing f.txt"),
        "{}",
        String::from_utf8_lossy(&refused_dry.stdout)
    );
    assert_eq!(ord_store_snapshot(&ord), store_before);

    let refused = ord.run(["undo", "-r", &rev1_hex, "--yes"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("undo --revision refused at f.txt"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let store_after = ord_store_snapshot(&ord);
    assert_eq!(store_after.oplog, store_before.oplog);
    assert_eq!(store_after.objects, store_before.objects);
    assert_eq!(fs::read(ord.work().join("f.txt")).unwrap(), wc_before);
}

#[test]
fn undo_revision_requires_yes_off_terminal_and_respects_git_in_progress_guard() {
    let ord = OrdHarness::new("undo-rev-guards");
    pqvcs_cli_test_support::common::git::init_git(&ord, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = ord.command(args);
        pqvcs_cli_test_support::common::git::isolate_git(&mut cmd, &ord);
        cmd.output().unwrap()
    };

    assert!(run_isolated(&["init", "--git"]).status.success());
    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    assert!(run_isolated(&["save", "-m", "a"]).status.success());

    // Off-terminal without --yes must refuse.
    let needs_yes = run_isolated(&["undo", "-r", "@-"]);
    assert_eq!(needs_yes.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&needs_yes.stderr).contains("--yes"),
        "{}",
        String::from_utf8_lossy(&needs_yes.stderr)
    );
    assert!(ord.work().join("a.txt").exists());

    // Active Git merge blocks `ord undo -r` unless `--force` is passed.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let blocked = run_isolated(&["undo", "-r", "@-", "--yes"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("Git merge is in progress"),
        "{}",
        String::from_utf8_lossy(&blocked.stderr)
    );

    let forced_dry = run_isolated(&["undo", "-r", "@-", "--dry-run", "--force"]);
    assert_eq!(
        forced_dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&forced_dry.stderr)
    );
}

#[test]
fn undo_revision_root_revision_uses_empty_before_tree_and_refuses_parent_flag() {
    let ord = OrdHarness::new("undo-rev-root");
    run_ok(&ord, &["init", "--no-git"]);

    // First saved commit has parents == [] (root revision) when we construct it
    // directly, or init's root revision has parents == [].
    let root_rev = with_write_repo(&ord, |repo, idx, signer| {
        let store = repo.store();
        let blob = store
            .put(
                &pqvcs_kernel::object::Blob {
                    content: b"root-file\n".to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let root_tree = store
            .put(
                &Tree::new(vec![pqvcs_kernel::history::TreeEntry {
                    name: b"root.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        let root_change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: root_tree.clone(),
            description: b"root commit".to_vec(),
            time: SystemClock.now(),
        };
        let root_id = store.put(&root_change.encode().unwrap()).unwrap();
        let wc_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![root_id.clone()],
            predecessors: Vec::new(),
            tree: root_tree.clone(),
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let wc_id = store.put(&wc_change.encode().unwrap()).unwrap();
        let base_view = load_view(repo, idx.current_view().unwrap());
        let base_tree = load_change(repo, &base_view.working_copy).tree;
        let next_view = View::new(wc_id.clone(), Vec::new()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::SAVE,
            &next_view,
            &[root_id.clone(), wc_id],
            None,
        )
        .unwrap();
        pqvcs_cli::wc::checkout::checkout(repo, idx, signer, &base_tree, &root_tree).unwrap();
        root_id
    });
    let root_hex = short_hex(&root_rev);

    // Passing --parent on a root revision must fail cleanly.
    let bad_parent = ord.run(["undo", "-r", &root_hex, "--parent", "1", "--yes"]);
    assert_eq!(bad_parent.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_parent.stderr).contains("no parents"),
        "{}",
        String::from_utf8_lossy(&bad_parent.stderr)
    );

    // Reversing the root revision removes root.txt (diffed against empty tree).
    let applied = run_ok(&ord, &["undo", "-r", &root_hex, "--yes"]);
    assert!(applied.contains("remove root.txt\n"), "{applied}");
    assert!(!ord.work().join("root.txt").exists());
    run_ok(&ord, &["verify"]);
}
