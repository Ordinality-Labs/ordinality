use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};

use super::*;
use crate::wc::state::{reason, PathState, WcRecord, WcState};
use crate::wc::test_support::{blob, root, setup, write};
use crate::wc::tree::build_tree;

fn scan_ents(s: &RevisionScan) -> &FlatEntries {
    s.snapshot_tree.as_ref().unwrap().entries.as_ref().unwrap()
}

fn ents(s: &crate::wc::tree::SnapshotTreeState) -> &FlatEntries {
    s.entries.as_ref().unwrap()
}

fn run_scan(f: &Fixture, retain_snapshot_tree: bool) -> RevisionScan {
    let retention = if retain_snapshot_tree {
        SnapshotRetention::FOR_STATUS
    } else {
        SnapshotRetention::NONE
    };
    scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        f.repo.store(),
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        true,
        retention,
        None,
    )
    .unwrap()
}

fn file_entry(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

fn set_tree_entries(f: &mut Fixture, entries: &[(&str, Entry)]) {
    let store = f.repo.store();
    let map: BTreeMap<Vec<u8>, Entry> = entries
        .iter()
        .map(|(p, e)| (p.as_bytes().to_vec(), e.clone()))
        .collect();
    let tree_id = build_tree(store, &map).unwrap();
    let (old_id, change) = current_change(f);
    let change = Change {
        tree: tree_id,
        predecessors: vec![old_id],
        ..change
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        pqvcs_kernel::record::op_type::SNAPSHOT,
        &view,
        &[rev],
        None,
    )
    .unwrap();
}

#[test]
fn clean_single_edit_and_deletion_with_snapshot_tree_retention() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "dir/b.txt", b"beta");
    write(&f, "dir/c.txt", b"gamma");
    snap(&mut f);

    // Clean run with retain_snapshot_tree = false drops snapshot_tree.
    let clean_no_retain = run_scan(&f, false);
    assert!(clean_no_retain.changed.is_none());
    assert!(clean_no_retain.snapshot_tree.is_none());

    // Clean run with retain_snapshot_tree = true keeps the flattened tree.
    let clean_retain = run_scan(&f, true);
    assert!(clean_retain.changed.is_none());
    let retained = clean_retain
        .snapshot_tree
        .as_ref()
        .expect("retain_snapshot_tree = true should retain SnapshotTreeState");
    assert_eq!(ents(retained).len(), 3);
    assert!(ents(retained).contains_key(b"a.txt".as_slice()));
    assert!(ents(retained).contains_key(b"dir/b.txt".as_slice()));
    assert!(ents(retained).contains_key(b"dir/c.txt".as_slice()));

    // Single-file edit: delta applies cleanly and snapshot_tree reflects edit.
    write(&f, "dir/b.txt", b"beta-v2");
    let edit_scan = run_scan(&f, true);
    assert!(edit_scan.changed.is_some());
    let retained_edit = edit_scan.snapshot_tree.as_ref().unwrap();
    assert_eq!(ents(retained_edit).len(), 3);
    assert_ne!(
        ents(retained_edit).get(b"dir/b.txt".as_slice()),
        ents(retained).get(b"dir/b.txt".as_slice())
    );
    assert_eq!(
        ents(retained_edit).get(b"a.txt".as_slice()),
        ents(retained).get(b"a.txt".as_slice())
    );

    // Persist the edit, then delete a file and verify delta-only deletion.
    snap(&mut f);
    assert_eq!(tree(&f).get("dir/b.txt"), Some(&file("beta-v2")));

    fs::remove_file(root(&f).join("dir/c.txt")).unwrap();
    let del_scan = run_scan(&f, true);
    assert!(del_scan.changed.is_some());
    let retained_del = del_scan.snapshot_tree.as_ref().unwrap();
    assert_eq!(ents(retained_del).len(), 2);
    assert!(!ents(retained_del).contains_key(b"dir/c.txt".as_slice()));
    snap(&mut f);
    assert!(!tree(&f).contains_key("dir/c.txt"));
    assert_eq!(tree(&f).get("a.txt"), Some(&file("alpha")));
    assert_eq!(tree(&f).get("dir/b.txt"), Some(&file("beta-v2")));
}

#[test]
fn file_to_dir_and_dir_to_file_replacements() {
    let mut f = setup();
    write(&f, "node", b"as-file");
    write(&f, "keep.txt", b"stable");
    snap(&mut f);
    assert_eq!(tree(&f).get("node"), Some(&file("as-file")));

    // File -> directory replacement.
    fs::remove_file(root(&f).join("node")).unwrap();
    write(&f, "node/child1", b"c1");
    write(&f, "node/sub/child2", b"c2");
    let to_dir = run_scan(&f, true);
    assert!(to_dir.changed.is_some());
    let retained = to_dir.snapshot_tree.as_ref().unwrap();
    assert!(!ents(retained).contains_key(b"node".as_slice()));
    assert!(ents(retained).contains_key(b"node/child1".as_slice()));
    assert!(ents(retained).contains_key(b"node/sub/child2".as_slice()));
    snap(&mut f);
    let t = tree(&f);
    assert!(!t.contains_key("node"));
    assert_eq!(t.get("node/child1"), Some(&file("c1")));
    assert_eq!(t.get("node/sub/child2"), Some(&file("c2")));
    assert_eq!(t.get("keep.txt"), Some(&file("stable")));

    // Directory -> file replacement.
    fs::remove_dir_all(root(&f).join("node")).unwrap();
    write(&f, "node", b"back-to-file");
    let to_file = run_scan(&f, true);
    assert!(to_file.changed.is_some());
    let retained = to_file.snapshot_tree.as_ref().unwrap();
    assert!(ents(retained).contains_key(b"node".as_slice()));
    assert!(!ents(retained).contains_key(b"node/child1".as_slice()));
    assert!(!ents(retained).contains_key(b"node/sub/child2".as_slice()));
    snap(&mut f);
    let t = tree(&f);
    assert_eq!(t.get("node"), Some(&file("back-to-file")));
    assert!(!t.contains_key("node/child1"));
    assert!(!t.contains_key("node/sub/child2"));
    assert_eq!(t.get("keep.txt"), Some(&file("stable")));
}

#[test]
fn opaque_submodule_and_empty_dir_markers_preserved_or_displaced() {
    let mut f = setup();
    let empty_tree_id = f
        .repo
        .store()
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    let sub_target = ObjectId::of_encoded(f.repo.config().hash, b"submodule-commit");
    let sub_entry = Entry {
        kind: EntryKind::Submodule,
        target: sub_target.clone(),
    };
    let empty_dir_entry = Entry {
        kind: EntryKind::Directory,
        target: empty_tree_id,
    };
    let a_entry = file_entry(&f, b"hello");

    set_tree_entries(
        &mut f,
        &[
            ("a.txt", a_entry),
            ("empty_dir", empty_dir_entry.clone()),
            ("sub", sub_entry.clone()),
        ],
    );
    write(&f, "a.txt", b"hello");
    fs::create_dir_all(root(&f).join("empty_dir")).unwrap();
    fs::create_dir_all(root(&f).join("sub")).unwrap();

    // Clean scan preserves both opaque entries without spurious changes.
    let clean = run_scan(&f, true);
    assert!(clean.changed.is_none());
    let retained = clean.snapshot_tree.as_ref().unwrap();
    assert_eq!(ents(retained).get(b"sub".as_slice()), Some(&sub_entry));
    assert_eq!(
        ents(retained).get(b"empty_dir".as_slice()),
        Some(&empty_dir_entry)
    );

    // Creating a file inside empty_dir displaces the empty-directory marker.
    write(&f, "empty_dir/file.txt", b"populated");
    let populated = run_scan(&f, true);
    assert!(populated.changed.is_some());
    let retained = populated.snapshot_tree.as_ref().unwrap();
    assert!(!ents(retained).contains_key(b"empty_dir".as_slice()));
    assert!(ents(retained).contains_key(b"empty_dir/file.txt".as_slice()));
    assert_eq!(ents(retained).get(b"sub".as_slice()), Some(&sub_entry));
    snap(&mut f);
    assert!(tree(&f).contains_key("empty_dir/file.txt"));
    assert_eq!(
        tree(&f).get("sub"),
        Some(&(EntryKind::Submodule, sub_target.render().into_bytes()))
    );

    // Replacing the submodule directory with a regular file keeps the opaque
    // submodule entry and emits UnmaterializedKept (Requirement 8.9).
    fs::remove_dir_all(root(&f).join("sub")).unwrap();
    write(&f, "sub", b"now-a-file");
    let replaced = run_scan(&f, true);
    assert!(replaced.changed.is_none());
    assert!(
        replaced
            .report
            .warnings
            .contains(&Warning::UnmaterializedKept {
                path: b"sub".to_vec(),
            }),
        "expected UnmaterializedKept for sub, got {:?}",
        replaced.report.warnings
    );
    let retained = replaced.snapshot_tree.as_ref().unwrap();
    assert_eq!(ents(retained).get(b"sub".as_slice()), Some(&sub_entry));
    snap(&mut f);
    assert_eq!(
        tree(&f).get("sub"),
        Some(&(EntryKind::Submodule, sub_target.render().into_bytes()))
    );
}

#[test]
fn pending_and_conflict_written_records_in_delta_only_scan() {
    let mut f = setup();
    let wanted_entry = file_entry(&f, b"wanted-content");
    let pending_disk_id = blob(&f, b"stale-disk-content");
    let conflict_id = ObjectId::of_encoded(f.repo.config().hash, b"conflict-object");
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    };

    let normal_entry = file_entry(&f, b"ok");
    set_tree_entries(
        &mut f,
        &[
            ("pending_wanted.txt", wanted_entry.clone()),
            ("conflict_unwritten.txt", conflict_entry.clone()),
            ("conflict_written.txt", conflict_entry.clone()),
            ("normal.txt", normal_entry),
        ],
    );
    write(&f, "normal.txt", b"ok");
    let conflict_file_bytes = b"<<<<<<<\nleft\n=======\nright\n>>>>>>>\n";
    write(&f, "conflict_written.txt", conflict_file_bytes);
    let conflict_written_id = blob(&f, conflict_file_bytes);

    let mut wc_state = WcState::new(0);
    wc_state.records.insert(
        b"pending_wanted.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(wanted_entry.clone()),
                disk: pending_disk_id.clone(),
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.records.insert(
        b"pending_none.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: pending_disk_id,
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.records.insert(
        b"conflict_unwritten.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id.clone(),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.records.insert(
        b"conflict_written.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id,
                written: Some(conflict_written_id),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    wc_state.save(&f.repo).unwrap();

    // Missing pending_wanted.txt and conflict_unwritten.txt are added back;
    // untouched conflict_written.txt stays a Conflict; pending_none.txt stays absent.
    let res = run_scan(&f, true);
    assert!(res.changed.is_none());
    let retained = res.snapshot_tree.as_ref().unwrap();
    assert_eq!(
        ents(retained).get(b"pending_wanted.txt".as_slice()),
        Some(&wanted_entry)
    );
    assert!(!ents(retained).contains_key(b"pending_none.txt".as_slice()));
    assert_eq!(
        ents(retained).get(b"conflict_unwritten.txt".as_slice()),
        Some(&conflict_entry)
    );
    assert_eq!(
        ents(retained).get(b"conflict_written.txt".as_slice()),
        Some(&conflict_entry)
    );

    // Resolving conflict_written.txt on disk replaces the Conflict entry in delta.
    write(&f, "conflict_written.txt", b"resolved\n");
    let resolved_scan = run_scan(&f, true);
    assert!(resolved_scan.changed.is_some());
    let retained = resolved_scan.snapshot_tree.as_ref().unwrap();
    assert_eq!(
        ents(retained)
            .get(b"conflict_written.txt".as_slice())
            .map(|e| e.kind),
        Some(EntryKind::File)
    );
    snap(&mut f);
    assert_eq!(
        tree(&f).get("conflict_written.txt"),
        Some(&file("resolved\n"))
    );
    assert!(tree(&f).contains_key("pending_wanted.txt"));
    assert!(tree(&f).contains_key("conflict_unwritten.txt"));
}

#[test]
fn counting_store_asserts_zero_tree_reads_on_clean_ancestor_only_on_edit_and_fallbacks() {
    use pqvcs_kernel_test_support::CountingStore;

    fn tree_gets<S: ObjectStore>(store: &CountingStore<S>) -> Vec<ObjectId> {
        store
            .get_ids()
            .into_iter()
            .filter(|id| {
                store
                    .inner()
                    .get(id)
                    .is_ok_and(|bytes| Tree::decode(&bytes).is_ok())
            })
            .collect()
    }

    let mut f = setup();
    for d1 in 0..4u8 {
        for d2 in 0..4u8 {
            write(&f, &format!("d{d1}/s{d2}/a.txt"), &[d1, d2, 1]);
            write(&f, &format!("d{d1}/s{d2}/b.txt"), &[d1, d2, 2]);
        }
    }
    snap(&mut f);

    // 1. Clean scan with synchronized base_tree decodes ZERO Tree objects.
    let loaded = WcState::load(&f.repo).unwrap();
    let (_, rev) = current_change(&f);
    assert_eq!(loaded.base_tree, Some(rev.tree.clone()));
    assert!(!loaded.has_empty_dirs());

    let clean_store = CountingStore::new(f.repo.store());
    let clean = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        &clean_store,
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
        None,
    )
    .unwrap();
    assert!(clean.changed.is_none());
    let clean_tree_gets = tree_gets(&clean_store);
    assert!(
        clean_tree_gets.is_empty(),
        "clean scan with matching base_tree must decode zero Tree objects, got {}",
        clean_tree_gets.len()
    );
    assert_eq!(scan_ents(&clean).len(), 32);

    // 2. Single-file edit at depth 2 decodes ONLY O(depth) = 3 ancestor trees
    // (root, d1, d1/s2) out of 21 total trees.
    write(&f, "d1/s2/a.txt", b"edited-content");
    let edit_store = CountingStore::new(f.repo.store());
    let edited = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        &edit_store,
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        true,
        SnapshotRetention::FOR_STATUS,
        None,
    )
    .unwrap();
    assert!(edited.changed.is_some());
    let edit_tree_gets = tree_gets(&edit_store);
    assert_eq!(
        edit_tree_gets.len(),
        3,
        "depth-2 edit must read only 3 ancestor trees, got {:?}",
        edit_tree_gets.len()
    );
    snap(&mut f);
    assert_eq!(tree(&f).get("d1/s2/a.txt"), Some(&file("edited-content")));

    // 3. Stale/missing base_tree transparently falls back to flatten and backfills on save.
    let mut legacy = WcState::load(&f.repo).unwrap();
    legacy.set_base_tree(None, 0);
    legacy.save(&f.repo).unwrap();
    let legacy_store = CountingStore::new(f.repo.store());
    let legacy_scan =
        scan_revision_with_store(&f.repo, &f.idx, &[], &legacy_store, GitWcRules::default())
            .unwrap();
    assert!(legacy_scan.changed.is_none());
    assert!(
        legacy_scan.save_state(),
        "missing base_tree must trigger save_state backfill"
    );
    assert!(
        tree_gets(&legacy_store).len() >= 21,
        "stale/missing base_tree must fall back to full flatten"
    );
    record_scan(&f.repo, &mut f.idx, &f.device, legacy_scan).unwrap();
    let after_backfill = CountingStore::new(f.repo.store());
    let fast_again =
        scan_revision_with_store(&f.repo, &f.idx, &[], &after_backfill, GitWcRules::default())
            .unwrap();
    assert!(fast_again.changed.is_none());
    assert!(
        tree_gets(&after_backfill).is_empty(),
        "scan after backfill must decode zero trees"
    );

    // 4. git_rules.sparse derives FlatEntries from synchronized old_state
    // with zero Tree decodes and preserves sparse entries + base_tree.
    fs::remove_file(root(&f).join("d0/s0/a.txt")).unwrap();
    let sparse_store = CountingStore::new(f.repo.store());
    let sparse_rules = GitWcRules {
        sparse: vec![b"d0/s0/a.txt".to_vec()],
        ..GitWcRules::default()
    };
    let (_, cur_rev) = current_change(&f);
    let sparse_scan =
        scan_revision_with_store(&f.repo, &f.idx, &[], &sparse_store, sparse_rules).unwrap();
    assert!(
        sparse_scan.changed.is_none(),
        "sparse skip-worktree path must be preserved even when absent on disk"
    );
    assert!(
        tree_gets(&sparse_store).is_empty(),
        "sparse rules with synchronized old_state must decode zero trees, got {}",
        tree_gets(&sparse_store).len()
    );
    assert_eq!(
        sparse_scan.state.base_tree,
        Some(cur_rev.tree),
        "sparse rules with matching records must preserve base_tree"
    );
    write(&f, "d0/s0/a.txt", &[0, 0, 1]);

    // 5. Opaque empty-directory marker forces fallback and preserves the marker.
    let empty_tree_id = f
        .repo
        .store()
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    let a_entry = file_entry(&f, b"keep");
    let empty_dir_entry = Entry {
        kind: EntryKind::Directory,
        target: empty_tree_id,
    };
    set_tree_entries(
        &mut f,
        &[("keep.txt", a_entry), ("empty_dir", empty_dir_entry)],
    );
    write(&f, "keep.txt", b"keep");
    fs::create_dir_all(root(&f).join("empty_dir")).unwrap();
    snap(&mut f);
    let empty_state = WcState::load(&f.repo).unwrap();
    assert!(empty_state.has_empty_dirs());
    let empty_store = CountingStore::new(f.repo.store());
    let empty_scan = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        &empty_store,
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
        None,
    )
    .unwrap();
    assert!(empty_scan.changed.is_none());
    assert!(
        !tree_gets(&empty_store).is_empty(),
        "opaque empty directory must fall back to flatten"
    );
    assert!(scan_ents(&empty_scan).contains_key(b"empty_dir".as_slice()));
}

fn scan_counting(
    f: &Fixture,
    rules: GitWcRules,
    retain_snapshot_tree: bool,
) -> (RevisionScan, usize) {
    let store = pqvcs_kernel_test_support::CountingStore::new(f.repo.store());
    let retention = if retain_snapshot_tree {
        SnapshotRetention::FOR_STATUS
    } else {
        SnapshotRetention::NONE
    };
    let scan = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        &store,
        ScanTimestamp::Now,
        rules,
        None,
        true,
        retention,
        None,
    )
    .unwrap();
    let tree_reads = store
        .get_ids()
        .into_iter()
        .filter(|id| {
            store
                .inner()
                .get(id)
                .is_ok_and(|bytes| Tree::decode(&bytes).is_ok())
        })
        .count();
    (scan, tree_reads)
}

#[cfg(unix)]
#[test]
fn fast_path_handles_unreadable_directory_in_single_pass_without_tree_reads() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "keep/file.txt", b"safe");
    write(&f, "other.txt", b"ok");
    snap(&mut f);
    let (_, rev) = current_change(&f);

    let keep_dir = root(&f).join("keep");
    fs::set_permissions(&keep_dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&keep_dir).is_ok() {
        fs::set_permissions(&keep_dir, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let (mut scan1, tree_reads1) = scan_counting(&f, GitWcRules::default(), true);
    assert!(scan1.changed.is_none());
    assert!(scan1
        .report
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::Unreadable { path, .. } if path == b"keep")));
    assert_eq!(tree_reads1, 0);
    assert_eq!(scan1.state.base_tree, Some(rev.tree));
    let retained = scan1.snapshot_tree.as_ref().unwrap();
    assert!(ents(retained).contains_key(b"keep/file.txt".as_slice()));
    assert!(ents(retained).contains_key(b"other.txt".as_slice()));
    let kept_rec = scan1
        .state
        .records
        .get(b"keep/file.txt".as_slice())
        .unwrap();
    assert_eq!(kept_rec.mtime_ns, 0);
    assert_eq!(kept_rec.fingerprint, None);

    // Persist state and verify a second scan with an edit runs in a single pass.
    scan1.persist_state(&f.repo).unwrap();
    write(&f, "other.txt", b"updated");
    reset_file_open_count();
    let (scan2, tree_reads2) = scan_counting(&f, GitWcRules::default(), true);
    let opens = file_open_count();
    fs::set_permissions(&keep_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(opens, 1, "modified file must be opened once (single pass)");
    assert!(scan2.changed.is_some());
    assert_eq!(tree_reads2, 1);
    assert!(scan2.state.base_tree.is_some());
    let retained2 = scan2.snapshot_tree.as_ref().unwrap();
    assert!(ents(retained2).contains_key(b"keep/file.txt".as_slice()));
    assert!(ents(retained2).contains_key(b"other.txt".as_slice()));
}

#[test]
fn fast_path_handles_nested_repository_without_tree_reads_or_double_walk() {
    let mut f = setup();
    write(&f, "nested/a.txt", b"alpha");
    write(&f, "nested/sub/b.txt", b"beta");
    write(&f, "other.txt", b"ok");
    snap(&mut f);
    let (_, rev) = current_change(&f);

    fs::create_dir_all(root(&f).join("nested/.git")).unwrap();

    let (mut scan1, tree_reads1) = scan_counting(&f, GitWcRules::default(), true);
    assert!(scan1.changed.is_none());
    assert!(scan1.report.warnings.contains(&Warning::NestedRepository {
        path: b"nested".to_vec(),
    }));
    assert_eq!(tree_reads1, 0);
    assert_eq!(scan1.state.base_tree, Some(rev.tree));
    let retained = scan1.snapshot_tree.as_ref().unwrap();
    assert!(ents(retained).contains_key(b"nested/a.txt".as_slice()));
    assert!(ents(retained).contains_key(b"nested/sub/b.txt".as_slice()));
    assert_eq!(
        scan1
            .state
            .records
            .get(b"nested/a.txt".as_slice())
            .unwrap()
            .mtime_ns,
        0
    );

    scan1.persist_state(&f.repo).unwrap();
    write(&f, "other.txt", b"changed");
    reset_file_open_count();
    let (scan2, tree_reads2) = scan_counting(&f, GitWcRules::default(), true);
    assert_eq!(file_open_count(), 1);
    assert!(scan2.changed.is_some());
    assert_eq!(tree_reads2, 1);
    assert!(scan2.state.base_tree.is_some());
}

#[test]
fn fast_path_handles_checked_out_submodule_without_tree_reads() {
    let mut f = setup();
    let sub_entry = Entry {
        kind: EntryKind::Submodule,
        target: ObjectId::of_encoded(f.repo.config().hash, b"submodule-commit"),
    };
    let a_entry = file_entry(&f, b"hello");
    set_tree_entries(&mut f, &[("a.txt", a_entry), ("sub", sub_entry.clone())]);
    write(&f, "a.txt", b"hello");
    fs::create_dir_all(root(&f).join("sub/.git")).unwrap();
    snap(&mut f);
    let (_, rev) = current_change(&f);

    let loaded = WcState::load(&f.repo).unwrap();
    assert_eq!(loaded.base_tree, Some(rev.tree.clone()));
    assert!(loaded.has_submodules());

    let (mut scan1, tree_reads1) = scan_counting(&f, GitWcRules::default(), true);
    assert!(scan1.changed.is_none());
    assert!(scan1.report.warnings.contains(&Warning::NestedRepository {
        path: b"sub".to_vec(),
    }));
    assert!(!scan1
        .report
        .warnings
        .contains(&Warning::UnmaterializedKept {
            path: b"sub".to_vec(),
        }));
    assert_eq!(tree_reads1, 0);
    assert_eq!(scan1.state.base_tree, Some(rev.tree.clone()));
    assert_eq!(scan_ents(&scan1).get(b"sub".as_slice()), Some(&sub_entry));

    scan1.persist_state(&f.repo).unwrap();
    let (scan2, tree_reads2) = scan_counting(&f, GitWcRules::default(), false);
    assert!(scan2.changed.is_none());
    assert_eq!(tree_reads2, 0);
    assert_eq!(scan2.state.base_tree, Some(rev.tree));
}

#[cfg(unix)]
#[test]
fn fast_path_handles_socket_other_kind_without_tree_reads() {
    use std::os::unix::net::UnixListener;

    let mut f = setup();
    write(&f, "sock", b"original");
    write(&f, "other.txt", b"ok");
    snap(&mut f);
    let (_, rev) = current_change(&f);

    let sock_path = root(&f).join("sock");
    fs::remove_file(&sock_path).unwrap();
    let Ok(_listener) = UnixListener::bind(&sock_path) else {
        return;
    };

    let (scan, tree_reads) = scan_counting(&f, GitWcRules::default(), true);
    assert!(scan.changed.is_none());
    assert!(scan.report.warnings.contains(&Warning::OtherKind {
        path: b"sock".to_vec(),
    }));
    assert_eq!(tree_reads, 0);
    assert_eq!(scan.state.base_tree, Some(rev.tree));
    assert!(scan_ents(&scan).contains_key(b"sock".as_slice()));
    let sock_rec = scan.state.records.get(b"sock".as_slice()).unwrap();
    assert_eq!(sock_rec.mtime_ns, 0);
    assert_eq!(sock_rec.fingerprint, None);
}

#[cfg(unix)]
#[test]
fn fast_path_handles_unreadable_excludes_without_tree_reads() {
    use std::os::unix::fs::PermissionsExt;

    use crate::wc::ignore::ExcludeSource;

    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "dir/b.txt", b"beta");
    snap(&mut f);
    let (_, rev) = current_change(&f);

    let exclude_path = f.repo.dir().join("unreadable-exclude");
    fs::write(&exclude_path, b"*.tmp\n").unwrap();
    fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&exclude_path).is_ok() {
        fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o644)).unwrap();
        return;
    }

    let rules = GitWcRules {
        excludes: Some(vec![(ExcludeSource::ExcludesFile, exclude_path.clone())]),
        ..GitWcRules::default()
    };
    let (scan, tree_reads) = scan_counting(&f, rules, true);
    fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o644)).unwrap();

    assert!(scan.changed.is_none());
    assert!(scan
        .report
        .warnings
        .iter()
        .any(|w| matches!(w, Warning::Unreadable { .. })));
    assert_eq!(tree_reads, 0);
    assert_eq!(scan.state.base_tree, Some(rev.tree));
    let retained = scan.snapshot_tree.as_ref().unwrap();
    assert!(ents(retained).contains_key(b"a.txt".as_slice()));
    assert!(ents(retained).contains_key(b"dir/b.txt".as_slice()));
    for path in [b"a.txt".as_slice(), b"dir/b.txt".as_slice()] {
        let rec = scan.state.records.get(path).unwrap();
        assert_eq!(rec.mtime_ns, 0);
        assert_eq!(rec.fingerprint, None);
    }
}

#[cfg(unix)]
#[test]
fn fallback_clears_base_tree_when_kept_entry_missing_from_old_state() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "keep/file.txt", b"safe");
    write(&f, "other.txt", b"ok");
    snap(&mut f);

    let mut unsynced = WcState::load(&f.repo).unwrap();
    unsynced.records.remove(b"keep/file.txt".as_slice());
    unsynced.set_base_tree(None, 0);
    unsynced.save(&f.repo).unwrap();

    let keep_dir = root(&f).join("keep");
    fs::set_permissions(&keep_dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&keep_dir).is_ok() {
        fs::set_permissions(&keep_dir, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let scan = run_scan(&f, true);
    fs::set_permissions(&keep_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(scan.changed.is_none());
    assert_eq!(scan.state.base_tree, None);
    assert!(scan_ents(&scan).contains_key(b"keep/file.txt".as_slice()));
}

#[test]
fn scan_persists_and_derives_root_stats_and_recovers_from_corrupt_stats_cache() {
    struct TreeCountingStore<'a> {
        inner: &'a dyn ObjectStore,
        tree_gets: std::cell::RefCell<Vec<ObjectId>>,
    }

    impl ObjectStore for TreeCountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            let bytes = self.inner.get(id)?;
            if Tree::decode(&bytes).is_ok() {
                self.tree_gets.borrow_mut().push(id.clone());
            }
            Ok(bytes)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let mut f = setup();
    for d1 in 0..4u8 {
        for d2 in 0..4u8 {
            write(&f, &format!("d{d1}/s{d2}/a.txt"), &[d1, d2, 1]);
            write(&f, &format!("d{d1}/s{d2}/b.txt"), &[d1, d2, 2]);
        }
    }
    snap(&mut f);

    // 1. After snapshot, WcState records verified base_tree_stats and
    // .ord/tree-stats.cache exists on disk.
    let loaded = WcState::load(&f.repo).unwrap();
    assert!(
        loaded.base_tree_stats.is_some(),
        "snapshot must persist verified base_tree_stats in WcState"
    );
    let stats_cache_path = pqvcs_cli_core::wc::tree::TreeStatsIndex::path(&f.repo);
    assert!(
        stats_cache_path.is_file(),
        "snapshot must persist .ord/tree-stats.cache"
    );

    // 2. Clear base_tree_stats in WcState AND corrupt .ord/tree-stats.cache:
    // fast path must derive root TreeStats in memory from old_state.records,
    // still decode only O(depth) = 3 ancestor trees, and recover cleanly.
    let mut stripped = loaded;
    let base_tree = stripped.base_tree.clone();
    let flags = stripped.summary_flags;
    stripped.set_base_tree(base_tree, flags);
    assert_eq!(stripped.base_tree_stats, None);
    stripped.save(&f.repo).unwrap();
    fs::write(&stats_cache_path, b"corrupt-non-authoritative-cache").unwrap();

    write(&f, "d2/s3/a.txt", b"updated-after-corruption");
    let counting = TreeCountingStore {
        inner: f.repo.store(),
        tree_gets: std::cell::RefCell::new(Vec::new()),
    };
    let mut scan = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        &counting,
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();
    assert!(scan.changed.is_some());
    assert_eq!(
        counting.tree_gets.borrow().len(),
        3,
        "deriving root stats from old_state.records must still read only 3 ancestor trees"
    );
    assert!(
        scan.state.base_tree_stats.is_some(),
        "scan must repopulate verified base_tree_stats"
    );
    assert_eq!(
        fs::read(&stats_cache_path).unwrap(),
        b"corrupt-non-authoritative-cache",
        "read-only scan_revision must not mutate .ord/tree-stats.cache before persist_state"
    );
    scan.persist_state(&f.repo).unwrap();
    let recovered_index = pqvcs_cli_core::wc::tree::TreeStatsIndex::load(&f.repo);
    assert!(
        !recovered_index.is_empty(),
        "persist_state must overwrite corrupt .ord/tree-stats.cache with valid stats"
    );
}
