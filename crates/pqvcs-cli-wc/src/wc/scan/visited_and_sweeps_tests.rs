use std::collections::BTreeMap;
use std::fs;

use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::store::ObjectStore;

use super::helpers::{
    build_watch_seen, build_watch_seen_from_state, finalize_delta_delete_sweeps,
    reset_helper_sweep_counts, watch_seen_record_sweeps, Warning,
};
use super::input::ScanTimestamp;
use super::old_tree::OldTree;
use super::scan_revision_with_store_and_rules_inner;
use super::visited::{
    add_back_record_sweeps, reset_add_back_record_sweeps, reset_unvisited_old_sweeps,
    unvisited_old_sweeps, VisitedTracker,
};
use crate::wc::state::{reason, Entry, FlatEntries, PathState, WcRecord, WcRecords, WcState};
use crate::wc::test_support::{blob, root, setup, snap_report as snap, write};
use crate::wc::tree::{build_tree, flatten, EmptyDirs, SnapshotRetention};

fn current_tree_entries(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
    let root_tree = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(
        store,
        &root_tree,
        &mut flat,
        Some(&mut Vec::new()),
        EmptyDirs::Omit,
    )
    .unwrap();
    flat
}

fn tree_entries_for_rev(
    f: &Fixture,
    rev_id: &pqvcs_kernel::hash::ObjectId,
) -> BTreeMap<Vec<u8>, Entry> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev_id).unwrap()).unwrap();
    let root_tree = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(
        store,
        &root_tree,
        &mut flat,
        Some(&mut Vec::new()),
        EmptyDirs::Omit,
    )
    .unwrap();
    flat
}

fn set_tree_entries(f: &mut Fixture, entries: &[(&str, Entry)]) -> pqvcs_kernel::hash::ObjectId {
    let store = f.repo.store();
    let map: BTreeMap<Vec<u8>, Entry> = entries
        .iter()
        .map(|(p, e)| (p.as_bytes().to_vec(), e.clone()))
        .collect();
    let tree_id = build_tree(store, &map).unwrap();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let old_rev = view.working_copy;
    let change = Change::decode(&store.get(&old_rev).unwrap()).unwrap();
    let next_change = Change {
        tree: tree_id.clone(),
        predecessors: vec![old_rev],
        ..change
    };
    let rev = store.put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(rev.clone(), vec![]).unwrap();
    pqvcs_cli_core::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        pqvcs_kernel::record::op_type::SNAPSHOT,
        &next_view,
        &[rev],
        None,
    )
    .unwrap();
    tree_id
}

fn reset_all_sweep_counters() {
    reset_helper_sweep_counts();
    reset_add_back_record_sweeps();
    reset_unvisited_old_sweeps();
}

#[test]
fn visited_tracker_packed_and_separate_maintain_exact_independent_counts() {
    let f = setup();
    let id = blob(&f, b"data");
    let entry = Entry {
        kind: EntryKind::File,
        target: id,
    };
    let mut records = WcRecords::new();
    for name in [b"a".as_slice(), b"b".as_slice(), b"c".as_slice()] {
        records.insert(
            name.to_vec(),
            WcRecord {
                state: PathState::Normal(entry.clone()),
                size: 4,
                mtime_ns: 1,
                fingerprint: None,
            },
        );
    }

    // Packed mode when OldTree::State is active.
    let mut packed = VisitedTracker::new(OldTree::State(&records), records.len());
    assert!(packed.is_packed());
    assert_eq!(packed.old_len(), 3);
    assert_eq!(packed.records_len(), 3);
    assert!(!packed.any_old_visited());
    assert!(!packed.all_old_visited());
    assert!(!packed.all_records_visited());

    // Independent bit transitions (e.g. Pending { wanted: None } marks record only).
    packed.mark_record(1);
    packed.mark_record(1); // idempotent
    assert_eq!(packed.visited_records_count(), 1);
    assert_eq!(packed.visited_old_count(), 0);
    assert!(!packed.is_old_visited(1));
    assert!(packed.is_record_visited(1));

    // mark_both on partially marked index updates only the previously unset bit.
    packed.mark_both(1, 1);
    assert_eq!(packed.visited_old_count(), 1);
    assert_eq!(packed.visited_records_count(), 1);
    assert!(packed.is_old_visited(1));
    assert!(packed.is_record_visited(1));

    // mark_old only on index 2, mark_both on index 0.
    packed.mark_old(2);
    packed.mark_both(0, 0);
    assert_eq!(packed.visited_old_count(), 3);
    assert_eq!(packed.visited_records_count(), 2);
    assert!(packed.all_old_visited());
    assert!(!packed.all_records_visited());
    assert_eq!(packed.unvisited_records_count(), 1);

    let mut unvisited_recs = Vec::new();
    packed.for_each_unvisited_record(|idx| unvisited_recs.push(idx));
    assert_eq!(unvisited_recs, vec![2]);

    // Unmarking old does not disturb record bit, and vice versa.
    assert!(packed.unmark_old(1));
    assert!(!packed.unmark_old(1)); // idempotent
    assert_eq!(packed.visited_old_count(), 2);
    assert_eq!(packed.visited_records_count(), 2);
    assert!(!packed.is_old_visited(1));
    assert!(packed.is_record_visited(1));

    packed.unmark_record(0);
    packed.unmark_record(0); // idempotent
    assert_eq!(packed.visited_records_count(), 1);
    assert!(packed.is_old_visited(0));
    assert!(!packed.is_record_visited(0));

    // Out-of-bounds indices are safe no-ops.
    packed.mark_old(99);
    packed.mark_record(99);
    assert!(!packed.unmark_old(99));
    packed.unmark_record(99);
    assert_eq!(packed.visited_old_count(), 2);
    assert_eq!(packed.visited_records_count(), 1);

    // Separate mode when OldTree::Flattened is active.
    let mut flat = FlatEntries::new();
    flat.insert(b"a", entry.clone());
    flat.insert(b"b", entry);
    let mut separate = VisitedTracker::new(OldTree::Flattened(&flat), records.len());
    assert!(!separate.is_packed());
    assert_eq!(separate.old_len(), 2);
    assert_eq!(separate.records_len(), 3);
    separate.mark_both(0, 2);
    assert!(separate.is_old_visited(0));
    assert!(separate.is_record_visited(2));
    assert!(!separate.is_record_visited(0));
    assert_eq!(separate.visited_old_count(), 1);
    assert_eq!(separate.visited_records_count(), 1);
    assert!(separate.any_old_visited_in(0..1));
    assert!(!separate.any_old_visited_in(1..2));
}

#[test]
fn clean_fast_path_scan_skips_all_four_sweeps() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "dir/b.txt", b"beta");
    write(&f, "dir/c.txt", b"gamma");
    snap(&mut f);

    reset_all_sweep_counters();
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();

    assert!(scan.changed.is_none());
    assert!(scan.report.warnings.is_empty());
    assert_eq!(
        watch_seen_record_sweeps(),
        0,
        "clean fast-path scan must skip build_watch_seen_from_state record loop"
    );
    assert_eq!(
        add_back_record_sweeps(),
        0,
        "clean fast-path scan must skip Scan::add_back record loop"
    );
    assert_eq!(
        unvisited_old_sweeps(),
        0,
        "clean fast-path scan must skip visited_old deletion loop"
    );
    assert_eq!(
        finalize_delta_delete_sweeps(),
        0,
        "clean fast-path scan must skip finalize_state_delta deletion loop"
    );
}

#[test]
fn fast_path_deletion_runs_only_unvisited_sweeps_and_removes_entry() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "b.txt", b"beta");
    write(&f, "c.txt", b"gamma");
    snap(&mut f);

    fs::remove_file(root(&f).join("b.txt")).unwrap();

    reset_all_sweep_counters();
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();

    let (_, new_rev) = scan.changed.expect("deletion must produce a new revision");
    let entries = tree_entries_for_rev(&f, &new_rev);
    assert!(entries.contains_key(b"a.txt".as_slice()));
    assert!(!entries.contains_key(b"b.txt".as_slice()));
    assert!(entries.contains_key(b"c.txt".as_slice()));
    assert!(!scan.state.records.contains_key(b"b.txt".as_slice()));

    assert_eq!(watch_seen_record_sweeps(), 0);
    assert_eq!(add_back_record_sweeps(), 0);
    assert_eq!(unvisited_old_sweeps(), 1);
    assert_eq!(finalize_delta_delete_sweeps(), 1);
}

#[test]
fn fast_path_pending_wanted_none_preserves_record_without_spurious_delete() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    snap(&mut f);

    write(&f, "pending.txt", b"on-disk");
    let disk_id = blob(&f, b"on-disk");
    let mut st = WcState::load(&f.repo).unwrap();
    let base_tree = st.base_tree.clone();
    st.records.insert(
        b"pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: disk_id.clone(),
                reason: b"dirty".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let flags = st.summary_flags_from_records(false);
    st.set_base_tree(base_tree, flags);
    st.save(&f.repo).unwrap();

    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();

    assert!(scan.changed.is_none());
    let rec = scan
        .state
        .records
        .get(b"pending.txt".as_slice())
        .expect("Pending { wanted: None } record must be preserved");
    assert!(matches!(
        &rec.state,
        PathState::Pending { wanted: None, disk, .. } if *disk == disk_id
    ));
    let entries = current_tree_entries(&f);
    assert!(entries.contains_key(b"a.txt".as_slice()));
    assert!(!entries.contains_key(b"pending.txt".as_slice()));
}

#[test]
fn fast_path_unmaterialized_preserved_and_warns_when_displaced() {
    let mut f = setup();
    let a_entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"alpha"),
    };
    let unmat_entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"unmat-content"),
    };
    write(&f, "a.txt", b"alpha");
    snap(&mut f);

    let tree_id = set_tree_entries(
        &mut f,
        &[
            ("a.txt", a_entry.clone()),
            ("unmat.txt", unmat_entry.clone()),
        ],
    );
    let mut st = WcState::load(&f.repo).unwrap();
    st.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: unmat_entry.clone(),
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let flags = st.summary_flags_from_records(false);
    st.set_base_tree(Some(tree_id), flags);
    st.save(&f.repo).unwrap();

    // Absent on disk: kept cleanly without warning.
    reset_all_sweep_counters();
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();
    assert!(scan.changed.is_none());
    assert!(scan.report.warnings.is_empty());
    assert_eq!(watch_seen_record_sweeps(), 1);
    assert_eq!(add_back_record_sweeps(), 1);
    assert!(matches!(
        scan.state.records.get(b"unmat.txt".as_slice()).map(|r| &r.state),
        Some(PathState::Unmaterialized { entry, .. }) if *entry == unmat_entry
    ));

    // Present on disk: displaced and warns UnmaterializedKept.
    write(&f, "unmat.txt", b"user-file");
    let scan_displaced = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();
    assert!(scan_displaced.changed.is_none());
    assert!(scan_displaced
        .report
        .warnings
        .contains(&Warning::UnmaterializedKept {
            path: b"unmat.txt".to_vec(),
        }));
    assert!(matches!(
        scan_displaced.state.records.get(b"unmat.txt".as_slice()).map(|r| &r.state),
        Some(PathState::Unmaterialized { entry, .. }) if *entry == unmat_entry
    ));
}

#[test]
fn fast_path_conflict_written_none_preserved_when_absent_on_disk() {
    let mut f = setup();
    let a_entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"alpha"),
    };
    let conflict_id = blob(&f, b"conflict-obj");
    let conf_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    };
    write(&f, "a.txt", b"alpha");
    snap(&mut f);

    let tree_id = set_tree_entries(&mut f, &[("a.txt", a_entry), ("conf.txt", conf_entry)]);
    let mut st = WcState::load(&f.repo).unwrap();
    st.records.insert(
        b"conf.txt".to_vec(),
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
    let flags = st.summary_flags_from_records(false);
    st.set_base_tree(Some(tree_id), flags);
    st.save(&f.repo).unwrap();

    reset_all_sweep_counters();
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();
    assert!(scan.changed.is_none());
    assert_eq!(watch_seen_record_sweeps(), 1);
    assert_eq!(add_back_record_sweeps(), 1);
    assert!(matches!(
        scan.state.records.get(b"conf.txt".as_slice()).map(|r| &r.state),
        Some(PathState::ConflictWritten { conflict, written: None }) if *conflict == conflict_id
    ));
}

#[test]
fn legacy_state_without_extended_summary_falls_back_conservatively() {
    let mut f = setup();
    let a_entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"alpha"),
    };
    let unmat_entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"unmat"),
    };
    let pend_entry = Entry {
        kind: EntryKind::File,
        target: blob(&f, b"pend-wanted"),
    };
    let pend_disk = blob(&f, b"pend-disk");
    let conflict_id = blob(&f, b"conflict-obj");
    let conf_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    };
    write(&f, "a.txt", b"alpha");
    snap(&mut f);

    let tree_id = set_tree_entries(
        &mut f,
        &[
            ("a.txt", a_entry),
            ("conf.txt", conf_entry),
            ("pend.txt", pend_entry.clone()),
            ("unmat.txt", unmat_entry.clone()),
        ],
    );
    let mut st = WcState::load(&f.repo).unwrap();
    st.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: unmat_entry.clone(),
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    st.records.insert(
        b"pend.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(pend_entry.clone()),
                disk: pend_disk,
                reason: b"dirty".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    st.records.insert(
        b"conf.txt".to_vec(),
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
    // Simulate a legacy `.ord/wc-state` written before FLAG_EXTENDED_SUMMARY existed.
    st.set_base_tree(Some(tree_id), 0);
    st.save(&f.repo).unwrap();

    let loaded = WcState::load(&f.repo).unwrap();
    assert!(!loaded.has_extended_summary());
    assert!(loaded.has_unmaterialized());
    assert!(loaded.has_pending());

    // Direct helper check: both build_watch_seen and build_watch_seen_from_state fall back.
    reset_all_sweep_counters();
    let ws_from_state = build_watch_seen_from_state(&[], &loaded);
    assert!(ws_from_state.contains(b"unmat.txt".as_slice()));
    assert!(ws_from_state.contains(b"pend.txt".as_slice()));
    assert!(ws_from_state.contains(b"conf.txt".as_slice()));
    let empty_flat = FlatEntries::new();
    let ws_flat = build_watch_seen(&[], &empty_flat, &loaded);
    assert!(ws_flat.contains(b"unmat.txt".as_slice()));
    assert!(ws_flat.contains(b"pend.txt".as_slice()));
    assert!(ws_flat.contains(b"conf.txt".as_slice()));
    assert_eq!(watch_seen_record_sweeps(), 2);

    // End-to-end scan preserves all three special states.
    reset_all_sweep_counters();
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();
    assert!(scan.changed.is_none());
    assert_eq!(watch_seen_record_sweeps(), 1);
    assert_eq!(add_back_record_sweeps(), 1);
    assert!(matches!(
        scan.state.records.get(b"unmat.txt".as_slice()).map(|r| &r.state),
        Some(PathState::Unmaterialized { entry, .. }) if *entry == unmat_entry
    ));
    assert!(matches!(
        scan.state.records.get(b"pend.txt".as_slice()).map(|r| &r.state),
        Some(PathState::Pending { wanted: Some(w), .. }) if *w == pend_entry
    ));
    assert!(matches!(
        scan.state.records.get(b"conf.txt".as_slice()).map(|r| &r.state),
        Some(PathState::ConflictWritten { conflict, written: None }) if *conflict == conflict_id
    ));
}

#[test]
fn scoped_overlap_in_preserve_unscoped_keeps_visited_bits_independent() {
    let mut f = setup();
    write(&f, "a", b"old-file-at-a");
    write(&f, "b.txt", b"untouched-sibling");
    snap(&mut f);

    // Replace file `a` with a directory containing `a/child.txt`, then run a
    // fast-path scan scoped strictly to `a/child.txt`. `a` is outside scope
    // but overlaps the new in-scope entry `a/child.txt`, so `preserve_unscoped`
    // leaves `a`'s `visited_old` bit unset while marking its `visited_records` bit.
    fs::remove_file(root(&f).join("a")).unwrap();
    write(&f, "a/child.txt", b"new-child");

    let scope = vec![b"a/child.txt".to_vec()];
    let scan = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &scope,
        &[],
        f.repo.store(),
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        true,
        SnapshotRetention::NONE,
        None,
    )
    .unwrap();

    let (_, new_rev) = scan
        .changed
        .expect("overlapping scoped replacement must produce a new revision");
    let entries = tree_entries_for_rev(&f, &new_rev);
    assert!(
        !entries.contains_key(b"a".as_slice()),
        "overlapped unscoped file `a` must be removed from the new tree"
    );
    assert!(entries.contains_key(b"a/child.txt".as_slice()));
    assert!(entries.contains_key(b"b.txt".as_slice()));
}
