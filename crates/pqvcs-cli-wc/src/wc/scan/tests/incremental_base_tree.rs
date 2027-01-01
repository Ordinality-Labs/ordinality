use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::*;
use crate::wc::state::{reason, PathState, WcRecord, WcState};
use crate::wc::test_support::{blob, root, setup, write};
use crate::wc::tree::{build_tree, EmptyDirs, TreeCache};

struct CountingTreeStore<'a> {
    inner: &'a dyn ObjectStore,
    tree_gets: RefCell<Vec<ObjectId>>,
}

impl CountingTreeStore<'_> {
    fn new(inner: &dyn ObjectStore) -> CountingTreeStore<'_> {
        CountingTreeStore {
            inner,
            tree_gets: RefCell::new(Vec::new()),
        }
    }

    fn tree_get_count(&self) -> usize {
        self.tree_gets.borrow().len()
    }
}

impl ObjectStore for CountingTreeStore<'_> {
    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(bytes)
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

fn file_entry(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

fn set_wc_tree(f: &mut Fixture, entries: &BTreeMap<Vec<u8>, Entry>) -> ObjectId {
    let store = f.repo.store();
    let tree_id = build_tree(store, entries).unwrap();
    let (old_id, change) = current_change(f);
    let change = Change {
        tree: tree_id.clone(),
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
    tree_id
}

#[test]
fn derive_flat_entries_matches_flatten_entries_across_mutations() {
    let f = setup();
    let store = f.repo.store();
    let hash = f.repo.config().hash;

    let empty_tree_id = store
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    let non_tree_dir_target = blob(&f, b"not-a-tree-object");
    let sub_keep = Entry {
        kind: EntryKind::Submodule,
        target: ObjectId::of_encoded(hash, b"sub-keep-v1"),
    };
    let sub_update_v1 = Entry {
        kind: EntryKind::Submodule,
        target: ObjectId::of_encoded(hash, b"sub-update-v1"),
    };
    let sub_update_v2 = Entry {
        kind: EntryKind::Submodule,
        target: ObjectId::of_encoded(hash, b"sub-update-v2"),
    };
    let sub_remove = Entry {
        kind: EntryKind::Submodule,
        target: ObjectId::of_encoded(hash, b"sub-remove-v1"),
    };
    let sub_add = Entry {
        kind: EntryKind::Submodule,
        target: ObjectId::of_encoded(hash, b"sub-add-v1"),
    };
    let conflict_v1 = Entry {
        kind: EntryKind::Conflict,
        target: ObjectId::of_encoded(hash, b"conflict-v1"),
    };
    let conflict_v2 = Entry {
        kind: EntryKind::Conflict,
        target: ObjectId::of_encoded(hash, b"conflict-v2"),
    };
    let unmat_entry = file_entry(&f, b"unmaterialized-v1");
    let pending_wanted = file_entry(&f, b"pending-wanted-v1");
    let pending_disk = blob(&f, b"pending-disk-v1");
    let sym_v1 = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target-a"),
    };
    let sym_v2 = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target-b"),
    };

    let mut prev_map: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    prev_map.insert(b"unchanged.txt".to_vec(), file_entry(&f, b"same"));
    prev_map.insert(b"edited.txt".to_vec(), file_entry(&f, b"before"));
    prev_map.insert(b"deleted.txt".to_vec(), file_entry(&f, b"gone"));
    prev_map.insert(b"link".to_vec(), sym_v1.clone());
    prev_map.insert(b"rename_old/a.txt".to_vec(), file_entry(&f, b"moved-a"));
    prev_map.insert(b"rename_old/sub/b.txt".to_vec(), file_entry(&f, b"moved-b"));
    prev_map.insert(b"file_to_dir".to_vec(), file_entry(&f, b"was-file"));
    prev_map.insert(
        b"dir_to_file/child.txt".to_vec(),
        file_entry(&f, b"was-dir"),
    );
    prev_map.insert(b"sub_keep".to_vec(), sub_keep.clone());
    prev_map.insert(b"sub_update".to_vec(), sub_update_v1.clone());
    prev_map.insert(b"sub_remove".to_vec(), sub_remove.clone());
    prev_map.insert(b"conflict_keep".to_vec(), conflict_v1.clone());
    prev_map.insert(b"unmat.txt".to_vec(), unmat_entry.clone());
    prev_map.insert(b"pending_keep.txt".to_vec(), pending_wanted.clone());

    let prev_tree = build_tree(store, &prev_map).unwrap();

    // Build a synchronized WcState for prev_tree including Unmaterialized,
    // Pending (both wanted: Some and wanted: None), and ConflictWritten records.
    let mut state = WcState::new(1_000);
    for (path, entry) in &prev_map {
        let path_state = if path == b"unmat.txt" {
            PathState::Unmaterialized {
                entry: entry.clone(),
                reason: reason::KIND_MISMATCH.to_vec(),
            }
        } else if path == b"pending_keep.txt" {
            PathState::Pending {
                wanted: Some(entry.clone()),
                disk: pending_disk.clone(),
                reason: reason::READ_ONLY.to_vec(),
            }
        } else if path == b"conflict_keep" {
            PathState::ConflictWritten {
                conflict: entry.target.clone(),
                written: None,
            }
        } else if entry.kind == EntryKind::Submodule {
            PathState::Unmaterialized {
                entry: entry.clone(),
                reason: reason::UNSUPPORTED_KIND.to_vec(),
            }
        } else {
            PathState::Normal(entry.clone())
        };
        state.records.insert(
            path.clone(),
            WcRecord {
                state: path_state,
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        );
    }
    // Pending removal (wanted: None) has no entry in prev_tree.
    state.records.insert(
        b"pending_remove.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: pending_disk,
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let flags = state.summary_flags_from_records(false);
    state.set_base_tree(Some(prev_tree.clone()), flags);
    assert!(state.can_derive_flat_entries(&prev_tree));

    // Construct next_tree with edits, additions, deletions, renames,
    // file<->dir swaps, empty directory, non-expanded directory, conflict,
    // and submodule mutations.
    let mut next_map = prev_map.clone();
    next_map.insert(b"edited.txt".to_vec(), file_entry(&f, b"after"));
    next_map.remove(b"deleted.txt".as_slice());
    next_map.insert(b"added.txt".to_vec(), file_entry(&f, b"brand-new"));
    next_map.insert(b"link".to_vec(), sym_v2);
    next_map.remove(b"rename_old/a.txt".as_slice());
    next_map.remove(b"rename_old/sub/b.txt".as_slice());
    next_map.insert(b"rename_new/a.txt".to_vec(), file_entry(&f, b"moved-a"));
    next_map.insert(b"rename_new/sub/b.txt".to_vec(), file_entry(&f, b"moved-b"));
    next_map.remove(b"file_to_dir".as_slice());
    next_map.insert(
        b"file_to_dir/nested.txt".to_vec(),
        file_entry(&f, b"now-dir"),
    );
    next_map.remove(b"dir_to_file/child.txt".as_slice());
    next_map.insert(b"dir_to_file".to_vec(), file_entry(&f, b"now-file"));
    next_map.insert(b"sub_update".to_vec(), sub_update_v2);
    next_map.remove(b"sub_remove".as_slice());
    next_map.insert(b"sub_add".to_vec(), sub_add);
    next_map.insert(b"conflict_new".to_vec(), conflict_v2);
    next_map.insert(
        b"empty_dir_new".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_tree_id,
        },
    );
    next_map.insert(
        b"opaque_non_tree_dir".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: non_tree_dir_target,
        },
    );

    let next_tree = build_tree(store, &next_map).unwrap();

    let mut diff_cache = TreeCache::new(store);
    let (derived_old, derived_opaque) =
        derive_flat_entries_from_diff(&mut diff_cache, &state, &prev_tree, &next_tree).unwrap();

    let mut flat_cache = TreeCache::new(store);
    let mut expected_old = FlatEntries::new();
    let mut expected_opaque = Vec::new();
    flat_cache
        .flatten_entries(
            &next_tree,
            &mut expected_old,
            Some(&mut expected_opaque),
            EmptyDirs::Keep,
        )
        .unwrap();

    assert_eq!(
        derived_old, expected_old,
        "diff-derived FlatEntries must match flatten_entries byte-for-byte"
    );
    let derived_opaque_set: BTreeSet<Vec<u8>> = derived_opaque.into_iter().collect();
    let expected_opaque_set: BTreeSet<Vec<u8>> = expected_opaque.into_iter().collect();
    assert_eq!(
        derived_opaque_set, expected_opaque_set,
        "diff-derived opaque set must match flatten_entries(EmptyDirs::Keep)"
    );
    assert!(derived_opaque_set.contains(b"sub_keep".as_slice()));
    assert!(derived_opaque_set.contains(b"sub_update".as_slice()));
    assert!(derived_opaque_set.contains(b"sub_add".as_slice()));
    assert!(!derived_opaque_set.contains(b"sub_remove".as_slice()));
    assert!(derived_opaque_set.contains(b"empty_dir_new".as_slice()));
    assert!(derived_opaque_set.contains(b"opaque_non_tree_dir".as_slice()));
}

#[test]
fn stale_base_tree_scan_reads_only_changed_dirs_and_updates_state() {
    let mut f = setup();
    let dir_count: usize = 50;
    let mut entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    for i in 0..dir_count {
        let path = format!("d{i:02}/f.txt");
        let content = format!("v1-{i}");
        write(&f, &path, content.as_bytes());
        entries.insert(path.into_bytes(), file_entry(&f, content.as_bytes()));
    }
    snap(&mut f);
    let (_, prev_change) = current_change(&f);
    let prev_tree = prev_change.tree.clone();
    let saved = WcState::load(&f.repo).unwrap();
    assert_eq!(saved.base_tree, Some(prev_tree));

    // Simulate a colocated Git import advancing Change.tree on a single file
    // while leaving WcState.base_tree pointing at prev_tree.
    entries.insert(b"d17/f.txt".to_vec(), file_entry(&f, b"v2-17"));
    write(&f, "d17/f.txt", b"v2-17");
    let imported_tree = set_wc_tree(&mut f, &entries);

    let counting = CountingTreeStore::new(f.repo.store());
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::FOR_STATUS,
        None,
    )
    .unwrap();
    assert!(scan.changed.is_none());
    assert!(scan.save_state());
    assert_eq!(scan.state.base_tree, Some(imported_tree.clone()));
    assert!(
        counting.tree_get_count() <= 4,
        "single-file stale base_tree scan must decode O(changed_dirs) trees, got {}",
        counting.tree_get_count()
    );
    let retained = scan.snapshot_tree.as_ref().unwrap();
    let retained_entries = retained.entries.as_ref().unwrap();
    assert_eq!(retained_entries.len(), dir_count);
    assert_eq!(
        retained_entries.get(b"d17/f.txt".as_slice()),
        entries.get(b"d17/f.txt".as_slice())
    );

    record_scan(&f.repo, &mut f.idx, &f.device, scan).unwrap();
    let after_save = WcState::load(&f.repo).unwrap();
    assert_eq!(after_save.base_tree, Some(imported_tree));

    // Next scan hits the synchronized state fast path and decodes zero trees.
    let zero_store = CountingTreeStore::new(f.repo.store());
    let clean =
        scan_revision_with_store(&f.repo, &f.idx, &[], &zero_store, GitWcRules::default()).unwrap();
    assert!(clean.changed.is_none());
    assert_eq!(zero_store.tree_get_count(), 0);

    // Dirty working-copy file combined with stale base_tree also stays O(changed_dirs).
    entries.insert(b"d42/f.txt".to_vec(), file_entry(&f, b"v2-42"));
    write(&f, "d42/f.txt", b"v2-42");
    let _imported_tree_2 = set_wc_tree(&mut f, &entries);
    write(&f, "d03/f.txt", b"dirty-on-disk");

    let dirty_store = CountingTreeStore::new(f.repo.store());
    let dirty_scan = scan_revision_with_store_and_rules_inner(
        &f.repo,
        &f.idx,
        &[],
        &[],
        &[],
        &dirty_store,
        ScanTimestamp::Now,
        GitWcRules::default(),
        None,
        false,
        SnapshotRetention::FOR_STATUS,
        None,
    )
    .unwrap();
    assert!(dirty_scan.changed.is_some());
    assert!(
        dirty_store.tree_get_count() <= 10,
        "dirty stale base_tree scan must stay O(changed_dirs), got {}",
        dirty_store.tree_get_count()
    );
    record_scan(&f.repo, &mut f.idx, &f.device, dirty_scan).unwrap();
    let final_tree = tree(&f);
    assert_eq!(final_tree.get("d42/f.txt"), Some(&file("v2-42")));
    assert_eq!(final_tree.get("d03/f.txt"), Some(&file("dirty-on-disk")));
}

#[test]
fn stale_base_tree_empty_dir_addition_recomputes_summary_flags() {
    let mut f = setup();
    let mut entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    for i in 0..20usize {
        let path = format!("d{i:02}/f.txt");
        write(&f, &path, b"data");
        entries.insert(path.into_bytes(), file_entry(&f, b"data"));
    }
    snap(&mut f);
    assert!(!WcState::load(&f.repo).unwrap().has_empty_dirs());

    let empty_tree_id = f
        .repo
        .store()
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    entries.insert(
        b"empty_added".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_tree_id,
        },
    );
    fs::create_dir_all(root(&f).join("empty_added")).unwrap();
    let new_tree = set_wc_tree(&mut f, &entries);

    let counting = CountingTreeStore::new(f.repo.store());
    let scan = scan_revision_with_store_and_rules_inner(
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
        SnapshotRetention::FOR_STATUS,
        None,
    )
    .unwrap();
    assert!(scan.changed.is_none());
    assert!(
        counting.tree_get_count() <= 4,
        "expected O(changed_dirs) tree reads, got {}",
        counting.tree_get_count()
    );
    assert!(scan
        .snapshot_tree
        .as_ref()
        .unwrap()
        .entries
        .as_ref()
        .unwrap()
        .contains_key(b"empty_added".as_slice()));
    record_scan(&f.repo, &mut f.idx, &f.device, scan).unwrap();
    let persisted = WcState::load(&f.repo).unwrap();
    assert_eq!(persisted.base_tree, Some(new_tree));
    assert!(
        persisted.has_empty_dirs(),
        "recomputed summary_flags must set FLAG_HAS_EMPTY_DIRS"
    );
}

#[test]
fn missing_base_tree_or_empty_dirs_flag_falls_back_to_flatten() {
    let mut f = setup();
    let dir_count: usize = 25;
    let mut entries: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    for i in 0..dir_count {
        let path = format!("d{i:02}/f.txt");
        let content = format!("v1-{i}");
        write(&f, &path, content.as_bytes());
        entries.insert(path.into_bytes(), file_entry(&f, content.as_bytes()));
    }
    snap(&mut f);
    let (_, prev_change) = current_change(&f);
    let prev_tree = prev_change.tree.clone();

    entries.insert(b"d05/f.txt".to_vec(), file_entry(&f, b"v2"));
    write(&f, "d05/f.txt", b"v2");
    let _next_tree = set_wc_tree(&mut f, &entries);

    // 1. Missing base_tree (None) falls back to flatten_entries.
    let mut legacy = WcState::load(&f.repo).unwrap();
    legacy.set_base_tree(None, 0);
    legacy.save(&f.repo).unwrap();
    let legacy_store = CountingTreeStore::new(f.repo.store());
    let legacy_scan =
        scan_revision_with_store(&f.repo, &f.idx, &[], &legacy_store, GitWcRules::default())
            .unwrap();
    assert!(legacy_scan.changed.is_none());
    assert!(
        legacy_store.tree_get_count() > dir_count,
        "missing base_tree must fall back to full flatten, got {} tree reads",
        legacy_store.tree_get_count()
    );

    // 2. FLAG_HAS_EMPTY_DIRS set on stale base_tree falls back to flatten_entries.
    let mut with_empty_flag = WcState::load(&f.repo).unwrap();
    let flags = with_empty_flag.summary_flags_from_records(true);
    with_empty_flag.set_base_tree(Some(prev_tree), flags);
    assert!(with_empty_flag.has_empty_dirs());
    with_empty_flag.save(&f.repo).unwrap();

    let flag_store = CountingTreeStore::new(f.repo.store());
    let flag_scan =
        scan_revision_with_store(&f.repo, &f.idx, &[], &flag_store, GitWcRules::default()).unwrap();
    assert!(flag_scan.changed.is_none());
    assert!(
        flag_store.tree_get_count() > dir_count,
        "FLAG_HAS_EMPTY_DIRS must force fallback to full flatten, got {} tree reads",
        flag_store.tree_get_count()
    );
}

#[test]
fn dirty_scan_finalization_and_flat_entry_check_avoid_full_record_scans() {
    use pqvcs_cli_core::wc::state::{
        flat_entries_record_scan_count, reset_flat_entries_record_scan_count,
        reset_summary_full_scan_count, summary_full_scan_count,
    };

    let mut f = setup();
    for i in 0..40usize {
        write(&f, &format!("d{i:02}/file.txt"), b"initial");
    }
    snap(&mut f);

    // Edit one tracked file and add one new clean file.
    write(&f, "d05/file.txt", b"edited");
    write(&f, "d05/added.txt", b"added");

    reset_summary_full_scan_count();
    reset_flat_entries_record_scan_count();
    snap(&mut f);

    assert_eq!(
        summary_full_scan_count(),
        0,
        "dirty scan on a clean synchronized repo must update summary_flags incrementally"
    );
    assert_eq!(
        flat_entries_record_scan_count(),
        0,
        "can_derive_flat_entries must short-circuit in O(1) on a clean synchronized repo"
    );

    let persisted = WcState::load(&f.repo).unwrap();
    assert_eq!(
        persisted.summary_flags,
        persisted.summary_flags_from_records(false)
    );
}
