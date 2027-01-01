use std::collections::BTreeMap;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{build_tree, flatten, EmptyDirs, TreeCache, TreeStatsIndex};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, MultiConflict, Tree, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;

use super::{blob, current_change, setup, snap, write};

fn store_change(
    f: &Fixture,
    id: ChangeId,
    parents: Vec<ObjectId>,
    entries: &[(&str, &str)],
    desc: &str,
) -> (ObjectId, ObjectId) {
    let mut flat = BTreeMap::new();
    for (path, body) in entries {
        flat.insert(
            path.as_bytes().to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(f, body.as_bytes()),
            },
        );
    }
    let tree_id = build_tree(f.repo.store(), &flat).unwrap();
    let (_, cur) = current_change(f);
    let change = Change {
        id,
        parents,
        predecessors: vec![],
        tree: tree_id.clone(),
        description: desc.as_bytes().to_vec(),
        time: cur.time,
    };
    let rev_id = f.repo.store().put(&change.encode().unwrap()).unwrap();
    (rev_id, tree_id)
}

fn last_op_record(f: &Fixture) -> LocalOperationRecord {
    let pos = f.idx.ops().last().unwrap().position;
    f.idx.operation(pos).unwrap()
}

fn read_change_entries(f: &Fixture, rev_id: &ObjectId) -> BTreeMap<String, Entry> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev_id).unwrap()).unwrap();
    let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(
        store,
        &root,
        &mut flat,
        Some(&mut Vec::new()),
        EmptyDirs::Omit,
    )
    .unwrap();
    flat.into_iter()
        .map(|(p, e)| (String::from_utf8(p).unwrap(), e))
        .collect()
}

#[test]
fn mid_stack_snapshot_replays_descendants_preserves_conflicts_and_remaps_branches() {
    let mut f = setup();

    let (base_id, _) = store_change(
        &f,
        ChangeId::random().unwrap(),
        vec![],
        &[("a.txt", "base-a\n"), ("b.txt", "base-b\n")],
        "base",
    );
    let mid_change_id = ChangeId::random().unwrap();
    let (mid_id, mid_tree) = store_change(
        &f,
        mid_change_id,
        vec![base_id.clone()],
        &[("a.txt", "mid-a\n"), ("b.txt", "base-b\n")],
        "mid",
    );
    let clean_child_change_id = ChangeId::random().unwrap();
    let (clean_child_id, _) = store_change(
        &f,
        clean_child_change_id,
        vec![mid_id.clone()],
        &[
            ("a.txt", "mid-a\n"),
            ("b.txt", "child-b\n"),
            ("c.txt", "only-in-child\n"),
        ],
        "clean child",
    );
    let conflict_tip_change_id = ChangeId::random().unwrap();
    let (conflict_tip_id, _) = store_change(
        &f,
        conflict_tip_change_id,
        vec![clean_child_id.clone()],
        &[
            ("a.txt", "tip-a-edit\n"),
            ("b.txt", "child-b\n"),
            ("c.txt", "only-in-child\n"),
        ],
        "conflict tip",
    );

    // Position `@` directly on `mid_id` with `main` pointing at `conflict_tip_id`.
    let view = View::new(
        mid_id.clone(),
        vec![(b"main".to_vec(), conflict_tip_id.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SWITCH,
        &view,
        &[],
        None,
    )
    .unwrap();

    // Populate disk + WcState to match `mid_tree`.
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    crate::wc::checkout::checkout(&f.repo, &mut f.idx, &f.device, &empty_tree, &mid_tree).unwrap();

    // Edit `a.txt` on disk while `@` is mid-stack on `mid_id`.
    write(&f, "a.txt", b"mid-a-updated\n");
    let ops_before = f.idx.ops().len();

    let report = snap(&mut f);
    assert!(report.op.is_some(), "snapshot must detect the edit");

    // Must record a single SNAPSHOT op containing all 3 rewritten revisions.
    let ops_after = f.idx.ops().len();
    assert_eq!(ops_after, ops_before.saturating_add(1));
    let last_op = f.idx.ops().last().unwrap();
    assert_eq!(last_op.op_type, op_type::SNAPSHOT);
    let op_rec = last_op_record(&f);
    // outputs[0] is the new View ID, followed by the 3 created revisions (mid', clean_child', conflict_tip').
    assert_eq!(op_rec.outputs.len(), 4);

    let new_view =
        View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let new_mid_id = new_view.working_copy.clone();
    assert_ne!(new_mid_id, mid_id);

    // `mid` preserved its Change_ID and recorded `mid_id` as predecessor.
    let new_mid = Change::decode(&f.repo.store().get(&new_mid_id).unwrap()).unwrap();
    assert_eq!(new_mid.id, mid_change_id);
    assert_eq!(new_mid.predecessors, vec![mid_id]);

    // Branch `main` was remapped to the replayed `conflict_tip_id`.
    let main_tip_id = new_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .map(|(_, target)| target.clone())
        .unwrap();
    assert_ne!(main_tip_id, conflict_tip_id);

    let new_tip = Change::decode(&f.repo.store().get(&main_tip_id).unwrap()).unwrap();
    assert_eq!(new_tip.id, conflict_tip_change_id);
    assert_eq!(new_tip.predecessors, vec![conflict_tip_id]);

    // Parent of `new_tip` is the replayed `clean_child`.
    let new_child_id = new_tip.parents.first().unwrap().clone();
    let new_child = Change::decode(&f.repo.store().get(&new_child_id).unwrap()).unwrap();
    assert_eq!(new_child.id, clean_child_change_id);
    assert_eq!(new_child.parents, vec![new_mid_id]);

    // Clean child got `a.txt = "mid-a-updated\n"` while keeping its own `b.txt` and `c.txt`.
    let child_entries = read_change_entries(&f, &new_child_id);
    let child_a = read_file(f.repo.store(), &child_entries.get("a.txt").unwrap().target).unwrap();
    let child_b = read_file(f.repo.store(), &child_entries.get("b.txt").unwrap().target).unwrap();
    assert_eq!(child_a, b"mid-a-updated\n");
    assert_eq!(child_b, b"child-b\n");
    assert!(child_entries.contains_key("c.txt"));

    // Conflict tip preserved a conflict on `a.txt` instead of failing.
    let tip_entries = read_change_entries(&f, &main_tip_id);
    let tip_a = tip_entries.get("a.txt").unwrap();
    assert_eq!(tip_a.kind, EntryKind::Conflict);
    let mc = MultiConflict::decode_any(&f.repo.store().get(&tip_a.target).unwrap()).unwrap();
    assert_eq!(mc.adds.len(), 2);
}

#[test]
fn leaf_working_copy_snapshot_takes_single_revision_fast_path() {
    let mut f = setup();
    write(&f, "leaf.txt", b"hello\n");
    let ops_before = f.idx.ops().len();
    let report = snap(&mut f);
    assert!(report.op.is_some());
    assert_eq!(f.idx.ops().len(), ops_before.saturating_add(1));
    let last_op = f.idx.ops().last().unwrap();
    assert_eq!(last_op.op_type, op_type::SNAPSHOT);
    let op_rec = last_op_record(&f);
    // outputs[0] is the new View ID, followed by the single new leaf working-copy revision.
    assert_eq!(op_rec.outputs.len(), 2);
}

#[test]
fn dirty_leaf_scan_with_deep_multi_ref_history_does_zero_historical_change_reads() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use pqvcs_cli_core::commit_graph::CommitGraphCache;
    use pqvcs_kernel::KernelError;

    struct CountingStore<'a, S: ObjectStore + ?Sized> {
        inner: &'a S,
        gets: AtomicUsize,
        read_ids: Mutex<Vec<ObjectId>>,
    }

    impl<S: ObjectStore + ?Sized> ObjectStore for CountingStore<'_, S> {
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            self.read_ids.lock().unwrap().push(id.clone());
            self.inner.get(id)
        }

        fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(bytes)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    const HISTORY_DEPTH: usize = 2_000;

    let mut f = setup();
    let (init_rev, init_change) = current_change(&f);
    let empty_tree = init_change.tree.clone();

    // Build 2,000 historical commits with multiple older branches and release tags.
    let mut prev = init_rev;
    let mut historical_ids = std::collections::HashSet::new();
    let mut branches = Vec::new();
    let mut tags = Vec::new();
    for seq in 1..=HISTORY_DEPTH {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![prev],
            predecessors: Vec::new(),
            tree: empty_tree.clone(),
            description: format!("hist {seq}").into_bytes(),
            time: seq as u64,
        };
        prev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        historical_ids.insert(prev.clone());
        if seq % 250 == 0 {
            tags.push((format!("v{seq}").into_bytes(), prev.clone()));
            let side = Change {
                id: ChangeId::random().unwrap(),
                parents: vec![prev.clone()],
                predecessors: Vec::new(),
                tree: empty_tree.clone(),
                description: format!("side {seq}").into_bytes(),
                time: (seq + 10_000) as u64,
            };
            let side_id = f.repo.store().put(&side.encode().unwrap()).unwrap();
            historical_ids.insert(side_id.clone());
            branches.push((format!("branch-{seq}").into_bytes(), side_id));
        }
    }

    // Create a leaf `@` above the trunk tip, plus a `main` branch at trunk tip.
    let leaf_wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev.clone()],
        predecessors: Vec::new(),
        tree: empty_tree,
        description: Vec::new(),
        time: 50_000,
    };
    let leaf_wc_id = f
        .repo
        .store()
        .put(&leaf_wc_change.encode().unwrap())
        .unwrap();
    branches.push((b"main".to_vec(), prev));
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    tags.sort_by(|a, b| a.0.cmp(&b.0));

    let view = View::new_with_workspaces(leaf_wc_id.clone(), branches, tags, Vec::new()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SWITCH,
        &view,
        &[],
        None,
    )
    .unwrap();
    assert!(
        CommitGraphCache::path(&f.repo).is_file(),
        "committed mutation must persist .ord/commit-graph.cache"
    );

    // Dirty the working copy and run a scan through a counting ObjectStore.
    write(&f, "dirty.txt", b"new content\n");
    let counting = CountingStore {
        inner: f.repo.store(),
        gets: AtomicUsize::new(0),
        read_ids: Mutex::new(Vec::new()),
    };

    let scan = crate::wc::scan::scan_revision_with_store(
        &f.repo,
        &f.idx,
        &[],
        &counting,
        pqvcs_cli_core::wc::GitWcRules::default(),
    )
    .unwrap();
    assert!(
        scan.changed.is_some(),
        "dirty working-copy scan must produce a changed view"
    );
    assert_eq!(
        scan.created_revisions().len(),
        1,
        "leaf-@ dirty scan must take the single-revision fast path"
    );

    let read_ids = counting.read_ids.lock().unwrap();
    let historical_reads: Vec<&ObjectId> = read_ids
        .iter()
        .filter(|id| historical_ids.contains(*id))
        .collect();
    assert!(
        historical_reads.is_empty(),
        "leaf-@ dirty scan must perform 0 historical Change reads, but read {} historical objects",
        historical_reads.len()
    );
    assert!(
        counting.gets.load(Ordering::Relaxed) <= 8,
        "leaf-@ dirty scan must perform O(1) store reads, got {}",
        counting.gets.load(Ordering::Relaxed)
    );
}

#[test]
fn replay_uses_warmed_tree_cache_hits_conflict_summaries_and_persists_records() {
    let mut f = setup();

    let (base_id, _) = store_change(
        &f,
        ChangeId::random().unwrap(),
        vec![],
        &[
            ("a.txt", "base-a\n"),
            ("unchanged/deep/file.txt", "keep-me\n"),
        ],
        "base",
    );
    let mid_change_id = ChangeId::random().unwrap();
    let (mid_id, mid_tree) = store_change(
        &f,
        mid_change_id,
        vec![base_id],
        &[
            ("a.txt", "mid-a\n"),
            ("unchanged/deep/file.txt", "keep-me\n"),
        ],
        "mid",
    );
    let (child_id, child_tree) = store_change(
        &f,
        ChangeId::random().unwrap(),
        vec![mid_id.clone()],
        &[
            ("a.txt", "mid-a\n"),
            ("child.txt", "child-only\n"),
            ("unchanged/deep/file.txt", "keep-me\n"),
        ],
        "child",
    );

    // Find the `unchanged` subtree ObjectId and pre-warm `.ord/tree-stats.cache`
    // with its verified Clean conflict summary.
    let child_root = Tree::decode(&f.repo.store().get(&child_tree).unwrap()).unwrap();
    let unchanged_dir_id = child_root
        .entries()
        .iter()
        .find(|e| e.name == b"unchanged")
        .unwrap()
        .target
        .clone();
    {
        let mut warm = TreeCache::new(f.repo.store());
        assert!(!warm.has_conflict(&unchanged_dir_id).unwrap());
        assert!(warm.cached_clean_subtree_stats(&unchanged_dir_id).is_some());
        warm.persist_local_stats(&f.repo);
    }

    // 1. Direct test of `store_changed_view_with_replay`:
    // Seed a TreeCache from `.ord/tree-stats.cache` (clean, zero dirty keys),
    // run replay, and confirm it hits the pre-seeded Clean summary for
    // `unchanged/` so the replayed child root is recorded as Clean and dirty.
    let view = View::new(mid_id.clone(), vec![(b"main".to_vec(), child_id)]).unwrap();
    let mid_change = Change::decode(&f.repo.store().get(&mid_id).unwrap()).unwrap();
    let (_, new_mid_tree) = store_change(
        &f,
        mid_change_id,
        mid_change.parents.clone(),
        &[
            ("a.txt", "mid-a-direct\n"),
            ("unchanged/deep/file.txt", "keep-me\n"),
        ],
        "mid-direct",
    );
    let mut caller_cache = TreeCache::new(f.repo.store());
    caller_cache.load_local_stats(&f.repo);
    assert!(
        caller_cache.take_dirty_records().is_empty(),
        "load_local_stats must leave dirty key set empty"
    );
    assert!(
        caller_cache
            .cached_clean_subtree_stats(&unchanged_dir_id)
            .is_some(),
        "caller_cache must have pre-seeded Clean summary for unchanged/"
    );

    let stored = crate::wc::scan::replay::store_changed_view_with_replay(
        &f.repo,
        &mut caller_cache,
        &view,
        &mid_id,
        &mid_change,
        new_mid_tree,
        Some(mid_change.time),
    )
    .unwrap();
    let replayed_child_id = stored
        .view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .map(|(_, tip)| tip.clone())
        .unwrap();
    let replayed_child = Change::decode(&f.repo.store().get(&replayed_child_id).unwrap()).unwrap();
    assert!(
        caller_cache
            .cached_clean_subtree_stats(&replayed_child.tree)
            .is_some(),
        "replay using caller's warmed TreeCache must hit pre-seeded Clean summary and mark replayed child root Clean"
    );
    let dirty_records = caller_cache.take_dirty_records();
    assert!(
        dirty_records
            .iter()
            .any(|(id, _)| id == &replayed_child.tree),
        "replayed child root must be recorded in dirty records for persistence"
    );

    // 2. End-to-end mid-stack `snap` persists replay stats and Clean conflict state
    // to `.ord/tree-stats.cache`.
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SWITCH,
        &view,
        &[],
        None,
    )
    .unwrap();
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    crate::wc::checkout::checkout(&f.repo, &mut f.idx, &f.device, &empty_tree, &mid_tree).unwrap();

    write(&f, "a.txt", b"mid-a-snap\n");
    let report = snap(&mut f);
    assert!(report.op.is_some());

    let snap_view =
        View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let snap_child_id = snap_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .map(|(_, tip)| tip.clone())
        .unwrap();
    let snap_child = Change::decode(&f.repo.store().get(&snap_child_id).unwrap()).unwrap();

    let mut persisted_index = TreeStatsIndex::load(&f.repo);
    assert!(
        persisted_index.get(&snap_child.tree).is_some(),
        "replayed child tree stats must be persisted to .ord/tree-stats.cache"
    );
    let mut fresh_cache = TreeCache::new(f.repo.store());
    fresh_cache.load_local_stats(&f.repo);
    assert!(
        fresh_cache
            .cached_clean_subtree_stats(&snap_child.tree)
            .is_some(),
        "replayed child Clean conflict state must persist to .ord/tree-stats.cache across commands"
    );
}
