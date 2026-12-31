use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{
    Conflict, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree, TreeEntry,
};
use pqvcs_kernel::store::ObjectStore;

use super::tests::CountingStore;
use super::{merge_trees_deterministic, merge_trees_with_resolution_cache, TreeCache};
use crate::wc::resolution_cache::{CachedResolution, ResolutionCache};
use crate::wc::state::Entry;

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir_path = std::env::temp_dir().join(format!(
        "ord-{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir_path).unwrap();
    dir_path
}

fn store_blob<S: ObjectStore>(
    store: &CountingStore<S>,
    content: &[u8],
) -> pqvcs_kernel::hash::ObjectId {
    store_file(
        store.inner(),
        HashAlgorithm::Sha384,
        content,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn store_tree_entries<S: ObjectStore>(
    store: &CountingStore<S>,
    entries: Vec<TreeEntry>,
) -> pqvcs_kernel::hash::ObjectId {
    store
        .inner()
        .put(&Tree::new(entries).unwrap().encode().unwrap())
        .unwrap()
}

#[test]
fn cached_directory_replay_reports_nested_conflicts_and_keeps_summary_consistent() {
    let dir_path = unique_temp_dir("cached-dir-conflict-test");
    let store = CountingStore::memory(HashAlgorithm::Sha384);

    let nested_conflict = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, store_blob(&store, b"ours\n")),
        other: ConflictSide::entry(EntryKind::File, store_blob(&store, b"theirs\n")),
    };
    let nested_conflict_id = store
        .inner()
        .put(&nested_conflict.encode().unwrap())
        .unwrap();
    let conflicted_dir = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"nested.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: nested_conflict_id,
        }],
    );

    let file_id = store_blob(&store, b"file-side\n");
    let base_root = store.inner().put(&Tree::empty().encode().unwrap()).unwrap();
    let ours_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"item".to_vec(),
            kind: EntryKind::Directory,
            target: conflicted_dir.clone(),
        }],
    );
    let theirs_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"item".to_vec(),
            kind: EntryKind::File,
            target: file_id.clone(),
        }],
    );

    let res_cache = ResolutionCache::open(&dir_path);
    let collision = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::absent()],
        adds: vec![
            ConflictSide::entry(EntryKind::Directory, conflicted_dir.clone()),
            ConflictSide::entry(EntryKind::File, file_id),
        ],
    };
    res_cache
        .record(
            &collision,
            Some(b"item"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::Directory,
                target: conflicted_dir.clone(),
            }),
            SystemClock.now(),
        )
        .unwrap();

    // 1. Cold TreeCache: replaying the cached conflicted directory reports nested conflict paths.
    let mut cold_cache = TreeCache::new(&store);
    let res = merge_trees_with_resolution_cache(
        &mut cold_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Rebase,
        Some(&res_cache),
    )
    .unwrap();
    assert_eq!(res.auto_resolved, vec![b"item".to_vec()]);
    assert_eq!(res.conflicts, vec![b"item/nested.txt".to_vec()]);
    assert!(cold_cache.is_conflicted_subtree(&conflicted_dir));
    assert!(cold_cache.is_conflicted_subtree(&res.tree));

    // 2. Pre-warmed TreeCache where `conflicted_dir` is already cached as Conflicted:
    //    TreeMergeResult.conflicts must still contain all nested conflict paths.
    let mut warm_cache = TreeCache::new(&store);
    assert!(warm_cache.has_conflict(&conflicted_dir).unwrap());
    assert!(warm_cache.is_conflicted_subtree(&conflicted_dir));
    let warm_res = merge_trees_with_resolution_cache(
        &mut warm_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Rebase,
        Some(&res_cache),
    )
    .unwrap();
    assert_eq!(warm_res.auto_resolved, vec![b"item".to_vec()]);
    assert_eq!(warm_res.conflicts, vec![b"item/nested.txt".to_vec()]);
    assert!(warm_cache.is_conflicted_subtree(&warm_res.tree));

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[test]
fn cached_directory_replay_enforces_tree_budget() {
    let dir_path = unique_temp_dir("cached-dir-budget-test");
    let store = CountingStore::memory(HashAlgorithm::Sha384);

    // Build a 20-level binary shared clean DAG (> 1,000,000 entries) to exceed TreeBudget.
    let mut entry_bomb = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"ok.txt".to_vec(),
            kind: EntryKind::File,
            target: store_blob(&store, b"ok\n"),
        }],
    );
    for _ in 0..20 {
        entry_bomb = store_tree_entries(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: entry_bomb.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: entry_bomb,
                },
            ],
        );
    }

    let small_dir = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"small.txt".to_vec(),
            kind: EntryKind::File,
            target: store_blob(&store, b"small\n"),
        }],
    );
    let file_id = store_blob(&store, b"file-side\n");
    let base_root = store.inner().put(&Tree::empty().encode().unwrap()).unwrap();
    let ours_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"item".to_vec(),
            kind: EntryKind::Directory,
            target: small_dir.clone(),
        }],
    );
    let theirs_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"item".to_vec(),
            kind: EntryKind::File,
            target: file_id.clone(),
        }],
    );

    let res_cache = ResolutionCache::open(&dir_path);
    let collision = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::absent()],
        adds: vec![
            ConflictSide::entry(EntryKind::Directory, small_dir),
            ConflictSide::entry(EntryKind::File, file_id),
        ],
    };
    res_cache
        .record(
            &collision,
            Some(b"item"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::Directory,
                target: entry_bomb,
            }),
            SystemClock.now(),
        )
        .unwrap();

    let mut cache = TreeCache::new(&store);
    let err = merge_trees_with_resolution_cache(
        &mut cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Rebase,
        Some(&res_cache),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("entry limit"),
        "expected TreeBudget entry limit error, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[test]
fn algebraic_cancellation_to_conflicted_directory_reports_nested_conflicts() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);

    let file_a = store_blob(&store, b"a\n");
    let file_b = store_blob(&store, b"b\n");
    let nested_conflict = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, store_blob(&store, b"c1\n")),
        other: ConflictSide::entry(EntryKind::File, store_blob(&store, b"c2\n")),
    };
    let nested_conflict_id = store
        .inner()
        .put(&nested_conflict.encode().unwrap())
        .unwrap();
    let conflicted_dir = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"deep.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: nested_conflict_id,
        }],
    );

    // base = file_a, ours = MultiConflict(bases=[file_b], adds=[file_a, conflicted_dir]),
    // theirs = file_b.
    // All three sides classify as Leaf, so `resolve_entry_step` delegates to
    // `merge_leaf_entries`, where `compose_exprs` cancels `file_a` and `file_b`
    // and emits `EntryKind::Directory(conflicted_dir)`.
    let ours_mc = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::entry(EntryKind::File, file_b.clone())],
        adds: vec![
            ConflictSide::entry(EntryKind::File, file_a.clone()),
            ConflictSide::entry(EntryKind::Directory, conflicted_dir.clone()),
        ],
    };
    let ours_mc_id = store
        .inner()
        .put(&ours_mc.encode_minimal().unwrap())
        .unwrap();

    let base_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"pkg".to_vec(),
            kind: EntryKind::File,
            target: file_a,
        }],
    );
    let ours_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"pkg".to_vec(),
            kind: EntryKind::Conflict,
            target: ours_mc_id,
        }],
    );
    let theirs_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"pkg".to_vec(),
            kind: EntryKind::File,
            target: file_b,
        }],
    );

    let mut cache = TreeCache::new(&store);
    let res = merge_trees_with_resolution_cache(
        &mut cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Merge,
        None,
    )
    .unwrap();
    assert_eq!(res.conflicts, vec![b"pkg/deep.txt".to_vec()]);
    assert!(cache.is_conflicted_subtree(&conflicted_dir));
    assert!(cache.is_conflicted_subtree(&res.tree));
}

#[test]
fn cached_clean_directory_replay_records_clean_merge_subtree_summary() {
    let dir_path = unique_temp_dir("cached-dir-clean-summary-test");
    let store = CountingStore::memory(HashAlgorithm::Sha384);

    let clean_dir = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"ok.txt".to_vec(),
            kind: EntryKind::File,
            target: store_blob(&store, b"clean\n"),
        }],
    );
    let file_id = store_blob(&store, b"file-side\n");
    let base_root = store.inner().put(&Tree::empty().encode().unwrap()).unwrap();
    let ours_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"item".to_vec(),
            kind: EntryKind::Directory,
            target: clean_dir.clone(),
        }],
    );
    let theirs_root = store_tree_entries(
        &store,
        vec![TreeEntry {
            name: b"item".to_vec(),
            kind: EntryKind::File,
            target: file_id.clone(),
        }],
    );

    let res_cache = ResolutionCache::open(&dir_path);
    let collision = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide::absent()],
        adds: vec![
            ConflictSide::entry(EntryKind::Directory, clean_dir.clone()),
            ConflictSide::entry(EntryKind::File, file_id),
        ],
    };
    res_cache
        .record(
            &collision,
            Some(b"item"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::Directory,
                target: clean_dir.clone(),
            }),
            SystemClock.now(),
        )
        .unwrap();

    let mut cache = TreeCache::new(&store);
    let res = merge_trees_with_resolution_cache(
        &mut cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Rebase,
        Some(&res_cache),
    )
    .unwrap();
    assert_eq!(res.auto_resolved, vec![b"item".to_vec()]);
    assert!(res.conflicts.is_empty());
    // Both `clean_dir` and the merged root tree must be recorded as Clean rather than
    // downgraded to Unknown by MergeSubtreeSummary::record_entry.
    assert!(cache.cached_clean_subtree_stats(&clean_dir).is_some());
    assert!(cache.cached_clean_subtree_stats(&res.tree).is_some());

    // Subsequent fast-forward merge using the warm cache requires zero store.get calls.
    store.reset();
    let ff = merge_trees_deterministic(
        &mut cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &res.tree,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(ff.tree, res.tree);
    assert!(ff.conflicts.is_empty());
    assert_eq!(store.get_count(), 0);

    let _ = std::fs::remove_dir_all(&dir_path);
}
