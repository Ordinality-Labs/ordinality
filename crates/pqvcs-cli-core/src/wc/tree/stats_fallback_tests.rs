use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::tests::{put_tree, CountingStore};
use super::{
    build_tree, validate_ord_tree_budget_cached, ConflictState, EmptyDirs, Entry,
    SubtreeConflictSummary, TreeBudget, TreeCache, TreeStats, TreeStatsIndex, MAX_DEPTH,
};

fn put_blob(store: &MemoryStore, content: &[u8]) -> pqvcs_kernel::hash::ObjectId {
    let blob = Blob {
        content: content.to_vec(),
    };
    store.put(&blob.encode().unwrap()).unwrap()
}

#[test]
fn borrowed_stats_fallback_serves_stats_and_conflicts_without_mutating_or_marking_dirty() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat = BTreeMap::new();
    for dir in ["alpha", "beta"] {
        for i in 0..3u8 {
            let path = format!("{dir}/f{i}.txt").into_bytes();
            flat.insert(
                path,
                Entry {
                    kind: EntryKind::File,
                    target: put_blob(&store, &[i]),
                },
            );
        }
    }
    let clean_root = build_tree(&store, &flat).unwrap();

    let conflict_id = put_tree(
        &store,
        vec![TreeEntry {
            name: b"c.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: put_blob(&store, b"conflict"),
        }],
    );

    // Populate a TreeStatsIndex with both clean and conflicted entries.
    let mut seeder = TreeCache::new(&store);
    assert!(!seeder.has_conflict(&clean_root).unwrap());
    let clean_stats = seeder.cached_root_stats(&clean_root).unwrap();
    let conflict_stats = TreeStats::from_parts(1, 5, 0);

    let mut index = TreeStatsIndex::new(64);
    index.insert_with_conflict(clean_root.clone(), clean_stats, ConflictState::Clean);
    index.insert_with_conflict(
        conflict_id.clone(),
        conflict_stats,
        ConflictState::Conflicted,
    );

    // Attach the borrowed index to a fresh TreeCache backed by CountingStore.
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting).with_stats_fallback(&index);

    // Stats and conflict lookups hit the borrowed index in O(1) with zero store reads.
    assert_eq!(cache.cached_root_stats(&clean_root), Some(clean_stats));
    assert_eq!(
        cache.cached_clean_subtree_stats(&clean_root),
        Some(clean_stats)
    );
    assert!(cache.is_clean_conflict_summary(&clean_root));
    assert!(!cache.has_conflict(&clean_root).unwrap());
    validate_ord_tree_budget_cached(&mut cache, &clean_root, b"").unwrap();
    assert!(cache
        .dir_entry_has_leaf(&clean_root, 1, EmptyDirs::Keep, &mut TreeBudget::default())
        .unwrap());

    assert_eq!(cache.cached_root_stats(&conflict_id), Some(conflict_stats));
    assert!(cache.is_conflicted_subtree(&conflict_id));
    assert!(cache.has_conflict(&conflict_id).unwrap());

    assert_eq!(
        counting.get_ids().len(),
        0,
        "borrowed fallback hits must not read from ObjectStore"
    );
    assert!(
        cache.take_dirty_records().is_empty(),
        "borrowed fallback lookups must never mark keys dirty"
    );
    assert_eq!(cache.stats.len(), 0);
    assert_eq!(cache.conflict_summaries.len(), 0);

    // Local LRU entries take precedence over borrowed fallback entries.
    let local_override = TreeStats::from_parts(99, 999, 1);
    cache.seed_stats(clean_root.clone(), local_override);
    assert_eq!(cache.cached_root_stats(&clean_root), Some(local_override));

    // Explicit local None (opaque non-tree) shadows borrowed fallback.
    cache.stats.insert(conflict_id.clone(), None);
    assert_eq!(cache.cached_root_stats(&conflict_id), None);
    assert_eq!(
        cache.conflict_summary(&conflict_id),
        Some(SubtreeConflictSummary::Conflicted)
    );
}

#[test]
fn leaf_count_reuses_bounded_cache_across_calls_for_shared_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat1 = BTreeMap::new();
    for dir in ["shared_a", "shared_b", "changed"] {
        for sub in ["s0", "s1"] {
            for f in 0..3u8 {
                let path = format!("{dir}/{sub}/f{f}.txt").into_bytes();
                flat1.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: put_blob(&store, &[f]),
                    },
                );
            }
        }
    }
    let root1 = build_tree(&store, &flat1).unwrap();

    let mut flat2 = flat1.clone();
    flat2.insert(
        b"changed/s0/extra.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: put_blob(&store, b"extra"),
        },
    );
    let root2 = build_tree(&store, &flat2).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);

    assert_eq!(cache.leaf_count(&root1).unwrap(), flat1.len());
    let reads_after_first = counting.get_ids().len();
    assert!(reads_after_first > 0);

    // Repeating root1 hits the root entry directly with zero extra store reads.
    assert_eq!(cache.leaf_count(&root1).unwrap(), flat1.len());
    assert_eq!(counting.get_ids().len(), reads_after_first);

    // Counting root2 only reads the 3 new/modified tree objects (root2, changed, changed/s0)
    // and reuses cached leaf counts for shared_a, shared_b, and changed/s1.
    assert_eq!(cache.leaf_count(&root2).unwrap(), flat2.len());
    let extra_reads = counting.get_ids().len() - reads_after_first;
    assert_eq!(
        extra_reads, 3,
        "only root2, changed, and changed/s0 should be read on second leaf_count call"
    );
}

#[test]
fn leaf_count_preserves_empty_dir_semantics_and_tree_budget_when_cached() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree_id = store
        .put(&Tree::new(Vec::new()).unwrap().encode().unwrap())
        .unwrap();
    let parent_with_empty_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"empty".to_vec(),
            kind: EntryKind::Directory,
            target: empty_tree_id.clone(),
        }],
    );

    // Order 1: cache empty tree as root (0), then use as child directory (1 under EmptyDirs::Keep).
    let mut cache1 = TreeCache::new(&store);
    assert_eq!(cache1.leaf_count(&empty_tree_id).unwrap(), 0);
    assert_eq!(cache1.leaf_count(&parent_with_empty_dir).unwrap(), 1);

    // Order 2: cache empty tree as child directory (1), then query empty tree as root (0).
    let mut cache2 = TreeCache::new(&store);
    assert_eq!(cache2.leaf_count(&parent_with_empty_dir).unwrap(), 1);
    assert_eq!(cache2.leaf_count(&empty_tree_id).unwrap(), 0);

    // TreeBudget depth enforcement: build a chain of depth MAX_DEPTH - 1 (valid as root),
    // cache its leaf_count, then wrap it one level deeper (exceeds MAX_DEPTH).
    let mut node = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: put_blob(&store, b"x"),
        }],
    );
    for _ in 0..(MAX_DEPTH - 1) {
        node = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: node,
            }],
        );
    }
    let too_deep = put_tree(
        &store,
        vec![TreeEntry {
            name: b"d".to_vec(),
            kind: EntryKind::Directory,
            target: node.clone(),
        }],
    );

    let mut budget_cache = TreeCache::new(&store);
    assert_eq!(budget_cache.leaf_count(&node).unwrap(), 1);
    assert!(
        budget_cache.leaf_count(&too_deep).is_err(),
        "cached subtree mounted beyond MAX_DEPTH must still fail TreeBudget check"
    );
}
