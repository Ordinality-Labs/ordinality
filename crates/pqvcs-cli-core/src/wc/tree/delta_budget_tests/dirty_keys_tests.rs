use std::collections::BTreeMap;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, TreeEntry};
use pqvcs_kernel::store::MemoryStore;

use crate::ops::test_support::TestDir;
use crate::wc::portable::NameFolding;
use crate::wc::state::FlatEntries;
use crate::wc::tree::tests::put_tree;
use crate::wc::tree::{EmptyDirs, TreeCache, TreeStats, TreeStatsIndex, TREE_STATS_CACHE_FILE};

use super::{make_blob, oracle_stats};

#[test]
fn dirty_key_tracking_exports_only_modified_keys_from_full_cache() {
    const FULL_CACHE_ENTRIES: usize = 65_536;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let make_id = |n: u32| -> ObjectId {
        let mut digest = [0u8; 48];
        if let Some(prefix) = digest.get_mut(..4) {
            prefix.copy_from_slice(&n.to_le_bytes());
        }
        ObjectId::from_digest(HashAlgorithm::Sha384, &digest).unwrap()
    };
    let make_stats = |e: usize| TreeStats::from_verified_parts(e, e.saturating_mul(8), 2).unwrap();

    let mut index = TreeStatsIndex::new(FULL_CACHE_ENTRIES);
    for i in 0..u32::try_from(FULL_CACHE_ENTRIES).unwrap() {
        index.insert(make_id(i), make_stats(usize::try_from(i).unwrap()));
    }
    assert_eq!(index.len(), FULL_CACHE_ENTRIES);

    // Seeding via seed_stats_from_index leaves the dirty key set empty.
    let mut cache = TreeCache::new(&store);
    cache.seed_stats_from_index(&index);
    assert!(cache.take_dirty_records().is_empty());
    assert!(cache.take_dirty_stats().is_empty());

    // Seeding via seed_stats also leaves the dirty key set empty.
    let seeded_only_id = make_id(100_000);
    cache.seed_stats(seeded_only_id, make_stats(7));
    assert!(cache.take_dirty_records().is_empty());
    assert!(cache.take_dirty_stats().is_empty());

    // Mutating a single tree marks only that single key dirty.
    let modified_id = make_id(200_000);
    let modified_stats = make_stats(42);
    cache.record_clean_subtree(modified_id.clone(), modified_stats);

    let dirty_records = cache.take_dirty_records();
    assert_eq!(dirty_records.len(), 1);
    assert_eq!(dirty_records.first().map(|(id, _)| id), Some(&modified_id));

    let dirty_stats = cache.take_dirty_stats();
    assert_eq!(dirty_stats, vec![(modified_id.clone(), modified_stats)]);

    // Recording a second dirty key preserves LRU recency order (oldest to newest).
    let second_id = make_id(200_001);
    let second_stats = make_stats(99);
    cache.record_computed_stats(second_id.clone(), Some(second_stats));
    assert_eq!(
        cache.take_dirty_stats(),
        vec![(modified_id, modified_stats), (second_id, second_stats),]
    );

    // CachedTrees equality and Debug reflect dirty_stats_keys consistently.
    let cached_a = cache.into_cached_trees();
    let debug_str = format!("{cached_a:?}");
    assert!(
        debug_str.contains("dirty_stats_keys_len: 2"),
        "expected dirty_stats_keys_len in Debug output, got: {debug_str}"
    );
    let mut restored_a = TreeCache::with_cached_trees(&store, cached_a.clone());
    assert_eq!(restored_a.take_dirty_stats().len(), 2);
    restored_a.record_computed_stats(make_id(200_002), Some(make_stats(123)));
    let cached_b = restored_a.into_cached_trees();
    assert_ne!(cached_a, cached_b);
}

#[test]
fn flatten_at_and_flatten_entries_scoped_mark_computed_stats_dirty_for_persistence() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let file_blob = make_blob(&store, b"hello");
    let empty_dir_tree = put_tree(&store, Vec::new());
    let nested_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"file.txt".to_vec(),
            kind: EntryKind::File,
            target: file_blob,
        }],
    );
    let root_tree = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"empty_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir_tree.clone(),
            },
            TreeEntry {
                name: b"nested".to_vec(),
                kind: EntryKind::Directory,
                target: nested_tree.clone(),
            },
        ],
    );

    // 1. TreeCache::flatten (flatten_at) marks root, nested, and empty_dir stats dirty.
    let dir1 = TestDir::new();
    let mut cache1 = TreeCache::new(&store);
    let mut flat = BTreeMap::new();
    let mut opaque = Vec::new();
    cache1
        .flatten(&root_tree, &mut flat, Some(&mut opaque), EmptyDirs::Keep)
        .unwrap();
    let dirty1: Vec<ObjectId> = cache1
        .take_dirty_stats()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(dirty1.contains(&root_tree));
    assert!(dirty1.contains(&nested_tree));
    assert!(dirty1.contains(&empty_dir_tree));

    cache1.persist_local_stats_to(&dir1.0);
    let mut persisted1 = TreeStatsIndex::load_from(&dir1.0.join(TREE_STATS_CACHE_FILE), 64);
    assert_eq!(
        persisted1.get(&root_tree),
        Some(oracle_stats(&store, &root_tree))
    );
    assert_eq!(
        persisted1.get(&nested_tree),
        Some(oracle_stats(&store, &nested_tree))
    );
    assert_eq!(persisted1.get(&empty_dir_tree), Some(TreeStats::default()));

    // 2. TreeCache::flatten_entries_scoped (flatten_entries_scoped_entry) marks empty_dir dirty.
    let dir2 = TestDir::new();
    let mut cache2 = TreeCache::new(&store);
    let mut flat_entries = FlatEntries::new();
    let mut opaque2 = Vec::new();
    cache2
        .flatten_entries_scoped(
            &root_tree,
            &[b"empty_dir".to_vec()],
            NameFolding::default(),
            &mut flat_entries,
            Some(&mut opaque2),
            EmptyDirs::Keep,
        )
        .unwrap();
    let dirty2: Vec<ObjectId> = cache2
        .take_dirty_stats()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(dirty2.contains(&empty_dir_tree));

    cache2.persist_local_stats_to(&dir2.0);
    let mut persisted2 = TreeStatsIndex::load_from(&dir2.0.join(TREE_STATS_CACHE_FILE), 64);
    assert_eq!(persisted2.get(&empty_dir_tree), Some(TreeStats::default()));
}
