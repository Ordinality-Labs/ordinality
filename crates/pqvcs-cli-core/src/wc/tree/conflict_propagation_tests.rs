use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::wc::state::{Entry, FlatEntries};

use super::{
    validate_ord_tree_budget_cached, ConflictState, EmptyDirs, TreeCache, TreePatch, TreeStats,
    TreeStatsIndex,
};

fn put_tree(store: &dyn ObjectStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn file_id(tag: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, tag)
}

fn build_clean_and_conflicted_fixtures(
    store: &dyn ObjectStore,
) -> (ObjectId, ObjectId, ObjectId, ObjectId) {
    let clean_child = put_tree(
        store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: file_id(b"a"),
        }],
    );
    let clean_root = put_tree(
        store,
        vec![
            TreeEntry {
                name: b"dir".to_vec(),
                kind: EntryKind::Directory,
                target: clean_child.clone(),
            },
            TreeEntry {
                name: b"top.txt".to_vec(),
                kind: EntryKind::File,
                target: file_id(b"top"),
            },
        ],
    );
    let conflicted_child = put_tree(
        store,
        vec![TreeEntry {
            name: b"boom.txt".to_vec(),
            kind: EntryKind::Conflict,
            target: file_id(b"conflict"),
        }],
    );
    let conflicted_root = put_tree(
        store,
        vec![
            TreeEntry {
                name: b"clean".to_vec(),
                kind: EntryKind::Directory,
                target: clean_child.clone(),
            },
            TreeEntry {
                name: b"conflicted".to_vec(),
                kind: EntryKind::Directory,
                target: conflicted_child.clone(),
            },
        ],
    );
    (clean_child, clean_root, conflicted_child, conflicted_root)
}

#[test]
fn all_five_full_walkers_record_clean_and_conflicted_summaries() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (clean_child, clean_root, conflicted_child, conflicted_root) =
        build_clean_and_conflicted_fixtures(&store);

    // 1. validate_ord_tree_budget_cached
    {
        let mut cache = TreeCache::new(&store);
        validate_ord_tree_budget_cached(&mut cache, &clean_root, b"").unwrap();
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_some());
        assert!(cache.cached_clean_subtree_stats(&clean_child).is_some());

        validate_ord_tree_budget_cached(&mut cache, &conflicted_root, b"").unwrap();
        assert!(cache.is_conflicted_subtree(&conflicted_root));
        assert!(cache.is_conflicted_subtree(&conflicted_child));
        assert!(cache.cached_clean_subtree_stats(&conflicted_root).is_none());
    }

    // 2. flatten_entries (flatten_entries_at)
    {
        let mut cache = TreeCache::new(&store);
        let mut flat = FlatEntries::new();
        cache
            .flatten_entries(&clean_root, &mut flat, None, EmptyDirs::Keep)
            .unwrap();
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_some());
        assert!(cache.cached_clean_subtree_stats(&clean_child).is_some());

        let mut flat_c = FlatEntries::new();
        cache
            .flatten_entries(&conflicted_root, &mut flat_c, None, EmptyDirs::Keep)
            .unwrap();
        assert!(cache.is_conflicted_subtree(&conflicted_root));
        assert!(cache.is_conflicted_subtree(&conflicted_child));
    }

    // 3. subtree_stats_lenient
    {
        let mut cache = TreeCache::new(&store);
        assert!(cache
            .subtree_stats_lenient(&clean_root, 0)
            .unwrap()
            .is_some());
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_some());
        assert!(cache.cached_clean_subtree_stats(&clean_child).is_some());

        assert!(cache
            .subtree_stats_lenient(&conflicted_root, 0)
            .unwrap()
            .is_some());
        assert!(cache.is_conflicted_subtree(&conflicted_root));
        assert!(cache.is_conflicted_subtree(&conflicted_child));
    }

    // 4. flatten (flatten_at)
    {
        let mut cache = TreeCache::new(&store);
        let mut flat = BTreeMap::new();
        cache
            .flatten(&clean_root, &mut flat, None, EmptyDirs::Keep)
            .unwrap();
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_some());
        assert!(cache.cached_clean_subtree_stats(&clean_child).is_some());

        let mut flat_c = BTreeMap::new();
        cache
            .flatten(&conflicted_root, &mut flat_c, None, EmptyDirs::Keep)
            .unwrap();
        assert!(cache.is_conflicted_subtree(&conflicted_root));
        assert!(cache.is_conflicted_subtree(&conflicted_child));
    }

    // 5. leaf_count
    {
        let mut cache = TreeCache::new(&store);
        assert_eq!(cache.leaf_count(&clean_root).unwrap(), 2);
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_some());
        assert!(cache.cached_clean_subtree_stats(&clean_child).is_some());

        assert_eq!(cache.leaf_count(&conflicted_root).unwrap(), 2);
        assert!(cache.is_conflicted_subtree(&conflicted_root));
        assert!(cache.is_conflicted_subtree(&conflicted_child));
    }
}

#[test]
fn walkers_never_mark_parent_clean_when_cached_child_conflict_state_is_unknown() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (clean_child, clean_root, _, _) = build_clean_and_conflicted_fixtures(&store);

    // Seed stats for clean_child WITHOUT conflict summary (Unknown).
    let child_stats = TreeStats::from_verified_parts(1, 5, 0).unwrap();

    // validate_ord_tree_budget_cached short-circuits on child_stats; parent must stay Unknown.
    let mut cache = TreeCache::new(&store);
    cache.seed_stats(clean_child.clone(), child_stats);
    validate_ord_tree_budget_cached(&mut cache, &clean_root, b"").unwrap();
    assert!(cache.cached_root_stats(&clean_root).is_some());
    assert!(cache.cached_clean_subtree_stats(&clean_root).is_none());
    assert!(!cache.is_conflicted_subtree(&clean_root));

    // subtree_stats_lenient short-circuits on child_stats; parent must stay Unknown.
    let mut cache2 = TreeCache::new(&store);
    cache2.seed_stats(clean_child, child_stats);
    assert!(cache2
        .subtree_stats_lenient(&clean_root, 0)
        .unwrap()
        .is_some());
    assert!(cache2.cached_root_stats(&clean_root).is_some());
    assert!(cache2.cached_clean_subtree_stats(&clean_root).is_none());
    assert!(!cache2.is_conflicted_subtree(&clean_root));
}

#[test]
fn patch_tree_propagates_clean_conflicted_and_unknown_summaries() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (_clean_child, clean_root, _, _) = build_clean_and_conflicted_fixtures(&store);

    // Delta path on known-clean base with clean edit -> Clean on new root and modified subdir.
    let mut cache = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut cache, &clean_root, b"").unwrap();
    assert!(cache.cached_clean_subtree_stats(&clean_root).is_some());

    let mut clean_changes = BTreeMap::new();
    clean_changes.insert(
        b"dir/b.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: file_id(b"b"),
        }),
    );
    clean_changes.insert(
        b"newdir/c.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: file_id(b"c"),
        }),
    );
    let patched_clean = cache
        .patch_tree(&store, &clean_root, &clean_changes)
        .unwrap();
    assert!(cache.cached_clean_subtree_stats(&patched_clean).is_some());
    let patched_tree = cache.load(&patched_clean).unwrap();
    for entry in patched_tree.entries() {
        if entry.kind == EntryKind::Directory {
            assert!(
                cache.cached_clean_subtree_stats(&entry.target).is_some(),
                "directory {:?} should be recorded Clean",
                String::from_utf8_lossy(&entry.name)
            );
        }
    }

    // Delta path adding a conflict -> Conflicted on new root and modified subdir.
    let mut conflict_changes = BTreeMap::new();
    conflict_changes.insert(
        b"dir/conflict.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::Conflict,
            target: file_id(b"c-obj"),
        }),
    );
    let patched_conflicted = cache
        .patch_tree(&store, &patched_clean, &conflict_changes)
        .unwrap();
    assert!(cache.is_conflicted_subtree(&patched_conflicted));
    assert!(cache
        .cached_clean_subtree_stats(&patched_conflicted)
        .is_none());

    // Delta path on Unknown base (stats seeded without Clean) -> must NOT mark Clean.
    let mut unknown_cache = TreeCache::new(&store);
    let root_stats = cache.cached_root_stats(&clean_root).unwrap();
    unknown_cache.seed_stats(clean_root.clone(), root_stats);
    let patched_unknown = unknown_cache
        .patch_tree(&store, &clean_root, &clean_changes)
        .unwrap();
    assert!(unknown_cache
        .cached_clean_subtree_stats(&patched_unknown)
        .is_none());
    assert!(!unknown_cache.is_conflicted_subtree(&patched_unknown));

    // Full path (cold cache) -> records Clean on clean tree and Conflicted on conflicted tree.
    let mut cold_cache = TreeCache::new(&store);
    let full_clean = cold_cache
        .patch_tree(&store, &clean_root, &clean_changes)
        .unwrap();
    assert!(cold_cache.cached_clean_subtree_stats(&full_clean).is_some());

    let mut cold_cache2 = TreeCache::new(&store);
    let full_conflicted = cold_cache2
        .patch_tree(&store, &clean_root, &conflict_changes)
        .unwrap();
    assert!(cold_cache2.is_conflicted_subtree(&full_conflicted));
}

#[test]
fn splice_and_splice_into_propagate_clean_conflicted_and_empty_root_summaries() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (_clean_child, clean_root, _, _) = build_clean_and_conflicted_fixtures(&store);

    // Delta path on known-clean base via splice -> Clean.
    let mut cache = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut cache, &clean_root, b"").unwrap();
    let spliced_clean = cache
        .splice(
            &clean_root,
            &[(
                b"dir/b.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: file_id(b"b"),
                }),
            )],
        )
        .unwrap();
    assert!(cache.cached_clean_subtree_stats(&spliced_clean).is_some());
    let spliced_tree = cache.load(&spliced_clean).unwrap();
    let dir_entry = spliced_tree.get(b"dir").unwrap();
    assert!(cache
        .cached_clean_subtree_stats(&dir_entry.target)
        .is_some());

    // Delta path adding a conflict via splice_into -> Conflicted.
    let spliced_conflicted = cache
        .splice_into(
            &store,
            &spliced_clean,
            &[(
                b"dir/c.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Conflict,
                    target: file_id(b"conflict"),
                }),
            )],
        )
        .unwrap();
    assert!(cache.is_conflicted_subtree(&spliced_conflicted));

    // Delta path on Unknown base -> must NOT mark Clean.
    let mut unknown_cache = TreeCache::new(&store);
    let root_stats = cache.cached_root_stats(&clean_root).unwrap();
    unknown_cache.seed_stats(clean_root.clone(), root_stats);
    let spliced_unknown = unknown_cache
        .splice(
            &clean_root,
            &[(
                b"dir/b.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: file_id(b"b"),
                }),
            )],
        )
        .unwrap();
    assert!(unknown_cache
        .cached_clean_subtree_stats(&spliced_unknown)
        .is_none());

    // Full path (cold cache) -> records Clean.
    let mut cold_cache = TreeCache::new(&store);
    let full_clean = cold_cache
        .splice_into(
            &store,
            &clean_root,
            &[(
                b"dir/b.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: file_id(b"b"),
                }),
            )],
        )
        .unwrap();
    assert!(cold_cache.cached_clean_subtree_stats(&full_clean).is_some());

    // Empty root tree created by removing root -> Clean.
    let mut empty_cache = TreeCache::new(&store);
    let empty_root = empty_cache
        .splice(&clean_root, &[(Vec::new(), TreePatch::Remove)])
        .unwrap();
    assert_eq!(
        empty_cache.cached_clean_subtree_stats(&empty_root),
        Some(TreeStats::default())
    );

    // Dirty records preserve Clean state through persist_local_stats_to round-trip.
    let dir = std::env::temp_dir().join(format!("ord-conflict-prop-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    empty_cache.persist_local_stats_to(&dir);
    let mut loaded = TreeStatsIndex::load_from(&dir.join(super::TREE_STATS_CACHE_FILE), 64);
    assert_eq!(
        loaded.get_conflict_state(&empty_root),
        Some(ConflictState::Clean)
    );
    let _ = std::fs::remove_dir_all(&dir);

    // take_dirty_records drains the dirty record for the newly created empty root.
    let mut empty_cache2 = TreeCache::new(&store);
    let empty_root2 = empty_cache2
        .splice(&clean_root, &[(Vec::new(), TreePatch::Remove)])
        .unwrap();
    let records = empty_cache2.take_dirty_records();
    assert_eq!(records.len(), 1);
    assert_eq!(records.first().map(|(id, _)| id), Some(&empty_root2));
}
