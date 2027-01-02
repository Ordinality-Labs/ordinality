use std::collections::BTreeMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::wc::state::{Entry, FlatEntries};

use super::stats_index::SubtreeConflictState;
use super::{
    validate_ord_tree_budget_cached, ConflictState, EmptyDirs, TreeBudget, TreeCache, TreePatch,
    TreeStats, TreeStatsIndex, MAX_DEPTH,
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

#[test]
fn delta_patch_and_splice_record_clean_none_when_intermediate_stats_missing() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let sub_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: file_id(b"a"),
        }],
    );
    let mid_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"sub".to_vec(),
            kind: EntryKind::Directory,
            target: sub_tree,
        }],
    );
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"mid".to_vec(),
                kind: EntryKind::Directory,
                target: mid_tree,
            },
            TreeEntry {
                name: b"top.txt".to_vec(),
                kind: EntryKind::File,
                target: file_id(b"top"),
            },
        ],
    );

    let mut oracle = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut oracle, &root, b"").unwrap();
    let root_stats = oracle.cached_root_stats(&root).unwrap();

    // 1. patch_tree delta mode with clean root stats but missing intermediate `mid` stats.
    let mut patch_cache = TreeCache::new(&store);
    patch_cache.seed_clean_subtree(root.clone(), root_stats);
    let mut changes = BTreeMap::new();
    changes.insert(
        b"mid/sub/b.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: file_id(b"b"),
        }),
    );
    let patched_root = patch_cache.patch_tree(&store, &root, &changes).unwrap();
    let patched_tree = patch_cache.load(&patched_root).unwrap();
    let new_mid_id = patched_tree.get(b"mid").unwrap().target.clone();
    assert!(patch_cache.cached_root_stats(&new_mid_id).is_none());
    assert!(patch_cache
        .cached_clean_subtree_stats(&new_mid_id)
        .is_none());
    assert_eq!(
        patch_cache.conflict_state_of_dir(&new_mid_id, true),
        SubtreeConflictState::Clean
    );

    // Follow-up delta mutation on a root whose own conflict state is Unknown still
    // recognizes `new_mid_id`'s Clean(None) summary and preserves Clean on the new `mid`.
    let patched_root_stats = patch_cache.cached_root_stats(&patched_root).unwrap();
    let mut follow_cache = TreeCache::new(&store);
    follow_cache.seed_stats(patched_root.clone(), patched_root_stats);
    follow_cache.record_stats_and_conflict(new_mid_id, None, SubtreeConflictState::Clean);
    let mut changes2 = BTreeMap::new();
    changes2.insert(
        b"mid/sub/c.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: file_id(b"c"),
        }),
    );
    let patched_root2 = follow_cache
        .patch_tree(&store, &patched_root, &changes2)
        .unwrap();
    let new_mid_id2 = follow_cache
        .load(&patched_root2)
        .unwrap()
        .get(b"mid")
        .unwrap()
        .target
        .clone();
    assert_eq!(
        follow_cache.conflict_state_of_dir(&new_mid_id2, true),
        SubtreeConflictState::Clean
    );

    // 2. splice_into delta mode with clean root stats but missing intermediate `mid` stats.
    let mut splice_cache = TreeCache::new(&store);
    splice_cache.seed_clean_subtree(root.clone(), root_stats);
    let spliced_root = splice_cache
        .splice_into(
            &store,
            &root,
            &[(
                b"mid/sub/b.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: file_id(b"b"),
                }),
            )],
        )
        .unwrap();
    let spliced_mid_id = splice_cache
        .load(&spliced_root)
        .unwrap()
        .get(b"mid")
        .unwrap()
        .target
        .clone();
    assert!(splice_cache.cached_root_stats(&spliced_mid_id).is_none());
    assert!(splice_cache
        .cached_clean_subtree_stats(&spliced_mid_id)
        .is_none());
    assert_eq!(
        splice_cache.conflict_state_of_dir(&spliced_mid_id, true),
        SubtreeConflictState::Clean
    );
}

#[test]
fn clean_none_enforces_tree_budget_and_upgrades_in_conflict_inspectors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (_clean_child, clean_root, _, _) = build_clean_and_conflicted_fixtures(&store);

    // Build an over-depth clean tree (depth == MAX_DEPTH) that must fail TreeBudget.
    let mut deep_bomb = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf.txt".to_vec(),
            kind: EntryKind::File,
            target: file_id(b"leaf"),
        }],
    );
    for _ in 0..MAX_DEPTH {
        deep_bomb = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: deep_bomb,
            }],
        );
    }

    // 1. has_conflict enforces TreeBudget on Clean(None) and upgrades valid Clean(None).
    {
        let mut cache = TreeCache::new(&store);
        cache.record_stats_and_conflict(deep_bomb.clone(), None, SubtreeConflictState::Clean);
        assert!(
            cache.has_conflict(&deep_bomb).is_err(),
            "has_conflict must enforce TreeBudget when summary is Clean(None)"
        );

        cache.record_stats_and_conflict(clean_root.clone(), None, SubtreeConflictState::Clean);
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_none());
        assert!(!cache.has_conflict(&clean_root).unwrap());
        assert!(
            cache.cached_clean_subtree_stats(&clean_root).is_some(),
            "has_conflict must upgrade Clean(None) to Clean(Some(stats))"
        );
    }

    // 2. first_conflict_path enforces TreeBudget on Clean(None) and upgrades valid Clean(None).
    {
        let mut cache = TreeCache::new(&store);
        cache.record_stats_and_conflict(deep_bomb.clone(), None, SubtreeConflictState::Clean);
        assert!(
            cache.first_conflict_path(&deep_bomb).is_err(),
            "first_conflict_path must enforce TreeBudget when summary is Clean(None)"
        );

        cache.record_stats_and_conflict(clean_root.clone(), None, SubtreeConflictState::Clean);
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_none());
        assert!(cache.first_conflict_path(&clean_root).unwrap().is_none());
        assert!(
            cache.cached_clean_subtree_stats(&clean_root).is_some(),
            "first_conflict_path must upgrade Clean(None) to Clean(Some(stats))"
        );
    }

    // 3. collect_conflict_paths enforces TreeBudget on Clean(None) and upgrades valid Clean(None).
    {
        let mut cache = TreeCache::new(&store);
        cache.record_stats_and_conflict(deep_bomb.clone(), None, SubtreeConflictState::Clean);
        let mut out = Vec::new();
        assert!(
            cache
                .collect_conflict_paths(&deep_bomb, b"", 0, &mut TreeBudget::default(), &mut out)
                .is_err(),
            "collect_conflict_paths must enforce TreeBudget when summary is Clean(None)"
        );

        cache.record_stats_and_conflict(clean_root.clone(), None, SubtreeConflictState::Clean);
        assert!(cache.cached_clean_subtree_stats(&clean_root).is_none());
        cache
            .collect_conflict_paths(&clean_root, b"", 0, &mut TreeBudget::default(), &mut out)
            .unwrap();
        assert!(out.is_empty());
        assert!(
            cache.cached_clean_subtree_stats(&clean_root).is_some(),
            "collect_conflict_paths must upgrade Clean(None) to Clean(Some(stats))"
        );
    }
}

#[test]
fn take_dirty_records_skips_clean_none_and_persists_once_stats_arrive() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (_clean_child, clean_root, _, _) = build_clean_and_conflicted_fixtures(&store);

    let mut cache = TreeCache::new(&store);
    cache.record_stats_and_conflict(clean_root.clone(), None, SubtreeConflictState::Clean);
    assert_eq!(
        cache.conflict_state_of_dir(&clean_root, true),
        SubtreeConflictState::Clean
    );
    assert!(
        cache.take_dirty_records().is_empty(),
        "Clean(None) must not be marked dirty or persisted"
    );

    let dir = std::env::temp_dir().join(format!(
        "ord-clean-none-persist-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    cache.persist_local_stats_to(&dir);
    assert!(
        !dir.join(super::TREE_STATS_CACHE_FILE).exists(),
        "persisting with only Clean(None) entries must not write tree-stats.cache"
    );

    // Upgrading via has_conflict computes verified TreeStats and marks the key dirty.
    assert!(!cache.has_conflict(&clean_root).unwrap());
    let upgraded_stats = cache.cached_clean_subtree_stats(&clean_root).unwrap();
    let dirty = cache.take_dirty_records();
    assert!(
        dirty.iter().any(|(id, _)| id == &clean_root),
        "upgrading Clean(None) to Clean(Some(stats)) must mark the key dirty"
    );

    cache.persist_local_stats_to(&dir);
    let mut loaded = TreeStatsIndex::load_from(&dir.join(super::TREE_STATS_CACHE_FILE), 64);
    assert_eq!(loaded.get(&clean_root), Some(upgraded_stats));
    assert_eq!(
        loaded.get_conflict_state(&clean_root),
        Some(ConflictState::Clean)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
