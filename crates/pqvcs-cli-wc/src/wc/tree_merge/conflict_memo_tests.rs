use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use super::tests::CountingStore;
use super::{conflict_paths, merge_trees_deterministic, TreeBudget, TreeCache};

#[test]
fn conflict_paths_memoizes_clean_subtrees_and_enforces_dag_bombs() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let file_id = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, file_id.clone()),
        other: ConflictSide::entry(EntryKind::File, file_id.clone()),
    };
    let conflict_id = store.inner().put(&conflict_obj.encode().unwrap()).unwrap();

    // Build a 10-level binary shared clean DAG (2^10 = 1,024 leaves, 11 unique trees).
    let leaf_tree = Tree::new(vec![TreeEntry {
        name: b"ok.txt".to_vec(),
        kind: EntryKind::File,
        target: file_id,
    }])
    .unwrap();
    let mut clean_cur = store.inner().put(&leaf_tree.encode().unwrap()).unwrap();
    let mut clean_nodes = vec![clean_cur.clone()];
    for _ in 0..10 {
        let t = Tree::new(vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: clean_cur.clone(),
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: clean_cur,
            },
        ])
        .unwrap();
        clean_cur = store.inner().put(&t.encode().unwrap()).unwrap();
        clean_nodes.push(clean_cur.clone());
    }

    // Build a shared conflicted subtree mounted under two paths.
    let conflicted_sub = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"boom.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_id,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let root = store
        .inner()
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"c1".to_vec(),
                    kind: EntryKind::Directory,
                    target: conflicted_sub.clone(),
                },
                TreeEntry {
                    name: b"c2".to_vec(),
                    kind: EntryKind::Directory,
                    target: conflicted_sub,
                },
                TreeEntry {
                    name: b"clean1".to_vec(),
                    kind: EntryKind::Directory,
                    target: clean_cur.clone(),
                },
                TreeEntry {
                    name: b"clean2".to_vec(),
                    kind: EntryKind::Directory,
                    target: clean_cur.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    store.reset();
    let found = conflict_paths(&store, &root).unwrap();
    assert_eq!(
        found,
        vec![b"c1/boom.txt".to_vec(), b"c2/boom.txt".to_vec()]
    );
    // Every unique clean DAG tree node is loaded from the store exactly once.
    for node in &clean_nodes {
        assert_eq!(store.get_count_for(node), 1);
    }

    // Shallow entry-limit DAG-bomb of clean shared subtrees (> 1,000,000 entries, depth 20)
    // must still fail fast with working-copy tree entry limit despite clean_trees memoization.
    let mut entry_bomb = clean_cur.clone();
    for _ in 0..10 {
        let t = Tree::new(vec![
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
        ])
        .unwrap();
        entry_bomb = store.inner().put(&t.encode().unwrap()).unwrap();
    }
    let err = conflict_paths(&store, &entry_bomb).unwrap_err();
    assert!(
        err.to_string().contains("entry limit"),
        "expected entry limit error, got: {err}"
    );

    // Shallow path-byte-limit DAG-bomb of clean shared subtrees (> 128 MiB path bytes, < 1,000,000 entries)
    // must fail fast with working-copy tree path byte limit.
    let long_a = [vec![b'x'; 200], b"a".to_vec()].concat();
    let long_b = [vec![b'x'; 200], b"b".to_vec()].concat();
    let mut bytes_bomb = clean_nodes[0].clone();
    for _ in 0..16 {
        let t = Tree::new(vec![
            TreeEntry {
                name: long_a.clone(),
                kind: EntryKind::Directory,
                target: bytes_bomb.clone(),
            },
            TreeEntry {
                name: long_b.clone(),
                kind: EntryKind::Directory,
                target: bytes_bomb,
            },
        ])
        .unwrap();
        bytes_bomb = store.inner().put(&t.encode().unwrap()).unwrap();
    }
    let err = conflict_paths(&store, &bytes_bomb).unwrap_err();
    assert!(
        err.to_string().contains("path byte limit"),
        "expected path byte limit error, got: {err}"
    );
}

#[test]
#[ignore]
fn shared_dag_walk_scaling_benchmark() {
    use std::time::Instant;

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let file_id = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let leaf = Tree::new(vec![TreeEntry {
        name: b"ok.txt".to_vec(),
        kind: EntryKind::File,
        target: file_id,
    }])
    .unwrap();
    let mut cur = store.inner().put(&leaf.encode().unwrap()).unwrap();
    let levels = 16usize;
    for _ in 0..levels {
        let t = Tree::new(vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: cur.clone(),
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: cur,
            },
        ])
        .unwrap();
        cur = store.inner().put(&t.encode().unwrap()).unwrap();
    }

    let iters = 5usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let mut cache = TreeCache::new(&store);
        assert!(!cache.has_conflict(&cur).unwrap());
    }
    let has_conflict_us = t0.elapsed().as_micros() / iters as u128;

    let t1 = Instant::now();
    for _ in 0..iters {
        let mut cache = TreeCache::new(&store);
        assert_eq!(cache.leaf_count(&cur).unwrap(), 1usize << levels);
    }
    let leaf_count_us = t1.elapsed().as_micros() / iters as u128;

    store.reset();
    let t2 = Instant::now();
    for _ in 0..iters {
        assert!(conflict_paths(&store, &cur).unwrap().is_empty());
    }
    let conflict_paths_us = t2.elapsed().as_micros() / iters as u128;
    let conflict_gets_per_iter = store.get_count() / iters;

    // Verify collect_conflict_paths performs exactly 1 store.get per unique node.
    store.reset();
    let mut cache = TreeCache::new(&store);
    let mut budget = TreeBudget::default();
    let mut out = Vec::new();
    cache
        .collect_conflict_paths(&cur, b"", 0, &mut budget, &mut out)
        .unwrap();
    let direct_gets = store.get_count();

    println!(
        "levels={levels} unique_nodes={} expanded_leaves={} | has_conflict={has_conflict_us}us leaf_count={leaf_count_us}us conflict_paths={conflict_paths_us}us conflict_gets={conflict_gets_per_iter} direct_gets={direct_gets}",
        levels + 1,
        1usize << levels
    );
}

#[test]
fn merge_trees_deterministic_reuses_clean_subtree_summaries_across_commits() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let clean_file = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let base_file = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"v0\n",
        &ChunkerParams::default(),
    )
    .unwrap();

    // Build a shared nested clean subtree `shared/nested/ok.txt`.
    let nested_tree = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"ok.txt".to_vec(),
                kind: EntryKind::File,
                target: clean_file,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let shared_dir = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"nested".to_vec(),
                kind: EntryKind::Directory,
                target: nested_tree.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Base tree does not yet contain `shared/`; each commit adds/carries `shared/`
    // unchanged on one side while modifying `work.txt` on the other side, forcing
    // `collect_entry_conflicts` to inspect `shared/` on every merge step.
    let base_root = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"work.txt".to_vec(),
                kind: EntryKind::File,
                target: base_file.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let mut commit_roots = Vec::new();
    for i in 1..=6u8 {
        let work_file = store_file(
            &store.inner(),
            HashAlgorithm::Sha384,
            format!("v{i}\n").as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        let root = store
            .inner()
            .put(
                &Tree::new(vec![
                    TreeEntry {
                        name: b"shared".to_vec(),
                        kind: EntryKind::Directory,
                        target: shared_dir.clone(),
                    },
                    TreeEntry {
                        name: b"work.txt".to_vec(),
                        kind: EntryKind::File,
                        target: work_file,
                    },
                ])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        commit_roots.push(root);
    }

    store.reset();
    let mut cache = TreeCache::new(&store);
    for (idx, theirs_root) in commit_roots.iter().enumerate() {
        let ours_file = store_file(
            &store.inner(),
            HashAlgorithm::Sha384,
            format!("ours-{idx}\n").as_bytes(),
            &ChunkerParams::default(),
        )
        .unwrap();
        let ours_root = store
            .inner()
            .put(
                &Tree::new(vec![
                    TreeEntry {
                        name: b"other.txt".to_vec(),
                        kind: EntryKind::File,
                        target: ours_file,
                    },
                    TreeEntry {
                        name: b"work.txt".to_vec(),
                        kind: EntryKind::File,
                        target: base_file.clone(),
                    },
                ])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();

        let res = merge_trees_deterministic(
            &mut cache,
            HashAlgorithm::Sha384,
            &base_root,
            &ours_root,
            theirs_root,
            ConflictOrigin::Rebase,
        )
        .unwrap();
        assert!(res.conflicts.is_empty());
    }

    // Both `shared_dir` and `nested_tree` are decoded from the store exactly once
    // across all 6 commits because TreeCache::conflict_summaries persists across calls.
    assert_eq!(store.get_count_for(&shared_dir), 1);
    assert_eq!(store.get_count_for(&nested_tree), 1);
}

#[test]
fn warm_disk_stats_cache_eliminates_store_gets_for_fast_forward_merges() {
    use pqvcs_cli_core::wc::tree::TreeStatsIndex;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir_path: PathBuf = std::env::temp_dir().join(format!(
        "ord-warm-ff-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir_path).unwrap();
    let cache_path = dir_path.join("tree-stats.cache");

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let blob = |content: &[u8]| {
        store_file(
            &store.inner(),
            HashAlgorithm::Sha384,
            content,
            &ChunkerParams::default(),
        )
        .unwrap()
    };

    // Build a multi-directory clean tree hierarchy.
    let sub_a = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"a\n"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let sub_b = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"b.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"b\n"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let base_root = store
        .inner()
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"dir_a".to_vec(),
                    kind: EntryKind::Directory,
                    target: sub_a.clone(),
                },
                TreeEntry {
                    name: b"dir_b".to_vec(),
                    kind: EntryKind::Directory,
                    target: sub_b.clone(),
                },
                TreeEntry {
                    name: b"root.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"v0\n"),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let target_root = store
        .inner()
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"dir_a".to_vec(),
                    kind: EntryKind::Directory,
                    target: sub_a,
                },
                TreeEntry {
                    name: b"dir_b".to_vec(),
                    kind: EntryKind::Directory,
                    target: sub_b,
                },
                TreeEntry {
                    name: b"root.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"v1\n"),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    // 1. Cold-cache fast-forward merge decodes every directory node (> 0 store.get calls).
    store.reset();
    let mut cold_cache = TreeCache::new(&store);
    let cold_res = merge_trees_deterministic(
        &mut cold_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &target_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(cold_res.tree, target_root);
    assert!(cold_res.conflicts.is_empty());
    let cold_gets = store.get_count();
    assert!(
        cold_gets >= 3,
        "expected cold fast-forward merge to decode directories, got {cold_gets} gets"
    );

    // Persist discovered clean conflict summaries to disk.
    cold_cache.persist_local_stats_to(&dir_path);
    assert!(cache_path.is_file());

    // 2. Warm-disk fast-forward merges on a fresh TreeCache perform ZERO store.get calls
    // across all three identical-side branches (ours == base, theirs == base, ours == theirs).
    let loaded_index = TreeStatsIndex::load_from(&cache_path, 65_536);
    let mut warm_cache = TreeCache::new(&store);
    warm_cache.seed_stats_from_index(&loaded_index);
    store.reset();

    let ff1 = merge_trees_deterministic(
        &mut warm_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &target_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(ff1.tree, target_root);
    assert!(ff1.conflicts.is_empty());

    let ff2 = merge_trees_deterministic(
        &mut warm_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &target_root,
        &base_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(ff2.tree, target_root);
    assert!(ff2.conflicts.is_empty());

    let ff3 = merge_trees_deterministic(
        &mut warm_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &target_root,
        &target_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(ff3.tree, target_root);
    assert!(ff3.conflicts.is_empty());

    assert_eq!(
        store.get_count(),
        0,
        "warm-disk fast-forward merges must perform zero ObjectStore::get calls (cold did {cold_gets})"
    );

    // 3. A non-trivial clean 3-way merge populates conflict_summaries in store_tree_cached,
    // so a subsequent fast-forward merge on the newly written tree performs zero store.get calls
    // both in-memory and after persisting/reloading from disk.
    let ours_root = store
        .inner()
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"dir_a".to_vec(),
                    kind: EntryKind::Directory,
                    target: store
                        .inner()
                        .put(
                            &Tree::new(vec![TreeEntry {
                                name: b"a.txt".to_vec(),
                                kind: EntryKind::File,
                                target: blob(b"a-ours\n"),
                            }])
                            .unwrap()
                            .encode()
                            .unwrap(),
                        )
                        .unwrap(),
                },
                TreeEntry {
                    name: b"dir_b".to_vec(),
                    kind: EntryKind::Directory,
                    target: store
                        .inner()
                        .put(
                            &Tree::new(vec![TreeEntry {
                                name: b"b.txt".to_vec(),
                                kind: EntryKind::File,
                                target: blob(b"b\n"),
                            }])
                            .unwrap()
                            .encode()
                            .unwrap(),
                        )
                        .unwrap(),
                },
                TreeEntry {
                    name: b"root.txt".to_vec(),
                    kind: EntryKind::File,
                    target: blob(b"v0\n"),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let merged_clean = merge_trees_deterministic(
        &mut warm_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &target_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert!(merged_clean.conflicts.is_empty());
    warm_cache.persist_local_stats_to(&dir_path);

    let reloaded_index = TreeStatsIndex::load_from(&cache_path, 65_536);
    let mut after_merge_cache = TreeCache::new(&store);
    after_merge_cache.seed_stats_from_index(&reloaded_index);
    store.reset();
    let ff_new = merge_trees_deterministic(
        &mut after_merge_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &merged_clean.tree,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(ff_new.tree, merged_clean.tree);
    assert!(ff_new.conflicts.is_empty());
    assert_eq!(
        store.get_count(),
        0,
        "newly written clean tree from store_tree_cached must persist as clean"
    );

    // 4. Conflicted trees still report every conflicted path identically to an uncached walk.
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, blob(b"c1\n")),
        other: ConflictSide::entry(EntryKind::File, blob(b"c2\n")),
    };
    let conflict_id = store.inner().put(&conflict_obj.encode().unwrap()).unwrap();
    let conflicted_sub = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"boom.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_id,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let conflicted_root = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"sub".to_vec(),
                kind: EntryKind::Directory,
                target: conflicted_sub,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let expected_conflicts = conflict_paths(&store, &conflicted_root).unwrap();
    assert_eq!(expected_conflicts, vec![b"sub/boom.txt".to_vec()]);

    let mut conflict_cache = TreeCache::new(&store);
    let c1 = merge_trees_deterministic(
        &mut conflict_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &conflicted_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(c1.conflicts, expected_conflicts);
    conflict_cache.persist_local_stats_to(&dir_path);

    let mut reloaded_conflict_cache = TreeCache::new(&store);
    reloaded_conflict_cache.seed_stats_from_index(&TreeStatsIndex::load_from(&cache_path, 65_536));
    let c2 = merge_trees_deterministic(
        &mut reloaded_conflict_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &conflicted_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(c2.conflicts, expected_conflicts);

    let _ = std::fs::remove_dir_all(&dir_path);
}

#[test]
fn seeded_clean_tree_first_conflict_path_with_cache_triggers_zero_loads() {
    use super::first_conflict_path_with_cache;
    use pqvcs_cli_core::wc::tree::TreeStatsIndex;

    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let file_id = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"clean-content\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let leaf = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_id,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root = store
        .inner()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"dir".to_vec(),
                kind: EntryKind::Directory,
                target: leaf,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir_path = std::env::temp_dir().join(format!(
        "pqvcs-seeded-first-conflict-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir_path);
    std::fs::create_dir_all(&dir_path).unwrap();
    let mut warmer = TreeCache::new(&store);
    assert_eq!(
        first_conflict_path_with_cache(&mut warmer, &root).unwrap(),
        None
    );
    warmer.persist_local_stats_to(&dir_path);

    store.reset();
    let mut seeded = TreeCache::new(&store);
    let index = TreeStatsIndex::load_from(&dir_path.join("tree-stats.cache"), 65_536);
    seeded.seed_stats_from_index(&index);

    assert_eq!(
        first_conflict_path_with_cache(&mut seeded, &root).unwrap(),
        None
    );
    assert_eq!(
        store.get_count(),
        0,
        "seeded first_conflict_path_with_cache should perform zero object-store loads on a warm clean tree"
    );

    let _ = std::fs::remove_dir_all(&dir_path);
}
