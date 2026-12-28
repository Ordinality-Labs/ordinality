use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use super::tests::CountingStore;
use super::{conflict_paths, merge_trees_with_cache, TreeBudget, TreeCache};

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
fn merge_trees_with_cache_reuses_clean_subtree_summaries_across_commits() {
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

        let res = merge_trees_with_cache(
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
