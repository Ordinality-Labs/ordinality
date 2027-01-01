use std::collections::BTreeMap;
use std::time::Instant;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use crate::wc::state::Entry;
use crate::wc::tree::{validate_ord_tree_budget_cached, TreeCache, TreePatch};

use super::{conflict_paths_with_cache, merge_trees_deterministic};

/// Builds a multi-directory clean tree with `num_dirs` top-level directories,
/// each containing `files_per_dir` files. Returns `(root_id, untouched_dir_ids)`.
fn build_wide_clean_tree(
    store: &CountingStore<MemoryStore>,
    num_dirs: usize,
    files_per_dir: usize,
) -> (ObjectId, Vec<ObjectId>) {
    let file_id = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"clean content\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let mut top_entries = Vec::with_capacity(num_dirs);
    let mut dir_ids = Vec::with_capacity(num_dirs);
    for d in 0..num_dirs {
        let mut children = Vec::with_capacity(files_per_dir);
        for f in 0..files_per_dir {
            children.push(TreeEntry {
                name: format!("d{d:04}_file_{f:04}.txt").into_bytes(),
                kind: EntryKind::File,
                target: file_id.clone(),
            });
        }
        let sub = Tree::new(children).unwrap();
        let sub_id = store.inner().put(&sub.encode().unwrap()).unwrap();
        dir_ids.push(sub_id.clone());
        top_entries.push(TreeEntry {
            name: format!("dir_{d:04}").into_bytes(),
            kind: EntryKind::Directory,
            target: sub_id,
        });
    }
    let root = Tree::new(top_entries).unwrap();
    let root_id = store.inner().put(&root.encode().unwrap()).unwrap();
    (root_id, dir_ids)
}

#[test]
fn merge_after_patch_tree_and_splice_short_circuits_untouched_clean_subtrees_with_zero_reads() {
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    let (base_root, dir_ids) = build_wide_clean_tree(&store, 32, 8);
    let untouched_dirs = dir_ids.get(2..).unwrap();

    // Warm base tree clean summaries into a TreeCache.
    let mut warm_cache = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut warm_cache, &base_root, b"").unwrap();
    assert!(warm_cache.cached_clean_subtree_stats(&base_root).is_some());

    // Edit one file in dir_0000 via patch_tree (ours).
    let ours_blob = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"ours edit\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let mut patch = BTreeMap::new();
    patch.insert(
        b"dir_0000/file_0000.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: ours_blob,
        }),
    );
    let ours_root = warm_cache.patch_tree(&store, &base_root, &patch).unwrap();
    assert!(warm_cache.cached_clean_subtree_stats(&ours_root).is_some());

    // Edit one file in dir_0001 via splice (theirs).
    let theirs_blob = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"theirs edit\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let theirs_root = warm_cache
        .splice(
            &base_root,
            &[(
                b"dir_0001/file_0000.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: theirs_blob,
                }),
            )],
        )
        .unwrap();
    assert!(warm_cache
        .cached_clean_subtree_stats(&theirs_root)
        .is_some());

    // Persist records into a fresh TreeCache (simulating next command reading .ord/tree-stats.cache).
    let dir = std::env::temp_dir().join(format!(
        "ord-merge-conflict-prop-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    warm_cache.persist_local_stats_to(&dir);
    let index =
        pqvcs_cli_core::wc::tree::TreeStatsIndex::load_from(&dir.join("tree-stats.cache"), 65_536);
    let _ = std::fs::remove_dir_all(&dir);

    let mut merge_cache = TreeCache::new(&store);
    merge_cache.seed_stats_from_index(&index);
    store.reset();

    // 1. Root short-circuit: ours == base -> returns theirs with ZERO store reads!
    let ff = merge_trees_deterministic(
        &mut merge_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &base_root,
        &theirs_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(ff.tree, theirs_root);
    assert!(ff.conflicts.is_empty());
    assert_eq!(
        store.get_count(),
        0,
        "root short-circuit on clean spliced tree must perform zero ObjectStore reads"
    );

    // 2. 3-way merge of disjoint edits in dir_0000 and dir_0001:
    // untouched directories dir_0002..dir_0031 must have ZERO ObjectStore reads.
    let merged = merge_trees_deterministic(
        &mut merge_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert!(merged.conflicts.is_empty());
    for untouched in untouched_dirs {
        assert_eq!(
            store.get_count_for(untouched),
            0,
            "untouched clean subtree must perform zero ObjectStore reads during 3-way merge"
        );
    }

    // 3. conflict_paths_with_cache on merged clean root also performs zero ObjectStore reads.
    store.reset();
    let conflicts = conflict_paths_with_cache(&mut merge_cache, &merged.tree).unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(
        store.get_count(),
        0,
        "conflict_paths_with_cache on clean merged root must hit cache with zero store reads"
    );
}

#[test]
#[ignore = "manual before/after scaling benchmark on multi-thousand-file clean tree"]
fn benchmark_clean_tree_merge_and_conflict_queries_before_vs_after() {
    let store = CountingStore::new(MemoryStore::new(HashAlgorithm::Sha384));
    // 256 dirs x 16 files = 4,096 files.
    let (base_root, _dir_ids) = build_wide_clean_tree(&store, 256, 16);

    let mut warm_cache = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut warm_cache, &base_root, b"").unwrap();

    let ours_blob = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"ours\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let theirs_blob = store_file(
        &store.inner(),
        HashAlgorithm::Sha384,
        b"theirs\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let mut patch = BTreeMap::new();
    patch.insert(
        b"dir_0000/file_0000.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: ours_blob,
        }),
    );
    let ours_root = warm_cache.patch_tree(&store, &base_root, &patch).unwrap();
    let theirs_root = warm_cache
        .splice(
            &base_root,
            &[(
                b"dir_0001/file_0000.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: theirs_blob,
                }),
            )],
        )
        .unwrap();

    let dir = std::env::temp_dir().join(format!(
        "ord-merge-conflict-prop-bench-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    warm_cache.persist_local_stats_to(&dir);
    let index =
        pqvcs_cli_core::wc::tree::TreeStatsIndex::load_from(&dir.join("tree-stats.cache"), 65_536);
    let _ = std::fs::remove_dir_all(&dir);

    // Cold ("before": unseeded TreeCache, no clean conflict summaries).
    store.reset();
    let cold_merge_start = Instant::now();
    let mut cold_cache = TreeCache::new(&store);
    let _ = merge_trees_deterministic(
        &mut cold_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    let cold_merge_elapsed = cold_merge_start.elapsed();
    let cold_merge_reads = store.get_count();

    store.reset();
    let cold_query_start = Instant::now();
    for _ in 0..8 {
        let mut c = TreeCache::new(&store);
        assert!(conflict_paths_with_cache(&mut c, &ours_root)
            .unwrap()
            .is_empty());
    }
    let cold_query_elapsed = cold_query_start.elapsed();
    let cold_query_reads = store.get_count();

    // Warm ("after": seeded from persisted TreeStatsIndex with Clean summaries).
    store.reset();
    let warm_merge_start = Instant::now();
    let mut seeded_cache = TreeCache::new(&store);
    seeded_cache.seed_stats_from_index(&index);
    let _ = merge_trees_deterministic(
        &mut seeded_cache,
        HashAlgorithm::Sha384,
        &base_root,
        &ours_root,
        &theirs_root,
        ConflictOrigin::Merge,
    )
    .unwrap();
    let warm_merge_elapsed = warm_merge_start.elapsed();
    let warm_merge_reads = store.get_count();

    store.reset();
    let warm_query_start = Instant::now();
    let mut shared_query_cache = TreeCache::new(&store);
    shared_query_cache.seed_stats_from_index(&index);
    for _ in 0..8 {
        assert!(
            conflict_paths_with_cache(&mut shared_query_cache, &ours_root)
                .unwrap()
                .is_empty()
        );
    }
    let warm_query_elapsed = warm_query_start.elapsed();
    let warm_query_reads = store.get_count();

    eprintln!(
        "BENCHMARK (4,096 files, 256 dirs):\n\
         merge cold:  reads={cold_merge_reads}, elapsed={cold_merge_elapsed:?}\n\
         merge warm:  reads={warm_merge_reads}, elapsed={warm_merge_elapsed:?}\n\
         query cold:  reads={cold_query_reads}, elapsed={cold_query_elapsed:?}\n\
         query warm:  reads={warm_query_reads}, elapsed={warm_query_elapsed:?}"
    );
    assert!(warm_merge_reads < cold_merge_reads);
    assert_eq!(warm_query_reads, 0);
}
