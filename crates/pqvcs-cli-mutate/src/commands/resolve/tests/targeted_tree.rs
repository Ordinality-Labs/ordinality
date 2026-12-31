use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_cli_wc::wc::resolution_cache::CachedResolution;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind, MultiConflict, Tree};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::super::cache::extract_cached_resolution;
use super::super::tree_lookup::{
    collect_all_conflict_paths, open_tree_cache, resolve_conflict_path_in_tree,
};
use super::super::{apply_conflict_side, apply_disk_state, load_conflict_in};
use super::{empty_side, side, temp_repo};
use crate::wc::portable::{NameFolding, Normalization};
use crate::wc::state::{Entry, WcState};
use crate::wc::tree::{build_tree, flatten, EmptyDirs, TreeCache};

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: AtomicUsize,
    puts: AtomicUsize,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
    }

    fn gets(&self) -> usize {
        self.gets.load(Ordering::Relaxed)
    }

    fn puts(&self) -> usize {
        self.puts.load(Ordering::Relaxed)
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn build_wide_tree_with_one_conflict(
    store: &dyn ObjectStore,
    unrelated_dirs: usize,
) -> (ObjectId, Vec<u8>, ObjectId, ObjectId) {
    let file_blob = store_file(
        store,
        HashAlgorithm::Sha384,
        b"clean file content\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let ours_blob = store_file(
        store,
        HashAlgorithm::Sha384,
        b"ours\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let theirs_blob = store_file(
        store,
        HashAlgorithm::Sha384,
        b"theirs\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::File, ours_blob.clone()),
            side(EntryKind::File, theirs_blob),
        ],
        origin: ConflictOrigin::Merge,
    };
    let conflict_id = store.put(&conflict.encode().unwrap()).unwrap();

    let mut flat = BTreeMap::new();
    for dir_idx in 0..unrelated_dirs {
        let path = format!("pkg_{dir_idx:04}/sub/file.txt").into_bytes();
        flat.insert(
            path,
            Entry {
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
        );
    }
    let conflict_path = b"target/nested/conflict.txt".to_vec();
    flat.insert(
        conflict_path.clone(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    );
    let root_id = build_tree(store, &flat).unwrap();
    (root_id, conflict_path, conflict_id, ours_blob)
}

#[test]
fn targeted_resolve_performs_o_depth_reads_and_writes_on_warm_cache() {
    let (dir, repo) = temp_repo("targeted-o-depth");
    let unrelated_dirs = 200usize;
    let (root_id, conflict_path, conflict_id, ours_blob) =
        build_wide_tree_with_one_conflict(repo.store(), unrelated_dirs);

    // Warm the local tree-stats index (simulating a previous command).
    {
        let mut warm = TreeCache::new(repo.store());
        let found = collect_all_conflict_paths(&mut warm, &root_id).unwrap();
        assert_eq!(found, vec![conflict_path.clone()]);
        // Also ensure root stats are computed and persisted.
        let mut dummy_flat = BTreeMap::new();
        warm.flatten(&root_id, &mut dummy_flat, None, EmptyDirs::Keep)
            .unwrap();
        warm.persist_local_stats(&repo);
    }

    let counting = CountingStore::new(repo.store());

    // 1. Targeted explicit-path lookup + patch_tree on warm local stats.
    counting.reset();
    let mut cache = open_tree_cache(&repo, &counting);
    let (resolved_path, entry) =
        resolve_conflict_path_in_tree(&mut cache, &root_id, &conflict_path, NameFolding::default())
            .unwrap();
    assert_eq!(resolved_path, conflict_path);
    assert_eq!(entry.target, conflict_id);
    let lookup_gets = counting.gets();
    assert!(
        lookup_gets <= 4,
        "expected O(depth) tree reads for targeted lookup, got {lookup_gets}"
    );

    let conflict = load_conflict_in(&counting, &entry.target).unwrap();
    let side_ours = conflict.adds.first().unwrap();
    let resolved_entry = apply_conflict_side(&counting, side_ours).unwrap();
    assert_eq!(
        extract_cached_resolution(resolved_entry.as_ref()),
        CachedResolution::Entry(Entry {
            kind: EntryKind::File,
            target: ours_blob.clone(),
        })
    );

    counting.reset();
    let mut changes = BTreeMap::new();
    changes.insert(conflict_path.clone(), resolved_entry);
    let patched_root = cache.patch_tree(&counting, &root_id, &changes).unwrap();
    let patch_gets = counting.gets();
    let patch_puts = counting.puts();
    assert!(
        patch_gets <= 4,
        "expected O(depth) reads during patch_tree on warm cache, got {patch_gets}"
    );
    assert_eq!(
        patch_puts, 3,
        "expected exactly depth=3 tree writes (root, target, target/nested), got {patch_puts}"
    );

    // 2. Verify exact root ObjectId parity against baseline flatten + build_tree.
    let old_root_tree = Tree::decode(&repo.store().get(&root_id).unwrap()).unwrap();
    let mut baseline_flat = BTreeMap::new();
    flatten(
        repo.store(),
        &old_root_tree,
        &mut baseline_flat,
        None,
        EmptyDirs::Keep,
    )
    .unwrap();
    baseline_flat.insert(
        conflict_path.clone(),
        Entry {
            kind: EntryKind::File,
            target: ours_blob,
        },
    );
    let baseline_root = build_tree(repo.store(), &baseline_flat).unwrap();
    assert_eq!(patched_root, baseline_root);

    // 3. Verify warm collect_all_conflict_paths skips all 200 clean subtrees.
    counting.reset();
    let mut list_cache = open_tree_cache(&repo, &counting);
    let listed = collect_all_conflict_paths(&mut list_cache, &root_id).unwrap();
    assert_eq!(listed, vec![conflict_path]);
    let list_gets = counting.gets();
    assert!(
        list_gets <= 4,
        "expected warm collect_conflict_paths to skip 200 clean subtrees, got {list_gets} reads"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn directory_conflict_mark_resolved_non_empty_and_empty_match_baseline() {
    let (dir, repo) = temp_repo("dir-conflict-parity");
    let a_blob = store_file(
        repo.store(),
        HashAlgorithm::Sha384,
        b"hello\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let keep_blob = store_file(
        repo.store(),
        HashAlgorithm::Sha384,
        b"unrelated\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let dir_conflict = MultiConflict {
        bases: vec![empty_side()],
        adds: vec![
            side(EntryKind::File, a_blob.clone()),
            side(EntryKind::File, keep_blob.clone()),
        ],
        origin: ConflictOrigin::Merge,
    };
    let conflict_id = repo.store().put(&dir_conflict.encode().unwrap()).unwrap();

    let mut initial_flat = BTreeMap::new();
    initial_flat.insert(
        b"other/keep.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: keep_blob.clone(),
        },
    );
    initial_flat.insert(
        b"item".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id,
        },
    );
    let initial_root = build_tree(repo.store(), &initial_flat).unwrap();

    // Case 1: non-empty directory on disk.
    fs::create_dir_all(repo.root().join("item/sub")).unwrap();
    fs::write(repo.root().join("item/sub/file.txt"), b"hello\n").unwrap();
    let resolved_non_empty = apply_disk_state(
        &repo,
        repo.store(),
        b"item",
        &dir_conflict,
        &WcState::default(),
        false,
    )
    .unwrap();
    let cached_non_empty = extract_cached_resolution(resolved_non_empty.as_ref());
    assert!(matches!(
        cached_non_empty,
        CachedResolution::Entry(Entry {
            kind: EntryKind::Directory,
            ..
        })
    ));

    let mut cache = TreeCache::new(repo.store());
    let mut changes = BTreeMap::new();
    changes.insert(b"item".to_vec(), resolved_non_empty);
    let patched_non_empty = cache
        .patch_tree(repo.store(), &initial_root, &changes)
        .unwrap();

    let mut baseline_flat = BTreeMap::new();
    baseline_flat.insert(
        b"other/keep.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: keep_blob.clone(),
        },
    );
    baseline_flat.insert(
        b"item/sub/file.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: a_blob,
        },
    );
    let baseline_non_empty = build_tree(repo.store(), &baseline_flat).unwrap();
    assert_eq!(patched_non_empty, baseline_non_empty);

    // Case 2: empty directory on disk -> treated as absent, matching baseline build_tree & cache.
    fs::remove_dir_all(repo.root().join("item")).unwrap();
    fs::create_dir_all(repo.root().join("item/empty_sub")).unwrap();
    let resolved_empty = apply_disk_state(
        &repo,
        repo.store(),
        b"item",
        &dir_conflict,
        &WcState::default(),
        false,
    )
    .unwrap();
    assert!(resolved_empty.is_none());
    assert_eq!(
        extract_cached_resolution(resolved_empty.as_ref()),
        CachedResolution::Absent
    );

    let mut empty_changes = BTreeMap::new();
    empty_changes.insert(b"item".to_vec(), resolved_empty);
    let patched_empty = cache
        .patch_tree(repo.store(), &initial_root, &empty_changes)
        .unwrap();

    let mut baseline_empty_flat = BTreeMap::new();
    baseline_empty_flat.insert(
        b"other/keep.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: keep_blob,
        },
    );
    let baseline_empty = build_tree(repo.store(), &baseline_empty_flat).unwrap();
    assert_eq!(patched_empty, baseline_empty);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn collect_all_conflict_paths_preserves_btreemap_sort_order_and_folded_sibling_resolution() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"c"),
    };
    let file_entry = Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"f"),
    };

    let mut flat = BTreeMap::new();
    flat.insert(b"a-b".to_vec(), conflict_entry.clone());
    flat.insert(b"a/b".to_vec(), conflict_entry.clone());
    flat.insert("Dir/Caf\u{00e9}.txt".as_bytes().to_vec(), conflict_entry);
    flat.insert("DIR/Caf\u{00e9}.txt".as_bytes().to_vec(), file_entry);
    let root = build_tree(&store, &flat).unwrap();

    let mut cache = TreeCache::new(&store);
    let paths = collect_all_conflict_paths(&mut cache, &root).unwrap();
    // BTreeMap byte order: b'-' (45) < b'/' (47), so "a-b" precedes "a/b".
    assert_eq!(
        paths,
        vec![
            "Dir/Caf\u{00e9}.txt".as_bytes().to_vec(),
            b"a-b".to_vec(),
            b"a/b".to_vec(),
        ]
    );

    // Non-conflicted sibling directory "DIR" must not cause false AmbiguousPath.
    let ci_canon = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let (resolved, _) = resolve_conflict_path_in_tree(
        &mut cache,
        &root,
        "dir/cafe\u{0301}.txt".as_bytes(),
        ci_canon,
    )
    .unwrap();
    assert_eq!(resolved, "Dir/Caf\u{00e9}.txt".as_bytes());
}

#[test]
#[ignore = "manual scaling benchmark"]
fn bench_baseline_vs_targeted_resolve_scaling() {
    use std::time::Instant;

    for &unrelated_dirs in &[500usize, 2_000, 5_000] {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let (root_id, conflict_path, _conflict_id, ours_blob) =
            build_wide_tree_with_one_conflict(&store, unrelated_dirs);

        // Warm TreeCache stats once (simulating persistent TreeStatsIndex).
        let mut warm = TreeCache::new(&store);
        let mut warm_flat = BTreeMap::new();
        warm.flatten(&root_id, &mut warm_flat, None, EmptyDirs::Keep)
            .unwrap();

        // Baseline: full-tree flatten + full-tree build_tree.
        let baseline_store = CountingStore::new(&store);
        let t0 = Instant::now();
        let root_tree = Tree::decode(&baseline_store.get(&root_id).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(
            &baseline_store,
            &root_tree,
            &mut flat,
            None,
            EmptyDirs::Keep,
        )
        .unwrap();
        let entry = flat.get(&conflict_path).unwrap().clone();
        let conflict = load_conflict_in(&baseline_store, &entry.target).unwrap();
        let side_ours = conflict.adds.first().unwrap();
        let resolved_entry = apply_conflict_side(&baseline_store, side_ours).unwrap();
        if let Some(e) = resolved_entry {
            flat.insert(conflict_path.clone(), e);
        } else {
            flat.remove(&conflict_path);
        }
        let baseline_root = build_tree(&baseline_store, &flat).unwrap();
        let baseline_elapsed = t0.elapsed();
        let baseline_gets = baseline_store.gets();
        let baseline_puts = baseline_store.puts();

        // Targeted: warm TreeCache stats persisted to .ord/tree-stats.cache and
        // reloaded into a fresh process-like TreeCache (no pre-decoded Tree objects).
        let (bench_dir, bench_repo) = temp_repo("bench-stats");
        warm.persist_local_stats(&bench_repo);

        let targeted_store = CountingStore::new(&store);
        let mut targeted_cache = TreeCache::new(&targeted_store);
        targeted_cache.load_local_stats(&bench_repo);

        let t1 = Instant::now();
        let (_resolved_path, target_entry) = resolve_conflict_path_in_tree(
            &mut targeted_cache,
            &root_id,
            &conflict_path,
            NameFolding::default(),
        )
        .unwrap();
        let conflict = load_conflict_in(&targeted_store, &target_entry.target).unwrap();
        let side_ours = conflict.adds.first().unwrap();
        let resolved_entry = apply_conflict_side(&targeted_store, side_ours).unwrap();
        let mut changes = BTreeMap::new();
        changes.insert(conflict_path.clone(), resolved_entry);
        let targeted_root = targeted_cache
            .patch_tree(&targeted_store, &root_id, &changes)
            .unwrap();
        let targeted_elapsed = t1.elapsed();
        let targeted_gets = targeted_store.gets();
        let targeted_puts = targeted_store.puts();

        // Also measure conflict listing (collect_all_conflict_paths) with warm stats.
        let list_store = CountingStore::new(&store);
        let mut list_cache = TreeCache::new(&list_store);
        list_cache.load_local_stats(&bench_repo);
        let t2 = Instant::now();
        let listed = collect_all_conflict_paths(&mut list_cache, &root_id).unwrap();
        let list_elapsed = t2.elapsed();
        let list_gets = list_store.gets();
        assert_eq!(listed, vec![conflict_path.clone()]);

        let _ = fs::remove_dir_all(&bench_dir);
        assert_eq!(targeted_root, baseline_root);
        let _ = ours_blob;
        eprintln!(
            "dirs={:>5} (total_trees={:>5}) | baseline: gets={:>5} puts={:>5} time={:>8.3}ms | targeted_resolve: gets={:>2} puts={:>2} time={:>6.3}ms | warm_list: gets={:>2} time={:>6.3}ms",
            unrelated_dirs,
            unrelated_dirs.saturating_mul(2).saturating_add(3),
            baseline_gets,
            baseline_puts,
            baseline_elapsed.as_secs_f64() * 1000.0,
            targeted_gets,
            targeted_puts,
            targeted_elapsed.as_secs_f64() * 1000.0,
            list_gets,
            list_elapsed.as_secs_f64() * 1000.0,
        );
    }
}
