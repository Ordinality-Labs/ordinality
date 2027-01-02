use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use crate::wc::state::{Entry, FlatEntries};
use crate::wc::tree::{
    build_tree, validate_ord_tree_budget_cached, EmptyDirs, TreeBudget, TreeCache, TreePatch,
    TreeStats,
};

struct BatchCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    single_gets: RefCell<Vec<ObjectId>>,
    batches: RefCell<Vec<Vec<ObjectId>>>,
    corrupt_bytes: RefCell<HashMap<ObjectId, Vec<u8>>>,
}

impl<'a> BatchCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            single_gets: RefCell::new(Vec::new()),
            batches: RefCell::new(Vec::new()),
            corrupt_bytes: RefCell::new(HashMap::new()),
        }
    }

    fn with_corrupt(self, id: ObjectId, bytes: Vec<u8>) -> Self {
        self.corrupt_bytes.borrow_mut().insert(id, bytes);
        self
    }

    fn batch_sizes(&self) -> Vec<usize> {
        self.batches.borrow().iter().map(Vec::len).collect()
    }

    fn all_batched_ids(&self) -> HashSet<ObjectId> {
        self.batches
            .borrow()
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect()
    }

    fn single_gets(&self) -> Vec<ObjectId> {
        self.single_gets.borrow().clone()
    }

    fn reset_counts(&self) {
        self.single_gets.borrow_mut().clear();
        self.batches.borrow_mut().clear();
    }

    fn read_raw(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if let Some(bytes) = self.corrupt_bytes.borrow().get(id) {
            return Ok(bytes.clone());
        }
        self.inner.get(id)
    }
}

impl ObjectStore for BatchCountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.single_gets.borrow_mut().push(id.clone());
        self.read_raw(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        if self.corrupt_bytes.borrow().contains_key(id) {
            return Ok(true);
        }
        self.inner.contains(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.batches
            .borrow_mut()
            .push(ids.iter().map(|id| (*id).clone()).collect());
        ids.iter().map(|id| self.read_raw(id)).collect()
    }
}

fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn put_blob(store: &MemoryStore, content: &[u8]) -> ObjectId {
    let blob = Blob {
        content: content.to_vec(),
    };
    store.put(&blob.encode().unwrap()).unwrap()
}

fn file_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::File,
        target,
    }
}

fn dir_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }
}

fn conflict_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Conflict,
        target,
    }
}

#[test]
fn prefetch_trees_windows_dedups_skips_cached_and_ignores_kinds_and_blobs() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut dir_ids = Vec::new();
    for i in 0..80usize {
        let b = put_blob(&store, format!("blob-{i}").as_bytes());
        let d = put_tree(&store, vec![file_entry(b"f.txt", b)]);
        dir_ids.push(d);
    }
    let non_tree_blob = put_blob(&store, b"plain-blob-payload");
    let damaged_tree_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"damaged-tree-id");
    let mut damaged_tree_bytes = Tree::TAG.name().as_bytes().to_vec();
    damaged_tree_bytes.push(0);
    damaged_tree_bytes.extend_from_slice(b"corrupt-body");

    let counting =
        BatchCountingStore::new(&store).with_corrupt(damaged_tree_id.clone(), damaged_tree_bytes);
    let mut cache = TreeCache::new(&counting);

    // Fewer than 2 uncached IDs skips get_batch completely.
    if let Some(first) = dir_ids.first() {
        cache.prefetch_trees(&[first]);
        cache.prefetch_trees(&[first, first]);
    }
    assert!(counting.batch_sizes().is_empty());

    // Pre-cache one directory so prefetch_trees skips it.
    let first_id = dir_ids.first().unwrap().clone();
    let _ = cache.load(&first_id).unwrap();
    counting.reset_counts();

    // Pass 80 dirs (1 cached, 79 uncached) + duplicates + 1 blob + 1 damaged tree = 81 uncached.
    let mut query: Vec<&ObjectId> = dir_ids.iter().collect();
    query.extend(dir_ids.iter().take(5));
    query.push(&non_tree_blob);
    query.push(&damaged_tree_id);
    cache.prefetch_trees(&query);

    assert_eq!(
        counting.batch_sizes(),
        vec![64, 17],
        "81 unique uncached IDs should be fetched in bounded 64-object windows"
    );
    assert!(
        !counting.all_batched_ids().contains(&first_id),
        "already-cached tree ID must be skipped"
    );
    assert_eq!(
        cache.kinds.len(),
        0,
        "prefetch_trees must not populate kinds"
    );
    assert_eq!(
        cache.blob_bytes(),
        0,
        "prefetch_trees must not populate blobs"
    );
    assert!(cache.get_blob(&non_tree_blob).is_none());

    // Non-tree-tagged payload is cached as None: try_load & load_if_tree hit cache with zero gets.
    counting.reset_counts();
    assert!(cache.try_load(&non_tree_blob).unwrap().is_none());
    assert!(cache.load_if_tree(&non_tree_blob).unwrap().is_none());
    assert!(counting.single_gets().is_empty());

    // Damaged tree-tagged payload was left uncached so load_if_tree still reports decode error.
    assert!(cache.load_if_tree(&damaged_tree_id).is_err());
    assert_eq!(counting.single_gets(), vec![damaged_tree_id]);
}

#[test]
fn prefetch_trees_caps_at_half_max_entries_and_preserves_active_ancestors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let anchor = put_tree(&store, Vec::new());
    let mut children = Vec::new();
    for i in 0..12usize {
        let b = put_blob(&store, format!("child-{i}").as_bytes());
        children.push(put_tree(&store, vec![file_entry(b"a", b)]));
    }

    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::with_max_entries(&counting, 10);
    let _ = cache.load(&anchor).unwrap();
    counting.reset_counts();

    let refs: Vec<&ObjectId> = children.iter().collect();
    cache.prefetch_trees(&refs);

    assert_eq!(
        counting.batch_sizes(),
        vec![5],
        "prefetch_trees must cap each call to max_entries / 2"
    );
    assert!(
        cache.trees.entries.contains_key(&anchor),
        "active ancestor must not be evicted by child prefetch"
    );
    assert!(cache.trees.len() <= 10);
}

#[test]
fn flatten_entries_and_budget_validation_use_get_batch_for_multi_dir_levels() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat = BTreeMap::new();
    for d in 0..6usize {
        for s in 0..3usize {
            let path = format!("d{d:02}/s{s:02}/file.txt").into_bytes();
            let b = put_blob(&store, &path);
            flat.insert(
                path,
                Entry {
                    kind: EntryKind::File,
                    target: b,
                },
            );
        }
    }
    let root = build_tree(&store, &flat).unwrap();

    // 1. flatten_entries
    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut out = FlatEntries::new();
    cache
        .flatten_entries(&root, &mut out, None, EmptyDirs::Keep)
        .unwrap();
    assert_eq!(out.len(), flat.len());
    assert!(
        !counting.batch_sizes().is_empty(),
        "flatten_entries should issue get_batch for multi-directory levels"
    );
    assert_eq!(
        counting.single_gets(),
        vec![root.clone()],
        "only root tree should require a single get() call"
    );

    // 2. validate_ord_tree_budget_cached
    let counting_budget = BatchCountingStore::new(&store);
    let mut cache_budget = TreeCache::new(&counting_budget);
    validate_ord_tree_budget_cached(&mut cache_budget, &root, b"").unwrap();
    assert!(
        !counting_budget.batch_sizes().is_empty(),
        "validate_ord_tree_budget_cached should issue get_batch for multi-directory levels"
    );
    assert_eq!(
        counting_budget.single_gets(),
        vec![root],
        "only root tree should require a single get() call during budget validation"
    );
}

#[test]
fn diff_trees_batches_differing_dirs_and_never_prefetches_identical_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let shared_1 = put_tree(
        &store,
        vec![file_entry(b"same1.txt", put_blob(&store, b"s1"))],
    );
    let shared_2 = put_tree(
        &store,
        vec![file_entry(b"same2.txt", put_blob(&store, b"s2"))],
    );
    let old_a = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"old-a"))],
    );
    let new_a = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"new-a"))],
    );
    let old_b = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"old-b"))],
    );
    let new_b = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"new-b"))],
    );

    let old_root = put_tree(
        &store,
        vec![
            dir_entry(b"a", old_a.clone()),
            dir_entry(b"b", old_b.clone()),
            dir_entry(b"shared_1", shared_1.clone()),
            dir_entry(b"shared_2", shared_2.clone()),
        ],
    );
    let new_root = put_tree(
        &store,
        vec![
            dir_entry(b"a", new_a.clone()),
            dir_entry(b"b", new_b.clone()),
            dir_entry(b"shared_1", shared_1.clone()),
            dir_entry(b"shared_2", shared_2.clone()),
        ],
    );

    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let diff = cache.diff_trees(&old_root, &new_root).unwrap();
    assert_eq!(diff.len(), 2);

    let batched = counting.all_batched_ids();
    assert!(
        !counting.batch_sizes().is_empty(),
        "diff_trees should batch differing child directories"
    );
    assert!(batched.contains(&old_a));
    assert!(batched.contains(&new_a));
    assert!(batched.contains(&old_b));
    assert!(batched.contains(&new_b));
    assert!(
        !batched.contains(&shared_1) && !batched.contains(&shared_2),
        "identical subtrees must never be included in prefetch_trees batches"
    );
    assert!(
        !counting.single_gets().contains(&shared_1) && !counting.single_gets().contains(&shared_2),
        "identical subtrees must never be read via single get either"
    );
}

#[test]
fn conflict_walkers_batch_dirs_respect_early_exit_cap_and_skip_clean_memoized() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut clean_dirs = Vec::new();
    for i in 0..24usize {
        let b = put_blob(&store, format!("clean-{i}").as_bytes());
        clean_dirs.push(put_tree(&store, vec![file_entry(b"ok.txt", b)]));
    }
    let conflict_leaf = ObjectId::of_encoded(HashAlgorithm::Sha384, b"conflict-leaf");
    let conflicted_dir = put_tree(&store, vec![conflict_entry(b"c.txt", conflict_leaf)]);

    let mut entries: Vec<TreeEntry> = clean_dirs
        .iter()
        .enumerate()
        .map(|(i, id)| dir_entry(format!("d_{i:02}").as_bytes(), id.clone()))
        .collect();
    entries.push(dir_entry(b"z_conflict", conflicted_dir.clone()));
    let root = put_tree(&store, entries);

    // 1. has_conflict: early-exit walker caps leading batch to <= 16.
    let counting_has = BatchCountingStore::new(&store);
    let mut cache_has = TreeCache::new(&counting_has);
    assert!(cache_has.has_conflict(&root).unwrap());
    assert!(
        counting_has.batch_sizes().first().copied().unwrap_or(0) <= 16,
        "subtree_has_conflict must cap its leading prefetch batch"
    );
    assert!(
        !counting_has.batch_sizes().is_empty(),
        "has_conflict should issue get_batch for multi-directory levels"
    );

    // 2. collect_conflict_paths: full walk batches all 25 dirs, then skips clean-memoized dirs.
    let counting_collect = BatchCountingStore::new(&store);
    let mut cache_collect = TreeCache::new(&counting_collect);
    let mut out = Vec::new();
    let mut budget = TreeBudget::default();
    cache_collect
        .collect_conflict_paths(&root, b"", 0, &mut budget, &mut out)
        .unwrap();
    assert_eq!(out, vec![b"z_conflict/c.txt".to_vec()]);
    assert_eq!(counting_collect.batch_sizes(), vec![25]);

    // Re-running collect_conflict_paths on a new root sharing all 24 clean dirs
    // should skip the clean-memoized dirs completely.
    let second_conflict_dir = put_tree(
        &store,
        vec![conflict_entry(
            b"c2.txt",
            ObjectId::of_encoded(HashAlgorithm::Sha384, b"conflict-leaf-2"),
        )],
    );
    let mut entries_v2: Vec<TreeEntry> = clean_dirs
        .iter()
        .enumerate()
        .map(|(i, id)| dir_entry(format!("d_{i:02}").as_bytes(), id.clone()))
        .collect();
    entries_v2.push(dir_entry(b"z_conflict", second_conflict_dir));
    let root_v2 = put_tree(&store, entries_v2);
    counting_collect.reset_counts();
    out.clear();
    let mut budget2 = TreeBudget::default();
    cache_collect
        .collect_conflict_paths(&root_v2, b"", 0, &mut budget2, &mut out)
        .unwrap();
    assert_eq!(out, vec![b"z_conflict/c2.txt".to_vec()]);
    assert!(
        counting_collect.batch_sizes().is_empty(),
        "clean-memoized subtrees must not be prefetched"
    );
}

#[test]
fn missing_and_corrupt_child_dirs_preserve_exact_dfs_error_order() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let ok_dir = put_tree(&store, vec![file_entry(b"ok.txt", put_blob(&store, b"ok"))]);
    let missing_a = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing-dir-a");
    let missing_b = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing-dir-b");
    let root = put_tree(
        &store,
        vec![
            dir_entry(b"0_ok", ok_dir),
            dir_entry(b"1_missing_a", missing_a.clone()),
            dir_entry(b"2_missing_b", missing_b),
        ],
    );

    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut flat = FlatEntries::new();
    let err = cache
        .flatten_entries(&root, &mut flat, None, EmptyDirs::Keep)
        .unwrap_err();
    // 0_ok was emitted before hitting 1_missing_a in DFS order.
    assert_eq!(flat.len(), 1);
    assert!(
        matches!(
            err,
            crate::error::CliError::Kernel(KernelError::NotFound(_))
        ),
        "expected NotFound for first missing child in DFS order, got {err:?}"
    );
    if let crate::error::CliError::Kernel(KernelError::NotFound(not_found_id)) = err {
        assert_eq!(
            not_found_id, missing_a,
            "must fail on first missing child (1_missing_a), not later sibling"
        );
    }

    // Same for validate_ord_tree_budget_cached with corrupt tree-tagged child.
    let corrupt_a = ObjectId::of_encoded(HashAlgorithm::Sha384, b"corrupt-a");
    let mut corrupt_bytes = Tree::TAG.name().as_bytes().to_vec();
    corrupt_bytes.push(0);
    corrupt_bytes.extend_from_slice(b"bad");
    let root_corrupt = put_tree(
        &store,
        vec![
            dir_entry(b"a_corrupt", corrupt_a.clone()),
            dir_entry(
                b"b_missing",
                ObjectId::of_encoded(HashAlgorithm::Sha384, b"m"),
            ),
        ],
    );
    let counting_corrupt = BatchCountingStore::new(&store).with_corrupt(corrupt_a, corrupt_bytes);
    let mut cache_corrupt = TreeCache::new(&counting_corrupt);
    let err = validate_ord_tree_budget_cached(&mut cache_corrupt, &root_corrupt, b"").unwrap_err();
    assert!(
        matches!(err, crate::error::CliError::Kernel(KernelError::Decode(_))),
        "must report Decode error on a_corrupt before NotFound on b_missing, got {err:?}"
    );
}

#[test]
fn full_mode_patch_tree_and_splice_into_batch_prefetch_unchanged_siblings() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat = BTreeMap::new();
    for d in 0..8usize {
        for s in 0..2usize {
            let path = format!("d{d:02}/s{s:02}/file.txt").into_bytes();
            let b = put_blob(&store, &path);
            flat.insert(
                path,
                Entry {
                    kind: EntryKind::File,
                    target: b,
                },
            );
        }
    }
    let root = build_tree(&store, &flat).unwrap();
    let root_tree = Tree::decode(&store.get(&root).unwrap()).unwrap();
    let unchanged_siblings: Vec<ObjectId> = root_tree
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::Directory && e.name.as_slice() != b"d03")
        .map(|e| e.target.clone())
        .collect();
    assert_eq!(unchanged_siblings.len(), 7);

    let edited_blob = put_blob(&store, b"edited-content");
    let edited_entry = Entry {
        kind: EntryKind::File,
        target: edited_blob,
    };

    // 1. Cold-cache patch_tree (full mode)
    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut changes = BTreeMap::new();
    changes.insert(b"d03/s00/file.txt".to_vec(), Some(edited_entry.clone()));
    let _patched = cache.patch_tree(&counting, &root, &changes).unwrap();
    assert!(
        !counting.batch_sizes().is_empty(),
        "cold-cache full-mode patch_tree must batch-prefetch uncached unchanged siblings"
    );
    let batched = counting.all_batched_ids();
    let singles: HashSet<ObjectId> = counting.single_gets().into_iter().collect();
    for sibling in &unchanged_siblings {
        assert!(
            batched.contains(sibling),
            "unchanged sibling {sibling:?} should be prefetched via get_batch in patch_tree"
        );
        assert!(
            !singles.contains(sibling),
            "unchanged sibling {sibling:?} must not fall back to serial get in patch_tree"
        );
    }

    // 2. Cold-cache splice_into (full mode)
    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let _spliced = cache
        .splice_into(
            &counting,
            &root,
            &[(b"d03/s00/file.txt".to_vec(), TreePatch::Set(edited_entry))],
        )
        .unwrap();
    assert!(
        !counting.batch_sizes().is_empty(),
        "cold-cache full-mode splice_into must batch-prefetch uncached unchanged siblings"
    );
    let batched = counting.all_batched_ids();
    let singles: HashSet<ObjectId> = counting.single_gets().into_iter().collect();
    for sibling in &unchanged_siblings {
        assert!(
            batched.contains(sibling),
            "unchanged sibling {sibling:?} should be prefetched via get_batch in splice_into"
        );
        assert!(
            !singles.contains(sibling),
            "unchanged sibling {sibling:?} must not fall back to serial get in splice_into"
        );
    }
}

#[test]
fn full_mode_sibling_prefetch_skips_satisfied_stats_non_tree_and_tiny_cache() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut entries = Vec::new();
    let mut dir_ids = Vec::new();
    for d in 0..6usize {
        let b = put_blob(&store, format!("blob-{d}").as_bytes());
        let sub = put_tree(&store, vec![file_entry(b"file.txt", b)]);
        dir_ids.push(sub.clone());
        entries.push(dir_entry(format!("d{d:02}").as_bytes(), sub));
    }
    let opaque_blob = put_blob(&store, b"opaque-non-tree");
    entries.push(dir_entry(b"d_opaque", opaque_blob.clone()));
    let root = put_tree(&store, entries);

    let edited_entry = Entry {
        kind: EntryKind::File,
        target: put_blob(&store, b"updated"),
    };
    let satisfied_stats = TreeStats::from_verified_parts(1, 8, 0).unwrap();

    // 1. patch_tree skips directories already satisfied in self.stats and non-tree None entries.
    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    for id in dir_ids.iter().take(3) {
        cache.seed_stats(id.clone(), satisfied_stats);
    }
    cache.insert_stats(opaque_blob.clone(), None);
    let mut changes = BTreeMap::new();
    changes.insert(b"d05/file.txt".to_vec(), Some(edited_entry.clone()));
    let _ = cache.patch_tree(&counting, &root, &changes).unwrap();
    let batched = counting.all_batched_ids();
    for id in dir_ids.iter().take(3) {
        assert!(
            !batched.contains(id),
            "already-satisfied stats directory {id:?} must not be prefetched in patch_tree"
        );
    }
    assert!(
        !batched.contains(&opaque_blob),
        "cached non-tree None directory must not be prefetched in patch_tree"
    );
    for id in dir_ids.iter().skip(3).take(2) {
        assert!(
            batched.contains(id),
            "uncached unchanged sibling {id:?} should be prefetched in patch_tree"
        );
    }

    // 2. splice_into skips directories already satisfied in self.stats and non-tree None entries.
    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    for id in dir_ids.iter().take(3) {
        cache.seed_stats(id.clone(), satisfied_stats);
    }
    cache.insert_stats(opaque_blob.clone(), None);
    let _ = cache
        .splice_into(
            &counting,
            &root,
            &[(
                b"d05/file.txt".to_vec(),
                TreePatch::Set(edited_entry.clone()),
            )],
        )
        .unwrap();
    let batched = counting.all_batched_ids();
    for id in dir_ids.iter().take(3) {
        assert!(
            !batched.contains(id),
            "already-satisfied stats directory {id:?} must not be prefetched in splice_into"
        );
    }
    assert!(
        !batched.contains(&opaque_blob),
        "cached non-tree None directory must not be prefetched in splice_into"
    );
    for id in dir_ids.iter().skip(3).take(2) {
        assert!(
            batched.contains(id),
            "uncached unchanged sibling {id:?} should be prefetched in splice_into"
        );
    }

    // 3. Tiny cache (trees.max_entries < 8) skips batch prefetching entirely.
    let counting = BatchCountingStore::new(&store);
    let mut tiny_patch = TreeCache::with_max_entries(&counting, 7);
    let _ = tiny_patch.patch_tree(&counting, &root, &changes).unwrap();
    assert!(
        counting.batch_sizes().is_empty(),
        "patch_tree must not issue get_batch when trees.max_entries < 8"
    );

    let counting = BatchCountingStore::new(&store);
    let mut tiny_splice = TreeCache::with_max_entries(&counting, 7);
    let _ = tiny_splice
        .splice_into(
            &counting,
            &root,
            &[(b"d05/file.txt".to_vec(), TreePatch::Set(edited_entry))],
        )
        .unwrap();
    assert!(
        counting.batch_sizes().is_empty(),
        "splice_into must not issue get_batch when trees.max_entries < 8"
    );
}
