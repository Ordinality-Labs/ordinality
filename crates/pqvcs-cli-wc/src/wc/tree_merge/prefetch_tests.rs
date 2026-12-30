use std::cell::RefCell;
use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::{merge_trees_deterministic, TreeCache};

struct BatchCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    single_gets: RefCell<Vec<ObjectId>>,
    batches: RefCell<Vec<Vec<ObjectId>>>,
}

impl<'a> BatchCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            single_gets: RefCell::new(Vec::new()),
            batches: RefCell::new(Vec::new()),
        }
    }

    fn reset(&self) {
        self.single_gets.borrow_mut().clear();
        self.batches.borrow_mut().clear();
    }

    fn all_batched_ids(&self) -> HashSet<ObjectId> {
        self.batches
            .borrow()
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect()
    }
}

impl ObjectStore for BatchCountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.single_gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.batches
            .borrow_mut()
            .push(ids.iter().map(|id| (*id).clone()).collect());
        self.inner.get_batch(ids)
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

#[test]
fn merge_trees_cold_batches_uncached_dirs_and_warm_skips_identical_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let unchanged_1 = put_tree(
        &store,
        vec![file_entry(b"u1.txt", put_blob(&store, b"u1\n"))],
    );
    let unchanged_2 = put_tree(
        &store,
        vec![file_entry(b"u2.txt", put_blob(&store, b"u2\n"))],
    );

    let d1_base = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"line1\nline2\n"))],
    );
    let d1_ours = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"ours1\nline2\n"))],
    );
    let d1_theirs = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"line1\ntheirs2\n"))],
    );

    let d2_base = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"x\ny\n"))],
    );
    let d2_ours = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"x-ours\ny\n"))],
    );
    let d2_theirs = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"x\ny-theirs\n"))],
    );

    let base = put_tree(
        &store,
        vec![
            dir_entry(b"d1", d1_base.clone()),
            dir_entry(b"d2", d2_base.clone()),
            dir_entry(b"unchanged_1", unchanged_1.clone()),
            dir_entry(b"unchanged_2", unchanged_2.clone()),
        ],
    );
    let ours = put_tree(
        &store,
        vec![
            dir_entry(b"d1", d1_ours.clone()),
            dir_entry(b"d2", d2_ours.clone()),
            dir_entry(b"unchanged_1", unchanged_1.clone()),
            dir_entry(b"unchanged_2", unchanged_2.clone()),
        ],
    );
    let theirs = put_tree(
        &store,
        vec![
            dir_entry(b"d1", d1_theirs.clone()),
            dir_entry(b"d2", d2_theirs.clone()),
            dir_entry(b"unchanged_1", unchanged_1.clone()),
            dir_entry(b"unchanged_2", unchanged_2.clone()),
        ],
    );

    // 1. Cold cache: differing directories AND uncached identical o == t == b
    // directories are batch-prefetched together (never falling back to single get).
    let counting = BatchCountingStore::new(&store);
    let mut cold_cache = TreeCache::new(&counting);
    let res = merge_trees_deterministic(
        &mut cold_cache,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert!(res.conflicts.is_empty());

    assert!(
        !counting.batches.borrow().is_empty(),
        "merge_trees should issue get_batch for differing multi-directory levels"
    );
    let batched = counting.all_batched_ids();
    for id in [
        &d1_base,
        &d1_ours,
        &d1_theirs,
        &d2_base,
        &d2_ours,
        &d2_theirs,
        &unchanged_1,
        &unchanged_2,
    ] {
        assert!(
            batched.contains(id),
            "expected uncached dir to be batch-prefetched on cold merge"
        );
    }
    assert!(
        !counting.single_gets.borrow().contains(&unchanged_1)
            && !counting.single_gets.borrow().contains(&unchanged_2),
        "batch-prefetched identical subtrees must not fall back to single get"
    );
    assert!(
        cold_cache.cached_clean_subtree_stats(&res.tree).is_some(),
        "clean merge over uncached identical directories must record Clean(TreeStats) for merged root"
    );

    // 2. Warm cache: persist and reload stats into a fresh TreeCache, then merge
    // again; identical o == t == b subtrees perform ZERO store reads (neither batch nor single).
    let tmp_dir = std::env::temp_dir().join(format!(
        "pqvcs-prefetch-warm-{}",
        pqvcs_kernel::history::ChangeId::random().unwrap().render()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    cold_cache.persist_local_stats_to(&tmp_dir);
    let cache_path = tmp_dir.join("tree-stats.cache");
    let loaded_index = crate::wc::tree::TreeStatsIndex::load_from(&cache_path, 65_536);

    counting.reset();
    let mut warm_cache = TreeCache::new(&counting);
    warm_cache.seed_stats_from_index(&loaded_index);
    let warm_res = merge_trees_deterministic(
        &mut warm_cache,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(warm_res.tree, res.tree);
    assert!(warm_res.conflicts.is_empty());

    let warm_batched = counting.all_batched_ids();
    assert!(
        !warm_batched.contains(&unchanged_1) && !warm_batched.contains(&unchanged_2),
        "warm-cache identical subtrees must never be included in prefetch_trees batches"
    );
    assert!(
        !counting.single_gets.borrow().contains(&unchanged_1)
            && !counting.single_gets.borrow().contains(&unchanged_2),
        "warm-cache identical subtrees must perform zero store reads"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn untouched_identical_dag_bomb_directory_rejected_by_tree_budget() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_blob = put_blob(&store, b"x\n");
    // Build a 22-level binary DAG bomb (2^22 > MAX_ENTRIES = 1_000_000) shared
    // identically across base, ours, and theirs.
    let mut cur = put_tree(&store, vec![file_entry(b"f", leaf_blob)]);
    for _ in 0..22 {
        cur = put_tree(
            &store,
            vec![dir_entry(b"a", cur.clone()), dir_entry(b"b", cur)],
        );
    }

    let make_root = |other_content: &[u8]| {
        put_tree(
            &store,
            vec![
                dir_entry(b"bomb", cur.clone()),
                file_entry(b"z.txt", put_blob(&store, other_content)),
            ],
        )
    };

    let base = make_root(b"line1\nline2\n");
    let ours = make_root(b"ours1\nline2\n");
    let theirs = make_root(b"line1\ntheirs2\n");

    let mut cache = TreeCache::new(&store);
    let err = merge_trees_deterministic(
        &mut cache,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .expect_err("untouched DAG-bomb directory must be rejected by TreeBudget");
    assert!(
        err.to_string().contains("entries")
            || err.to_string().contains("budget")
            || err.to_string().contains("limit"),
        "unexpected error for DAG-bomb rejection: {err}"
    );
}
