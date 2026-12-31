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

#[test]
fn text_merge_single_blob_multi_chunk_and_early_binary_exit_batch_once() {
    use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
    use pqvcs_kernel::object::FileManifest;

    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. Single-blob 3-way text merge: one get_batch for the 3 file roots, zero single gets.
    let b_blob = put_blob(&store, b"line1\nline2\nline3\n");
    let o_blob = put_blob(&store, b"ours1\nline2\nline3\n");
    let t_blob = put_blob(&store, b"line1\nline2\ntheirs3\n");
    let base = put_tree(&store, vec![file_entry(b"doc.txt", b_blob.clone())]);
    let ours = put_tree(&store, vec![file_entry(b"doc.txt", o_blob.clone())]);
    let theirs = put_tree(&store, vec![file_entry(b"doc.txt", t_blob.clone())]);

    let counting = BatchCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let res = merge_trees_deterministic(
        &mut cache,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert!(res.conflicts.is_empty());
    let file_batches: Vec<_> = counting
        .batches
        .borrow()
        .iter()
        .filter(|b| b.contains(&b_blob) && b.contains(&o_blob) && b.contains(&t_blob))
        .cloned()
        .collect();
    assert_eq!(
        file_batches.len(),
        1,
        "expected exactly one get_batch for the 3 single-blob text sides"
    );
    let single_gets = counting.single_gets.borrow();
    assert!(
        !single_gets.contains(&b_blob)
            && !single_gets.contains(&o_blob)
            && !single_gets.contains(&t_blob),
        "single-blob text merge must not issue single store.get calls for file roots"
    );
    drop(single_gets);

    let merged_tree = Tree::decode(&store.get(&res.tree).unwrap()).unwrap();
    let merged_bytes = read_file(&store, &merged_tree.entries()[0].target).unwrap();
    assert_eq!(merged_bytes, b"ours1\nline2\ntheirs3\n");

    // 2. Multi-chunk (> 1 MiB) text merge: one get_batch for 3 manifests, zero duplicate gets.
    let pad = "middle line\n".repeat(100_000); // ~1.2 MiB
    let b_text = format!("header\n{pad}footer\n");
    let o_text = format!("HEADER-OURS\n{pad}footer\n");
    let t_text = format!("header\n{pad}FOOTER-THEIRS\n");
    let b_man = store_file(
        &store,
        HashAlgorithm::Sha384,
        b_text.as_bytes(),
        &ChunkerParams::default(),
    )
    .unwrap();
    let o_man = store_file(
        &store,
        HashAlgorithm::Sha384,
        o_text.as_bytes(),
        &ChunkerParams::default(),
    )
    .unwrap();
    let t_man = store_file(
        &store,
        HashAlgorithm::Sha384,
        t_text.as_bytes(),
        &ChunkerParams::default(),
    )
    .unwrap();
    let b_manifest = FileManifest::decode(&store.get(&b_man).unwrap()).unwrap();
    let o_manifest = FileManifest::decode(&store.get(&o_man).unwrap()).unwrap();
    let t_manifest = FileManifest::decode(&store.get(&t_man).unwrap()).unwrap();
    assert!(b_manifest.chunks.len() > 1);

    let base_mc = put_tree(&store, vec![file_entry(b"big.txt", b_man.clone())]);
    let ours_mc = put_tree(&store, vec![file_entry(b"big.txt", o_man.clone())]);
    let theirs_mc = put_tree(&store, vec![file_entry(b"big.txt", t_man.clone())]);

    counting.reset();
    let mut cache_mc = TreeCache::new(&counting);
    let res_mc = merge_trees_deterministic(
        &mut cache_mc,
        HashAlgorithm::Sha384,
        &base_mc,
        &ours_mc,
        &theirs_mc,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert!(res_mc.conflicts.is_empty());
    let man_batches: Vec<_> = counting
        .batches
        .borrow()
        .iter()
        .filter(|b| b.contains(&b_man) && b.contains(&o_man) && b.contains(&t_man))
        .cloned()
        .collect();
    assert_eq!(
        man_batches.len(),
        1,
        "expected exactly one get_batch for the 3 multi-chunk manifests"
    );
    let chunk_gets: Vec<_> = counting
        .single_gets
        .borrow()
        .iter()
        .filter(|id| *id != &base_mc && *id != &ours_mc && *id != &theirs_mc)
        .cloned()
        .collect();
    assert_eq!(
        chunk_gets,
        vec![
            b_manifest.chunks[0].0.clone(),
            o_manifest.chunks[0].0.clone(),
            t_manifest.chunks[0].0.clone(),
        ],
        "expected exactly one chunk-0 store.get per side and zero manifest re-reads"
    );

    let merged_mc_tree = Tree::decode(&store.get(&res_mc.tree).unwrap()).unwrap();
    let merged_mc_bytes = read_file(&store, &merged_mc_tree.entries()[0].target).unwrap();
    assert_eq!(
        merged_mc_bytes,
        format!("HEADER-OURS\n{pad}FOOTER-THEIRS\n").into_bytes()
    );

    // 3. Multi-chunk binary early exit: one get_batch for 3 manifests, only chunk 0 of base fetched.
    let mut bin_b = vec![0u8; 2 << 20];
    let mut bin_o = vec![0u8; 2 << 20];
    let mut bin_t = vec![0u8; 2 << 20];
    bin_b[0] = 1;
    bin_o[0] = 2;
    bin_t[0] = 3;
    let bin_b_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &bin_b,
        &ChunkerParams::default(),
    )
    .unwrap();
    let bin_o_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &bin_o,
        &ChunkerParams::default(),
    )
    .unwrap();
    let bin_t_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &bin_t,
        &ChunkerParams::default(),
    )
    .unwrap();
    let bin_b_manifest = FileManifest::decode(&store.get(&bin_b_id).unwrap()).unwrap();
    assert!(bin_b_manifest.chunks.len() > 1);

    let base_bin = put_tree(&store, vec![file_entry(b"a.bin", bin_b_id.clone())]);
    let ours_bin = put_tree(&store, vec![file_entry(b"a.bin", bin_o_id.clone())]);
    let theirs_bin = put_tree(&store, vec![file_entry(b"a.bin", bin_t_id.clone())]);

    counting.reset();
    let mut cache_bin = TreeCache::new(&counting);
    let res_bin = merge_trees_deterministic(
        &mut cache_bin,
        HashAlgorithm::Sha384,
        &base_bin,
        &ours_bin,
        &theirs_bin,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(res_bin.conflicts, vec![b"a.bin".to_vec()]);
    assert_eq!(
        counting.batches.borrow().len(),
        1,
        "early binary exit must not issue chunk prefetch get_batch calls"
    );
    let chunk_gets: Vec<_> = counting
        .single_gets
        .borrow()
        .iter()
        .filter(|id| *id != &base_bin && *id != &ours_bin && *id != &theirs_bin)
        .cloned()
        .collect();
    assert_eq!(chunk_gets, vec![bin_b_manifest.chunks[0].0.clone()]);
}

#[test]
fn deep_tree_merge_and_surviving_entries_at_depth_256_on_small_stack() {
    let handle = std::thread::Builder::new()
        .name("deep-tree-merge-256".into())
        .stack_size(256 * 1024)
        .spawn(|| {
            let store = MemoryStore::new(HashAlgorithm::Sha384);
            let wrap = |leaf: ObjectId, depth: usize| -> ObjectId {
                let mut cur = put_tree(&store, vec![file_entry(b"f.txt", leaf)]);
                for _ in 0..depth {
                    cur = put_tree(&store, vec![dir_entry(b"d", cur)]);
                }
                cur
            };

            // 1. Deep 3-way merge reaching MAX_DEPTH (256 nested tree levels: depths 0..=255).
            let b_root = wrap(put_blob(&store, b"a\nb\nc\n"), 255);
            let o_root = wrap(put_blob(&store, b"A\nb\nc\n"), 255);
            let t_root = wrap(put_blob(&store, b"a\nb\nC\n"), 255);

            let mut cache = TreeCache::new(&store);
            let res = merge_trees_deterministic(
                &mut cache,
                HashAlgorithm::Sha384,
                &b_root,
                &o_root,
                &t_root,
                ConflictOrigin::Merge,
            )
            .unwrap();
            assert!(res.conflicts.is_empty());

            // 2. Deep dir-vs-file collision exercising dir_has_surviving_entries at depth 256.
            let leaf_file = put_blob(&store, b"replacement\n");
            let t_file_root = put_tree(&store, vec![file_entry(b"d", leaf_file)]);
            let mut cache2 = TreeCache::new(&store);
            let res2 = merge_trees_deterministic(
                &mut cache2,
                HashAlgorithm::Sha384,
                &b_root,
                &o_root,
                &t_file_root,
                ConflictOrigin::Merge,
            )
            .unwrap();
            assert_eq!(res2.conflicts, vec![b"d".to_vec()]);
        })
        .unwrap();
    handle.join().unwrap();
}
