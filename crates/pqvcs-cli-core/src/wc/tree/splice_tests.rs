use std::cell::RefCell;

use super::tests::{put_tree, CountingStore};
use super::{
    build_tree, validate_ord_tree_budget_cached, BTreeMap, Blob, CliError, DecodeError, Entry,
    EntryKind, KernelError, ObjectId, ObjectStore, Tree, TreeCache, TreePatch, TreeStats,
    MAX_DEPTH,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;

struct WriteCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<Vec<ObjectId>>,
    puts: RefCell<Vec<ObjectId>>,
}

impl<'a> WriteCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(Vec::new()),
            puts: RefCell::new(Vec::new()),
        }
    }

    fn get_count(&self) -> usize {
        self.gets.borrow().len()
    }

    fn put_count(&self) -> usize {
        self.puts.borrow().len()
    }
}

impl ObjectStore for WriteCountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.inner.put(encoded)?;
        self.puts.borrow_mut().push(id.clone());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn build_shared_dag(
    store: &MemoryStore,
    leaf_id: ObjectId,
    levels: usize,
    name_prefix: &[u8],
) -> ObjectId {
    let mut cur = leaf_id;
    for _ in 0..levels {
        let mut left = name_prefix.to_vec();
        left.push(b'a');
        let mut right = name_prefix.to_vec();
        right.push(b'b');
        cur = put_tree(
            store,
            vec![
                TreeEntry {
                    name: left,
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
                    name: right,
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }
    cur
}

fn assert_budget_err(res: Result<ObjectId, CliError>, expected_field: &str, label: &str) {
    assert!(
        matches!(
            res,
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue { field }
            ))) if field == expected_field
        ),
        "{label}: expected {expected_field:?} error, got {res:?}"
    );
}

#[test]
fn splice_and_splice_into_enforce_max_entries_without_writing_over_budget_root() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    // 3 * 2^18 - 2 = 786,430 entries (<= MAX_ENTRIES). Mounting twice exceeds 1,000,000.
    let half = build_shared_dag(&store, leaf, 18, b"");
    let base_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"left".to_vec(),
            kind: EntryKind::Directory,
            target: half.clone(),
        }],
    );
    let patches = vec![(
        b"right".to_vec(),
        TreePatch::Set(Entry {
            kind: EntryKind::Directory,
            target: half,
        }),
    )];

    // Test TreeCache::splice: must fail and write zero over-budget root trees.
    let splice_store = WriteCountingStore::new(&store);
    let mut cache = TreeCache::new(&splice_store);
    assert_budget_err(
        cache.splice(&base_root, &patches),
        "working-copy tree entry limit",
        "splice MAX_ENTRIES",
    );
    assert_eq!(
        splice_store.put_count(),
        0,
        "splice must not persist an over-budget root Tree"
    );
    // DAG-bomb memoization: only base_root + 19 unique DAG trees = 20 reads.
    assert!(
        splice_store.get_count() <= 21,
        "expected O(unique trees) reads, got {}",
        splice_store.get_count()
    );

    // Test TreeCache::splice_into: must fail and write zero objects to write_store.
    let write_store = WriteCountingStore::new(&store);
    assert_budget_err(
        cache.splice_into(&write_store, &base_root, &patches),
        "working-copy tree entry limit",
        "splice_into MAX_ENTRIES",
    );
    assert_eq!(
        write_store.put_count(),
        0,
        "splice_into must not persist an over-budget root Tree"
    );
}

#[test]
fn splice_and_splice_into_enforce_max_depth_at_nested_prefix() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_root = put_tree(&store, Vec::new());
    let mut chain = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    // max_depth = MAX_DEPTH - 2: fits at depth 1 ("d1"), exceeds MAX_DEPTH at depth 2 ("x/y").
    for _ in 0..(MAX_DEPTH - 2) {
        chain = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: chain,
            }],
        );
    }

    let mut cache = TreeCache::new(&store);
    let ok_root = cache
        .splice(
            &empty_root,
            &[(
                b"d1".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: chain.clone(),
                }),
            )],
        )
        .unwrap();
    assert!(cache.stats.get(&ok_root).is_some());

    let deep_patch = vec![(
        b"x/y".to_vec(),
        TreePatch::Set(Entry {
            kind: EntryKind::Directory,
            target: chain,
        }),
    )];
    let write_store = WriteCountingStore::new(&store);
    assert_budget_err(
        cache.splice_into(&write_store, &empty_root, &deep_patch),
        "working-copy tree depth limit",
        "splice_into MAX_DEPTH",
    );
    assert_eq!(
        write_store.put_count(),
        0,
        "splice_into must not persist any tree when depth limit is exceeded"
    );

    let splice_store = WriteCountingStore::new(&store);
    let mut fresh_cache = TreeCache::new(&splice_store);
    assert_budget_err(
        fresh_cache.splice(&empty_root, &deep_patch),
        "working-copy tree depth limit",
        "splice MAX_DEPTH",
    );
    assert_eq!(
        splice_store.put_count(),
        0,
        "splice must not persist any tree when depth limit is exceeded"
    );
}

#[test]
fn splice_and_splice_into_enforce_max_path_bytes_under_long_prefix() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_root = put_tree(&store, Vec::new());
    let leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"f".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    // 3 * 2^16 - 2 = 196,606 entries: fits at root, exceeds 128 MiB under ~800-byte prefix.
    let wide = build_shared_dag(&store, leaf, 16, b"");

    let mut long_prefix = Vec::new();
    for ch in *b"pqrs" {
        if !long_prefix.is_empty() {
            long_prefix.push(b'/');
        }
        long_prefix.extend(std::iter::repeat_n(ch, 200));
    }
    let patch = vec![(
        long_prefix,
        TreePatch::Set(Entry {
            kind: EntryKind::Directory,
            target: wide.clone(),
        }),
    )];

    let splice_store = WriteCountingStore::new(&store);
    let mut cache = TreeCache::new(&splice_store);
    // First mount at root succeeds and caches `wide` stats.
    cache
        .splice(
            &empty_root,
            &[(
                b"w".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: wide,
                }),
            )],
        )
        .unwrap();
    let puts_before = splice_store.put_count();
    assert_budget_err(
        cache.splice(&empty_root, &patch),
        "working-copy tree path byte limit",
        "splice MAX_PATH_BYTES",
    );
    assert_eq!(
        splice_store.put_count(),
        puts_before,
        "splice must not persist over-budget trees on path byte overflow"
    );

    let write_store = WriteCountingStore::new(&store);
    assert_budget_err(
        cache.splice_into(&write_store, &empty_root, &patch),
        "working-copy tree path byte limit",
        "splice_into MAX_PATH_BYTES",
    );
    assert_eq!(
        write_store.put_count(),
        0,
        "splice_into must not persist over-budget trees on path byte overflow"
    );
}

#[test]
fn splice_validates_root_override_and_noop_branches() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_tree(&store, Vec::new());
    // 2^21 - 2 > 1,000,000 entries.
    let bomb_root = build_shared_dag(&store, empty_tree.clone(), 20, b"");

    let mut cache = TreeCache::new(&store);
    // BaseTree::Override at root (path == b"") must reject over-budget replacement.
    let err = cache.splice(
        &empty_tree,
        &[(
            Vec::new(),
            TreePatch::Set(Entry {
                kind: EntryKind::Directory,
                target: bomb_root.clone(),
            }),
        )],
    );
    assert_budget_err(
        err,
        "working-copy tree entry limit",
        "BaseTree::Override root",
    );

    // No-op branch (updates.is_empty()) on an over-budget base_root must also reject.
    let err = cache.splice(&bomb_root, &[(b"missing.txt".to_vec(), TreePatch::Remove)]);
    assert_budget_err(err, "working-copy tree entry limit", "no-op splice");
}

#[test]
fn splice_preserves_opaque_non_tree_directory_lenient_semantics() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        store
            .put(
                &Blob {
                    content: tag.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let opaque_blob = blob(b"opaque-dir");
    let file_v1 = blob(b"v1");
    let file_v2 = blob(b"v2");
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_v1,
            },
            TreeEntry {
                name: b"opaque_dir".to_vec(),
                kind: EntryKind::Directory,
                target: opaque_blob.clone(),
            },
        ],
    );

    let mut cache = TreeCache::new(&store);
    let spliced = cache
        .splice(
            &root,
            &[(
                b"a.txt".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::File,
                    target: file_v2.clone(),
                }),
            )],
        )
        .unwrap();

    assert!(
        matches!(cache.stats.get(&opaque_blob), Some(None)),
        "opaque non-tree Directory target must be cached as None"
    );
    let expected = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_v2,
            },
            TreeEntry {
                name: b"opaque_dir".to_vec(),
                kind: EntryKind::Directory,
                target: opaque_blob,
            },
        ],
    );
    assert_eq!(spliced, expected);
}

#[test]
fn warm_splice_and_cached_trees_handoff_read_zero_unchanged_siblings() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let mut base_map = BTreeMap::new();
    for dir in 0..10 {
        for f in 0..5 {
            let p = format!("dir_{dir:02}/sub/f_{f:02}.txt").into_bytes();
            base_map.insert(p.clone(), mk_entry(&p));
        }
    }
    let base_root = build_tree(&store, &base_map).unwrap();

    // First splice populates stats for unchanged siblings and newly written ancestors.
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let spliced1 = cache
        .splice(
            &base_root,
            &[(
                b"dir_00/sub/f_00.txt".to_vec(),
                TreePatch::Set(mk_entry(b"edit-1")),
            )],
        )
        .unwrap();
    let reads_after_first = counting.get_ids().len();
    assert!(reads_after_first > 0);

    // Second splice on the same TreeCache reads zero unchanged sibling subtrees.
    let spliced2 = cache
        .splice(
            &spliced1,
            &[(
                b"dir_00/sub/f_01.txt".to_vec(),
                TreePatch::Set(mk_entry(b"edit-2")),
            )],
        )
        .unwrap();
    assert_eq!(
        counting.get_ids().len(),
        reads_after_first,
        "second splice on warm TreeCache should perform zero extra reads"
    );

    // CachedTrees handoff to a new TreeCache also performs zero extra reads.
    let handed_off = cache.into_cached_trees();
    let handoff_counting = CountingStore::new(&store);
    let mut handoff_cache = TreeCache::with_cached_trees(&handoff_counting, handed_off);
    let spliced3 = handoff_cache
        .splice(
            &spliced2,
            &[(
                b"dir_00/sub/f_02.txt".to_vec(),
                TreePatch::Set(mk_entry(b"edit-3")),
            )],
        )
        .unwrap();
    assert_eq!(
        handoff_counting.get_ids().len(),
        0,
        "splice via CachedTrees handoff should perform zero extra reads for cached trees & stats"
    );

    let mut expected_map = base_map;
    expected_map.insert(b"dir_00/sub/f_00.txt".to_vec(), mk_entry(b"edit-1"));
    expected_map.insert(b"dir_00/sub/f_01.txt".to_vec(), mk_entry(b"edit-2"));
    expected_map.insert(b"dir_00/sub/f_02.txt".to_vec(), mk_entry(b"edit-3"));
    assert_eq!(spliced3, build_tree(&store, &expected_map).unwrap());
}

fn oracle_tree_stats(store: &dyn ObjectStore, root: &ObjectId) -> TreeStats {
    let mut cold = TreeCache::new(store);
    validate_ord_tree_budget_cached(&mut cold, root, b"").unwrap();
    cold.cached_root_stats(root).unwrap()
}

#[test]
fn warm_splice_and_splice_into_delta_read_zero_unchanged_siblings_and_scale_with_delta_depth() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let mut base_map = BTreeMap::new();
    for dir in 0..40 {
        for f in 0..3 {
            let p = format!("sib_{dir:02}/nested/f_{f:02}.txt").into_bytes();
            base_map.insert(p.clone(), mk_entry(&p));
        }
    }
    base_map.insert(b"target/deep/doc.txt".to_vec(), mk_entry(b"doc-v1"));
    let base_root = build_tree(&store, &base_map).unwrap();

    // Record all unchanged sibling directory ObjectIds at depth 1.
    let root_tree = Tree::decode(&store.get(&base_root).unwrap()).unwrap();
    let sibling_dir_ids: Vec<ObjectId> = root_tree
        .entries()
        .iter()
        .filter(|e| e.name.starts_with(b"sib_"))
        .map(|e| e.target.clone())
        .collect();
    assert_eq!(sibling_dir_ids.len(), 40);

    let base_stats = oracle_tree_stats(&store, &base_root);
    let patch = vec![(
        b"target/deep/doc.txt".to_vec(),
        TreePatch::Set(mk_entry(b"doc-v2")),
    )];

    // Cold splice (no cached root stats) must walk all 40 sibling directories.
    let cold_store = CountingStore::new(&store);
    let mut cold_cache = TreeCache::new(&cold_store);
    let cold_root = cold_cache.splice(&base_root, &patch).unwrap();
    let cold_reads = cold_store.get_ids().len();
    assert!(
        cold_reads > 40,
        "cold splice should walk unchanged siblings (got {cold_reads} reads)"
    );

    // Warm splice: seed ONLY base_root stats (no sibling stats, no decoded trees).
    let warm_store = CountingStore::new(&store);
    let mut warm_cache = TreeCache::new(&warm_store);
    warm_cache.seed_stats(base_root.clone(), base_stats);
    let warm_root = warm_cache.splice(&base_root, &patch).unwrap();
    assert_eq!(warm_root, cold_root);
    let warm_read_ids = warm_store.get_ids();
    assert!(
        warm_read_ids.iter().all(|id| !sibling_dir_ids.contains(id)),
        "warm delta splice must perform zero reads for unchanged sibling directories"
    );
    assert!(
        warm_read_ids.len() <= 4,
        "warm delta splice should scale with O(delta * depth), got {} reads (cold was {})",
        warm_read_ids.len(),
        cold_reads
    );
    let expected_stats = oracle_tree_stats(&store, &warm_root);
    assert_eq!(
        warm_cache.cached_root_stats(&warm_root),
        Some(expected_stats)
    );

    // Warm splice_into with a separate write_store must also read zero unchanged siblings.
    let warm_into_read_store = CountingStore::new(&store);
    let warm_into_write_store = WriteCountingStore::new(&store);
    let mut warm_into_cache = TreeCache::new(&warm_into_read_store);
    warm_into_cache.seed_stats(base_root.clone(), base_stats);
    let warm_into_root = warm_into_cache
        .splice_into(&warm_into_write_store, &base_root, &patch)
        .unwrap();
    assert_eq!(warm_into_root, cold_root);
    assert!(
        warm_into_read_store
            .get_ids()
            .iter()
            .all(|id| !sibling_dir_ids.contains(id)),
        "warm delta splice_into must perform zero reads for unchanged sibling directories"
    );
    assert!(
        warm_into_read_store.get_ids().len() <= 4,
        "warm delta splice_into should scale with O(delta * depth), got {} reads",
        warm_into_read_store.get_ids().len()
    );
    assert_eq!(
        warm_into_cache.cached_root_stats(&warm_into_root),
        Some(expected_stats)
    );
}

#[test]
fn delta_splice_matches_full_walk_stats_and_budget_errors_across_shapes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let mut base_map = BTreeMap::new();
    base_map.insert(b"a.txt".to_vec(), mk_entry(b"a1"));
    base_map.insert(b"d0/f0.txt".to_vec(), mk_entry(b"d0f0"));
    base_map.insert(b"d1/deep/nested/leaf.txt".to_vec(), mk_entry(b"deep1"));
    base_map.insert(b"sib/keep.txt".to_vec(), mk_entry(b"keep"));
    let base_root = build_tree(&store, &base_map).unwrap();
    let base_stats = oracle_tree_stats(&store, &base_root);

    let replacement_sub = build_tree(
        &store,
        &BTreeMap::from([(b"inner/new.txt".to_vec(), mk_entry(b"new"))]),
    )
    .unwrap();
    let override_root_tree = build_tree(
        &store,
        &BTreeMap::from([(b"override.txt".to_vec(), mk_entry(b"ov"))]),
    )
    .unwrap();

    type PatchScenario<'a> = (&'a str, Vec<(Vec<u8>, TreePatch)>);
    let scenarios: Vec<PatchScenario<'_>> = vec![
        (
            "file update",
            vec![(b"d0/f0.txt".to_vec(), TreePatch::Set(mk_entry(b"d0f0-v2")))],
        ),
        (
            "file add in new nested dir",
            vec![(
                b"newdir/sub/added.txt".to_vec(),
                TreePatch::Set(mk_entry(b"added")),
            )],
        ),
        (
            "empty-directory pruning on deepest branch (exact_max_depth == None)",
            vec![(b"d1/deep/nested/leaf.txt".to_vec(), TreePatch::Remove)],
        ),
        (
            "directory replacement",
            vec![(
                b"d0".to_vec(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: replacement_sub,
                }),
            )],
        ),
        (
            "file replaced by directory via nested set",
            vec![(
                b"a.txt/child.txt".to_vec(),
                TreePatch::Set(mk_entry(b"child")),
            )],
        ),
        (
            "root override",
            vec![(
                Vec::new(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: override_root_tree,
                }),
            )],
        ),
        ("root remove all", vec![(Vec::new(), TreePatch::Remove)]),
        (
            "no-op remove missing path",
            vec![(b"does/not/exist.txt".to_vec(), TreePatch::Remove)],
        ),
    ];

    for (label, patches) in scenarios {
        let mut cold_cache = TreeCache::new(&store);
        let cold_root = cold_cache.splice(&base_root, &patches).unwrap();
        let cold_stats = oracle_tree_stats(&store, &cold_root);

        let mut delta_cache = TreeCache::new(&store);
        delta_cache.seed_stats(base_root.clone(), base_stats);
        let delta_root = delta_cache.splice(&base_root, &patches).unwrap();

        assert_eq!(delta_root, cold_root, "{label}: root ObjectId mismatch");
        let delta_stats = delta_cache.cached_root_stats(&delta_root).unwrap();
        assert_eq!(
            delta_stats.entries(),
            cold_stats.entries(),
            "{label}: TreeStats entries mismatch"
        );
        assert_eq!(
            delta_stats.path_bytes(),
            cold_stats.path_bytes(),
            "{label}: TreeStats path_bytes mismatch"
        );
        assert!(
            delta_stats.max_depth() >= cold_stats.max_depth(),
            "{label}: TreeStats upper-bound max_depth {} < oracle {}",
            delta_stats.max_depth(),
            cold_stats.max_depth()
        );
        if delta_stats.max_depth_exact() {
            assert_eq!(
                delta_stats.max_depth(),
                cold_stats.max_depth(),
                "{label}: exact TreeStats max_depth mismatch"
            );
        }
    }

    // Verify TreeBudget MAX_ENTRIES error parity in delta mode without writing root.
    let leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    let half = build_shared_dag(&store, leaf, 18, b"");
    let big_base = put_tree(
        &store,
        vec![TreeEntry {
            name: b"left".to_vec(),
            kind: EntryKind::Directory,
            target: half.clone(),
        }],
    );
    let big_base_stats = oracle_tree_stats(&store, &big_base);
    let write_counting = WriteCountingStore::new(&store);
    let mut delta_budget_cache = TreeCache::new(&write_counting);
    delta_budget_cache.seed_stats(big_base.clone(), big_base_stats);
    let err = delta_budget_cache.splice(
        &big_base,
        &[(
            b"right".to_vec(),
            TreePatch::Set(Entry {
                kind: EntryKind::Directory,
                target: half,
            }),
        )],
    );
    assert_budget_err(
        err,
        "working-copy tree entry limit",
        "delta splice MAX_ENTRIES",
    );
    assert_eq!(
        write_counting.put_count(),
        0,
        "delta splice must not persist an over-budget root Tree"
    );
}

#[test]
fn splice_sets_stats_dirty_and_cached_trees_preserves_dirty_flag() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let base_map = BTreeMap::from([
        (b"a/one.txt".to_vec(), mk_entry(b"v1")),
        (b"b/two.txt".to_vec(), mk_entry(b"v2")),
    ]);
    let base_root = build_tree(&store, &base_map).unwrap();
    let base_stats = oracle_tree_stats(&store, &base_root);

    // Seeded-only cache is not dirty before or after CachedTrees round-trip.
    let mut clean_cache = TreeCache::new(&store);
    clean_cache.seed_stats(base_root.clone(), base_stats);
    assert!(clean_cache.take_dirty_stats().is_empty());
    let clean_exported = clean_cache.into_cached_trees();
    let clean_restored = TreeCache::with_cached_trees(&store, clean_exported);
    assert!(clean_restored.take_dirty_stats().is_empty());

    // Delta splice sets stats_dirty and exposes the newly built root stats.
    let mut cache = TreeCache::new(&store);
    cache.seed_stats(base_root.clone(), base_stats);
    let spliced = cache
        .splice(
            &base_root,
            &[(b"a/one.txt".to_vec(), TreePatch::Set(mk_entry(b"v1-new")))],
        )
        .unwrap();
    let expected_stats = oracle_tree_stats(&store, &spliced);
    let dirty = cache.take_dirty_stats();
    assert!(
        dirty.contains(&(spliced.clone(), expected_stats)),
        "splice must mark stats_dirty and expose new root stats via take_dirty_stats()"
    );

    // Exporting to CachedTrees and restoring must preserve stats_dirty.
    let exported = cache.into_cached_trees();
    let restored = TreeCache::with_cached_trees(&store, exported);
    let restored_dirty = restored.take_dirty_stats();
    assert!(
        restored_dirty.contains(&(spliced, expected_stats)),
        "CachedTrees handoff must preserve stats_dirty across phases"
    );

    // Cold splice (full-walk path) also marks stats_dirty.
    let mut cold_cache = TreeCache::new(&store);
    let cold_spliced = cold_cache
        .splice(
            &base_root,
            &[(b"a/one.txt".to_vec(), TreePatch::Set(mk_entry(b"v1-cold")))],
        )
        .unwrap();
    let cold_expected = oracle_tree_stats(&store, &cold_spliced);
    assert!(
        cold_cache
            .take_dirty_stats()
            .contains(&(cold_spliced, cold_expected)),
        "cold splice must also mark stats_dirty via record_computed_stats"
    );
}
