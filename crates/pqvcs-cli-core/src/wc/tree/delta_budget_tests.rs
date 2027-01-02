use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::ops::test_support::TestDir;
use crate::wc::state::Entry;
use crate::wc::tree::tests::put_tree;
use crate::wc::tree::{
    build_tree, tree_stats_from_sorted_leaf_paths, validate_ord_tree_budget_cached, ConflictState,
    TreeCache, TreeStats, TreeStatsIndex, MAX_DEPTH, MAX_ENTRIES, TREE_STATS_CACHE_FILE,
};

mod upper_bound_depth_tests;

struct ReadWriteCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<Vec<ObjectId>>,
    puts: RefCell<Vec<ObjectId>>,
}

impl<'a> ReadWriteCountingStore<'a> {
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

    fn reset(&self) {
        self.gets.borrow_mut().clear();
        self.puts.borrow_mut().clear();
    }
}

impl ObjectStore for ReadWriteCountingStore<'_> {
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

fn make_blob(store: &dyn ObjectStore, tag: &[u8]) -> ObjectId {
    let obj = Blob {
        content: tag.to_vec(),
    };
    store.put(&obj.encode().unwrap()).unwrap()
}

fn oracle_stats(store: &dyn ObjectStore, root: &ObjectId) -> TreeStats {
    let mut cold = TreeCache::new(store);
    validate_ord_tree_budget_cached(&mut cold, root, b"").unwrap();
    cold.cached_root_stats(root).unwrap()
}

/// Builds a binary DAG tree of height `levels` with 2^levels leaves and
/// `3 * 2^levels - 2` expanded entries.
fn build_dag_subtree(store: &MemoryStore, levels: usize, leaf_target: &ObjectId) -> ObjectId {
    let mut node = put_tree(
        store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..levels {
        node = put_tree(
            store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: node.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: node,
                },
            ],
        );
    }
    node
}

#[test]
fn delta_patch_rejects_under_250k_files_exceeding_max_entries_and_max_path_bytes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = make_blob(&store, b"leaf");

    // 1. MAX_ENTRIES: 2^17 = 131,072 leaves (< 250,000), 3*2^17 - 2 = 393,214 entries each.
    // Mounting two of them yields 262,144 leaves (wait: use 2^16 = 65,536 leaves each ->
    // 196,606 entries each; 4 mounts = 786,428 entries and 262k leaves, or 18-level DAG
    // with 3*2^18 - 2 = 786,430 entries where each leaf is under a 5-deep chain).
    // Even simpler: 3 * 2^17 - 2 = 393,214 entries, 2^17 = 131,072 leaves.
    // Put two copies under `p0`, `p1` (786,430 entries total, 262,144 leaves),
    // OR build a 16-level DAG (65,536 leaves, 196,606 entries) with 5-deep chains per leaf:
    // Here we use 18-level DAG (786,430 entries) as base, then patch a 17-level DAG (393,214)
    // so total exceeds 1,000,000 while a single patch adds < 250,000 files.
    let sub18 = build_dag_subtree(&store, 18, &leaf);
    let sub17 = build_dag_subtree(&store, 17, &leaf);
    let base_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"base".to_vec(),
            kind: EntryKind::Directory,
            target: sub18,
        }],
    );
    let base_stats = oracle_stats(&store, &base_root);
    assert!(base_stats.entries() > 700_000 && base_stats.entries() < MAX_ENTRIES);

    let mut cache = TreeCache::new(&store);
    cache.seed_stats(base_root.clone(), base_stats);

    let mut overflow_entries = BTreeMap::new();
    overflow_entries.insert(
        b"extra".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: sub17,
        }),
    );
    let err = cache
        .patch_tree(&store, &base_root, &overflow_entries)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }))
        ),
        "expected entry limit error in delta mode, got {err:?}"
    );

    // 2. MAX_PATH_BYTES: 16-level DAG has 65,536 leaves (< 250,000) and 196,606 entries.
    // Mounting it under a ~700-byte prefix exceeds 128 MiB of path bytes.
    let sub16 = build_dag_subtree(&store, 16, &leaf);
    let empty_root = put_tree(&store, Vec::new());
    let mut path_cache = TreeCache::new(&store);
    path_cache.seed_stats(empty_root.clone(), TreeStats::default());

    let seg = "x".repeat(180);
    let long_path = format!("{seg}/{seg}/{seg}/{seg}/w").into_bytes();
    let mut overflow_path = BTreeMap::new();
    overflow_path.insert(
        long_path,
        Some(Entry {
            kind: EntryKind::Directory,
            target: sub16,
        }),
    );
    let err = path_cache
        .patch_tree(&store, &empty_root, &overflow_path)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }))
        ),
        "expected path byte limit error in delta mode, got {err:?}"
    );

    // 3. MAX_DEPTH: 256 nested directories exceeds MAX_DEPTH (256).
    let mut deep_path = Vec::new();
    for i in 0..MAX_DEPTH {
        if i > 0 {
            deep_path.push(b'/');
        }
        deep_path.push(b'd');
    }
    deep_path.extend_from_slice(b"/leaf.txt");
    let mut overflow_depth = BTreeMap::new();
    overflow_depth.insert(
        deep_path,
        Some(Entry {
            kind: EntryKind::File,
            target: leaf,
        }),
    );
    let err = path_cache
        .patch_tree(&store, &empty_root, &overflow_depth)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "expected depth limit error in delta mode, got {err:?}"
    );
}

#[test]
fn delta_patch_matches_build_tree_and_validate_cached_across_random_mutations() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
    let mut root = build_tree(&store, &flat).unwrap();

    let empty_dir_id = put_tree(&store, Vec::new());
    let opaque_dir_target = make_blob(&store, b"not-a-tree-object");

    // Deterministic xorshift64 PRNG for reproducible property testing.
    let mut rng: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let candidate_paths: Vec<Vec<u8>> = vec![
        b"a.txt".to_vec(),
        b"b.txt".to_vec(),
        b"d0/f0.txt".to_vec(),
        b"d0/f1.txt".to_vec(),
        b"d0/s0/g0.txt".to_vec(),
        b"d0/s0/deep/h0.txt".to_vec(),
        b"d0/s1/g1.txt".to_vec(),
        b"d1/f0.txt".to_vec(),
        b"d1/s0/x.txt".to_vec(),
        b"d2/a/b/c/d/e.txt".to_vec(),
        b"node".to_vec(),
        b"node/child1.txt".to_vec(),
        b"node/sub/child2.txt".to_vec(),
        b"empty_marker".to_vec(),
        b"opaque_marker".to_vec(),
    ];

    let mut cache = TreeCache::new(&store);
    cache.seed_stats(root.clone(), TreeStats::default());

    for step in 0..80u64 {
        let mut delta: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
        let ops = usize::try_from(next_u64() % 4)
            .unwrap_or(1)
            .saturating_add(1);
        for _ in 0..ops {
            let idx = usize::try_from(next_u64() % (candidate_paths.len() as u64)).unwrap_or(0);
            let path = candidate_paths[idx].clone();
            let action = next_u64() % 6;
            if action == 0 {
                // Delete path (possibly non-existent).
                flat.remove(&path);
                delta.insert(path, None);
            } else if path == b"empty_marker" && action == 1 {
                let entry = Entry {
                    kind: EntryKind::Directory,
                    target: empty_dir_id.clone(),
                };
                flat.insert(path.clone(), entry.clone());
                delta.insert(path, Some(entry));
            } else if path == b"opaque_marker" && action == 2 {
                let entry = Entry {
                    kind: EntryKind::Directory,
                    target: opaque_dir_target.clone(),
                };
                flat.insert(path.clone(), entry.clone());
                delta.insert(path, Some(entry));
            } else {
                // Maintain prefix-free invariant for flat map (file<->dir replacement).
                let conflicting: Vec<Vec<u8>> = flat
                    .keys()
                    .filter(|k| {
                        (k.len() > path.len()
                            && k.starts_with(&path)
                            && k.get(path.len()) == Some(&b'/'))
                            || (path.len() > k.len()
                                && path.starts_with(k.as_slice())
                                && path.get(k.len()) == Some(&b'/'))
                    })
                    .cloned()
                    .collect();
                for c in conflicting {
                    flat.remove(&c);
                    delta.insert(c, None);
                }
                let kind = match action {
                    3 => EntryKind::Executable,
                    4 => EntryKind::Symlink,
                    _ => EntryKind::File,
                };
                let target = make_blob(&store, &step.to_le_bytes());
                let entry = Entry { kind, target };
                flat.insert(path.clone(), entry.clone());
                delta.insert(path, Some(entry));
            }
        }

        // Seed only the current root's verified stats in a fresh cache to
        // exercise pure delta-accounting mode without pre-populated subtrees.
        let prev_stats = cache.cached_root_stats(&root).unwrap();
        let mut delta_cache = TreeCache::new(&store);
        delta_cache.seed_stats(root.clone(), prev_stats);

        let patched = delta_cache.patch_tree(&store, &root, &delta).unwrap();
        let expected_root = build_tree(&store, &flat).unwrap();
        assert_eq!(
            patched, expected_root,
            "step {step}: ObjectId mismatch between delta patch_tree and build_tree"
        );

        let got_stats = delta_cache.cached_root_stats(&patched).unwrap();
        // Compare against cold lenient stats (note: opaque_marker is non-Tree so
        // validate_ord_tree_budget_cached would reject it strictly, while
        // subtree_stats_lenient / cold patch_tree handles it leniently).
        let mut cold_cache = TreeCache::new(&store);
        let mut probe_delta = BTreeMap::new();
        probe_delta.insert(b"__nonexistent__".to_vec(), None);
        let _ = cold_cache
            .patch_tree(&store, &patched, &probe_delta)
            .unwrap();
        let expected_stats = cold_cache.cached_root_stats(&patched).unwrap();
        assert_eq!(
            got_stats.entries(),
            expected_stats.entries(),
            "step {step}: TreeStats entries mismatch between delta patch_tree and full oracle"
        );
        assert_eq!(
            got_stats.path_bytes(),
            expected_stats.path_bytes(),
            "step {step}: TreeStats path_bytes mismatch between delta patch_tree and full oracle"
        );
        assert!(
            got_stats.max_depth() >= expected_stats.max_depth()
                && got_stats.max_depth() < MAX_DEPTH,
            "step {step}: upper-bound max_depth {} out of valid range [{}..{})",
            got_stats.max_depth(),
            expected_stats.max_depth(),
            MAX_DEPTH
        );
        if got_stats.max_depth_exact() {
            assert_eq!(
                got_stats.max_depth(),
                expected_stats.max_depth(),
                "step {step}: exact max_depth mismatch between delta patch_tree and full oracle"
            );
        }

        root = patched;
        cache = delta_cache;
    }
}

#[test]
fn delta_patch_single_file_edit_above_250k_entries_reads_only_ancestors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = make_blob(&store, b"leaf");
    // 17-level DAG has 393,214 expanded entries (> 250,000!).
    let big_sibling = build_dag_subtree(&store, 17, &leaf);
    let edited_leaf = make_blob(&store, b"v1");
    let d3 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"target.txt".to_vec(),
            kind: EntryKind::File,
            target: edited_leaf,
        }],
    );
    let d2 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"s3".to_vec(),
            kind: EntryKind::Directory,
            target: d3,
        }],
    );
    let d1 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"s2".to_vec(),
            kind: EntryKind::Directory,
            target: d2,
        }],
    );
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"big_unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: big_sibling,
            },
            TreeEntry {
                name: b"s1".to_vec(),
                kind: EntryKind::Directory,
                target: d1,
            },
        ],
    );

    let root_stats = oracle_stats(&store, &root);
    assert!(root_stats.entries() > 390_000);

    let counting = ReadWriteCountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    cache.seed_stats(root.clone(), root_stats);

    let mut delta = BTreeMap::new();
    delta.insert(
        b"s1/s2/s3/target.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: make_blob(&store, b"v2"),
        }),
    );

    let patched = cache.patch_tree(&counting, &root, &delta).unwrap();
    assert_ne!(patched, root);
    assert_eq!(
        counting.get_count(),
        4,
        "depth-3 edit on >250k-entry tree must read only 4 ancestor trees (root, s1, s2, s3)"
    );
    assert_eq!(
        counting.put_count(),
        4,
        "depth-3 edit must write only 4 modified ancestor trees"
    );
    assert_eq!(
        cache.cached_root_stats(&patched),
        Some(oracle_stats(&store, &patched))
    );
}

#[test]
fn noop_patch_performs_zero_tree_writes_in_delta_and_cold_modes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let b1 = make_blob(&store, b"same");
    let b2 = make_blob(&store, b"other");
    let mut flat = BTreeMap::new();
    flat.insert(
        b"a/b/c/file.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: b1.clone(),
        },
    );
    flat.insert(
        b"x/y/keep.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: b2,
        },
    );
    let root = build_tree(&store, &flat).unwrap();
    let root_stats = oracle_stats(&store, &root);

    let mut noop_same = BTreeMap::new();
    noop_same.insert(
        b"a/b/c/file.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: b1,
        }),
    );

    let mut noop_missing_del = BTreeMap::new();
    noop_missing_del.insert(b"a/b/c/does_not_exist.txt".to_vec(), None);

    // 1. Warm delta mode: zero writes on both no-op shapes.
    let counting = ReadWriteCountingStore::new(&store);
    let mut warm = TreeCache::new(&counting);
    warm.seed_stats(root.clone(), root_stats);
    assert_eq!(warm.patch_tree(&counting, &root, &noop_same).unwrap(), root);
    assert_eq!(
        counting.put_count(),
        0,
        "warm no-op replace must perform zero write_store.put calls"
    );
    counting.reset();
    assert_eq!(
        warm.patch_tree(&counting, &root, &noop_missing_del)
            .unwrap(),
        root
    );
    assert_eq!(
        counting.put_count(),
        0,
        "warm no-op delete must perform zero write_store.put calls"
    );

    // 2. Cold validation mode: zero writes on no-op replace.
    counting.reset();
    let mut cold = TreeCache::new(&counting);
    assert_eq!(cold.patch_tree(&counting, &root, &noop_same).unwrap(), root);
    assert_eq!(
        counting.put_count(),
        0,
        "cold no-op replace must perform zero write_store.put calls"
    );
    assert_eq!(cold.cached_root_stats(&root), Some(root_stats));
}

#[test]
fn tree_stats_from_sorted_leaf_paths_matches_oracle_including_tricky_prefixes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = make_blob(&store, b"data");
    let paths: Vec<&[u8]> = vec![
        b"a-b/x.txt",
        b"a.txt",
        b"a/b-d/e.txt",
        b"a/b/c.txt",
        b"a/b/d.txt",
        b"a/b0/e.txt",
        b"a/e.txt",
        b"z/deep/1/2/3/f.txt",
    ];
    let mut flat = BTreeMap::new();
    for &p in &paths {
        flat.insert(
            p.to_vec(),
            Entry {
                kind: EntryKind::File,
                target: leaf.clone(),
            },
        );
    }
    let root = build_tree(&store, &flat).unwrap();
    let expected = oracle_stats(&store, &root);
    let derived = tree_stats_from_sorted_leaf_paths(paths).unwrap();
    assert_eq!(derived, expected);

    // Empty path list -> default stats.
    assert_eq!(
        tree_stats_from_sorted_leaf_paths(std::iter::empty::<&[u8]>()).unwrap(),
        TreeStats::default()
    );
}

#[test]
fn tree_stats_index_round_trip_cap_eviction_and_corruption_recovery() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);

    let id = |b: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[b]);
    let s = |e: usize| TreeStats::from_verified_parts(e, e.saturating_mul(10), 2).unwrap();

    // 1. Bounded cap eviction (cap = 3): inserting 4 entries evicts the oldest.
    let mut idx = TreeStatsIndex::new(3);
    idx.insert(id(1), s(10));
    idx.insert(id(2), s(20));
    idx.insert(id(3), s(30));
    // Touch id(1) so id(2) becomes least-recently-used.
    assert_eq!(idx.get(&id(1)), Some(s(10)));
    idx.insert(id(4), s(40));
    assert_eq!(idx.len(), 3);
    assert_eq!(idx.get(&id(2)), None, "LRU entry should be evicted");
    assert_eq!(idx.get(&id(1)), Some(s(10)));
    assert_eq!(idx.get(&id(3)), Some(s(30)));
    assert_eq!(idx.get(&id(4)), Some(s(40)));

    idx.save_to(&dir.0);
    assert!(cache_path.is_file());
    let mut reloaded = TreeStatsIndex::load_from(&cache_path, 3);
    assert_eq!(reloaded.len(), 3);
    assert_eq!(reloaded.get(&id(1)), Some(s(10)));
    assert_eq!(reloaded.get(&id(3)), Some(s(30)));
    assert_eq!(reloaded.get(&id(4)), Some(s(40)));

    // 2. Corrupt file degrades cleanly to empty index.
    let mut bytes = fs::read(&cache_path).unwrap();
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&cache_path, &bytes).unwrap();
    assert!(TreeStatsIndex::load_from(&cache_path, 16).is_empty());

    // 3. Truncated file degrades cleanly to empty index.
    fs::write(&cache_path, b"ORDTST").unwrap();
    assert!(TreeStatsIndex::load_from(&cache_path, 16).is_empty());

    // 4. Deleted file degrades cleanly to empty index, and TreeCache cold-miss
    // fallback recomputes and re-persists valid stats.
    fs::remove_file(&cache_path).unwrap();
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat = BTreeMap::new();
    flat.insert(
        b"dir/file.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: make_blob(&store, b"v1"),
        },
    );
    let root = build_tree(&store, &flat).unwrap();

    let mut cache = TreeCache::new(&store);
    cache.seed_stats_from_index(&TreeStatsIndex::load_from(&cache_path, 64));
    let mut delta = BTreeMap::new();
    delta.insert(
        b"dir/file.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: make_blob(&store, b"v2"),
        }),
    );
    let patched = cache.patch_tree(&store, &root, &delta).unwrap();
    cache.persist_local_stats_to(&dir.0);

    let mut recovered = TreeStatsIndex::load_from(&cache_path, 64);
    assert_eq!(
        recovered.get(&patched),
        Some(oracle_stats(&store, &patched)),
        "cold fallback should re-persist verified stats for subsequent commands"
    );
}

#[test]
fn tree_stats_index_v2_conflict_states_and_v1_degradation() {
    let dir = TestDir::new();
    let cache_path = dir.0.join(TREE_STATS_CACHE_FILE);

    let id = |b: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[b]);
    let s = |e: usize| TreeStats::from_verified_parts(e, e.saturating_mul(8), 2).unwrap();

    // 1. Round-trip all three conflict states (Unknown, Clean, Conflicted).
    let mut idx = TreeStatsIndex::new(16);
    idx.insert_with_conflict(id(1), s(10), ConflictState::Unknown);
    idx.insert_with_conflict(id(2), s(20), ConflictState::Clean);
    idx.insert_with_conflict(id(3), s(30), ConflictState::Conflicted);
    // Inserting matching stats with Unknown must not clobber Clean.
    idx.insert(id(2), s(20));
    idx.save_to(&dir.0);

    let mut reloaded = TreeStatsIndex::load_from(&cache_path, 16);
    assert_eq!(reloaded.get(&id(1)), Some(s(10)));
    assert_eq!(
        reloaded.get_conflict_state(&id(1)),
        Some(ConflictState::Unknown)
    );
    assert_eq!(reloaded.get(&id(2)), Some(s(20)));
    assert_eq!(
        reloaded.get_conflict_state(&id(2)),
        Some(ConflictState::Clean)
    );
    assert_eq!(reloaded.get(&id(3)), Some(s(30)));
    assert_eq!(
        reloaded.get_conflict_state(&id(3)),
        Some(ConflictState::Conflicted)
    );

    // 2. Valid v1 (ORDTST\x00\x01) and v2 (ORDTST\x00\x02) payloads degrade cleanly to empty.
    let mut v1_bytes = Vec::new();
    v1_bytes.extend_from_slice(b"ORDTST\x00\x01");
    v1_bytes.extend_from_slice(&1u32.to_le_bytes());
    v1_bytes.push(0u8); // Sha384
    v1_bytes.extend_from_slice(id(9).digest());
    v1_bytes.extend_from_slice(&10u64.to_le_bytes());
    v1_bytes.extend_from_slice(&80u64.to_le_bytes());
    v1_bytes.extend_from_slice(&2u32.to_le_bytes());
    let crc = pqvcs_kernel::crc32c(&v1_bytes);
    v1_bytes.extend_from_slice(&crc.to_le_bytes());
    fs::write(&cache_path, &v1_bytes).unwrap();
    assert!(
        TreeStatsIndex::load_from(&cache_path, 16).is_empty(),
        "v1 tree-stats.cache must degrade cleanly to an empty index"
    );

    let mut v2_bytes = Vec::new();
    v2_bytes.extend_from_slice(b"ORDTST\x00\x02");
    v2_bytes.extend_from_slice(&1u32.to_le_bytes());
    v2_bytes.push(0u8); // Sha384
    v2_bytes.extend_from_slice(id(9).digest());
    v2_bytes.extend_from_slice(&10u64.to_le_bytes());
    v2_bytes.extend_from_slice(&80u64.to_le_bytes());
    v2_bytes.extend_from_slice(&2u32.to_le_bytes());
    v2_bytes.push(1u8); // Clean
    let crc = pqvcs_kernel::crc32c(&v2_bytes);
    v2_bytes.extend_from_slice(&crc.to_le_bytes());
    fs::write(&cache_path, &v2_bytes).unwrap();
    assert!(
        TreeStatsIndex::load_from(&cache_path, 16).is_empty(),
        "v2 tree-stats.cache must degrade cleanly to an empty index"
    );

    // 3. v3 round-trip of upper-bound stats and conflict-state preservation across exact/upper-bound updates.
    let upper = TreeStats::from_verified_parts_with_exact(20, 160, 5, false).unwrap();
    let upper_only = TreeStats::from_verified_parts_with_exact(40, 320, 7, false).unwrap();
    // Inserting upper-bound stats with matching entries/path_bytes must preserve Clean and exact depth.
    idx.insert(id(2), upper);
    idx.insert_with_conflict(id(4), upper_only, ConflictState::Clean);
    // Upgrading id(4) with exact stats must preserve Clean and tighten depth.
    let exact4 = TreeStats::from_verified_parts(40, 320, 3).unwrap();
    idx.insert(id(4), exact4);
    idx.insert(id(5), upper_only);
    idx.save_to(&dir.0);

    let mut recovered = TreeStatsIndex::load_from(&cache_path, 16);
    assert_eq!(recovered.len(), 5);
    assert_eq!(recovered.get(&id(2)), Some(s(20)));
    assert_eq!(
        recovered.get_conflict_state(&id(2)),
        Some(ConflictState::Clean)
    );
    assert_eq!(recovered.get(&id(4)), Some(exact4));
    assert_eq!(
        recovered.get_conflict_state(&id(4)),
        Some(ConflictState::Clean)
    );
    assert_eq!(recovered.get(&id(5)), Some(upper_only));
    assert!(!recovered.get(&id(5)).unwrap().max_depth_exact());
}

mod dirty_keys_tests;
mod stats_journal_tests;
mod stats_journal_v2_tests;
mod stats_v4_tests;
