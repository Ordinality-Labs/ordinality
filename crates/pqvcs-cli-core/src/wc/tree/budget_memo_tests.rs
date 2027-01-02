use super::tests::{put_tree, CountingStore};
use super::{
    flatten, validate, BTreeMap, BTreeSet, Blob, CliError, DecodeError, EmptyDirs, EntryKind,
    KernelError, ObjectId, Tree, TreeBudget, TreeCache, TreeStats, MAX_DEPTH,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn tree_budget_charge_stats_enforces_depth_entries_and_path_bytes() {
    let mut stats = TreeStats::default();
    let mut child = TreeStats::default();
    child.add_entry(1, None).unwrap(); // "g"
    stats.add_entry(1, None).unwrap(); // "f"
    stats.add_entry(1, Some(child)).unwrap(); // "d" -> "d/g"
                                              // stats: entries = 3, path_bytes = 5 ("f" + "d" + "d/g"), max_depth = 1.

    // Depth limit: depth = MAX_DEPTH - 1 plus max_depth = 1 >= MAX_DEPTH.
    let mut budget = TreeBudget::default();
    assert!(matches!(
        budget.charge_stats(stats, MAX_DEPTH - 1, 0),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    // Entry limit: 2 < 3.
    let mut budget = TreeBudget {
        entries: 2,
        ..TreeBudget::default()
    };
    assert!(matches!(
        budget.charge_stats(stats, 0, 0),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));

    // Path byte limit: prefix_len = 1 ("p") -> sep_prefix_len = 2, total = 3 * 2 + 5 = 11 > 10.
    let mut budget = TreeBudget {
        path_bytes: 10,
        ..TreeBudget::default()
    };
    assert!(matches!(
        budget.charge_stats(stats, 1, 1),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }
        )))
    ));

    // Exact fit succeeds and deducts exact counts.
    let mut budget = TreeBudget {
        entries: 3,
        path_bytes: 11,
    };
    budget.charge_stats(stats, 1, 1).unwrap();
    assert_eq!(budget.entries, 0);
    assert_eq!(budget.path_bytes, 0);
}

fn build_shared_dag(
    store: &MemoryStore,
    leaf_id: ObjectId,
    levels: usize,
    name_prefix: &[u8],
) -> (ObjectId, Vec<ObjectId>) {
    let mut nodes = vec![leaf_id.clone()];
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
        nodes.push(cur.clone());
    }
    (cur, nodes)
}

#[test]
fn tree_budget_default_matches_production_limits() {
    assert_eq!(TreeBudget::limits(), (1_000_000, 128 << 20, 256));
    let budget = TreeBudget::default();
    assert_eq!(budget.entries, 1_000_000);
    assert_eq!(budget.path_bytes, 128 << 20);

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = Tree::new(Vec::new()).unwrap();
    validate(&store, &empty_tree).unwrap();
}

#[test]
fn shallow_dag_bomb_entry_and_path_byte_limits_enforced_in_diffs_and_queries() {
    const TEST_MAX_ENTRIES: usize = 1_000;
    const TEST_MAX_PATH_BYTES: usize = 64 << 10;
    let test_budget = || TreeBudget::with_limits(TEST_MAX_ENTRIES, TEST_MAX_PATH_BYTES);

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_tree(&store, Vec::new());

    // 1. Entry-limit shallow DAG-bomb:
    //    - Scaled 10-level binary DAG (2^11 - 2 + 1 = 2,047 > 1,000 entries) for unmemoized checks.
    //    - Full 20-level binary DAG (2^21 - 2 + 1 > 1,000,000 entries) for memoized checks.
    // Using empty directories as leaves ensures EmptyDirs::Omit also traverses the entire DAG.
    let (small_entry_bomb_inner, _) = build_shared_dag(&store, empty_tree.clone(), 10, b"");
    let small_entry_bomb_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"root".to_vec(),
            kind: EntryKind::Directory,
            target: small_entry_bomb_inner,
        }],
    );
    let (full_entry_bomb_inner, _) = build_shared_dag(&store, empty_tree.clone(), 20, b"");
    let full_entry_bomb_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"root".to_vec(),
            kind: EntryKind::Directory,
            target: full_entry_bomb_inner,
        }],
    );

    let assert_entry_limit = |res: Result<(), CliError>, label: &str| {
        assert!(
            matches!(
                res,
                Err(CliError::Kernel(KernelError::Decode(
                    DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }
                )))
            ),
            "{label}: expected entry limit error, got {res:?}"
        );
    };

    let mut cache = TreeCache::new(&store);
    assert_entry_limit(
        cache
            .diff_trees_with_budget(
                &empty_tree,
                &small_entry_bomb_root,
                EmptyDirs::Keep,
                test_budget(),
                test_budget(),
            )
            .map(|_| ()),
        "diff_trees",
    );
    assert_entry_limit(
        cache
            .diff_from_empty_with_budget(&small_entry_bomb_root, test_budget())
            .map(|_| ()),
        "diff_from_empty",
    );
    let mut paths = BTreeSet::new();
    assert_entry_limit(
        cache.collect_paths_into_with_budget(&small_entry_bomb_root, &mut paths, test_budget()),
        "collect_paths_into",
    );
    assert_entry_limit(
        cache
            .has_descendant_not_under_with_budget(
                &small_entry_bomb_root,
                b"root",
                EmptyDirs::Omit,
                &BTreeSet::new(),
                test_budget(),
            )
            .map(|_| ()),
        "has_descendant_not_under",
    );
    assert_entry_limit(
        cache
            .collect_dirs_not_under_with_budget(
                &small_entry_bomb_root,
                EmptyDirs::Omit,
                &BTreeSet::new(),
                test_budget(),
            )
            .map(|_| ()),
        "collect_dirs_not_under",
    );
    assert_entry_limit(
        cache.has_conflict(&full_entry_bomb_root).map(|_| ()),
        "has_conflict",
    );
    assert_entry_limit(
        cache.leaf_count(&full_entry_bomb_root).map(|_| ()),
        "leaf_count",
    );

    // 2. Path-byte-limit shallow DAG-bomb:
    //    - Scaled 6-level binary DAG with 201-byte names (127 < 1,000 entries, ~130 KiB > 64 KiB)
    //      for unmemoized checks.
    //    - Full 16-level binary DAG with 201-byte names (~131k < 1,000,000 entries, > 128 MiB)
    //      for memoized checks.
    let long_prefix = vec![b'x'; 200];
    let (small_bytes_bomb_inner, _) = build_shared_dag(&store, empty_tree.clone(), 6, &long_prefix);
    let small_bytes_bomb_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"root".to_vec(),
            kind: EntryKind::Directory,
            target: small_bytes_bomb_inner,
        }],
    );
    let (full_bytes_bomb_inner, _) = build_shared_dag(&store, empty_tree.clone(), 16, &long_prefix);
    let full_bytes_bomb_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"root".to_vec(),
            kind: EntryKind::Directory,
            target: full_bytes_bomb_inner,
        }],
    );

    let assert_path_byte_limit = |res: Result<(), CliError>, label: &str| {
        assert!(
            matches!(
                res,
                Err(CliError::Kernel(KernelError::Decode(
                    DecodeError::InvalidValue {
                        field: "working-copy tree path byte limit",
                    }
                )))
            ),
            "{label}: expected path byte limit error, got {res:?}"
        );
    };

    assert_path_byte_limit(
        cache
            .diff_trees_with_budget(
                &empty_tree,
                &small_bytes_bomb_root,
                EmptyDirs::Keep,
                test_budget(),
                test_budget(),
            )
            .map(|_| ()),
        "diff_trees",
    );
    assert_path_byte_limit(
        cache
            .diff_from_empty_with_budget(&small_bytes_bomb_root, test_budget())
            .map(|_| ()),
        "diff_from_empty",
    );
    let mut paths = BTreeSet::new();
    assert_path_byte_limit(
        cache.collect_paths_into_with_budget(&small_bytes_bomb_root, &mut paths, test_budget()),
        "collect_paths_into",
    );
    assert_path_byte_limit(
        cache
            .has_descendant_not_under_with_budget(
                &small_bytes_bomb_root,
                b"root",
                EmptyDirs::Omit,
                &BTreeSet::new(),
                test_budget(),
            )
            .map(|_| ()),
        "has_descendant_not_under",
    );
    assert_path_byte_limit(
        cache
            .collect_dirs_not_under_with_budget(
                &small_bytes_bomb_root,
                EmptyDirs::Omit,
                &BTreeSet::new(),
                test_budget(),
            )
            .map(|_| ()),
        "collect_dirs_not_under",
    );
    assert_path_byte_limit(
        cache.has_conflict(&full_bytes_bomb_root).map(|_| ()),
        "has_conflict",
    );
    assert_path_byte_limit(
        cache.leaf_count(&full_bytes_bomb_root).map(|_| ()),
        "leaf_count",
    );
}

#[test]
fn has_conflict_and_leaf_count_memoize_shared_subtrees_and_match_oracle() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &Blob {
                content: b"data".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let empty_dir = put_tree(&store, Vec::new());

    // Leaf tree with a file, an empty directory, and an opaque non-tree directory target.
    let base_leaf = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"empty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"file".to_vec(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            },
            TreeEntry {
                name: b"opaque".to_vec(),
                kind: EntryKind::Directory,
                target: blob_id.clone(),
            },
        ],
    );

    // 10-level binary shared DAG -> 2^10 * 3 = 3,072 leaves, only 11 unique tree nodes (+ empty_dir + blob).
    let (clean_dag, _) = build_shared_dag(&store, base_leaf, 10, b"");

    let mut flat = BTreeMap::new();
    let clean_tree = Tree::decode(&store.get(&clean_dag).unwrap()).unwrap();
    flatten(&store, &clean_tree, &mut flat, None, EmptyDirs::Keep).unwrap();
    assert_eq!(flat.len(), 3 * (1usize << 10));

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    assert!(!cache.has_conflict(&clean_dag).unwrap());
    // Each unique object (11 DAG trees + empty_dir + opaque blob = 13) read at most once.
    assert_eq!(counting.get_ids().len(), 13);

    let counting2 = CountingStore::new(&store);
    let mut cache2 = TreeCache::new(&counting2);
    assert_eq!(cache2.leaf_count(&clean_dag).unwrap(), flat.len());
    assert_eq!(counting2.get_ids().len(), 13);

    // Add a conflict inside a shared subtree and verify has_conflict detects it in O(unique nodes).
    let conflict_leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"c".to_vec(),
            kind: EntryKind::Conflict,
            target: blob_id,
        }],
    );
    let (conflicted_dag, _) = build_shared_dag(&store, conflict_leaf, 10, b"");
    let counting3 = CountingStore::new(&store);
    let mut cache3 = TreeCache::new(&counting3);
    assert!(cache3.has_conflict(&conflicted_dag).unwrap());
    assert_eq!(counting3.get_ids().len(), 11);
    assert_eq!(cache3.leaf_count(&conflicted_dag).unwrap(), 1usize << 10);
}
