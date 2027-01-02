use std::collections::BTreeSet;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::wc::checkout::plan::{plan_and_diff_trees, Plan};
use crate::wc::tree::{TreeBudget, TreeCache, TreeStats};

const TEST_MAX_ENTRIES: usize = 1_000;
const TEST_MAX_PATH_BYTES: usize = 64 << 10;

fn test_plan() -> Plan {
    Plan {
        from_budget: TreeBudget::with_limits(TEST_MAX_ENTRIES, TEST_MAX_PATH_BYTES),
        to_budget: TreeBudget::with_limits(TEST_MAX_ENTRIES, TEST_MAX_PATH_BYTES),
        ..Plan::default()
    }
}

fn put_raw_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn build_shared_dag_tree(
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
        cur = put_raw_tree(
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

fn assert_budget_error(res: Result<(), CliError>, expected_field: &'static str, label: &str) {
    assert!(
        matches!(
            res,
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue { field }
            ))) if field == expected_field
        ),
        "{label}: expected {expected_field}, got {res:?}"
    );
}

#[test]
fn plan_and_diff_trees_enforces_entry_budget_on_removed_source_trees_and_replacements() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_raw_tree(&store, Vec::new());
    let file_blob = store
        .put(
            &Blob {
                content: b"file".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // 10-level binary DAG: 2^11 - 2 = 2,046 entries > TEST_MAX_ENTRIES (1,000), depth 11 < 256.
    let bomb_dir = build_shared_dag_tree(&store, empty_tree.clone(), 10, b"");

    let run_plan = |from_id: &ObjectId, to_id: &ObjectId, folding: NameFolding| {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(from_id).unwrap();
        let to_root = cache.load(to_id).unwrap();
        let mut plan = test_plan();
        plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            folding,
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        )
    };

    // 1. DAG-compressed source removal via Ordering::Less (`a_bomb` < `z_keep`).
    let from_less = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"a_bomb".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir.clone(),
        }],
    );
    let to_keep_z = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_keep".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    assert_budget_error(
        run_plan(&from_less, &to_keep_z, NameFolding::default()),
        "working-copy tree entry limit",
        "DAG removal (Ordering::Less)",
    );

    // 2. DAG-compressed source removal via trailing `(Some(&from_e), None)` branch.
    let from_trailing = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_bomb".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir.clone(),
        }],
    );
    assert_budget_error(
        run_plan(&from_trailing, &empty_tree, NameFolding::default()),
        "working-copy tree entry limit",
        "DAG removal (trailing from)",
    );

    // 3. Directory-to-file replacement (`from` dir -> `to` file at same name).
    let from_dir = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"target".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir.clone(),
        }],
    );
    let to_file = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"target".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    assert_budget_error(
        run_plan(&from_dir, &to_file, NameFolding::default()),
        "working-copy tree entry limit",
        "directory-to-file replacement",
    );

    // 4. Unmaterializable case-clash: `FOO` wins over `foo`, forcing `from`'s `foo` dir removal.
    let from_clash = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir,
        }],
    );
    let to_clash = put_raw_tree(
        &store,
        vec![
            TreeEntry {
                name: b"FOO".to_vec(),
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
            TreeEntry {
                name: b"foo".to_vec(),
                kind: EntryKind::File,
                target: file_blob,
            },
        ],
    );
    let case_fold = NameFolding {
        case: true,
        ..NameFolding::default()
    };
    assert_budget_error(
        run_plan(&from_clash, &to_clash, case_fold),
        "working-copy tree entry limit",
        "unmaterializable clash",
    );
}

#[test]
fn plan_and_diff_trees_enforces_path_byte_budget_and_from_only_leaf_entries() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_raw_tree(&store, Vec::new());
    let file_blob = store
        .put(
            &Blob {
                content: b"x".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // 6-level binary DAG with 201-byte names: 126 entries (< 1,000), ~130 KiB > 64 KiB path bytes.
    let long_prefix = vec![b'x'; 200];
    let bytes_bomb = build_shared_dag_tree(&store, empty_tree.clone(), 6, &long_prefix);

    let from_bytes = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Directory,
            target: bytes_bomb,
        }],
    );
    let to_file = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    let to_clash = put_raw_tree(
        &store,
        vec![
            TreeEntry {
                name: b"FOO".to_vec(),
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
            TreeEntry {
                name: b"foo".to_vec(),
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
        ],
    );

    for (to_id, folding, label) in [
        (&empty_tree, NameFolding::default(), "path-byte removal"),
        (
            &to_file,
            NameFolding::default(),
            "path-byte dir-to-file replacement",
        ),
        (
            &to_clash,
            NameFolding {
                case: true,
                ..NameFolding::default()
            },
            "path-byte unmaterializable clash",
        ),
    ] {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(&from_bytes).unwrap();
        let to_root = cache.load(to_id).unwrap();
        let mut plan = test_plan();
        let res = plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            folding,
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        );
        assert_budget_error(res, "working-copy tree path byte limit", label);
    }

    // Verify `from`-only leaf entries (without child trees) charge TreeBudget in both
    // `Ordering::Less` and trailing `(Some(&from_e), None)` branches.
    let (max_entries, _, _) = TreeBudget::limits();
    let from_less_leaf = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"a_only".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    let to_keep_z = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_keep".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    let from_trailing_leaf = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_only".to_vec(),
            kind: EntryKind::File,
            target: file_blob,
        }],
    );

    for (from_id, to_id, precharge, label) in [
        (
            &from_less_leaf,
            &to_keep_z,
            max_entries,
            "from-only leaf (Ordering::Less)",
        ),
        (
            &from_trailing_leaf,
            &empty_tree,
            max_entries,
            "from-only leaf (trailing from)",
        ),
    ] {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(from_id).unwrap();
        let to_root = cache.load(to_id).unwrap();
        let mut plan = Plan::default();
        plan.from_budget
            .charge_stats(TreeStats::from_parts(precharge, 0, 0), 0, 0)
            .unwrap();
        let res = plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            NameFolding::default(),
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        );
        assert_budget_error(res, "working-copy tree entry limit", label);
    }
}

fn build_deep_chain(store: &MemoryStore, leaf_id: ObjectId, levels: usize) -> ObjectId {
    let mut cur = leaf_id;
    for _ in 0..levels {
        cur = put_raw_tree(
            store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: cur,
            }],
        );
    }
    cur
}

#[test]
fn plan_and_diff_trees_allows_disjoint_trees_exceeding_combined_budgets() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_raw_tree(&store, Vec::new());

    // 1. Entry count: 8-level binary DAG has 2^9 - 2 = 510 entries (511 with root < 1,000),
    // so two disjoint roots exceed TEST_MAX_ENTRIES combined (1,022 > 1,000).
    let half_entries = build_shared_dag_tree(&store, empty_tree.clone(), 8, b"");
    let from_entries = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"from_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_entries.clone(),
        }],
    );
    let to_entries = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"to_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_entries,
        }],
    );

    let mut stats_cache = TreeCache::new(&store);
    crate::wc::tree::validate_ord_tree_budget_cached(&mut stats_cache, &from_entries, b"").unwrap();
    crate::wc::tree::validate_ord_tree_budget_cached(&mut stats_cache, &to_entries, b"").unwrap();
    let from_stats = stats_cache.cached_root_stats(&from_entries).unwrap();
    let to_stats = stats_cache.cached_root_stats(&to_entries).unwrap();
    assert!(from_stats.entries() < TEST_MAX_ENTRIES);
    assert!(to_stats.entries() < TEST_MAX_ENTRIES);
    assert!(from_stats.entries() + to_stats.entries() > TEST_MAX_ENTRIES);

    let mut cache = TreeCache::new(&store);
    let from_root = cache.load(&from_entries).unwrap();
    let to_root = cache.load(&to_entries).unwrap();
    let mut plan = test_plan();
    plan_and_diff_trees(
        &mut cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .expect("disjoint valid trees exceeding combined entry budget must succeed");

    // 2. Path bytes: 5-level binary DAG with 201-byte names has ~52.6 KiB per side
    // (< 64 KiB each, ~105 KiB > 64 KiB combined).
    let long_prefix = vec![b'x'; 200];
    let half_bytes = build_shared_dag_tree(&store, empty_tree, 5, &long_prefix);
    let from_bytes = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"from_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_bytes.clone(),
        }],
    );
    let to_bytes = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"to_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_bytes,
        }],
    );

    crate::wc::tree::validate_ord_tree_budget_cached(&mut stats_cache, &from_bytes, b"").unwrap();
    crate::wc::tree::validate_ord_tree_budget_cached(&mut stats_cache, &to_bytes, b"").unwrap();
    let from_byte_stats = stats_cache.cached_root_stats(&from_bytes).unwrap();
    let to_byte_stats = stats_cache.cached_root_stats(&to_bytes).unwrap();
    assert!(from_byte_stats.path_bytes() < TEST_MAX_PATH_BYTES);
    assert!(to_byte_stats.path_bytes() < TEST_MAX_PATH_BYTES);
    assert!(from_byte_stats.path_bytes() + to_byte_stats.path_bytes() > TEST_MAX_PATH_BYTES);

    let mut cache = TreeCache::new(&store);
    let from_root = cache.load(&from_bytes).unwrap();
    let to_root = cache.load(&to_bytes).unwrap();
    let mut plan = test_plan();
    plan_and_diff_trees(
        &mut cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .expect("disjoint valid trees exceeding combined path-byte budget must succeed");
}

#[test]
fn plan_and_diff_trees_rejects_single_oversized_source_or_target_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_raw_tree(&store, Vec::new());
    let (_, _, max_depth) = TreeBudget::limits();

    let entries_bomb = build_shared_dag_tree(&store, empty_tree.clone(), 10, b"");
    let bytes_bomb = build_shared_dag_tree(&store, empty_tree.clone(), 6, &[b'x'; 200]);
    let deep_bomb = build_deep_chain(&store, empty_tree.clone(), max_depth);

    let run = |from_id: &ObjectId, to_id: &ObjectId, mut plan: Plan| {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(from_id).unwrap();
        let to_root = cache.load(to_id).unwrap();
        plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            NameFolding::default(),
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        )
    };

    assert_budget_error(
        run(&empty_tree, &entries_bomb, test_plan()),
        "working-copy tree entry limit",
        "oversized target entry count",
    );
    assert_budget_error(
        run(&empty_tree, &bytes_bomb, test_plan()),
        "working-copy tree path byte limit",
        "oversized target path bytes",
    );
    assert_budget_error(
        run(&empty_tree, &deep_bomb, Plan::default()),
        "working-copy tree depth limit",
        "oversized target depth",
    );
    assert_budget_error(
        run(&deep_bomb, &empty_tree, Plan::default()),
        "working-copy tree depth limit",
        "oversized source depth",
    );
}
