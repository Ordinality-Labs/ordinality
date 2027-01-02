use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, TreeEntry};
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::tree::tests::put_tree;
use crate::wc::tree::{
    validate_ord_tree_budget_cached, EmptyDirs, TreeBudget, TreeCache, MAX_DEPTH,
};

const TEST_MAX_ENTRIES: usize = 1_000;
const TEST_MAX_PATH_BYTES: usize = 64 << 10;

const fn test_budget() -> TreeBudget {
    TreeBudget::with_limits(TEST_MAX_ENTRIES, TEST_MAX_PATH_BYTES)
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

fn build_deep_chain(store: &MemoryStore, leaf_id: ObjectId, levels: usize) -> ObjectId {
    let mut cur = leaf_id;
    for _ in 0..levels {
        cur = put_tree(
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

fn assert_budget_error<T: std::fmt::Debug>(
    res: Result<T, CliError>,
    expected_field: &'static str,
    label: &str,
) {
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
fn diff_trees_with_and_diff_entries_into_allow_disjoint_trees_exceeding_combined_budgets() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_tree(&store, Vec::new());

    // 1. Entry count: 8-level binary DAG has 2^9 - 2 = 510 entries (511 with root < 1,000),
    // so two disjoint roots exceed TEST_MAX_ENTRIES combined (1,022 > 1,000).
    let half_entries = build_shared_dag_tree(&store, empty_tree.clone(), 8, b"");
    let old_entries = put_tree(
        &store,
        vec![TreeEntry {
            name: b"old_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_entries.clone(),
        }],
    );
    let new_entries = put_tree(
        &store,
        vec![TreeEntry {
            name: b"new_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_entries,
        }],
    );

    let mut stats_cache = TreeCache::new(&store);
    validate_ord_tree_budget_cached(&mut stats_cache, &old_entries, b"").unwrap();
    validate_ord_tree_budget_cached(&mut stats_cache, &new_entries, b"").unwrap();
    let old_stats = stats_cache.cached_root_stats(&old_entries).unwrap();
    let new_stats = stats_cache.cached_root_stats(&new_entries).unwrap();
    assert!(old_stats.entries() < TEST_MAX_ENTRIES);
    assert!(new_stats.entries() < TEST_MAX_ENTRIES);
    assert!(old_stats.entries() + new_stats.entries() > TEST_MAX_ENTRIES);

    let mut cache = TreeCache::new(&store);
    let diff_omit = cache
        .diff_trees_with_budget(
            &old_entries,
            &new_entries,
            EmptyDirs::Omit,
            test_budget(),
            test_budget(),
        )
        .expect("diff_trees_with must allow disjoint trees exceeding combined entry budget");
    assert!(diff_omit.is_empty());

    let mut emitted_entries = 0usize;
    cache
        .diff_entries_into_with_budget(
            &old_entries,
            &new_entries,
            test_budget(),
            test_budget(),
            &mut |_, _| {
                emitted_entries += 1;
            },
        )
        .expect("diff_entries_into must allow disjoint trees exceeding combined entry budget");
    assert_eq!(emitted_entries, (1usize << 8) * 2);

    // 2. Path bytes: 5-level binary DAG with 201-byte names has ~52.6 KiB per side
    // (< 64 KiB each, ~105 KiB > 64 KiB combined).
    let long_prefix = vec![b'x'; 200];
    let half_bytes = build_shared_dag_tree(&store, empty_tree, 5, &long_prefix);
    let old_bytes = put_tree(
        &store,
        vec![TreeEntry {
            name: b"old_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_bytes.clone(),
        }],
    );
    let new_bytes = put_tree(
        &store,
        vec![TreeEntry {
            name: b"new_only".to_vec(),
            kind: EntryKind::Directory,
            target: half_bytes,
        }],
    );

    validate_ord_tree_budget_cached(&mut stats_cache, &old_bytes, b"").unwrap();
    validate_ord_tree_budget_cached(&mut stats_cache, &new_bytes, b"").unwrap();
    let old_byte_stats = stats_cache.cached_root_stats(&old_bytes).unwrap();
    let new_byte_stats = stats_cache.cached_root_stats(&new_bytes).unwrap();
    assert!(old_byte_stats.path_bytes() < TEST_MAX_PATH_BYTES);
    assert!(new_byte_stats.path_bytes() < TEST_MAX_PATH_BYTES);
    assert!(old_byte_stats.path_bytes() + new_byte_stats.path_bytes() > TEST_MAX_PATH_BYTES);

    let mut cache = TreeCache::new(&store);
    let diff_omit = cache
        .diff_trees_with_budget(
            &old_bytes,
            &new_bytes,
            EmptyDirs::Omit,
            test_budget(),
            test_budget(),
        )
        .expect("diff_trees_with must allow disjoint trees exceeding combined path-byte budget");
    assert!(diff_omit.is_empty());

    let mut emitted_bytes = 0usize;
    cache
        .diff_entries_into_with_budget(
            &old_bytes,
            &new_bytes,
            test_budget(),
            test_budget(),
            &mut |_, _| {
                emitted_bytes += 1;
            },
        )
        .expect("diff_entries_into must allow disjoint trees exceeding combined path-byte budget");
    assert_eq!(emitted_bytes, (1usize << 5) * 2);
}

#[test]
fn diff_trees_with_and_diff_entries_into_reject_single_oversized_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_tree(&store, Vec::new());
    let (_, _, max_depth) = TreeBudget::limits();
    assert_eq!(max_depth, MAX_DEPTH);

    let entries_bomb = build_shared_dag_tree(&store, empty_tree.clone(), 10, b"");
    let bytes_bomb = build_shared_dag_tree(&store, empty_tree.clone(), 6, &[b'x'; 200]);
    let deep_bomb = build_deep_chain(&store, empty_tree.clone(), max_depth + 1);

    let budget_cases = [
        (
            &entries_bomb,
            &empty_tree,
            "working-copy tree entry limit",
            "oversized old entries",
        ),
        (
            &empty_tree,
            &entries_bomb,
            "working-copy tree entry limit",
            "oversized new entries",
        ),
        (
            &bytes_bomb,
            &empty_tree,
            "working-copy tree path byte limit",
            "oversized old path bytes",
        ),
        (
            &empty_tree,
            &bytes_bomb,
            "working-copy tree path byte limit",
            "oversized new path bytes",
        ),
    ];

    for (old_id, new_id, expected_field, label) in budget_cases {
        let mut cache = TreeCache::new(&store);
        assert_budget_error(
            cache.diff_trees_with_budget(
                old_id,
                new_id,
                EmptyDirs::Omit,
                test_budget(),
                test_budget(),
            ),
            expected_field,
            &format!("diff_trees_with: {label}"),
        );
        let mut cache = TreeCache::new(&store);
        assert_budget_error(
            cache.diff_entries_into_with_budget(
                old_id,
                new_id,
                test_budget(),
                test_budget(),
                &mut |_, _| {},
            ),
            expected_field,
            &format!("diff_entries_into: {label}"),
        );
    }

    let depth_cases = [
        (
            &deep_bomb,
            &empty_tree,
            "working-copy tree depth limit",
            "oversized old depth",
        ),
        (
            &empty_tree,
            &deep_bomb,
            "working-copy tree depth limit",
            "oversized new depth",
        ),
    ];

    for (old_id, new_id, expected_field, label) in depth_cases {
        let mut cache = TreeCache::new(&store);
        assert_budget_error(
            cache.diff_trees_with(old_id, new_id, EmptyDirs::Omit),
            expected_field,
            &format!("diff_trees_with: {label}"),
        );
        let mut cache = TreeCache::new(&store);
        assert_budget_error(
            cache.diff_entries_into(old_id, new_id, &mut |_, _| {}),
            expected_field,
            &format!("diff_entries_into: {label}"),
        );
    }
}
