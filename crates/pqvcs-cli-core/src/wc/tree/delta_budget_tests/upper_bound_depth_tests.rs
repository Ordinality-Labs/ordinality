use std::collections::BTreeMap;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{EntryKind, TreeEntry};
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::state::Entry;
use crate::wc::tree::tests::put_tree;
use crate::wc::tree::{
    build_tree, validate_ord_tree_budget_cached, TreeCache, TreePatch, TreeStats, MAX_DEPTH,
};

use super::{build_dag_subtree, make_blob, oracle_stats, ReadWriteCountingStore};

#[test]
fn deepest_deletion_pruning_reads_only_ancestors_for_patch_tree_and_splice_into() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = make_blob(&store, b"leaf");
    let big_sibling = build_dag_subtree(&store, 17, &leaf);

    // 20-deep chain (> big_sibling depth 18) with a second file at depth 19 for consecutive deletes.
    let mut deep_node = put_tree(
        &store,
        vec![TreeEntry {
            name: b"deepest.txt".to_vec(),
            kind: EntryKind::File,
            target: leaf.clone(),
        }],
    );
    for level in (1..=20usize).rev() {
        let mut entries = vec![TreeEntry {
            name: format!("d{level}").into_bytes(),
            kind: EntryKind::Directory,
            target: deep_node,
        }];
        if level == 20 {
            entries.push(TreeEntry {
                name: b"second.txt".to_vec(),
                kind: EntryKind::File,
                target: leaf.clone(),
            });
            entries.sort_by(|a, b| a.name.cmp(&b.name));
        }
        deep_node = put_tree(&store, entries);
    }
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"big_unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: big_sibling,
            },
            TreeEntry {
                name: b"deep".to_vec(),
                kind: EntryKind::Directory,
                target: deep_node,
            },
        ],
    );

    let root_stats = oracle_stats(&store, &root);
    assert!(root_stats.entries() > 390_000);
    assert_eq!(root_stats.max_depth(), 21);
    assert!(root_stats.max_depth_exact());

    let mk_path = |n: usize, file: &str| {
        let prefix = (1..=n)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        format!("deep/{prefix}/{file}").into_bytes()
    };
    let deepest_path = mk_path(20, "deepest.txt");
    let second_path = mk_path(19, "second.txt");

    // 1. patch_tree: cold subtree cache deepest deletion reads only 22 ancestors (root + deep + d1..d20).
    let counting = ReadWriteCountingStore::new(&store);
    let mut patch_cache = TreeCache::new(&counting);
    patch_cache.seed_stats(root.clone(), root_stats);

    let patched1 = patch_cache
        .patch_tree(
            &counting,
            &root,
            &BTreeMap::from([(deepest_path.clone(), None)]),
        )
        .unwrap();
    assert_ne!(patched1, root);
    assert_eq!(
        counting.get_count(),
        22,
        "pruning depth-21 leaf must read only 22 ancestor trees (root + deep + d1..d20)"
    );
    let stats1 = patch_cache.cached_root_stats(&patched1).unwrap();
    let oracle1 = oracle_stats(&store, &patched1);
    assert_eq!(stats1.entries(), oracle1.entries());
    assert_eq!(stats1.path_bytes(), oracle1.path_bytes());
    assert_eq!(stats1.max_depth(), 21);
    assert!(!stats1.max_depth_exact());

    // Consecutive deepest deletion stays in delta mode without reading big_unchanged.
    counting.reset();
    let patched2 = patch_cache
        .patch_tree(
            &counting,
            &patched1,
            &BTreeMap::from([(second_path.clone(), None)]),
        )
        .unwrap();
    assert_eq!(
        counting.get_count(),
        0,
        "all modified ancestors were already cached; big_unchanged must not be read"
    );
    let stats2 = patch_cache.cached_root_stats(&patched2).unwrap();
    let oracle2 = oracle_stats(&store, &patched2);
    assert_eq!(stats2.entries(), oracle2.entries());
    assert_eq!(stats2.path_bytes(), oracle2.path_bytes());
    assert_eq!(stats2.max_depth(), 21);
    assert!(!stats2.max_depth_exact());

    // Self-tightening: adding back a file at depth >= upper bound restores exactness.
    let patched3 = patch_cache
        .patch_tree(
            &counting,
            &patched2,
            &BTreeMap::from([(
                deepest_path.clone(),
                Some(Entry {
                    kind: EntryKind::File,
                    target: leaf,
                }),
            )]),
        )
        .unwrap();
    let stats3 = patch_cache.cached_root_stats(&patched3).unwrap();
    assert_eq!(stats3.max_depth(), 21);
    assert!(stats3.max_depth_exact());

    // 2. splice_into: cold subtree cache deepest deletion reads only 22 ancestors.
    counting.reset();
    let mut splice_cache = TreeCache::new(&counting);
    splice_cache.seed_stats(root.clone(), root_stats);

    let spliced1 = splice_cache
        .splice_into(&counting, &root, &[(deepest_path, TreePatch::Remove)])
        .unwrap();
    assert_eq!(spliced1, patched1);
    assert_eq!(
        counting.get_count(),
        22,
        "splice_into pruning depth-21 leaf must read only 22 ancestor trees"
    );
    let sstats1 = splice_cache.cached_root_stats(&spliced1).unwrap();
    assert_eq!(sstats1.entries(), oracle1.entries());
    assert_eq!(sstats1.path_bytes(), oracle1.path_bytes());
    assert_eq!(sstats1.max_depth(), 21);
    assert!(!sstats1.max_depth_exact());

    // Consecutive deepest deletion in splice_into stays in delta mode.
    counting.reset();
    let spliced2 = splice_cache
        .splice_into(&counting, &spliced1, &[(second_path, TreePatch::Remove)])
        .unwrap();
    assert_eq!(spliced2, patched2);
    assert_eq!(
        counting.get_count(),
        0,
        "consecutive splice_into deepest deletion must not walk big_unchanged"
    );
}

#[test]
fn stale_upper_bound_depth_recomputes_exact_depth_before_rejecting_deep_mount() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = make_blob(&store, b"leaf");
    let deep_file = format!(
        "{}/x.txt",
        (1..=20usize)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join("/")
    )
    .into_bytes();
    let initial_sub = build_tree(
        &store,
        &BTreeMap::from([
            (
                b"keep.txt".to_vec(),
                Entry {
                    kind: EntryKind::File,
                    target: leaf.clone(),
                },
            ),
            (
                deep_file.clone(),
                Entry {
                    kind: EntryKind::File,
                    target: leaf.clone(),
                },
            ),
        ]),
    )
    .unwrap();
    let initial_stats = oracle_stats(&store, &initial_sub);
    let mut cache = TreeCache::new(&store);
    cache.seed_stats(initial_sub.clone(), initial_stats);
    let pruned_sub = cache
        .patch_tree(&store, &initial_sub, &BTreeMap::from([(deep_file, None)]))
        .unwrap();
    let stale_stats = cache.cached_root_stats(&pruned_sub).unwrap();
    assert_eq!(stale_stats.max_depth(), 20);
    assert!(!stale_stats.max_depth_exact());

    // 1. validate_ord_tree_budget_cached at depth 246: 246 + 20 >= 256, 246 + 0 < 256.
    let deep_prefix = vec!["p"; MAX_DEPTH.saturating_sub(10)]
        .join("/")
        .into_bytes();
    let mut val_cache = TreeCache::new(&store);
    val_cache.seed_stats(pruned_sub.clone(), stale_stats);
    validate_ord_tree_budget_cached(&mut val_cache, &pruned_sub, &deep_prefix).unwrap();
    let tightened = val_cache.cached_root_stats(&pruned_sub).unwrap();
    assert_eq!(tightened.max_depth(), 0);
    assert!(tightened.max_depth_exact());

    // 2. splice at depth 16 with stale upper bound 248: 16 + 248 >= 256, 16 + 0 < 256.
    let mount_prefix = vec!["p"; 16].join("/").into_bytes();
    let high_stale = TreeStats::from_verified_parts_with_exact(
        stale_stats.entries(),
        stale_stats.path_bytes(),
        MAX_DEPTH.saturating_sub(8),
        false,
    )
    .unwrap();
    let empty_root = put_tree(&store, Vec::new());
    let mut splice_cache = TreeCache::new(&store);
    splice_cache.seed_stats(empty_root.clone(), TreeStats::default());
    splice_cache.seed_stats(pruned_sub.clone(), high_stale);
    let mounted = splice_cache
        .splice(
            &empty_root,
            &[(
                mount_prefix.clone(),
                TreePatch::Set(Entry {
                    kind: EntryKind::Directory,
                    target: pruned_sub.clone(),
                }),
            )],
        )
        .unwrap();
    let tightened_splice = splice_cache.cached_root_stats(&pruned_sub).unwrap();
    assert_eq!(tightened_splice.max_depth(), 0);
    assert!(tightened_splice.max_depth_exact());
    validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &mounted, b"").unwrap();

    // 3. Genuinely too-deep tree (true depth 245 at mount depth 16 -> 261 >= 256) is rejected.
    let mut too_deep_sub = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf.txt".to_vec(),
            kind: EntryKind::File,
            target: leaf,
        }],
    );
    for _ in 0..245usize {
        too_deep_sub = put_tree(
            &store,
            vec![TreeEntry {
                name: b"t".to_vec(),
                kind: EntryKind::Directory,
                target: too_deep_sub,
            }],
        );
    }
    let too_deep_oracle = oracle_stats(&store, &too_deep_sub);
    let too_deep_stale = TreeStats::from_verified_parts_with_exact(
        too_deep_oracle.entries(),
        too_deep_oracle.path_bytes(),
        MAX_DEPTH.saturating_sub(2),
        false,
    )
    .unwrap();
    let is_depth_err = |err: CliError| {
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        )
    };
    let mut reject_val = TreeCache::new(&store);
    reject_val.seed_stats(too_deep_sub.clone(), too_deep_stale);
    assert!(is_depth_err(
        validate_ord_tree_budget_cached(&mut reject_val, &too_deep_sub, &mount_prefix).unwrap_err()
    ));

    let mut reject_splice = TreeCache::new(&store);
    reject_splice.seed_stats(empty_root.clone(), TreeStats::default());
    reject_splice.seed_stats(too_deep_sub.clone(), too_deep_stale);
    assert!(is_depth_err(
        reject_splice
            .splice(
                &empty_root,
                &[(
                    mount_prefix,
                    TreePatch::Set(Entry {
                        kind: EntryKind::Directory,
                        target: too_deep_sub,
                    }),
                )],
            )
            .unwrap_err()
    ));
}
