use super::tests::{put_tree, CountingStore};
use super::{
    build_tree, validate_ord_tree_budget_cached, BTreeMap, CachedObject, CliError, EmptyDirs,
    Entry, EntryKind, KernelError, NameFolding, ObjectId, ObjectKind, TreeCache, MAX_DEPTH,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn flatten_then_patch_tree_reuses_cached_stats_without_extra_reads() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let mut flat = BTreeMap::new();
    for d1 in 0..6u8 {
        for d2 in 0..4u8 {
            for f in 0..3u8 {
                let path = format!("d{d1}/s{d2}/f{f}.txt").into_bytes();
                flat.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: blob(&[d1, d2, f]),
                    },
                );
            }
        }
    }
    let old_root = build_tree(&store, &flat).unwrap();

    let target_path = b"d2/s1/f0.txt".to_vec();
    let updated = Entry {
        kind: EntryKind::File,
        target: blob(b"edited"),
    };
    flat.insert(target_path.clone(), updated.clone());
    let expected_root = build_tree(&store, &flat).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut flattened = BTreeMap::new();
    let mut opaque = Vec::new();
    cache
        .flatten(
            &old_root,
            &mut flattened,
            Some(&mut opaque),
            EmptyDirs::Keep,
        )
        .unwrap();
    let reads_after_flatten = counting.get_ids().len();
    assert!(reads_after_flatten > 0);

    let mut delta = BTreeMap::new();
    delta.insert(target_path, Some(updated));
    let patched_root = cache.patch_tree(&counting, &old_root, &delta).unwrap();
    assert_eq!(patched_root, expected_root);
    assert_eq!(
        counting.get_ids().len(),
        reads_after_flatten,
        "patch_tree after flatten should perform zero extra ObjectStore::get calls"
    );
}

#[test]
fn patch_tree_twice_reuses_cached_stats_and_written_trees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let mut flat = BTreeMap::new();
    for d1 in 0..5u8 {
        for d2 in 0..4u8 {
            for f in 0..3u8 {
                let path = format!("d{d1}/s{d2}/f{f}.txt").into_bytes();
                flat.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: blob(&[d1, d2, f]),
                    },
                );
            }
        }
    }
    let current_root = build_tree(&store, &flat).unwrap();

    let edit1 = Entry {
        kind: EntryKind::File,
        target: blob(b"base-edit"),
    };
    let edit2 = Entry {
        kind: EntryKind::File,
        target: blob(b"theirs-edit"),
    };

    let mut delta1 = BTreeMap::new();
    delta1.insert(b"d2/s1/f0.txt".to_vec(), Some(edit1.clone()));
    let mut delta2 = BTreeMap::new();
    delta2.insert(b"d2/s1/f1.txt".to_vec(), Some(edit2.clone()));

    let mut expected_flat1 = flat.clone();
    expected_flat1.insert(b"d2/s1/f0.txt".to_vec(), edit1);
    let expected1 = build_tree(&store, &expected_flat1).unwrap();

    let mut expected_flat2 = flat.clone();
    expected_flat2.insert(b"d2/s1/f1.txt".to_vec(), edit2.clone());
    let expected2 = build_tree(&store, &expected_flat2).unwrap();

    let mut expected_flat12 = expected_flat1;
    expected_flat12.insert(b"d2/s1/f1.txt".to_vec(), edit2);
    let expected12 = build_tree(&store, &expected_flat12).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);

    // First patch_tree against current.tree populates self.stats and caches newly written trees.
    let tree1 = cache.patch_tree(&counting, &current_root, &delta1).unwrap();
    assert_eq!(tree1, expected1);
    let reads_after_first = counting.get_ids().len();
    assert!(reads_after_first > 0);

    // Second patch_tree against current.tree (three-way apply) reuses cached stats with zero reads.
    let tree2 = cache.patch_tree(&counting, &current_root, &delta2).unwrap();
    assert_eq!(tree2, expected2);
    assert_eq!(
        counting.get_ids().len(),
        reads_after_first,
        "second patch_tree on current.tree should perform zero extra ObjectStore::get calls"
    );

    // Patching the newly written tree1 also requires zero store reads because its trees & stats were cached.
    let tree12 = cache.patch_tree(&counting, &tree1, &delta2).unwrap();
    assert_eq!(tree12, expected12);
    assert_eq!(
        counting.get_ids().len(),
        reads_after_first,
        "newly written trees and their stats should be cached in TreeCache"
    );
}

#[test]
fn cached_stats_still_enforce_dag_bomb_limits() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");
    let empty_root = put_tree(&store, Vec::new());

    // 1. MAX_ENTRIES: build a valid DAG subtree with 3 * 2^18 - 2 = 786,430 entries (<= MAX_ENTRIES).
    // Mounting it once succeeds and populates cache.stats; mounting it twice exceeds MAX_ENTRIES.
    let mut half = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..18 {
        half = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: half.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: half,
                },
            ],
        );
    }
    let mut cache = TreeCache::new(&store);
    let mut ok_delta = BTreeMap::new();
    ok_delta.insert(
        b"single".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: half.clone(),
        }),
    );
    cache.patch_tree(&store, &empty_root, &ok_delta).unwrap();
    assert!(cache.stats.get(&half).is_some());

    let mut bomb_entries = BTreeMap::new();
    bomb_entries.insert(
        b"left".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: half.clone(),
        }),
    );
    bomb_entries.insert(
        b"right".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: half,
        }),
    );
    let err = cache
        .patch_tree(&store, &empty_root, &bomb_entries)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(super::DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }))
        ),
        "expected entry limit error on cached DAG bomb, got {err:?}"
    );

    // 2. MAX_PATH_BYTES: valid DAG with 3 * 2^16 - 2 = 196,606 entries fits at root,
    // but mounting the cached subtree under a ~800-byte prefix exceeds 128 MiB.
    let mut wide = put_tree(
        &store,
        vec![TreeEntry {
            name: b"f".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..16 {
        wide = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: wide.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: wide,
                },
            ],
        );
    }
    let mut ok_wide = BTreeMap::new();
    ok_wide.insert(
        b"w".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: wide.clone(),
        }),
    );
    cache.patch_tree(&store, &empty_root, &ok_wide).unwrap();
    assert!(cache.stats.get(&wide).is_some());

    let mut long_prefix = Vec::new();
    for ch in *b"pqrs" {
        if !long_prefix.is_empty() {
            long_prefix.push(b'/');
        }
        long_prefix.extend(std::iter::repeat_n(ch, 200));
    }
    let mut bomb_path = BTreeMap::new();
    bomb_path.insert(
        long_prefix,
        Some(Entry {
            kind: EntryKind::Directory,
            target: wide,
        }),
    );
    let err = cache
        .patch_tree(&store, &empty_root, &bomb_path)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(super::DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }))
        ),
        "expected path byte limit error on cached DAG bomb, got {err:?}"
    );

    // 3. MAX_DEPTH: valid chain of max_depth = MAX_DEPTH - 2 fits at depth 1,
    // but mounting the cached subtree at depth 2 exceeds MAX_DEPTH.
    let mut chain = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: leaf_target,
        }],
    );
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
    let mut ok_depth = BTreeMap::new();
    ok_depth.insert(
        b"d1".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: chain.clone(),
        }),
    );
    cache.patch_tree(&store, &empty_root, &ok_depth).unwrap();
    assert!(cache.stats.get(&chain).is_some());

    let mut bomb_depth = BTreeMap::new();
    bomb_depth.insert(
        b"x/y".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: chain,
        }),
    );
    let err = cache
        .patch_tree(&store, &empty_root, &bomb_depth)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(super::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "expected depth limit error on cached subtree, got {err:?}"
    );
}

#[test]
fn cached_stats_preserve_opaque_and_empty_directory_semantics() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let empty_dir = put_tree(&store, Vec::new());
    let opaque_blob = blob(b"opaque-dir-target");
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            },
            TreeEntry {
                name: b"empty_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"opaque_dir".to_vec(),
                kind: EntryKind::Directory,
                target: opaque_blob.clone(),
            },
        ],
    );

    let mut delta = BTreeMap::new();
    delta.insert(
        b"a.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: blob(b"v2"),
        }),
    );

    let uncached_root = TreeCache::new(&store)
        .patch_tree(&store, &root, &delta)
        .unwrap();

    for mode in [EmptyDirs::Keep, EmptyDirs::Omit] {
        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let mut flat = BTreeMap::new();
        let mut opaque = Vec::new();
        cache
            .flatten(&root, &mut flat, Some(&mut opaque), mode)
            .unwrap();
        let reads_after_flatten = counting.get_ids().len();

        assert!(
            matches!(cache.stats.get(&empty_dir), Some(Some(_))),
            "empty directory Tree should be cached with Some(TreeStats)"
        );
        assert!(
            matches!(cache.stats.get(&opaque_blob), Some(None)),
            "opaque non-tree directory target should be cached as None"
        );

        let cached_root = cache.patch_tree(&counting, &root, &delta).unwrap();
        assert_eq!(cached_root, uncached_root);
        assert_eq!(
            counting.get_ids().len(),
            reads_after_flatten,
            "patch_tree should reuse cached stats for empty and opaque dirs"
        );
    }
}

#[test]
fn tree_cache_stats_evicts_least_recently_used() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat = BTreeMap::new();
    for d in 0..5u8 {
        let path = format!("d{d}/f.txt").into_bytes();
        flat.insert(
            path,
            Entry {
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, &[d]),
            },
        );
    }
    let root = build_tree(&store, &flat).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::with_max_entries(&counting, 2);
    let mut out = BTreeMap::new();
    cache
        .flatten(&root, &mut out, None, EmptyDirs::Keep)
        .unwrap();
    assert_eq!(cache.trees.len(), 2);
    assert_eq!(cache.stats.len(), 2);
}

#[test]
fn flatten_then_patch_tree_with_over_4096_dirs_skips_unchanged_dirs() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &pqvcs_kernel::object::Blob {
                content: b"v1".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let updated_blob_id = store
        .put(
            &pqvcs_kernel::object::Blob {
                content: b"v2".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Build 4,200 distinct directory trees (> DEFAULT_TREE_CACHE_CAPACITY = 4,096).
    let dir_count = 4_200usize;
    let mut root_entries = Vec::with_capacity(dir_count);
    let mut unchanged_dir_ids = std::collections::HashSet::with_capacity(dir_count);
    for i in 0..dir_count {
        let file_name = format!("f{i}.txt").into_bytes();
        let sub_id = put_tree(
            &store,
            vec![TreeEntry {
                name: file_name,
                kind: EntryKind::File,
                target: blob_id.clone(),
            }],
        );
        let dir_name = format!("d{i:04}").into_bytes();
        if i != 0 {
            unchanged_dir_ids.insert(sub_id.clone());
        }
        root_entries.push(TreeEntry {
            name: dir_name,
            kind: EntryKind::Directory,
            target: sub_id,
        });
    }
    let old_root = put_tree(&store, root_entries);

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut flat = crate::wc::state::FlatEntries::new();
    cache
        .flatten_entries(&old_root, &mut flat, None, EmptyDirs::Keep)
        .unwrap();
    let reads_before_patch = counting.get_ids().len();
    assert!(
        cache.stats.len() > super::DEFAULT_TREE_CACHE_CAPACITY,
        "stats cache should retain all {} directory stats beyond 4,096",
        dir_count
    );

    let mut delta = BTreeMap::new();
    delta.insert(
        b"d0000/f0.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: updated_blob_id,
        }),
    );
    let patched_root = cache.patch_tree(&counting, &old_root, &delta).unwrap();
    assert_ne!(patched_root, old_root);

    let reads_after_patch = counting.get_ids();
    let extra_reads = &reads_after_patch[reads_before_patch..];
    for id in extra_reads {
        assert!(
            !unchanged_dir_ids.contains(id),
            "patch_tree must not re-read unchanged directory {id:?}"
        );
    }
}

#[test]
fn validate_ord_tree_budget_cached_populates_stats_and_preserves_strict_decode() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        store
            .put(
                &pqvcs_kernel::object::Blob {
                    content: tag.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };

    let mut flat = BTreeMap::new();
    for d in 0..4u8 {
        for f in 0..2u8 {
            flat.insert(
                format!("dir{d}/file{f}.txt").into_bytes(),
                Entry {
                    kind: EntryKind::File,
                    target: blob(&[d, f]),
                },
            );
        }
    }
    let root = build_tree(&store, &flat).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    validate_ord_tree_budget_cached(&mut cache, &root, b"").unwrap();
    let reads_after_validate = counting.get_ids().len();
    assert!(reads_after_validate > 0);

    // Subsequent patch_tree on the same TreeCache hits cached stats with zero extra reads.
    let mut delta = BTreeMap::new();
    delta.insert(
        b"dir0/file0.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: blob(b"updated"),
        }),
    );
    let patched = cache.patch_tree(&counting, &root, &delta).unwrap();
    assert_ne!(patched, root);
    assert_eq!(
        counting.get_ids().len(),
        reads_after_validate,
        "patch_tree after validate_ord_tree_budget_cached should perform zero extra reads"
    );

    // Strict decode validation: even if a lenient traversal cached None for a non-tree
    // directory target, validate_ord_tree_budget_cached must still call load and fail.
    let non_tree_blob = blob(b"not-a-tree");
    let invalid_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"bad_dir".to_vec(),
            kind: EntryKind::Directory,
            target: non_tree_blob.clone(),
        }],
    );
    let mut strict_cache = TreeCache::new(&store);
    let mut out = BTreeMap::new();
    strict_cache
        .flatten(&invalid_root, &mut out, None, EmptyDirs::Keep)
        .unwrap();
    assert!(matches!(strict_cache.stats.get(&non_tree_blob), Some(None)));
    let err = validate_ord_tree_budget_cached(&mut strict_cache, &non_tree_blob, b"").unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::Decode(_))),
        "expected decode error for non-tree directory target, got {err:?}"
    );
    // Also verify when a fresh parent tree references the None-cached non-tree target.
    let fresh_parent = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"bad_dir".to_vec(),
                kind: EntryKind::Directory,
                target: non_tree_blob,
            },
            TreeEntry {
                name: b"ok.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"ok"),
            },
        ],
    );
    let err_parent =
        validate_ord_tree_budget_cached(&mut strict_cache, &fresh_parent, b"").unwrap_err();
    assert!(
        matches!(err_parent, CliError::Kernel(KernelError::Decode(_))),
        "expected decode error when descending into None-cached directory target, got {err_parent:?}"
    );
}

#[test]
fn leaf_count_populates_stats_for_subsequent_patch_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        store
            .put(
                &pqvcs_kernel::object::Blob {
                    content: tag.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };

    let empty_dir = put_tree(&store, Vec::new());
    let dir_a = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"a"),
        }],
    );
    let dir_b = put_tree(
        &store,
        vec![TreeEntry {
            name: b"b.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"b"),
        }],
    );
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: dir_a,
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: dir_b,
            },
            TreeEntry {
                name: b"empty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
        ],
    );

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    // EmptyDirs::Keep: a/a.txt, b/b.txt, and empty => 3 leaves.
    assert_eq!(cache.leaf_count(&root).unwrap(), 3);
    let reads_after_leaf_count = counting.get_ids().len();

    let mut delta = BTreeMap::new();
    delta.insert(
        b"a/a.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: blob(b"a2"),
        }),
    );
    let patched = cache.patch_tree(&counting, &root, &delta).unwrap();
    assert_ne!(patched, root);
    assert_eq!(
        counting.get_ids().len(),
        reads_after_leaf_count,
        "patch_tree after leaf_count should perform zero extra reads on unchanged subtrees"
    );
}

#[test]
fn cached_trees_handoff_preserves_stats_and_conflict_summaries() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        store
            .put(
                &pqvcs_kernel::object::Blob {
                    content: tag.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };

    let mut flat = BTreeMap::new();
    for d in 0..4u8 {
        flat.insert(
            format!("s{d}/f.txt").into_bytes(),
            Entry {
                kind: EntryKind::File,
                target: blob(&[d]),
            },
        );
    }
    let root = build_tree(&store, &flat).unwrap();

    let mut warm = TreeCache::new(&store);
    let mut entries = crate::wc::state::FlatEntries::new();
    warm.flatten_entries(&root, &mut entries, None, EmptyDirs::Keep)
        .unwrap();
    assert!(!warm.has_conflict(&root).unwrap());
    let exported = warm.into_cached_trees();

    let counting = CountingStore::new(&store);
    let mut restored = TreeCache::with_cached_trees(&counting, exported);
    assert!(restored.stats.len() >= 5);
    assert!(restored.conflict_summaries.len() >= 5);

    // Conflict check and patch_tree on the restored cache should perform zero store reads.
    assert!(!restored.has_conflict(&root).unwrap());
    let mut delta = BTreeMap::new();
    delta.insert(
        b"s0/f.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: blob(b"changed"),
        }),
    );
    let patched = restored.patch_tree(&counting, &root, &delta).unwrap();
    assert_ne!(patched, root);
    assert_eq!(
        counting.get_ids().len(),
        0,
        "restored TreeCache should reuse preserved trees, stats, and conflict_summaries with zero reads"
    );
}

#[test]
fn with_cached_trees_and_blob_budget_reuses_trees_and_enforces_blob_budget() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |data: &[u8]| {
        store
            .put(
                &pqvcs_kernel::object::Blob {
                    content: data.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };

    let b1 = blob(b"123456"); // 6 bytes
    let b2 = blob(b"abcdef"); // 6 bytes
    let b3 = blob(b"0123456789"); // 10 bytes (exceeds max_blob_bytes = 8)

    let mut flat = BTreeMap::new();
    flat.insert(
        b"sub/a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: b1.clone(),
        },
    );
    let root = build_tree(&store, &flat).unwrap();

    let mut warm = TreeCache::with_max_entries(&store, 16);
    let mut entries = crate::wc::state::FlatEntries::new();
    warm.flatten_entries(&root, &mut entries, None, EmptyDirs::Keep)
        .unwrap();
    let exported = warm.into_cached_trees();
    assert_eq!(exported.max_entries(), 16);

    let counting = CountingStore::new(&store);
    // blob_budget = 10, max_blob_bytes = 8
    let mut seeded = TreeCache::with_cached_trees_and_blob_budget(&counting, exported, 10, 8);
    assert_eq!(seeded.trees.max_entries, 16);

    // Warm root and child directory trees hit memory with zero store reads.
    let loaded_root = seeded.load(&root).unwrap();
    let sub_id = loaded_root.entries()[0].target.clone();
    let _ = seeded.try_load(&sub_id).unwrap().unwrap();
    assert_eq!(
        counting.get_ids().len(),
        0,
        "seeded TreeCache must hit warm trees without reading the store"
    );

    // Inspecting blobs respects max_blob_bytes (8) and total blob_budget (10).
    let _ = seeded.inspect_object(&b1).unwrap();
    assert_eq!(seeded.get_blob(&b1).as_deref(), Some(&b"123456"[..]));
    assert_eq!(seeded.blob_bytes(), 6);

    // b2 (6 bytes) would push total to 12 > 10, so it must not be retained.
    let _ = seeded.inspect_object(&b2).unwrap();
    assert!(seeded.get_blob(&b2).is_none());
    assert_eq!(seeded.blob_bytes(), 6);

    // b3 (10 bytes) exceeds max_blob_bytes (8), so it must not be retained.
    let _ = seeded.inspect_object(&b3).unwrap();
    assert!(seeded.get_blob(&b3).is_none());
    assert_eq!(seeded.blob_bytes(), 6);

    // Exporting CachedTrees drops decoded blob payloads while retaining trees.
    let re_exported = seeded.into_cached_trees();
    assert_eq!(re_exported.max_entries(), 16);
    let mut after = TreeCache::with_cached_trees_and_blob_budget(&counting, re_exported, 10, 8);
    assert_eq!(after.blob_bytes(), 0);
    assert!(after.get_blob(&b1).is_none());
    assert!(after.get_cached(&root).is_some());
    assert!(after.get_cached(&sub_id).is_some());
}

#[test]
fn flatten_entries_scoped_decodes_only_ancestor_and_target_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let mut flat = BTreeMap::new();
    for d in 0..10u8 {
        for s in 0..3u8 {
            for f in 0..4u8 {
                let path = format!("pkg_{d:02}/sub_{s}/mod_{f:03}.rs").into_bytes();
                flat.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: blob(&[d, s, f]),
                    },
                );
            }
        }
    }
    let root = build_tree(&store, &flat).unwrap();

    // Single-file scope: should open ONLY root, pkg_00, and pkg_00/sub_1 (3 trees total).
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut entries = crate::wc::state::FlatEntries::new();
    cache
        .flatten_entries_scoped(
            &root,
            &[b"pkg_00/sub_1/mod_002.rs".to_vec()],
            NameFolding::default(),
            &mut entries,
            None,
            EmptyDirs::Keep,
        )
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries.contains_key(b"pkg_00/sub_1/mod_002.rs".as_slice()));
    assert_eq!(
        counting.get_ids().len(),
        3,
        "single-file flatten_entries_scoped should open only root + ancestor trees"
    );

    // Case-insensitive NameFolding scope: should match mixed-case directory and skip siblings.
    let mut ci_flat = BTreeMap::new();
    ci_flat.insert(
        b"Src/Sub/App.rs".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"app"),
        },
    );
    ci_flat.insert(
        b"Other/Sibling.rs".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"other"),
        },
    );
    let ci_root = build_tree(&store, &ci_flat).unwrap();
    let ci_counting = CountingStore::new(&store);
    let mut ci_cache = TreeCache::new(&ci_counting);
    let mut ci_entries = crate::wc::state::FlatEntries::new();
    let folding = NameFolding {
        case: true,
        normalization: crate::wc::portable::Normalization::None,
    };
    ci_cache
        .flatten_entries_scoped(
            &ci_root,
            &[b"src/sub/app.rs".to_vec()],
            folding,
            &mut ci_entries,
            None,
            EmptyDirs::Keep,
        )
        .unwrap();
    assert_eq!(ci_entries.len(), 1);
    assert!(ci_entries.contains_key(b"Src/Sub/App.rs".as_slice()));
    // Only ci_root, Src, and Src/Sub opened — Other is never opened.
    assert_eq!(ci_counting.get_ids().len(), 3);
}

#[test]
fn cached_trees_preserves_kinds_while_dropping_blobs_and_cached_blobs_preserves_both() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_blob = |content: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: content.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let (b1, b2) = (put_blob(b"alpha-blob"), put_blob(b"beta-blob!"));
    let entry = |target: &ObjectId| Entry {
        kind: EntryKind::File,
        target: target.clone(),
    };
    let flat = BTreeMap::from([
        (b"dir/a.txt".to_vec(), entry(&b1)),
        (b"dir/b.txt".to_vec(), entry(&b2)),
    ]);
    let root = build_tree(&store, &flat).unwrap();

    let mut warm = TreeCache::with_blob_budget(&store, 64, 32);
    let _ = warm.load(&root).unwrap();
    let _ = warm.inspect_object(&b1).unwrap();
    let _ = warm.inspect_object(&b2).unwrap();
    assert!(warm.is_inspected(&b1) && warm.is_inspected(&b2));

    // 1. `into_cached_trees_and_blobs` exports both kinds and blobs.
    let (exported_trees, exported_blobs) = warm.into_cached_trees_and_blobs();
    assert_eq!(exported_blobs.len(), 2);
    assert!(!exported_blobs.is_empty());
    assert_eq!(exported_blobs.blob_bytes(), 20);
    assert_eq!(exported_blobs.peak_blob_bytes(), 20);
    assert_eq!(exported_blobs.get(&b1).as_deref(), Some(&b"alpha-blob"[..]));
    assert_eq!(exported_blobs.get(&b2).as_deref(), Some(&b"beta-blob!"[..]));

    let counting_both = CountingStore::new(&store);
    let mut restored_both = TreeCache::with_cached_trees_and_blobs(
        &counting_both,
        exported_trees,
        exported_blobs,
        64,
        32,
    );
    assert!(restored_both.is_inspected(&b1) && restored_both.is_inspected(&b2));
    assert!(matches!(
        restored_both.inspect_object(&b1).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        restored_both.inspect_object(&b2).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(
        restored_both.get_blob(&b1).as_deref(),
        Some(&b"alpha-blob"[..])
    );
    assert_eq!(
        (restored_both.blob_bytes(), restored_both.peak_blob_bytes()),
        (20, 20)
    );
    assert_eq!(counting_both.get_ids().len(), 0);

    // 2. `into_cached_trees` preserves kinds while dropping blobs.
    let trees_only = restored_both.into_cached_trees();
    let counting_trees = CountingStore::new(&store);
    let mut restored_trees = TreeCache::with_cached_trees(&counting_trees, trees_only);
    assert!(restored_trees.is_inspected(&b1) && restored_trees.is_inspected(&b2));
    assert!(matches!(
        restored_trees.inspect_object(&b1).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        restored_trees.inspect_object(&b2).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(counting_trees.get_ids().len(), 0);
    assert!(restored_trees.get_blob(&b1).is_none() && restored_trees.get_blob(&b2).is_none());
    assert_eq!(restored_trees.blob_bytes(), 0);
}
