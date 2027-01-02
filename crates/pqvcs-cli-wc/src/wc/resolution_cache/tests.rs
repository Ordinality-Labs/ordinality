use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_cli_core::test_tmp::temp_root;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{build_tree, flatten, EmptyDirs, TreeCache};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use crate::wc::resolution_cache::{
    conflict_cache_key, multi_conflict_cache_key, BatchRecordEntry, CachedResolution,
    ResolutionCache,
};
use crate::wc::tree_merge::{merge_trees_deterministic, merge_trees_with_resolution_cache};

struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> TestDir {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = temp_root().join(format!("ord-{prefix}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    TestDir(dir)
}

fn put_blob(store: &MemoryStore, bytes: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn make_tree(store: &MemoryStore, files: &[(&[u8], &[u8])]) -> ObjectId {
    let mut flat = BTreeMap::new();
    for (path, bytes) in files {
        flat.insert(
            path.to_vec(),
            Entry {
                kind: EntryKind::File,
                target: put_blob(store, bytes),
            },
        );
    }
    build_tree(store, &flat).unwrap()
}

#[test]
fn canonical_key_ignores_origin_and_side_order_but_preserves_multiplicity() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let b1 = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base"));
    let a1 = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours"));
    let a2 = ConflictSide::entry(EntryKind::File, put_blob(&store, b"theirs"));

    let c_rebase = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b1.clone()],
        adds: vec![a1.clone(), a2.clone()],
    };
    let c_merge_swapped = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![b1.clone()],
        adds: vec![a2.clone(), a1.clone()],
    };
    assert_eq!(
        multi_conflict_cache_key(&c_rebase),
        multi_conflict_cache_key(&c_merge_swapped)
    );

    let key_single = conflict_cache_key(std::slice::from_ref(&b1), &[a1.clone(), a2.clone()]);
    let key_dup_add = conflict_cache_key(
        std::slice::from_ref(&b1),
        &[a1.clone(), a1.clone(), a2.clone()],
    );
    assert_ne!(key_single, key_dup_add);
}

#[test]
fn record_lookup_list_and_clear_roundtrip_including_deletion() {
    let dir = temp_dir("resolution-cache-rt");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base\n"));
    let o = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours\n"));
    let t = ConflictSide::entry(EntryKind::File, put_blob(&store, b"theirs\n"));
    let resolved_id = put_blob(&store, b"resolved\n");

    let c1 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![o.clone(), t.clone()],
    };
    let res1 = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: resolved_id.clone(),
    });
    cache
        .record(&c1, Some(b"src/lib.rs"), &res1, 1_000)
        .unwrap();

    // Lookup with swapped adds & different origin matches.
    let found = cache
        .lookup(
            &store,
            std::slice::from_ref(&b),
            &[t.clone(), o.clone()],
            1_010,
        )
        .expect("cached entry should match");
    assert_eq!(found, res1);

    // Record a deletion resolution for a second conflict.
    let c2 = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![b.clone()],
        adds: vec![o.clone(), ConflictSide::absent()],
    };
    cache
        .record(&c2, Some(b"old.txt"), &CachedResolution::Absent, 1_005)
        .unwrap();
    assert_eq!(
        cache.lookup(&store, &c2.bases, &c2.adds, 1_010),
        Some(CachedResolution::Absent)
    );

    let listed = cache.list(1_010);
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].path_hint.as_deref(), Some(b"old.txt".as_slice()));
    assert_eq!(
        listed[1].path_hint.as_deref(),
        Some(b"src/lib.rs".as_slice())
    );

    let cleared = cache.clear().unwrap();
    assert_eq!(cleared, 2);
    assert!(cache.list(1_010).is_empty());
    assert!(cache.lookup(&store, &c1.bases, &c1.adds, 1_010).is_none());
}

#[test]
fn missing_target_object_and_corrupt_cache_file_degrade_to_miss() {
    let dir = temp_dir("resolution-cache-degrade");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let other_store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base\n"));
    let o = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours\n"));
    let t = ConflictSide::entry(EntryKind::File, put_blob(&store, b"theirs\n"));
    let missing_target = put_blob(&other_store, b"only-in-other-store\n");

    let conflict = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![o.clone(), t.clone()],
    };
    let key = cache
        .record(
            &conflict,
            Some(b"a.txt"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::File,
                target: missing_target,
            }),
            1_000,
        )
        .unwrap();

    // Target object does not exist in `store` -> cache miss.
    assert!(cache
        .lookup(&store, &conflict.bases, &conflict.adds, 1_010)
        .is_none());

    // Corrupt the cache file -> cache miss without panic or error.
    fs::write(cache.entry_path(&key), b"\xff\xfe not valid utf8").unwrap();
    assert!(cache
        .lookup(&other_store, &conflict.bases, &conflict.adds, 1_010)
        .is_none());
}

#[test]
fn bounded_entry_count_and_age_eviction() {
    let dir = temp_dir("resolution-cache-limits");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::with_limits(dir.path(), 2, 100);

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base"));
    let target = put_blob(&store, b"res");
    let res = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target,
    });

    let c1 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"a1")),
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"b1")),
        ],
    };
    let c2 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"a2")),
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"b2")),
        ],
    };
    let c3 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"a3")),
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"b3")),
        ],
    };

    cache.record(&c1, None, &res, 100).unwrap();
    cache.record(&c2, None, &res, 110).unwrap();
    cache.record(&c3, None, &res, 120).unwrap();

    // Oldest entry (c1) was evicted to stay within max_entries = 2.
    assert!(cache.lookup(&store, &c1.bases, &c1.adds, 125).is_none());
    assert!(cache.lookup(&store, &c2.bases, &c2.adds, 125).is_some());
    assert!(cache.lookup(&store, &c3.bases, &c3.adds, 125).is_some());

    // After max_age_secs = 100 elapses, c2 and c3 expire.
    assert!(cache.lookup(&store, &c2.bases, &c2.adds, 250).is_none());
    assert!(cache.lookup(&store, &c3.bases, &c3.adds, 250).is_none());
}

#[test]
fn tree_merge_replays_cached_resolution_only_when_cache_is_provided() {
    let dir = temp_dir("tree-merge-cache-replay");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());

    let base_tree = make_tree(&store, &[(b"conflict.txt", b"line1\n")]);
    let ours_tree = make_tree(&store, &[(b"conflict.txt", b"ours\n")]);
    let theirs_tree = make_tree(&store, &[(b"conflict.txt", b"theirs\n")]);

    // First merge without resolution cache -> conflict.
    let mut tree_cache = TreeCache::new(&store);
    let first = merge_trees_deterministic(
        &mut tree_cache,
        HashAlgorithm::Sha384,
        &base_tree,
        &ours_tree,
        &theirs_tree,
        ConflictOrigin::Rebase,
    )
    .unwrap();
    assert_eq!(first.conflicts, vec![b"conflict.txt".to_vec()]);
    assert!(first.auto_resolved.is_empty());

    // Extract the MultiConflict and record a cached resolution.
    let root = Tree::decode(&store.get(&first.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(&store, &root, &mut flat, None, EmptyDirs::Keep).unwrap();
    let mc =
        MultiConflict::decode_any(&store.get(&flat[b"conflict.txt".as_slice()].target).unwrap())
            .unwrap();
    let resolved_id = put_blob(&store, b"manual resolution\n");
    let now = pqvcs_kernel::clock::Clock::now(&pqvcs_kernel::clock::SystemClock);
    cache
        .record(
            &mc,
            Some(b"conflict.txt"),
            &CachedResolution::Entry(Entry {
                kind: EntryKind::File,
                target: resolved_id.clone(),
            }),
            now,
        )
        .unwrap();

    // Merge WITH resolution cache -> auto-resolved, zero conflicts.
    let second = merge_trees_with_resolution_cache(
        &mut tree_cache,
        HashAlgorithm::Sha384,
        &base_tree,
        &ours_tree,
        &theirs_tree,
        ConflictOrigin::Merge,
        Some(&cache),
    )
    .unwrap();
    assert!(second.conflicts.is_empty());
    assert_eq!(second.auto_resolved, vec![b"conflict.txt".to_vec()]);

    let resolved_root = Tree::decode(&store.get(&second.tree).unwrap()).unwrap();
    let mut resolved_flat = BTreeMap::new();
    flatten(
        &store,
        &resolved_root,
        &mut resolved_flat,
        None,
        EmptyDirs::Keep,
    )
    .unwrap();
    let content = read_file(&store, &resolved_flat[b"conflict.txt".as_slice()].target).unwrap();
    assert_eq!(content, b"manual resolution\n");

    // Merge WITHOUT resolution cache (rehearsal behavior) -> still emits original conflict!
    let rehearsal = merge_trees_deterministic(
        &mut tree_cache,
        HashAlgorithm::Sha384,
        &base_tree,
        &ours_tree,
        &theirs_tree,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(rehearsal.conflicts, vec![b"conflict.txt".to_vec()]);
    assert!(rehearsal.auto_resolved.is_empty());
}

#[test]
fn record_batch_empty_is_noop() {
    let dir = temp_dir("resolution-cache-batch-empty");
    let cache = ResolutionCache::open(dir.path());

    let keys = cache.record_batch(&[], 1_000).unwrap();
    assert!(keys.is_empty());
    assert!(!cache.dir().exists());
}

#[test]
fn record_batch_writes_multiple_entries_and_roundtrips() {
    let dir = temp_dir("resolution-cache-batch-multi");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base\n"));
    let o1 = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours-1\n"));
    let t1 = ConflictSide::entry(EntryKind::File, put_blob(&store, b"theirs-1\n"));
    let o2 = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours-2\n"));
    let res1 = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: put_blob(&store, b"resolved-1\n"),
    });
    let res2 = CachedResolution::Absent;

    let c1 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![o1.clone(), t1.clone()],
    };
    let c2 = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![b.clone()],
        adds: vec![o2.clone(), ConflictSide::absent()],
    };

    let keys = cache
        .record_batch(
            &[
                BatchRecordEntry {
                    conflict: &c1,
                    path_hint: Some(b"src/a.rs"),
                    resolution: &res1,
                },
                BatchRecordEntry {
                    conflict: &c2,
                    path_hint: Some(b"src/b.rs"),
                    resolution: &res2,
                },
            ],
            2_000,
        )
        .unwrap();

    assert_eq!(
        keys,
        vec![multi_conflict_cache_key(&c1), multi_conflict_cache_key(&c2),]
    );
    assert_eq!(cache.lookup(&store, &c1.bases, &c1.adds, 2_010), Some(res1));
    assert_eq!(cache.lookup(&store, &c2.bases, &c2.adds, 2_010), Some(res2));
    assert_eq!(cache.list(2_010).len(), 2);
}

#[test]
fn record_batch_deduplicates_duplicate_keys_keeping_last_entry() {
    let dir = temp_dir("resolution-cache-batch-dedup");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base\n"));
    let o = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours\n"));
    let t = ConflictSide::entry(EntryKind::File, put_blob(&store, b"theirs\n"));

    let c_first = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![o.clone(), t.clone()],
    };
    let c_equiv = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![b.clone()],
        adds: vec![t.clone(), o.clone()],
    };

    let res_first = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: put_blob(&store, b"first-resolution\n"),
    });
    let res_last = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: put_blob(&store, b"last-resolution\n"),
    });

    let keys = cache
        .record_batch(
            &[
                BatchRecordEntry {
                    conflict: &c_first,
                    path_hint: Some(b"first.txt"),
                    resolution: &res_first,
                },
                BatchRecordEntry {
                    conflict: &c_equiv,
                    path_hint: Some(b"last.txt"),
                    resolution: &res_last,
                },
            ],
            3_000,
        )
        .unwrap();

    assert_eq!(keys, vec![multi_conflict_cache_key(&c_first)]);
    assert_eq!(
        cache.lookup(&store, &c_first.bases, &c_first.adds, 3_010),
        Some(res_last)
    );
    let listed = cache.list(3_010);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].path_hint.as_deref(), Some(b"last.txt".as_slice()));

    // Verify no leftover temp files remain in the cache directory.
    let files: Vec<_> = fs::read_dir(cache.dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(files.len(), 1);
}

#[test]
fn record_batch_rejects_unresolved_conflict_entry_without_writing() {
    let dir = temp_dir("resolution-cache-batch-reject");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::open(dir.path());

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base\n"));
    let o = ConflictSide::entry(EntryKind::File, put_blob(&store, b"ours\n"));
    let t = ConflictSide::entry(EntryKind::File, put_blob(&store, b"theirs\n"));

    let c1 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![o.clone(), t.clone()],
    };
    let c2 = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![b.clone()],
        adds: vec![o.clone(), ConflictSide::absent()],
    };

    let valid_res = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: put_blob(&store, b"resolved\n"),
    });
    let conflict_res = CachedResolution::Entry(Entry {
        kind: EntryKind::Conflict,
        target: put_blob(&store, b"conflict-obj\n"),
    });

    // Mixed valid + conflict entry is rejected and writes nothing.
    let err = cache
        .record_batch(
            &[
                BatchRecordEntry {
                    conflict: &c1,
                    path_hint: Some(b"valid.txt"),
                    resolution: &valid_res,
                },
                BatchRecordEntry {
                    conflict: &c2,
                    path_hint: Some(b"invalid.txt"),
                    resolution: &conflict_res,
                },
            ],
            4_000,
        )
        .unwrap_err();
    assert!(err.to_string().contains("unresolved conflict"));
    assert!(!cache.dir().exists());

    // Even if a later duplicate key has a valid resolution, the invalid earlier entry is still rejected.
    let err_dup = cache
        .record_batch(
            &[
                BatchRecordEntry {
                    conflict: &c1,
                    path_hint: Some(b"invalid-first.txt"),
                    resolution: &conflict_res,
                },
                BatchRecordEntry {
                    conflict: &c1,
                    path_hint: Some(b"valid-second.txt"),
                    resolution: &valid_res,
                },
            ],
            4_000,
        )
        .unwrap_err();
    assert!(err_dup.to_string().contains("unresolved conflict"));
    assert!(!cache.dir().exists());
}

#[test]
fn record_batch_prunes_to_max_entries_after_batch_write() {
    let dir = temp_dir("resolution-cache-batch-prune");
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let cache = ResolutionCache::with_limits(dir.path(), 2, 1_000);

    let b = ConflictSide::entry(EntryKind::File, put_blob(&store, b"base"));
    let res = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: put_blob(&store, b"res"),
    });

    let c1 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"a1")),
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"b1")),
        ],
    };
    let c2 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"a2")),
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"b2")),
        ],
    };
    let c3 = MultiConflict {
        origin: ConflictOrigin::Rebase,
        bases: vec![b.clone()],
        adds: vec![
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"a3")),
            ConflictSide::entry(EntryKind::File, put_blob(&store, b"b3")),
        ],
    };

    // Pre-populate an older entry, then record two newer entries in a single batch.
    cache.record(&c1, Some(b"old.txt"), &res, 100).unwrap();
    cache
        .record_batch(
            &[
                BatchRecordEntry {
                    conflict: &c2,
                    path_hint: Some(b"new1.txt"),
                    resolution: &res,
                },
                BatchRecordEntry {
                    conflict: &c3,
                    path_hint: Some(b"new2.txt"),
                    resolution: &res,
                },
            ],
            200,
        )
        .unwrap();

    // Oldest entry (c1) was pruned after the single batch write; c2 and c3 remain.
    assert!(cache.lookup(&store, &c1.bases, &c1.adds, 210).is_none());
    assert!(cache.lookup(&store, &c2.bases, &c2.adds, 210).is_some());
    assert!(cache.lookup(&store, &c3.bases, &c3.adds, 210).is_some());
    assert_eq!(cache.list(210).len(), 2);
}
