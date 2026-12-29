use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel_store::pack::{self};
use std::fs;
use std::sync::Arc;

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel_store::pack_cache::PackCache;

fn make_blob(content: &[u8]) -> (ObjectId, Vec<u8>) {
    let encoded = Blob {
        content: content.to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &encoded);
    (id, encoded)
}

#[test]
fn repeated_lookups_verify_index_and_open_pack_once() {
    let dir = TestDir::new("pack-cache-reuse");
    let packs = dir.path().join("packs");
    let objects: Vec<(ObjectId, Vec<u8>)> = (0..16)
        .map(|i| make_blob(format!("cached-object-{i}-payload").as_bytes()))
        .collect();
    pack::write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();

    let cache = PackCache::new(packs);
    for (id, expected) in &objects {
        assert!(cache.contains(id).unwrap());
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
    }
    // Repeat a second pass to confirm hits reuse cached index and handle.
    for (id, expected) in &objects {
        assert!(cache.contains(id).unwrap());
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
    }

    assert_eq!(cache.index_load_count(), 1);
    assert_eq!(cache.pack_open_count(), 1);
    assert_eq!(cache.open_handle_count(), 1);
}

#[test]
fn incremental_refresh_discovers_external_pack_without_reloading_existing() {
    let dir = TestDir::new("pack-cache-incremental");
    let packs = dir.path().join("packs");
    let (id1, b1) = make_blob(b"first-pack-blob");
    let (id2, b2) = make_blob(b"second-pack-blob");

    pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id1.clone(), b1.clone())],
    )
    .unwrap();
    let cache = PackCache::new(packs.clone());
    assert_eq!(cache.get(&id1).unwrap(), Some(b1.clone()));
    assert_eq!(cache.index_load_count(), 1);
    assert_eq!(cache.pack_open_count(), 1);

    // External writer publishes a second pack without calling notify_pack_published.
    pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id2.clone(), b2.clone())],
    )
    .unwrap();

    assert!(cache.contains(&id2).unwrap());
    assert_eq!(cache.get(&id2).unwrap(), Some(b2));
    assert_eq!(cache.get(&id1).unwrap(), Some(b1));
    // Only the new index was loaded; the first index was reused.
    assert_eq!(cache.index_load_count(), 2);
    assert_eq!(cache.pack_open_count(), 2);
}

#[test]
fn bounded_handle_cache_evicts_lru_handles() {
    let dir = TestDir::new("pack-cache-evict");
    let packs = dir.path().join("packs");

    let mut items = Vec::new();
    for i in 0..4 {
        let (id, bytes) = make_blob(format!("pack-{i}-object").as_bytes());
        pack::write_pack(
            &packs,
            HashAlgorithm::Sha384,
            vec![(id.clone(), bytes.clone())],
        )
        .unwrap();
        items.push((id, bytes));
    }

    let cache = PackCache::with_max_open_handles(packs, 2);
    for (id, expected) in &items {
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
        assert!(cache.open_handle_count() <= 2);
    }
    assert_eq!(cache.open_handle_count(), 2);
    assert_eq!(cache.index_load_count(), 4);
    assert_eq!(cache.pack_open_count(), 4);

    // Reading the two most recently used packs hits the handle cache without reopening.
    assert_eq!(cache.get(&items[3].0).unwrap(), Some(items[3].1.clone()));
    assert_eq!(cache.get(&items[2].0).unwrap(), Some(items[2].1.clone()));
    assert_eq!(cache.pack_open_count(), 4);

    // Reading an evicted pack reopens it while keeping open handles bounded at 2.
    assert_eq!(cache.get(&items[0].0).unwrap(), Some(items[0].1.clone()));
    assert_eq!(cache.open_handle_count(), 2);
    assert_eq!(cache.pack_open_count(), 5);
}

#[test]
fn corrupt_index_is_not_cached_and_returns_invalid_data() {
    let dir = TestDir::new("pack-cache-corrupt-idx");
    let packs = dir.path().join("packs");
    let (id, bytes) = make_blob(b"corrupt-idx-blob");
    let summary =
        pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

    let mut idx = fs::read(&summary.idx_path).unwrap();
    idx[17] ^= 0x01;
    fs::write(&summary.idx_path, &idx).unwrap();

    let cache = PackCache::new(packs);
    for _ in 0..2 {
        assert!(matches!(
            cache.get(&id),
            Err(KernelError::PackIndex { ref path, ref reason })
                if *path == summary.idx_path && !reason.is_empty()
        ));
        assert!(matches!(
            cache.contains(&id),
            Err(KernelError::PackIndex { ref path, ref reason })
                if *path == summary.idx_path && !reason.is_empty()
        ));
    }
    assert_eq!(cache.index_load_count(), 0);
}

#[test]
fn corrupt_pack_returns_integrity_error() {
    let dir = TestDir::new("pack-cache-corrupt-pack");
    let packs = dir.path().join("packs");
    let (id, bytes) = make_blob(&b"corrupt-pack-payload ".repeat(64));
    let summary =
        pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

    let mut data = fs::read(&summary.pack_path).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    fs::write(&summary.pack_path, &data).unwrap();

    let cache = PackCache::new(packs);
    assert!(matches!(
        cache.get(&id),
        Err(KernelError::Integrity(ref got)) if *got == id
    ));
}

#[test]
fn concurrent_reads_share_cached_index_and_pack_handle() {
    let dir = TestDir::new("pack-cache-concurrent");
    let packs = dir.path().join("packs");
    let objects: Vec<(ObjectId, Vec<u8>)> = (0..32)
        .map(|i| make_blob(format!("concurrent-blob-{i}-{}", "x".repeat(256)).as_bytes()))
        .collect();
    pack::write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();

    let cache = Arc::new(PackCache::new(packs));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let objects = &objects;
            scope.spawn(move || {
                for (id, expected) in objects {
                    assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
                }
            });
        }
    });
    assert_eq!(cache.index_load_count(), 1);
    assert_eq!(cache.open_handle_count(), 1);
}

#[test]
fn snapshot_reuses_cached_indexes_for_hits_and_misses() {
    let dir = TestDir::new("pack-cache-snapshot");
    let packs = dir.path().join("packs");
    let cache = PackCache::new(packs.clone());

    // Missing packs directory returns an empty snapshot without loading anything.
    let empty = cache.snapshot().unwrap();
    let (id1, b1) = make_blob(b"snapshot-object-1");
    let (missing_id, _) = make_blob(b"snapshot-missing");
    assert!(!empty.contains(&id1).unwrap());
    assert_eq!(cache.index_load_count(), 0);

    pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id1.clone(), b1)]).unwrap();
    let snap1 = cache.snapshot().unwrap();
    assert!(snap1.contains(&id1).unwrap());
    assert!(!snap1.contains(&missing_id).unwrap());
    assert_eq!(cache.index_load_count(), 1);

    // Second snapshot reuses the cached index without reloading from disk.
    let snap2 = cache.snapshot().unwrap();
    assert!(snap2.contains(&id1).unwrap());
    assert!(!snap2.contains(&missing_id).unwrap());
    assert_eq!(cache.index_load_count(), 1);
}

#[test]
fn concurrent_misses_on_unchanged_dir_coalesce_to_at_most_one_rescan() {
    let dir = TestDir::new("pack-cache-coalesce-miss");
    let packs = dir.path().join("packs");
    let pack_count: usize = 16;
    for p in 0..pack_count {
        let item = make_blob(format!("coalesce-pack-{p}").as_bytes());
        pack::write_pack(&packs, HashAlgorithm::Sha384, vec![item]).unwrap();
    }

    let cache = Arc::new(PackCache::new(packs));
    let _ = cache.snapshot().unwrap();
    let rescans_before = cache.dir_rescan_count();
    let idx_stats_before = cache.index_stat_count();

    let thread_count: usize = 8;
    let barrier = Arc::new(std::sync::Barrier::new(thread_count));
    std::thread::scope(|scope| {
        for t in 0..thread_count {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            scope.spawn(move || {
                let (missing_id, _) = make_blob(format!("missing-object-{t}").as_bytes());
                barrier.wait();
                assert_eq!(cache.get(&missing_id).unwrap(), None);
            });
        }
    });

    assert!(
        cache.dir_rescan_count().saturating_sub(rescans_before) <= 1,
        "expected at most 1 directory rescan, got {}",
        cache.dir_rescan_count().saturating_sub(rescans_before)
    );
    assert_eq!(cache.index_stat_count().saturating_sub(idx_stats_before), 0);
}

#[test]
fn in_place_corrupt_cached_index_detected_on_revalidate() {
    let dir = TestDir::new("pack-cache-inplace-corrupt");
    let packs = dir.path().join("packs");
    let (id, bytes) = make_blob(b"in-place-corrupt-blob");
    let summary = pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id.clone(), bytes.clone())],
    )
    .unwrap();

    let cache = PackCache::new(packs);
    assert!(cache.contains(&id).unwrap());
    assert_eq!(cache.index_load_count(), 1);

    // Corrupt the already-cached .idx file in place (changing its length without
    // modifying the parent directory's entry list or mtime).
    let mut idx = fs::read(&summary.idx_path).unwrap();
    idx.push(0xAA);
    fs::write(&summary.idx_path, &idx).unwrap();

    // Steady-state lookups trust immutable content-addressed `.idx` files
    // and serve from the verified in-memory index without re-stating `.idx`.
    let idx_stats_before = cache.index_stat_count();
    assert!(cache.contains(&id).unwrap());
    assert_eq!(cache.get(&id).unwrap(), Some(bytes));
    assert!(cache.snapshot().unwrap().contains(&id).unwrap());
    assert_eq!(cache.index_stat_count(), idx_stats_before);

    // Explicit revalidation re-stats cached `.idx` files and rejects corruption.
    for _ in 0..2 {
        assert!(matches!(
            cache.revalidate(),
            Err(KernelError::PackIndex { ref path, ref reason })
                if *path == summary.idx_path && !reason.is_empty()
        ));
    }
}

#[test]
fn single_hits_perform_only_dir_stats_and_zero_index_stats() {
    let dir = TestDir::new("pack-cache-single-hit-stats");
    let packs = dir.path().join("packs");
    let pack_count: usize = 16;
    let total_objects: usize = 64;
    let mut all_objects = Vec::with_capacity(total_objects);

    for p in 0..pack_count {
        let mut batch = Vec::new();
        let mut i = p;
        while i < total_objects {
            let item = make_blob(format!("stat-hit-obj-{i}").as_bytes());
            batch.push(item.clone());
            all_objects.push(item);
            i = i.saturating_add(pack_count);
        }
        pack::write_pack(&packs, HashAlgorithm::Sha384, batch).unwrap();
    }

    let cache = PackCache::new(packs);
    // Warm the cache once.
    let _ = cache.snapshot().unwrap();
    assert_eq!(cache.index_load_count(), pack_count);

    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    let total_before = cache.metadata_stat_count();

    for (id, expected) in &all_objects {
        assert!(cache.contains(id).unwrap());
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
    }

    // Steady-state warm hits skip `read_dir_stamp()` and perform zero stat(2) calls.
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    assert_eq!(cache.metadata_stat_count().saturating_sub(total_before), 0);
}

#[test]
fn external_pack_removal_triggers_refresh_and_retry() {
    let dir = TestDir::new("pack-cache-external-removal");
    let packs = dir.path().join("packs");
    let (id1, b1) = make_blob(b"replaced-pack-blob-1");
    let (id2, b2) = make_blob(b"removed-pack-blob-2");

    let summary1 = pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id1.clone(), b1.clone()), (id2.clone(), b2.clone())],
    )
    .unwrap();

    // Warm the index via snapshot without opening `.pack` handles.
    let cache = PackCache::new(packs.clone());
    assert!(cache.snapshot().unwrap().contains(&id1).unwrap());
    assert_eq!(cache.open_handle_count(), 0);

    // Simulate external consolidation: publish a replacement pack containing `id1`
    // only, then unlink the old `.idx` and `.pack`.
    let _summary2 = pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id1.clone(), b1.clone())],
    )
    .unwrap();
    fs::remove_file(&summary1.idx_path).unwrap();
    fs::remove_file(&summary1.pack_path).unwrap();

    // `id1` hits the stale merged index pointing to the unlinked `.pack`, gets
    // NotFound, refreshes once, and succeeds from the replacement pack.
    assert_eq!(cache.get(&id1).unwrap(), Some(b1));
    // `id2` was removed along with the old pack and now resolves to None.
    assert_eq!(cache.get(&id2).unwrap(), None);
}

#[test]
fn merged_index_supports_multiple_algorithms_duplicates_and_many_packs() {
    let dir = TestDir::new("pack-cache-merged-multi");
    let packs = dir.path().join("packs");

    let make_sha512 = |content: &[u8]| {
        let encoded = Blob {
            content: content.to_vec(),
        }
        .encode()
        .unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha512, &encoded);
        (id, encoded)
    };

    let (dup_id, dup_bytes) = make_blob(b"duplicate-across-packs");
    let mut sha384_items = Vec::new();
    let pack_count: usize = 64;
    for p in 0..pack_count {
        let mut batch = Vec::new();
        if p == 0 || p == 31 {
            batch.push((dup_id.clone(), dup_bytes.clone()));
        }
        for j in 0..4 {
            let item = make_blob(format!("merged-pack-{p}-obj-{j}").as_bytes());
            batch.push(item.clone());
            sha384_items.push(item);
        }
        pack::write_pack(&packs, HashAlgorithm::Sha384, batch).unwrap();
    }

    let (sha512_id, sha512_bytes) = make_sha512(b"sha512-packed-blob");
    pack::write_pack(
        &packs,
        HashAlgorithm::Sha512,
        vec![(sha512_id.clone(), sha512_bytes.clone())],
    )
    .unwrap();

    let cache = PackCache::new(packs);
    let snap = cache.snapshot().unwrap();
    assert_eq!(snap.pack_count(), pack_count + 1);
    assert!(snap.contains(&dup_id).unwrap());
    assert_eq!(
        snap.lookup_uncompressed_len(&dup_id).unwrap(),
        Some(u32::try_from(dup_bytes.len()).unwrap())
    );
    assert!(snap.contains(&sha512_id).unwrap());

    let dir_before = cache.dir_stat_count();
    let idx_before = cache.index_stat_count();
    for (id, expected) in &sha384_items {
        assert!(cache.contains(id).unwrap());
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
    }
    assert_eq!(cache.get(&dup_id).unwrap(), Some(dup_bytes));
    assert_eq!(cache.get(&sha512_id).unwrap(), Some(sha512_bytes));

    // All warm hits across 65 packfiles perform zero filesystem metadata stats.
    assert_eq!(cache.dir_stat_count().saturating_sub(dir_before), 0);
    assert_eq!(cache.index_stat_count().saturating_sub(idx_before), 0);
    // Bounded handle pool stays at or below default limit (32) despite 65 packs.
    assert!(cache.open_handle_count() <= 32);
}

#[test]
fn consolidation_drops_old_pack_handles_and_serves_reads_from_new_pack() {
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel_store::FsStore;

    let dir = TestDir::new("pack-cache-consolidate");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let make_tree = |rev: usize| {
        let mut entries = Vec::with_capacity(40);
        for i in 0..40 {
            let content = if i == rev % 40 {
                format!("rev-{rev}-file-{i}").into_bytes()
            } else {
                format!("base-file-{i}").into_bytes()
            };
            let blob = Blob { content }.encode().unwrap();
            let target = ObjectId::of_encoded(HashAlgorithm::Sha384, &blob);
            entries.push(TreeEntry {
                name: format!("f_{i:03}.txt").into_bytes(),
                kind: EntryKind::File,
                target,
            });
        }
        Tree::new(entries).unwrap().encode().unwrap()
    };

    let mut all_objects = Vec::new();
    for batch in 0..3 {
        let mut batch_ids = Vec::new();
        for j in 0..4 {
            let bytes = make_tree(batch * 4 + j);
            let id = store.put(&bytes).unwrap();
            batch_ids.push(id.clone());
            all_objects.push((id, bytes));
        }
        store.pack_objects(&batch_ids).unwrap();
        store.remove_loose_objects(&batch_ids).unwrap();
    }

    // Warm PackCache across all 3 packs so handles and delta base cache are populated.
    for (id, expected) in &all_objects {
        assert_eq!(store.get(id).unwrap(), *expected);
    }
    assert_eq!(store.pack_cache().open_handle_count(), 3);
    assert!(store.pack_cache().delta_cache_entries() > 0);
    assert!(store.pack_cache().delta_cache_bytes() > 0);

    // Consolidate all 3 packs into one v2 packfile.
    let all_ids: Vec<ObjectId> = all_objects.iter().map(|(id, _)| id.clone()).collect();
    let summary = store.consolidate_packs(Vec::new(), &all_ids).unwrap();
    assert_eq!(summary.packs_removed, 3);
    assert!(summary.pack_bytes_removed > 0);
    assert_eq!(store.list_packs().unwrap().len(), 1);

    // Old handles must have been dropped; only the new pack is opened on subsequent reads.
    assert_eq!(store.pack_cache().open_handle_count(), 0);
    assert_eq!(store.pack_cache().delta_cache_entries(), 0);

    for (id, expected) in &all_objects {
        assert_eq!(store.get(id).unwrap(), *expected);
    }
    assert_eq!(store.pack_cache().open_handle_count(), 1);
    assert!(store.pack_cache().delta_cache_entries() > 0);
}

#[test]
fn leaf_delta_reads_cache_bases_without_caching_leaf_payloads() {
    let dir = TestDir::new("pack-cache-no-leaf-clone");
    let packs = dir.path().join("packs");

    let base_text: String = (0..128)
        .map(|i| format!("line_{i:03}_shared_payload_content\n"))
        .collect();
    let mut objects = Vec::new();
    for rev in 0..8 {
        let mut text = base_text.clone();
        text.push_str(&format!("// leaf revision {rev}\n"));
        objects.push(make_blob(text.as_bytes()));
    }

    pack::write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();
    let cache = PackCache::new(packs);

    // Read every object; leaf delta payloads must not be inserted into the base cache.
    for (id, expected) in &objects {
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
    }
    assert!(
        cache.delta_cache_entries() > 0 && cache.delta_cache_entries() < objects.len(),
        "expected only delta bases cached, got {} entries for {} objects",
        cache.delta_cache_entries(),
        objects.len()
    );
    let entries_after_first_pass = cache.delta_cache_entries();
    let bytes_after_first_pass = cache.delta_cache_bytes();

    // A second pass hits cached bases without growing the cache.
    for (id, expected) in &objects {
        assert_eq!(cache.get(id).unwrap(), Some(expected.clone()));
    }
    assert_eq!(cache.delta_cache_entries(), entries_after_first_pass);
    assert_eq!(cache.delta_cache_bytes(), bytes_after_first_pass);
}

#[test]
fn concurrent_v2_delta_reads_across_small_and_large_frames() {
    let dir = TestDir::new("pack-cache-v2-concurrent");
    let packs = dir.path().join("packs");

    // Mix small (< 4 KiB) and large (> 4 KiB incompressible) delta families.
    let mut objects = Vec::new();
    let small_base = b"small-delta-base-".repeat(64);
    for i in 0..10u8 {
        let mut payload = small_base.clone();
        payload.extend_from_slice(&[i; 16]);
        objects.push(make_blob(&payload));
    }

    let mut large_base = vec![0u8; 12 * 1024];
    aws_lc_rs::rand::fill(&mut large_base).unwrap();
    for i in 0..6u8 {
        let mut payload = large_base.clone();
        payload.extend_from_slice(&[i; 32]);
        objects.push(make_blob(&payload));
    }

    pack::write_pack(&packs, HashAlgorithm::Sha384, objects.clone()).unwrap();
    let cache = Arc::new(PackCache::new(packs));
    let snapshot = cache.read_snapshot().unwrap();

    std::thread::scope(|scope| {
        for t in 0..8usize {
            let cache = Arc::clone(&cache);
            let snapshot = &snapshot;
            let objects = &objects;
            scope.spawn(move || {
                for round in 0..3 {
                    for (idx, (id, expected)) in objects.iter().enumerate() {
                        let got = if (t + round + idx) % 2 == 0 {
                            cache.get(id).unwrap()
                        } else {
                            snapshot.get(id).unwrap()
                        };
                        assert_eq!(got.as_deref(), Some(expected.as_slice()));
                    }
                }
            });
        }
    });
    assert!(cache.delta_cache_bytes() > 0);
}

fn make_blob_with_alg(alg: HashAlgorithm, content: &[u8]) -> (ObjectId, Vec<u8>) {
    let encoded = Blob {
        content: content.to_vec(),
    }
    .encode()
    .unwrap();
    let id = ObjectId::of_encoded(alg, &encoded);
    (id, encoded)
}

fn write_named_pack(
    packs_dir: &std::path::Path,
    stem: &str,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let summary = pack::write_pack(packs_dir, alg, objects).unwrap();
    let pack_path = packs_dir.join(format!("{stem}.pack"));
    let idx_path = packs_dir.join(format!("{stem}.idx"));
    fs::copy(&summary.pack_path, &pack_path).unwrap();
    fs::copy(&summary.idx_path, &idx_path).unwrap();
    fs::remove_file(&summary.pack_path).unwrap();
    fs::remove_file(&summary.idx_path).unwrap();
    (pack_path, idx_path)
}

#[test]
fn append_packs_before_between_after_and_mixed_algorithms_match_full_rebuild() {
    let dir = TestDir::new("pack-cache-append-order-parity");
    let packs = dir.path().join("packs");

    let p20: Vec<_> = (0..6)
        .map(|i| make_blob(format!("p20-obj-{i}").as_bytes()))
        .collect();
    let p40: Vec<_> = (0..6)
        .map(|i| make_blob(format!("p40-obj-{i}").as_bytes()))
        .collect();
    write_named_pack(&packs, "pack-0020", HashAlgorithm::Sha384, p20.clone());
    write_named_pack(&packs, "pack-0040", HashAlgorithm::Sha384, p40.clone());

    let incremental = PackCache::new(packs.clone());
    assert_eq!(incremental.snapshot().unwrap().pack_count(), 2);
    assert_eq!(incremental.index_load_count(), 2);

    // Append a pack that sorts BEFORE existing packs.
    let p10: Vec<_> = (0..6)
        .map(|i| make_blob(format!("p10-obj-{i}").as_bytes()))
        .collect();
    write_named_pack(&packs, "pack-0010", HashAlgorithm::Sha384, p10.clone());
    assert_eq!(incremental.snapshot().unwrap().pack_count(), 3);
    assert_eq!(incremental.index_load_count(), 3);

    // Append a pack that sorts BETWEEN existing packs.
    let p30: Vec<_> = (0..6)
        .map(|i| make_blob(format!("p30-obj-{i}").as_bytes()))
        .collect();
    write_named_pack(&packs, "pack-0030", HashAlgorithm::Sha384, p30.clone());
    assert_eq!(incremental.snapshot().unwrap().pack_count(), 4);
    assert_eq!(incremental.index_load_count(), 4);

    // Append a pack that sorts AFTER existing packs.
    let p50: Vec<_> = (0..6)
        .map(|i| make_blob(format!("p50-obj-{i}").as_bytes()))
        .collect();
    write_named_pack(&packs, "pack-0050", HashAlgorithm::Sha384, p50.clone());
    assert_eq!(incremental.snapshot().unwrap().pack_count(), 5);
    assert_eq!(incremental.index_load_count(), 5);

    // Append a Sha512 pack sorting BEFORE all Sha384 packs (shifts Sha384 pack_slots)
    // and another Sha512 pack sorting AFTER all packs.
    let p05_512: Vec<_> = (0..4)
        .map(|i| make_blob_with_alg(HashAlgorithm::Sha512, format!("p05-512-{i}").as_bytes()))
        .collect();
    write_named_pack(&packs, "pack-0005", HashAlgorithm::Sha512, p05_512.clone());
    assert_eq!(incremental.snapshot().unwrap().pack_count(), 6);
    assert_eq!(incremental.index_load_count(), 6);

    let p60_512: Vec<_> = (0..4)
        .map(|i| make_blob_with_alg(HashAlgorithm::Sha512, format!("p60-512-{i}").as_bytes()))
        .collect();
    write_named_pack(&packs, "pack-0060", HashAlgorithm::Sha512, p60_512.clone());
    assert_eq!(incremental.snapshot().unwrap().pack_count(), 7);
    assert_eq!(incremental.index_load_count(), 7);

    // Compare byte-for-byte lookup parity against a fresh full rebuild.
    let cold = PackCache::new(packs);
    let inc_snap = incremental.snapshot().unwrap();
    let cold_snap = cold.snapshot().unwrap();
    assert_eq!(inc_snap.pack_count(), cold_snap.pack_count());

    let mut all_items = Vec::new();
    all_items.extend(p05_512);
    all_items.extend(p10);
    all_items.extend(p20);
    all_items.extend(p30);
    all_items.extend(p40);
    all_items.extend(p50);
    all_items.extend(p60_512);

    for (id, expected) in &all_items {
        assert!(inc_snap.contains(id).unwrap());
        assert_eq!(
            inc_snap.contains(id).unwrap(),
            cold_snap.contains(id).unwrap()
        );
        assert_eq!(
            inc_snap.lookup_uncompressed_len(id).unwrap(),
            cold_snap.lookup_uncompressed_len(id).unwrap()
        );
        assert_eq!(incremental.get(id).unwrap(), Some(expected.clone()));
        assert_eq!(cold.get(id).unwrap(), Some(expected.clone()));
    }

    let (missing_384, _) = make_blob(b"not-in-any-pack-384");
    let (missing_512, _) = make_blob_with_alg(HashAlgorithm::Sha512, b"not-in-any-pack-512");
    for missing in [&missing_384, &missing_512] {
        assert!(!inc_snap.contains(missing).unwrap());
        assert_eq!(
            inc_snap.contains(missing).unwrap(),
            cold_snap.contains(missing).unwrap()
        );
        assert_eq!(
            inc_snap.lookup_uncompressed_len(missing).unwrap(),
            cold_snap.lookup_uncompressed_len(missing).unwrap()
        );
        assert_eq!(incremental.get(missing).unwrap(), None);
        assert_eq!(cold.get(missing).unwrap(), None);
    }
}

#[test]
fn append_packs_duplicate_digest_keeps_lowest_pack_slot_across_remaps() {
    let (dup_id, dup_bytes) = make_blob(&b"duplicate-tie-break-payload-".repeat(16));
    let (unique_old, unique_old_bytes) = make_blob(b"unique-in-old-pack");
    let (unique_new, unique_new_bytes) = make_blob(b"unique-in-new-pack");

    // Case 1: new pack sorts BEFORE existing pack -> new pack (slot 0) must win over remapped old pack (slot 1).
    {
        let dir = TestDir::new("pack-cache-dup-before");
        let packs = dir.path().join("packs");
        let (old_pack, _) = write_named_pack(
            &packs,
            "pack-0020",
            HashAlgorithm::Sha384,
            vec![
                (dup_id.clone(), dup_bytes.clone()),
                (unique_old.clone(), unique_old_bytes.clone()),
            ],
        );
        let cache = PackCache::new(packs.clone());
        assert_eq!(cache.snapshot().unwrap().pack_count(), 1);

        let (_new_pack, _) = write_named_pack(
            &packs,
            "pack-0010",
            HashAlgorithm::Sha384,
            vec![
                (dup_id.clone(), dup_bytes.clone()),
                (unique_new.clone(), unique_new_bytes.clone()),
            ],
        );
        assert_eq!(cache.snapshot().unwrap().pack_count(), 2);

        // Corrupt the higher-slot old pack's payload; reading `dup_id` must still
        // succeed because slot 0 (`pack-0010`) won the tie-break.
        let mut data = fs::read(&old_pack).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 0xFF;
        fs::write(&old_pack, &data).unwrap();

        assert_eq!(cache.get(&dup_id).unwrap(), Some(dup_bytes.clone()));
        assert_eq!(
            cache.get(&unique_new).unwrap(),
            Some(unique_new_bytes.clone())
        );
    }

    // Case 2: new pack sorts AFTER existing pack -> existing pack (slot 0) must win over new pack (slot 1).
    {
        let dir = TestDir::new("pack-cache-dup-after");
        let packs = dir.path().join("packs");
        let (_old_pack, _) = write_named_pack(
            &packs,
            "pack-0010",
            HashAlgorithm::Sha384,
            vec![
                (dup_id.clone(), dup_bytes.clone()),
                (unique_old.clone(), unique_old_bytes.clone()),
            ],
        );
        let cache = PackCache::new(packs.clone());
        assert_eq!(cache.snapshot().unwrap().pack_count(), 1);

        let (new_pack, _) = write_named_pack(
            &packs,
            "pack-0020",
            HashAlgorithm::Sha384,
            vec![
                (dup_id.clone(), dup_bytes.clone()),
                (unique_new.clone(), unique_new_bytes.clone()),
            ],
        );
        assert_eq!(cache.snapshot().unwrap().pack_count(), 2);

        // Corrupt the higher-slot new pack's payload; reading `dup_id` must still
        // succeed because slot 0 (`pack-0010`) won the tie-break.
        let mut data = fs::read(&new_pack).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 0xFF;
        fs::write(&new_pack, &data).unwrap();

        assert_eq!(cache.get(&dup_id).unwrap(), Some(dup_bytes));
        assert_eq!(cache.get(&unique_old).unwrap(), Some(unique_old_bytes));
    }
}

#[test]
fn cold_start_loading_below_and_above_parallel_threshold_matches_incremental() {
    for pack_count in [12usize, 40usize] {
        let dir = TestDir::new(&format!("pack-cache-threshold-{pack_count}"));
        let packs = dir.path().join("packs");
        let (dup_id, dup_bytes) = make_blob(b"shared-threshold-duplicate");
        let mut all_items = Vec::new();

        let half = pack_count / 2;
        for p in 0..half {
            let alg = if p % 5 == 0 {
                HashAlgorithm::Sha512
            } else {
                HashAlgorithm::Sha384
            };
            let mut batch = Vec::new();
            if alg == HashAlgorithm::Sha384 && p % 4 == 1 {
                batch.push((dup_id.clone(), dup_bytes.clone()));
            }
            for j in 0..3 {
                let item = make_blob_with_alg(alg, format!("th-{pack_count}-p{p}-j{j}").as_bytes());
                batch.push(item.clone());
                all_items.push(item);
            }
            write_named_pack(&packs, &format!("pack-{p:04}"), alg, batch);
        }

        let incremental = PackCache::new(packs.clone());
        assert_eq!(incremental.snapshot().unwrap().pack_count(), half);
        assert_eq!(incremental.index_load_count(), half);

        for p in half..pack_count {
            let alg = if p % 5 == 0 {
                HashAlgorithm::Sha512
            } else {
                HashAlgorithm::Sha384
            };
            let mut batch = Vec::new();
            if alg == HashAlgorithm::Sha384 && p % 4 == 1 {
                batch.push((dup_id.clone(), dup_bytes.clone()));
            }
            for j in 0..3 {
                let item = make_blob_with_alg(alg, format!("th-{pack_count}-p{p}-j{j}").as_bytes());
                batch.push(item.clone());
                all_items.push(item);
            }
            write_named_pack(&packs, &format!("pack-{p:04}"), alg, batch);
        }

        let inc_snap = incremental.snapshot().unwrap();
        assert_eq!(inc_snap.pack_count(), pack_count);
        assert_eq!(incremental.index_load_count(), pack_count);

        let cold = PackCache::new(packs);
        let cold_snap = cold.snapshot().unwrap();
        assert_eq!(cold_snap.pack_count(), pack_count);
        assert_eq!(cold.index_load_count(), pack_count);

        for (id, expected) in &all_items {
            assert_eq!(
                inc_snap.contains(id).unwrap(),
                cold_snap.contains(id).unwrap()
            );
            assert_eq!(
                inc_snap.lookup_uncompressed_len(id).unwrap(),
                cold_snap.lookup_uncompressed_len(id).unwrap()
            );
            assert_eq!(incremental.get(id).unwrap(), Some(expected.clone()));
            assert_eq!(cold.get(id).unwrap(), Some(expected.clone()));
        }
        assert_eq!(incremental.get(&dup_id).unwrap(), Some(dup_bytes.clone()));
        assert_eq!(cold.get(&dup_id).unwrap(), Some(dup_bytes));
    }
}

#[test]
fn parallel_load_returns_first_corrupt_index_error_deterministically() {
    let dir = TestDir::new("pack-cache-parallel-corrupt");
    let packs = dir.path().join("packs");

    let mut idx_paths = Vec::new();
    let mut sample_item = None;
    for p in 0..40usize {
        let item = make_blob(format!("parallel-corrupt-pack-{p}").as_bytes());
        if p == 0 {
            sample_item = Some(item.clone());
        }
        let (_, idx_path) = write_named_pack(
            &packs,
            &format!("pack-{p:04}"),
            HashAlgorithm::Sha384,
            vec![item],
        );
        idx_paths.push(idx_path);
    }

    // Corrupt two `.idx` files in different parallel worker chunks; the earliest
    // path in sorted order (`pack-0005.idx`) must be returned deterministically.
    for corrupt_slot in [5usize, 35usize] {
        let mut idx = fs::read(&idx_paths[corrupt_slot]).unwrap();
        idx[17] ^= 0x01;
        fs::write(&idx_paths[corrupt_slot], &idx).unwrap();
    }

    let cache = PackCache::new(packs);
    for _ in 0..3 {
        let err = cache.snapshot().unwrap_err();
        assert!(
            matches!(
                err,
                KernelError::PackIndex { ref path, ref reason }
                    if *path == idx_paths[5] && !reason.is_empty()
            ),
            "expected deterministic error for {:?}, got {err:?}",
            idx_paths[5]
        );
    }
    assert_eq!(cache.index_load_count(), 0);

    // Repair both corrupt `.idx` files and verify cache recovers cleanly.
    for corrupt_slot in [5usize, 35usize] {
        let mut idx = fs::read(&idx_paths[corrupt_slot]).unwrap();
        idx[17] ^= 0x01;
        fs::write(&idx_paths[corrupt_slot], &idx).unwrap();
    }
    let snap = cache.snapshot().unwrap();
    assert_eq!(snap.pack_count(), 40);
    assert_eq!(cache.index_load_count(), 40);
    let (id0, bytes0) = sample_item.unwrap();
    assert_eq!(cache.get(&id0).unwrap(), Some(bytes0));
}
