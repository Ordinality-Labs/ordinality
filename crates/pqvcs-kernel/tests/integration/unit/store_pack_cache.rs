use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::pack::{self};
use std::fs;
use std::io;
use std::sync::Arc;

use crate::unit::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::pack_cache::*;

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
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            cache.contains(&id),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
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
fn in_place_corrupt_cached_index_returns_invalid_data() {
    let dir = TestDir::new("pack-cache-inplace-corrupt");
    let packs = dir.path().join("packs");
    let (id, bytes) = make_blob(b"in-place-corrupt-blob");
    let summary =
        pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

    let cache = PackCache::new(packs);
    assert!(cache.contains(&id).unwrap());
    assert_eq!(cache.index_load_count(), 1);

    // Corrupt the already-cached .idx file in place (changing its length so
    // per-file metadata changes even on coarse mtime filesystems, without
    // modifying the parent directory's entry list or mtime).
    let mut idx = fs::read(&summary.idx_path).unwrap();
    idx.push(0xAA);
    fs::write(&summary.idx_path, &idx).unwrap();

    for _ in 0..2 {
        assert!(matches!(
            cache.contains(&id),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            cache.get(&id),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            cache.snapshot(),
            Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
    }
}
