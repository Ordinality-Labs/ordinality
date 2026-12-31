use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel_store::pack;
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
fn cold_get_stats_packs_dir_once() {
    let dir = TestDir::new("pack-cache-cold-get-dir-stat");
    let packs = dir.path().join("packs");
    let (id, bytes) = make_blob(b"cold-get-single-dir-stat-payload");
    pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id.clone(), bytes.clone())],
    )
    .unwrap();

    let cache = PackCache::new(packs);
    assert_eq!(cache.get(&id).unwrap(), Some(bytes.clone()));
    assert_eq!(cache.dir_stat_count(), 1);
    assert_eq!(cache.index_load_count(), 1);
    assert_eq!(cache.pack_open_count(), 1);

    // Subsequent warm hit performs zero additional directory stats.
    assert_eq!(cache.get(&id).unwrap(), Some(bytes));
    assert_eq!(cache.dir_stat_count(), 1);
}

#[test]
fn cold_snapshot_contains_and_revalidate_each_stat_packs_dir_once() {
    let dir = TestDir::new("pack-cache-cold-ops-dir-stat");
    let packs = dir.path().join("packs");
    let (id, bytes) = make_blob(b"cold-ops-single-dir-stat-payload");
    pack::write_pack(&packs, HashAlgorithm::Sha384, vec![(id.clone(), bytes)]).unwrap();

    let snap_cache = PackCache::new(packs.clone());
    let snap = snap_cache.snapshot().unwrap();
    assert!(snap.contains(&id).unwrap());
    assert_eq!(snap_cache.dir_stat_count(), 1);
    assert_eq!(snap_cache.index_load_count(), 1);

    let contains_cache = PackCache::new(packs.clone());
    assert!(contains_cache.contains(&id).unwrap());
    assert_eq!(contains_cache.dir_stat_count(), 1);
    assert_eq!(contains_cache.index_load_count(), 1);

    let revalidate_cache = PackCache::new(packs);
    revalidate_cache.revalidate().unwrap();
    assert_eq!(revalidate_cache.dir_stat_count(), 1);
    assert_eq!(revalidate_cache.index_load_count(), 1);
}

#[test]
fn incremental_refresh_after_external_pack_adds_single_dir_stat() {
    let dir = TestDir::new("pack-cache-incremental-single-dir-stat");
    let packs = dir.path().join("packs");
    let (id1, b1) = make_blob(b"incremental-stat-blob-1");
    let (id2, b2) = make_blob(b"incremental-stat-blob-2");

    pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id1.clone(), b1.clone())],
    )
    .unwrap();

    let cache = PackCache::new(packs.clone());
    assert_eq!(cache.get(&id1).unwrap(), Some(b1));
    assert_eq!(cache.dir_stat_count(), 1);

    pack::write_pack(
        &packs,
        HashAlgorithm::Sha384,
        vec![(id2.clone(), b2.clone())],
    )
    .unwrap();

    assert_eq!(cache.get(&id2).unwrap(), Some(b2));
    assert_eq!(cache.dir_stat_count(), 2);
    assert_eq!(cache.index_load_count(), 2);
}
