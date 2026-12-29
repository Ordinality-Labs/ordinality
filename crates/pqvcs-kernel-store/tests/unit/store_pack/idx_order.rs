use std::fs;
use std::path::PathBuf;

use crate::test_dir::TestDir;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::pack::{get_from_packs, HEADER_LEN, TRAILER_LEN};
use pqvcs_kernel_store::FsStore;

const IDX_RECORD_META_LEN: usize = 16;

fn setup_packed_store(name: &str) -> (TestDir, PathBuf, Vec<ObjectId>) {
    let dir = TestDir::new(name);
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    let mut ids = Vec::new();
    for i in 0..3u8 {
        let encoded = Blob {
            content: format!("idx-order-regression-{i}").into_bytes(),
        }
        .encode()
        .unwrap();
        let id = store.put(&encoded).unwrap();
        ids.push(id);
    }

    store.pack_objects(&ids).unwrap();
    store.remove_loose_objects(&ids).unwrap();

    let packs = store.list_packs().unwrap();
    assert_eq!(packs.len(), 1);
    (dir, packs[0].idx_path.clone(), ids)
}

fn rewrite_idx_with_valid_crc(idx_path: &std::path::Path, mutate: impl FnOnce(&mut [u8], usize)) {
    let mut idx = fs::read(idx_path).unwrap();
    let digest_len = usize::from(idx[9]);
    let record_len = digest_len + IDX_RECORD_META_LEN;
    let body_end = idx.len() - TRAILER_LEN;

    mutate(&mut idx[HEADER_LEN..body_end], record_len);

    let crc = crc32c::crc32c(&idx[..body_end]);
    idx[body_end..].copy_from_slice(&crc.to_be_bytes());
    fs::write(idx_path, &idx).unwrap();
}

#[test]
fn unsorted_index_rejected_by_get_from_packs_and_fs_store() {
    let (dir, idx_path, ids) = setup_packed_store("idx-unsorted-reject");
    let packs_dir = dir.path().join("objects").join("packs");

    rewrite_idx_with_valid_crc(&idx_path, |table, record_len| {
        let (first, rest) = table.split_at_mut(record_len);
        first.swap_with_slice(&mut rest[..record_len]);
    });

    assert!(matches!(
        get_from_packs(&packs_dir, &ids[0]),
        Err(KernelError::PackIndex { ref path, ref reason })
            if *path == idx_path && reason.contains("strictly ascending")
    ));

    let fresh_store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    assert!(matches!(
        fresh_store.get(&ids[0]),
        Err(KernelError::PackIndex { ref path, ref reason })
            if *path == idx_path && reason.contains("strictly ascending")
    ));
}

#[test]
fn duplicate_digest_index_rejected_by_get_from_packs_and_fs_store() {
    let (dir, idx_path, ids) = setup_packed_store("idx-duplicate-reject");
    let packs_dir = dir.path().join("objects").join("packs");

    rewrite_idx_with_valid_crc(&idx_path, |table, record_len| {
        let digest_len = record_len - IDX_RECORD_META_LEN;
        let (first, rest) = table.split_at_mut(record_len);
        rest[..digest_len].copy_from_slice(&first[..digest_len]);
    });

    assert!(matches!(
        get_from_packs(&packs_dir, &ids[0]),
        Err(KernelError::PackIndex { ref path, ref reason })
            if *path == idx_path && reason.contains("strictly ascending")
    ));

    let fresh_store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    assert!(matches!(
        fresh_store.get(&ids[0]),
        Err(KernelError::PackIndex { ref path, ref reason })
            if *path == idx_path && reason.contains("strictly ascending")
    ));
}
