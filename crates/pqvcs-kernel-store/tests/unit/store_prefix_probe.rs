use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

use super::test_dir::TestDir;

const PROMISOR_PREFIX: &[u8] = b"pqvcs/gitpromisor/v1\0";
const MAX_PROMISOR_LEN: Option<u64> = Some(16 * 1024);

fn incompressible_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn fs_store_get_if_prefix_filters_loose_uncompressed_compressed_and_packed_objects() {
    let dir = TestDir::new("prefix-probe");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // 1. Uncompressed loose regular blob (incompressible 32 KiB payload).
    let raw_blob = Blob {
        content: incompressible_bytes(32 * 1024),
    }
    .encode()
    .unwrap();
    let raw_blob_id = store.put(&raw_blob).unwrap();

    // 2. Compressed loose regular blob (compressible 32 KiB payload > 16 KiB).
    let comp_blob = Blob {
        content: vec![b'a'; 32 * 1024],
    }
    .encode()
    .unwrap();
    let comp_blob_id = store.put(&comp_blob).unwrap();

    // 3. Small loose GitPromisorRef.
    let small_promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap(),
        filter: Some(b"blob:none".to_vec()),
    }
    .encode()
    .unwrap();
    let small_promisor_id = store.put(&small_promisor).unwrap();

    // 4. Uncompressed loose GitPromisorRef with a long (>16 KiB) incompressible filter.
    let long_promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x22; 20]).unwrap(),
        filter: Some(incompressible_bytes(20 * 1024)),
    }
    .encode()
    .unwrap();
    let long_promisor_id = store.put(&long_promisor).unwrap();

    // 5. Compressed loose GitPromisorRef with a compressible 4 KiB filter.
    let comp_promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x33; 20]).unwrap(),
        filter: Some(vec![b'f'; 4 * 1024]),
    }
    .encode()
    .unwrap();
    let comp_promisor_id = store.put(&comp_promisor).unwrap();

    #[cfg(debug_assertions)]
    let probes_before = store.loose_probe_count();

    assert_eq!(
        store
            .get_if_prefix(&raw_blob_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .get_if_prefix(&comp_blob_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        None
    );

    // Rejecting non-promisor loose objects must not invoke full loose-object reads.
    #[cfg(debug_assertions)]
    assert_eq!(store.loose_probe_count(), probes_before);

    assert_eq!(
        store
            .get_if_prefix(&small_promisor_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        Some(small_promisor)
    );
    assert_eq!(
        store
            .get_if_prefix(&long_promisor_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        Some(long_promisor)
    );
    assert_eq!(
        store
            .get_if_prefix(&comp_promisor_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        Some(comp_promisor)
    );

    // 6. Pack a large regular blob and a GitPromisorRef, remove their loose files,
    // and verify the pack index length probe rejects the large blob and accepts the promisor.
    let packed_blob = Blob {
        content: vec![b'z'; 32 * 1024],
    }
    .encode()
    .unwrap();
    let packed_blob_id = store.put(&packed_blob).unwrap();
    let packed_promisor = GitPromisorRef {
        id: GitId::new(ObjectFormat::Sha1, &[0x44; 20]).unwrap(),
        filter: Some(b"blob:limit=1m".to_vec()),
    }
    .encode()
    .unwrap();
    let packed_promisor_id = store.put(&packed_promisor).unwrap();

    let _pack = store
        .pack_objects(&[packed_blob_id.clone(), packed_promisor_id.clone()])
        .unwrap();
    let _ = fs::remove_file(store.object_path(&packed_blob_id));
    let _ = fs::remove_file(store.object_path(&packed_promisor_id));

    assert_eq!(
        store
            .get_if_prefix(&packed_blob_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .get_if_prefix(&packed_promisor_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN)
            .unwrap(),
        Some(packed_promisor)
    );
}

#[test]
fn fs_store_get_if_prefix_preserves_missing_and_corrupt_errors() {
    let dir = TestDir::new("prefix-probe-errors");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);

    // Missing object: surfaces NotFound directly.
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"does-not-exist");
    assert!(matches!(
        store.get_if_prefix(&missing_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN),
        Err(KernelError::NotFound(_))
    ));

    // Corrupt 0-byte loose object: surfaces Integrity directly.
    let blob = Blob {
        content: b"corrupt-me".to_vec(),
    }
    .encode()
    .unwrap();
    let corrupt_id = store.put(&blob).unwrap();
    fs::write(store.object_path(&corrupt_id), b"").unwrap();
    assert!(matches!(
        store.get_if_prefix(&corrupt_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN),
        Err(KernelError::Integrity(_))
    ));

    // Corrupt compressed header (NUL + bad magic): surfaces Integrity directly.
    fs::write(store.object_path(&corrupt_id), b"\0BADMAGIC1234").unwrap();
    assert!(matches!(
        store.get_if_prefix(&corrupt_id, PROMISOR_PREFIX, MAX_PROMISOR_LEN),
        Err(KernelError::Integrity(_))
    ));
}
