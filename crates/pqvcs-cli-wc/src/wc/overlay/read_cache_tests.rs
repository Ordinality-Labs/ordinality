use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use super::{ScanOverlayStore, READ_CACHE_MAX_OBJECT_BYTES, READ_CACHE_MAX_TOTAL_BYTES};

fn encoded_blob(data: &[u8]) -> Vec<u8> {
    Blob {
        content: data.to_vec(),
    }
    .encode()
    .unwrap()
}

#[test]
fn can_read_through_cache_tracks_budget_and_skips_oversized_objects() {
    let backing = MemoryStore::new(HashAlgorithm::Sha384);
    let overlay = ScanOverlayStore::new(&backing, HashAlgorithm::Sha384);

    // Oversized single object (> READ_CACHE_MAX_OBJECT_BYTES) is not cached,
    // but must NOT exhaust the total read-cache budget for subsequent small objects.
    let huge_bytes = encoded_blob(&vec![b'H'; READ_CACHE_MAX_OBJECT_BYTES + 1024]);
    let huge_id = backing.put(&huge_bytes).unwrap();
    assert!(overlay.can_read_through_cache(&huge_id));
    assert_eq!(overlay.get(&huge_id).unwrap(), huge_bytes);
    assert_eq!(overlay.read_cache.borrow().entries.len(), 0);
    assert!(overlay.can_read_through_cache(&huge_id));

    // Fill read cache up to READ_CACHE_MAX_TOTAL_BYTES using 200 KiB blobs.
    let chunk_size = 200 * 1024;
    let mut cached_ids = Vec::new();
    let count_to_exceed = (READ_CACHE_MAX_TOTAL_BYTES / chunk_size) + 2;
    for idx in 0..count_to_exceed {
        let mut payload = vec![b'a'; chunk_size];
        payload[0] = u8::try_from(idx % 251).unwrap();
        payload[1] = u8::try_from((idx / 251) % 251).unwrap();
        let bytes = encoded_blob(&payload);
        let id = backing.put(&bytes).unwrap();
        if overlay.can_read_through_cache(&id) {
            let _ = overlay.get(&id).unwrap();
            if overlay.read_cache.borrow().contains(&id) {
                cached_ids.push(id);
            }
        }
    }

    assert!(!cached_ids.is_empty());
    assert!(overlay.read_cache.borrow().total_bytes <= READ_CACHE_MAX_TOTAL_BYTES);

    // Once budget is exhausted, an uncached backing object returns false,
    // while already-cached (most recently inserted under LRU) or in-memory
    // staged objects still return true.
    let extra_backing = backing.put(&encoded_blob(b"after-budget")).unwrap();
    assert!(!overlay.can_read_through_cache(&extra_backing));
    assert!(overlay.can_read_through_cache(cached_ids.last().unwrap()));

    let staged_id = overlay.put(&encoded_blob(b"in-memory-staged")).unwrap();
    assert!(overlay.can_read_through_cache(&staged_id));
}
