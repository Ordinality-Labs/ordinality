use std::sync::Arc;

use pqvcs_kernel::store::pack::base_cache::{DeltaBaseCache, MAX_CACHED_BASE_BYTES};

#[test]
fn exact_lru_eviction_order() {
    let cache = DeltaBaseCache::new(300);
    cache.insert(1, 10, Arc::new(vec![1u8; 100]));
    cache.insert(1, 20, Arc::new(vec![2u8; 100]));
    cache.insert(1, 30, Arc::new(vec![3u8; 100]));
    cache.assert_invariants();

    // Promote (1, 10) to MRU; LRU order from MRU -> LRU is now 10, 30, 20.
    assert_eq!(cache.get(1, 10).unwrap().as_slice(), &[1u8; 100]);
    cache.assert_invariants();

    // Inserting (1, 40) must evict (1, 20), keeping 10, 30, 40.
    cache.insert(1, 40, Arc::new(vec![4u8; 100]));
    cache.assert_invariants();
    assert!(cache.get(1, 20).is_none());
    assert!(cache.get(1, 10).is_some());
    assert!(cache.get(1, 30).is_some());
    assert!(cache.get(1, 40).is_some());

    // Now MRU -> LRU is 40, 30, 10; inserting a 200-byte entry must evict 10 and 30.
    cache.insert(1, 50, Arc::new(vec![5u8; 200]));
    cache.assert_invariants();
    assert!(cache.get(1, 10).is_none());
    assert!(cache.get(1, 30).is_none());
    assert!(cache.get(1, 40).is_some());
    assert!(cache.get(1, 50).is_some());
    assert_eq!(cache.total_bytes(), 300);
    assert_eq!(cache.entry_count(), 2);
}

#[test]
fn evict_pack_preserves_list_integrity_for_head_tail_middle_and_sole_entry() {
    let cache = DeltaBaseCache::new(1024);

    // Sole entry eviction
    cache.insert(1, 1, Arc::new(vec![1u8; 64]));
    cache.evict_pack(1);
    cache.assert_invariants();
    assert_eq!(cache.entry_count(), 0);
    assert_eq!(cache.total_bytes(), 0);

    // Build list MRU -> LRU: (4, 1) -> (3, 1) -> (2, 1) -> (1, 1)
    cache.insert(1, 1, Arc::new(vec![1u8; 64])); // tail
    cache.insert(2, 1, Arc::new(vec![2u8; 64])); // middle
    cache.insert(3, 1, Arc::new(vec![3u8; 64])); // middle
    cache.insert(4, 1, Arc::new(vec![4u8; 64])); // head
    cache.assert_invariants();

    // Evict head (pack 4)
    cache.evict_pack(4);
    cache.assert_invariants();
    assert!(cache.get(4, 1).is_none());

    // Evict tail (pack 1)
    cache.evict_pack(1);
    cache.assert_invariants();
    assert!(cache.get(1, 1).is_none());

    // Evict middle (pack 2) while (3, 1) remains as sole entry
    cache.evict_pack(2);
    cache.assert_invariants();
    assert!(cache.get(2, 1).is_none());
    assert_eq!(cache.entry_count(), 1);
    assert_eq!(cache.total_bytes(), 64);
    assert!(cache.get(3, 1).is_some());

    // Re-insert into recycled free slots and verify eviction order
    cache.insert(5, 1, Arc::new(vec![5u8; 512]));
    cache.insert(6, 1, Arc::new(vec![6u8; 512]));
    cache.assert_invariants();
    assert!(cache.get(3, 1).is_none());
    assert_eq!(cache.total_bytes(), 1024);
    assert_eq!(cache.entry_count(), 2);

    // Clear resets everything cleanly
    cache.clear();
    cache.assert_invariants();
    assert_eq!(cache.entry_count(), 0);
    assert_eq!(cache.total_bytes(), 0);
}

#[test]
fn mixed_small_and_large_inserts_maintain_exact_byte_accounting() {
    let cap = 4 * 1024 * 1024;
    let cache = DeltaBaseCache::new(cap);

    // Insert 1024 entries of 1 KiB (1 MiB total)
    for i in 0..1024u64 {
        cache.insert(1, i, Arc::new(vec![0xAA; 1024]));
    }
    cache.assert_invariants();
    assert_eq!(cache.total_bytes(), 1024 * 1024);
    assert_eq!(cache.entry_count(), 1024);

    // Insert two 2 MiB entries -> must evict 1 MiB of 1 KiB entries from tail
    cache.insert(2, 1, Arc::new(vec![0xBB; 2 * 1024 * 1024]));
    cache.assert_invariants();
    assert_eq!(cache.total_bytes(), 3 * 1024 * 1024);

    cache.insert(2, 2, Arc::new(vec![0xCC; 2 * 1024 * 1024]));
    cache.assert_invariants();
    assert_eq!(cache.total_bytes(), 4 * 1024 * 1024);
    assert_eq!(cache.entry_count(), 2);
    assert!(cache.get(1, 0).is_none());
    assert!(cache.get(2, 1).is_some());
    assert!(cache.get(2, 2).is_some());

    // Duplicate key insert is a no-op
    cache.insert(2, 1, Arc::new(vec![0xDD; 2 * 1024 * 1024]));
    cache.assert_invariants();
    assert_eq!(cache.entry_count(), 2);

    // Oversized (> MAX_CACHED_BASE_BYTES) insert is ignored without evicting
    cache.insert(3, 1, Arc::new(vec![0xEE; MAX_CACHED_BASE_BYTES + 1]));
    cache.assert_invariants();
    assert_eq!(cache.entry_count(), 2);
    assert_eq!(cache.total_bytes(), 4 * 1024 * 1024);
}

#[test]
fn concurrent_get_insert_and_evict_pack_preserve_invariants() {
    let cache = Arc::new(DeltaBaseCache::new(64 * 1024));
    std::thread::scope(|scope| {
        for t in 0..8u64 {
            let cache = Arc::clone(&cache);
            scope.spawn(move || {
                for i in 0..200u64 {
                    let pack_id = (t + i) % 4;
                    let offset = i % 32;
                    let size = if i % 7 == 0 { 8192 } else { 1024 };
                    cache.insert(
                        pack_id,
                        offset,
                        Arc::new(vec![u8::try_from(pack_id).unwrap(); size]),
                    );
                    if let Some(v) = cache.get(pack_id, offset) {
                        assert!(v.len() == 1024 || v.len() == 8192);
                    }
                    if i % 25 == 0 {
                        cache.evict_pack((pack_id + 1) % 4);
                    }
                }
            });
        }
    });
    cache.assert_invariants();
}
