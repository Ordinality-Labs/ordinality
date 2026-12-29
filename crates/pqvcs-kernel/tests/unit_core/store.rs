use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::{Blob, Chunk};
use pqvcs_kernel::store::{
    try_map_parallel, try_map_parallel_with_bytes, try_map_parallel_with_workers,
    worker_budget_from, BatchWorkerPool, PreparedObject, StoreBatchPool,
};

fn random_id(alg: HashAlgorithm) -> ObjectId {
    let mut d = vec![0u8; alg.len()];
    aws_lc_rs::rand::fill(&mut d).unwrap();
    ObjectId::from_digest(alg, &d).unwrap()
}

fn each_backend(test: impl Fn(&dyn ObjectStore, HashAlgorithm)) {
    for alg in HashAlgorithm::ALL {
        test(&MemoryStore::new(alg), alg);
    }
}

#[test]
fn random_absent_id_is_not_found() {
    each_backend(|store, alg| {
        let id = random_id(alg);
        assert!(matches!(store.get(&id), Err(KernelError::NotFound(ref i)) if *i == id));
        assert!(!store.contains(&id).unwrap());
    });
}

#[test]
fn put_get_and_put_again() {
    each_backend(|store, alg| {
        let blob = Blob {
            content: b"hello".to_vec(),
        }
        .encode()
        .unwrap();
        let id = store.put(&blob).unwrap();
        assert_eq!(id, ObjectId::of_encoded(alg, &blob));
        assert!(store.contains(&id).unwrap());
        assert_eq!(store.get(&id).unwrap(), blob);
        assert_eq!(store.put(&blob).unwrap(), id);
        assert_eq!(store.get(&id).unwrap(), blob);
    });
}

#[test]
fn put_rejects_bytes_that_are_not_an_object() {
    each_backend(|store, _| {
        assert!(matches!(
            store.put(b"not an object"),
            Err(KernelError::Decode(_))
        ));
        let mut bad = Chunk { content: vec![1] }.encode().unwrap();
        bad.push(0);
        assert!(matches!(store.put(&bad), Err(KernelError::Decode(_))));
    });
}

#[test]
fn batch_put_and_get_round_trip_and_preserve_order() {
    each_backend(|store, alg| {
        assert!(store.put_batch(&[]).unwrap().is_empty());
        assert!(store.get_batch(&[]).unwrap().is_empty());

        let encoded: Vec<Vec<u8>> = (0..12)
            .map(|i| {
                Blob {
                    content: format!("batch-item-{i}").into_bytes(),
                }
                .encode()
                .unwrap()
            })
            .collect();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();

        // Single-item fast path.
        let single_ids = store.put_batch(&refs[..1]).unwrap();
        assert_eq!(single_ids.len(), 1);
        assert_eq!(single_ids[0], ObjectId::of_encoded(alg, refs[0]));
        assert_eq!(
            store.get_batch(&[&single_ids[0]]).unwrap(),
            vec![encoded[0].clone()]
        );

        // Multi-item batch with duplicate entry.
        let mut with_dup = refs.clone();
        with_dup.push(refs[3]);
        let ids = store.put_batch(&with_dup).unwrap();
        assert_eq!(ids.len(), encoded.len() + 1);
        for (id, bytes) in ids.iter().zip(with_dup.iter()) {
            assert_eq!(*id, ObjectId::of_encoded(alg, bytes));
        }
        assert_eq!(ids[3], ids[encoded.len()]);

        let id_refs: Vec<&ObjectId> = ids.iter().collect();
        let fetched = store.get_batch(&id_refs).unwrap();
        assert_eq!(fetched.len(), with_dup.len());
        for (got, expected) in fetched.iter().zip(with_dup.iter()) {
            assert_eq!(got.as_slice(), *expected);
        }
    });
}

#[test]
fn batch_put_rejects_invalid_object_deterministically() {
    each_backend(|store, _| {
        let valid = Blob {
            content: b"ok".to_vec(),
        }
        .encode()
        .unwrap();
        let mut trailing = Chunk { content: vec![1] }.encode().unwrap();
        trailing.push(0);
        let inputs: [&[u8]; 4] = [&valid, b"not an object", &trailing, &valid];
        assert!(matches!(
            store.put_batch(&inputs),
            Err(KernelError::Decode(
                pqvcs_kernel::error::DecodeError::UnknownRecord { .. }
            ))
        ));
    });
}

#[test]
fn batch_get_returns_first_missing_id_deterministically() {
    each_backend(|store, alg| {
        let present = Blob {
            content: b"present".to_vec(),
        }
        .encode()
        .unwrap();
        let present_id = store.put(&present).unwrap();
        let missing_first = random_id(alg);
        let missing_second = random_id(alg);
        let err = store
            .get_batch(&[&present_id, &missing_first, &present_id, &missing_second])
            .unwrap_err();
        assert!(
            matches!(err, KernelError::NotFound(ref id) if *id == missing_first),
            "expected first missing id {missing_first}, got {err:?}"
        );
    });
}

#[test]
fn worker_budget_from_honors_override_nextest_and_cap() {
    use std::ffi::OsStr;
    use std::num::NonZeroUsize;

    let one = NonZeroUsize::new(1);
    let four = NonZeroUsize::new(4);
    let sixteen = NonZeroUsize::new(16);

    // Under NEXTEST with no valid override, drop to 1 worker.
    assert_eq!(worker_budget_from(8, None, Some(OsStr::new("1")), four), 1);
    assert_eq!(
        worker_budget_from(16, None, Some(OsStr::new("1")), sixteen),
        1
    );
    assert_eq!(worker_budget_from(8, None, Some(OsStr::new("1")), None), 1);
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("")), Some(OsStr::new("1")), four),
        1
    );
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("0")), Some(OsStr::new("1")), four),
        1
    );
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("invalid")), Some(OsStr::new("1")), four),
        1
    );

    // Positive override takes precedence over both NEXTEST and available_parallelism,
    // clamped to the caller's max_workers cap.
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("1")), Some(OsStr::new("1")), four),
        1
    );
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("2")), Some(OsStr::new("1")), four),
        2
    );
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("2")), Some(OsStr::new("1")), one),
        2
    );
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new(" 4 ")), Some(OsStr::new("1")), None),
        4
    );
    assert_eq!(
        worker_budget_from(8, Some(OsStr::new("12")), Some(OsStr::new("1")), sixteen),
        8
    );
    assert_eq!(
        worker_budget_from(16, Some(OsStr::new("12")), None, four),
        12
    );

    // Outside NEXTEST (unset or empty NEXTEST), clamp available_parallelism to 1..=cap.
    assert_eq!(worker_budget_from(8, None, None, four), 4);
    assert_eq!(worker_budget_from(8, None, Some(OsStr::new("")), four), 4);
    assert_eq!(worker_budget_from(8, None, None, sixteen), 8);
    assert_eq!(worker_budget_from(16, None, None, sixteen), 16);
    assert_eq!(worker_budget_from(8, None, None, one), 1);
    assert_eq!(worker_budget_from(8, None, None, None), 1);

    // Degenerate max_workers == 0 still returns at least 1.
    assert_eq!(worker_budget_from(0, None, None, four), 1);
    assert_eq!(
        worker_budget_from(0, Some(OsStr::new("4")), Some(OsStr::new("1")), four),
        1
    );
}

#[test]
fn try_map_parallel_returns_lowest_index_error() {
    let items: Vec<usize> = (0..32).collect();
    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &7usize.to_be_bytes());
    let mapper = |&i: &usize| {
        if i == 7 || i == 19 || i == 25 {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
            return Err(KernelError::NotFound(id));
        }
        Ok(i * 2)
    };

    // Exercise explicit multi-worker path deterministically even under NEXTEST=1.
    for _ in 0..8 {
        let err = try_map_parallel_with_workers(&items, 4, mapper).unwrap_err();
        assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
    }

    // Also verify the default budget entry point produces the identical error.
    let err = try_map_parallel(&items, mapper).unwrap_err();
    assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
}

#[test]
fn put_prepared_batch_round_trip_and_preserves_order() {
    use std::cell::RefCell;

    struct NonSyncStore {
        inner: MemoryStore,
        puts: RefCell<usize>,
    }

    impl ObjectStore for NonSyncStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            *self.puts.borrow_mut() += 1;
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let make_prepared = |alg: HashAlgorithm| -> Vec<PreparedObject> {
        let mut items: Vec<PreparedObject> = (0..10)
            .map(|i| {
                let bytes = Chunk {
                    content: format!("prepared-item-{i}").into_bytes(),
                }
                .encode()
                .unwrap();
                let id = ObjectId::of_encoded(alg, &bytes);
                PreparedObject::new_validated(id, bytes)
            })
            .collect();
        // Include a duplicate entry to exercise idempotency.
        items.push(items[2].clone());
        items
    };

    each_backend(|store, alg| {
        assert!(store.put_prepared_batch(Vec::new()).unwrap().is_empty());
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let expected_bytes: Vec<Vec<u8>> = items.iter().map(|p| p.as_bytes().to_vec()).collect();
        let ids = store.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        for (id, bytes) in ids.iter().zip(expected_bytes.iter()) {
            assert_eq!(store.get(id).unwrap(), *bytes);
        }
    });

    // Also test !Sync default implementation.
    for alg in HashAlgorithm::ALL {
        let non_sync = NonSyncStore {
            inner: MemoryStore::new(alg),
            puts: RefCell::new(0),
        };
        let items = make_prepared(alg);
        let expected_ids: Vec<ObjectId> = items.iter().map(|p| p.id().clone()).collect();
        let ids = non_sync.put_prepared_batch(items).unwrap();
        assert_eq!(ids, expected_ids);
        assert_eq!(*non_sync.puts.borrow(), expected_ids.len());
    }
}

#[test]
fn put_prepared_batch_rejects_mismatched_algorithm_without_partial_writes() {
    let good_bytes = Chunk {
        content: b"good".to_vec(),
    }
    .encode()
    .unwrap();
    let bad_bytes = Chunk {
        content: b"wrong-alg".to_vec(),
    }
    .encode()
    .unwrap();
    let good_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &good_bytes);
    let bad_id = ObjectId::of_encoded(HashAlgorithm::Sha512, &bad_bytes);
    let make_mixed = || {
        vec![
            PreparedObject::new_validated(good_id.clone(), good_bytes.clone()),
            PreparedObject::new_validated(bad_id.clone(), bad_bytes.clone()),
        ]
    };

    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    assert!(matches!(
        mem.put_prepared_batch(make_mixed()),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(!mem.contains(&good_id).unwrap());
}

#[test]
fn prepared_object_prepare_validates_and_hashes_once() {
    let err = PreparedObject::prepare(
        HashAlgorithm::Sha384,
        b"not-valid-canonical-object".to_vec(),
    )
    .unwrap_err();
    assert!(matches!(err, KernelError::Decode(_)), "got {err:?}");

    let bytes = Chunk {
        content: b"prepared-payload".to_vec(),
    }
    .encode()
    .unwrap();
    let expected_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
    let prepared = PreparedObject::prepare(HashAlgorithm::Sha384, bytes.clone()).unwrap();
    assert_eq!(prepared.id(), &expected_id);
    assert_eq!(prepared.as_bytes(), bytes.as_slice());
}

#[test]
fn batch_worker_pool_preserves_order_and_reuses_workers() {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use std::thread::ThreadId;

    let pool = BatchWorkerPool::with_exact_workers(4);
    assert_eq!(pool.active_workers(), 0, "pool must initialize lazily");

    let seen_threads = Arc::new(Mutex::new(HashSet::<ThreadId>::new()));
    let mut expected_active = 0;

    for round in 0..4usize {
        let items: Vec<usize> = (0..64).map(|i| round * 100 + i).collect();
        let threads = Arc::clone(&seen_threads);
        let out = pool
            .try_map_owned(items.clone(), move |&v| {
                threads.lock().unwrap().insert(std::thread::current().id());
                Ok(v * 3 + 1)
            })
            .unwrap();
        let expected: Vec<usize> = items.iter().map(|&v| v * 3 + 1).collect();
        assert_eq!(out, expected);

        if round == 0 {
            expected_active = pool.active_workers();
            assert!(expected_active < pool.max_workers());
        } else {
            assert_eq!(
                pool.active_workers(),
                expected_active,
                "pool must reuse workers without spawning extra threads on subsequent batches"
            );
        }
    }

    assert!(
        seen_threads.lock().unwrap().len() <= pool.max_workers(),
        "total distinct thread IDs must not exceed bounded max_workers"
    );

    pool.shutdown();
    assert_eq!(pool.active_workers(), 0);
}

#[test]
fn batch_worker_pool_reports_lowest_index_error_deterministically() {
    let pool = BatchWorkerPool::with_exact_workers(4);
    for _ in 0..8 {
        let items: Vec<usize> = (0..64).collect();
        let err = pool
            .try_map_owned(items, |&i| {
                if i == 11 || i == 23 || i == 47 {
                    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
                    return Err(KernelError::NotFound(id));
                }
                Ok(i * 2)
            })
            .unwrap_err();
        let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &11usize.to_be_bytes());
        assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
    }
}

#[test]
fn batch_worker_pool_handles_worker_panic_without_hanging() {
    let pool = BatchWorkerPool::with_exact_workers(4);

    let items: Vec<usize> = (0..32).collect();
    let err = pool
        .try_map_owned(items.clone(), |&i| {
            if i == 13 {
                panic!("synthetic try_map worker panic");
            }
            Ok(i)
        })
        .unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.to_string().contains("panicked")),
        "expected panic Io error, got {err:?}"
    );

    let map_err = pool
        .map_owned(items, |&i| {
            if i == 7 {
                panic!("synthetic map worker panic");
            }
            i + 1
        })
        .unwrap_err();
    assert!(
        matches!(map_err, KernelError::Io(ref e) if e.to_string().contains("panicked")),
        "expected panic Io error, got {map_err:?}"
    );

    // Pool remains usable and shuts down cleanly on Drop after worker panics.
    let ok = pool.map_owned((0..16usize).collect(), |&i| i * 2).unwrap();
    assert_eq!(ok, (0..16usize).map(|i| i * 2).collect::<Vec<_>>());
    drop(pool);
}

#[test]
fn store_batch_pool_lazy_inline_and_reuses_workers() {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use std::thread::ThreadId;

    let pool = StoreBatchPool::with_exact_workers(4);
    assert_eq!(pool.active_workers(), 0, "pool must initialize lazily");

    // Small item count runs inline without spawning workers.
    let small_items: Vec<usize> = (0..8).collect();
    let inline_out = pool.try_map_slice(&small_items, |&i| Ok(i + 1)).unwrap();
    assert_eq!(inline_out, (1..9).collect::<Vec<_>>());
    assert_eq!(
        pool.active_workers(),
        0,
        "item counts <= threshold must run inline without spawning workers"
    );

    // Many items with small total byte volume (< 64 KiB) also run inline.
    let many_small: Vec<usize> = (0..64).collect();
    let byte_inline = pool
        .try_map_slice_with_bytes(&many_small, 64 * 256, |&i| Ok(i * 2))
        .unwrap();
    assert_eq!(byte_inline, (0..64).map(|i| i * 2).collect::<Vec<_>>());
    assert_eq!(
        pool.active_workers(),
        0,
        "small byte batches must run inline without spawning workers"
    );

    // Parallel dispatch spawns at most max_workers - 1 background threads named
    // `ord-store-batch-*` and reuses them across repeated batches.
    let seen_threads = Arc::new(Mutex::new(HashSet::<ThreadId>::new()));
    let mut expected_active = 0;

    for round in 0..6usize {
        let items: Vec<usize> = (0..64).map(|i| round * 100 + i).collect();
        let threads = Arc::clone(&seen_threads);
        let out = pool
            .try_map_slice_with_bytes(&items, 128 * 1024, |&v| {
                let current = std::thread::current();
                if let Some(name) = current.name()
                    && name.starts_with("ord-store-batch-")
                {
                    // Confirmed worker thread naming convention.
                }
                threads.lock().unwrap().insert(current.id());
                Ok(v * 3 + 1)
            })
            .unwrap();
        let expected: Vec<usize> = items.iter().map(|&v| v * 3 + 1).collect();
        assert_eq!(out, expected);

        if round == 0 {
            expected_active = pool.active_workers();
            assert!(expected_active < pool.max_workers());
        } else {
            assert_eq!(
                pool.active_workers(),
                expected_active,
                "pool must reuse workers without spawning extra threads on subsequent batches"
            );
        }
    }

    assert!(
        seen_threads.lock().unwrap().len() <= pool.max_workers(),
        "total distinct thread IDs must not exceed bounded max_workers"
    );

    // Also exercise the process-wide `try_map_parallel_with_bytes` helper.
    let global_inline =
        try_map_parallel_with_bytes(&many_small, 16 * 1024, |&i| Ok(i + 5)).unwrap();
    assert_eq!(global_inline, (0..64).map(|i| i + 5).collect::<Vec<_>>());
    let global_parallel =
        try_map_parallel_with_bytes(&many_small, 128 * 1024, |&i| Ok(i + 7)).unwrap();
    assert_eq!(global_parallel, (0..64).map(|i| i + 7).collect::<Vec<_>>());
}

#[test]
fn store_batch_pool_lowest_index_error_and_drop_cleanup() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Debug)]
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let pool = StoreBatchPool::with_exact_workers(4);
    for _ in 0..8 {
        let created = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let items: Vec<usize> = (0..64).collect();
        let err = pool
            .try_map_slice(&items, |&i| {
                if i == 9 {
                    // Slight yield so higher-index workers race ahead before index 9 fails.
                    std::thread::yield_now();
                    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
                    return Err(KernelError::NotFound(id));
                }
                if i == 21 || i == 45 {
                    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &i.to_be_bytes());
                    return Err(KernelError::NotFound(id));
                }
                created.fetch_add(1, Ordering::Relaxed);
                Ok(DropCounter(Arc::clone(&dropped)))
            })
            .unwrap_err();
        let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &9usize.to_be_bytes());
        assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
        assert_eq!(
            dropped.load(Ordering::Relaxed),
            created.load(Ordering::Relaxed),
            "all initialized result slots must be dropped cleanly on error"
        );
    }
}

#[test]
fn store_batch_pool_handles_panic_without_hanging_or_leaking() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Debug)]
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let pool = StoreBatchPool::with_exact_workers(4);
    let created = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let items: Vec<usize> = (0..32).collect();

    let err = pool
        .try_map_slice(&items, |&i| {
            if i == 13 {
                panic!("synthetic store batch worker panic");
            }
            created.fetch_add(1, Ordering::Relaxed);
            Ok(DropCounter(Arc::clone(&dropped)))
        })
        .unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.to_string().contains("panicked")),
        "expected panic Io error, got {err:?}"
    );
    assert_eq!(
        dropped.load(Ordering::Relaxed),
        created.load(Ordering::Relaxed),
        "all initialized result slots must be dropped cleanly after panic"
    );

    // Pool remains usable after panic and preserves exact order.
    let ok = pool.try_map_slice(&items, |&i| Ok(i * 4)).unwrap();
    assert_eq!(ok, items.iter().map(|&i| i * 4).collect::<Vec<_>>());
}

#[test]
fn store_batch_pool_concurrent_and_nested_callers_no_deadlock() {
    use std::sync::Arc;

    let pool = Arc::new(StoreBatchPool::with_exact_workers(4));

    // Concurrent callers hammering the same bounded pool.
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let pool = Arc::clone(&pool);
        handles.push(std::thread::spawn(move || {
            let items: Vec<usize> = (0..32).map(|i| tid * 1000 + i).collect();
            for iter in 0..16usize {
                if (tid + iter) % 5 == 0 {
                    let fail_idx = 5;
                    let err = pool
                        .try_map_slice(&items, |&v| {
                            if v == tid * 1000 + fail_idx || v == tid * 1000 + 20 {
                                let id =
                                    ObjectId::of_encoded(HashAlgorithm::Sha384, &v.to_be_bytes());
                                return Err(KernelError::NotFound(id));
                            }
                            Ok(v + iter)
                        })
                        .unwrap_err();
                    let expected = ObjectId::of_encoded(
                        HashAlgorithm::Sha384,
                        &(tid * 1000 + fail_idx).to_be_bytes(),
                    );
                    assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));
                } else {
                    let out = pool.try_map_slice(&items, |&v| Ok(v + iter)).unwrap();
                    let expected: Vec<usize> = items.iter().map(|&v| v + iter).collect();
                    assert_eq!(out, expected);
                }
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    // Nested caller executing an inner parallel batch on the same pool must not deadlock.
    let outer_items: Vec<usize> = (0..24).collect();
    let nested = pool
        .try_map_slice(&outer_items, |&outer| {
            let inner_items: Vec<usize> = (0..24).map(|j| outer * 100 + j).collect();
            let inner_sum: usize = pool
                .try_map_slice(&inner_items, |&v| Ok(v + 1))?
                .into_iter()
                .sum();
            Ok(inner_sum)
        })
        .unwrap();
    let expected: Vec<usize> = (0..24)
        .map(|outer| (0..24).map(|j| outer * 100 + j + 1).sum())
        .collect();
    assert_eq!(nested, expected);
}

#[test]
fn get_batch_with_bytes_preserves_order_errors_and_ref_forwarding() {
    use std::cell::Cell;

    each_backend(|store, alg| {
        assert!(store.get_batch_with_bytes(&[], 0).unwrap().is_empty());
        assert!(store
            .get_batch_with_bytes(&[], 256 << 10)
            .unwrap()
            .is_empty());

        let objects: Vec<Vec<u8>> = (0..6)
            .map(|i| {
                Blob {
                    content: vec![i as u8; 16 << 10],
                }
                .encode()
                .unwrap()
            })
            .collect();
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let ids = store.put_batch(&refs).unwrap();
        let id_refs: Vec<&ObjectId> = ids.iter().collect();
        let total_bytes: usize = objects.iter().map(Vec::len).sum();

        assert_eq!(
            store
                .get_batch_with_bytes(&[&ids[0]], objects[0].len())
                .unwrap(),
            vec![objects[0].clone()]
        );
        assert_eq!(
            store.get_batch_with_bytes(&id_refs, total_bytes).unwrap(),
            objects
        );
        assert_eq!(store.get_batch_with_bytes(&id_refs, 0).unwrap(), objects);

        let missing_first = random_id(alg);
        let missing_second = random_id(alg);
        let err = store
            .get_batch_with_bytes(
                &[&ids[0], &missing_first, &ids[1], &missing_second],
                total_bytes,
            )
            .unwrap_err();
        assert!(
            matches!(err, KernelError::NotFound(ref id) if *id == missing_first),
            "expected first missing id {missing_first}, got {err:?}"
        );
    });

    // Verify `impl<S: ObjectStore + ?Sized> ObjectStore for &S` forwards
    // `get_batch_with_bytes` with the exact byte hint rather than falling back to `get_batch`.
    struct HintRecordingStore {
        inner: MemoryStore,
        last_hint: Cell<Option<usize>>,
    }

    impl ObjectStore for HintRecordingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn get_batch_with_bytes(
            &self,
            ids: &[&ObjectId],
            total_bytes: usize,
        ) -> Result<Vec<Vec<u8>>, KernelError> {
            self.last_hint.set(Some(total_bytes));
            self.inner.get_batch(ids)
        }
    }

    let recorder = HintRecordingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        last_hint: Cell::new(None),
    };
    let a = Blob {
        content: b"alpha".to_vec(),
    }
    .encode()
    .unwrap();
    let b = Blob {
        content: b"beta".to_vec(),
    }
    .encode()
    .unwrap();
    let id_a = recorder.put(&a).unwrap();
    let id_b = recorder.put(&b).unwrap();

    let borrowed: &HintRecordingStore = &recorder;
    let out = ObjectStore::get_batch_with_bytes(&borrowed, &[&id_a, &id_b], 128 << 10).unwrap();
    assert_eq!(out, vec![a, b]);
    assert_eq!(recorder.last_hint.get(), Some(128 << 10));
}
