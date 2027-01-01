use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use pqvcs_kernel::crypto::keys::{KeyPair, Profile};
use pqvcs_kernel::crypto::sign::ParsedVerifyKey;
use pqvcs_kernel::crypto::verify_pool::{VerifyTask, VerifyWorkerPool};
use pqvcs_kernel::error::SigError;

#[test]
fn inline_and_parallel_paths_match_exact_results() {
    let kp1 = KeyPair::generate(Profile::Default).unwrap();
    let kp2 = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp1.alg();
    let pk1 = ParsedVerifyKey::from_public_key(kp1.public());
    let pk2 = ParsedVerifyKey::from_public_key(kp2.public());

    let m1 = b"msg-1";
    let m2 = b"msg-2";
    let m3 = b"msg-3";
    let m4 = b"msg-4";

    let s1 = kp1.sign(m1).unwrap();
    let s2 = kp2.sign(m2).unwrap();
    let mut bad_s3 = kp1.sign(m3).unwrap().bytes().to_vec();
    bad_s3[0] ^= 0xff;
    let s4 = kp2.sign(m4).unwrap();

    let tasks = [
        VerifyTask::new(&pk1, m1, s1.alg(), s1.bytes()),
        VerifyTask::new(&pk2, m2, s2.alg(), s2.bytes()),
        VerifyTask::new(&pk1, m3, alg, &bad_s3),
        VerifyTask::new(&pk2, m4, s4.alg(), s4.bytes()),
    ];

    // Single-worker inline path
    let single_pool = VerifyWorkerPool::new(1);
    assert_eq!(single_pool.worker_count(), 1);
    let single_res = single_pool.verify_batch(&tasks);
    assert_eq!(single_res[0], Ok(()));
    assert_eq!(single_res[1], Ok(()));
    assert!(single_res[2].is_err());
    assert_eq!(single_res[3], Ok(()));

    // Multi-worker persistent pool path
    let multi_pool = VerifyWorkerPool::new(4);
    let multi_res = multi_pool.verify_batch(&tasks);
    assert_eq!(multi_res, single_res);

    // Single-task inline fast path
    let one_res = multi_pool.verify_batch(&tasks[..1]);
    assert_eq!(one_res, vec![Ok(())]);

    // Empty batch fast path
    assert!(multi_pool.verify_batch(&[]).is_empty());
}

#[test]
fn concurrent_callers_stress_test_no_deadlock_or_corruption() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp.alg();
    let pk = Arc::new(ParsedVerifyKey::from_public_key(kp.public()));

    let payloads: Vec<Vec<u8>> = (0..4)
        .map(|i| format!("concurrent-payload-{i}").into_bytes())
        .collect();
    let sigs: Vec<Vec<u8>> = payloads
        .iter()
        .map(|p| kp.sign(p).unwrap().bytes().to_vec())
        .collect();
    let mut bad_sig = sigs[2].clone();
    bad_sig[17] ^= 0x55;

    let pool = Arc::new(VerifyWorkerPool::new(4));
    let payloads = Arc::new(payloads);
    let sigs = Arc::new(sigs);
    let bad_sig = Arc::new(bad_sig);

    let mut threads = Vec::new();
    for tid in 0..8 {
        let pool = Arc::clone(&pool);
        let pk = Arc::clone(&pk);
        let payloads = Arc::clone(&payloads);
        let sigs = Arc::clone(&sigs);
        let bad_sig = Arc::clone(&bad_sig);
        threads.push(thread::spawn(move || {
            for iter in 0..16 {
                let corrupt_slot = (tid + iter) % 2 == 1;
                let sig2 = if corrupt_slot {
                    bad_sig.as_slice()
                } else {
                    sigs[2].as_slice()
                };
                let tasks = [
                    VerifyTask::new(&pk, &payloads[0], alg, &sigs[0]),
                    VerifyTask::new(&pk, &payloads[1], alg, &sigs[1]),
                    VerifyTask::new(&pk, &payloads[2], alg, sig2),
                    VerifyTask::new(&pk, &payloads[3], alg, &sigs[3]),
                ];
                let res = pool.verify_batch(&tasks);
                assert_eq!(res[0], Ok(()));
                assert_eq!(res[1], Ok(()));
                if corrupt_slot {
                    assert!(res[2].is_err());
                } else {
                    assert_eq!(res[2], Ok(()));
                }
                assert_eq!(res[3], Ok(()));
            }
        }));
    }
    for handle in threads {
        handle.join().unwrap();
    }
}

/// Non-`Default` return type verifying `run_batch_with_scratch` does not
/// require `R: Default` or a sentinel value.
#[derive(Debug, PartialEq, Eq)]
struct NonDefaultOutcome {
    index: usize,
    result: Result<(), SigError>,
}

#[test]
fn run_batch_with_scratch_small_batches_and_inline_vs_pool_parity() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp.alg();
    let pk = ParsedVerifyKey::from_public_key(kp.public());

    let payloads: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("generic-batch-payload-{i}").into_bytes())
        .collect();
    let mut sigs: Vec<Vec<u8>> = payloads
        .iter()
        .map(|p| kp.sign(p).unwrap().bytes().to_vec())
        .collect();
    // Corrupt indices 1 and 4 so every batch size >= 2 exercises both Ok and Err.
    sigs[1][0] ^= 0xff;
    sigs[4][3] ^= 0xaa;

    let all_items: Vec<(usize, &[u8], &[u8])> = payloads
        .iter()
        .zip(sigs.iter())
        .enumerate()
        .map(|(i, (p, s))| (i, p.as_slice(), s.as_slice()))
        .collect();

    let single_pool = VerifyWorkerPool::new(1);
    let multi_pool = VerifyWorkerPool::new(4);

    for batch_len in [0, 1, 2, 3, 4, 6] {
        let slice = &all_items[..batch_len];
        let run = |pool: &VerifyWorkerPool| {
            pool.run_batch_with_scratch(slice, |&(idx, payload, sig), scratch| {
                let result = match scratch {
                    Ok(s) => pk.verify_signature_bytes(s, payload, alg, sig),
                    Err(err) => Err(err.clone()),
                };
                NonDefaultOutcome { index: idx, result }
            })
        };

        let inline_out = run(&single_pool);
        let parallel_out = run(&multi_pool);

        assert_eq!(inline_out.len(), batch_len);
        assert_eq!(parallel_out, inline_out);
        for (i, item) in parallel_out.iter().enumerate() {
            assert_eq!(item.index, i);
            if i == 1 || i == 4 {
                assert!(item.result.is_err());
            } else {
                assert_eq!(item.result, Ok(()));
            }
        }
    }
}

#[test]
fn run_batch_with_scratch_concurrent_callers_no_deadlock_or_corruption() {
    let pool = Arc::new(VerifyWorkerPool::new(4));
    let mut threads = Vec::new();
    for tid in 0..8usize {
        let pool = Arc::clone(&pool);
        threads.push(thread::spawn(move || {
            for iter in 0..16usize {
                let len = (tid + iter) % 6;
                let inputs: Vec<usize> = (0..len).map(|i| tid * 1000 + iter * 10 + i).collect();
                let outputs = pool.run_batch_with_scratch(&inputs, |&val, scratch| {
                    assert!(scratch.is_ok());
                    val * 3 + 7
                });
                let expected: Vec<usize> = inputs.iter().map(|&v| v * 3 + 7).collect();
                assert_eq!(outputs, expected);
            }
        }));
    }
    for handle in threads {
        handle.join().unwrap();
    }
}

#[test]
fn nested_reentrancy_falls_back_inline_without_deadlock_or_double_borrow() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp.alg();
    let pk = ParsedVerifyKey::from_public_key(kp.public());
    let payload = b"reentrant-payload";
    let sig = kp.sign(payload).unwrap();
    let mut bad_sig = sig.bytes().to_vec();
    bad_sig[0] ^= 0xff;

    let verify_tasks = [
        VerifyTask::new(&pk, payload, alg, sig.bytes()),
        VerifyTask::new(&pk, payload, alg, &bad_sig),
        VerifyTask::new(&pk, payload, alg, sig.bytes()),
    ];

    for workers in [1usize, 4usize] {
        let pool = VerifyWorkerPool::new(workers);
        let outer_inputs: Vec<usize> = (0..16).collect();
        let outer_results = pool.run_batch_with_scratch(&outer_inputs, |&outer, scratch| {
            assert!(scratch.is_ok());

            // Level-1 nested `verify_batch_into` from inside worker_loop or LOCAL_SCRATCH.
            let mut verify_out = [
                Err(SigError::Malformed),
                Err(SigError::Malformed),
                Err(SigError::Malformed),
            ];
            pool.verify_batch_into(&verify_tasks, &mut verify_out);
            assert_eq!(verify_out[0], Ok(()));
            assert!(verify_out[1].is_err());
            assert_eq!(verify_out[2], Ok(()));

            // Level-1 nested `run_batch_with_scratch` calling Level-2 nested `run_batch_with_scratch`.
            let inner_inputs = [outer, outer + 1, outer + 2];
            let inner = pool.run_batch_with_scratch(&inner_inputs, |&mid, mid_scratch| {
                assert!(mid_scratch.is_ok());
                let leaf_inputs = [mid, mid + 10];
                let leaves = pool.run_batch_with_scratch(&leaf_inputs, |&leaf, leaf_scratch| {
                    assert!(leaf_scratch.is_ok());
                    leaf * 2
                });
                leaves.into_iter().sum::<usize>()
            });
            inner.into_iter().sum::<usize>()
        });

        assert_eq!(outer_results.len(), outer_inputs.len());
        for (outer, actual) in outer_inputs.iter().zip(outer_results.iter()) {
            let expected: usize = (*outer..(*outer + 3))
                .map(|mid| mid * 2 + (mid + 10) * 2)
                .sum();
            assert_eq!(*actual, expected);
        }
    }
}

#[derive(Debug)]
struct DropTracked {
    _id: usize,
    drops: Arc<AtomicUsize>,
}

impl Drop for DropTracked {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn run_batch_with_scratch_panic_unwinds_cleanly_drops_initialized_slots_and_keeps_pool_healthy() {
    for workers in [1usize, 4usize] {
        let pool = VerifyWorkerPool::new(workers);
        let created = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        let inputs: Vec<usize> = (0..8).collect();

        let panic_res = panic::catch_unwind(AssertUnwindSafe(|| {
            pool.run_batch_with_scratch(&inputs, |&idx, _scratch| {
                if idx == 3 {
                    panic!("boom-at-3");
                }
                created.fetch_add(1, Ordering::SeqCst);
                DropTracked {
                    _id: idx,
                    drops: Arc::clone(&drops),
                }
            })
        }));

        let payload = panic_res.expect_err("batch panic must unwind on caller");
        let msg = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        assert_eq!(msg, "boom-at-3");

        // Every initialized output slot must have been dropped exactly once,
        // and no uninitialized slot may have been dropped.
        assert_eq!(
            drops.load(Ordering::SeqCst),
            created.load(Ordering::SeqCst),
            "initialized slots leaked or over-dropped for workers={workers}"
        );

        // Pool workers must still be alive and healthy for subsequent batches.
        let follow_up = pool.run_batch_with_scratch(&inputs, |&idx, scratch| {
            assert!(scratch.is_ok());
            idx + 100
        });
        let expected: Vec<usize> = (0..8).map(|i| i + 100).collect();
        assert_eq!(follow_up, expected);
    }
}

#[test]
fn lazy_worker_pool_spawns_on_demand_up_to_batch_len_minus_one_and_joins_on_drop() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let alg = kp.alg();
    let pk = ParsedVerifyKey::from_public_key(kp.public());

    let payloads: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("lazy-spawn-payload-{i}").into_bytes())
        .collect();
    let sigs: Vec<Vec<u8>> = payloads
        .iter()
        .map(|p| kp.sign(p).unwrap().bytes().to_vec())
        .collect();
    let tasks: Vec<VerifyTask<'_>> = payloads
        .iter()
        .zip(sigs.iter())
        .map(|(p, s)| VerifyTask::new(&pk, p, alg, s))
        .collect();

    // Verify lazy ramp-up via verify_batch: 0 on construction, 0 for <= 1 task,
    // then at most (batch.len - 1).min(max_bg_workers) as batch size grows.
    {
        let pool = VerifyWorkerPool::new(4);
        let max_bg = pool.worker_count().saturating_sub(1);
        assert_eq!(
            pool.spawned_worker_count(),
            0,
            "new pool must not eagerly spawn background threads"
        );

        assert!(pool.verify_batch(&[]).is_empty());
        assert_eq!(pool.spawned_worker_count(), 0);

        assert_eq!(pool.verify_batch(&tasks[..1]), vec![Ok(())]);
        assert_eq!(pool.spawned_worker_count(), 0);

        assert_eq!(pool.verify_batch(&tasks[..2]), vec![Ok(()), Ok(())]);
        assert_eq!(
            pool.spawned_worker_count(),
            1usize.min(max_bg),
            "2-item batch must spawn at most 1 background worker"
        );

        assert_eq!(pool.verify_batch(&tasks[..3]), vec![Ok(()), Ok(()), Ok(())]);
        assert_eq!(
            pool.spawned_worker_count(),
            2usize.min(max_bg),
            "3-item batch must spawn at most 2 background workers"
        );

        let all_res = pool.verify_batch(&tasks);
        assert_eq!(all_res, vec![Ok(()); tasks.len()]);
        assert_eq!(
            pool.spawned_worker_count(),
            (tasks.len() - 1).min(max_bg),
            "large batch must cap spawned workers at max_bg_workers"
        );
        // `pool` drops here and must cleanly shut down and join all spawned threads.
    }

    // Also confirm run_batch_with_scratch spawns lazily up to (batch.len - 1).min(max_bg).
    {
        let pool = VerifyWorkerPool::new(4);
        let max_bg = pool.worker_count().saturating_sub(1);
        assert_eq!(pool.spawned_worker_count(), 0);

        let out = pool.run_batch_with_scratch(&[10usize, 20usize], |&v, scratch| {
            assert!(scratch.is_ok());
            v * 2
        });
        assert_eq!(out, vec![20, 40]);
        assert_eq!(pool.spawned_worker_count(), 1usize.min(max_bg));
    }
}
