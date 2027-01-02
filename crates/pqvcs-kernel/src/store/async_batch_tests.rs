use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::store::{StoreBatchPool, PARALLEL_MIN_BYTES};

#[test]
fn submit_owned_executes_in_parallel_and_returns_state() {
    let pool = StoreBatchPool::with_exact_workers(4);
    let state: Vec<usize> = (0..32).collect();
    let handle = pool.submit_owned(state, 32, PARALLEL_MIN_BYTES, |s, idx| Ok(s[idx] * 3));
    let (returned_state, out) = handle.finish().unwrap();
    assert_eq!(returned_state.len(), 32);
    assert_eq!(out, (0..32).map(|i| i * 3).collect::<Vec<_>>());
}

#[test]
fn submit_owned_inline_fallback_for_single_worker() {
    let pool = StoreBatchPool::with_exact_workers(1);
    let handle = pool.submit_owned(vec![10usize, 20, 30], 3, PARALLEL_MIN_BYTES, |s, i| {
        Ok(s[i] + 1)
    });
    assert_eq!(pool.active_workers(), 0);
    let (state, out) = handle.finish().unwrap();
    assert_eq!(state, vec![10, 20, 30]);
    assert_eq!(out, vec![11, 21, 31]);
}

#[test]
fn submit_owned_drop_cancels_and_joins_in_flight_workers() {
    let pool = StoreBatchPool::with_exact_workers(4);
    let active = Arc::new(AtomicUsize::new(0));
    let active_clone = Arc::clone(&active);
    let handle = pool.submit_owned(active_clone, 64, PARALLEL_MIN_BYTES, |counter, _| {
        counter.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(2));
        counter.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    });
    std::thread::sleep(Duration::from_millis(1));
    drop(handle);
    assert_eq!(
        active.load(Ordering::SeqCst),
        0,
        "all background workers must have exited before AsyncBatchHandle::drop returns"
    );
}

#[test]
fn submit_owned_reports_lowest_index_error_and_handles_panic() {
    let pool = StoreBatchPool::with_exact_workers(4);
    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &5usize.to_be_bytes());
    let handle = pool.submit_owned((), 32, PARALLEL_MIN_BYTES, |(), idx| {
        if idx == 5 || idx == 17 {
            return Err(KernelError::NotFound(ObjectId::of_encoded(
                HashAlgorithm::Sha384,
                &idx.to_be_bytes(),
            )));
        }
        Ok(idx)
    });
    let err = handle.finish().unwrap_err();
    assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));

    let panic_handle = pool.submit_owned((), 16, PARALLEL_MIN_BYTES, |(), idx| {
        if idx == 3 {
            panic!("boom");
        }
        Ok(idx)
    });
    assert!(matches!(panic_handle.finish(), Err(KernelError::Io(_))));
}

#[test]
fn scope_submit_borrows_stack_slices_and_closure() {
    let pool = StoreBatchPool::with_exact_workers(4);
    let payloads: Vec<Vec<u8>> = (0..32usize)
        .map(|i| vec![u8::try_from(i).unwrap_or(0); 8 << 10])
        .collect();
    let factor: usize = 7;

    let (out_a, out_b) = pool.scope(|scope| {
        let win_a: Vec<&[u8]> = payloads[..16].iter().map(Vec::as_slice).collect();
        let win_b: Vec<&[u8]> = payloads[16..].iter().map(Vec::as_slice).collect();
        let factor_ref = &factor;

        let handle_a = scope.submit(win_a, 16, PARALLEL_MIN_BYTES, move |slices, idx| {
            let first = slices
                .get(idx)
                .and_then(|s| s.first())
                .copied()
                .unwrap_or(0);
            Ok(usize::from(first).saturating_mul(*factor_ref))
        });
        let handle_b = scope.submit(win_b, 16, PARALLEL_MIN_BYTES, move |slices, idx| {
            let first = slices
                .get(idx)
                .and_then(|s| s.first())
                .copied()
                .unwrap_or(0);
            Ok(usize::from(first).saturating_mul(*factor_ref))
        });

        let (ret_a, res_a) = handle_a.finish().unwrap();
        let (ret_b, res_b) = handle_b.finish().unwrap();
        assert_eq!(ret_a.len(), 16);
        assert_eq!(ret_b.len(), 16);
        (res_a, res_b)
    });

    assert_eq!(out_a, (0..16).map(|i| i * 7).collect::<Vec<_>>());
    assert_eq!(out_b, (16..32).map(|i| i * 7).collect::<Vec<_>>());
}

#[test]
fn scope_inline_fallback_for_single_worker() {
    let pool = StoreBatchPool::with_exact_workers(1);
    let data = [10usize, 20, 30];
    let out = pool.scope(|scope| {
        let handle = scope.submit(&data[..], 3, PARALLEL_MIN_BYTES, |s, i| {
            Ok(s.get(i).copied().unwrap_or(0).saturating_add(1))
        });
        assert_eq!(pool.active_workers(), 0);
        let (_, res) = handle.finish().unwrap();
        res
    });
    assert_eq!(out, vec![11, 21, 31]);
}

#[test]
fn scope_drop_and_forget_join_in_flight_workers_before_scope_exit() {
    let pool = StoreBatchPool::with_exact_workers(4);

    // 1. Dropping a ScopedBatchHandle cancels and joins in-flight workers.
    let drop_active = AtomicUsize::new(0);
    pool.scope(|scope| {
        let counter = &drop_active;
        let handle = scope.submit((), 64, PARALLEL_MIN_BYTES, move |(), _| {
            counter.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(2));
            counter.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        });
        std::thread::sleep(Duration::from_millis(1));
        drop(handle);
        assert_eq!(
            drop_active.load(Ordering::SeqCst),
            0,
            "all background workers must exit before ScopedBatchHandle::drop returns"
        );
    });

    // 2. Leaking a ScopedBatchHandle via mem::forget still joins all workers
    //    on scope exit before stack-borrowed state goes out of scope.
    let leak_active = AtomicUsize::new(0);
    let leak_started = AtomicUsize::new(0);
    let stack_buf = vec![0x5Au8; 4096];
    pool.scope(|scope| {
        let active_ref = &leak_active;
        let started_ref = &leak_started;
        let buf_ref = stack_buf.as_slice();
        let handle = scope.submit(buf_ref, 64, PARALLEL_MIN_BYTES, move |buf, idx| {
            started_ref.fetch_add(1, Ordering::SeqCst);
            active_ref.fetch_add(1, Ordering::SeqCst);
            let _byte = buf.get(idx % buf.len()).copied().unwrap_or(0);
            std::thread::sleep(Duration::from_millis(3));
            active_ref.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        });
        std::thread::sleep(Duration::from_millis(2));
        std::mem::forget(handle);
    });
    assert_eq!(
        leak_active.load(Ordering::SeqCst),
        0,
        "ScopeActiveGuard must join leaked batch handles before scope returns"
    );
    assert!(
        leak_started.load(Ordering::SeqCst) > 0,
        "expected background workers to start executing the leaked batch"
    );
}

#[test]
fn scope_reports_lowest_index_error_and_handles_panic() {
    let pool = StoreBatchPool::with_exact_workers(4);
    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &5usize.to_be_bytes());

    pool.scope(|scope| {
        let handle = scope.submit((), 32, PARALLEL_MIN_BYTES, |(), idx| {
            if idx == 5 || idx == 17 {
                return Err(KernelError::NotFound(ObjectId::of_encoded(
                    HashAlgorithm::Sha384,
                    &idx.to_be_bytes(),
                )));
            }
            Ok(idx)
        });
        let err = handle.finish().unwrap_err();
        assert!(matches!(err, KernelError::NotFound(ref id) if *id == expected));

        let panic_handle = scope.submit((), 16, PARALLEL_MIN_BYTES, |(), idx| {
            if idx == 3 {
                panic!("scoped boom");
            }
            Ok(idx)
        });
        assert!(matches!(panic_handle.finish(), Err(KernelError::Io(_))));
    });
}
