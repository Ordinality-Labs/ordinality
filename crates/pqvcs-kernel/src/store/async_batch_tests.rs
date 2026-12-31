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
