use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;

#[test]
fn preserves_input_order_and_respects_concurrency_bound() {
    let active = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let inputs: Vec<usize> = (0..10).collect();

    let results = run_bounded_parallel(&inputs, 3, |&n| {
        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(cur, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(15));
        active.fetch_sub(1, Ordering::SeqCst);
        Ok(n * 10)
    })
    .unwrap();

    assert_eq!(results, vec![0, 10, 20, 30, 40, 50, 60, 70, 80, 90]);
    assert!(
        peak.load(Ordering::SeqCst) <= 3,
        "peak concurrency exceeded cap: {}",
        peak.load(Ordering::SeqCst)
    );
    assert!(
        peak.load(Ordering::SeqCst) >= 2,
        "expected parallel overlap across workers"
    );
}

#[test]
fn returns_first_error_in_deterministic_input_order() {
    let inputs = vec![0usize, 1, 2, 3, 4];
    let err = run_bounded_parallel(&inputs, 4, |&n| {
        // Make index 1 fail slower than index 3 so completion order differs from input order.
        if n == 1 {
            std::thread::sleep(Duration::from_millis(40));
            return Err(CliError::Forge("error-1".to_owned()));
        }
        if n == 3 {
            return Err(CliError::Forge("error-3".to_owned()));
        }
        Ok(n)
    })
    .unwrap_err();

    match err {
        CliError::Forge(msg) => assert_eq!(msg, "error-1"),
        other => panic!("unexpected error variant: {other:?}"),
    }
}

#[test]
fn propagates_thread_local_env_overrides_to_worker_threads() {
    const KEY: &str = "ORD_TEST_FORGE_PARALLEL_ENV";
    let mut guard = pqvcs_cli_core::env::EnvGuard::new();
    guard.set(KEY, "propagated-value");

    let inputs = vec![1usize, 2, 3, 4, 5];
    let values =
        run_bounded_parallel(&inputs, 4, |_| Ok(crate::env::var(KEY).unwrap_or_default())).unwrap();

    assert_eq!(values, vec!["propagated-value"; 5]);
    drop(guard);
}

#[test]
fn handles_empty_and_single_item_inputs() {
    let empty: Vec<usize> = Vec::new();
    assert_eq!(
        run_bounded_parallel(&empty, 4, |&n| Ok(n)).unwrap(),
        Vec::<usize>::new()
    );
    let single = vec![42usize];
    assert_eq!(
        run_bounded_parallel(&single, 4, |&n| Ok(n + 1)).unwrap(),
        vec![43]
    );
}

#[test]
fn reports_incremental_progress_counts_for_single_and_parallel_runs() {
    let mut single_updates = Vec::new();
    let single = vec![7usize];
    let out = run_bounded_parallel_with_progress(
        &single,
        4,
        |&n| Ok(n * 2),
        |done, total| single_updates.push((done, total)),
    )
    .unwrap();
    assert_eq!(out, vec![14]);
    assert_eq!(single_updates, vec![(1, 1)]);

    let mut parallel_updates = Vec::new();
    let inputs: Vec<usize> = (0..6).collect();
    let results = run_bounded_parallel_with_progress(
        &inputs,
        3,
        |&n| Ok(n + 1),
        |done, total| parallel_updates.push((done, total)),
    )
    .unwrap();
    assert_eq!(results, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
        parallel_updates,
        vec![(1, 6), (2, 6), (3, 6), (4, 6), (5, 6), (6, 6)]
    );
}
