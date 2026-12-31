//! Bounded parallel execution helper for independent forge CLI operations.
//!
//! Uses [`std::thread::scope`] with a small fixed worker cap so stacked PR/MR
//! workflows overlap subprocess and network round-trips without exceeding forge
//! secondary rate limits or adding external runtime dependencies.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::CliError;

#[cfg(test)]
mod tests;

/// Default maximum number of concurrent forge CLI subprocesses.
pub(crate) const DEFAULT_FORGE_CONCURRENCY: usize = 4;

/// Runs `op` across every element of `items` using at most `max_workers`
/// scoped OS threads, propagating thread-local test environment overrides via
/// [`crate::env::snapshot_overrides`] and returning results in deterministic
/// input index order.
///
/// When multiple invocations fail, returns the first error in input index order.
/// Worker panics or join errors are converted into [`CliError::Forge`] without
/// panicking.
pub(crate) fn run_bounded_parallel<T, R, F>(
    items: &[T],
    max_workers: usize,
    op: F,
) -> Result<Vec<R>, CliError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, CliError> + Sync,
{
    run_bounded_parallel_with_progress(items, max_workers, op, |_, _| {})
}

/// Variant of [`run_bounded_parallel`] that invokes `on_progress(completed, total)`
/// on the calling thread as each item finishes.
pub(crate) fn run_bounded_parallel_with_progress<T, R, F, P>(
    items: &[T],
    max_workers: usize,
    op: F,
    mut on_progress: P,
) -> Result<Vec<R>, CliError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> Result<R, CliError> + Sync,
    P: FnMut(u64, u64),
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
    let worker_count = items.len().min(max_workers.max(1));
    if worker_count <= 1 {
        let mut out = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            out.push(op(item)?);
            let done = u64::try_from(i.saturating_add(1)).unwrap_or(u64::MAX);
            on_progress(done, total);
        }
        return Ok(out);
    }

    let env_snapshot = crate::env::snapshot_overrides();
    let forge_hook_snapshot = crate::forge::runner::snapshot_test_hook();
    let next_index = AtomicUsize::new(0);

    let mut indexed_results: Vec<Option<Result<R, CliError>>> =
        (0..items.len()).map(|_| None).collect();
    let mut join_failed = false;

    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel::<(usize, Result<R, CliError>)>();
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let env_snapshot_ref = &env_snapshot;
            let forge_hook_snapshot_ref = &forge_hook_snapshot;
            let next_index_ref = &next_index;
            let op_ref = &op;
            let worker_tx = tx.clone();
            handles.push(scope.spawn(move || {
                env_snapshot_ref.apply_scoped(|| {
                    forge_hook_snapshot_ref.apply_scoped(|| loop {
                        let idx = next_index_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(idx) else {
                            break;
                        };
                        let res = op_ref(item);
                        let _ = worker_tx.send((idx, res));
                    })
                })
            }));
        }
        drop(tx);

        let mut completed: u64 = 0;
        for (idx, res) in rx {
            if let Some(slot) = indexed_results.get_mut(idx) {
                *slot = Some(res);
            }
            completed = completed.saturating_add(1);
            on_progress(completed, total);
        }

        for handle in handles {
            if handle.join().is_err() {
                join_failed = true;
            }
        }
    });

    let mut out = Vec::with_capacity(items.len());
    for slot in indexed_results {
        match slot {
            Some(Ok(value)) => out.push(value),
            Some(Err(err)) => return Err(err),
            None => {
                return Err(CliError::Forge(if join_failed {
                    "parallel forge worker terminated unexpectedly".to_owned()
                } else {
                    "parallel forge worker did not produce a result".to_owned()
                }));
            }
        }
    }
    Ok(out)
}
