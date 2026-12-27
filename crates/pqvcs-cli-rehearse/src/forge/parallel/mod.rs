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
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let worker_count = items.len().min(max_workers.max(1));
    if worker_count <= 1 {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(op(item)?);
        }
        return Ok(out);
    }

    let env_snapshot = crate::env::snapshot_overrides();
    let next_index = AtomicUsize::new(0);

    let mut indexed_results: Vec<Option<Result<R, CliError>>> =
        (0..items.len()).map(|_| None).collect();
    let mut join_failed = false;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let env_snapshot_ref = &env_snapshot;
            let next_index_ref = &next_index;
            let op_ref = &op;
            handles.push(scope.spawn(move || {
                env_snapshot_ref.apply_scoped(|| {
                    let mut local: Vec<(usize, Result<R, CliError>)> = Vec::new();
                    loop {
                        let idx = next_index_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(idx) else {
                            break;
                        };
                        local.push((idx, op_ref(item)));
                    }
                    local
                })
            }));
        }

        for handle in handles {
            match handle.join() {
                Ok(batch) => {
                    for (idx, res) in batch {
                        if let Some(slot) = indexed_results.get_mut(idx) {
                            *slot = Some(res);
                        }
                    }
                }
                Err(_) => {
                    join_failed = true;
                }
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
