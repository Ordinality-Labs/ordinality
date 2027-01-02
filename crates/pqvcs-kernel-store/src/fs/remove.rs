//! Bounded shard-parallel loose object removal for [`super::FsStore`].
//!
//! Small batches (`<= REMOVE_INLINE_THRESHOLD`) run inline on the calling
//! thread to avoid bucketing and thread-spawn overhead. Larger batches are
//! partitioned by shard prefix byte across bounded [`std::thread::scope`]
//! workers so `symlink_metadata`, `fs::remove_file`, and empty shard directory
//! pruning execute concurrently across disjoint shard directories without
//! cross-worker directory lock contention.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;

use super::{loose_counter, CleanupStats, FsStore};

/// Maximum number of object IDs removed inline on the calling thread before
/// partitioning across bounded worker threads.
const REMOVE_INLINE_THRESHOLD: usize = 32;

/// Upper bound on concurrent loose-object removal workers.
const MAX_REMOVE_WORKERS: usize = 8;

#[derive(Default)]
struct RemoveOutcome {
    stats: CleanupStats,
    matching_removed: u64,
    matching_bytes_removed: u64,
    touched_dirs: HashSet<PathBuf>,
}

impl RemoveOutcome {
    fn merge(&mut self, other: Self) {
        self.stats.files_removed = self
            .stats
            .files_removed
            .saturating_add(other.stats.files_removed);
        self.stats.bytes_removed = self
            .stats
            .bytes_removed
            .saturating_add(other.stats.bytes_removed);
        self.matching_removed = self.matching_removed.saturating_add(other.matching_removed);
        self.matching_bytes_removed = self
            .matching_bytes_removed
            .saturating_add(other.matching_bytes_removed);
    }

    fn prune_empty_dirs(&mut self) {
        for dir in self.touched_dirs.drain() {
            let _ = fs::remove_dir(&dir);
        }
    }
}

fn max_remove_workers() -> usize {
    std::thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .clamp(1, MAX_REMOVE_WORKERS)
}

fn remove_one_loose_object(
    store: &FsStore,
    id: &ObjectId,
    outcome: &mut RemoveOutcome,
) -> Result<(), KernelError> {
    let path = store.object_path(id);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Ok(());
    }
    let len = meta.len();
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    outcome.stats.files_removed = outcome.stats.files_removed.saturating_add(1);
    outcome.stats.bytes_removed = outcome.stats.bytes_removed.saturating_add(len);
    if id.alg() == store.alg {
        outcome.matching_removed = outcome.matching_removed.saturating_add(1);
        outcome.matching_bytes_removed = outcome.matching_bytes_removed.saturating_add(len);
    }
    if let Some(parent) = path.parent() {
        outcome.touched_dirs.insert(parent.to_path_buf());
    }
    Ok(())
}

fn remove_inline(store: &FsStore, ids: &[ObjectId]) -> Result<RemoveOutcome, KernelError> {
    let mut outcome = RemoveOutcome::default();
    for id in ids {
        remove_one_loose_object(store, id, &mut outcome)?;
    }
    outcome.prune_empty_dirs();
    Ok(outcome)
}

fn remove_bucket(
    store: &FsStore,
    bucket: &[&ObjectId],
    aborted: &AtomicBool,
) -> Result<RemoveOutcome, KernelError> {
    let mut outcome = RemoveOutcome::default();
    for id in bucket {
        if aborted.load(Ordering::Relaxed) {
            return Ok(outcome);
        }
        if let Err(err) = remove_one_loose_object(store, id, &mut outcome) {
            aborted.store(true, Ordering::Relaxed);
            return Err(err);
        }
    }
    if !aborted.load(Ordering::Relaxed) {
        outcome.prune_empty_dirs();
    }
    Ok(outcome)
}

pub(super) fn remove_loose_objects(
    store: &FsStore,
    ids: &[ObjectId],
) -> Result<CleanupStats, KernelError> {
    let outcome = if ids.len() <= REMOVE_INLINE_THRESHOLD {
        remove_inline(store, ids)?
    } else {
        let max_workers = max_remove_workers();
        if max_workers <= 1 {
            remove_inline(store, ids)?
        } else {
            remove_parallel(store, ids, max_workers)?
        }
    };

    loose_counter::record_loose_objects_removed(
        &store.root,
        store.alg,
        outcome.matching_removed,
        outcome.matching_bytes_removed,
    );
    Ok(outcome.stats)
}

fn remove_parallel(
    store: &FsStore,
    ids: &[ObjectId],
    max_workers: usize,
) -> Result<RemoveOutcome, KernelError> {
    let mut buckets: Vec<Vec<&ObjectId>> = (0..max_workers).map(|_| Vec::new()).collect();
    for id in ids {
        let shard = usize::from(id.digest().first().copied().unwrap_or(0));
        let idx = shard.checked_rem(max_workers).unwrap_or(0);
        if let Some(bucket) = buckets.get_mut(idx) {
            bucket.push(id);
        }
    }
    buckets.retain(|bucket| !bucket.is_empty());

    let Some((first_bucket, rest_buckets)) = buckets.split_first() else {
        return Ok(RemoveOutcome::default());
    };
    if rest_buckets.is_empty() {
        let aborted = AtomicBool::new(false);
        return remove_bucket(store, first_bucket, &aborted);
    }

    let aborted = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(rest_buckets.len());
        for bucket in rest_buckets {
            let aborted = &aborted;
            handles.push(scope.spawn(move || remove_bucket(store, bucket, aborted)));
        }

        let mut total = RemoveOutcome::default();
        let mut first_err: Option<KernelError> = None;

        match remove_bucket(store, first_bucket, &aborted) {
            Ok(outcome) => total.merge(outcome),
            Err(err) => first_err = Some(err),
        }

        for handle in handles {
            match handle.join() {
                Ok(Ok(outcome)) => total.merge(outcome),
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err =
                            Some(io::Error::other("loose object removal worker panicked").into());
                    }
                }
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(total),
        }
    })
}
