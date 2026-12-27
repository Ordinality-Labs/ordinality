//! Multi-file batch verification worker scheduling and execution.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::artifact::{ArtifactVerifier, ArtifactVerifyScratch};
use pqvcs_kernel::{ArtifactError, SigError};

use crate::error::ToolError;

use super::{
    available_parallelism, lpt_order, verify_one_with, FileVerifyOutcome, VerifyArgs,
    VerifyContext, PARALLEL_BATCH_THRESHOLD,
};

/// Selects the worker count for multi-file batch verification, falling back to
/// inline sequential execution for small batches or single-core hosts.
pub(super) fn batch_worker_count(file_count: usize) -> usize {
    if file_count < PARALLEL_BATCH_THRESHOLD {
        return 1;
    }
    available_parallelism().min(file_count)
}

fn verify_batch_chunk(
    verifier: &ArtifactVerifier,
    files: &[PathBuf],
    ctx: &VerifyContext,
    args: &VerifyArgs,
    out: &mut [Option<FileVerifyOutcome>],
) {
    let mut scratch = match ArtifactVerifyScratch::new() {
        Ok(s) => s,
        Err(e) => {
            for slot in out {
                *slot = Some(Err(ToolError::Verify(ArtifactError::BadSignature(
                    e.clone(),
                ))));
            }
            return;
        }
    };
    for (input, slot) in files.iter().zip(out.iter_mut()) {
        *slot = Some(verify_one_with(
            input,
            ctx,
            args,
            verifier,
            &mut scratch,
            true,
        ));
    }
}

/// Best-effort regular-file size hint for LPT batch scheduling.
///
/// Uses [`std::fs::symlink_metadata`] so symlinks are never followed during
/// scheduling; missing, non-regular, or unreadable paths fall back to `0` so
/// `open_regular_file` remains the authoritative check.
pub(super) fn size_hint(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map_or(0, |meta| meta.len())
}

fn verify_batch_worker(
    verifier: &ArtifactVerifier,
    files: &[PathBuf],
    order: &[usize],
    next: &AtomicUsize,
    ctx: &VerifyContext,
    args: &VerifyArgs,
) -> Vec<(usize, FileVerifyOutcome)> {
    let mut results = Vec::new();
    let mut scratch = match ArtifactVerifyScratch::new() {
        Ok(s) => s,
        Err(e) => {
            loop {
                let pos = next.fetch_add(1, Ordering::Relaxed);
                let Some(&orig_idx) = order.get(pos) else {
                    break;
                };
                results.push((
                    orig_idx,
                    Err(ToolError::Verify(ArtifactError::BadSignature(e.clone()))),
                ));
            }
            return results;
        }
    };
    loop {
        let pos = next.fetch_add(1, Ordering::Relaxed);
        let Some(&orig_idx) = order.get(pos) else {
            break;
        };
        let Some(input) = files.get(orig_idx) else {
            continue;
        };
        results.push((
            orig_idx,
            verify_one_with(input, ctx, args, verifier, &mut scratch, false),
        ));
    }
    results
}

/// Verifies `files` using `workers` threads (inline when `workers <= 1`),
/// returning per-file outcomes in exact input argument order without writing
/// to stdout or stderr from worker threads.
pub(super) fn verify_batch_with_workers(
    files: &[PathBuf],
    ctx: &VerifyContext,
    args: &VerifyArgs,
    workers: usize,
) -> Vec<FileVerifyOutcome> {
    if files.is_empty() {
        return Vec::new();
    }
    let verifier = ArtifactVerifier::new();
    let mut slots: Vec<Option<FileVerifyOutcome>> =
        std::iter::repeat_with(|| None).take(files.len()).collect();
    let workers = workers.max(1).min(files.len());
    if workers <= 1 {
        verify_batch_chunk(&verifier, files, ctx, args, &mut slots);
    } else {
        let order = lpt_order(files.iter().map(|p| size_hint(p)));
        let next = AtomicUsize::new(0);
        let worker_results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers.saturating_sub(1))
                .map(|_| {
                    let verifier = &verifier;
                    let order = &order;
                    let next = &next;
                    scope
                        .spawn(move || verify_batch_worker(verifier, files, order, next, ctx, args))
                })
                .collect();
            let mut all = Vec::with_capacity(workers);
            all.push(verify_batch_worker(
                &verifier, files, &order, &next, ctx, args,
            ));
            for handle in handles {
                match handle.join() {
                    Ok(res) => all.push(res),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            all
        });
        for batch in worker_results {
            for (orig_idx, outcome) in batch {
                if let Some(slot) = slots.get_mut(orig_idx) {
                    *slot = Some(outcome);
                }
            }
        }
    }
    slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or(Err(ToolError::Verify(ArtifactError::BadSignature(
                SigError::Malformed,
            ))))
        })
        .collect()
}
