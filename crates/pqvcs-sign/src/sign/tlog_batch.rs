//! Parallel transparency log submission and deduplicated directory flushing
//! for `pqvcs-sign sign`.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use crate::error::ToolError;
use crate::output::{BatchOut, OutputMode};
use crate::tlog::{
    default_tlog_proof_path, stage_tlog_proof_nosync, submit_statement_to_tlog,
    write_tlog_proof_atomic_nosync, SubmittedTlogProof, TlogSubmissionContext, VerifiedTlogProof,
    TLOG_URL_VAR,
};

use super::{sync, sync_dir_for_publish, SignArgs};

/// Maximum concurrent transparency log submission workers.
const MAX_TLOG_WORKERS: usize = 8;

/// Verified `.pqsig` payload retained in memory for transparency log submission.
pub(super) struct TlogItem<'a> {
    pub(super) sig_path: &'a Path,
    pub(super) dir: &'a Path,
    pub(super) canonical_dir: &'a Path,
    pub(super) sig_bytes: Vec<u8>,
}

/// Output locations for publishing a verified transparency log proof sidecar.
pub(super) struct TlogPublishTarget<'a> {
    pub(super) sig_path: &'a Path,
    pub(super) dir: &'a Path,
    pub(super) canonical_dir: &'a Path,
}

/// In-memory outcome of submitting one `.pqsig` statement to a transparency log
/// and verifying its inclusion proof and signed checkpoint.
pub(super) type TlogSubmissionOutcome = Result<SubmittedTlogProof, ToolError>;

/// Configuration for pipelined transparency log submission during batch staging.
#[derive(Clone, Copy)]
pub(super) struct TlogPipeline<'a> {
    pub(super) url: &'a str,
    pub(super) ca_bundle: Option<&'a Path>,
    pub(super) ctx: &'a TlogSubmissionContext,
}

/// Verified `.pqsig` payload handed from a staging worker to a transparency log
/// submission worker over the bounded pipeline channel.
pub(super) struct PipelinedTlogJob {
    pub(super) orig_idx: usize,
    pub(super) sig_bytes: Vec<u8>,
}

pub(super) fn resolve_tlog_url(
    args: &SignArgs,
    env: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<String>, ToolError> {
    if let Some(url) = &args.tlog_url {
        return Ok(Some(url.clone()));
    }
    match env(TLOG_URL_VAR).filter(|v| !v.is_empty()) {
        Some(v) => v
            .into_string()
            .map(Some)
            .map_err(|_| ToolError::TlogVerification(format!("{TLOG_URL_VAR} is not valid UTF-8"))),
        None => Ok(None),
    }
}

fn tlog_worker_count(item_count: usize) -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_TLOG_WORKERS)
        .min(item_count)
        .max(1)
}

fn run_pipelined_tlog_worker(
    pipeline: TlogPipeline<'_>,
    rx: &Mutex<mpsc::Receiver<PipelinedTlogJob>>,
) -> Vec<(usize, TlogSubmissionOutcome)> {
    let mut local = Vec::new();
    loop {
        let job = {
            let Ok(guard) = rx.lock() else {
                break;
            };
            match guard.recv() {
                Ok(job) => job,
                Err(_) => break,
            }
        };
        let outcome = submit_statement_to_tlog(
            pipeline.url,
            &job.sig_bytes,
            pipeline.ca_bundle,
            pipeline.ctx,
        );
        local.push((job.orig_idx, outcome));
    }
    local
}

pub(super) type TlogWorkerHandle<'scope> =
    std::thread::ScopedJoinHandle<'scope, Vec<(usize, TlogSubmissionOutcome)>>;

pub(super) fn spawn_pipelined_tlog_workers<'scope, 'env>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    pipeline: TlogPipeline<'env>,
    item_count: usize,
) -> (
    mpsc::SyncSender<PipelinedTlogJob>,
    Vec<TlogWorkerHandle<'scope>>,
) {
    let tlog_workers = tlog_worker_count(item_count);
    let (tx, rx) = mpsc::sync_channel::<PipelinedTlogJob>(tlog_workers.saturating_mul(2));
    let rx = Arc::new(Mutex::new(rx));
    let handles = (0..tlog_workers)
        .map(|_| {
            let rx = Arc::clone(&rx);
            scope.spawn(move || run_pipelined_tlog_worker(pipeline, &rx))
        })
        .collect();
    drop(rx);
    (tx, handles)
}

pub(super) fn join_pipelined_tlog_workers(
    total: usize,
    handles: Vec<TlogWorkerHandle<'_>>,
) -> Vec<TlogSubmissionOutcome> {
    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        match handle.join() {
            Ok(res) => results.push(res),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
    collect_tlog_outcomes(total, results)
}

fn collect_tlog_outcomes(
    total: usize,
    worker_results: Vec<Vec<(usize, TlogSubmissionOutcome)>>,
) -> Vec<TlogSubmissionOutcome> {
    let mut slots: Vec<Option<TlogSubmissionOutcome>> =
        std::iter::repeat_with(|| None).take(total).collect();
    for batch in worker_results {
        for (idx, outcome) in batch {
            if let Some(slot) = slots.get_mut(idx) {
                *slot = Some(outcome);
            }
        }
    }
    slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or_else(|| {
                Err(ToolError::TlogVerification(
                    "tlog worker did not produce a result".to_owned(),
                ))
            })
        })
        .collect()
}

pub(super) fn publish_tlog_outcomes<'a>(
    targets: impl IntoIterator<Item = TlogPublishTarget<'a>>,
    outcomes: Vec<TlogSubmissionOutcome>,
    mode: OutputMode,
    out: &mut BatchOut,
) -> Result<(), ToolError> {
    if outcomes.len() <= 1 {
        return publish_tlog_outcomes_single(targets, outcomes, mode, out);
    }

    struct StagedProof<'a> {
        target: TlogPublishTarget<'a>,
        proof_path: PathBuf,
        tmp: PathBuf,
        verified: VerifiedTlogProof,
    }
    struct TlogDirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_proof: PathBuf,
    }

    let mut staged: Vec<StagedProof<'a>> = Vec::with_capacity(outcomes.len());
    let mut first_err: Option<ToolError> = None;

    for (target, outcome) in targets.into_iter().zip(outcomes) {
        match outcome {
            Ok(submitted) => {
                let proof_path = default_tlog_proof_path(target.sig_path);
                match stage_tlog_proof_nosync(&proof_path, &submitted.proof_json) {
                    Ok(tmp) => staged.push(StagedProof {
                        target,
                        proof_path,
                        tmp,
                        verified: submitted.verified,
                    }),
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    // Phase 1: flush all staged proof temporary files via mount-grouped Linux
    // syncfs(2) (with bounded-parallel sync_all fallback on ENOSYS/EPERM or
    // non-Linux) before renaming any proof into place.
    let mut syncfs_supported = sync::use_linux_syncfs(staged.len());
    if !staged.is_empty() {
        let phase1_items: Vec<(&Path, &Path)> = staged
            .iter()
            .map(|item| (item.target.dir, item.tmp.as_path()))
            .collect();
        match sync::sync_staged_files_phase1(&phase1_items, syncfs_supported) {
            Ok(used_syncfs) => {
                syncfs_supported = used_syncfs;
            }
            Err((_, path, source)) => {
                for item in staged {
                    let _ = fs::remove_file(&item.tmp);
                }
                return Err(first_err.unwrap_or(ToolError::Io { path, source }));
            }
        }
    }

    let mut dir_groups: Vec<TlogDirGroup<'_>> = Vec::new();
    let mut succeeded: Vec<(PathBuf, VerifiedTlogProof)> = Vec::with_capacity(staged.len());
    for item in staged {
        match pqvcs_kernel::atomic_rename::rename_with_retry(&item.tmp, &item.proof_path) {
            Ok(()) => {
                if !dir_groups
                    .iter()
                    .any(|g| g.canonical_dir == item.target.canonical_dir)
                {
                    dir_groups.push(TlogDirGroup {
                        canonical_dir: item.target.canonical_dir,
                        dir: item.target.dir,
                        first_proof: item.proof_path.clone(),
                    });
                }
                succeeded.push((item.proof_path, item.verified));
            }
            Err(source) => {
                let _ = fs::remove_file(&item.tmp);
                if first_err.is_none() {
                    first_err = Some(ToolError::Io {
                        path: item.proof_path,
                        source,
                    });
                }
            }
        }
    }

    // Phase 2: check thread-local DIR_SYNC_FAULTS on the main thread first,
    // then flush remaining mounts with syncfs(2) or bounded-parallel sync_dir.
    let dir_paths: Vec<&Path> = dir_groups.iter().map(|g| g.dir).collect();
    let try_phase2_syncfs = syncfs_supported && sync::use_linux_syncfs(succeeded.len());
    let dir_errors = sync::sync_published_dirs_phase2(&dir_paths, try_phase2_syncfs);

    let mut first_sync_err: Option<ToolError> = None;
    for (group, err) in dir_groups.iter().zip(dir_errors) {
        if let Some(source) = err
            && first_sync_err.is_none()
        {
            first_sync_err = Some(ToolError::PublicationUncertain {
                path: group.first_proof.clone(),
                source,
            });
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    if let Some(err) = first_sync_err {
        return Err(err);
    }

    emit_published_tlog_lines(mode, out, succeeded);
    Ok(())
}

fn publish_tlog_outcomes_single<'a>(
    targets: impl IntoIterator<Item = TlogPublishTarget<'a>>,
    outcomes: Vec<TlogSubmissionOutcome>,
    mode: OutputMode,
    out: &mut BatchOut,
) -> Result<(), ToolError> {
    struct TlogDirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_proof: PathBuf,
    }

    let mut dir_groups: Vec<TlogDirGroup<'_>> = Vec::new();
    let mut succeeded: Vec<(PathBuf, VerifiedTlogProof)> = Vec::with_capacity(outcomes.len());
    let mut first_err: Option<ToolError> = None;

    for (target, outcome) in targets.into_iter().zip(outcomes) {
        match outcome {
            Ok(submitted) => {
                let proof_path = default_tlog_proof_path(target.sig_path);
                match write_tlog_proof_atomic_nosync(&proof_path, &submitted.proof_json) {
                    Ok(()) => {
                        if !dir_groups
                            .iter()
                            .any(|g| g.canonical_dir == target.canonical_dir)
                        {
                            dir_groups.push(TlogDirGroup {
                                canonical_dir: target.canonical_dir,
                                dir: target.dir,
                                first_proof: proof_path.clone(),
                            });
                        }
                        succeeded.push((proof_path, submitted.verified));
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }

    let mut first_sync_err: Option<ToolError> = None;
    for group in &dir_groups {
        if let Err(source) = sync_dir_for_publish(group.dir)
            && first_sync_err.is_none()
        {
            first_sync_err = Some(ToolError::PublicationUncertain {
                path: group.first_proof.clone(),
                source,
            });
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }
    if let Some(err) = first_sync_err {
        return Err(err);
    }

    emit_published_tlog_lines(mode, out, succeeded);
    Ok(())
}

fn emit_published_tlog_lines(
    mode: OutputMode,
    out: &mut BatchOut,
    succeeded: Vec<(PathBuf, VerifiedTlogProof)>,
) {
    if mode.is_human() {
        let style = mode.stdout_style();
        for (proof_path, verified) in succeeded {
            out.line(format_args!(
                "  {} {} (index {}, tree_size {})",
                style.label("tlog"),
                proof_path.display(),
                verified.log_index,
                verified.tree_size
            ));
        }
    }
}

pub(super) fn submit_and_publish_tlog_batch(
    url: &str,
    items: &[TlogItem<'_>],
    ca_bundle: Option<&Path>,
    mode: OutputMode,
    out: &mut BatchOut,
) -> Result<(), ToolError> {
    if items.is_empty() {
        return Ok(());
    }
    let workers = tlog_worker_count(items.len());
    let ctx = TlogSubmissionContext::default();

    let outcomes: Vec<TlogSubmissionOutcome> = if workers <= 1 {
        items
            .iter()
            .map(|item| submit_statement_to_tlog(url, &item.sig_bytes, ca_bundle, &ctx))
            .collect()
    } else {
        let next = AtomicUsize::new(0);
        let ctx_ref = &ctx;
        let worker_results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers.saturating_sub(1))
                .map(|_| {
                    let next = &next;
                    scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            let Some(item) = items.get(idx) else {
                                break;
                            };
                            local.push((
                                idx,
                                submit_statement_to_tlog(url, &item.sig_bytes, ca_bundle, ctx_ref),
                            ));
                        }
                        local
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(workers);
            let mut local = Vec::new();
            loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(idx) else {
                    break;
                };
                local.push((
                    idx,
                    submit_statement_to_tlog(url, &item.sig_bytes, ca_bundle, ctx_ref),
                ));
            }
            all.push(local);
            for handle in handles {
                match handle.join() {
                    Ok(res) => all.push(res),
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            }
            all
        });
        collect_tlog_outcomes(items.len(), worker_results)
    };

    publish_tlog_outcomes(
        items.iter().map(|item| TlogPublishTarget {
            sig_path: item.sig_path,
            dir: item.dir,
            canonical_dir: item.canonical_dir,
        }),
        outcomes,
        mode,
        out,
    )
}
