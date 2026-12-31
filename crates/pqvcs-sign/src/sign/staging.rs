//! Parallel batch staging, self-verification, and atomic placement helpers
//! for `pqvcs-sign sign`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use pqvcs_kernel::artifact::{
    verify_artifact_with_parsed_key, ArtifactDigest, ParsedVerifyKey, SignatureFile, VerifyScratch,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::{ArtifactError, SigError};
use pqvcs_keystore::SignerBackend;

use crate::error::ToolError;
use crate::keys::create_temp;
use crate::regular_file::{open_regular_file, read_signature_regular_file};
use crate::sign_plan::{build_claims, io_error, verify_options};
use crate::verify::lpt_order;

use super::tlog_batch::{
    join_pipelined_tlog_workers, spawn_pipelined_tlog_workers, PipelinedTlogJob, TlogPipeline,
    TlogSubmissionOutcome,
};
use super::{hash_algorithm_from_arg, BatchPlan, Plan, SignArgs};

/// A signed and verified temporary `.pqsig` file ready to be linked or renamed
/// into its final output path.
pub(super) struct StagedSignature {
    pub(super) tmp: PathBuf,
    pub(super) digest: String,
    pub(super) sig_bytes: Option<Vec<u8>>,
}

pub(super) type StageBatchOutput = (
    Vec<Result<StagedSignature, ToolError>>,
    Option<Vec<TlogSubmissionOutcome>>,
);

pub(super) fn cleanup_remaining_staged<'a>(
    iter: impl Iterator<
        Item = (
            (usize, &'a BatchPlan<'a>),
            Result<StagedSignature, ToolError>,
        ),
    >,
) {
    for (_, stage_result) in iter {
        if let Ok(item) = stage_result {
            let _ = fs::remove_file(&item.tmp);
        }
    }
}

pub(super) fn cleanup_staged_items(items: impl IntoIterator<Item = StagedSignature>) {
    for item in items {
        let _ = fs::remove_file(&item.tmp);
    }
}

pub(super) fn stage_batch(
    plans: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    tlog: Option<TlogPipeline<'_>>,
    defer_file_sync: bool,
) -> StageBatchOutput {
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(plans.len());
    stage_batch_with_workers(plans, key, parsed_key, args, tlog, defer_file_sync, workers)
}

fn stage_batch_with_workers(
    plans: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    tlog: Option<TlogPipeline<'_>>,
    defer_file_sync: bool,
    workers: usize,
) -> StageBatchOutput {
    if plans.is_empty() {
        return (Vec::new(), None);
    }
    let workers = workers.max(1).min(plans.len());
    if workers <= 1 && tlog.is_none() {
        let mut scratch = match VerifyScratch::new() {
            Ok(s) => s,
            Err(e) => {
                return (
                    plans
                        .iter()
                        .map(|_| Err(ToolError::Verify(ArtifactError::BadSignature(e.clone()))))
                        .collect(),
                    None,
                );
            }
        };
        let staged = plans
            .iter()
            .map(|bp| {
                stage_one(
                    &bp.plan,
                    key,
                    parsed_key,
                    &mut scratch,
                    args,
                    false,
                    defer_file_sync,
                )
            })
            .collect();
        return (staged, None);
    }
    let order = lpt_order(plans.iter().map(|bp| bp.size));
    let next = AtomicUsize::new(0);
    let (worker_results, tlog_outcomes) = std::thread::scope(|scope| {
        let (tlog_tx, tlog_handles) = match tlog {
            Some(pipeline) => {
                let (tx, handles) = spawn_pipelined_tlog_workers(scope, pipeline, plans.len());
                (Some(tx), Some(handles))
            }
            None => (None, None),
        };
        let handles: Vec<_> = (0..workers.saturating_sub(1))
            .map(|_| {
                let order = &order;
                let next = &next;
                let tx = tlog_tx.clone();
                scope.spawn(move || {
                    stage_worker(
                        plans,
                        order,
                        next,
                        key,
                        parsed_key,
                        args,
                        tx,
                        defer_file_sync,
                    )
                })
            })
            .collect();
        let mut all = Vec::with_capacity(workers);
        // Move the main thread's SyncSender into stage_worker so every sender
        // clone is dropped once staging workers finish, closing the channel.
        all.push(stage_worker(
            plans,
            &order,
            &next,
            key,
            parsed_key,
            args,
            tlog_tx,
            defer_file_sync,
        ));
        for handle in handles {
            match handle.join() {
                Ok(res) => all.push(res),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        let outcomes =
            tlog_handles.map(|handles| join_pipelined_tlog_workers(plans.len(), handles));
        (all, outcomes)
    });
    let mut slots: Vec<Option<Result<StagedSignature, ToolError>>> =
        std::iter::repeat_with(|| None).take(plans.len()).collect();
    for batch in worker_results {
        for (orig_idx, outcome) in batch {
            if let Some(slot) = slots.get_mut(orig_idx) {
                *slot = Some(outcome);
            }
        }
    }
    let staged = slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or(Err(ToolError::Verify(ArtifactError::BadSignature(
                SigError::Malformed,
            ))))
        })
        .collect();
    (staged, tlog_outcomes)
}

#[allow(clippy::too_many_arguments)]
fn stage_worker(
    plans: &[BatchPlan<'_>],
    order: &[usize],
    next: &AtomicUsize,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    args: &SignArgs,
    tlog_tx: Option<mpsc::SyncSender<PipelinedTlogJob>>,
    defer_file_sync: bool,
) -> Vec<(usize, Result<StagedSignature, ToolError>)> {
    let mut results = Vec::new();
    let retain_sig_bytes = tlog_tx.is_some();
    let mut scratch = match VerifyScratch::new() {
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
        let Some(bp) = plans.get(orig_idx) else {
            continue;
        };
        let mut outcome = stage_one(
            &bp.plan,
            key,
            parsed_key,
            &mut scratch,
            args,
            retain_sig_bytes,
            defer_file_sync,
        );
        if let (Some(tx), Ok(staged)) = (&tlog_tx, &mut outcome)
            && let Some(sig_bytes) = staged.sig_bytes.take()
        {
            let _ = tx.send(PipelinedTlogJob {
                orig_idx,
                sig_bytes,
            });
        }
        results.push((orig_idx, outcome));
    }
    results
}

fn stage_one(
    p: &Plan<'_>,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
    retain_sig_bytes: bool,
    defer_file_sync: bool,
) -> Result<StagedSignature, ToolError> {
    let mut input_file = open_regular_file(p.input)?;
    let (digest, length) = ArtifactDigest::of_reader(
        hash_algorithm_from_arg(args.hash),
        &mut BufReader::new(&mut input_file),
    )
    .map_err(|source| io_error(p.input, source))?;
    let rendered = digest.render();
    let claims = build_claims(p, args);
    let bytes = SignatureFile::sign_with(key.public_key(), digest, length, claims, |msg| {
        key.sign(msg)
    })?
    .encode()?;

    let mut prefix = OsString::from(".");
    prefix.push(p.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(&p.dir, &prefix, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    });
    // Only a file this call created is ever removed below.
    let file = file.map_err(|source| io_error(&tmp, source))?;
    let sig_bytes = match write_and_verify_staged(
        p,
        key,
        parsed_key,
        scratch,
        args,
        &bytes,
        &tmp,
        file,
        &mut input_file,
        retain_sig_bytes,
        defer_file_sync,
    ) {
        Ok(retained) => retained,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    Ok(StagedSignature {
        tmp,
        digest: rendered,
        sig_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_and_verify_staged(
    p: &Plan<'_>,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
    bytes: &[u8],
    tmp: &Path,
    mut file: File,
    input: &mut File,
    retain_sig_bytes: bool,
    defer_file_sync: bool,
) -> Result<Option<Vec<u8>>, ToolError> {
    let write_res = if defer_file_sync {
        file.write_all(bytes)
    } else {
        file.write_all(bytes).and_then(|()| file.sync_all())
    };
    write_res.map_err(|source| io_error(tmp, source))?;
    drop(file);

    // Verify the bytes as written to disk against a fresh artifact read
    // (Requirement 8.6), reusing the parsed key and worker scratch state.
    let written = read_signature_regular_file(tmp)?;
    let pins = [key.key_id()];
    let opts = verify_options(p, args, &pins);
    input.rewind().map_err(|source| io_error(p.input, source))?;
    verify_artifact_with_parsed_key(
        &written,
        &mut BufReader::new(input),
        &opts,
        parsed_key,
        scratch,
    )?;
    Ok(if retain_sig_bytes {
        Some(written)
    } else {
        None
    })
}

pub(super) fn place_staged(p: &Plan<'_>, force: bool, tmp: &Path) -> Result<(), ToolError> {
    if force {
        if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(tmp, &p.out) {
            let _ = fs::remove_file(tmp);
            return Err(io_error(&p.out, source));
        }
        Ok(())
    } else {
        let result = match fs::hard_link(tmp, &p.out) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(ToolError::OutputExists(p.out.clone()))
            }
            // shortcut: any other link failure after creating a file in the
            // same directory is taken as "no hard links here"; add a
            // reservation-file path if users hit it on real release dirs.
            Err(_) => Err(ToolError::NoHardLinks(p.out.clone())),
        };
        // Gone after a hard link or removes what a link failure left.
        let _ = fs::remove_file(tmp);
        result
    }
}
