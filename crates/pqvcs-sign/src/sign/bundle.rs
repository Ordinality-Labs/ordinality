//! Single-file and parallel batch `.pqbundle` signing pipeline for
//! `pqvcs-sign sign --bundle`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};

use pqvcs_kernel::artifact::{
    verify_artifact_with_parsed_key, ArtifactDigest, ParsedVerifyKey, SignatureFile, VerifyScratch,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::{ArtifactError, SigError};
use pqvcs_keystore::SignerBackend;

use crate::bundle::{
    load_verification_material, render_signature_bundle_json, write_bundle_atomic,
    BundleVerificationMaterial,
};
use crate::display::escape;
use crate::error::ToolError;
use crate::json::{self, parse_json};
use crate::keys::{create_temp, profile_name};
use crate::output::{BatchOut, OutputFormat, OutputMode};
use crate::regular_file::open_regular_file;
use crate::sign::{hash_algorithm_from_arg, BatchPlan, Plan, SignArgs};
use crate::sign_plan::{build_claims, io_error, report_batch_failure, shell_quote, verify_options};
use crate::tlog::{submit_statement_to_tlog, TlogSubmissionContext};
use crate::verify::lpt_order;

use super::staging::place_staged;
use super::sync;
use super::tlog_batch::{
    join_pipelined_tlog_workers, spawn_pipelined_tlog_workers, PipelinedTlogJob, TlogPipeline,
    TlogSubmissionOutcome,
};

pub(super) struct StagedBundle {
    pub(super) tmp: PathBuf,
    pub(super) digest: String,
}

pub(super) enum BundleWorkerItem {
    /// `tlog_url` is unset: `.pqbundle` temp file was staged by the worker.
    Staged(StagedBundle),
    /// `tlog_url` is set: `.pqsig` was signed, self-verified, and dispatched
    /// to pipelined tlog workers; `.pqbundle` is staged once its proof arrives.
    AwaitingTlog { digest: String, sig_bytes: Vec<u8> },
}

type BundleStageOutput = (
    Vec<Result<BundleWorkerItem, ToolError>>,
    Option<Vec<TlogSubmissionOutcome>>,
);

/// Signs every planned artifact and writes one self-contained `.pqbundle`
/// (`ordinality.bundle.v1`) per input file.
pub(super) fn sign_bundles(
    plans: &[BatchPlan<'_>],
    mut single_input_file: Option<File>,
    key: &dyn SignerBackend,
    args: &SignArgs,
    tlog_url: Option<&str>,
    mode: OutputMode,
) -> Result<(), ToolError> {
    let base_vm = load_verification_material(
        args.oidc_attestation.as_deref(),
        None,
        args.revocation_file.as_deref(),
        args.timestamp_token.as_deref(),
    )?;
    let parsed_key = ParsedVerifyKey::from_public_key(key.public_key());
    let key_id_hex = hex::encode(key.key_id().as_bytes());
    let mut out = BatchOut::default();
    let mut bundles: Vec<&Path> = Vec::with_capacity(plans.len());
    let mut json_entries: Vec<(&Path, &Path, String)> = Vec::with_capacity(plans.len());

    if plans.len() <= 1 {
        let tlog_ctx = tlog_url.map(|_| TlogSubmissionContext::default());
        let mut scratch =
            VerifyScratch::new().map_err(|e| ToolError::Verify(ArtifactError::BadSignature(e)))?;
        for bp in plans {
            let p = &bp.plan;
            let (rendered_digest, sig_bytes) = sign_and_verify_bundle_input(
                p,
                single_input_file.take(),
                key,
                &parsed_key,
                &mut scratch,
                args,
            )?;

            let tlog_proof = if let (Some(url), Some(ctx)) = (tlog_url, tlog_ctx.as_ref()) {
                let submitted =
                    submit_statement_to_tlog(url, &sig_bytes, args.ca_bundle.as_deref(), ctx)?;
                let proof_val = match submitted.proof_value {
                    Some(val) => val,
                    None => parse_json(&submitted.proof_json)
                        .map_err(|e| ToolError::Bundle(format!("invalid tlog proof JSON: {e}")))?,
                };
                Some(proof_val)
            } else {
                None
            };

            let bundle_json =
                render_signature_bundle_json(&sig_bytes, &base_vm, tlog_proof.as_ref());
            write_bundle_atomic(&p.out, &bundle_json, args.force)?;

            bundles.push(&p.out);
            emit_bundle_signed(
                mode,
                &mut out,
                &mut json_entries,
                p,
                &rendered_digest,
                &key_id_hex,
            );
        }
    } else {
        sign_bundles_batch(
            plans,
            key,
            &parsed_key,
            &base_vm,
            args,
            tlog_url,
            mode,
            &key_id_hex,
            &mut out,
            &mut bundles,
            &mut json_entries,
        )?;
    }

    let upload_command = args.tag.as_ref().map(|tag| {
        let mut command = String::from("gh release upload -- ");
        command.push_str(&shell_quote(tag));
        for b in &bundles {
            command.push(' ');
            command.push_str(&shell_quote(&b.to_string_lossy()));
        }
        command
    });

    match mode.format() {
        OutputFormat::Human => {
            if let Some(command) = &upload_command {
                let style = mode.stdout_style();
                out.line(format_args!(
                    "{}\n  {command}",
                    style.dim("Attach the bundles to the release with:")
                ));
            }
            out.finish()?;
        }
        OutputFormat::Quiet => {}
        OutputFormat::Json => {
            let alg = escape(key.alg().id());
            let backend = key.kind().as_str();
            json::write_success_stream("sign", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id_hex);
                    obj.field_str("profile", profile_name(key.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("backend", backend);
                    obj.field_array("files", |arr| {
                        for (input, bundle_path, digest) in &json_entries {
                            let file_str = input.display().to_string();
                            let bundle_str = bundle_path.display().to_string();
                            arr.object(|item| {
                                item.field_str("file", &file_str);
                                item.field_str("signature", &bundle_str);
                                item.field_str("bundle", &bundle_str);
                                item.field_str("digest", digest);
                            });
                        }
                    });
                    obj.field_opt_str("upload_command", upload_command.as_deref());
                });
            })?;
        }
    }
    Ok(())
}

fn emit_bundle_signed<'a>(
    mode: OutputMode,
    out: &mut BatchOut,
    json_entries: &mut Vec<(&'a Path, &'a Path, String)>,
    p: &'a Plan<'a>,
    rendered_digest: &str,
    key_id_hex: &str,
) {
    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            out.line(format_args!("{} {}", style.ok("signed"), p.input.display()));
            out.line(format_args!(
                "  {} {rendered_digest}",
                style.label("digest")
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("key"),
                style.key_id(key_id_hex)
            ));
            out.line(format_args!(
                "  {} {}",
                style.label("bundle"),
                p.out.display()
            ));
        }
        OutputFormat::Json => {
            json_entries.push((p.input, p.out.as_path(), rendered_digest.to_owned()));
        }
        OutputFormat::Quiet => {}
    }
}

/// Parallel `.pqbundle` staging (optionally pipelined with transparency log
/// HTTP submission) followed by Phase 1 `syncfs(2)`, sequential ordered
/// placement, and Phase 2 deduplicated directory synchronization.
#[allow(clippy::too_many_arguments)]
fn sign_bundles_batch<'a>(
    plans: &'a [BatchPlan<'a>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    base_vm: &BundleVerificationMaterial,
    args: &SignArgs,
    tlog_url: Option<&str>,
    mode: OutputMode,
    key_id_hex: &str,
    out: &mut BatchOut,
    bundles: &mut Vec<&'a Path>,
    json_entries: &mut Vec<(&'a Path, &'a Path, String)>,
) -> Result<(), ToolError> {
    let tlog_ctx = tlog_url.map(|_| TlogSubmissionContext::default());
    let tlog_pipeline = tlog_url
        .zip(tlog_ctx.as_ref())
        .map(|(url, ctx)| TlogPipeline {
            url,
            ca_bundle: args.ca_bundle.as_deref(),
            ctx,
        });
    let defer_file_sync = sync::use_linux_syncfs(plans.len());
    let (worker_items, tlog_outcomes) = stage_bundle_batch(
        plans,
        key,
        parsed_key,
        base_vm,
        args,
        tlog_pipeline,
        defer_file_sync,
    );

    let mut valid_prefix: Vec<(usize, &'a BatchPlan<'a>, StagedBundle)> =
        Vec::with_capacity(plans.len());
    let mut failed_at: Option<(usize, ToolError)> = None;

    match tlog_outcomes {
        None => {
            let mut iter = plans.iter().enumerate().zip(worker_items);
            while let Some(((i, bp), stage_result)) = iter.next() {
                match stage_result {
                    Ok(BundleWorkerItem::Staged(item)) => valid_prefix.push((i, bp, item)),
                    Ok(BundleWorkerItem::AwaitingTlog { .. }) => {
                        cleanup_remaining_worker_items(iter);
                        failed_at = Some((
                            i,
                            ToolError::Bundle("unexpected un-staged bundle item".to_owned()),
                        ));
                        break;
                    }
                    Err(e) => {
                        cleanup_remaining_worker_items(iter);
                        failed_at = Some((i, e));
                        break;
                    }
                }
            }
        }
        Some(outcomes) => {
            let workers = bundle_worker_count(plans.len());
            let staged_tlog = stage_tlog_bundles_with_workers(
                plans,
                worker_items,
                outcomes,
                base_vm,
                defer_file_sync,
                workers,
            );
            let mut iter = plans.iter().enumerate().zip(staged_tlog);
            while let Some(((i, bp), stage_result)) = iter.next() {
                match stage_result {
                    Ok(item) => valid_prefix.push((i, bp, item)),
                    Err(e) => {
                        cleanup_staged_bundles(iter.filter_map(|(_, res)| res.ok()));
                        failed_at = Some((i, e));
                        break;
                    }
                }
            }
        }
    }

    let mut signed: Vec<&'a Path> = Vec::with_capacity(valid_prefix.len());

    // Phase 1: when per-file sync_all was deferred for Linux batch syncfs,
    // flush all unique mounts (falling back to bounded-parallel sync_all on
    // ENOSYS/EPERM) before placing any staged .pqbundle into its final path.
    let mut syncfs_supported = defer_file_sync;
    if defer_file_sync && !valid_prefix.is_empty() {
        let phase1_items: Vec<(&Path, &Path)> = valid_prefix
            .iter()
            .map(|(_, bp, item)| (bp.plan.dir.as_path(), item.tmp.as_path()))
            .collect();
        match sync::sync_staged_files_phase1(&phase1_items, true) {
            Ok(used_syncfs) => {
                syncfs_supported = used_syncfs;
            }
            Err((failed_pos, path, source)) => {
                let failed_input = valid_prefix
                    .get(failed_pos)
                    .or_else(|| valid_prefix.first())
                    .map(|(_, bp, _)| bp.plan.input)
                    .unwrap_or_else(|| Path::new(""));
                cleanup_staged_bundles(valid_prefix.into_iter().map(|(_, _, item)| item));
                let not_signed: Vec<&Path> = plans.iter().map(|bp| bp.plan.input).collect();
                return Err(report_batch_failure(
                    mode,
                    failed_input,
                    io_error(&path, source),
                    &signed,
                    &[],
                    &not_signed,
                ));
            }
        }
    }

    struct PublishedBundle<'a> {
        plan: &'a Plan<'a>,
        digest: String,
        dir_group: usize,
    }
    struct DirGroup<'a> {
        canonical_dir: &'a Path,
        dir: &'a Path,
        first_input: &'a Path,
        first_out: &'a Path,
    }

    let mut published: Vec<PublishedBundle<'a>> = Vec::with_capacity(valid_prefix.len());
    let mut dir_groups: Vec<DirGroup<'a>> = Vec::new();
    let mut prefix_iter = valid_prefix.into_iter();
    while let Some((i, bp, staged_item)) = prefix_iter.next() {
        if let Err(e) = place_staged(&bp.plan, args.force, &staged_item.tmp) {
            cleanup_staged_bundles(prefix_iter.map(|(_, _, item)| item));
            failed_at = Some((i, e));
            break;
        }
        let dir_group = match dir_groups
            .iter()
            .position(|g| g.canonical_dir == bp.canonical_dir.as_path())
        {
            Some(idx) => idx,
            None => {
                let idx = dir_groups.len();
                dir_groups.push(DirGroup {
                    canonical_dir: bp.canonical_dir.as_path(),
                    dir: bp.plan.dir.as_path(),
                    first_input: bp.plan.input,
                    first_out: bp.plan.out.as_path(),
                });
                idx
            }
        };
        published.push(PublishedBundle {
            plan: &bp.plan,
            digest: staged_item.digest,
            dir_group,
        });
    }

    // Phase 2: check thread-local directory-sync test hooks on the main thread
    // first, then flush remaining unique mounts with syncfs(2) or bounded-parallel
    // sync_dir fallback.
    let dir_paths: Vec<&Path> = dir_groups.iter().map(|g| g.dir).collect();
    let try_phase2_syncfs = syncfs_supported && sync::use_linux_syncfs(published.len());
    let dir_errors = sync::sync_published_dirs_phase2(&dir_paths, try_phase2_syncfs);

    let mut dir_synced: Vec<bool> = Vec::with_capacity(dir_groups.len());
    let mut first_sync_err: Option<(&'a Path, ToolError)> = None;
    for (group, err) in dir_groups.iter().zip(dir_errors) {
        match err {
            None => dir_synced.push(true),
            Some(source) => {
                dir_synced.push(false);
                if first_sync_err.is_none() {
                    first_sync_err = Some((
                        group.first_input,
                        ToolError::PublicationUncertain {
                            path: group.first_out.to_path_buf(),
                            source,
                        },
                    ));
                }
            }
        }
    }

    let mut uncertain: Vec<&'a Path> = Vec::new();
    for item in published {
        if dir_synced.get(item.dir_group).copied().unwrap_or(false) {
            emit_bundle_signed(mode, out, json_entries, item.plan, &item.digest, key_id_hex);
            signed.push(item.plan.input);
            bundles.push(&item.plan.out);
        } else {
            uncertain.push(item.plan.input);
        }
    }

    if let Some((i, e)) = failed_at {
        let failed_input = plans
            .get(i)
            .map(|bp| bp.plan.input)
            .unwrap_or_else(|| Path::new(""));
        let not_signed: Vec<&Path> = plans
            .get(i..)
            .unwrap_or_default()
            .iter()
            .map(|bp| bp.plan.input)
            .collect();
        return Err(report_batch_failure(
            mode,
            failed_input,
            e,
            &signed,
            &uncertain,
            &not_signed,
        ));
    }

    if let Some((failed_input, e)) = first_sync_err {
        return Err(report_batch_failure(
            mode,
            failed_input,
            e,
            &signed,
            &uncertain,
            &[],
        ));
    }

    Ok(())
}

fn bundle_worker_count(item_count: usize) -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(item_count)
        .max(1)
}

fn stage_bundle_batch(
    plans: &[BatchPlan<'_>],
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    base_vm: &BundleVerificationMaterial,
    args: &SignArgs,
    tlog: Option<TlogPipeline<'_>>,
    defer_file_sync: bool,
) -> BundleStageOutput {
    let workers = bundle_worker_count(plans.len());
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
                    stage_bundle_worker(
                        plans,
                        order,
                        next,
                        key,
                        parsed_key,
                        base_vm,
                        args,
                        tx,
                        defer_file_sync,
                    )
                })
            })
            .collect();
        let mut all = Vec::with_capacity(workers);
        // Move the main thread's SyncSender into stage_bundle_worker so every
        // sender clone is dropped once signing workers finish, closing the channel.
        all.push(stage_bundle_worker(
            plans,
            &order,
            &next,
            key,
            parsed_key,
            base_vm,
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

    let mut slots: Vec<Option<Result<BundleWorkerItem, ToolError>>> =
        std::iter::repeat_with(|| None).take(plans.len()).collect();
    for batch in worker_results {
        for (orig_idx, outcome) in batch {
            if let Some(slot) = slots.get_mut(orig_idx) {
                *slot = Some(outcome);
            }
        }
    }
    let items = slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or(Err(ToolError::Verify(ArtifactError::BadSignature(
                SigError::Malformed,
            ))))
        })
        .collect();
    (items, tlog_outcomes)
}

#[allow(clippy::too_many_arguments)]
fn stage_bundle_worker(
    plans: &[BatchPlan<'_>],
    order: &[usize],
    next: &AtomicUsize,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    base_vm: &BundleVerificationMaterial,
    args: &SignArgs,
    tlog_tx: Option<mpsc::SyncSender<PipelinedTlogJob>>,
    defer_file_sync: bool,
) -> Vec<(usize, Result<BundleWorkerItem, ToolError>)> {
    let mut results = Vec::new();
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
        let outcome =
            sign_and_verify_bundle_input(&bp.plan, None, key, parsed_key, &mut scratch, args)
                .and_then(|(digest, sig_bytes)| {
                    if let Some(tx) = &tlog_tx {
                        let _ = tx.send(PipelinedTlogJob {
                            orig_idx,
                            sig_bytes: sig_bytes.clone(),
                        });
                        Ok(BundleWorkerItem::AwaitingTlog { digest, sig_bytes })
                    } else {
                        let bundle_json = render_signature_bundle_json(&sig_bytes, base_vm, None);
                        let tmp = stage_bundle_file(&bp.plan, &bundle_json, defer_file_sync)?;
                        Ok(BundleWorkerItem::Staged(StagedBundle { tmp, digest }))
                    }
                });
        results.push((orig_idx, outcome));
    }
    results
}

fn sign_and_verify_bundle_input(
    p: &Plan<'_>,
    preopened_input: Option<File>,
    key: &dyn SignerBackend,
    parsed_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    args: &SignArgs,
) -> Result<(String, Vec<u8>), ToolError> {
    let mut input_file = match preopened_input {
        Some(file) => file,
        None => open_regular_file(p.input)?,
    };
    let (digest, length) = ArtifactDigest::of_reader(
        hash_algorithm_from_arg(args.hash),
        &mut BufReader::new(&mut input_file),
    )
    .map_err(|source| io_error(p.input, source))?;
    let rendered_digest = digest.render();
    let claims = build_claims(p, args);
    let sig_bytes = SignatureFile::sign_with(key.public_key(), digest, length, claims, |msg| {
        key.sign(msg)
    })?
    .encode()?;

    // Self-verify the signed `.pqsig` bytes against a rewound read of the artifact.
    let pins = [key.key_id()];
    let opts = verify_options(p, args, &pins);
    input_file
        .rewind()
        .map_err(|source| io_error(p.input, source))?;
    verify_artifact_with_parsed_key(
        &sig_bytes,
        &mut BufReader::new(&mut input_file),
        &opts,
        parsed_key,
        scratch,
    )?;
    Ok((rendered_digest, sig_bytes))
}

fn stage_bundle_file(
    p: &Plan<'_>,
    json_text: &str,
    defer_file_sync: bool,
) -> Result<PathBuf, ToolError> {
    let mut prefix = OsString::from(".");
    prefix.push(p.out.file_name().unwrap_or_default());
    let (tmp, file) = create_temp(&p.dir, &prefix, |path| {
        OpenOptions::new().write(true).create_new(true).open(path)
    });
    let mut file = file.map_err(|source| io_error(&tmp, source))?;
    let write_res = if defer_file_sync {
        file.write_all(json_text.as_bytes())
    } else {
        file.write_all(json_text.as_bytes())
            .and_then(|()| file.sync_all())
    };
    if let Err(source) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(io_error(&tmp, source));
    }
    Ok(tmp)
}

fn cleanup_remaining_worker_items<'a>(
    iter: impl Iterator<
        Item = (
            (usize, &'a BatchPlan<'a>),
            Result<BundleWorkerItem, ToolError>,
        ),
    >,
) {
    for (_, stage_result) in iter {
        if let Ok(BundleWorkerItem::Staged(item)) = stage_result {
            let _ = fs::remove_file(&item.tmp);
        }
    }
}

fn cleanup_staged_bundles(items: impl IntoIterator<Item = StagedBundle>) {
    for item in items {
        let _ = fs::remove_file(&item.tmp);
    }
}

pub(super) fn stage_tlog_bundles_with_workers(
    plans: &[BatchPlan<'_>],
    worker_items: Vec<Result<BundleWorkerItem, ToolError>>,
    outcomes: Vec<TlogSubmissionOutcome>,
    base_vm: &BundleVerificationMaterial,
    defer_file_sync: bool,
    workers: usize,
) -> Vec<Result<StagedBundle, ToolError>> {
    let jobs: Vec<_> = plans
        .iter()
        .enumerate()
        .zip(worker_items.into_iter().zip(outcomes))
        .map(|((orig_idx, bp), (stage_res, tlog_res))| (orig_idx, &bp.plan, stage_res, tlog_res))
        .collect();
    let total = jobs.len();
    let workers = workers.min(total).max(1);
    if workers <= 1 {
        return jobs
            .into_iter()
            .map(|(_, p, s, t)| stage_one_tlog_bundle(p, s, t, base_vm, defer_file_sync))
            .collect();
    }

    let queue = Mutex::new(jobs.into_iter());
    let run_worker = || {
        let mut local = Vec::new();
        while let Some((orig_idx, plan, stage_res, tlog_res)) =
            queue.lock().ok().and_then(|mut guard| guard.next())
        {
            let res = stage_one_tlog_bundle(plan, stage_res, tlog_res, base_vm, defer_file_sync);
            local.push((orig_idx, res));
        }
        local
    };

    let worker_results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.saturating_sub(1))
            .map(|_| scope.spawn(run_worker))
            .collect();
        let mut all = Vec::with_capacity(workers);
        all.push(run_worker());
        for handle in handles {
            match handle.join() {
                Ok(res) => all.push(res),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        all
    });

    let mut slots: Vec<Option<Result<StagedBundle, ToolError>>> =
        std::iter::repeat_with(|| None).take(total).collect();
    for batch in worker_results {
        for (orig_idx, outcome) in batch {
            if let Some(slot) = slots.get_mut(orig_idx) {
                *slot = Some(outcome);
            }
        }
    }
    slots
        .into_iter()
        .map(|slot| {
            slot.unwrap_or_else(|| {
                Err(ToolError::Bundle(
                    "tlog bundle staging worker did not produce a result".to_owned(),
                ))
            })
        })
        .collect()
}

fn stage_one_tlog_bundle(
    plan: &Plan<'_>,
    stage_result: Result<BundleWorkerItem, ToolError>,
    tlog_result: TlogSubmissionOutcome,
    base_vm: &BundleVerificationMaterial,
    defer_file_sync: bool,
) -> Result<StagedBundle, ToolError> {
    let (digest, sig_bytes) = match stage_result {
        Ok(BundleWorkerItem::AwaitingTlog { digest, sig_bytes }) => (digest, sig_bytes),
        Ok(BundleWorkerItem::Staged(item)) => {
            let _ = fs::remove_file(&item.tmp);
            return Err(ToolError::Bundle(
                "unexpected pre-staged bundle item".to_owned(),
            ));
        }
        Err(e) => return Err(e),
    };
    let submitted = tlog_result?;
    let proof_val = match submitted.proof_value {
        Some(val) => val,
        None => parse_json(&submitted.proof_json)
            .map_err(|e| ToolError::Bundle(format!("invalid tlog proof JSON: {e}")))?,
    };
    let bundle_json = render_signature_bundle_json(&sig_bytes, base_vm, Some(&proof_val));
    let tmp = stage_bundle_file(plan, &bundle_json, defer_file_sync)?;
    Ok(StagedBundle { tmp, digest })
}
