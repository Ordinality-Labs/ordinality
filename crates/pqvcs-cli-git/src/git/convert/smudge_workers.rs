//! Bounded parallel sharded Git smudge workers and direct work-tree bypass
//! helpers.

use std::ffi::{OsStr, OsString};

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::GitId;

use super::cat_file::{batch_smudge_path_is_safe, FilteredCatFile};
use super::workers::{
    filter_worker_count, filter_worker_count_with_budget, work_tree_matches_attributes,
    WorkerScratchDir,
};
use super::{os_path, path_arg, AttributeScratch};
use crate::git::attributes::Attributes;
use crate::git::binary::Git;

/// Minimum items per worker before sharding smudge across additional processes.
const MIN_ITEMS_PER_SMUDGE_WORKER: usize = 24;

/// Answers [`super::Smudged::AskGit`] at import: Git's smudged bytes for `blob` at
/// `path`, converted under `attrs`, the imported Tree's attributes. Uses a
/// persistent [`FilteredCatFile`] batch process whenever `path` can use
/// line-delimited batch framing, bypassing the scratch work tree and shell
/// wrapper when `attrs` matches the real working tree.
#[doc(hidden)]
pub fn smudge_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    let direct = work_tree_matches_attributes(git.work_tree(), attrs, std::iter::once(path));
    if !batch_smudge_path_is_safe(path) {
        return smudge_single_with_attributes(git, scratch, attrs, direct, path, blob);
    }
    ensure_batch_smudge_reader(git, scratch, attrs, direct)?;
    let result = match scratch.batch_smudge.as_mut() {
        Some(reader) => reader.read(blob, path),
        None => unreachable!(),
    };
    if result.is_err() {
        // Never reuse a batch child after a stream or filter error.
        scratch.batch_smudge = None;
    }
    result
}

/// Batches multiple [`super::Smudged::AskGit`] conversions for one commit across
/// bounded parallel pipelined [`FilteredCatFile`] workers.
#[doc(hidden)]
pub fn smudge_batch_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    items: &[(&[u8], &GitId)],
) -> Result<Vec<Vec<u8>>, CliError> {
    smudge_batch_with_attributes_impl(git, scratch, attrs, items, None)
}

#[doc(hidden)]
pub fn smudge_batch_with_attributes_with_budget(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    items: &[(&[u8], &GitId)],
    worker_budget: usize,
) -> Result<Vec<Vec<u8>>, CliError> {
    smudge_batch_with_attributes_impl(git, scratch, attrs, items, Some(worker_budget))
}

fn smudge_batch_with_attributes_impl(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    items: &[(&[u8], &GitId)],
    worker_budget_override: Option<usize>,
) -> Result<Vec<Vec<u8>>, CliError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if let &[(path, blob)] = items {
        return Ok(vec![smudge_with_attributes(
            git, scratch, attrs, path, blob,
        )?]);
    }

    let mut results: Vec<Option<Vec<u8>>> = vec![None; items.len()];
    let mut batch_indices = Vec::new();
    let mut fallback_indices = Vec::new();
    for (index, &(path, _)) in items.iter().enumerate() {
        if batch_smudge_path_is_safe(path) {
            batch_indices.push(index);
        } else {
            fallback_indices.push(index);
        }
    }

    let direct =
        work_tree_matches_attributes(git.work_tree(), attrs, items.iter().map(|&(path, _)| path));

    if !batch_indices.is_empty() {
        let worker_count = match worker_budget_override {
            Some(budget) => filter_worker_count_with_budget(
                batch_indices.len(),
                MIN_ITEMS_PER_SMUDGE_WORKER,
                budget,
            ),
            None => filter_worker_count(batch_indices.len(), MIN_ITEMS_PER_SMUDGE_WORKER),
        };
        if worker_count == 1 {
            ensure_batch_smudge_reader(git, scratch, attrs, direct)?;
            let batch_reqs: Vec<(&GitId, &[u8])> = batch_indices
                .iter()
                .filter_map(|&idx| items.get(idx).map(|&(path, blob)| (blob, path)))
                .collect();
            let result = match scratch.batch_smudge.as_mut() {
                Some(reader) => reader.read_batch(&batch_reqs),
                None => unreachable!(),
            };
            match result {
                Ok(bodies) => {
                    for (idx, body) in batch_indices.into_iter().zip(bodies) {
                        let slot = results
                            .get_mut(idx)
                            .ok_or(CliError::GitData("missing smudged blob slot"))?;
                        *slot = Some(body);
                    }
                }
                Err(err) => {
                    scratch.batch_smudge = None;
                    return Err(err);
                }
            }
        } else {
            scratch.batch_smudge = None;
            let empty_index = scratch.index();
            let common = if direct {
                Vec::new()
            } else {
                scratch.common_args()?
            };
            let base_dir = scratch.dir.clone();
            let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
            let chunk_size = batch_indices.len().div_ceil(worker_count).max(1);
            let chunks: Vec<&[usize]> = batch_indices.chunks(chunk_size).collect();
            type SmudgeWorkerResult = Result<Vec<(usize, Vec<u8>)>, CliError>;
            let worker_results: Vec<SmudgeWorkerResult> = std::thread::scope(|scope| {
                let handles: Vec<_> = chunks
                    .into_iter()
                    .enumerate()
                    .map(|(worker_id, chunk)| {
                        let empty_index = &empty_index;
                        let common = &common;
                        let base_dir = &base_dir;
                        let env_snapshot = &env_snapshot;
                        scope.spawn(move || {
                            env_snapshot.apply_scoped(|| {
                                let reqs: Vec<(&GitId, &[u8])> = chunk
                                    .iter()
                                    .filter_map(|&idx| {
                                        items.get(idx).map(|&(path, blob)| (blob, path))
                                    })
                                    .collect();
                                let bodies = if direct {
                                    let mut reader = FilteredCatFile::start(
                                        git,
                                        git.work_tree(),
                                        empty_index,
                                        &[],
                                    )?;
                                    reader.read_batch(&reqs)?
                                } else {
                                    let worker_scratch =
                                        WorkerScratchDir::create(base_dir, worker_id, attrs)?;
                                    let mut reader = FilteredCatFile::start(
                                        git,
                                        &worker_scratch.work_tree(),
                                        &worker_scratch.index(),
                                        common,
                                    )?;
                                    let bodies = reader.read_batch(&reqs)?;
                                    drop(reader);
                                    drop(worker_scratch);
                                    bodies
                                };
                                Ok(chunk.iter().copied().zip(bodies).collect())
                            })
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or(Err(CliError::GitData("smudge worker thread panicked")))
                    })
                    .collect()
            });

            for worker_out in worker_results {
                let pairs = worker_out?;
                for (idx, body) in pairs {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing smudged blob slot"))?;
                    *slot = Some(body);
                }
            }
        }
    }

    for idx in fallback_indices {
        let &(path, blob) = items
            .get(idx)
            .ok_or(CliError::GitData("missing smudge fallback item"))?;
        let slot = results
            .get_mut(idx)
            .ok_or(CliError::GitData("missing smudged blob slot"))?;
        *slot = Some(smudge_single_with_attributes(
            git, scratch, attrs, direct, path, blob,
        )?);
    }

    results
        .into_iter()
        .map(|body| body.ok_or(CliError::GitData("missing smudged blob")))
        .collect()
}

fn ensure_batch_smudge_reader(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    direct: bool,
) -> Result<(), CliError> {
    if direct {
        if scratch.batch_smudge.is_some()
            && (!scratch.batch_smudge_direct
                || scratch.batch_smudge_tree_files.as_slice() != attrs.tree_files())
        {
            scratch.batch_smudge = None;
        }
        if scratch.batch_smudge.is_none() {
            let reader = FilteredCatFile::start(git, git.work_tree(), &scratch.index(), &[])?;
            scratch.batch_smudge = Some(reader);
            scratch.batch_smudge_direct = true;
            scratch.batch_smudge_tree_files = attrs.tree_files().to_vec();
        }
    } else {
        if scratch.batch_smudge_direct {
            scratch.batch_smudge = None;
            scratch.batch_smudge_direct = false;
        }
        scratch.sync_attributes(attrs)?;
        if scratch.batch_smudge.is_none() {
            let leading = scratch.common_args()?;
            let reader =
                FilteredCatFile::start(git, &scratch.work_tree(), &scratch.index(), &leading)?;
            scratch.batch_smudge = Some(reader);
            scratch.batch_smudge_direct = false;
            scratch.batch_smudge_tree_files = attrs.tree_files().to_vec();
        }
    }
    Ok(())
}

fn smudge_single_with_attributes(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    direct: bool,
    path: &[u8],
    blob: &GitId,
) -> Result<Vec<u8>, CliError> {
    if direct {
        let args = [
            OsString::from("--no-replace-objects"),
            OsString::from("cat-file"),
            OsString::from("--filters"),
            path_arg(os_path(path)?),
            OsString::from(hex::encode(blob.bytes())),
        ];
        let args_ref: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        return git.run_in(git.work_tree(), &scratch.index(), &args_ref, &[]);
    }
    scratch.sync_attributes(attrs)?;
    let mut args = scratch.common_args()?;
    args.extend(["--no-replace-objects", "cat-file", "--filters"].map(OsString::from));
    args.push(path_arg(os_path(path)?));
    args.push(OsString::from(hex::encode(blob.bytes())));
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    git.run_in(&scratch.work_tree(), &scratch.index(), &args, &[])
}
