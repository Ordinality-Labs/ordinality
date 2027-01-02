//! Bounded parallel sharded Git filter workers and direct work-tree bypass
//! helpers for clean and smudge batches.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::{
    attribute_dir_is_safe, clean_with_git, os_path, remove_empty_parents, stage_path_is_safe,
    AttributeScratch,
};
#[cfg(all(debug_assertions, unix))]
use super::{record_clean_scratch_write, record_clean_with_git_call};
use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::index::dirc::StatFields;
use crate::git::MAX_ATTRIBUTES_FILE_BYTES;
use pqvcs_cli_core::CliError;

/// Hard upper bound on parallel Git filter worker processes.
const MAX_FILTER_WORKERS: usize = 8;
/// Minimum items per worker before sharding across additional processes.
pub(crate) const MIN_ITEMS_PER_CLEAN_WORKER: usize = 16;

static WORKER_SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

#[doc(hidden)]
pub fn filter_worker_count_with_budget(
    item_count: usize,
    min_per_worker: usize,
    worker_budget: usize,
) -> usize {
    let threshold = min_per_worker.saturating_mul(2);
    if item_count < threshold || min_per_worker == 0 {
        return 1;
    }
    let max_workers = worker_budget.clamp(1, MAX_FILTER_WORKERS);
    let desired = item_count.checked_div(min_per_worker).unwrap_or(1);
    desired.clamp(1, max_workers)
}

pub(crate) fn filter_worker_count(item_count: usize, min_per_worker: usize) -> usize {
    let threshold = min_per_worker.saturating_mul(2);
    if item_count < threshold || min_per_worker == 0 {
        return 1;
    }
    filter_worker_count_with_budget(
        item_count,
        min_per_worker,
        pqvcs_kernel::store::worker_budget(MAX_FILTER_WORKERS),
    )
}

fn clean_worker_count(item_count: usize, worker_budget_override: Option<usize>) -> usize {
    match worker_budget_override {
        Some(budget) => {
            filter_worker_count_with_budget(item_count, MIN_ITEMS_PER_CLEAN_WORKER, budget)
        }
        None => filter_worker_count(item_count, MIN_ITEMS_PER_CLEAN_WORKER),
    }
}

/// Checks whether the real working tree's `.gitattributes` files match `attrs`
/// for every directory in `attrs.tree_files()` and every ancestor directory of
/// `paths` (including root `""`). When true, Git filter commands can run
/// directly in `work_tree` without a scratch tree or `FILTER_PREFIX` wrapper.
#[doc(hidden)]
pub fn work_tree_matches_attributes<'a>(
    work_tree: &Path,
    attrs: &Attributes,
    paths: impl IntoIterator<Item = &'a [u8]>,
) -> bool {
    let mut expected: BTreeMap<&[u8], &[u8]> = BTreeMap::new();
    for (dir, contents) in attrs.tree_files() {
        if !attribute_dir_is_safe(dir) {
            return false;
        }
        let Ok(rel) = os_path(dir) else {
            return false;
        };
        let file_path = if dir.is_empty() {
            work_tree.join(".gitattributes")
        } else {
            work_tree.join(rel).join(".gitattributes")
        };
        match read_bounded(&file_path, MAX_ATTRIBUTES_FILE_BYTES) {
            Ok(BoundedFile::Bytes(actual)) if actual.as_slice() == contents.as_slice() => {
                expected.insert(dir.as_slice(), contents.as_slice());
            }
            _ => return false,
        }
    }

    let mut checked_dirs: HashSet<&[u8]> = HashSet::new();
    let check_absent = |dir: &[u8]| -> bool {
        if expected.contains_key(dir) {
            return true;
        }
        if !attribute_dir_is_safe(dir) {
            return false;
        }
        let Ok(rel) = os_path(dir) else {
            return false;
        };
        let file_path = if dir.is_empty() {
            work_tree.join(".gitattributes")
        } else {
            work_tree.join(rel).join(".gitattributes")
        };
        matches!(fs::symlink_metadata(&file_path), Err(err) if err.kind() == ErrorKind::NotFound)
    };

    if !check_absent(b"") {
        return false;
    }
    checked_dirs.insert(b"");

    for path in paths {
        for (offset, &byte) in path.iter().enumerate() {
            if byte == b'/'
                && let Some(dir) = path.get(..offset)
                && checked_dirs.insert(dir)
                && !check_absent(dir)
            {
                return false;
            }
        }
    }
    true
}

/// Checks whether `work_tree/<path>` is a regular file whose bytes equal `bytes`,
/// returning its working-tree [`StatFields`] when matched.
fn work_tree_file_matches_bytes(
    work_tree: &Path,
    path: &[u8],
    bytes: &[u8],
) -> Option<Option<StatFields>> {
    let rel = os_path(path).ok()?;
    let target = work_tree.join(rel);
    let meta = fs::symlink_metadata(&target).ok()?;
    if !meta.file_type().is_file() || meta.len() != bytes.len() as u64 {
        return None;
    }
    let actual = fs::read(&target).ok()?;
    if actual.as_slice() != bytes {
        return None;
    }
    Some(StatFields::from_metadata(&meta))
}

/// Isolated per-worker scratch dir under `<base_dir>/w<id>-<pid>-<seq>/`,
/// removed unconditionally on drop (success, error, or panic).
pub(super) struct WorkerScratchDir {
    dir: PathBuf,
}

impl WorkerScratchDir {
    pub(super) fn create(
        base_dir: &Path,
        worker_id: usize,
        attrs: &Attributes,
    ) -> Result<Self, CliError> {
        let seq = WORKER_SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base_dir.join(format!("w{worker_id}-{}-{seq}", std::process::id()));
        let guard = Self { dir };
        let work_tree = guard.work_tree();
        fs::create_dir_all(&work_tree)
            .map_err(|source| CliError::io(work_tree.as_path(), source))?;
        for (attr_dir, contents) in attrs.tree_files() {
            if !attribute_dir_is_safe(attr_dir) {
                continue;
            }
            let target = work_tree.join(os_path(attr_dir)?);
            fs::create_dir_all(&target).map_err(|source| CliError::io(target.as_path(), source))?;
            let file = target.join(".gitattributes");
            fs::write(&file, contents).map_err(|source| CliError::io(file.as_path(), source))?;
        }
        Ok(guard)
    }

    pub(super) fn work_tree(&self) -> PathBuf {
        self.dir.join("tree")
    }

    pub(super) fn index(&self) -> PathBuf {
        self.dir.join("index")
    }
}

impl Drop for WorkerScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn parse_hash_object_id(format: ObjectFormat, line: &[u8]) -> Result<GitId, CliError> {
    let digest = hex::decode(line.trim_ascii_end())
        .map_err(|_| CliError::GitData("hash-object returned an invalid object ID"))?;
    GitId::new(format, &digest).map_err(|_| CliError::GitData("unexpected hash-object ID length"))
}

struct StagedCleanup {
    root: PathBuf,
    files: Vec<PathBuf>,
}

impl Drop for StagedCleanup {
    fn drop(&mut self) {
        for file in self.files.drain(..) {
            let _ = fs::remove_file(&file);
            if let Some(parent) = file.parent() {
                remove_empty_parents(&self.root, parent);
            }
        }
    }
}

fn run_hash_object_stdin_paths(
    git: &Git,
    work_tree: &Path,
    index: &Path,
    leading_args: &[OsString],
    format: ObjectFormat,
    stdin_paths: &[u8],
    expected_count: usize,
) -> Result<Vec<GitId>, CliError> {
    let mut args: Vec<OsString> = leading_args.to_vec();
    args.extend(["hash-object", "-w", "--stdin-paths"].map(OsString::from));
    let args_ref: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let output = git.run_in(work_tree, index, &args_ref, stdin_paths)?;
    let lines: Vec<&[u8]> = output
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() != expected_count {
        return Err(CliError::GitData(
            "hash-object returned unexpected number of object IDs",
        ));
    }
    lines
        .into_iter()
        .map(|line| parse_hash_object_id(format, line))
        .collect()
}

/// Batches multiple [`super::Cleaned::AskGit`] conversions for one commit through
/// bounded parallel `git hash-object -w --stdin-paths` workers. When the
/// target tree's `.gitattributes` and file contents match the real working
/// tree, workers run directly in the working tree without scratch staging or
/// shell wrappers; otherwise each worker uses an isolated scratch tree under
/// `<workspace_dir>/git/attributes/`. Paths that are unsafe for the host filesystem, name
/// `.gitattributes` (case-insensitively), or cannot be staged cleanly fall
/// back to per-file [`clean_with_git`].
#[doc(hidden)]
pub fn clean_batch_with_git(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    items: &[(&[u8], &[u8])],
) -> Result<Vec<GitId>, CliError> {
    clean_batch_with_git_impl(git, scratch, attrs, format, items, None)
        .map(|pairs| pairs.into_iter().map(|(id, _)| id).collect())
}

pub(crate) fn clean_batch_with_git_verified(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    items: &[(&[u8], &[u8])],
) -> Result<Vec<(GitId, Option<StatFields>)>, CliError> {
    clean_batch_with_git_impl(git, scratch, attrs, format, items, None)
}

#[doc(hidden)]
pub fn clean_batch_with_git_with_budget(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    items: &[(&[u8], &[u8])],
    worker_budget: usize,
) -> Result<Vec<GitId>, CliError> {
    clean_batch_with_git_impl(git, scratch, attrs, format, items, Some(worker_budget))
        .map(|pairs| pairs.into_iter().map(|(id, _)| id).collect())
}

fn clean_batch_with_git_impl(
    git: &Git,
    scratch: &mut AttributeScratch,
    attrs: &Attributes,
    format: ObjectFormat,
    items: &[(&[u8], &[u8])],
    worker_budget_override: Option<usize>,
) -> Result<Vec<(GitId, Option<StatFields>)>, CliError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if let &[(path, bytes)] = items {
        let verified_stat =
            if work_tree_matches_attributes(git.work_tree(), attrs, std::iter::once(path)) {
                work_tree_file_matches_bytes(git.work_tree(), path, bytes).flatten()
            } else {
                None
            };
        let id = clean_with_git(git, scratch, attrs, format, path, bytes)?;
        return Ok(vec![(id, verified_stat)]);
    }

    let mut results: Vec<Option<GitId>> = vec![None; items.len()];
    let mut verified_stats: Vec<Option<StatFields>> = vec![None; items.len()];
    let mut safe_indices = Vec::new();
    let mut fallback_indices = Vec::new();
    for (index, &(path, _)) in items.iter().enumerate() {
        if stage_path_is_safe(path) && os_path(path).is_ok() {
            safe_indices.push(index);
        } else {
            fallback_indices.push(index);
        }
    }

    let mut direct_indices = Vec::new();
    let mut scratch_indices = Vec::new();
    if !safe_indices.is_empty()
        && work_tree_matches_attributes(
            git.work_tree(),
            attrs,
            safe_indices
                .iter()
                .filter_map(|&idx| items.get(idx).map(|&(p, _)| p)),
        )
    {
        let check_workers = clean_worker_count(safe_indices.len(), worker_budget_override);
        if check_workers == 1 {
            for &idx in &safe_indices {
                let Some(&(p, b)) = items.get(idx) else {
                    scratch_indices.push(idx);
                    continue;
                };
                match work_tree_file_matches_bytes(git.work_tree(), p, b) {
                    Some(stat) => {
                        if let Some(slot) = verified_stats.get_mut(idx) {
                            *slot = stat;
                        }
                        direct_indices.push(idx);
                    }
                    None => scratch_indices.push(idx),
                }
            }
        } else {
            let chunk_size = safe_indices.len().div_ceil(check_workers).max(1);
            let chunks: Vec<&[usize]> = safe_indices.chunks(chunk_size).collect();
            type PartitionChunk = (Vec<(usize, Option<StatFields>)>, Vec<usize>);
            let partition_results: Vec<Result<PartitionChunk, CliError>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = chunks
                        .into_iter()
                        .map(|chunk| {
                            scope.spawn(move || {
                                let mut local_direct = Vec::new();
                                let mut local_scratch = Vec::new();
                                for &idx in chunk {
                                    let Some(&(p, b)) = items.get(idx) else {
                                        local_scratch.push(idx);
                                        continue;
                                    };
                                    match work_tree_file_matches_bytes(git.work_tree(), p, b) {
                                        Some(stat) => local_direct.push((idx, stat)),
                                        None => local_scratch.push(idx),
                                    }
                                }
                                Ok((local_direct, local_scratch))
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or(Err(CliError::GitData(
                                "clean verify worker thread panicked",
                            )))
                        })
                        .collect()
                });
            for chunk_out in partition_results {
                let (local_direct, local_scratch) = chunk_out?;
                for (idx, stat) in local_direct {
                    if let Some(slot) = verified_stats.get_mut(idx) {
                        *slot = stat;
                    }
                    direct_indices.push(idx);
                }
                scratch_indices.extend(local_scratch);
            }
        }
    } else {
        scratch_indices = safe_indices;
    }

    if !direct_indices.is_empty() {
        let worker_count = clean_worker_count(direct_indices.len(), worker_budget_override);
        let empty_index = scratch.index();
        let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
        if worker_count == 1 {
            let mut stdin_paths = Vec::new();
            for &idx in &direct_indices {
                let &(path, _) = items
                    .get(idx)
                    .ok_or(CliError::GitData("missing clean item"))?;
                stdin_paths.extend_from_slice(path);
                stdin_paths.push(b'\n');
            }
            #[cfg(all(debug_assertions, unix))]
            record_clean_with_git_call();
            let ids = run_hash_object_stdin_paths(
                git,
                git.work_tree(),
                &empty_index,
                &[],
                format,
                &stdin_paths,
                direct_indices.len(),
            )?;
            for (idx, id) in direct_indices.into_iter().zip(ids) {
                let slot = results
                    .get_mut(idx)
                    .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                *slot = Some(id);
            }
        } else {
            let chunk_size = direct_indices.len().div_ceil(worker_count).max(1);
            let chunks: Vec<&[usize]> = direct_indices.chunks(chunk_size).collect();
            let worker_results: Vec<Result<Vec<(usize, GitId)>, CliError>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = chunks
                        .into_iter()
                        .map(|chunk| {
                            let empty_index = &empty_index;
                            let env_snapshot = &env_snapshot;
                            scope.spawn(move || {
                                env_snapshot.apply_scoped(|| {
                                    let mut stdin_paths = Vec::new();
                                    for &idx in chunk {
                                        let &(path, _) = items
                                            .get(idx)
                                            .ok_or(CliError::GitData("missing clean item"))?;
                                        stdin_paths.extend_from_slice(path);
                                        stdin_paths.push(b'\n');
                                    }
                                    let ids = run_hash_object_stdin_paths(
                                        git,
                                        git.work_tree(),
                                        empty_index,
                                        &[],
                                        format,
                                        &stdin_paths,
                                        chunk.len(),
                                    )?;
                                    Ok(chunk.iter().copied().zip(ids).collect())
                                })
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join()
                                .unwrap_or(Err(CliError::GitData("clean worker thread panicked")))
                        })
                        .collect()
                });
            for worker_out in worker_results {
                let pairs = worker_out?;
                #[cfg(all(debug_assertions, unix))]
                record_clean_with_git_call();
                for (idx, id) in pairs {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                    *slot = Some(id);
                }
            }
        }
    }

    if !scratch_indices.is_empty() {
        let worker_count = clean_worker_count(scratch_indices.len(), worker_budget_override);
        if worker_count == 1 {
            scratch.sync_attributes(attrs)?;
            let work_tree = scratch.work_tree();
            let mut staged_indices = Vec::new();
            let mut stdin_paths = Vec::new();
            let mut cleanup = StagedCleanup {
                root: work_tree.clone(),
                files: Vec::new(),
            };

            for idx in scratch_indices {
                let &(path, bytes) = items
                    .get(idx)
                    .ok_or(CliError::GitData("missing clean item"))?;
                let Ok(rel) = os_path(path) else {
                    fallback_indices.push(idx);
                    continue;
                };
                let target = work_tree.join(rel);
                if let Some(parent) = target.parent()
                    && let Err(source) = fs::create_dir_all(parent)
                {
                    return Err(CliError::io(parent, source));
                }
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target)
                {
                    Ok(mut file) => {
                        cleanup.files.push(target.clone());
                        #[cfg(all(debug_assertions, unix))]
                        record_clean_scratch_write();
                        file.write_all(bytes)
                            .map_err(|source| CliError::io(target.as_path(), source))?;
                        staged_indices.push(idx);
                        stdin_paths.extend_from_slice(path);
                        stdin_paths.push(b'\n');
                    }
                    Err(source) if source.kind() == ErrorKind::AlreadyExists => {
                        fallback_indices.push(idx);
                    }
                    Err(source) => return Err(CliError::io(target.as_path(), source)),
                }
            }

            if !staged_indices.is_empty() {
                #[cfg(all(debug_assertions, unix))]
                record_clean_with_git_call();
                let common = scratch.common_args()?;
                let ids = run_hash_object_stdin_paths(
                    git,
                    &work_tree,
                    &scratch.index(),
                    &common,
                    format,
                    &stdin_paths,
                    staged_indices.len(),
                )?;
                for (idx, id) in staged_indices.into_iter().zip(ids) {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                    *slot = Some(id);
                }
            }
            drop(cleanup);
        } else {
            let common = scratch.common_args()?;
            let base_dir = scratch.dir.clone();
            let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
            let chunk_size = scratch_indices.len().div_ceil(worker_count).max(1);
            let chunks: Vec<&[usize]> = scratch_indices.chunks(chunk_size).collect();
            type CleanWorkerOutput = (Vec<(usize, GitId)>, Vec<usize>, usize);
            let worker_results: Vec<Result<CleanWorkerOutput, CliError>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = chunks
                        .into_iter()
                        .enumerate()
                        .map(|(worker_id, chunk)| {
                            let common = &common;
                            let base_dir = &base_dir;
                            let env_snapshot = &env_snapshot;
                            scope.spawn(move || {
                                env_snapshot.apply_scoped(|| {
                                    let worker_scratch =
                                        WorkerScratchDir::create(base_dir, worker_id, attrs)?;
                                    let work_tree = worker_scratch.work_tree();
                                    let mut staged_indices = Vec::new();
                                    let mut local_fallbacks = Vec::new();
                                    let mut stdin_paths = Vec::new();
                                    let mut scratch_writes = 0usize;

                                    for &idx in chunk {
                                        let &(path, bytes) = items
                                            .get(idx)
                                            .ok_or(CliError::GitData("missing clean item"))?;
                                        let Ok(rel) = os_path(path) else {
                                            local_fallbacks.push(idx);
                                            continue;
                                        };
                                        let target = work_tree.join(rel);
                                        if let Some(parent) = target.parent() {
                                            fs::create_dir_all(parent)
                                                .map_err(|source| CliError::io(parent, source))?;
                                        }
                                        match OpenOptions::new()
                                            .write(true)
                                            .create_new(true)
                                            .open(&target)
                                        {
                                            Ok(mut file) => {
                                                scratch_writes = scratch_writes.saturating_add(1);
                                                file.write_all(bytes).map_err(|source| {
                                                    CliError::io(target.as_path(), source)
                                                })?;
                                                staged_indices.push(idx);
                                                stdin_paths.extend_from_slice(path);
                                                stdin_paths.push(b'\n');
                                            }
                                            Err(source)
                                                if source.kind() == ErrorKind::AlreadyExists =>
                                            {
                                                local_fallbacks.push(idx);
                                            }
                                            Err(source) => {
                                                return Err(CliError::io(target.as_path(), source))
                                            }
                                        }
                                    }

                                    let pairs = if !staged_indices.is_empty() {
                                        let ids = run_hash_object_stdin_paths(
                                            git,
                                            &work_tree,
                                            &worker_scratch.index(),
                                            common,
                                            format,
                                            &stdin_paths,
                                            staged_indices.len(),
                                        )?;
                                        staged_indices.into_iter().zip(ids).collect()
                                    } else {
                                        Vec::new()
                                    };
                                    drop(worker_scratch);
                                    Ok((pairs, local_fallbacks, scratch_writes))
                                })
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join()
                                .unwrap_or(Err(CliError::GitData("clean worker thread panicked")))
                        })
                        .collect()
                });

            for worker_out in worker_results {
                let (pairs, local_fallbacks, _scratch_writes) = worker_out?;
                #[cfg(all(debug_assertions, unix))]
                {
                    if !pairs.is_empty() {
                        record_clean_with_git_call();
                    }
                    for _ in 0.._scratch_writes {
                        record_clean_scratch_write();
                    }
                }
                for (idx, id) in pairs {
                    let slot = results
                        .get_mut(idx)
                        .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
                    *slot = Some(id);
                }
                fallback_indices.extend(local_fallbacks);
            }
        }
    }

    for idx in fallback_indices {
        let &(path, bytes) = items
            .get(idx)
            .ok_or(CliError::GitData("missing clean fallback item"))?;
        let slot = results
            .get_mut(idx)
            .ok_or(CliError::GitData("missing cleaned object ID slot"))?;
        *slot = Some(clean_with_git(git, scratch, attrs, format, path, bytes)?);
    }

    results
        .into_iter()
        .zip(verified_stats)
        .map(|(id, stat)| {
            let id = id.ok_or(CliError::GitData("missing cleaned object ID"))?;
            Ok((id, stat))
        })
        .collect()
}
