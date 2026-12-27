//! Parallel batch staging helpers and bounded export tree cache for [`super::LooseWriter`].

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};

use super::super::zlib::write_stored_zlib_with_buf;
#[cfg(target_os = "linux")]
use super::LINUX_SYNCFS_THRESHOLD;
use super::{
    cleanup_staged, create_temp, publish_loose_object, record_missing_parents, StagedMeta,
    StagedObject, WriterState,
};

/// Maximum number of concurrent staging workers used by [`super::LooseWriter::write_batch`].
pub(super) const MAX_STAGE_WORKERS: usize = 8;

/// Minimum batch size before [`super::LooseWriter::write_batch`] dispatches hashing
/// and temporary file staging to parallel worker threads.
pub(super) const PARALLEL_STAGE_THRESHOLD: usize = 4;

/// Maximum number of exported tree bodies retained in memory for downstream
/// incremental index updates.
const MAX_CACHED_EXPORT_TREES: usize = 4096;

/// Maximum aggregate bytes of exported tree bodies retained in memory (8 MiB).
const MAX_CACHED_EXPORT_TREE_BYTES: usize = 8 * 1024 * 1024;

/// Bounded in-memory cache of exported Git tree bodies and commit-to-tree
/// mappings captured during staged export so incremental `.git/index` updates
/// avoid re-reading newly written loose objects from disk.
#[derive(Debug, Default)]
pub(crate) struct ExportedTreeCache {
    trees: HashMap<GitId, Vec<u8>>,
    tree_bytes: usize,
    commit_trees: HashMap<GitId, GitId>,
}

impl ExportedTreeCache {
    /// Returns the cached raw Git tree body for `id`, if captured during export.
    pub(crate) fn tree_body(&self, id: &GitId) -> Option<&[u8]> {
        self.trees.get(id).map(Vec::as_slice)
    }

    /// Returns the cached root tree ID for exported commit `commit_id`, if any.
    pub(crate) fn commit_tree(&self, commit_id: &GitId) -> Option<&GitId> {
        self.commit_trees.get(commit_id)
    }

    pub(super) fn insert_tree(&mut self, id: GitId, body: &[u8]) {
        if self.trees.len() >= MAX_CACHED_EXPORT_TREES
            || self.tree_bytes.saturating_add(body.len()) > MAX_CACHED_EXPORT_TREE_BYTES
            || self.trees.contains_key(&id)
        {
            return;
        }
        self.tree_bytes = self.tree_bytes.saturating_add(body.len());
        self.trees.insert(id, body.to_vec());
    }

    pub(super) fn insert_commit_tree(&mut self, commit_id: GitId, tree_id: GitId) {
        self.commit_trees.insert(commit_id, tree_id);
    }
}

pub(super) struct StageWork<'a> {
    pub(super) id: GitId,
    pub(super) ty: GitObjectType,
    pub(super) body: &'a [u8],
    pub(super) dir: PathBuf,
    pub(super) target: PathBuf,
    pub(super) dir_existed: bool,
}

pub(super) enum StageOutcome {
    AlreadyExists {
        dir: PathBuf,
    },
    Staged {
        id: GitId,
        ty: GitObjectType,
        staged: StagedObject,
    },
}

pub(super) fn ensure_shard_dir(state: &mut WriterState, dir: &Path) -> Result<bool, CliError> {
    if state.known_dirs.contains(dir) {
        return Ok(true);
    }
    let existed = dir
        .try_exists()
        .map_err(|source| CliError::io(dir, source))?;
    if !existed {
        record_missing_parents(dir, &mut state.created_parents)
            .map_err(|source| CliError::io(dir, source))?;
        fs::create_dir_all(dir).map_err(|source| CliError::io(dir, source))?;
    }
    state.known_dirs.insert(dir.to_path_buf());
    Ok(existed)
}

pub(super) fn hash_objects_parallel(
    format: ObjectFormat,
    items: &[(GitObjectType, &[u8])],
    max_workers: usize,
) -> Vec<GitId> {
    let worker_count = items.len().min(max_workers);
    let chunk_size = items.len().div_ceil(worker_count);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for chunk in items.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for &(ty, body) in chunk {
                    local.push(git_object_id(format, ty, body));
                }
                local
            }));
        }
        let mut ids = Vec::with_capacity(items.len());
        for handle in handles {
            match handle.join() {
                Ok(local) => ids.extend(local),
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        ids
    })
}

fn stage_one_item(
    item: &StageWork<'_>,
    zlib_buf: &mut Vec<u8>,
    #[cfg(target_os = "linux")] release_handles: bool,
) -> Result<StageOutcome, CliError> {
    if item.dir_existed
        && item
            .target
            .try_exists()
            .map_err(|source| CliError::io(&item.target, source))?
    {
        return Ok(StageOutcome::AlreadyExists {
            dir: item.dir.clone(),
        });
    }

    let (temp, mut file) = create_temp(&item.dir)?;
    let header = format!("{} {}\0", item.ty.as_str(), item.body.len());
    if let Err(source) =
        write_stored_zlib_with_buf(&mut file, header.as_bytes(), item.body, zlib_buf)
    {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(CliError::io(&temp, source));
    }

    #[cfg(target_os = "linux")]
    let file = if release_handles {
        drop(file);
        None
    } else {
        Some(file)
    };

    Ok(StageOutcome::Staged {
        id: item.id.clone(),
        ty: item.ty,
        staged: StagedObject {
            temp,
            target: item.target.clone(),
            dir: item.dir.clone(),
            file,
        },
    })
}

pub(super) fn stage_work_parallel(
    work: &[StageWork<'_>],
    max_workers: usize,
    #[cfg(target_os = "linux")] release_handles: bool,
) -> Result<Vec<StageOutcome>, CliError> {
    let worker_count = work.len().min(max_workers);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut zlib_buf = Vec::new();
                let mut local = Vec::new();
                while !failed.load(Ordering::Relaxed) {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = work.get(idx) else {
                        break;
                    };
                    #[cfg(target_os = "linux")]
                    let res = stage_one_item(item, &mut zlib_buf, release_handles);
                    #[cfg(not(target_os = "linux"))]
                    let res = stage_one_item(item, &mut zlib_buf);
                    match res {
                        Ok(outcome) => local.push(outcome),
                        Err(err) => {
                            failed.store(true, Ordering::Relaxed);
                            return Err((err, local));
                        }
                    }
                }
                Ok(local)
            }));
        }

        let mut all = Vec::with_capacity(work.len());
        let mut first_err: Option<CliError> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(local)) => all.extend(local),
                Ok(Err((err, local))) => {
                    all.extend(local);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(payload) => {
                    cleanup_stage_outcomes(all);
                    std::panic::resume_unwind(payload);
                }
            }
        }
        if let Some(err) = first_err {
            cleanup_stage_outcomes(all);
            return Err(err);
        }
        Ok(all)
    })
}

fn cleanup_stage_outcomes(outcomes: Vec<StageOutcome>) {
    for outcome in outcomes {
        if let StageOutcome::Staged { staged, .. } = outcome {
            drop(staged.file);
            let _ = fs::remove_file(&staged.temp);
        }
    }
}

pub(super) fn merge_stage_outcomes(state: &mut WriterState, outcomes: Vec<StageOutcome>) {
    #[cfg(target_os = "linux")]
    {
        let new_staged = outcomes
            .iter()
            .filter(|o| matches!(o, StageOutcome::Staged { .. }))
            .count();
        let total = state.staged.len().saturating_add(new_staged);
        if total >= LINUX_SYNCFS_THRESHOLD {
            for item in &mut state.staged {
                item.file = None;
            }
        }
    }

    for outcome in outcomes {
        match outcome {
            StageOutcome::AlreadyExists { dir } => {
                state.touched_dirs.insert(dir);
            }
            StageOutcome::Staged { id, ty, staged } => {
                #[cfg(target_os = "linux")]
                let staged = if state.staged.len().saturating_add(1) >= LINUX_SYNCFS_THRESHOLD {
                    StagedObject {
                        file: None,
                        ..staged
                    }
                } else {
                    staged
                };
                state.staged_objects.insert(
                    id,
                    StagedMeta {
                        ty,
                        temp: staged.temp.clone(),
                    },
                );
                state.staged.push(staged);
            }
        }
    }
}

pub(super) fn publish_staged_parallel(
    staged: Vec<StagedObject>,
    touched_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), CliError> {
    let max_workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(MAX_STAGE_WORKERS);
    if staged.len() < PARALLEL_STAGE_THRESHOLD || max_workers <= 1 {
        let mut iter = staged.into_iter();
        while let Some(item) = iter.next() {
            let StagedObject {
                temp,
                target,
                dir,
                file,
            } = item;
            drop(file);
            let published = publish_loose_object(&temp, &target);
            let _ = fs::remove_file(&temp);
            if let Err(err) = published {
                cleanup_staged(iter);
                return Err(err);
            }
            touched_dirs.insert(dir);
        }
        return Ok(());
    }

    let worker_count = staged.len().min(max_workers);
    let chunk_size = staged.len().div_ceil(worker_count);
    let mut chunks: Vec<Vec<StagedObject>> = Vec::with_capacity(worker_count);
    let mut remaining = staged;
    while !remaining.is_empty() {
        let take = chunk_size.min(remaining.len());
        let tail = remaining.split_off(take);
        chunks.push(remaining);
        remaining = tail;
    }

    let failed = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            handles.push(scope.spawn(|| {
                let mut local_dirs = BTreeSet::new();
                let mut iter = chunk.into_iter();
                while let Some(item) = iter.next() {
                    if failed.load(Ordering::Relaxed) {
                        drop(item.file);
                        let _ = fs::remove_file(&item.temp);
                        cleanup_staged(iter);
                        return Ok(local_dirs);
                    }
                    let StagedObject {
                        temp,
                        target,
                        dir,
                        file,
                    } = item;
                    drop(file);
                    let published = publish_loose_object(&temp, &target);
                    let _ = fs::remove_file(&temp);
                    if let Err(err) = published {
                        failed.store(true, Ordering::Relaxed);
                        cleanup_staged(iter);
                        return Err(err);
                    }
                    local_dirs.insert(dir);
                }
                Ok(local_dirs)
            }));
        }

        let mut first_err: Option<CliError> = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(local_dirs)) => touched_dirs.extend(local_dirs),
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    })
}
