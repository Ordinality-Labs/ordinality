//! Linux pre-staging of eligible regular-file writes before Barrier 2
//! (`syncfs(2)`), using [`DirFdCache`] and `openat`/`unlinkat` to enforce
//! working-copy symlink containment.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{has_tag, Blob};
use pqvcs_kernel::store::ObjectStore;
use rustix::fs::{openat, unlinkat, AtFlags, Mode as FsMode, OFlags};
use rustix::io::Errno;

use super::{PreStagedWrites, UpfrontPlan};
use crate::wc::checkout::dir_cache::{self, DirFdCache};
use crate::wc::checkout::staging::PreparedWrite;
use crate::wc::checkout::sync::stage_pool::{
    run_scoped_stage, write_staged_temp_file, StagePayload, StageTempError,
};
use crate::wc::checkout::sync::{configured_syncfs_wave_limits, syncfs_wave_max_dirs, PendingSync};
use crate::wc::checkout::{abs_path, ancestors, set_exec, split_last, temp_path_with, Staged};
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{Entry, PathState};
use crate::wc::tree::CachedBlobs;

/// Maximum number of eligible regular-file writes prefetched per
/// [`ObjectStore::get_batch`] window during Barrier 2 pre-staging.
const PRESTAGE_PREFETCH_CHUNK_SIZE: usize = 64;

struct EligibleWrite<'a> {
    path: &'a Vec<u8>,
    entry: &'a Entry,
    parent_rel: &'a [u8],
    abs: PathBuf,
}

enum PrestagePayload<'a> {
    Cached(std::rc::Rc<[u8]>),
    Prefetched(&'a [u8]),
}

enum PrestagePlan<'a> {
    Worker {
        item: EligibleWrite<'a>,
        temp: PathBuf,
        payload: PrestagePayload<'a>,
    },
    Inline {
        item: EligibleWrite<'a>,
        bytes: Vec<u8>,
    },
}

struct PrestageWorkerTask<'a> {
    slot_idx: usize,
    parent_fd: BorrowedFd<'a>,
    temp: &'a PathBuf,
    payload: StagePayload<'a>,
    exec: bool,
}

type WorkerOutcome = Result<(Option<File>, usize), StageTempError>;

/// Cleans up worker-created pre-staged temp files that have not yet been
/// moved into `PreStagedWrites` if an earlier index returns an error.
struct UnclaimedPrestageTemps(Vec<Option<PathBuf>>);

impl Drop for UnclaimedPrestageTemps {
    fn drop(&mut self) {
        for temp in self.0.iter_mut().flatten() {
            let _ = std::fs::remove_file(temp);
        }
    }
}

/// Pre-stages a bounded first wave of eligible regular-file writes into temp
/// files on Linux before Barrier 2 (`record_batch_coalesced_with_op_ids`'s
/// `syncfs(2)`), without mutating any existing working-copy file or directory.
///
/// Returns the warm [`DirFdCache`] so [`crate::wc::checkout::Ctx`] can reuse
/// opened parent directory FDs across Steps 3 and 4.
pub(super) fn pre_stage_writes_linux(
    repo: &Repo,
    upfront: &UpfrontPlan,
    cached_blobs: Option<&CachedBlobs>,
    nonce: &str,
    repo_dev: u64,
    out: &mut PreStagedWrites,
) -> Result<Option<DirFdCache>, CliError> {
    pre_stage_writes_linux_with_store(
        repo,
        repo.store(),
        upfront,
        cached_blobs,
        nonce,
        repo_dev,
        out,
    )
}

pub(super) fn pre_stage_writes_linux_with_store(
    repo: &Repo,
    store: &dyn ObjectStore,
    upfront: &UpfrontPlan,
    cached_blobs: Option<&CachedBlobs>,
    nonce: &str,
    repo_dev: u64,
    out: &mut PreStagedWrites,
) -> Result<Option<DirFdCache>, CliError> {
    let writes = &upfront.precomputed.writes;
    if writes.is_empty() {
        return Ok(None);
    }

    let removals: HashSet<&[u8]> = upfront
        .precomputed
        .removals
        .iter()
        .map(Vec::as_slice)
        .collect();
    let folding = repo.config().name_folding();
    let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
    let mut dir_cache = DirFdCache::new(
        repo.root(),
        dir_cache::configured_dir_fd_cache_cap(),
        folding,
    )?;
    let (max_bytes, max_files) = configured_syncfs_wave_limits();
    let max_dirs = syncfs_wave_max_dirs(dir_cache.cap());
    let mut wave_parents: HashSet<&[u8]> = HashSet::new();
    let mut staged_files: usize = 0;
    let mut total_bytes: usize = 0;
    let mut seq: u64 = 1;
    let mut cursor: usize = 0;
    let mut hit_limit = false;

    while cursor < writes.len() && !hit_limit && staged_files < max_files && total_bytes < max_bytes
    {
        let chunk_limit = PRESTAGE_PREFETCH_CHUNK_SIZE.min(max_files.saturating_sub(staged_files));
        let mut chunk: Vec<EligibleWrite<'_>> = Vec::with_capacity(chunk_limit);

        while chunk.len() < chunk_limit {
            let Some((path, entry)) = writes.get(cursor) else {
                break;
            };
            cursor = cursor.saturating_add(1);

            // Record every visited path (or folded key) before any skip so
            // descendants of skipped writes still trigger `ancestor_conflict`.
            let ancestor_conflict = ancestors(path).any(|anc| {
                removals.contains(anc)
                    || seen_paths.contains(anc)
                    || (folding.any() && seen_paths.contains(&folding.key(anc)))
            });
            seen_paths.insert(if folding.any() {
                folding.key(path)
            } else {
                path.clone()
            });

            if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                continue;
            }
            if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
                continue;
            }
            // Skip if any ancestor is being removed or written in this checkout.
            if ancestor_conflict {
                continue;
            }
            let (parent_rel, _) = split_last(path);
            if !parent_rel.is_empty()
                && upfront.verified_dir_devs.get(parent_rel).copied() != Some(repo_dev)
            {
                continue;
            }
            let Some(abs) = abs_path(repo.root(), path) else {
                continue;
            };
            if !parent_rel.is_empty()
                && !wave_parents.contains(parent_rel)
                && wave_parents.len() >= max_dirs
            {
                hit_limit = true;
                break;
            }
            if !parent_rel.is_empty() {
                wave_parents.insert(parent_rel);
            }
            chunk.push(EligibleWrite {
                path,
                entry,
                parent_rel,
                abs,
            });
        }

        if chunk.is_empty() {
            break;
        }

        // Batch-prefetch unique uncached target blobs for this bounded chunk.
        let mut miss_ids: Vec<&ObjectId> = Vec::new();
        let mut seen_ids: HashSet<&ObjectId> = HashSet::new();
        for item in &chunk {
            let is_cached =
                cached_blobs.is_some_and(|blobs| blobs.get(&item.entry.target).is_some());
            if !is_cached && seen_ids.insert(&item.entry.target) {
                miss_ids.push(&item.entry.target);
            }
        }
        let prefetched: HashMap<&ObjectId, Vec<u8>> = if miss_ids.is_empty() {
            HashMap::new()
        } else {
            match store.get_batch(&miss_ids) {
                Ok(payloads) if payloads.len() == miss_ids.len() => {
                    miss_ids.into_iter().zip(payloads).collect()
                }
                _ => HashMap::new(),
            }
        };

        // Pass A (main thread): resolve parent FDs and devices, classify cached
        // or prefetched single-blob payloads vs inline multi-chunk/misses,
        // enforce wave byte/file limits, and allocate unique temp paths.
        let mut plans: Vec<PrestagePlan<'_>> = Vec::with_capacity(chunk.len());
        let mut early_err: Option<CliError> = None;

        for item in chunk {
            let parent_dev = match dir_cache.resolve_with_dev(repo.root(), item.parent_rel) {
                Ok(Some((_, dev))) => dev,
                Ok(None) => continue,
                Err(err) => {
                    early_err = Some(err);
                    break;
                }
            };
            if parent_dev != repo_dev {
                continue;
            }

            let cached = cached_blobs.and_then(|blobs| blobs.get(&item.entry.target));
            let (plan_kind, byte_len, was_hit) = if let Some(rc) = cached {
                let len = rc.len();
                (Ok(PrestagePayload::Cached(rc)), len, true)
            } else if let Some(encoded) = prefetched
                .get(&item.entry.target)
                .filter(|enc| has_tag(enc, Blob::TAG))
            {
                let len = StagePayload::EncodedBlob(encoded).byte_len_hint();
                (
                    Ok(PrestagePayload::Prefetched(encoded.as_slice())),
                    len,
                    false,
                )
            } else {
                match pqvcs_kernel::chunk::read_file(store, &item.entry.target) {
                    Ok(owned) => {
                        let len = owned.len();
                        (Err(owned), len, false)
                    }
                    Err(err) => {
                        early_err = Some(CliError::from(err));
                        break;
                    }
                }
            };

            if total_bytes.saturating_add(byte_len) > max_bytes {
                hit_limit = true;
                break;
            }
            if was_hit {
                dir_cache::note_blob_handoff_hit();
            } else {
                dir_cache::note_blob_handoff_miss();
            }

            staged_files = staged_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(byte_len);

            match plan_kind {
                Ok(payload) => {
                    let temp = temp_path_with(&item.abs, nonce, seq);
                    seq = seq.saturating_add(1);
                    plans.push(PrestagePlan::Worker {
                        item,
                        temp,
                        payload,
                    });
                }
                Err(bytes) => {
                    plans.push(PrestagePlan::Inline { item, bytes });
                }
            }

            if staged_files >= max_files || total_bytes >= max_bytes {
                hit_limit = true;
                break;
            }
        }

        // Pass B (scoped parallel workers): borrow `dir_cache` immutably and
        // write eligible single-blob temp files concurrently.
        let mut worker_outcomes: Vec<Option<WorkerOutcome>> =
            (0..plans.len()).map(|_| None).collect();
        let mut unclaimed = UnclaimedPrestageTemps((0..plans.len()).map(|_| None).collect());

        {
            let mut tasks: Vec<PrestageWorkerTask<'_>> = Vec::new();
            for (slot_idx, plan) in plans.iter().enumerate() {
                let PrestagePlan::Worker {
                    item,
                    temp,
                    payload,
                } = plan
                else {
                    continue;
                };
                let Some(parent_fd) = dir_cache.get_cached(item.parent_rel) else {
                    continue;
                };
                let stage_payload = match payload {
                    PrestagePayload::Cached(rc) => StagePayload::Raw(rc),
                    PrestagePayload::Prefetched(enc) => StagePayload::EncodedBlob(enc),
                };
                tasks.push(PrestageWorkerTask {
                    slot_idx,
                    parent_fd,
                    temp,
                    payload: stage_payload,
                    exec: item.entry.kind == EntryKind::Executable,
                });
            }

            let outcomes = run_scoped_stage(&tasks, |task| {
                write_staged_temp_file(task.parent_fd, task.temp, task.payload, task.exec, false)
            });

            for (task, outcome_opt) in tasks.iter().zip(outcomes) {
                let Some(outcome) = outcome_opt else {
                    continue;
                };
                if outcome.is_ok()
                    && let Some(slot) = unclaimed.0.get_mut(task.slot_idx)
                {
                    *slot = Some(task.temp.clone());
                }
                if let Some(slot) = worker_outcomes.get_mut(task.slot_idx) {
                    *slot = Some(outcome);
                }
            }
        }

        // Pass C (main thread, original index order): insert staged temps into
        // `out`, handle rare `EEXIST` collisions or inline multi-chunk writes,
        // and report the lowest-index error on failure (cleaning up all
        // remaining unclaimed worker temps on drop).
        for (slot_idx, plan) in plans.into_iter().enumerate() {
            match plan {
                PrestagePlan::Inline { item, bytes } => {
                    let temp = if let Some(parent_fd) = dir_cache.get_cached(item.parent_rel) {
                        create_prestaged_temp(
                            parent_fd,
                            &item.abs,
                            &bytes,
                            item.entry.kind == EntryKind::Executable,
                            nonce,
                            &mut seq,
                        )?
                    } else if let Some((parent_fd, _)) =
                        dir_cache.resolve_with_dev(repo.root(), item.parent_rel)?
                    {
                        create_prestaged_temp(
                            parent_fd,
                            &item.abs,
                            &bytes,
                            item.entry.kind == EntryKind::Executable,
                            nonce,
                            &mut seq,
                        )?
                    } else {
                        continue;
                    };
                    out.insert(
                        item.path.clone(),
                        PreparedWrite::Staged {
                            abs: item.abs,
                            staged: Staged::Temp {
                                temp,
                                dir_link: false,
                                state: PathState::Normal(item.entry.clone()),
                            },
                            pending_sync: PendingSync::None,
                        },
                    );
                }
                PrestagePlan::Worker {
                    item,
                    temp,
                    payload,
                } => {
                    let outcome = worker_outcomes.get_mut(slot_idx).and_then(Option::take);
                    match outcome {
                        Some(Ok(_)) => {
                            if let Some(u) = unclaimed.0.get_mut(slot_idx) {
                                *u = None;
                            }
                            out.insert(
                                item.path.clone(),
                                PreparedWrite::Staged {
                                    abs: item.abs,
                                    staged: Staged::Temp {
                                        temp,
                                        dir_link: false,
                                        state: PathState::Normal(item.entry.clone()),
                                    },
                                    pending_sync: PendingSync::None,
                                },
                            );
                        }
                        Some(Err(StageTempError::Io(err)))
                            if err.kind() == io::ErrorKind::AlreadyExists =>
                        {
                            let bytes = match &payload {
                                PrestagePayload::Cached(rc) => rc.as_ref(),
                                PrestagePayload::Prefetched(enc) => {
                                    StagePayload::EncodedBlob(enc).decode()?
                                }
                            };
                            let Some((parent_fd, _)) =
                                dir_cache.resolve_with_dev(repo.root(), item.parent_rel)?
                            else {
                                continue;
                            };
                            let retried = create_prestaged_temp(
                                parent_fd,
                                &item.abs,
                                bytes,
                                item.entry.kind == EntryKind::Executable,
                                nonce,
                                &mut seq,
                            )?;
                            out.insert(
                                item.path.clone(),
                                PreparedWrite::Staged {
                                    abs: item.abs,
                                    staged: Staged::Temp {
                                        temp: retried,
                                        dir_link: false,
                                        state: PathState::Normal(item.entry.clone()),
                                    },
                                    pending_sync: PendingSync::None,
                                },
                            );
                        }
                        Some(Err(StageTempError::Io(err))) => {
                            return Err(CliError::io(temp.as_path(), err));
                        }
                        Some(Err(StageTempError::Kernel(err))) => {
                            return Err(err.into());
                        }
                        None => {
                            let bytes = match &payload {
                                PrestagePayload::Cached(rc) => rc.as_ref(),
                                PrestagePayload::Prefetched(enc) => {
                                    StagePayload::EncodedBlob(enc).decode()?
                                }
                            };
                            let Some((parent_fd, _)) =
                                dir_cache.resolve_with_dev(repo.root(), item.parent_rel)?
                            else {
                                continue;
                            };
                            let retried = create_prestaged_temp(
                                parent_fd,
                                &item.abs,
                                bytes,
                                item.entry.kind == EntryKind::Executable,
                                nonce,
                                &mut seq,
                            )?;
                            out.insert(
                                item.path.clone(),
                                PreparedWrite::Staged {
                                    abs: item.abs,
                                    staged: Staged::Temp {
                                        temp: retried,
                                        dir_link: false,
                                        state: PathState::Normal(item.entry.clone()),
                                    },
                                    pending_sync: PendingSync::None,
                                },
                            );
                        }
                    }
                }
            }
        }

        if let Some(err) = early_err {
            return Err(err);
        }
    }

    Ok(Some(dir_cache))
}

pub(super) fn create_prestaged_temp(
    parent_fd: BorrowedFd<'_>,
    abs: &Path,
    bytes: &[u8],
    exec: bool,
    nonce: &str,
    seq: &mut u64,
) -> Result<PathBuf, CliError> {
    let mut attempts: usize = 0;
    loop {
        let candidate = temp_path_with(abs, nonce, *seq);
        *seq = seq.saturating_add(1);
        let temp_name = candidate.file_name().ok_or_else(|| {
            CliError::io(
                candidate.as_path(),
                io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"),
            )
        })?;
        match openat(
            parent_fd,
            temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            FsMode::RUSR | FsMode::WUSR | FsMode::RGRP | FsMode::WGRP | FsMode::ROTH | FsMode::WOTH,
        ) {
            Ok(fd) => {
                let mut file = File::from(fd);
                let res = file.write_all(bytes).and_then(|()| {
                    if exec {
                        set_exec(&file, true)
                    } else {
                        Ok(())
                    }
                });
                drop(file);
                if let Err(err) = res {
                    let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                    return Err(CliError::io(candidate.as_path(), err));
                }
                return Ok(candidate);
            }
            Err(Errno::EXIST) if attempts < 16 => {
                attempts = attempts.saturating_add(1);
            }
            Err(err) => return Err(CliError::io(candidate.as_path(), io::Error::from(err))),
        }
    }
}

#[cfg(test)]
mod tests;
