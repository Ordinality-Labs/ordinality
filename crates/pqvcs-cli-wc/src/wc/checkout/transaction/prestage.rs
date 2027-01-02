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
use pqvcs_kernel::chunk::{read_file_length, read_file_length_from_encoded};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use rustix::fs::{openat, unlinkat, AtFlags, Mode as FsMode, OFlags};
use rustix::io::Errno;

use super::{PreStagedWrites, UpfrontPlan};
use crate::wc::checkout::dir_cache::{self, DirFdCache};
use crate::wc::checkout::staging::{stream_object_to_file, PreparedWrite};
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

#[derive(Clone, Copy)]
pub(super) enum PrestageSource<'a> {
    Bytes(&'a [u8]),
    Store {
        store: &'a dyn ObjectStore,
        id: &'a ObjectId,
        encoded: Option<&'a [u8]>,
    },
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

        for item in chunk {
            let Some((parent_fd, parent_dev)) =
                dir_cache.resolve_with_dev(repo.root(), item.parent_rel)?
            else {
                continue;
            };
            if parent_dev != repo_dev {
                continue;
            }

            // Check cached planning blobs before reading from the object store,
            // and enforce the wave byte budget before opening a temp file or
            // reading any chunk payloads.
            let cached = cached_blobs.and_then(|blobs| blobs.get(&item.entry.target));
            let encoded = prefetched.get(&item.entry.target).map(Vec::as_slice);
            let file_len: Option<usize> = if let Some(ref b) = cached {
                Some(b.len())
            } else {
                let len_u64 = match encoded {
                    Some(bytes) => read_file_length_from_encoded(&item.entry.target, bytes)?,
                    None => read_file_length(store, &item.entry.target)?,
                };
                usize::try_from(len_u64).ok()
            };
            let Some(file_len) =
                file_len.filter(|&len| len <= max_bytes.saturating_sub(total_bytes))
            else {
                hit_limit = true;
                break;
            };
            let source = if let Some(ref b) = cached {
                dir_cache::note_blob_handoff_hit();
                PrestageSource::Bytes(b)
            } else {
                dir_cache::note_blob_handoff_miss();
                PrestageSource::Store {
                    store,
                    id: &item.entry.target,
                    encoded,
                }
            };

            let temp = create_prestaged_temp(
                parent_fd,
                &item.abs,
                source,
                item.entry.kind == EntryKind::Executable,
                nonce,
                &mut seq,
            )?;
            staged_files = staged_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(file_len);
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
            if staged_files >= max_files || total_bytes >= max_bytes {
                hit_limit = true;
                break;
            }
        }
    }

    Ok(Some(dir_cache))
}

pub(super) fn create_prestaged_temp(
    parent_fd: BorrowedFd<'_>,
    abs: &Path,
    source: PrestageSource<'_>,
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
                let write_res: Result<(), CliError> = match source {
                    PrestageSource::Bytes(bytes) => file
                        .write_all(bytes)
                        .map_err(|err| CliError::io(candidate.as_path(), err)),
                    PrestageSource::Store { store, id, encoded } => {
                        stream_object_to_file(store, id, encoded, &mut file, candidate.as_path())
                    }
                };
                let res = write_res.and_then(|()| {
                    if exec {
                        set_exec(&file, true).map_err(|err| CliError::io(candidate.as_path(), err))
                    } else {
                        Ok(())
                    }
                });
                drop(file);
                if let Err(err) = res {
                    let _ = unlinkat(parent_fd, temp_name, AtFlags::empty());
                    return Err(err);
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
