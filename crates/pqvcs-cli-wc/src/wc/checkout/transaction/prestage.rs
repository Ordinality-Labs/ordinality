//! Linux pre-staging of eligible regular-file writes before Barrier 2
//! (`syncfs(2)`), using [`DirFdCache`] and `openat`/`unlinkat` to enforce
//! working-copy symlink containment.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::history::EntryKind;
use rustix::fs::{openat, unlinkat, AtFlags, Mode as FsMode, OFlags};
use rustix::io::Errno;

use super::{PreStagedWrites, UpfrontPlan};
use crate::wc::checkout::dir_cache::{self, DirFdCache, DirLookup};
use crate::wc::checkout::staging::PreparedWrite;
use crate::wc::checkout::sync::{PendingSync, SYNCFS_WAVE_MAX_BYTES, SYNCFS_WAVE_MAX_FILES};
use crate::wc::checkout::{abs_path, ancestors, set_exec, split_last, temp_path_with, Staged};
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::PathState;
use crate::wc::tree::CachedBlobs;

/// Pre-stages eligible regular-file writes into temp files on Linux before
/// Barrier 2 (`record_batch_coalesced_with_op_ids`'s `syncfs(2)`), without
/// mutating any existing working-copy file or directory.
pub(super) fn pre_stage_writes_linux(
    repo: &Repo,
    upfront: &UpfrontPlan,
    cached_blobs: Option<&CachedBlobs>,
    nonce: &str,
    repo_dev: u64,
    out: &mut PreStagedWrites,
) -> Result<(), CliError> {
    let writes = &upfront.precomputed.writes;
    if writes.is_empty() || writes.len() > SYNCFS_WAVE_MAX_FILES {
        return Ok(());
    }

    let removals: HashSet<&[u8]> = upfront
        .precomputed
        .removals
        .iter()
        .map(Vec::as_slice)
        .collect();
    let folding = repo.config().name_folding();
    let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
    let mut dir_cache = DirFdCache::new(repo.root(), dir_cache::DEFAULT_DIR_FD_CACHE_CAP, folding)?;
    let mut total_bytes: usize = 0;
    let mut seq: u64 = 1;
    let store = repo.store();

    for (path, entry) in writes {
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
        let parent_dev = match dir_cache.cached_dev(parent_rel) {
            Ok(Some(dev)) => dev,
            Ok(None) => {
                if !matches!(
                    dir_cache.resolve(repo.root(), parent_rel)?,
                    DirLookup::Dir(_)
                ) {
                    continue;
                }
                match dir_cache.cached_dev(parent_rel) {
                    Ok(Some(dev)) => dev,
                    _ => continue,
                }
            }
            Err(_) => continue,
        };
        if parent_dev != repo_dev {
            continue;
        }

        // Check cached planning blobs before reading from the object store.
        let cached = cached_blobs.and_then(|blobs| blobs.get(&entry.target));
        let owned_bytes;
        let (bytes, was_hit): (&[u8], bool) = if let Some(ref b) = cached {
            (b, true)
        } else {
            owned_bytes = pqvcs_kernel::chunk::read_file(store, &entry.target)?;
            (&owned_bytes, false)
        };
        if total_bytes.saturating_add(bytes.len()) > SYNCFS_WAVE_MAX_BYTES {
            break;
        }
        if was_hit {
            dir_cache::note_blob_handoff_hit();
        } else {
            dir_cache::note_blob_handoff_miss();
        }

        let DirLookup::Dir(parent_fd) = dir_cache.resolve(repo.root(), parent_rel)? else {
            continue;
        };
        let temp = create_prestaged_temp(
            parent_fd,
            &abs,
            bytes,
            entry.kind == EntryKind::Executable,
            nonce,
            &mut seq,
        )?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        out.insert(
            path.clone(),
            PreparedWrite::Staged {
                abs,
                staged: Staged::Temp {
                    temp,
                    dir_link: false,
                    state: PathState::Normal(entry.clone()),
                },
                pending_sync: PendingSync::None,
            },
        );
    }

    Ok(())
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
