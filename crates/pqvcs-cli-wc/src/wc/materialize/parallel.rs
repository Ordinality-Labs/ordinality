//! Main-thread pre-resolution and bounded scoped parallel regular-file writes
//! for [`Materializer::write_entries_batched`].

use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(not(unix))]
use std::fs;
#[cfg(unix)]
use std::fs::{self, File};
#[cfg(unix)]
use std::io;
use std::io::Write;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(not(unix))]
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{decode_content_slice, has_tag, Blob};
use pqvcs_kernel::store::ObjectStore;
#[cfg(unix)]
use rustix::fs::{openat, Mode as FsMode, OFlags};

#[cfg(not(unix))]
use crate::wc::checkout::abs_path;
#[cfg(unix)]
use crate::wc::checkout::dir_cache::{abs_path_or_root, DirLookup};
#[cfg(unix)]
use crate::wc::checkout::os_name;
use crate::wc::checkout::run_scoped_stage;
use crate::wc::checkout::{ancestors, split_last};
use crate::wc::state::Entry;

use super::{
    ancestor_blocked_error, is_existing_target_create_error, unnameable_error, Materializer,
    MATERIALIZE_BATCH_SIZE,
};

enum MatSlot<'w> {
    Worker {
        rel: &'w [u8],
        entry: &'w Entry,
        encoded: &'w [u8],
    },
    DeferredInline {
        rel: &'w [u8],
        entry: &'w Entry,
        prepared_target: bool,
    },
}

struct MatWorkerTask<'a> {
    slot_idx: usize,
    #[cfg(unix)]
    parent_fd: BorrowedFd<'a>,
    #[cfg(unix)]
    leaf_os: &'a OsStr,
    #[cfg(unix)]
    display: std::path::PathBuf,
    #[cfg(not(unix))]
    abs: PathBuf,
    encoded: &'a [u8],
    executable: bool,
    allow_existing_retry: bool,
}

enum MatWorkerOk {
    Written,
    ExistingTarget,
}

#[cfg(unix)]
fn mat_wave_max_dirs(dir_cache_cap: usize) -> usize {
    (dir_cache_cap.saturating_mul(3) / 4).max(1)
}

fn write_materialized_regular_worker(task: &MatWorkerTask<'_>) -> Result<MatWorkerOk, CliError> {
    let bytes =
        decode_content_slice(task.encoded, Blob::TAG).map_err(pqvcs_kernel::KernelError::from)?;

    #[cfg(unix)]
    {
        let mode: u32 = if task.executable { 0o755 } else { 0o644 };
        let fd = match openat(
            task.parent_fd,
            task.leaf_os,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            FsMode::from_raw_mode(mode as _),
        ) {
            Ok(fd) => fd,
            Err(e) => {
                let err = CliError::io(task.display.as_path(), io::Error::from(e));
                if task.allow_existing_retry && is_existing_target_create_error(&err) {
                    return Ok(MatWorkerOk::ExistingTarget);
                }
                return Err(err);
            }
        };
        let mut file = File::from(fd);
        file.write_all(bytes)
            .map_err(|source| CliError::io(task.display.as_path(), source))?;
        if task.executable {
            let perms = fs::Permissions::from_mode(mode);
            file.set_permissions(perms)
                .map_err(|source| CliError::io(task.display.as_path(), source))?;
        }
        Ok(MatWorkerOk::Written)
    }

    #[cfg(not(unix))]
    {
        let _ = task.executable;
        let mut file = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&task.abs)
        {
            Ok(file) => file,
            Err(source) => {
                let err = CliError::io(task.abs.as_path(), source);
                if task.allow_existing_retry && is_existing_target_create_error(&err) {
                    return Ok(MatWorkerOk::ExistingTarget);
                }
                return Err(err);
            }
        };
        file.write_all(bytes)
            .map_err(|source| CliError::io(task.abs.as_path(), source))?;
        Ok(MatWorkerOk::Written)
    }
}

impl<'a> Materializer<'a> {
    pub(super) fn write_entries_batched_parallel(
        &mut self,
        store: &dyn ObjectStore,
        entries: &[(Vec<u8>, Entry)],
    ) -> Result<(), CliError> {
        for chunk in entries.chunks(MATERIALIZE_BATCH_SIZE) {
            let mut ids: Vec<&ObjectId> = Vec::new();
            let mut seen: HashSet<&ObjectId> = HashSet::new();
            for (_, entry) in chunk {
                if matches!(
                    entry.kind,
                    EntryKind::File | EntryKind::Executable | EntryKind::Symlink
                ) && seen.insert(&entry.target)
                {
                    ids.push(&entry.target);
                }
            }
            let prefetched: HashMap<&ObjectId, Vec<u8>> = if ids.is_empty() {
                HashMap::new()
            } else {
                match store.get_batch(&ids) {
                    Ok(payloads) if payloads.len() == ids.len() => {
                        ids.into_iter().zip(payloads).collect()
                    }
                    _ => HashMap::new(),
                }
            };

            self.write_prefetched_chunk_parallel(store, chunk, &prefetched)?;
        }
        Ok(())
    }

    fn write_prefetched_chunk_parallel(
        &mut self,
        store: &dyn ObjectStore,
        chunk: &[(Vec<u8>, Entry)],
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<(), CliError> {
        let mut cursor: usize = 0;
        #[cfg(unix)]
        let max_dirs = mat_wave_max_dirs(self.dir_cache.cap());

        while cursor < chunk.len() {
            let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
            #[cfg(unix)]
            let mut wave_parents: HashSet<&[u8]> = HashSet::new();
            let start = cursor;

            while let Some((rel, _)) = chunk.get(cursor) {
                let conflict = cursor > start
                    && (ancestors(rel).any(|anc| {
                        seen_paths.contains(anc)
                            || (self.folding.any() && seen_paths.contains(&self.folding.key(anc)))
                    }) || (self.folding.any() && seen_paths.contains(&self.folding.key(rel))));
                if conflict {
                    break;
                }
                #[cfg(unix)]
                {
                    let (parent, _) = split_last(rel);
                    if cursor > start
                        && !parent.is_empty()
                        && !wave_parents.contains(parent)
                        && wave_parents.len() >= max_dirs
                    {
                        break;
                    }
                    if !parent.is_empty() {
                        wave_parents.insert(parent);
                    }
                }
                seen_paths.insert(if self.folding.any() {
                    self.folding.key(rel)
                } else {
                    rel.clone()
                });
                cursor = cursor.saturating_add(1);
            }

            let sub = chunk.get(start..cursor).unwrap_or(&[]);
            self.write_conflict_free_subbatch(store, sub, prefetched)?;
        }
        Ok(())
    }

    fn write_conflict_free_subbatch(
        &mut self,
        store: &dyn ObjectStore,
        sub: &[(Vec<u8>, Entry)],
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<(), CliError> {
        let mut slots: Vec<MatSlot<'_>> = Vec::with_capacity(sub.len());
        let mut early_err: Option<CliError> = None;

        // Pass A (main thread): ensure parents, run case-folding
        // `prepare_write_target`, and warm `DirFdCache` before spawning workers.
        for (rel, entry) in sub {
            if let Err(err) = self.ensure_parents(rel) {
                early_err = Some(err);
                break;
            }
            if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                slots.push(MatSlot::DeferredInline {
                    rel,
                    entry,
                    prepared_target: false,
                });
                continue;
            }
            let prepared_target = if self.folding.any() {
                if let Err(err) = self.prepare_write_target(rel) {
                    early_err = Some(err);
                    break;
                }
                true
            } else {
                false
            };

            let encoded = prefetched
                .get(&entry.target)
                .filter(|enc| has_tag(enc, Blob::TAG))
                .map(Vec::as_slice);
            let Some(encoded) = encoded else {
                slots.push(MatSlot::DeferredInline {
                    rel,
                    entry,
                    prepared_target,
                });
                continue;
            };

            #[cfg(unix)]
            let ready = {
                let (parent, leaf) = split_last(rel);
                if os_name(leaf).is_none() {
                    early_err = Some(unnameable_error(rel));
                    break;
                }
                match self.dir_cache.resolve(self.root, parent) {
                    Ok(DirLookup::Dir(_)) => true,
                    #[cfg(not(target_os = "linux"))]
                    Ok(DirLookup::SearchOnly) => false,
                    Ok(DirLookup::Blocked(blocker)) => {
                        early_err = Some(ancestor_blocked_error(&blocker));
                        break;
                    }
                    Ok(DirLookup::Absent | DirLookup::Unnameable) => {
                        early_err = Some(unnameable_error(rel));
                        break;
                    }
                    Err(err) => {
                        early_err = Some(err);
                        break;
                    }
                }
            };
            #[cfg(not(unix))]
            let ready = if abs_path(self.root, rel).is_some() {
                true
            } else {
                early_err = Some(unnameable_error(rel));
                break;
            };

            if ready {
                slots.push(MatSlot::Worker {
                    rel,
                    entry,
                    encoded,
                });
            } else {
                slots.push(MatSlot::DeferredInline {
                    rel,
                    entry,
                    prepared_target,
                });
            }
        }

        // Pass B (scoped parallel workers): write eligible regular files.
        let allow_existing_retry = !self.folding.any();
        let mut worker_results_by_slot: Vec<Option<Result<MatWorkerOk, CliError>>> =
            (0..slots.len()).map(|_| None).collect();
        let mut fallback_inline_slots: Vec<bool> = vec![false; slots.len()];

        {
            let mut tasks: Vec<MatWorkerTask<'_>> = Vec::new();
            for (slot_idx, slot) in slots.iter().enumerate() {
                let MatSlot::Worker {
                    rel,
                    entry,
                    encoded,
                } = slot
                else {
                    continue;
                };
                #[cfg(unix)]
                let (parent_fd, leaf_os, display) = {
                    let (parent, leaf) = split_last(rel);
                    let Some(parent_fd) = self.dir_cache.get_cached(parent) else {
                        if let Some(flag) = fallback_inline_slots.get_mut(slot_idx) {
                            *flag = true;
                        }
                        continue;
                    };
                    let Some(leaf_os) = os_name(leaf) else {
                        if let Some(flag) = fallback_inline_slots.get_mut(slot_idx) {
                            *flag = true;
                        }
                        continue;
                    };
                    (parent_fd, leaf_os, abs_path_or_root(self.root, rel))
                };
                #[cfg(not(unix))]
                let Some(abs) = abs_path(self.root, rel) else {
                    if let Some(flag) = fallback_inline_slots.get_mut(slot_idx) {
                        *flag = true;
                    }
                    continue;
                };
                tasks.push(MatWorkerTask {
                    slot_idx,
                    #[cfg(unix)]
                    parent_fd,
                    #[cfg(unix)]
                    leaf_os,
                    #[cfg(unix)]
                    display,
                    #[cfg(not(unix))]
                    abs,
                    encoded,
                    executable: entry.kind == EntryKind::Executable,
                    allow_existing_retry,
                });
            }

            let outcomes = run_scoped_stage(&tasks, write_materialized_regular_worker);
            for (task, outcome_opt) in tasks.iter().zip(outcomes) {
                if let Some(slot) = worker_results_by_slot.get_mut(task.slot_idx) {
                    *slot = outcome_opt;
                }
            }
        }

        // Pass C (main thread, original index order): update listings, handle
        // existing-target retries and deferred inline entries, and report the
        // lowest-index error on failure.
        for (slot_idx, slot) in slots.into_iter().enumerate() {
            match slot {
                MatSlot::Worker {
                    rel,
                    entry,
                    encoded,
                } => {
                    let was_fallback_inline = fallback_inline_slots
                        .get(slot_idx)
                        .copied()
                        .unwrap_or(false);
                    if was_fallback_inline {
                        self.write_entry_after_parents(
                            store,
                            rel,
                            entry,
                            prefetched,
                            self.folding.any(),
                        )?;
                        continue;
                    }
                    let outcome = worker_results_by_slot
                        .get_mut(slot_idx)
                        .and_then(Option::take);
                    match outcome {
                        Some(Ok(MatWorkerOk::Written)) => {
                            self.note_created_listing(rel);
                        }
                        Some(Ok(MatWorkerOk::ExistingTarget)) => {
                            let bytes = decode_content_slice(encoded, Blob::TAG)
                                .map_err(pqvcs_kernel::KernelError::from)?;
                            let executable = entry.kind == EntryKind::Executable;
                            self.prepare_write_target(rel)?;
                            self.create_regular_file(rel, bytes, executable)?;
                            self.note_created_listing(rel);
                        }
                        Some(Err(err)) => return Err(err),
                        None => {
                            self.write_entry_after_parents(
                                store,
                                rel,
                                entry,
                                prefetched,
                                self.folding.any(),
                            )?;
                        }
                    }
                }
                MatSlot::DeferredInline {
                    rel,
                    entry,
                    prepared_target,
                } => {
                    self.write_entry_after_parents(store, rel, entry, prefetched, prepared_target)?;
                }
            }
        }

        if let Some(err) = early_err {
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn write_entry_after_parents(
        &mut self,
        store: &dyn ObjectStore,
        rel: &[u8],
        entry: &Entry,
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
        prepared_target: bool,
    ) -> Result<(), CliError> {
        match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = Self::read_materialized_bytes(store, &entry.target, prefetched)?;
                let executable = entry.kind == EntryKind::Executable;
                if prepared_target {
                    self.create_regular_file(rel, &bytes, executable)?;
                    self.note_created_listing(rel);
                } else {
                    self.create_or_replace(rel, |this| {
                        this.create_regular_file(rel, &bytes, executable)
                    })?;
                }
            }
            EntryKind::Symlink => {
                let bytes = Self::read_materialized_bytes(store, &entry.target, prefetched)?;
                self.create_or_replace(rel, |this| this.create_symlink(rel, &bytes))?;
            }
            EntryKind::Conflict | EntryKind::Submodule | EntryKind::Directory => {}
        }
        Ok(())
    }
}
