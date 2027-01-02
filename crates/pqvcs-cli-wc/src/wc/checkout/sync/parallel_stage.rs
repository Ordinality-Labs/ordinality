//! Main-thread pre-resolution and bounded scoped parallel staging for
//! [`Ctx::write_entries_syncfs`] and [`Ctx::write_batch_fallback`].

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{has_tag, Blob};

use super::stage_pool::{run_scoped_stage, write_staged_temp_file, StagePayload, StageTempError};
use super::PendingSync;
use crate::wc::checkout::dir_cache;
#[cfg(unix)]
use crate::wc::checkout::dir_cache::DirLookup;
use crate::wc::checkout::path_helpers::{
    abs_path, ancestors, is_busy, reason_of, remove_entry, split_last,
};
use crate::wc::checkout::staging::{BatchGuard, PreparedWrite, Staged};
use crate::wc::checkout::{Action, Ctx, REPOSITORY_ALIAS};
use crate::wc::portable::{is_hfs_repository_alias, Problem};
use crate::wc::state::{self, Entry, PathState};

enum PayloadSrc<'w> {
    Cached(usize),
    Prefetched(&'w ObjectId),
}

struct WorkerPlan<'w> {
    path: &'w [u8],
    entry: &'w Entry,
    abs: PathBuf,
    temp: PathBuf,
    payload: PayloadSrc<'w>,
    exec: bool,
    #[cfg(target_os = "linux")]
    dev: Option<u64>,
}

enum StageSlot<'w> {
    Ready(PreparedWrite),
    DeferredInline { path: &'w [u8], entry: &'w Entry },
    Worker(WorkerPlan<'w>),
}

struct WorkerTask<'a> {
    slot_idx: usize,
    #[cfg(unix)]
    parent_fd: std::os::fd::BorrowedFd<'a>,
    temp: &'a PathBuf,
    payload: StagePayload<'a>,
    exec: bool,
    keep_open: bool,
}

type WorkerOutcome = Result<(Option<File>, usize), StageTempError>;

/// Cleans up any worker-created temp files that were not transferred into
/// `BatchGuard` before an early error.
struct UnclaimedTemps(Vec<Option<PathBuf>>);

impl Drop for UnclaimedTemps {
    fn drop(&mut self) {
        for temp in self.0.iter_mut().flatten() {
            let _ = remove_entry(temp, false);
        }
    }
}

impl<'a> Ctx<'a> {
    /// Stages a conflict-free slice of write entries using a main-thread
    /// pre-resolution pass followed by a bounded `std::thread::scope` worker
    /// pass when eligible regular-file count exceeds `SYNC_INLINE_THRESHOLD`.
    ///
    /// On Linux `syncfs` mode (`syncfs_caps` is `Some((max_bytes, max_files,
    /// wave_bytes, wave_files))`), stops consuming once the byte or file cap is
    /// reached and returns the number of leading entries consumed from `window`.
    pub(super) fn stage_window_parallel<'w>(
        &mut self,
        window: &'w [(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
        prefetched: &HashMap<&'w ObjectId, Vec<u8>>,
        use_syncfs: bool,
        #[cfg(target_os = "linux")] syncfs_caps: Option<(usize, usize, usize, usize)>,
        guard: &mut BatchGuard,
    ) -> Result<usize, CliError> {
        #[cfg(not(target_os = "linux"))]
        let _ = use_syncfs;

        let mut slots: Vec<StageSlot<'w>> = Vec::with_capacity(window.len());
        let mut cached_rcs: Vec<Rc<[u8]>> = Vec::new();
        let mut early_err: Option<CliError> = None;
        let mut consumed: usize = 0;
        #[cfg(target_os = "linux")]
        let (mut running_bytes, mut running_files) = match syncfs_caps {
            Some((_, _, wave_bytes, wave_files)) => (wave_bytes, wave_files),
            None => (0, 0),
        };

        // Pass A (main thread): pre-resolve parents, DirFdCache, payloads, and
        // unique temp paths before spawning scoped workers.
        for (path, entry) in window {
            let action = actions.get(path);
            let mut hit_inline_boundary = false;
            match action {
                Some(Action::Left) => {
                    slots.push(StageSlot::Ready(PreparedWrite::Leave));
                }
                Some(Action::Proceed) => {
                    if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
                        slots.push(StageSlot::Ready(PreparedWrite::Unmat(
                            REPOSITORY_ALIAS.to_vec(),
                        )));
                    } else {
                        match self.make_parents(path) {
                            Err(err) => {
                                early_err = Some(err);
                                break;
                            }
                            Ok(Err(reason)) => {
                                slots.push(StageSlot::Ready(PreparedWrite::Unmat(reason)));
                            }
                            Ok(Ok(())) => {
                                let Some(abs) = abs_path(self.root(), path) else {
                                    slots.push(StageSlot::Ready(PreparedWrite::Unmat(reason_of(
                                        Problem::NotUtf8,
                                    ))));
                                    consumed = consumed.saturating_add(1);
                                    continue;
                                };
                                let is_regular =
                                    matches!(entry.kind, EntryKind::File | EntryKind::Executable);
                                let has_cached =
                                    is_regular && self.cache.get_blob(&entry.target).is_some();
                                let has_prefetched_blob = is_regular
                                    && !has_cached
                                    && prefetched
                                        .get(&entry.target)
                                        .is_some_and(|enc| has_tag(enc, Blob::TAG));

                                if is_regular && (has_cached || has_prefetched_blob) {
                                    #[cfg(unix)]
                                    let dir_ready = {
                                        let (parent, _) = split_last(path);
                                        let root = self.repo.root();
                                        match self.dir_cache.resolve(root, parent) {
                                            Ok(DirLookup::Dir(_)) => true,
                                            Ok(_) => false,
                                            Err(err) => {
                                                early_err = Some(err);
                                                break;
                                            }
                                        }
                                    };
                                    #[cfg(not(unix))]
                                    let dir_ready = true;

                                    #[cfg(target_os = "linux")]
                                    let dev = if dir_ready && use_syncfs {
                                        let (parent, _) = split_last(path);
                                        match self.dir_cache.cached_dev(parent) {
                                            Ok(dev) => dev,
                                            Err(err) => {
                                                early_err = Some(CliError::io(abs.as_path(), err));
                                                break;
                                            }
                                        }
                                    } else {
                                        None
                                    };

                                    #[cfg(target_os = "linux")]
                                    let can_parallel = dir_ready && (!use_syncfs || dev.is_some());
                                    #[cfg(not(target_os = "linux"))]
                                    let can_parallel = dir_ready;

                                    if can_parallel {
                                        let (payload, byte_len) = if has_cached {
                                            if let Some(rc) = self.take_cached_blob(&entry.target) {
                                                dir_cache::note_blob_handoff_hit();
                                                let byte_len = rc.len();
                                                let rc_idx = cached_rcs.len();
                                                cached_rcs.push(rc);
                                                (PayloadSrc::Cached(rc_idx), byte_len)
                                            } else {
                                                slots.push(StageSlot::DeferredInline {
                                                    path,
                                                    entry,
                                                });
                                                consumed = consumed.saturating_add(1);
                                                hit_inline_boundary = true;
                                                #[cfg(target_os = "linux")]
                                                if syncfs_caps.is_some() && hit_inline_boundary {
                                                    break;
                                                }
                                                continue;
                                            }
                                        } else {
                                            dir_cache::note_blob_handoff_miss();
                                            let byte_len = prefetched
                                                .get(&entry.target)
                                                .map(|enc| {
                                                    StagePayload::EncodedBlob(enc).byte_len_hint()
                                                })
                                                .unwrap_or(0);
                                            (PayloadSrc::Prefetched(&entry.target), byte_len)
                                        };
                                        let temp = self.temp_path(&abs);
                                        slots.push(StageSlot::Worker(WorkerPlan {
                                            path,
                                            entry,
                                            abs,
                                            temp,
                                            payload,
                                            exec: entry.kind == EntryKind::Executable,
                                            #[cfg(target_os = "linux")]
                                            dev,
                                        }));
                                        #[cfg(target_os = "linux")]
                                        if let Some((max_bytes, max_files, _, _)) = syncfs_caps {
                                            running_files = running_files.saturating_add(1);
                                            running_bytes = running_bytes.saturating_add(byte_len);
                                            consumed = consumed.saturating_add(1);
                                            if running_files >= max_files
                                                || running_bytes >= max_bytes
                                            {
                                                break;
                                            }
                                            continue;
                                        }
                                        #[cfg(not(target_os = "linux"))]
                                        let _ = byte_len;
                                    } else {
                                        slots.push(StageSlot::DeferredInline { path, entry });
                                        hit_inline_boundary = true;
                                    }
                                } else {
                                    slots.push(StageSlot::DeferredInline { path, entry });
                                    hit_inline_boundary = true;
                                }
                            }
                        }
                    }
                }
                _ => {
                    slots.push(StageSlot::Ready(PreparedWrite::Skip));
                }
            }
            consumed = consumed.saturating_add(1);
            #[cfg(target_os = "linux")]
            if syncfs_caps.is_some() && hit_inline_boundary {
                break;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = hit_inline_boundary;
        }

        // Pass B (scoped parallel workers): borrow `dir_cache` immutably and
        // borrow `Rc<[u8]>` / `prefetched` slices as `&[u8]`.
        let keep_open = !cfg!(target_os = "linux") || !use_syncfs;
        let mut worker_results_by_slot: Vec<Option<WorkerOutcome>> =
            (0..slots.len()).map(|_| None).collect();
        let mut unclaimed = UnclaimedTemps((0..slots.len()).map(|_| None).collect());
        let mut fallback_inline_slots: Vec<bool> = vec![false; slots.len()];

        {
            let mut tasks: Vec<WorkerTask<'_>> = Vec::new();
            for (slot_idx, slot) in slots.iter().enumerate() {
                let StageSlot::Worker(plan) = slot else {
                    continue;
                };
                #[cfg(unix)]
                let Some(parent_fd) = self.dir_cache.get_cached(split_last(plan.path).0) else {
                    if let Some(flag) = fallback_inline_slots.get_mut(slot_idx) {
                        *flag = true;
                    }
                    continue;
                };
                let payload = match plan.payload {
                    PayloadSrc::Cached(rc_idx) => {
                        let Some(rc) = cached_rcs.get(rc_idx) else {
                            if let Some(flag) = fallback_inline_slots.get_mut(slot_idx) {
                                *flag = true;
                            }
                            continue;
                        };
                        StagePayload::Raw(rc)
                    }
                    PayloadSrc::Prefetched(id) => {
                        let Some(enc) = prefetched.get(id) else {
                            if let Some(flag) = fallback_inline_slots.get_mut(slot_idx) {
                                *flag = true;
                            }
                            continue;
                        };
                        StagePayload::EncodedBlob(enc)
                    }
                };
                tasks.push(WorkerTask {
                    slot_idx,
                    #[cfg(unix)]
                    parent_fd,
                    temp: &plan.temp,
                    payload,
                    exec: plan.exec,
                    keep_open,
                });
            }

            let outcomes = run_scoped_stage(&tasks, |task| {
                write_staged_temp_file(
                    #[cfg(unix)]
                    task.parent_fd,
                    task.temp,
                    task.payload,
                    task.exec,
                    task.keep_open,
                )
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
                if let Some(slot) = worker_results_by_slot.get_mut(task.slot_idx) {
                    *slot = Some(outcome);
                }
            }
        }

        // Pass C (main thread, original index order): assemble `PreparedWrite`
        // into `BatchGuard`, run any deferred inline items, and report the
        // lowest-index error on failure.
        for (slot_idx, slot) in slots.into_iter().enumerate() {
            match slot {
                StageSlot::Ready(prepared) => {
                    guard.0.push_back(prepared);
                }
                StageSlot::DeferredInline { path, entry } => {
                    let prepared =
                        self.stage_write_with_mode(path, entry, use_syncfs, prefetched)?;
                    guard.0.push_back(prepared);
                }
                StageSlot::Worker(plan) => {
                    let was_fallback_inline = fallback_inline_slots
                        .get(slot_idx)
                        .copied()
                        .unwrap_or(false);
                    if was_fallback_inline {
                        let prepared = self.stage_worker_plan_inline(
                            &plan,
                            &cached_rcs,
                            prefetched,
                            use_syncfs,
                        )?;
                        guard.0.push_back(prepared);
                        continue;
                    }
                    let outcome = worker_results_by_slot
                        .get_mut(slot_idx)
                        .and_then(Option::take);
                    match outcome {
                        Some(Ok((file_opt, written))) => {
                            if let Some(u) = unclaimed.0.get_mut(slot_idx) {
                                *u = None;
                            }
                            let pending_sync = {
                                #[cfg(target_os = "linux")]
                                {
                                    if use_syncfs {
                                        let Some(dev) = plan.dev else {
                                            let _ = remove_entry(&plan.temp, false);
                                            return Err(CliError::io(
                                                plan.abs.as_path(),
                                                io::Error::other("missing cached device id"),
                                            ));
                                        };
                                        PendingSync::SyncFs {
                                            dev,
                                            bytes: written,
                                        }
                                    } else {
                                        let Some(file) = file_opt else {
                                            let _ = remove_entry(&plan.temp, false);
                                            return Err(CliError::io(
                                                plan.abs.as_path(),
                                                io::Error::other("missing staged file handle"),
                                            ));
                                        };
                                        PendingSync::File(file)
                                    }
                                }
                                #[cfg(not(target_os = "linux"))]
                                {
                                    let _ = written;
                                    let Some(file) = file_opt else {
                                        let _ = remove_entry(&plan.temp, false);
                                        return Err(CliError::io(
                                            plan.abs.as_path(),
                                            io::Error::other("missing staged file handle"),
                                        ));
                                    };
                                    PendingSync::File(file)
                                }
                            };
                            guard.0.push_back(PreparedWrite::Staged {
                                abs: plan.abs,
                                staged: Staged::Temp {
                                    temp: plan.temp,
                                    dir_link: false,
                                    state: PathState::Normal(plan.entry.clone()),
                                },
                                pending_sync,
                            });
                        }
                        Some(Err(StageTempError::Io(err)))
                            if err.kind() == io::ErrorKind::NotFound =>
                        {
                            if let Some(first) = ancestors(plan.path).next() {
                                self.invalidate_dir_cache(first);
                            }
                            if let Err(reason) = self.make_parents(plan.path)? {
                                guard.0.push_back(PreparedWrite::Unmat(reason));
                                continue;
                            }
                            let prepared = self.stage_worker_plan_inline(
                                &plan,
                                &cached_rcs,
                                prefetched,
                                use_syncfs,
                            )?;
                            guard.0.push_back(prepared);
                        }
                        Some(Err(StageTempError::Io(err))) if is_busy(&err) => {
                            guard
                                .0
                                .push_back(PreparedWrite::Pending(state::reason::IN_USE));
                        }
                        Some(Err(StageTempError::Io(err))) => {
                            return Err(CliError::io(plan.abs.as_path(), err));
                        }
                        Some(Err(StageTempError::Kernel(err))) => {
                            return Err(err.into());
                        }
                        None => {
                            // Worker skipped this slot because an earlier slot
                            // errored; if we somehow reach here, stage inline.
                            let prepared = self.stage_worker_plan_inline(
                                &plan,
                                &cached_rcs,
                                prefetched,
                                use_syncfs,
                            )?;
                            guard.0.push_back(prepared);
                        }
                    }
                }
            }
        }

        if let Some(err) = early_err {
            return Err(err);
        }
        Ok(consumed)
    }

    fn stage_worker_plan_inline(
        &mut self,
        plan: &WorkerPlan<'_>,
        cached_rcs: &[Rc<[u8]>],
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
        use_syncfs: bool,
    ) -> Result<PreparedWrite, CliError> {
        let staged = match plan.payload {
            PayloadSrc::Cached(rc_idx) => {
                if let Some(rc) = cached_rcs.get(rc_idx) {
                    self.stage_file_recreating_parents(
                        plan.path, &plan.abs, rc, plan.exec, use_syncfs,
                    )?
                } else {
                    self.stage_object_file_recreating_parents(
                        plan.path,
                        &plan.abs,
                        &plan.entry.target,
                        plan.exec,
                        use_syncfs,
                        prefetched,
                    )?
                }
            }
            PayloadSrc::Prefetched(_) => self.stage_object_file_recreating_parents(
                plan.path,
                &plan.abs,
                &plan.entry.target,
                plan.exec,
                use_syncfs,
                prefetched,
            )?,
        };
        let (temp, pending_sync) = match staged {
            Ok(staged) => staged,
            Err(early) => return Ok(early),
        };
        Ok(PreparedWrite::Staged {
            abs: plan.abs.clone(),
            staged: Staged::Temp {
                temp,
                dir_link: false,
                state: PathState::Normal(plan.entry.clone()),
            },
            pending_sync,
        })
    }
}
