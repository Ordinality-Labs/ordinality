//! Step 5 coalesced finalization helpers for [`super::execute_transaction`].

use std::collections::{BTreeSet, HashMap};
use std::fs;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_kernel::hash::ObjectId;

use super::{CoalescedRun, PreStagedWrites};
#[cfg(target_os = "linux")]
use crate::wc::checkout::sync::syncfs_dir;
use crate::wc::checkout::{
    is_real_dir, marker_path, plan, remove_marker, Action, CheckoutReport, Ctx, MarkerDirty,
};
use crate::wc::state::{Entry, StagedWcState, WcState, WcStateDelta};
use crate::wc::tree::CachedTrees;

impl<'a> Ctx<'a> {
    /// Applies `next_delta` onto `old` and returns the checkout report, state,
    /// delta, cached trees, and mutable [`OpIndex`] borrow.
    #[allow(clippy::type_complexity)]
    pub(in crate::wc::checkout) fn into_report_and_state(
        mut self,
        target_tree: Option<&ObjectId>,
        saw_empty_dir: bool,
    ) -> (
        CheckoutReport,
        WcState,
        Option<WcStateDelta>,
        CachedTrees,
        &'a mut OpIndex,
    ) {
        let delta =
            plan::finalize_wc_state(&mut self.old, self.next_delta, target_tree, saw_empty_dir);
        (
            self.report,
            self.old,
            delta,
            self.cache.into_cached_trees(),
            self.idx,
        )
    }
}

/// Removes `.ord/checkout-pending` without calling `flush_dir` (caller flushes
/// via coalesced `syncfs(2)` or a deduplicated `flush_dir`).
fn remove_marker_nosync(repo: &Repo) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

/// Step 5 coalesced finalization: persists `.ord/wc-state`, commits `.ord/head`,
/// removes `.ord/checkout-pending`, and flushes surviving dirty directories in
/// one final `syncfs(2)` barrier on Linux same-mount (or `SyncPool` +
/// deduplicated `flush_dir` on cross-mount / fallback / non-Linux).
#[allow(clippy::too_many_arguments)]
pub(in crate::wc::checkout) fn finalize_coalesced(
    ctx: Ctx<'_>,
    repo: &Repo,
    from: &ObjectId,
    to: &ObjectId,
    from_empty: bool,
    (to_saw_submodule, to_saw_empty_dir): (bool, bool),
    coalesced: CoalescedRun<'_>,
) -> Result<(CheckoutReport, WcState, CachedTrees), CliError> {
    let synced =
        crate::wc::checkout::plan::can_bind_base_tree(&ctx, from, from_empty, to_saw_submodule);

    // Collect surviving dirty working-copy directories before consuming `ctx`.
    #[cfg(target_os = "linux")]
    let syncfs_enabled = ctx.syncfs_enabled;
    #[cfg(target_os = "linux")]
    let expected_dev = syncfs_enabled
        .then_some(coalesced.coalesce_final_syncfs_dev)
        .flatten();
    #[cfg(target_os = "linux")]
    let (surviving, all_on_expected_dev) =
        collect_surviving_dirty_dirs(&ctx.dirty_dirs, expected_dev)?;
    #[cfg(not(target_os = "linux"))]
    let surviving = collect_surviving_dirty_dirs(&ctx.dirty_dirs)?;
    let sync_pool = crate::wc::checkout::sync::SyncPool::shared();
    ctx.cache.persist_local_stats(repo);
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let (report, mut next, delta, cached_trees, idx) =
        ctx.into_report_and_state(synced.then_some(to), to_saw_empty_dir);

    let needs_wc_state_save = delta.is_some() || !next.has_on_disk_base();
    let mut staged_wc_state: Option<StagedWcState> = None;

    #[cfg(target_os = "linux")]
    let can_coalesce_syncfs = expected_dev.is_some() && all_on_expected_dev;

    #[cfg(target_os = "linux")]
    if can_coalesce_syncfs {
        coalesced.hooks.before_final_syncfs(repo, idx, &next)?;
        if needs_wc_state_save {
            staged_wc_state = next.stage_with_delta(repo, delta.as_ref())?;
        }

        let ws_dir =
            File::open(repo.workspace_dir()).map_err(|e| CliError::io(repo.workspace_dir(), e))?;
        match syncfs_dir(&ws_dir) {
            Ok(()) => {
                #[cfg(test)]
                for dir in &surviving {
                    pqvcs_cli_core::repo::dir_flush_log::record(dir);
                }

                let mut needs_ws_dir_flush = false;
                if let Some(staged) = staged_wc_state.take() {
                    staged.commit_nosync(&mut next)?;
                    needs_ws_dir_flush = true;
                } else if needs_wc_state_save {
                    next.save_with_delta(repo, delta.as_ref())?;
                }
                if let Some(head) = coalesced.staged_head {
                    head.commit_nosync()?;
                    remove_marker_nosync(repo)?;
                    flush_dir(repo.workspace_dir())?;
                    if repo.dir() != repo.workspace_dir() {
                        flush_dir(repo.dir())?;
                    }
                } else if needs_ws_dir_flush {
                    remove_marker_nosync(repo)?;
                    flush_dir(repo.workspace_dir())?;
                } else {
                    remove_marker(repo)?;
                }
                // Barrier 2 (`record_batch_coalesced_with_op_ids`) already persisted
                // `.ord/wc-rev` before its `syncfs(2)`, so skip the redundant
                // post-Barrier 3 View decode and `.ord/wc-rev` read.
                return Ok((report, next, cached_trees));
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(code)
                        if code == rustix::io::Errno::NOSYS.raw_os_error()
                            || code == rustix::io::Errno::PERM.raw_os_error()
                ) =>
            {
                // Fall through to `flush_surviving_dirs_fallback` before
                // syncing and committing `.ord/wc-state`, `.ord/head`, and
                // removing `.ord/checkout-pending`.
            }
            Err(err) => return Err(CliError::io(repo.workspace_dir(), err)),
        }
    }

    let current_view = idx.current_view().cloned();

    // Cross-mount, Linux `syncfs` fallback, or non-Linux path:
    // 1. Flush surviving dirty working-copy directories BEFORE removing the
    //    checkout marker so WC mutations are durable prior to marker removal.
    flush_surviving_dirs_fallback(&surviving, &sync_pool)?;

    // 2. Sync and commit `.ord/wc-state` (or append + `sync_data` on an
    //    existing journal) before sharing the single `flush_dir` below.
    let mut needs_ws_dir_flush = false;
    if needs_wc_state_save {
        if staged_wc_state.is_none() {
            staged_wc_state = next.stage_with_delta(repo, delta.as_ref())?;
        }
        if let Some(staged) = staged_wc_state.take() {
            staged.sync_file()?;
            staged.commit_nosync(&mut next)?;
            needs_ws_dir_flush = true;
        } else {
            next.save_with_delta(repo, delta.as_ref())?;
        }
    }

    // 3. Commit `.ord/head` (syncing its temp file first if needed) and remove
    //    `.ord/checkout-pending`, then share one deduplicated `flush_dir`.
    if let Some(head) = coalesced.staged_head {
        if coalesced.head_needs_file_sync {
            head.sync_file()?;
        }
        head.commit_nosync()?;
        remove_marker_nosync(repo)?;
        flush_dir(repo.workspace_dir())?;
        if repo.dir() != repo.workspace_dir() {
            flush_dir(repo.dir())?;
        }
    } else if needs_ws_dir_flush {
        remove_marker_nosync(repo)?;
        flush_dir(repo.workspace_dir())?;
    } else {
        remove_marker(repo)?;
    }
    repo.sync_wc_rev_from_view_id(current_view.as_ref());
    Ok((report, next, cached_trees))
}

#[cfg(target_os = "linux")]
pub(super) fn collect_surviving_dirty_dirs(
    dirty_dirs: &BTreeSet<PathBuf>,
    expected_dev: Option<u64>,
) -> Result<(Vec<PathBuf>, bool), CliError> {
    use std::os::unix::fs::MetadataExt;

    let mut surviving = Vec::with_capacity(dirty_dirs.len());
    let mut all_on_expected_dev = expected_dev.is_some();
    for dir in dirty_dirs {
        match fs::symlink_metadata(dir) {
            Ok(metadata) if is_real_dir(&metadata) => {
                if let Some(dev) = expected_dev
                    && metadata.dev() != dev
                {
                    all_on_expected_dev = false;
                }
                surviving.push(dir.clone());
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => return Err(CliError::io(dir, e)),
        }
    }
    Ok((surviving, all_on_expected_dev))
}

#[cfg(not(target_os = "linux"))]
fn collect_surviving_dirty_dirs(dirty_dirs: &BTreeSet<PathBuf>) -> Result<Vec<PathBuf>, CliError> {
    let mut surviving = Vec::with_capacity(dirty_dirs.len());
    for dir in dirty_dirs {
        match fs::symlink_metadata(dir) {
            Ok(metadata) if is_real_dir(&metadata) => surviving.push(dir.clone()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => return Err(CliError::io(dir, e)),
        }
    }
    Ok(surviving)
}

pub(in crate::wc::checkout) fn note_resume_dirty_dirs(
    ctx: &mut Ctx<'_>,
    removals: &[Vec<u8>],
    empty_dirs: &[Vec<u8>],
    writes: &[(Vec<u8>, Entry)],
) -> Result<(), CliError> {
    match ctx.marker.take().map(|m| m.dirty) {
        Some(MarkerDirty::Planned(dirs)) => {
            for dir in &dirs {
                ctx.note_surviving_dir(dir)?;
            }
        }
        Some(MarkerDirty::Legacy) => {
            for path in removals
                .iter()
                .chain(empty_dirs.iter())
                .chain(writes.iter().map(|(p, _)| p))
            {
                ctx.note_surviving_ancestors(path)?;
            }
        }
        Some(MarkerDirty::Pending) | None => {}
    }
    Ok(())
}

fn flush_surviving_dirs_fallback(
    surviving: &[PathBuf],
    sync_pool: &crate::wc::checkout::sync::SyncPool,
) -> Result<(), CliError> {
    if surviving.is_empty() {
        return Ok(());
    }
    #[cfg(test)]
    for dir in surviving {
        pqvcs_cli_core::repo::dir_flush_log::record(dir);
    }
    #[cfg(unix)]
    {
        if let [only] = surviving {
            return pqvcs_cli_core::repo::flush_dir_raw(only);
        }
        sync_pool.flush_dirs(surviving.to_vec())
    }
    #[cfg(not(unix))]
    {
        let _ = sync_pool;
        Ok(())
    }
}

/// Commits pre-staged writes without extra sync barriers, falling back to `ctx.write_entries`.
pub(in crate::wc::checkout) fn write_entries_with_prestaged(
    ctx: &mut Ctx<'_>,
    writes: &[(Vec<u8>, Entry)],
    actions: &HashMap<Vec<u8>, Action>,
    pre_staged: &mut PreStagedWrites,
) -> Result<(), CliError> {
    if pre_staged.is_empty() {
        return ctx.write_entries(writes, actions);
    }

    let mut remaining_start = 0usize;
    for (idx, (path, entry)) in writes.iter().enumerate() {
        let Some(mut prepared) = pre_staged.remove(path) else {
            break;
        };
        match actions.get(path) {
            Some(Action::Proceed) => {
                #[cfg(windows)]
                ctx.commit_prepared_write(path, entry, prepared, None)?;
                #[cfg(not(windows))]
                ctx.commit_prepared_write(path, entry, prepared)?;
                ctx.path_done()?;
            }
            Some(Action::Left) => {
                prepared.cleanup();
                ctx.leave(path);
                ctx.path_done()?;
            }
            _ => {
                prepared.cleanup();
                ctx.path_done()?;
            }
        }
        remaining_start = idx.saturating_add(1);
    }

    if let Some(rest) = writes.get(remaining_start..)
        && !rest.is_empty()
    {
        // Drop any unconsumed pre-staged temp files before `ctx.write_entries`
        // stages with the same checkout nonce so temp names cannot collide.
        *pre_staged = PreStagedWrites::default();
        ctx.write_entries(rest, actions)?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[path = "wc_state_tests.rs"]
mod wc_state_tests;
