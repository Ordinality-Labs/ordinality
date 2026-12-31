//! Step 5 coalesced finalization helpers for [`super::execute_transaction`].

#[cfg(any(unix, test))]
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
#[cfg(any(unix, test))]
use std::path::{Path, PathBuf};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_kernel::hash::ObjectId;

#[cfg(any(unix, test))]
use super::PrecomputedPlan;
use super::{CoalescedRun, PreStagedWrites};
#[cfg(target_os = "linux")]
use crate::wc::checkout::sync::syncfs_dir;
#[cfg(any(unix, test))]
use crate::wc::checkout::{
    abs_path, ancestors, dirs_of, is_real_dir, os_name, split_last, MarkerDirty,
};
use crate::wc::checkout::{marker_path, plan, remove_marker, Action, CheckoutReport, Ctx};
#[cfg(any(unix, test))]
use crate::wc::portable::is_hfs_repository_alias;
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

    /// Notes `rel` (`b""` for the working-copy root) if it and every ancestor
    /// along it are still real directories on disk (never following a symlink).
    #[cfg(any(unix, test))]
    fn note_surviving_dir(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let mut cur = self.root().to_path_buf();
        if rel.is_empty() {
            self.dirty_dirs.insert(cur);
            return Ok(());
        }
        for comp in rel.split(|&b| b == b'/') {
            let Some(os) = os_name(comp) else {
                return Ok(());
            };
            cur.push(os);
            match fs::symlink_metadata(&cur) {
                Ok(metadata) if is_real_dir(&metadata) => {}
                Ok(_) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(CliError::io(cur.as_path(), e)),
            }
        }
        self.dirty_dirs.insert(cur);
        Ok(())
    }

    /// Notes the working-copy root and every surviving real ancestor directory
    /// of `rel`. Legacy fallback on resume when a marker predates persisted
    /// planned dirty directories.
    #[cfg(any(unix, test))]
    fn note_surviving_ancestors(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let (parent, _) = split_last(rel);
        let mut cur = self.root().to_path_buf();
        self.dirty_dirs.insert(cur.clone());
        if parent.is_empty() {
            return Ok(());
        }
        for comp in parent.split(|&b| b == b'/') {
            let Some(os) = os_name(comp) else {
                break;
            };
            cur.push(os);
            match fs::symlink_metadata(&cur) {
                Ok(metadata) if is_real_dir(&metadata) => {
                    self.dirty_dirs.insert(cur.clone());
                }
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(CliError::io(cur.as_path(), e)),
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn probe_real_dir(root: &Path, rel: &[u8]) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(abs_path(root, rel)?)
        .ok()
        .filter(is_real_dir)
        .map(|m| m.dev())
}

#[cfg(all(not(target_os = "linux"), any(unix, test)))]
fn probe_real_dir(root: &Path, rel: &[u8]) -> Option<()> {
    fs::symlink_metadata(abs_path(root, rel)?)
        .ok()
        .filter(is_real_dir)
        .map(|_| ())
}

#[cfg(any(unix, test))]
pub(super) fn collect_upfront_planned_dirs(
    root: &Path,
    precomputed: &PrecomputedPlan,
    planned_dirs: &mut BTreeSet<Vec<u8>>,
    #[cfg(target_os = "linux")] verified_dir_devs: &mut HashMap<Vec<u8>, u64>,
) {
    for path in &precomputed.removals {
        planned_dirs.insert(split_last(path).0.to_vec());
    }
    let mut checked = HashMap::new();
    for dir in dirs_of(precomputed.removals.iter()) {
        let info = probe_real_dir(root, &dir);
        if info.is_some() {
            planned_dirs.insert(split_last(&dir).0.to_vec());
        }
        checked.insert(dir, info);
    }
    for (path, _) in &precomputed.writes {
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            continue;
        }
        planned_dirs.insert(split_last(path).0.to_vec());
        let mut ancestor_missing = false;
        for anc in ancestors(path) {
            if ancestor_missing {
                planned_dirs.insert(split_last(anc).0.to_vec());
                continue;
            }
            let info = if let Some(&cached) = checked.get(anc) {
                cached
            } else {
                let probed = probe_real_dir(root, anc);
                checked.insert(anc.to_vec(), probed);
                probed
            };
            #[cfg(target_os = "linux")]
            if let Some(dev) = info {
                if !verified_dir_devs.contains_key(anc) {
                    verified_dir_devs.insert(anc.to_vec(), dev);
                }
            } else {
                ancestor_missing = true;
                planned_dirs.insert(split_last(anc).0.to_vec());
            }
            #[cfg(not(target_os = "linux"))]
            if info.is_none() {
                ancestor_missing = true;
                planned_dirs.insert(split_last(anc).0.to_vec());
            }
        }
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
    #[cfg(all(not(target_os = "linux"), any(unix, test)))]
    let surviving = collect_surviving_dirty_dirs(&ctx.dirty_dirs)?;
    #[cfg(any(unix, test))]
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
    #[cfg(any(unix, test))]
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

#[cfg(all(not(target_os = "linux"), any(unix, test)))]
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

#[cfg_attr(all(not(unix), not(test)), allow(dead_code))]
pub(in crate::wc::checkout) fn note_resume_dirty_dirs(
    ctx: &mut Ctx<'_>,
    removals: &[Vec<u8>],
    empty_dirs: &[Vec<u8>],
    writes: &[(Vec<u8>, Entry)],
) -> Result<(), CliError> {
    #[cfg(all(not(unix), not(test)))]
    {
        let _ = (ctx, removals, empty_dirs, writes);
        Ok(())
    }
    #[cfg(any(unix, test))]
    {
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
}

#[cfg(any(unix, test))]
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

    let mut unstaged: Vec<(Vec<u8>, Entry)> = Vec::new();
    for (path, entry) in writes {
        let Some(mut prepared) = pre_staged.remove(path) else {
            unstaged.push((path.clone(), entry.clone()));
            continue;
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
    }

    // Drop any unconsumed pre-staged temp files before `ctx.write_entries`
    // stages with the same checkout nonce so temp names cannot collide.
    *pre_staged = PreStagedWrites::default();
    if !unstaged.is_empty() {
        ctx.write_entries(&unstaged, actions)?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod wc_state_tests;
