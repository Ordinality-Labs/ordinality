use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::OpIndex;
#[cfg(any(unix, test))]
use pqvcs_cli_core::repo::flush_dir;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::chunk::{read_file, read_file_from_encoded};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
#[cfg(unix)]
use rustix::fs::renameat;

use crate::wc::portable::{is_hfs_repository_alias, Problem};
use crate::wc::state::{self, Entry, PathState, WcState};
use crate::wc::tree::{CachedTrees, EmptyDirs};

use super::dir_cache;
#[cfg(unix)]
use super::dir_cache::DirLookup;
use super::fault::{self, Point};
use super::marker::{remove_marker, Marker};
#[cfg(any(unix, test))]
use super::marker::{write_marker, MarkerDirty};
use super::no_replace::NoReplaceResult;
#[cfg(unix)]
use super::path_helpers::os_name;
use super::path_helpers::{abs_path, ancestors, depth, dirs_of, is_busy, reason_of, split_last};
use super::plan::{self, rescue_parent};
#[cfg(windows)]
use super::staging::WindowsRecordMetadata;
use super::staging::{PreparedWrite, Staged, StagedGuard};
use super::sync::PendingSync;
use super::transaction;
use super::{
    reason, wait_for_retry, Action, CheckoutReport, Ctx, Disk, Mode, BACKOFF_MS, REPOSITORY_ALIAS,
};

impl<'a> Ctx<'a> {
    /// Prepares (stages) the target entry `e` at `path` on the main thread
    /// without calling `File::sync_all()` yet, keeping the staged `File`
    /// handle open for `write()` or the fallback sync pool.
    pub(super) fn stage_write(
        &mut self,
        path: &[u8],
        e: &Entry,
    ) -> Result<PreparedWrite, CliError> {
        let empty = HashMap::new();
        self.stage_write_with_mode(path, e, false, &empty)
    }

    /// Returns cached decoded blob bytes for `target` from planning, releasing
    /// the entry from `TreeCache` once its last Step 4 consumer takes it.
    pub(super) fn take_cached_blob(&mut self, target: &ObjectId) -> Option<Rc<[u8]>> {
        let last_use = match self.remaining_blob_uses.get_mut(target) {
            Some(n) => {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.remaining_blob_uses.remove(target);
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        if last_use {
            self.cache.take_blob(target)
        } else {
            self.cache.get_blob(target)
        }
    }

    pub(super) fn stage_write_with_mode(
        &mut self,
        path: &[u8],
        e: &Entry,
        use_syncfs: bool,
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<PreparedWrite, CliError> {
        #[cfg(not(target_os = "linux"))]
        let _ = use_syncfs;
        if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
            return Ok(PreparedWrite::Unmat(REPOSITORY_ALIAS.to_vec()));
        }
        if let Err(r) = self.make_parents(path)? {
            return Ok(PreparedWrite::Unmat(r));
        }
        let Some(abs) = abs_path(self.root(), path) else {
            return Ok(PreparedWrite::Unmat(reason_of(Problem::NotUtf8)));
        };

        match e.kind {
            EntryKind::File | EntryKind::Executable => {
                let exec = e.kind == EntryKind::Executable;
                let staged = if let Some(bytes) = self.take_cached_blob(&e.target) {
                    dir_cache::note_blob_handoff_hit();
                    self.stage_file_recreating_parents(path, &abs, &bytes, exec, use_syncfs)?
                } else {
                    dir_cache::note_blob_handoff_miss();
                    self.stage_object_file_recreating_parents(
                        path, &abs, &e.target, exec, use_syncfs, prefetched,
                    )?
                };
                let (temp, pending_sync) = match staged {
                    Ok(staged) => staged,
                    Err(early) => return Ok(early),
                };
                Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp {
                        temp,
                        dir_link: false,
                        state: PathState::Normal(e.clone()),
                    },
                    pending_sync,
                })
            }
            EntryKind::Symlink => {
                let cached = self.take_cached_blob(&e.target);
                let owned_bytes;
                let bytes: &[u8] = if let Some(ref b) = cached {
                    dir_cache::note_blob_handoff_hit();
                    b
                } else {
                    dir_cache::note_blob_handoff_miss();
                    owned_bytes = match prefetched.get(&e.target) {
                        Some(encoded) => read_file_from_encoded(self.store(), &e.target, encoded)?,
                        None => read_file(self.store(), &e.target)?,
                    };
                    &owned_bytes
                };
                if cfg!(windows) && std::str::from_utf8(bytes).is_err() {
                    return Ok(PreparedWrite::Unmat(reason_of(Problem::NotUtf8)));
                }
                let (temp, dir_link, pending_sync) =
                    match self.stage_link_recreating_parents(path, &abs, bytes, use_syncfs)? {
                        Ok(v) => v,
                        Err(early) => return Ok(early),
                    };
                let state = if !matches!(pending_sync, PendingSync::None) {
                    PathState::SymlinkAsFile {
                        target: e.target.clone(),
                    }
                } else {
                    PathState::Normal(e.clone())
                };
                Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Temp {
                        temp,
                        dir_link,
                        state,
                    },
                    pending_sync,
                })
            }
            EntryKind::Conflict => match self.conflict_content(&e.target)? {
                Some((id, bytes)) => {
                    let (temp, pending_sync) = match self
                        .stage_file_recreating_parents(path, &abs, &bytes, false, use_syncfs)?
                    {
                        Ok(staged) => staged,
                        Err(early) => return Ok(early),
                    };
                    Ok(PreparedWrite::Staged {
                        abs,
                        staged: Staged::Temp {
                            temp,
                            dir_link: false,
                            state: PathState::ConflictWritten {
                                conflict: e.target.clone(),
                                written: Some(id),
                            },
                        },
                        pending_sync,
                    })
                }
                None => Ok(PreparedWrite::Staged {
                    abs,
                    staged: Staged::Absent {
                        state: PathState::ConflictWritten {
                            conflict: e.target.clone(),
                            written: None,
                        },
                    },
                    pending_sync: PendingSync::None,
                }),
            },
            EntryKind::Submodule => Ok(PreparedWrite::Unmat(
                state::reason::UNSUPPORTED_KIND.to_vec(),
            )),
            EntryKind::Directory => Ok(PreparedWrite::Unmat(state::reason::KIND_MISMATCH.to_vec())),
        }
    }

    pub(super) fn stage_regular_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        bytes: &[u8],
        exec: bool,
        use_syncfs: bool,
    ) -> io::Result<(PathBuf, PendingSync)> {
        let (temp, file) = self.stage_file(path, abs, bytes, exec)?;
        self.finalize_pending_sync(path, temp, file, use_syncfs, bytes.len())
    }

    pub(super) fn stage_object_regular_file(
        &mut self,
        path: &[u8],
        abs: &Path,
        target: &ObjectId,
        exec: bool,
        use_syncfs: bool,
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<io::Result<(PathBuf, PendingSync)>, CliError> {
        let (temp, file, written) =
            match self.stage_object_file(path, abs, target, exec, prefetched)? {
                Ok(staged) => staged,
                Err(err) => return Ok(Err(err)),
            };
        Ok(self.finalize_pending_sync(path, temp, file, use_syncfs, written))
    }

    pub(super) fn finalize_pending_sync(
        &mut self,
        path: &[u8],
        temp: PathBuf,
        file: File,
        use_syncfs: bool,
        bytes: usize,
    ) -> io::Result<(PathBuf, PendingSync)> {
        #[cfg(target_os = "linux")]
        if use_syncfs {
            let (parent, _) = split_last(path);
            let dev = match self.dir_cache.cached_dev(parent) {
                Ok(Some(dev)) => dev,
                Ok(None) => {
                    use std::os::unix::fs::MetadataExt;
                    dir_cache::note_staged_file_fstat();
                    match file.metadata() {
                        Ok(m) => m.dev(),
                        Err(err) => {
                            drop(file);
                            let _ = fs::remove_file(&temp);
                            return Err(err);
                        }
                    }
                }
                Err(err) => {
                    drop(file);
                    let _ = fs::remove_file(&temp);
                    return Err(err);
                }
            };
            drop(file);
            return Ok((temp, PendingSync::SyncFs { dev, bytes }));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (path, use_syncfs, bytes);
        Ok((temp, PendingSync::File(file)))
    }

    /// Renames a staged temporary file into `path` within the same verified
    /// parent directory on Unix, or via `fs::rename` on non-Unix.
    // Driven by `commit_prepared_write`'s custom `is_busy` retry loop with
    // fault-injection points and per-attempt working-copy rechecks.
    #[allow(clippy::disallowed_methods)]
    pub(super) fn rename_staged_into_place(
        &mut self,
        path: &[u8],
        temp: &Path,
        abs: &Path,
    ) -> io::Result<()> {
        #[cfg(unix)]
        {
            let (parent, name) = split_last(path);
            let name_os = os_name(name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unnameable path"))?;
            let temp_name = temp
                .file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing temp name"))?;
            let root = self.repo.root();
            match self.dir_cache.resolve(root, parent) {
                Ok(DirLookup::Dir(parent_fd)) => {
                    renameat(parent_fd, temp_name, parent_fd, name_os).map_err(io::Error::from)
                }
                Ok(DirLookup::Absent | DirLookup::Unnameable | DirLookup::Blocked(_)) => {
                    Err(io::Error::new(io::ErrorKind::NotFound, "parent absent"))
                }
                #[cfg(not(target_os = "linux"))]
                Ok(DirLookup::SearchOnly) => fs::rename(temp, abs),
                Err(CliError::Io { source, .. }) => Err(source),
                Err(_) => fs::rename(temp, abs),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            fs::rename(temp, abs)
        }
    }

    pub(super) fn finish_committed_write(
        &mut self,
        path: &[u8],
        abs: &Path,
        staged_guard: &mut StagedGuard,
        #[cfg(windows)] captured_metadata: Option<WindowsRecordMetadata>,
    ) {
        #[cfg(any(unix, windows))]
        self.prepass_files.remove(path);
        self.note_dirty_parent(abs);
        if let Some(staged) = staged_guard.0.take() {
            let (st, present) = match staged {
                Staged::Temp { state, .. } => (state, true),
                Staged::Absent { state } => (state, false),
            };
            #[cfg(windows)]
            let captured_metadata = if present { captured_metadata } else { None };
            self.set_record_with_metadata(
                path,
                st,
                #[cfg(unix)]
                None,
                #[cfg(windows)]
                captured_metadata,
            );
            self.note_listing(path, present);
            self.report.written.push(path.to_vec());
        }
    }

    /// Commits a previously staged (and already synced) write on the main thread
    /// in deterministic order.
    pub(super) fn commit_prepared_write(
        &mut self,
        path: &[u8],
        e: &Entry,
        prepared: PreparedWrite,
        #[cfg(windows)] captured_metadata: Option<WindowsRecordMetadata>,
    ) -> Result<(), CliError> {
        let (abs, staged) = match prepared {
            PreparedWrite::Skip => return Ok(()),
            PreparedWrite::Leave => {
                self.leave(path);
                return Ok(());
            }
            PreparedWrite::Unmat(why) => {
                self.unmat(path, e, &why);
                return Ok(());
            }
            PreparedWrite::Pending(why) => {
                self.pending(path, Some(e), why);
                return Ok(());
            }
            PreparedWrite::Staged {
                abs,
                staged,
                pending_sync,
            } => {
                debug_assert!(
                    matches!(pending_sync, PendingSync::None),
                    "staged file must be synced first"
                );
                (abs, staged)
            }
        };

        if matches!(staged, Staged::Temp { .. }) {
            // Preserve `Point::TempCreated` crash semantics: if this hook stops
            // the checkout, this item's synced temp file remains on disk as an
            // abandoned temp for recovery while any remaining items in the
            // batch are cleaned up by the caller's `BatchGuard`.
            fault::hit(Point::TempCreated(path.to_vec()))?;
        }

        let mut staged_guard = StagedGuard(Some(staged));
        let mut waits = BACKOFF_MS.iter();
        let (mut retrying, before_replace_fired) = match self.try_commit_no_replace(
            path,
            e,
            &abs,
            &mut staged_guard,
            &mut waits,
            #[cfg(windows)]
            captured_metadata,
        )? {
            NoReplaceResult::Done => return Ok(()),
            NoReplaceResult::Skipped => (false, false),
            NoReplaceResult::Fallback { retrying } => (retrying, true),
        };
        loop {
            let Some(mut disk) = self.recheck_attempt(path, retrying || before_replace_fired)?
            else {
                staged_guard.cleanup();
                self.leave(path);
                return Ok(());
            };
            // Another spelling with the same fold key answers on a disk that
            // folds names. Only that very entry is cleared: a distinct sibling
            // the disk keeps apart (NTFS keeps NFC and NFD apart) stays.
            if self.folding.any()
                && !disk.is_absent()
                && let Some(other) = self.other_alias_of(path, &abs)?
            {
                if !self.clear_in_the_way(&other)? {
                    staged_guard.cleanup();
                    self.unmat(path, e, reason::PATH_IN_THE_WAY);
                    return Ok(());
                }
                disk = self.inspect(path, false)?;
            }
            match &disk {
                Disk::Alias => {
                    staged_guard.cleanup();
                    self.unmat(path, e, &reason_of(Problem::ShortNameAlias));
                    return Ok(());
                }
                Disk::Blocked(_) => {
                    staged_guard.cleanup();
                    self.unmat(path, e, reason::PATH_IN_THE_WAY);
                    return Ok(());
                }
                Disk::Dir(_) => {
                    // An empty directory holds nothing to lose; one with ignored or
                    // untracked files stays (Requirement 9.12).
                    if self.rmdir_entry(path, &abs).is_err() {
                        staged_guard.cleanup();
                        self.unmat(path, e, reason::DIRECTORY_IN_THE_WAY);
                        return Ok(());
                    }
                    self.invalidate_dir_cache(path);
                    self.note_dirty_parent(&abs);
                }
                Disk::Other(_) => {
                    staged_guard.cleanup();
                    self.leave(path);
                    return Ok(());
                }
                Disk::File { stat, .. } if stat.readonly => {
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::READ_ONLY);
                    return Ok(());
                }
                Disk::Link { dir_link: true, .. } => {
                    // rename can't replace a directory link; remove the link first.
                    if !self.clear_in_the_way(path)? {
                        staged_guard.cleanup();
                        self.pending(path, Some(e), state::reason::IN_USE);
                        return Ok(());
                    }
                }
                _ => {}
            }

            let op_res = match staged_guard.0.as_ref() {
                Some(Staged::Temp { temp, .. }) => self.rename_staged_into_place(path, temp, &abs),
                Some(Staged::Absent { .. }) => match &disk {
                    Disk::File { .. } | Disk::Link { .. } => {
                        let dir_link = matches!(disk, Disk::Link { dir_link: true, .. });
                        self.unlink_entry(path, &abs, dir_link)
                    }
                    _ => Ok(()),
                },
                None => Ok(()),
            };
            match op_res {
                Ok(()) => {
                    self.finish_committed_write(
                        path,
                        &abs,
                        &mut staged_guard,
                        #[cfg(windows)]
                        captured_metadata,
                    );
                    return Ok(());
                }
                Err(err) if is_busy(&err) => {
                    if self.retry
                        && let Some(&ms) = waits.next()
                    {
                        fault::hit(Point::RetryWait(path.to_vec()))?;
                        wait_for_retry(ms);
                        retrying = true;
                        continue;
                    }
                    staged_guard.cleanup();
                    self.pending(path, Some(e), state::reason::IN_USE);
                    return Ok(());
                }
                Err(err) => {
                    staged_guard.cleanup();
                    return Err(CliError::io(abs.as_path(), err));
                }
            }
        }
    }

    /// Working-copy relative parent directories that Step 4 may modify:
    /// immediate parents of planned removals, existing empty-dir prunes, and
    /// planned writes, plus parents of write ancestors that do not currently
    /// exist as real directories on disk. Deduplicates ancestor checks across
    /// sibling writes and reuses `dir_cache`.
    #[cfg(any(unix, test))]
    pub(super) fn planned_dirty_dirs(
        &mut self,
        removals: &[Vec<u8>],
        empty_dirs: &[Vec<u8>],
        writes: &[(Vec<u8>, Entry)],
        actions: &HashMap<Vec<u8>, Action>,
    ) -> Result<BTreeSet<Vec<u8>>, CliError> {
        let mut dirs = BTreeSet::new();
        for path in removals {
            if actions.get(path) == Some(&Action::Proceed) {
                dirs.insert(split_last(path).0.to_vec());
            }
        }
        for dir in empty_dirs {
            if self.is_real_dir_cached(dir)? {
                dirs.insert(split_last(dir).0.to_vec());
            }
        }
        // Cache ancestor existence per unique ancestor path across all writes
        // so sibling files check each shared parent at most once.
        let mut checked: HashMap<&[u8], bool> = HashMap::new();
        for (path, _) in writes {
            if actions.get(path) != Some(&Action::Proceed) {
                continue;
            }
            if path.split(|&b| b == b'/').any(is_hfs_repository_alias) {
                continue;
            }
            dirs.insert(split_last(path).0.to_vec());
            let mut ancestor_missing = false;
            for anc in ancestors(path) {
                if ancestor_missing {
                    dirs.insert(split_last(anc).0.to_vec());
                    continue;
                }
                let is_dir = if let Some(&cached) = checked.get(anc) {
                    cached
                } else {
                    let exists = self.is_real_dir_cached(anc)?;
                    checked.insert(anc, exists);
                    exists
                };
                if !is_dir {
                    ancestor_missing = true;
                    dirs.insert(split_last(anc).0.to_vec());
                }
            }
        }
        Ok(dirs)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_with_coalesced(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    from: &ObjectId,
    to: &ObjectId,
    mode: Mode,
    #[cfg_attr(all(not(unix), not(test)), allow(unused_mut))] mut marker: Option<Marker>,
    preloaded_state: Option<WcState>,
    cached_trees: Option<CachedTrees>,
    mut coalesced: Option<transaction::CoalescedRun<'_>>,
) -> Result<(CheckoutReport, WcState, CachedTrees), CliError> {
    let marker_nonce = marker.as_ref().and_then(|m| m.nonce.clone());
    let old = match preloaded_state {
        Some(state) => state,
        None => WcState::load(repo)?,
    };
    let parent = rescue_parent(repo, idx)?;
    let (blob_budget, max_blob_bytes) = dir_cache::configured_blob_cache_budget();
    let precomputed = coalesced.as_mut().and_then(|c| c.precomputed_plan.take());
    let cached_blobs = coalesced.as_mut().and_then(|c| c.cached_blobs.take());
    let mut cache = plan::warm_tree_cache(
        repo.store(),
        repo,
        cached_trees,
        cached_blobs,
        from,
        blob_budget,
        max_blob_bytes,
    );
    let pre = match precomputed {
        Some(pre) => pre,
        None => transaction::build_precomputed_plan(repo, &mut cache, from, to, &old)?,
    };
    let to_unmat: BTreeSet<Vec<u8>> = pre.plan.unmat.keys().cloned().collect();
    #[cfg(target_os = "linux")]
    let prewarmed_dir_cache = coalesced.as_mut().and_then(|c| c.dir_cache.take());
    let mut ctx = Ctx::new_with_dir_cache(
        repo,
        idx,
        signer,
        old,
        parent,
        from,
        to,
        to_unmat,
        cache,
        true,
        marker_nonce.clone(),
        #[cfg(target_os = "linux")]
        prewarmed_dir_cache,
    )?;
    let (prior_unmat, plan, from_empty, removals, writes) = (
        pre.prior_unmat,
        pre.plan,
        pre.from_empty,
        pre.removals,
        pre.writes,
    );
    // The write plan is a function of the Trees and the WC_State saved
    // before the interrupted run, so its parents are where that run staged.
    if mode == Mode::Resume
        && let Some(nonce) = marker_nonce.as_deref()
    {
        let staging: BTreeSet<Vec<u8>> = writes
            .iter()
            .map(|(p, _)| split_last(p).0.to_vec())
            .collect();
        ctx.cleanup_abandoned_temps(nonce, &staging)?;
    }
    let mut empty_dirs: Vec<Vec<u8>> = Vec::new();
    for d in dirs_of(removals.iter()) {
        if !ctx.has_materialized_to_dir(&d)? {
            empty_dirs.push(d);
        }
    }
    empty_dirs.sort_by(|a, b| depth(b).cmp(&depth(a)).then_with(|| b.cmp(a)));

    // Step 3: the rescue pre-pass.
    let actions = ctx.run_rescue_prepass(from, mode, &removals, &writes)?;
    #[cfg(test)]
    dir_cache::note_blob_cache_peak(ctx.cache.peak_blob_bytes());
    for (p, e) in &writes {
        if actions.get(p) == Some(&Action::Proceed)
            && matches!(
                e.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink
            )
        {
            let count = ctx.remaining_blob_uses.entry(e.target.clone()).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    ctx.cache
        .retain_blobs(|id| ctx.remaining_blob_uses.contains_key(id));

    // Persist the parent directories of planned Step 4 mutations before
    // touching the working copy so recovery flushes only changed directories.
    #[cfg(any(unix, test))]
    if let Some(ref mut m) = marker {
        match &m.dirty {
            MarkerDirty::Legacy if mode == Mode::Resume => {}
            MarkerDirty::Planned(_) if mode == Mode::Normal && !ctx.folding.any() => {}
            MarkerDirty::Legacy | MarkerDirty::Pending => {
                let planned = ctx.planned_dirty_dirs(&removals, &empty_dirs, &writes, &actions)?;
                m.dirty = MarkerDirty::Planned(planned);
                write_marker(repo, m)?;
            }
            MarkerDirty::Planned(existing) => {
                let mut merged = existing.clone();
                merged.extend(ctx.planned_dirty_dirs(&removals, &empty_dirs, &writes, &actions)?);
                if merged.len() > existing.len() {
                    m.dirty = MarkerDirty::Planned(merged);
                    write_marker(repo, m)?;
                } else if mode == Mode::Resume {
                    flush_dir(repo.workspace_dir())?;
                }
            }
        }
    }
    ctx.marker = marker;

    // Step 4: removals deepest first, then directories, then writes
    // shallowest first.
    for path in &removals {
        match actions.get(path) {
            Some(Action::Proceed) => ctx.remove(path)?,
            Some(Action::Left) => ctx.leave(path),
            _ => {}
        }
        ctx.path_done()?;
    }
    for dir in &empty_dirs {
        if ctx.remove_empty_dir(dir)? {
            if let Some(abs) = abs_path(repo.root(), dir) {
                ctx.note_dirty_parent(&abs);
            }
            ctx.note_listing(dir, false);
        }
    }
    if let Some(ref mut c) = coalesced {
        transaction::write_entries_with_prestaged(&mut ctx, &writes, &actions, &mut c.pre_staged)?;
    } else {
        ctx.write_entries(&writes, &actions)?;
    }

    // Step 5: WC_State and the marker.
    for (path, (entry, why)) in &plan.unmat {
        ctx.unmat(path, entry, why);
    }
    let left: HashSet<Vec<u8>> = ctx.report.left.iter().cloned().collect();
    let mut prune_candidates: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut maybe_add_prune_candidate = |candidate: &[u8]| {
        let Some(r) = ctx.next_record(candidate) else {
            return;
        };
        if matches!(r.state, PathState::Pending { .. })
            || left.contains(candidate)
            || plan.unmat.contains_key(candidate)
            || plan.diff.get(candidate).is_some_and(|d| d.new.is_some())
        {
            return;
        }
        if !prune_candidates.contains(candidate) {
            prune_candidates.insert(candidate.to_vec());
        }
    };
    for (p, diff_entry) in &plan.diff {
        if diff_entry.new.is_none() {
            maybe_add_prune_candidate(p);
        }
        for a in ancestors(p) {
            maybe_add_prune_candidate(a);
        }
    }
    for p in &prior_unmat {
        maybe_add_prune_candidate(p);
        for a in ancestors(p) {
            maybe_add_prune_candidate(a);
        }
    }
    for p in plan.unmat.keys() {
        for a in ancestors(p) {
            maybe_add_prune_candidate(a);
        }
    }
    for p in prune_candidates {
        dir_cache::probe::note_step5_prune_tree_lookup();
        let in_to = ctx
            .cache
            .flat_entry_at_with(to, &p, EmptyDirs::Omit)?
            .is_some();
        if !in_to && !ctx.has_materialized_to_dir(&p)? {
            ctx.next_remove(&p);
        }
    }
    #[cfg(any(unix, test))]
    if mode == Mode::Resume {
        transaction::note_resume_dirty_dirs(&mut ctx, &removals, &empty_dirs, &writes)?;
    }
    if let Some(c) = coalesced {
        return transaction::finalize_coalesced(
            ctx,
            repo,
            from,
            to,
            from_empty,
            (plan.to_saw_submodule, plan.to_saw_empty_dir),
            c,
        );
    }
    ctx.flush_dirty_dirs()?;
    // Clear base_tree whenever left paths remain so scans flatten `to`.
    let synced = mode == Mode::Normal
        && plan::can_bind_base_tree(&ctx, from, from_empty, plan.to_saw_submodule);
    ctx.cache.persist_local_stats(repo);
    let (report, mut next, delta, cached_trees, _) =
        ctx.into_report_and_state(synced.then_some(to), plan.to_saw_empty_dir);
    if delta.is_some() || !next.has_on_disk_base() {
        next.save_with_delta(repo, delta.as_ref())?;
    }
    repo.sync_wc_rev_from_view_id(idx.current_view());
    remove_marker(repo)?;
    Ok((report, next, cached_trees))
}
