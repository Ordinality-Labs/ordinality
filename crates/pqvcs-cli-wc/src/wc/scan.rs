//! Snapshot: reading the working copy into a Tree (Requirements 8, 10.4 to
//! 10.6, 10.9; design.md, "CLI: snapshot").

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};

use pqvcs_kernel::chunk::ChunkerParams;
#[cfg(test)]
use pqvcs_kernel::chunk::CHUNK_THRESHOLD;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use crate::wc::portable::{is_hfs_repository_alias, portability_warnings, NameFolding};
#[cfg(test)]
use crate::wc::state::mtime_ns;
use crate::wc::state::{reason, Entry, PathState, WcRecord, WcState};
use crate::wc::tree::{join, EmptyDirs, TreeCache};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::{GitWcRules, MAX_EXCLUDE_FILE_BYTES};

mod helpers;
use helpers::list_dir;
pub use helpers::{RevisionScan, SnapshotReport, Warning};

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<Option<ObjectId>, CliError> {
    let report = snapshot_with(repo, idx, signer, &[])?;
    for w in &report.warnings {
        eprintln!("ord: warning: {w}");
    }
    Ok(report.op)
}

/// [`snapshot`], adding the untracked paths in `include` (and below them)
/// whatever their size (`ord save --include`, Requirement 8.11), and
/// returning the warnings and too-large files instead of printing them.
/// Paths are relative to the root, `/`-separated.
///
/// 1. Walks the root with `read_dir`, entries in name-byte order.
/// 2. Skips `.ord` and `.git` everywhere, `.ord-init-*` at the root, nested
///    repositories (keeping their tracked entries) and ignored untracked paths.
/// 3. Records each file (reusing the WC_State Object_ID on the fast path),
///    symlink and directory; keeps the previous entries of anything it can't read.
/// 4. Adds back Unmaterialized_Paths, untouched conflict files and Pending_Paths
///    whose disk content is unchanged.
/// 5. Builds the Trees and, if the root differs, records a snapshot Operation.
/// 6. Warns about new unportable paths and rewrites WC_State.
pub fn snapshot_with(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) =
        snapshot_with_rules(repo, idx, signer, include, &[], GitWcRules::default(), None)?;
    Ok(report)
}

/// Same as [`snapshot_with`], using caller-supplied [`GitWcRules`] and optional
/// cached [`WcState`], returning the saved [`WcState`] alongside the report.
pub fn snapshot_with_rules(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<(SnapshotReport, WcState), CliError> {
    let scan = scan_revision_with_rules(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
    )?;
    record_scan_returning_state(repo, idx, signer, scan)
}

/// [`snapshot_with`] that preserves the existing `EntryKind::Conflict` entries
/// and `WC_State` records for `preserve_conflicts` instead of auto-resolving
/// them if edited on disk. Used by `ord resolve` so unrelated working-copy
/// edits are snapshotted safely while targeted conflicts remain intact.
pub fn snapshot_preserving_conflicts(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    preserve_conflicts: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let (report, _) = snapshot_with_rules(
        repo,
        idx,
        signer,
        &[],
        preserve_conflicts,
        GitWcRules::default(),
        None,
    )?;
    Ok(report)
}

/// Commits a [`RevisionScan`]: records `op_type::SNAPSHOT` when the working
/// copy changed, saves `WC_State` when needed, and returns the resulting
/// [`SnapshotReport`].
pub fn record_scan(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<SnapshotReport, CliError> {
    let (report, _) = record_scan_returning_state(repo, idx, signer, scan)?;
    Ok(report)
}

/// Same as [`record_scan`], also returning the resulting [`WcState`] for
/// callers that cache it across a command invocation.
pub fn record_scan_returning_state(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    scan: RevisionScan,
) -> Result<(SnapshotReport, WcState), CliError> {
    let RevisionScan {
        changed,
        mut state,
        save_state,
        state_delta,
        mut report,
    } = scan;
    let did_change = changed.is_some();
    if let Some((view, rev)) = changed {
        report.op = Some(record(
            repo,
            idx,
            signer.resolve()?,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )?);
    }
    if did_change || save_state {
        state.save_with_delta(repo, state_delta.as_ref())?;
    }
    Ok((report, state))
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    scan_revision_with_rules(repo, idx, include, &[], GitWcRules::default(), None)
}

/// [`scan_revision`] with caller-supplied [`GitWcRules`], preserved conflicts,
/// and optional cached [`WcState`].
pub fn scan_revision_with_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store_and_rules(
        repo,
        idx,
        include,
        preserve_conflicts,
        &batch,
        None,
        git_rules,
        cached_wc_state,
    )?;
    batch.finish()?;
    Ok(scan)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written
/// while scanning remain the caller's responsibility; no batch is finished
/// here.
pub fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_at(repo, idx, include, scan_store, None, git_rules)
}

/// [`scan_revision`] over a caller-supplied object store with an optional
/// explicit revision timestamp. Objects written while scanning remain the
/// caller's responsibility; no batch is finished here.
pub fn scan_revision_with_store_at(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules(
        repo,
        idx,
        include,
        &[],
        scan_store,
        change_time,
        git_rules,
        None,
    )
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`].
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_and_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    let started = SystemClock.now();
    let store = repo.store();
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "snapshot needs the init operation first",
        ))?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let old_rev = Change::decode(&store.get(&view.working_copy)?).map_err(KernelError::from)?;
    let mut tree_cache = TreeCache::new(store);
    let mut old = BTreeMap::new();
    let mut opaque = Vec::new();
    // Empty-directory markers can carry Git foreign-only structure that the
    // filesystem scan cannot observe; keep them as opaque entries.
    tree_cache.flatten(&old_rev.tree, &mut old, Some(&mut opaque), EmptyDirs::Keep)?;
    let old_state_on_disk = match cached_wc_state {
        Some(state) => Some(state),
        None => WcState::load_optional(repo)?,
    };
    let state_existed = old_state_on_disk.is_some();
    let mut old_state = old_state_on_disk.unwrap_or_default();

    let folding = repo.config().name_folding();
    let resolved_include: Vec<Vec<u8>> = if folding.any() {
        include
            .iter()
            .map(|p| resolve_include_path(repo.root(), p, folding))
            .collect()
    } else {
        include.to_vec()
    };
    let mut skip_paths: BTreeSet<Vec<u8>> = git_rules.sparse.iter().cloned().collect();
    let mut skip_folded: BTreeSet<Vec<u8>> = if folding.any() {
        git_rules
            .sparse
            .iter()
            .map(|p| folded_path_key(folding, p))
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut kept = git_rules.sparse;
    for path in preserve_conflicts {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            kept.push(path.clone());
            skip_paths.insert(path.clone());
            if folding.any() {
                skip_folded.insert(folded_path_key(folding, path));
            }
        }
    }
    let mut scan = Scan {
        batch: scan_store,
        alg: repo.config().hash,
        params: ChunkerParams::default(),
        max_new: repo.config().max_new_file_size,
        include: &resolved_include,
        old: &old,
        old_state: &old_state,
        started,
        rules: IgnoreRules::new(),
        symlinks_as_files: git_rules.symlinks_as_files,
        folding,
        skip_paths,
        skip_folded,
        new: BTreeMap::new(),
        visited_records: vec![false; old_state.records.len()],
        upserts: BTreeMap::new(),
        gains_freshness: false,
        seen: HashSet::new(),
        kept,
        small_batch: Vec::new(),
        small_batch_bytes: 0,
        report: SnapshotReport::default(),
    };
    // Requirement 5.1: a Repository with a Colocated_Git also reads Git's own
    // exclude files, below every `.gitignore`.
    let excludes_read = scan.add_excludes(repo.root(), repo.dir(), git_rules.excludes.as_deref());
    // Steps 1 to 3.
    if excludes_read {
        scan.walk(repo.root(), b"", false)?;
        scan.flush_small_batch()?;
    }
    // Step 4.
    scan.add_back(&opaque);
    // Step 5.
    let Scan {
        new,
        visited_records,
        upserts,
        gains_freshness,
        mut report,
        ..
    } = scan;
    let changed = if new == old {
        None
    } else {
        let delta = diff_flat_entries(&old, &new);
        let root = tree_cache.patch_tree(scan_store, &old_rev.tree, &delta)?;
        if root != old_rev.tree {
            let change = Change {
                id: old_rev.id,
                parents: old_rev.parents.clone(),
                predecessors: vec![view.working_copy.clone()],
                tree: root,
                description: old_rev.description.clone(),
                time: change_time.unwrap_or_else(|| SystemClock.now()),
            };
            let rev = scan_store.put(&change.encode()?)?;
            let new_view =
                View::new_with_tags(rev.clone(), view.branches().to_vec(), view.tags().to_vec())?;
            scan_store.put(&new_view.encode()?)?;
            Some((new_view, rev))
        } else {
            None
        }
    };
    // Step 6.
    if new.keys().any(|p| !old.contains_key(p)) {
        let paths: Vec<&[u8]> = new.keys().map(Vec::as_slice).collect();
        for (path, problem) in portability_warnings(repo.root(), &paths) {
            if !old.contains_key(path) {
                report.warnings.push(Warning::Portability {
                    path: path.to_vec(),
                    problem,
                });
            }
        }
    }
    let (save_state, state_delta) = helpers::finalize_state_delta(
        &mut old_state,
        &visited_records,
        upserts,
        gains_freshness,
        changed.is_some(),
        state_existed,
        started,
    );
    Ok(RevisionScan {
        changed,
        state: old_state,
        save_state,
        state_delta,
        report,
    })
}

mod batch;
mod paths;
mod walk;
use batch::PendingSmallFile;
#[cfg(test)]
use batch::SMALL_BATCH_MAX_FILES;
use paths::*;

/// One Snapshot's working state.
struct Scan<'a> {
    batch: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    params: ChunkerParams,
    max_new: u64,
    include: &'a [Vec<u8>],
    /// The Working_Copy_Change's Tree, by path.
    old: &'a BTreeMap<Vec<u8>, Entry>,
    old_state: &'a WcState,
    started: u64,
    rules: IgnoreRules,
    /// Whether plain files written for symlinks read back as symlinks.
    symlinks_as_files: bool,
    /// How names compare on the working copy's volume.
    folding: NameFolding,
    /// Paths kept from the previous Tree without reading disk (Git sparse
    /// checkout skip-worktree paths and targeted conflict paths preserved for
    /// `ord resolve`).
    skip_paths: BTreeSet<Vec<u8>>,
    /// Folded keys of `skip_paths` when `folding.any()` is true.
    skip_folded: BTreeSet<Vec<u8>>,
    /// The new Tree, by path.
    new: BTreeMap<Vec<u8>, Entry>,
    /// Tracks which `old_state.records` indices remain live in the new state.
    visited_records: Vec<bool>,
    /// Added or modified `WcRecord`s relative to `old_state.records`.
    upserts: BTreeMap<Vec<u8>, WcRecord>,
    /// Whether any unchanged record newly satisfies `is_fresh` at `started`.
    gains_freshness: bool,
    /// Every path found on disk.
    seen: HashSet<Vec<u8>>,
    /// Paths whose previous entries and records are kept as they were.
    kept: Vec<Vec<u8>>,
    /// Bounded accumulator of pre-encoded small-file `Blob`s awaiting `put_batch`.
    small_batch: Vec<PendingSmallFile<'a>>,
    /// Total encoded bytes currently buffered in `small_batch`.
    small_batch_bytes: usize,
    report: SnapshotReport,
}

impl<'a> Scan<'a> {
    fn warn(&mut self, w: Warning) {
        self.report.warnings.push(w);
    }

    /// Keeps `path`'s previous entries and records, and warns (Requirement 8.8).
    fn unreadable(&mut self, path: &[u8], error: &dyn fmt::Display) {
        self.kept.push(path.to_vec());
        self.warn(Warning::Unreadable {
            path: path.to_vec(),
            error: error.to_string(),
        });
    }

    /// Records a `WcRecord` for `path` in the delta tracker without rebuilding
    /// a full `WcState` map.
    fn record_state_only(&mut self, path: &[u8], new_rec: WcRecord) {
        if let Some(idx) = self.old_state.records.index_of(path) {
            if let Some(slot) = self.visited_records.get_mut(idx) {
                *slot = true;
            }
            if let Some((_, old_rec)) = self.old_state.records.as_slice().get(idx) {
                if *old_rec == new_rec {
                    self.upserts.remove(path);
                    if !self.gains_freshness
                        && !self
                            .old_state
                            .is_fresh(old_rec, old_rec.size, old_rec.mtime_ns)
                        && WcState::is_fresh_at(
                            self.started,
                            old_rec,
                            old_rec.size,
                            old_rec.mtime_ns,
                        )
                    {
                        self.gains_freshness = true;
                    }
                    return;
                }
            }
        }
        self.upserts.insert(path.to_vec(), new_rec);
    }

    /// Removes `path` from the tracked state delta.
    fn remove_state_record(&mut self, path: &[u8]) {
        self.upserts.remove(path);
        if let Some(idx) = self.old_state.records.index_of(path) {
            if let Some(slot) = self.visited_records.get_mut(idx) {
                *slot = false;
            }
        }
    }

    /// Whether the Working_Copy_Change's Tree has a non-directory entry at
    /// `path` or below, or WC_State has a Checkout record there (a Pending_Path
    /// that Checkout wanted removed has no entry, but must still be looked at).
    fn tracked_under(&self, path: &[u8]) -> bool {
        keys_under(self.old, path).iter().any(|k| {
            self.old
                .get(k)
                .is_some_and(|entry| entry.kind != EntryKind::Directory)
        }) || self
            .old_state
            .records
            .any_under(path, |r| !matches!(r.state, PathState::Normal(_)))
    }

    /// Puts `entry` at `path`, removing new entries and records at, below and
    /// above it. Returns whether any were removed.
    fn put_entry(&mut self, path: Vec<u8>, entry: Entry) -> bool {
        let mut gone = keys_under(&self.new, &path);
        gone.extend(
            ancestors(&path)
                .filter(|a| self.new.contains_key(*a))
                .map(<[u8]>::to_vec),
        );
        for k in &gone {
            self.new.remove(k);
            // A record for displaced disk content would tell Checkout it is
            // stored in the Tree, so it would replace it without a rescue.
            self.remove_state_record(k);
        }
        self.new.insert(path, entry);
        !gone.is_empty()
    }

    /// Adds the Repository's Git exclude files, when it has a Colocated_Git
    /// (Requirement 5.1): `.git/info/exclude` and the file `core.excludesFile`
    /// names, below every `.gitignore`. A Repository that isn't colocated has
    /// none, and its Snapshot reads no Git file at all.
    ///
    /// Returns `false` when one of them can't be read: its patterns are
    /// missing, so the files it would keep out could come in, and the caller
    /// keeps the whole working copy as it was instead, as for an unreadable
    /// `.gitignore`.
    fn add_excludes(
        &mut self,
        root: &Path,
        ord_dir: &Path,
        pre_resolved: Option<&[(ExcludeSource, PathBuf)]>,
    ) -> bool {
        let fallback;
        let files: &[(ExcludeSource, PathBuf)] = match pre_resolved {
            Some(files) => files,
            None => match git_excludes(root, ord_dir) {
                Some(files) => {
                    fallback = files;
                    &fallback
                }
                None => return true,
            },
        };
        for (source, path) in files {
            let read = match source {
                ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
                ExcludeSource::ExcludesFile => {
                    read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
                }
            };
            match read {
                Ok(BoundedFile::Bytes(contents)) => self.rules.add_exclude_file(*source, &contents),
                Ok(BoundedFile::NotFound) => {}
                Ok(BoundedFile::NotRegular) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path, self.folding.case),
                        error: "expected a regular file".to_string(),
                    });
                    return false;
                }
                Ok(BoundedFile::TooLarge) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path, self.folding.case),
                        error: format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                    });
                    return false;
                }
                Err(e) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path, self.folding.case),
                        error: e.to_string(),
                    });
                    return false;
                }
            }
        }
        true
    }

    /// Whether scanning or another keep rule already put a structurally
    /// overlapping entry in the new Tree.
    fn overlaps_new_entry(&self, path: &[u8]) -> bool {
        !keys_under(&self.new, path).is_empty()
            || ancestors(path).any(|ancestor| self.new.contains_key(ancestor))
    }

    /// Step 4, and the paths kept in step 3.
    fn add_back(&mut self, opaque: &[Vec<u8>]) {
        let old = self.old;
        let old_state = self.old_state;
        for prefix in std::mem::take(&mut self.kept) {
            for k in keys_under(old, &prefix) {
                if let Some(e) = old.get(&k) {
                    self.put_entry(k, e.clone());
                }
            }
            for k in old_state.records.keys_under(&prefix) {
                if let Some(r) = old_state.records.get(&k) {
                    // Not looked at now, so never trusted without reading.
                    let rec = WcRecord {
                        mtime_ns: 0,
                        fingerprint: None,
                        ..r.clone()
                    };
                    self.record_state_only(&k, rec);
                }
            }
        }
        for path in opaque {
            let Some(e) = old.get(path) else {
                continue;
            };
            if e.kind != EntryKind::Submodule {
                if e.kind == EntryKind::Directory && self.overlaps_new_entry(path) {
                    continue;
                }
                self.put_entry(path.clone(), e.clone());
                continue;
            }
            // Checkout never writes a submodule, so it is an
            // Unmaterialized_Path even without Checkout's record, never a
            // deletion. A record already there is kept, but its entry follows
            // the current Tree: the record may have been written for an older
            // submodule commit before a restore that Checkout did not touch.
            if let Some(rec) = old_state
                .records
                .get(path)
                .filter(|r| matches!(r.state, PathState::Unmaterialized { .. }))
            {
                let kept = self.new.get(path) == Some(e);
                let displaced = self.put_entry(path.clone(), e.clone());
                if !kept && (displaced || self.seen.contains(path)) {
                    self.warn(Warning::UnmaterializedKept { path: path.clone() });
                }
                if let PathState::Unmaterialized { reason: why, .. } = &rec.state {
                    self.record_state_only(
                        path,
                        WcRecord {
                            state: PathState::Unmaterialized {
                                entry: e.clone(),
                                reason: why.clone(),
                            },
                            size: 0,
                            mtime_ns: 0,
                            fingerprint: None,
                        },
                    );
                }
                continue;
            }
            // Already put back as part of a nested repository's kept entries.
            let kept = self.new.get(path) == Some(e);
            let displaced = self.put_entry(path.clone(), e.clone());
            if !kept && (displaced || self.seen.contains(path)) {
                self.warn(Warning::UnmaterializedKept { path: path.clone() });
            }
            self.record_state_only(
                path,
                WcRecord {
                    state: PathState::Unmaterialized {
                        entry: e.clone(),
                        reason: reason::UNSUPPORTED_KIND.to_vec(),
                    },
                    size: 0,
                    mtime_ns: 0,
                    fingerprint: None,
                },
            );
        }
        for (idx, (path, rec)) in old_state.records.as_slice().iter().enumerate() {
            if self.visited_records.get(idx).copied().unwrap_or(false) {
                continue;
            }
            let keep = match &rec.state {
                // Requirement 8.9.
                PathState::Unmaterialized { entry, .. } => {
                    let displaced = self.put_entry(path.clone(), entry.clone());
                    if displaced || self.seen.contains(path) {
                        self.warn(Warning::UnmaterializedKept { path: path.clone() });
                    }
                    true
                }
                // Not on disk at all: a Pending_Path's file gone missing is
                // not a deletion to record (Requirement 8.12), and a conflict
                // that Checkout wrote no file for is untouched (Requirement 8.10).
                PathState::Pending {
                    wanted: Some(w), ..
                } if !self.seen.contains(path) => {
                    self.put_entry(path.clone(), w.clone());
                    true
                }
                PathState::ConflictWritten {
                    conflict,
                    written: None,
                } if !self.seen.contains(path) => {
                    let entry = Entry {
                        kind: EntryKind::Conflict,
                        target: conflict.clone(),
                    };
                    self.put_entry(path.clone(), entry);
                    true
                }
                _ => false,
            };
            if keep {
                let rec = WcRecord {
                    mtime_ns: 0,
                    fingerprint: None,
                    ..rec.clone()
                };
                self.record_state_only(path, rec);
            }
        }
    }
}

#[cfg(test)]
mod tests;
