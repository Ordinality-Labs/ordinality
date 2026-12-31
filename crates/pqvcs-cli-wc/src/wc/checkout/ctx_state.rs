use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::os_bytes;
use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, MultiConflict, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStoreBatch;

use crate::wc::conflict;
use crate::wc::state::{mtime_ns, Entry, PathState, WcState};
use crate::wc::tree::{join, EmptyDirs, TreeCache, TreePatch};

use super::dir_cache;
#[cfg(unix)]
use super::dir_cache::configured_dir_fd_cache_cap;
use super::fault::{self, Point};
use super::marker::{write_marker, MarkerDirty};
use super::path_helpers::{
    abs_path, ancestors, is_real_dir, os_name, random_hex, same_entry, split_last, temp_path_with,
};
#[cfg(any(test, not(unix)))]
use super::path_helpers::{has_short_name_pattern, listing_has_folded_name};
use super::sync::SyncPool;
#[cfg(test)]
use super::test_probes::note_conflict_render;
use super::{CheckoutReport, Ctx, Disk, Listing, RenderedConflict, Rescue, RESCUE_DESCRIPTION};

impl<'a> Ctx<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        repo: &'a Repo,
        idx: &'a mut OpIndex,
        signer: &'a Signer,
        old: WcState,
        parent: ObjectId,
        from: &ObjectId,
        to: &ObjectId,
        to_unmat: BTreeSet<Vec<u8>>,
        cache: TreeCache<'a>,
        retry: bool,
        temp_nonce: Option<String>,
    ) -> Result<Self, CliError> {
        let folding = repo.config().name_folding();
        let temp_nonce = match temp_nonce {
            Some(n) => n,
            None => random_hex()?,
        };
        #[cfg(unix)]
        let dir_cache =
            dir_cache::DirFdCache::new(repo.root(), configured_dir_fd_cache_cap(), folding)?;
        #[cfg(not(unix))]
        let dir_cache = dir_cache::DirCache::new(folding);
        Ok(Self {
            repo,
            idx,
            signer,
            params: ChunkerParams::default(),
            old,
            next_delta: BTreeMap::new(),
            known: HashMap::new(),
            parent,
            from_root: from.clone(),
            to_root: to.clone(),
            to_unmat,
            cache,
            retry,
            report: CheckoutReport::default(),
            done: 0,
            folding,
            listings: HashMap::new(),
            folded: None,
            conflict_renders: HashMap::new(),
            temp_nonce,
            temp_seq: 0,
            dirty_dirs: BTreeSet::new(),
            marker: None,
            #[cfg(test)]
            listing_reads: 0,
            #[cfg(all(test, unix))]
            other_alias_checks: 0,
            #[cfg(test)]
            force_link_fallback: false,
            sync_pool: SyncPool::shared(),
            #[cfg(target_os = "linux")]
            syncfs_enabled: true,
            dir_cache,
            #[cfg(any(unix, windows))]
            prepass_files: HashMap::new(),
            #[cfg(any(unix, windows))]
            prepass_pack_snapshot: None,
            #[cfg(any(unix, windows))]
            observed_ns: dir_cache::now_ns(),
            remaining_blob_uses: HashMap::new(),
        })
    }

    pub(super) fn has_materialized_to_dir(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        self.cache
            .has_descendant_not_under(&self.to_root, dir, EmptyDirs::Omit, &self.to_unmat)
    }

    pub(super) fn root(&self) -> &Path {
        self.repo.root()
    }

    pub(super) fn temp_path(&mut self, abs: &Path) -> PathBuf {
        self.temp_seq = self.temp_seq.saturating_add(1);
        temp_path_with(abs, &self.temp_nonce, self.temp_seq)
    }

    /// Notes that the directory entry `path` was created, renamed or removed.
    pub(super) fn note_dirty_parent(&mut self, path: &Path) {
        if let Some(parent) = path.parent() {
            self.dirty_dirs.insert(parent.to_path_buf());
        }
    }

    /// Ensures the relative parent of `rel` is durably recorded in the checkout
    /// marker before Step 4 creates or replaces `rel` (for example, when an
    /// empty directory disappeared after `planned_dirty_dirs` ran).
    pub(super) fn persist_dirty_parent(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let Some(marker) = self.marker.as_mut() else {
            return Ok(());
        };
        if let MarkerDirty::Planned(dirs) = &mut marker.dirty {
            let parent = split_last(rel).0.to_vec();
            if dirs.insert(parent) {
                write_marker(self.repo, marker)?;
            }
        }
        Ok(())
    }

    /// Notes `rel` (`b""` for the working-copy root) if it and every ancestor
    /// along it are still real directories on disk (never following a symlink).
    pub(super) fn note_surviving_dir(&mut self, rel: &[u8]) -> Result<(), CliError> {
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
    pub(super) fn note_surviving_ancestors(&mut self, rel: &[u8]) -> Result<(), CliError> {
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

    /// Returns the cached directory listing for `parent`, reading it from disk
    /// at most once and keeping it indexed by `self.folding.key` (`Ok(None)`
    /// when `parent` is unreadable, e.g. a search-only `0o100`/`0o300` dir).
    pub(super) fn ensure_listing(&mut self, parent: &[u8]) -> Result<Option<&Listing>, CliError> {
        if !self.listings.contains_key(parent) {
            let root = self.root();
            let abs = if parent.is_empty() {
                Some(root.to_path_buf())
            } else {
                abs_path(root, parent)
            };
            let (mut names, mut readable) = (Listing::new(), true);
            if let Some(abs) = abs {
                #[cfg(test)]
                {
                    self.listing_reads += 1;
                }
                match fs::read_dir(&abs) {
                    Ok(rd) => {
                        for e in rd {
                            let e = e.map_err(|e| CliError::io(abs.as_path(), e))?;
                            if let Some(n) = os_bytes(&e.file_name()) {
                                names.entry(self.folding.key(&n)).or_default().push(n);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => readable = false,
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
            self.listings
                .insert(parent.to_vec(), readable.then_some(names));
        }
        Ok(self.listings.get(parent).and_then(Option::as_ref))
    }

    /// The name the disk lists for `path` on a disk that folds names, when it
    /// differs from the last component of `path` but has the same fold key.
    /// `None` when the disk lists the exact name.
    pub(super) fn other_case_name(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
        let (parent, name) = split_last(path);
        let key = self.folding.key(name);
        let listed = self.ensure_listing(parent)?.and_then(|m| m.get(&key));
        Ok(match listed {
            Some(names) if !names.iter().any(|n| n.as_slice() == name) => names.first().cloned(),
            _ => None,
        })
    }

    /// On a case-insensitive disk, returns the actual on-disk relative path
    /// for `path` when any component differs in case; `None` when every
    /// component matches `path` exactly (or on case-sensitive disks).
    pub(super) fn actual_disk_path(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, CliError> {
        if !self.folding.any() {
            return Ok(None);
        }
        let mut actual = Vec::new();
        let mut differed = false;
        for c in path.split(|&b| b == b'/') {
            let probe = join(&actual, c);
            let comp = match self.other_case_name(&probe)? {
                Some(other) => {
                    differed = true;
                    other
                }
                None => c.to_vec(),
            };
            actual = join(&actual, &comp);
        }
        Ok(differed.then_some(actual))
    }

    /// The relative path of another listed spelling of `path` (see
    /// [`Self::other_case_name`]) that is the very entry answering at `abs`.
    pub(super) fn other_alias_of(
        &mut self,
        path: &[u8],
        abs: &Path,
    ) -> Result<Option<Vec<u8>>, CliError> {
        #[cfg(all(test, unix))]
        {
            self.other_alias_checks = self.other_alias_checks.saturating_add(1);
        }
        let Some(other) = self.other_case_name(path)? else {
            return Ok(None);
        };
        let (parent, _) = split_last(path);
        let other = join(parent, &other);
        let Some(other_abs) = abs_path(self.root(), &other) else {
            return Ok(None);
        };
        let same = same_entry(abs, &other_abs).map_err(|e| CliError::io(abs, e))?;
        Ok(same.then_some(other))
    }

    /// Keeps the listing of `path`'s directory up to date: `Some(name)` after
    /// writing it, `None` after removing it.
    pub(super) fn note_listing(&mut self, path: &[u8], present: bool) {
        let (parent, name) = split_last(path);
        let key = self.folding.key(name);
        if let Some(Some(m)) = self.listings.get_mut(parent) {
            let names = m.entry(key.clone()).or_default();
            let exact = names.iter().position(|n| n.as_slice() == name);
            match (present, exact) {
                (true, None) => names.push(name.to_vec()),
                (true, Some(_)) => {}
                (false, Some(i)) => {
                    names.remove(i);
                }
                // Removing a name the disk didn't list removed what answered to it.
                (false, None) => names.clear(),
            }
            if names.is_empty() {
                m.remove(&key);
            }
        }
    }

    pub(super) fn store(&self) -> &'a dyn ObjectStore {
        self.repo.store()
    }

    /// The recorded `ObjectId` for `path` when its kind, size, and non-zero
    /// mtime still match the disk entry (fallback when a file cannot be read).
    pub(super) fn recorded_content_in(
        old: &WcState,
        path: &[u8],
        len: u64,
        mtime: u64,
        link: bool,
    ) -> Option<ObjectId> {
        old.records.get(path).and_then(|r| {
            let rec_link = matches!(
                r.state,
                PathState::Normal(Entry {
                    kind: EntryKind::Symlink,
                    ..
                })
            );
            let same = r.size == len && r.mtime_ns == mtime && r.mtime_ns != 0;
            let id = r.state.disk_content()?;
            (rec_link == link && same).then(|| id.clone())
        })
    }

    /// Stores the content of the file or link at `abs`, always read from
    /// disk: Checkout replaces or removes what it looks at, so WC_State's
    /// size and modification time can't stand in for the bytes (a rewrite
    /// that keeps both would be lost unrescued). Only when the file can't be
    /// read (another program holds it), so it can't change unseen, does a
    /// record whose size and modification time still match give the content.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub(super) fn content_with_store(
        &self,
        store: &dyn ObjectStore,
        path: &[u8],
        abs: &Path,
        m: &Metadata,
        link: bool,
    ) -> Result<Option<ObjectId>, CliError> {
        let (len, mtime, alg) = (m.len(), mtime_ns(m), self.repo.config().hash);
        let fallback = || Self::recorded_content_in(&self.old, path, len, mtime, link);
        if link {
            let Some(d) = fs::read_link(abs)
                .ok()
                .and_then(|t| os_bytes(t.as_os_str()))
            else {
                return Ok(fallback());
            };
            return Ok(Some(store_file(store, alg, &d, &self.params)?));
        }
        dir_cache::note_file_read();
        let Ok(file) = pqvcs_kernel::regular_file::open_read_only(abs) else {
            return Ok(fallback());
        };
        Self::store_regular_file_reader(store, alg, &self.params, &self.old, path, len, mtime, file)
    }

    /// Whether `path` is another entry's 8.3 short name (Requirement 10.2):
    /// its leaf holds `~` and a digit, something answers to it, and the cached
    /// directory listing holds no entry with that NTFS-folded long name.
    #[cfg(any(windows, test))]
    pub(super) fn is_short_alias(&mut self, path: &[u8]) -> Result<bool, CliError> {
        let (parent, name) = split_last(path);
        if !has_short_name_pattern(name) {
            return Ok(false);
        }
        let Some(os) = os_name(name) else {
            return Ok(false);
        };
        let parent_abs = if parent.is_empty() {
            self.root().to_path_buf()
        } else {
            let Some(abs) = abs_path(self.root(), parent) else {
                return Ok(false);
            };
            abs
        };
        match fs::symlink_metadata(parent_abs.join(os)) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(CliError::io(parent_abs.as_path(), e)),
        }
        let folding = self.folding;
        Ok(self
            .ensure_listing(parent)?
            .is_some_and(|listing| !listing_has_folded_name(listing, folding, name)))
    }

    /// Whether the existing entry at `path` answers to an 8.3 short name of
    /// another entry (Windows only).
    #[cfg(windows)]
    pub(super) fn is_alias(&mut self, path: &[u8]) -> Result<bool, CliError> {
        self.is_short_alias(path)
    }

    /// Whether the existing entry at `path` answers to an 8.3 short name of
    /// another entry (Windows only).
    #[cfg(all(not(unix), not(windows)))]
    pub(super) fn is_alias(&mut self, _path: &[u8]) -> Result<bool, CliError> {
        Ok(false)
    }
    /// The content a conflict entry writes, as stored, or `None` for no file.
    pub(super) fn conflict_content(
        &mut self,
        target: &ObjectId,
    ) -> Result<RenderedConflict, CliError> {
        let store = self.repo.store();
        self.conflict_content_with_store(store, target)
    }

    pub(super) fn conflict_content_with_store(
        &mut self,
        store: &dyn ObjectStore,
        target: &ObjectId,
    ) -> Result<RenderedConflict, CliError> {
        if let Some(cached) = self.conflict_renders.get(target) {
            return Ok(cached.clone());
        }
        #[cfg(test)]
        note_conflict_render();
        let c = MultiConflict::decode_any(&store.get(target)?).map_err(KernelError::from)?;
        let rendered = match conflict::render_multi(store, &c)? {
            Some(bytes) => {
                let id = store_file(store, self.repo.config().hash, &bytes, &self.params)?;
                Some((id, Rc::<[u8]>::from(bytes)))
            }
            None => None,
        };
        self.conflict_renders
            .insert(target.clone(), rendered.clone());
        Ok(rendered)
    }

    /// Whether `disk` holds `entry` (`None`: nothing). `exact` also compares
    /// the execute bit where the platform has one.
    pub(super) fn holds_with_store(
        &mut self,
        store: &dyn ObjectStore,
        disk: &Disk,
        entry: Option<&Entry>,
        exact: bool,
    ) -> Result<bool, CliError> {
        let Some(e) = entry else {
            return Ok(matches!(
                disk,
                Disk::Absent | Disk::Blocked(_) | Disk::Alias | Disk::Dir(_)
            ));
        };
        Ok(match (e.kind, disk) {
            (
                EntryKind::File | EntryKind::Executable,
                Disk::File {
                    content: Some(id),
                    exec,
                    ..
                },
            ) => {
                *id == e.target
                    && (!exact || !cfg!(unix) || *exec == (e.kind == EntryKind::Executable))
            }
            (
                EntryKind::Symlink,
                Disk::Link {
                    content: Some(id), ..
                },
            ) => *id == e.target,
            (
                EntryKind::Symlink,
                Disk::File {
                    content: Some(id), ..
                },
            ) => !cfg!(unix) && *id == e.target,
            (EntryKind::Conflict, d) => match self.conflict_content_with_store(store, &e.target)? {
                Some((want, _)) => d.content() == Some(&want) && matches!(d, Disk::File { .. }),
                None => d.is_absent(),
            },
            (EntryKind::Directory, d) => d.is_absent(),
            _ => false,
        })
    }

    /// Whether the source Tree's entry at `path` was on disk.
    pub(super) fn was_materialized(&self, path: &[u8]) -> bool {
        !std::iter::once(path).chain(ancestors(path)).any(|a| {
            matches!(
                self.old.records.get(a).map(|r| &r.state),
                Some(PathState::Unmaterialized { .. })
            )
        })
    }

    /// Whether content `id` at `path` is already in history: WC_State records
    /// it, or this Checkout stored it.
    pub(super) fn is_stored(&mut self, path: &[u8], id: &ObjectId) -> bool {
        if self.known.get(path) == Some(id)
            || self
                .old
                .records
                .get(path)
                .and_then(|r| r.state.disk_content())
                == Some(id)
        {
            return true;
        }
        if !self.folding.any() {
            return false;
        }
        let folding = self.folding;
        let old_records = &self.old.records;
        let folded = self.folded.get_or_insert_with(|| {
            let mut map: HashMap<Vec<u8>, Vec<ObjectId>> = HashMap::new();
            for (p, r) in old_records {
                if let Some(disk_id) = r.state.disk_content() {
                    map.entry(folding.key(p)).or_default().push(disk_id.clone());
                }
            }
            map
        });
        folded
            .get(&folding.key(path))
            .is_some_and(|ids| ids.contains(id))
    }

    /// The entry a rescue records for what the disk holds at `path`.
    pub(super) fn disk_entry(&mut self, path: &[u8], disk: &Disk) -> Option<Entry> {
        match disk {
            Disk::Link {
                content: Some(id), ..
            } => Some(Entry {
                kind: EntryKind::Symlink,
                target: id.clone(),
            }),
            Disk::File {
                content: Some(id),
                exec,
                ..
            } => {
                let was_exec = !cfg!(unix)
                    && self
                        .cache
                        .entry_at(&self.from_root, path)
                        .ok()
                        .flatten()
                        .is_some_and(|e| e.kind == EntryKind::Executable);
                let kind = if *exec || was_exec {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                Some(Entry {
                    kind,
                    target: id.clone(),
                })
            }
            _ => None,
        }
    }

    /// A rescue already appended by the interrupted attempt of this checkout,
    /// when its Revision holds exactly `root`. Rescues are contiguous after
    /// the command's Operation because every writing command resumes the
    /// checkout before doing anything else; stopping at the first non-rescue
    /// therefore looks only at this checkout's recovery attempts.
    pub(super) fn recorded_rescue(&self, root: &ObjectId) -> Result<Option<Rescue>, CliError> {
        for op in self.idx.ops().iter().rev() {
            if op.op_type != op_type::RESCUE {
                break;
            }
            for revision in &op.created {
                let change =
                    Change::decode(&self.store().get(revision)?).map_err(KernelError::from)?;
                if change.tree == *root && change.description == RESCUE_DESCRIPTION {
                    return Ok(Some(Rescue {
                        op: op.op_id.clone(),
                        revision: revision.clone(),
                        change: change.id,
                        paths: Vec::new(),
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Records one Rescue_Revision holding `items` in a rescue Operation
    /// (Requirement 9.4) using a fresh [`FsStoreBatch`].
    #[cfg(test)]
    pub(super) fn rescue(&mut self, items: Vec<(Vec<u8>, Entry)>) -> Result<(), CliError> {
        let batch = self.repo.store().batch();
        self.rescue_with_batch(batch, items)
    }

    /// Records one Rescue_Revision holding `items` in a rescue Operation
    /// (Requirement 9.4), flushing `batch` durably before appending the
    /// Operation. Nothing for no items beyond flushing any staged objects in
    /// `batch`. A crash after that append is idempotent: recovery reuses the
    /// already recorded rescue of the same Tree instead of appending a
    /// duplicate.
    pub(super) fn rescue_with_batch(
        &mut self,
        batch: FsStoreBatch<'a>,
        items: Vec<(Vec<u8>, Entry)>,
    ) -> Result<(), CliError> {
        if items.is_empty() {
            batch.finish()?;
            return Ok(());
        }
        let patches: Vec<(Vec<u8>, TreePatch)> = items
            .iter()
            .map(|(p, e)| (p.clone(), TreePatch::Set(e.clone())))
            .collect();
        let root = self.cache.splice_into(&batch, &self.from_root, &patches)?;
        let paths: Vec<Vec<u8>> = items.iter().map(|(p, _)| p.clone()).collect();
        if let Some(mut rescued) = self.recorded_rescue(&root)? {
            batch.finish()?;
            for (p, e) in &items {
                self.known.insert(p.clone(), e.target.clone());
            }
            rescued.paths = paths;
            self.report.rescued.push(rescued.revision.clone());
            self.report.rescues.push(rescued);
            return Ok(());
        }
        let change_id = ChangeId::random()?;
        let change = Change {
            id: change_id,
            parents: vec![self.parent.clone()],
            predecessors: vec![],
            tree: root,
            description: RESCUE_DESCRIPTION.to_vec(),
            time: SystemClock.now(),
        };
        let revision = batch.put(&change.encode()?)?;
        batch.finish()?;
        let store = self.store();
        let view_id = self
            .idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams("rescue needs a current view"))?;
        let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
        let op = record(
            self.repo,
            self.idx,
            self.signer,
            op_type::RESCUE,
            &view,
            std::slice::from_ref(&revision),
            None,
        )?;
        self.cache.persist_local_stats(self.repo);
        for (p, e) in &items {
            self.known.insert(p.clone(), e.target.clone());
        }
        self.report.rescued.push(revision.clone());
        self.report.rescues.push(Rescue {
            op,
            revision,
            change: change_id,
            paths,
        });
        fault::hit(Point::RescueRecorded)
    }

    pub(super) fn path_done(&mut self) -> Result<(), CliError> {
        self.done = self.done.saturating_add(1);
        fault::hit(Point::PathDone(self.done))
    }
}
