//! Read-only-store tree materialization shared by `ord bisect` and other
//! callers that materialize trees without mutating `.ord/oplog`,
//! `.ord/objects`, `.ord/wc-state`, or `.ord/checkout-pending`.
//!
//! Reuses [`crate::wc::checkout`]'s path validation and symlink/reparse-point-safe
//! directory traversal without requiring a [`pqvcs_cli_core::repo::Repo`] lock
//! or [`crate::wc::state::WcState`].

mod plan;

use std::collections::{BTreeSet, HashMap, HashSet};
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
#[cfg(not(target_os = "linux"))]
use pqvcs_cli_core::helpers::is_real_dir_metadata;
#[cfg(not(unix))]
use pqvcs_cli_core::helpers::is_reparse_point;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
#[cfg(unix)]
use rustix::fs::{
    mkdirat, openat, statat, symlinkat, unlinkat, AtFlags, Dir, FileType, Mode as FsMode, OFlags,
};
#[cfg(unix)]
use rustix::io::Errno;

use self::plan::{
    fold_path_components, plan_tree_diff, plan_tree_full, reject_case_colliding_symlink_ancestors,
};
#[cfg(not(target_os = "linux"))]
use crate::wc::checkout::abs_path;
#[cfg(not(unix))]
use crate::wc::checkout::dir_cache::DirCache;
#[cfg(unix)]
use crate::wc::checkout::dir_cache::{
    abs_path_or_root, configured_dir_fd_cache_cap, DirFdCache, DirLookup,
};
#[cfg(not(unix))]
use crate::wc::checkout::is_dir_link;
#[cfg(unix)]
use crate::wc::checkout::os_name;
use crate::wc::checkout::plan::name_problem_for_platform;
use crate::wc::checkout::{ancestors, split_last};
use crate::wc::portable::{is_hfs_repository_alias, NameFolding};
use crate::wc::state::Entry;

/// Maximum number of target entries prefetched per `ObjectStore::get_batch`
/// window during tree materialization.
const MATERIALIZE_BATCH_SIZE: usize = 64;

/// Applies the diff from `from_tree` to `to_tree` onto `root` without mutating
/// `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, `.ord/checkout-pending`,
/// `.ord/`, or `.git/`.
///
/// Submodule paths in either tree are left untouched on disk, per-directory
/// name clashes under `folding` keep only the deterministic byte-order winner,
/// and removals verify exact on-disk spelling when `folding.any()` is true.
pub fn materialize_tree_diff(
    store: &dyn ObjectStore,
    root: &Path,
    from_tree: &ObjectId,
    to_tree: &ObjectId,
    folding: NameFolding,
) -> Result<(), CliError> {
    if from_tree == to_tree {
        return Ok(());
    }
    let mut plan = plan_tree_diff(store, from_tree, to_tree, folding)?;

    // Fail closed before mutating disk if any path component is unsafe or
    // unmaterializable on this platform.
    for rel in &plan.removals {
        validate_path(rel)?;
    }
    for (rel, _) in &plan.writes {
        validate_path(rel)?;
    }
    reject_case_colliding_symlink_ancestors(&plan.writes)?;

    let mut mat = Materializer::new(root, folding)?;
    mat.preflight_check_ancestors(&plan.removals, &plan.writes)?;

    // Remove deleted paths deepest-first so empty directories prune cleanly.
    plan.removals
        .sort_by(|a, b| path_depth(b).cmp(&path_depth(a)).then_with(|| b.cmp(a)));
    for rel in &plan.removals {
        mat.remove_removed_path(rel)?;
    }

    // Write added/updated paths shallowest-first.
    plan.writes
        .sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));
    mat.write_entries_batched(store, &plan.writes)?;

    Ok(())
}

/// Materializes all entries of `tree_id` into `target_dir` without requiring a
/// repository lock, `WcState`, or any store writes.
///
/// Submodule entries and per-directory name-clash losers under `folding` are
/// skipped so only the deterministic byte-order winner is written.
pub fn materialize_tree_full(
    store: &dyn ObjectStore,
    target_dir: &Path,
    tree_id: &ObjectId,
    folding: NameFolding,
) -> Result<(), CliError> {
    let mut entries = plan_tree_full(store, tree_id, folding)?;
    for (rel, _) in &entries {
        validate_path(rel)?;
    }
    reject_case_colliding_symlink_ancestors(&entries)?;

    let mut mat = Materializer::new(target_dir, folding)?;
    mat.preflight_check_ancestors(&[], &entries)?;

    entries.sort_by(|(a, _), (b, _)| path_depth(a).cmp(&path_depth(b)).then_with(|| a.cmp(b)));
    mat.write_entries_batched(store, &entries)?;
    Ok(())
}

fn path_depth(path: &[u8]) -> usize {
    path.split(|&b| b == b'/').count()
}

fn validate_path(rel: &[u8]) -> Result<(), CliError> {
    validate_path_for_platform(rel, cfg!(windows), cfg!(target_os = "macos"))
}

#[doc(hidden)]
pub fn validate_path_for_platform(
    rel: &[u8],
    is_windows: bool,
    is_macos: bool,
) -> Result<(), CliError> {
    if rel.is_empty() {
        return Err(CliError::Bisect("empty path in tree".to_owned()));
    }
    for comp in rel.split(|&b| b == b'/') {
        if check_entry_name(comp).is_err() {
            return Err(CliError::Bisect(format!(
                "refusing unsafe or reserved tree path component '{}'",
                escape(comp)
            )));
        }
        if is_hfs_repository_alias(comp) {
            return Err(CliError::Bisect(format!(
                "refusing HFS+ repository alias tree path component '{}'",
                escape(comp)
            )));
        }
        if let Some(problem) = name_problem_for_platform(comp, is_windows, is_macos) {
            return Err(CliError::Bisect(format!(
                "refusing unmaterializable tree path component '{}': {}",
                escape(comp),
                problem.reason()
            )));
        }
    }
    Ok(())
}

fn ancestor_blocked_error(blocker: &[u8]) -> CliError {
    CliError::Bisect(format!(
        "refusing to traverse non-directory or symlink ancestor '{}'",
        escape(blocker)
    ))
}

fn unnameable_error(rel: &[u8]) -> CliError {
    CliError::Bisect(format!("refusing unnameable tree path '{}'", escape(rel)))
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct Materializer<'a> {
    root: &'a Path,
    #[cfg(unix)]
    #[doc(hidden)]
    pub dir_cache: DirFdCache,
    #[cfg(not(unix))]
    #[doc(hidden)]
    pub dir_cache: DirCache,
    folding: NameFolding,
    /// Cached per-directory on-disk entry names used to verify exact spelling
    /// before unlinking removed paths when `folding.any()` is true.
    listings: HashMap<Vec<u8>, Option<BTreeSet<Vec<u8>>>>,
}

impl<'a> Materializer<'a> {
    #[doc(hidden)]
    pub fn new(root: &'a Path, folding: NameFolding) -> Result<Self, CliError> {
        #[cfg(unix)]
        {
            let dir_cache = DirFdCache::new(root, configured_dir_fd_cache_cap())?;
            Ok(Self {
                root,
                dir_cache,
                folding,
                listings: HashMap::new(),
            })
        }
        #[cfg(not(unix))]
        {
            let dir_cache = DirCache::new(folding);
            Ok(Self {
                root,
                dir_cache,
                folding,
                listings: HashMap::new(),
            })
        }
    }

    fn preflight_check_ancestors(
        &mut self,
        removals: &[Vec<u8>],
        writes: &[(Vec<u8>, Entry)],
    ) -> Result<(), CliError> {
        let folded_removals: HashSet<Vec<Vec<u8>>> =
            removals.iter().map(|r| fold_path_components(r)).collect();

        for rel in removals {
            self.preflight_check_path_ancestors(rel, None)?;
        }
        for (rel, _) in writes {
            self.preflight_check_path_ancestors(rel, Some(&folded_removals))?;
        }
        Ok(())
    }

    fn preflight_check_path_ancestors(
        &mut self,
        rel: &[u8],
        skip_removed: Option<&HashSet<Vec<Vec<u8>>>>,
    ) -> Result<(), CliError> {
        let ancs: Vec<Vec<u8>> = ancestors(rel).map(<[u8]>::to_vec).collect();
        for a in ancs {
            if let Some(removed) = skip_removed
                && removed.contains(&fold_path_components(&a))
            {
                return Ok(());
            }
            #[cfg(unix)]
            match self.dir_cache.resolve(self.root, &a)? {
                DirLookup::Dir(_) => {}
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {}
                DirLookup::Absent => return Ok(()),
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Unnameable => return Err(unnameable_error(&a)),
            }
            #[cfg(not(unix))]
            {
                let abs = abs_path(self.root, &a).ok_or_else(|| unnameable_error(&a))?;
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir_metadata(&m) => {}
                    Ok(_) => return Err(ancestor_blocked_error(&a)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
        }
        Ok(())
    }

    fn ensure_listing(&mut self, parent: &[u8]) -> Result<Option<&BTreeSet<Vec<u8>>>, CliError> {
        if !self.listings.contains_key(parent) {
            #[cfg(unix)]
            let listed = match self.dir_cache.resolve(self.root, parent)? {
                DirLookup::Dir(parent_fd) => {
                    // Re-open `.` relative to the verified directory FD so we
                    // never follow symlinks or disturb cached FD offsets.
                    let dir_fd = openat(
                        parent_fd,
                        ".",
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        FsMode::empty(),
                    )
                    .map_err(|e| {
                        CliError::io(abs_path_or_root(self.root, parent), io::Error::from(e))
                    })?;
                    let dir = Dir::read_from(&dir_fd).map_err(|e| {
                        CliError::io(abs_path_or_root(self.root, parent), io::Error::from(e))
                    })?;
                    let mut names = BTreeSet::new();
                    for entry_res in dir {
                        let entry = entry_res.map_err(|e| {
                            CliError::io(abs_path_or_root(self.root, parent), io::Error::from(e))
                        })?;
                        let raw = entry.file_name().to_bytes();
                        if raw != b"." && raw != b".." {
                            names.insert(raw.to_vec());
                        }
                    }
                    Some(names)
                }
                DirLookup::Absent => Some(BTreeSet::new()),
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Unnameable => return Err(unnameable_error(parent)),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => None,
            };
            #[cfg(not(unix))]
            let listed = {
                let mut parent_absent = false;
                for a in ancestors(parent) {
                    let abs = abs_path(self.root, a).ok_or_else(|| unnameable_error(a))?;
                    match fs::symlink_metadata(&abs) {
                        Ok(m) if is_real_dir_metadata(&m) => {}
                        Ok(_) => return Err(ancestor_blocked_error(a)),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                            ) =>
                        {
                            parent_absent = true;
                            break;
                        }
                        Err(e) => return Err(CliError::io(abs.as_path(), e)),
                    }
                }
                if parent_absent {
                    Some(BTreeSet::new())
                } else {
                    let parent_abs = if parent.is_empty() {
                        Some(self.root.to_path_buf())
                    } else {
                        let abs =
                            abs_path(self.root, parent).ok_or_else(|| unnameable_error(parent))?;
                        match fs::symlink_metadata(&abs) {
                            Ok(m) if is_real_dir_metadata(&m) => Some(abs),
                            Ok(_) => return Err(ancestor_blocked_error(parent)),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                                ) =>
                            {
                                None
                            }
                            Err(e) => return Err(CliError::io(abs.as_path(), e)),
                        }
                    };
                    match parent_abs {
                        None => Some(BTreeSet::new()),
                        Some(abs) => match fs::read_dir(&abs) {
                            Ok(rd) => {
                                let mut names = BTreeSet::new();
                                for entry_res in rd {
                                    let entry =
                                        entry_res.map_err(|e| CliError::io(abs.as_path(), e))?;
                                    if let Some(s) = entry.file_name().to_str() {
                                        names.insert(s.as_bytes().to_vec());
                                    }
                                }
                                Some(names)
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => Some(BTreeSet::new()),
                            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => None,
                            Err(e) => return Err(CliError::io(abs.as_path(), e)),
                        },
                    }
                }
            };
            self.listings.insert(parent.to_vec(), listed);
        }
        Ok(self.listings.get(parent).and_then(Option::as_ref))
    }

    /// Returns whether every component of `rel` exists on disk with exact
    /// byte-for-byte spelling (never matching a case- or normalization-folded
    /// sibling).
    #[doc(hidden)]
    pub fn exact_spelling_exists(&mut self, rel: &[u8]) -> Result<bool, CliError> {
        let mut parent = Vec::new();
        for comp in rel.split(|&b| b == b'/') {
            if let Some(names) = self.ensure_listing(&parent)?
                && !names.contains(comp)
            {
                return Ok(false);
            }
            if !parent.is_empty() {
                parent.push(b'/');
            }
            parent.extend_from_slice(comp);
        }
        Ok(true)
    }

    fn note_removed_listing(&mut self, rel: &[u8], is_dir: bool) {
        if self.listings.is_empty() {
            return;
        }
        let (parent, leaf) = split_last(rel);
        if let Some(Some(names)) = self.listings.get_mut(parent) {
            names.remove(leaf);
        }
        if is_dir {
            self.listings.retain(|k, _| {
                k.as_slice() != rel
                    && !(k.len() > rel.len()
                        && k.starts_with(rel)
                        && k.get(rel.len()) == Some(&b'/'))
            });
        }
    }

    /// Removes a path deleted by a tree diff, verifying exact on-disk spelling
    /// when `self.folding.any()` is true so a differently-cased or differently-
    /// normalized sibling on disk is never unlinked.
    #[doc(hidden)]
    pub fn remove_removed_path(&mut self, rel: &[u8]) -> Result<(), CliError> {
        if self.folding.any() && !self.exact_spelling_exists(rel)? {
            return Ok(());
        }
        self.remove_path_if_exists(rel)?;
        self.prune_empty_parents(rel)?;
        Ok(())
    }

    fn ensure_parents(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let (parent, _) = split_last(rel);
        if parent.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            match self.dir_cache.resolve(self.root, parent)? {
                DirLookup::Dir(_) => return Ok(()),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => return Ok(()),
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Unnameable => return Err(unnameable_error(parent)),
                DirLookup::Absent => {}
            }

            let ancs: Vec<Vec<u8>> = ancestors(rel).map(<[u8]>::to_vec).collect();
            for a in ancs {
                match self.dir_cache.resolve(self.root, &a)? {
                    DirLookup::Dir(_) => continue,
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => continue,
                    DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                    DirLookup::Unnameable => return Err(unnameable_error(&a)),
                    DirLookup::Absent => {}
                }
                let (anc_parent, comp) = split_last(&a);
                let comp_os = os_name(comp).ok_or_else(|| unnameable_error(&a))?;
                let mk_res = match self.dir_cache.resolve(self.root, anc_parent)? {
                    DirLookup::Dir(parent_fd) => mkdirat(
                        parent_fd,
                        comp_os,
                        FsMode::RWXU | FsMode::RWXG | FsMode::RWXO,
                    )
                    .map_err(io::Error::from),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => {
                        let abs = abs_path(self.root, &a).ok_or_else(|| unnameable_error(&a))?;
                        fs::create_dir(&abs)
                    }
                    DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                    DirLookup::Unnameable => return Err(unnameable_error(anc_parent)),
                    DirLookup::Absent => return Err(ancestor_blocked_error(anc_parent)),
                };
                match mk_res {
                    Ok(()) => {
                        let _ = self.dir_cache.resolve(self.root, &a)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        match self.dir_cache.resolve(self.root, &a)? {
                            DirLookup::Dir(_) => {}
                            #[cfg(not(target_os = "linux"))]
                            DirLookup::SearchOnly => {}
                            DirLookup::Blocked(blocker) => {
                                return Err(ancestor_blocked_error(&blocker));
                            }
                            DirLookup::Absent | DirLookup::Unnameable => {
                                return Err(ancestor_blocked_error(&a));
                            }
                        }
                    }
                    Err(e) => return Err(CliError::io(abs_path_or_root(self.root, &a), e)),
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let ancs: Vec<Vec<u8>> = ancestors(rel).map(<[u8]>::to_vec).collect();
            for a in ancs {
                if self.dir_cache.is_verified(&a) {
                    continue;
                }
                let abs = abs_path(self.root, &a).ok_or_else(|| unnameable_error(&a))?;
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir_metadata(&m) => {
                        self.dir_cache.mark_verified(&a);
                        continue;
                    }
                    Ok(_) => return Err(ancestor_blocked_error(&a)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
                match fs::create_dir(&abs) {
                    Ok(()) => {
                        self.dir_cache.mark_verified(&a);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        match fs::symlink_metadata(&abs) {
                            Ok(m) if is_real_dir_metadata(&m) => {
                                self.dir_cache.mark_verified(&a);
                            }
                            Ok(_) => return Err(ancestor_blocked_error(&a)),
                            Err(meta_err) => return Err(CliError::io(abs.as_path(), meta_err)),
                        }
                    }
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }
            Ok(())
        }
    }

    #[doc(hidden)]
    pub fn remove_path_if_exists(&mut self, rel: &[u8]) -> Result<(), CliError> {
        #[cfg(unix)]
        {
            let (parent, leaf) = split_last(rel);
            let leaf_os = os_name(leaf).ok_or_else(|| unnameable_error(rel))?;
            let is_dir = match self.dir_cache.resolve(self.root, parent)? {
                DirLookup::Absent => return Ok(()),
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Unnameable => return Err(unnameable_error(parent)),
                DirLookup::Dir(parent_fd) => {
                    match statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => {
                            #[allow(clippy::unnecessary_cast)]
                            let ft = FileType::from_raw_mode(st.st_mode as _);
                            if ft == FileType::Directory {
                                true
                            } else {
                                match unlinkat(parent_fd, leaf_os, AtFlags::empty()) {
                                    Ok(()) | Err(Errno::NOENT) => {
                                        self.note_removed_listing(rel, false);
                                        return Ok(());
                                    }
                                    Err(e) => {
                                        return Err(CliError::io(
                                            abs_path_or_root(self.root, rel),
                                            io::Error::from(e),
                                        ));
                                    }
                                }
                            }
                        }
                        Err(Errno::NOENT) => return Ok(()),
                        Err(e) => {
                            return Err(CliError::io(
                                abs_path_or_root(self.root, rel),
                                io::Error::from(e),
                            ));
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
                    return remove_path_verified_fallback(&abs);
                }
            };

            if is_dir {
                self.dir_cache.invalidate(rel, self.folding);
                let display = abs_path_or_root(self.root, rel);
                match self.dir_cache.resolve(self.root, parent)? {
                    DirLookup::Dir(parent_fd) => {
                        remove_dir_tree_unix(parent_fd, leaf_os, &display)?;
                    }
                    DirLookup::Absent => {}
                    DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                    DirLookup::Unnameable => return Err(unnameable_error(parent)),
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => {
                        let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
                        remove_path_verified_fallback(&abs)?;
                    }
                }
                self.note_removed_listing(rel, true);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            // Verify every ancestor is a real directory before touching the leaf.
            for a in ancestors(rel) {
                let abs = abs_path(self.root, a).ok_or_else(|| unnameable_error(a))?;
                match fs::symlink_metadata(&abs) {
                    Ok(m) if is_real_dir_metadata(&m) => {}
                    Ok(_) => return Err(ancestor_blocked_error(a)),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(e) => return Err(CliError::io(abs.as_path(), e)),
                }
            }

            let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
            match fs::symlink_metadata(&abs) {
                Ok(m) if is_real_dir_metadata(&m) => {
                    self.dir_cache.invalidate(rel, self.folding);
                    remove_dir_tree_non_unix(&abs)?;
                    self.note_removed_listing(rel, true);
                    Ok(())
                }
                Ok(m) => {
                    let res = if is_dir_link(&m) || (m.is_dir() && is_reparse_point(&m)) {
                        fs::remove_dir(&abs)
                    } else {
                        fs::remove_file(&abs)
                    };
                    match res {
                        Ok(()) => {
                            self.note_removed_listing(rel, false);
                            Ok(())
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            self.note_removed_listing(rel, false);
                            Ok(())
                        }
                        Err(e) => Err(CliError::io(abs.as_path(), e)),
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(CliError::io(abs.as_path(), e)),
            }
        }
    }

    #[doc(hidden)]
    pub fn prune_empty_parents(&mut self, rel: &[u8]) -> Result<(), CliError> {
        let ancs: Vec<Vec<u8>> = ancestors(rel).map(<[u8]>::to_vec).collect();
        for dir in ancs.into_iter().rev() {
            #[cfg(unix)]
            {
                let (gp, comp) = split_last(&dir);
                let Some(comp_os) = os_name(comp) else {
                    break;
                };
                self.dir_cache.invalidate(&dir, self.folding);
                match self.dir_cache.resolve(self.root, gp)? {
                    DirLookup::Dir(gp_fd) => match unlinkat(gp_fd, comp_os, AtFlags::REMOVEDIR) {
                        Ok(()) | Err(Errno::NOENT) => {
                            self.note_removed_listing(&dir, true);
                            continue;
                        }
                        Err(_) => break,
                    },
                    DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                    DirLookup::Absent | DirLookup::Unnameable => break,
                    #[cfg(not(target_os = "linux"))]
                    DirLookup::SearchOnly => {
                        let Some(dir_abs) = abs_path(self.root, &dir) else {
                            break;
                        };
                        match fs::symlink_metadata(&dir_abs) {
                            Ok(m) if is_real_dir_metadata(&m) => {
                                if fs::remove_dir(&dir_abs).is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                // Verify every proper ancestor of `dir` is a real directory, and
                // that `dir` itself is a real directory (never a junction/symlink).
                for a in ancestors(&dir) {
                    let anc_abs = abs_path(self.root, a).ok_or_else(|| unnameable_error(a))?;
                    match fs::symlink_metadata(&anc_abs) {
                        Ok(m) if is_real_dir_metadata(&m) => {}
                        Ok(_) => return Err(ancestor_blocked_error(a)),
                        Err(_) => return Ok(()),
                    }
                }
                let Some(dir_abs) = abs_path(self.root, &dir) else {
                    break;
                };
                match fs::symlink_metadata(&dir_abs) {
                    Ok(m) if is_real_dir_metadata(&m) => {
                        self.dir_cache.invalidate(&dir, self.folding);
                        if fs::remove_dir(&dir_abs).is_err() {
                            break;
                        }
                        self.note_removed_listing(&dir, true);
                    }
                    _ => break,
                }
            }
        }
        Ok(())
    }

    fn write_entries_batched(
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
            for (rel, entry) in chunk {
                self.write_entry(store, rel, entry, &prefetched)?;
            }
        }
        Ok(())
    }

    fn read_materialized_bytes(
        store: &dyn ObjectStore,
        id: &ObjectId,
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<Vec<u8>, KernelError> {
        if let Some(encoded) = prefetched.get(id)
            && encoded
                .strip_prefix(Blob::TAG.name().as_bytes())
                .is_some_and(|rest| rest.first() == Some(&0))
        {
            return Ok(Blob::decode(encoded)?.content);
        }
        read_file(store, id)
    }

    fn write_entry(
        &mut self,
        store: &dyn ObjectStore,
        rel: &[u8],
        entry: &Entry,
        prefetched: &HashMap<&ObjectId, Vec<u8>>,
    ) -> Result<(), CliError> {
        self.ensure_parents(rel)?;
        match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let bytes = Self::read_materialized_bytes(store, &entry.target, prefetched)?;
                self.remove_path_if_exists(rel)?;
                self.create_regular_file(rel, &bytes, entry.kind == EntryKind::Executable)?;
            }
            EntryKind::Symlink => {
                let bytes = Self::read_materialized_bytes(store, &entry.target, prefetched)?;
                self.remove_path_if_exists(rel)?;
                self.create_symlink(rel, &bytes)?;
            }
            EntryKind::Conflict | EntryKind::Submodule | EntryKind::Directory => {
                // Historical conflict/submodule/directory entries are not
                // materialized as ordinary files; skip without failing.
            }
        }
        Ok(())
    }

    fn create_regular_file(
        &mut self,
        rel: &[u8],
        bytes: &[u8],
        executable: bool,
    ) -> Result<(), CliError> {
        #[cfg(unix)]
        {
            let (parent, leaf) = split_last(rel);
            let leaf_os = os_name(leaf).ok_or_else(|| unnameable_error(rel))?;
            let display = abs_path_or_root(self.root, rel);
            let mode: u32 = if executable { 0o755 } else { 0o644 };
            let mut file = match self.dir_cache.resolve(self.root, parent)? {
                DirLookup::Dir(parent_fd) => {
                    let fd = openat(
                        parent_fd,
                        leaf_os,
                        OFlags::WRONLY
                            | OFlags::CREATE
                            | OFlags::EXCL
                            | OFlags::NOFOLLOW
                            | OFlags::CLOEXEC,
                        FsMode::from_raw_mode(mode as _),
                    )
                    .map_err(|e| CliError::io(display.as_path(), io::Error::from(e)))?;
                    File::from(fd)
                }
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&abs)
                        .map_err(|source| CliError::io(abs.as_path(), source))?
                }
                DirLookup::Blocked(blocker) => return Err(ancestor_blocked_error(&blocker)),
                DirLookup::Absent | DirLookup::Unnameable => return Err(unnameable_error(rel)),
            };
            file.write_all(bytes)
                .map_err(|source| CliError::io(display.as_path(), source))?;
            let perms = fs::Permissions::from_mode(mode);
            file.set_permissions(perms)
                .map_err(|source| CliError::io(display.as_path(), source))?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = executable;
            let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&abs)
                .map_err(|source| CliError::io(abs.as_path(), source))?;
            file.write_all(bytes)
                .map_err(|source| CliError::io(abs.as_path(), source))
        }
    }

    fn create_symlink(&mut self, rel: &[u8], target_bytes: &[u8]) -> Result<(), CliError> {
        #[cfg(unix)]
        {
            let (parent, leaf) = split_last(rel);
            let leaf_os = os_name(leaf).ok_or_else(|| unnameable_error(rel))?;
            let target = OsStr::from_bytes(target_bytes);
            let display = abs_path_or_root(self.root, rel);
            match self.dir_cache.resolve(self.root, parent)? {
                DirLookup::Dir(parent_fd) => symlinkat(target, parent_fd, leaf_os)
                    .map_err(|e| CliError::io(display.as_path(), io::Error::from(e))),
                #[cfg(not(target_os = "linux"))]
                DirLookup::SearchOnly => {
                    let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
                    std::os::unix::fs::symlink(target, &abs)
                        .map_err(|source| CliError::io(abs.as_path(), source))
                }
                DirLookup::Blocked(blocker) => Err(ancestor_blocked_error(&blocker)),
                DirLookup::Absent | DirLookup::Unnameable => Err(unnameable_error(rel)),
            }
        }
        #[cfg(not(unix))]
        {
            let abs = abs_path(self.root, rel).ok_or_else(|| unnameable_error(rel))?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&abs)
                .map_err(|source| CliError::io(abs.as_path(), source))?;
            file.write_all(target_bytes)
                .map_err(|source| CliError::io(abs.as_path(), source))
        }
    }
}

/// Recursively removes a directory tree anchored at `parent_fd` using only
/// `openat(O_DIRECTORY | O_NOFOLLOW)` and `unlinkat`, never following symlinks.
#[cfg(unix)]
fn remove_dir_tree_unix(
    parent_fd: BorrowedFd<'_>,
    name: &OsStr,
    display: &Path,
) -> Result<(), CliError> {
    let child_fd = match openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(CliError::io(display, io::Error::from(e))),
    };

    {
        let dir =
            Dir::read_from(&child_fd).map_err(|e| CliError::io(display, io::Error::from(e)))?;
        for entry_res in dir {
            let entry = entry_res.map_err(|e| CliError::io(display, io::Error::from(e)))?;
            let entry_name = entry.file_name();
            let raw = entry_name.to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            let child_display = display.join(OsStr::from_bytes(raw));
            match statat(&child_fd, entry_name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    #[allow(clippy::unnecessary_cast)]
                    let ft = FileType::from_raw_mode(st.st_mode as _);
                    if ft == FileType::Directory {
                        remove_dir_tree_unix(
                            child_fd.as_fd(),
                            OsStr::from_bytes(raw),
                            &child_display,
                        )?;
                    } else {
                        match unlinkat(&child_fd, entry_name, AtFlags::empty()) {
                            Ok(()) | Err(Errno::NOENT) => {}
                            Err(e) => {
                                return Err(CliError::io(
                                    child_display.as_path(),
                                    io::Error::from(e),
                                ));
                            }
                        }
                    }
                }
                Err(Errno::NOENT) => {}
                Err(e) => {
                    return Err(CliError::io(child_display.as_path(), io::Error::from(e)));
                }
            }
        }
    }
    drop(child_fd);

    match unlinkat(parent_fd, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(CliError::io(display, io::Error::from(e))),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn remove_path_verified_fallback(abs: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(abs) {
        Ok(m) if is_real_dir_metadata(&m) => {
            for entry_res in fs::read_dir(abs).map_err(|e| CliError::io(abs, e))? {
                let entry = entry_res.map_err(|e| CliError::io(abs, e))?;
                remove_path_verified_fallback(&entry.path())?;
            }
            match fs::remove_dir(abs) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(CliError::io(abs, e)),
            }
        }
        Ok(_) => match fs::remove_file(abs) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CliError::io(abs, e)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::io(abs, e)),
    }
}

#[cfg(not(unix))]
fn remove_dir_tree_non_unix(dir: &Path) -> Result<(), CliError> {
    pqvcs_cli_core::helpers::remove_dir_tree_no_follow(dir).map(|_| ())
}
