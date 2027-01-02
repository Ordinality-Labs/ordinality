//! Fast stat-only verification that a working copy still matches a prior
//! [`WcState`] snapshot without opening or re-hashing regular files.

use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::helpers::{classify_metadata, FsEntryKind};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::history::{check_entry_name, EntryKind};

use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::state::{PathState, WcState};

use super::dir_fd::DirAnchor;
use super::helpers::{has_nested_repository, load_git_excludes, symlink_metadata, DirListingEntry};
use super::meta::{
    list_dir_with_handle, preclassify_entry, probe_entry_meta, DirEntryKind, DirListing, EntryMeta,
    LazyPath, PreClassifiedEntry,
};
use super::parallel::PARALLEL_MIN_ENTRIES;

mod parallel;
#[cfg(test)]
mod tests;

#[cfg(test)]
use parallel::record_verify_bg_threads;
use parallel::verify_parallel;

/// Verifies via directory listing and `statat`/`symlink_metadata` alone that
/// the working copy on disk still matches `state` with no added, deleted,
/// modified, or newly unignored entries.
///
/// Any ambiguity (non-normal `PathState`, submodules, conflicts,
/// unmaterialized/pending paths, missing `FLAG_EXTENDED_SUMMARY`, sparse
/// checkout rules, symlink-as-file mode, unreadable directories/excludes,
/// nested repositories, invalid names, or records not yet satisfying
/// [`WcState::is_fresh`]) conservatively returns `Ok(false)` so the caller
/// falls back to a full scan.
pub fn verify_wc_matches_state(
    repo: &Repo,
    state: &WcState,
    git_rules: &GitWcRules,
) -> Result<bool, CliError> {
    verify_wc_matches_state_configured(repo, state, git_rules, None, PARALLEL_MIN_ENTRIES)
}

fn verify_wc_matches_state_configured(
    repo: &Repo,
    state: &WcState,
    git_rules: &GitWcRules,
    worker_override: Option<usize>,
    min_entries: usize,
) -> Result<bool, CliError> {
    #[cfg(test)]
    record_verify_bg_threads(0);

    if git_rules.symlinks_as_files || !git_rules.sparse.is_empty() {
        return Ok(false);
    }
    if state.has_submodules()
        || state.has_conflicts()
        || state.has_unmaterialized()
        || state.has_pending()
    {
        return Ok(false);
    }

    let mut rules = IgnoreRules::with_ignore_case(git_rules.ignore_case);
    if load_git_excludes(
        repo.root(),
        repo.dir(),
        git_rules.excludes.as_deref(),
        &mut rules,
    )
    .is_err()
    {
        return Ok(false);
    }

    if should_enter_parallel(state.records.len(), worker_override, min_entries) {
        verify_parallel(repo.root(), state, rules, worker_override)
    } else {
        let mut verifier = InlineVerifier {
            state,
            rules,
            visited: vec![false; state.records.len()],
            visited_count: 0,
        };
        if !verifier.walk(repo.root(), DirAnchor::none(), b"", false) {
            return Ok(false);
        }
        Ok(verifier.visited_count == state.records.len())
    }
}

fn should_enter_parallel(
    record_count: usize,
    worker_override: Option<usize>,
    min_entries: usize,
) -> bool {
    if worker_override.is_some_and(|w| w <= 1) {
        return false;
    }
    min_entries == 0 || record_count >= min_entries
}

fn read_dir_gitignore(abs: &Path, names: &[DirListingEntry]) -> Result<Option<Vec<u8>>, ()> {
    if !names.iter().any(|entry| {
        entry
            .name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(b".gitignore"))
    }) {
        return Ok(None);
    }
    let file = abs.join(".gitignore");
    match symlink_metadata(&file).and_then(|m| {
        if classify_metadata(&m) == FsEntryKind::RealFile {
            fs::read(&file).map(Some)
        } else {
            Ok(None)
        }
    }) {
        Ok(contents) => Ok(contents),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

fn verify_tracked_meta(
    state: &WcState,
    idx: usize,
    dir_abs: &Path,
    name_os: &OsStr,
    meta: &EntryMeta,
    coarse_kind: FsEntryKind,
) -> bool {
    let Some((_, rec)) = state.records.get_index(idx) else {
        return false;
    };
    let PathState::Normal(entry) = &rec.state else {
        return false;
    };
    if entry.kind == EntryKind::Submodule {
        return false;
    }
    let kind = if coarse_kind == FsEntryKind::Symlink {
        let lazy_abs = LazyPath::child(dir_abs, name_os);
        meta.classify_at(&lazy_abs)
    } else {
        coarse_kind
    };
    match kind {
        FsEntryKind::Symlink => {
            if entry.kind != EntryKind::Symlink {
                return false;
            }
        }
        FsEntryKind::RealFile => {
            if meta.classify_regular_file(Some(entry.kind)) != entry.kind {
                return false;
            }
        }
        FsEntryKind::RealDir | FsEntryKind::ReparsePoint | FsEntryKind::Other => {
            return false;
        }
    }
    let mtime = meta.mtime_ns();
    meta.fresh_fingerprint_if_unchanged(state, rec, mtime)
        .is_some()
}

struct InlineVerifier<'a> {
    state: &'a WcState,
    rules: IgnoreRules,
    visited: Vec<bool>,
    visited_count: usize,
}

impl InlineVerifier<'_> {
    fn walk(&mut self, abs: &Path, anchor: DirAnchor<'_>, rel: &[u8], ignored: bool) -> bool {
        let Ok(DirListing {
            entries: names,
            #[cfg(unix)]
            dir_fd,
        }) = list_dir_with_handle(abs, anchor)
        else {
            return false;
        };
        if !rel.is_empty() && !matches!(has_nested_repository(abs, &names), Ok(false)) {
            return false;
        }
        let mut pushed_scope = false;
        if !ignored {
            match read_dir_gitignore(abs, &names) {
                Ok(Some(c)) => {
                    if rel.is_empty() {
                        self.rules.add_file(b"", &c);
                    } else {
                        pushed_scope = self.rules.push_scope(rel, &c);
                    }
                }
                Ok(None) => {}
                Err(()) => return false,
            }
        }

        let mut path_buf = Vec::with_capacity(rel.len().saturating_add(64));
        path_buf.extend_from_slice(rel);
        if !rel.is_empty() {
            path_buf.push(b'/');
        }
        let prefix_len = path_buf.len();

        #[cfg(unix)]
        let borrowed_fd = dir_fd.as_ref().map(AsFd::as_fd);

        let mut ok = true;
        for mut dir_entry in names {
            let Some(name) = dir_entry.name.as_deref() else {
                ok = false;
                break;
            };
            if name == b".ord"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".ord-init-"))
            {
                continue;
            }
            if check_entry_name(name).is_err() || is_hfs_repository_alias(name) {
                ok = false;
                break;
            }
            path_buf.truncate(prefix_len);
            path_buf.extend_from_slice(name);
            let path = path_buf.as_slice();
            let cached_ft = dir_entry.file_type;
            let cached_meta = dir_entry.take_metadata();
            if !self.entry(
                abs,
                #[cfg(unix)]
                borrowed_fd,
                &dir_entry.os,
                path,
                prefix_len,
                ignored,
                cached_ft,
                cached_meta,
            ) {
                ok = false;
                break;
            }
        }
        #[cfg(unix)]
        drop(dir_fd);
        if pushed_scope {
            self.rules.pop_scope();
        }
        ok
    }

    #[allow(clippy::too_many_arguments)]
    fn entry(
        &mut self,
        dir_abs: &Path,
        #[cfg(unix)] dir_fd: Option<BorrowedFd<'_>>,
        name_os: &OsStr,
        path: &[u8],
        basename_start: usize,
        ignored: bool,
        cached_ft: Option<DirEntryKind>,
        cached_meta: Option<Metadata>,
    ) -> bool {
        let basename = path.get(basename_start..).unwrap_or(path);
        let prechecked_idx = match preclassify_entry(cached_ft, cached_meta.as_ref()) {
            PreClassifiedEntry::RealDir => {
                let dir_ignored = ignored
                    || self
                        .rules
                        .is_ignored_in_scope_with_basename(path, basename, true);
                if dir_ignored && !self.state.records.any_under(path, |_| true) {
                    return true;
                }
                let child_abs = dir_abs.join(name_os);
                #[cfg(unix)]
                let anchor = DirAnchor::new(dir_fd, name_os);
                #[cfg(not(unix))]
                let anchor = DirAnchor::none();
                return self.walk(&child_abs, anchor, path, dir_ignored);
            }
            PreClassifiedEntry::PrunableNonDir => match self.state.records.index_of(path) {
                Some(idx) => Some(idx),
                None => {
                    return ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(path, basename, false);
                }
            },
            PreClassifiedEntry::Unknown => None,
        };

        let meta = match cached_meta {
            Some(m) => EntryMeta::Std(m),
            None => match probe_entry_meta(
                dir_abs,
                #[cfg(unix)]
                dir_fd,
                name_os,
            ) {
                Ok(m) => m,
                Err(_) => return false,
            },
        };
        let coarse_kind = meta.classify_without_path();
        if coarse_kind == FsEntryKind::RealDir {
            if prechecked_idx.is_some() {
                return false;
            }
            let dir_ignored = ignored
                || self
                    .rules
                    .is_ignored_in_scope_with_basename(path, basename, true);
            if dir_ignored && !self.state.records.any_under(path, |_| true) {
                return true;
            }
            let child_abs = dir_abs.join(name_os);
            #[cfg(unix)]
            let anchor = DirAnchor::new(dir_fd, name_os);
            #[cfg(not(unix))]
            let anchor = DirAnchor::none();
            return self.walk(&child_abs, anchor, path, dir_ignored);
        }

        let idx = match prechecked_idx {
            Some(idx) => idx,
            None => match self.state.records.index_of(path) {
                Some(idx) => idx,
                None => {
                    return ignored
                        || self
                            .rules
                            .is_ignored_in_scope_with_basename(path, basename, false);
                }
            },
        };

        let Some(slot) = self.visited.get_mut(idx) else {
            return false;
        };
        if *slot {
            return false;
        }
        *slot = true;
        self.visited_count = self.visited_count.saturating_add(1);

        verify_tracked_meta(self.state, idx, dir_abs, name_os, &meta, coarse_kind)
    }
}
