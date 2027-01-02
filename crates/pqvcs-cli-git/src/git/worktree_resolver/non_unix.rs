//! Non-Unix [`WorktreeResolver`] implementation.
//!
//! On Windows, ancestor verification, regular-file stat, and regular-file open
//! use the isolated single-entry `FindFirstFileExW(FindExInfoBasic)` helper in
//! `pqvcs_cli_core::windows_find_entry` so directory scans (`fs::read_dir`)
//! and redundant `fs::symlink_metadata` calls are eliminated while preserving
//! `#![deny(unsafe_code)]` in `pqvcs-cli-git`.
//!
//! Other non-Unix targets retain the pure-Rust `fs::read_dir` +
//! `fs::symlink_metadata` fallback.

use std::ffi::OsStr;
#[cfg(not(windows))]
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

#[cfg(windows)]
use pqvcs_cli_core::windows_find_entry::{find_single_entry, WindowsDirEntry};

#[cfg(debug_assertions)]
use super::record_regular_file_open;
#[cfg(not(windows))]
use super::StatFields;
use super::{DirError, NonUnixDirState, SafeOpen, SafeRegularFile, SafeStat, WorktreeResolver};
#[cfg(windows)]
use crate::git::index::dirc::stat_fields_from_mtime;

#[cfg(windows)]
impl WorktreeResolver {
    pub(super) fn ensure_ancestor_dir_non_unix(
        &mut self,
        ancestors: &[&[u8]],
    ) -> Result<(Vec<u8>, PathBuf), DirError> {
        let mut current_key = Vec::new();
        let mut current_path = self.root.clone();
        for &comp in ancestors {
            let Ok(comp_str) = std::str::from_utf8(comp) else {
                return Err(DirError::Blocked);
            };
            let mut next_key = Vec::with_capacity(
                current_key
                    .len()
                    .saturating_add(comp.len())
                    .saturating_add(1),
            );
            if !current_key.is_empty() {
                next_key.extend_from_slice(&current_key);
                next_key.push(b'/');
            }
            next_key.extend_from_slice(comp);

            if let Some(cached) = self.dirs.get(&next_key) {
                match cached {
                    NonUnixDirState::Verified(path) => {
                        current_path = path.clone();
                        current_key = next_key;
                        continue;
                    }
                    NonUnixDirState::Missing => return Err(DirError::Missing),
                    NonUnixDirState::Blocked => return Err(DirError::Blocked),
                }
            }

            match find_single_entry(&current_path, comp_str) {
                Ok(Some(entry)) => {
                    if !entry.is_real_dir() {
                        self.dirs.insert(next_key, NonUnixDirState::Blocked);
                        return Err(DirError::Blocked);
                    }
                    if !entry.exact_name_matches(OsStr::new(comp_str)) {
                        self.dirs.insert(next_key, NonUnixDirState::Missing);
                        return Err(DirError::Missing);
                    }
                    let next_path = current_path.join(comp_str);
                    self.dirs.insert(
                        next_key.clone(),
                        NonUnixDirState::Verified(next_path.clone()),
                    );
                    current_path = next_path;
                    current_key = next_key;
                }
                Ok(None) => {
                    self.dirs.insert(next_key, NonUnixDirState::Missing);
                    return Err(DirError::Missing);
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    self.dirs.insert(next_key, NonUnixDirState::Missing);
                    return Err(DirError::Missing);
                }
                Err(err) if err.kind() == ErrorKind::InvalidInput => {
                    self.dirs.insert(next_key, NonUnixDirState::Blocked);
                    return Err(DirError::Blocked);
                }
                Err(err) => return Err(DirError::Io(err)),
            }
        }
        Ok((current_key, current_path))
    }

    pub(super) fn stat_regular_file_non_unix(
        &mut self,
        ancestors: &[&[u8]],
        leaf: &[u8],
    ) -> SafeStat {
        let Ok(leaf_str) = std::str::from_utf8(leaf) else {
            return SafeStat::InvalidPath;
        };
        let (_parent_key, parent_path) = match self.ensure_ancestor_dir_non_unix(ancestors) {
            Ok(dir) => dir,
            Err(DirError::Missing) => return SafeStat::NotFound,
            Err(DirError::Blocked) => return SafeStat::Blocked,
            Err(DirError::Io(_)) => return SafeStat::Io,
        };
        let entry: WindowsDirEntry = match find_single_entry(&parent_path, leaf_str) {
            Ok(Some(entry)) => entry,
            Ok(None) => return SafeStat::NotFound,
            Err(err) if err.kind() == ErrorKind::NotFound => return SafeStat::NotFound,
            Err(err) if err.kind() == ErrorKind::InvalidInput => return SafeStat::InvalidPath,
            Err(_) => return SafeStat::Io,
        };
        if !entry.exact_name_matches(OsStr::new(leaf_str)) {
            return SafeStat::NotFound;
        }
        if !entry.is_real_file() {
            return SafeStat::NotRegular;
        }
        let Some(mtime) = entry.modified() else {
            return SafeStat::Io;
        };
        let Some(stat) = stat_fields_from_mtime(mtime, entry.size) else {
            return SafeStat::Io;
        };
        SafeStat::Regular {
            stat,
            len: entry.size,
        }
    }

    pub(super) fn open_regular_file_non_unix(
        &mut self,
        ancestors: &[&[u8]],
        leaf: &[u8],
    ) -> SafeOpen {
        let Ok(leaf_str) = std::str::from_utf8(leaf) else {
            return SafeOpen::InvalidPath;
        };
        let (_parent_key, parent_path) = match self.ensure_ancestor_dir_non_unix(ancestors) {
            Ok(dir) => dir,
            Err(DirError::Missing) => return SafeOpen::NotFound,
            Err(DirError::Blocked) => return SafeOpen::Blocked,
            Err(DirError::Io(err)) => return SafeOpen::Io(err),
        };
        let entry = match find_single_entry(&parent_path, leaf_str) {
            Ok(Some(entry)) => entry,
            Ok(None) => return SafeOpen::NotFound,
            Err(err) if err.kind() == ErrorKind::NotFound => return SafeOpen::NotFound,
            Err(err) if err.kind() == ErrorKind::InvalidInput => return SafeOpen::InvalidPath,
            Err(err) => return SafeOpen::Io(err),
        };
        if !entry.exact_name_matches(OsStr::new(leaf_str)) {
            return SafeOpen::NotFound;
        }
        if !entry.is_real_file() {
            return SafeOpen::NotRegular;
        }
        let target_path = parent_path.join(leaf_str);
        match pqvcs_kernel::regular_file::open_with_metadata(&target_path, false) {
            Ok((file, metadata)) => {
                if !metadata.file_type().is_file()
                    || pqvcs_cli_core::helpers::is_symlink_or_reparse(&metadata)
                {
                    return SafeOpen::NotRegular;
                }
                #[cfg(debug_assertions)]
                record_regular_file_open();
                SafeOpen::File(SafeRegularFile { file, metadata })
            }
            Err(err) if err.kind() == ErrorKind::NotFound => SafeOpen::NotFound,
            Err(err) if err.kind() == ErrorKind::InvalidInput => SafeOpen::NotRegular,
            Err(err) => SafeOpen::Io(err),
        }
    }
}

#[cfg(not(windows))]
impl WorktreeResolver {
    fn verify_exact_entry_non_unix(
        &mut self,
        dir_key: &[u8],
        dir_path: &std::path::Path,
        name: &OsStr,
    ) -> Result<bool, std::io::Error> {
        self.has_exact_entry_non_unix(dir_key, dir_path, name)
    }

    fn has_exact_entry_non_unix(
        &mut self,
        dir_key: &[u8],
        dir_path: &std::path::Path,
        name: &OsStr,
    ) -> Result<bool, std::io::Error> {
        if let Some(entries) = self.exact_entries.get(dir_key) {
            return Ok(entries.contains(name));
        }
        let mut names = std::collections::HashSet::new();
        for entry in fs::read_dir(dir_path)? {
            let entry = entry?;
            names.insert(entry.file_name());
        }
        let present = names.contains(name);
        self.exact_entries.insert(dir_key.to_vec(), names);
        Ok(present)
    }

    pub(super) fn ensure_ancestor_dir_non_unix(
        &mut self,
        ancestors: &[&[u8]],
    ) -> Result<(Vec<u8>, PathBuf), DirError> {
        let mut current_key = Vec::new();
        let mut current_path = self.root.clone();
        for &comp in ancestors {
            let Ok(comp_str) = std::str::from_utf8(comp) else {
                return Err(DirError::Blocked);
            };
            let mut next_key = Vec::with_capacity(
                current_key
                    .len()
                    .saturating_add(comp.len())
                    .saturating_add(1),
            );
            if !current_key.is_empty() {
                next_key.extend_from_slice(&current_key);
                next_key.push(b'/');
            }
            next_key.extend_from_slice(comp);

            if let Some(cached) = self.dirs.get(&next_key) {
                match cached {
                    NonUnixDirState::Verified(path) => {
                        current_path = path.clone();
                        current_key = next_key;
                        continue;
                    }
                    NonUnixDirState::Missing => return Err(DirError::Missing),
                    NonUnixDirState::Blocked => return Err(DirError::Blocked),
                }
            }

            let next_path = current_path.join(comp_str);
            match fs::symlink_metadata(&next_path) {
                Ok(meta) => {
                    if !pqvcs_cli_core::helpers::is_real_dir_metadata(&meta)
                        || pqvcs_cli_core::helpers::is_symlink_or_reparse(&meta)
                    {
                        self.dirs.insert(next_key, NonUnixDirState::Blocked);
                        return Err(DirError::Blocked);
                    }
                    match self.verify_exact_entry_non_unix(
                        &current_key,
                        &current_path,
                        OsStr::new(comp_str),
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            self.dirs.insert(next_key, NonUnixDirState::Missing);
                            return Err(DirError::Missing);
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            self.dirs.insert(next_key, NonUnixDirState::Missing);
                            return Err(DirError::Missing);
                        }
                        Err(err) => return Err(DirError::Io(err)),
                    }
                    self.dirs.insert(
                        next_key.clone(),
                        NonUnixDirState::Verified(next_path.clone()),
                    );
                    current_path = next_path;
                    current_key = next_key;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    self.dirs.insert(next_key, NonUnixDirState::Missing);
                    return Err(DirError::Missing);
                }
                Err(err) => return Err(DirError::Io(err)),
            }
        }
        Ok((current_key, current_path))
    }

    pub(super) fn stat_regular_file_non_unix(
        &mut self,
        ancestors: &[&[u8]],
        leaf: &[u8],
    ) -> SafeStat {
        let Ok(leaf_str) = std::str::from_utf8(leaf) else {
            return SafeStat::InvalidPath;
        };
        let (parent_key, parent_path) = match self.ensure_ancestor_dir_non_unix(ancestors) {
            Ok(dir) => dir,
            Err(DirError::Missing) => return SafeStat::NotFound,
            Err(DirError::Blocked) => return SafeStat::Blocked,
            Err(DirError::Io(_)) => return SafeStat::Io,
        };
        match self.verify_exact_entry_non_unix(&parent_key, &parent_path, OsStr::new(leaf_str)) {
            Ok(true) => {}
            Ok(false) => return SafeStat::NotFound,
            Err(err) if err.kind() == ErrorKind::NotFound => return SafeStat::NotFound,
            Err(_) => return SafeStat::Io,
        }
        let target_path = parent_path.join(leaf_str);
        match fs::symlink_metadata(&target_path) {
            Ok(metadata) => {
                if !metadata.file_type().is_file()
                    || pqvcs_cli_core::helpers::is_symlink_or_reparse(&metadata)
                {
                    return SafeStat::NotRegular;
                }
                let Some(stat) = StatFields::from_metadata(&metadata) else {
                    return SafeStat::Io;
                };
                SafeStat::Regular {
                    stat,
                    len: metadata.len(),
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => SafeStat::NotFound,
            Err(_) => SafeStat::Io,
        }
    }

    pub(super) fn open_regular_file_non_unix(
        &mut self,
        ancestors: &[&[u8]],
        leaf: &[u8],
    ) -> SafeOpen {
        let Ok(leaf_str) = std::str::from_utf8(leaf) else {
            return SafeOpen::InvalidPath;
        };
        let (parent_key, parent_path) = match self.ensure_ancestor_dir_non_unix(ancestors) {
            Ok(dir) => dir,
            Err(DirError::Missing) => return SafeOpen::NotFound,
            Err(DirError::Blocked) => return SafeOpen::Blocked,
            Err(DirError::Io(err)) => return SafeOpen::Io(err),
        };
        match self.verify_exact_entry_non_unix(&parent_key, &parent_path, OsStr::new(leaf_str)) {
            Ok(true) => {}
            Ok(false) => return SafeOpen::NotFound,
            Err(err) if err.kind() == ErrorKind::NotFound => return SafeOpen::NotFound,
            Err(err) => return SafeOpen::Io(err),
        }
        let target_path = parent_path.join(leaf_str);
        match pqvcs_kernel::regular_file::open_with_metadata(&target_path, false) {
            Ok((file, metadata)) => {
                if !metadata.file_type().is_file()
                    || pqvcs_cli_core::helpers::is_symlink_or_reparse(&metadata)
                {
                    return SafeOpen::NotRegular;
                }
                #[cfg(debug_assertions)]
                record_regular_file_open();
                SafeOpen::File(SafeRegularFile { file, metadata })
            }
            Err(err) if err.kind() == ErrorKind::NotFound => SafeOpen::NotFound,
            Err(err) if err.kind() == ErrorKind::InvalidInput => SafeOpen::NotRegular,
            Err(err) => SafeOpen::Io(err),
        }
    }
}
