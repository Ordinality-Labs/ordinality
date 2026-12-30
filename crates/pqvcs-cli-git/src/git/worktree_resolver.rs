//! Worktree-confined path resolver with ancestor symlink/junction rejection
//! and optional exact-case verification.
//!
//! Shared by in-process Git index stat refresh and working-tree `.gitattributes`
//! loading so both subsystems stay strictly inside the worktree without
//! traversing symlink or Windows junction ancestors or resolving case-folded
//! aliases under `core.ignorecase`.

#[cfg(unix)]
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
#[cfg(not(unix))]
use std::ffi::OsString;
use std::fmt;
#[cfg(any(not(unix), target_os = "macos"))]
use std::fs;
use std::fs::{File, Metadata};
#[cfg(not(unix))]
use std::io::ErrorKind;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(unix)]
use rustix::fs::{fstat, open, openat, readlinkat, statat, AtFlags, Dir, FileType, Mode, OFlags};
#[cfg(unix)]
use rustix::io::Errno;

use super::index::dirc::StatFields;

#[cfg(debug_assertions)]
std::thread_local! {
    static REGULAR_FILE_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REGULAR_FILE_STATS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_regular_file_open() {
    REGULAR_FILE_OPENS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
fn record_regular_file_stat() {
    REGULAR_FILE_STATS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of regular files opened by [`WorktreeResolver`]
/// on the current thread.
#[cfg(debug_assertions)]
pub fn take_regular_file_open_count() -> usize {
    REGULAR_FILE_OPENS.with(|count| count.replace(0))
}

/// Resets and returns the number of metadata-only regular-file stats performed
/// by [`WorktreeResolver::stat_regular_file`] on the current thread.
#[cfg(debug_assertions)]
pub fn take_regular_file_stat_count() -> usize {
    REGULAR_FILE_STATS.with(|count| count.replace(0))
}

/// Maximum number of open directory descriptors cached per refresh pass on Unix.
#[cfg(unix)]
const MAX_CACHED_DIR_FDS: usize = 64;

/// An opened regular file verified to reside strictly inside the worktree.
#[derive(Debug)]
pub(crate) struct SafeRegularFile {
    file: File,
    metadata: Metadata,
}

impl SafeRegularFile {
    /// Returns the metadata captured from the opened descriptor (`fstat` on
    /// Unix, handle metadata on Windows).
    pub(crate) fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Reads at most `max_bytes` from the already-opened file descriptor.
    pub(crate) fn read_bounded(mut self, max_bytes: u64) -> SafeRead {
        if self.metadata.len() > max_bytes {
            return SafeRead::TooLarge;
        }
        let limit = max_bytes.saturating_add(1);
        let initial_cap = usize::try_from(self.metadata.len().min(max_bytes)).unwrap_or(0);
        let mut buf = Vec::with_capacity(initial_cap);
        match (&mut self.file).take(limit).read_to_end(&mut buf) {
            Ok(_) => {
                if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
                    SafeRead::TooLarge
                } else {
                    SafeRead::Bytes(buf)
                }
            }
            Err(err) => SafeRead::Io(err),
        }
    }
}

/// Result of safely opening a regular file inside the worktree.
#[derive(Debug)]
pub(crate) enum SafeOpen {
    /// A verified regular file opened without following symlinks/reparse points.
    File(SafeRegularFile),
    /// The file, an ancestor directory, or its exact-cased component is absent.
    NotFound,
    /// An ancestor directory was a symlink, Windows reparse point/junction, or
    /// non-directory entry.
    Blocked,
    /// The final target exists but is not a regular file (e.g. symlink, FIFO,
    /// directory, or reparse point).
    NotRegular,
    /// The relative path was empty or contained non-normal components.
    InvalidPath,
    /// An unexpected OS I/O error occurred.
    Io(io::Error),
}

/// Result of safely reading a bounded regular file inside the worktree.
#[derive(Debug)]
pub(crate) enum SafeRead {
    /// Verified file contents within the byte cap.
    Bytes(Vec<u8>),
    /// The file, an ancestor directory, or its exact-cased component is absent.
    NotFound,
    /// An ancestor directory was a symlink, Windows reparse point/junction, or
    /// non-directory entry.
    Blocked,
    /// The final target exists but is not a regular file.
    NotRegular,
    /// The file exceeds the requested byte cap.
    TooLarge,
    /// The relative path was empty or contained non-normal components.
    InvalidPath,
    /// An unexpected OS I/O error occurred.
    Io(io::Error),
}

/// Result of safely inspecting regular-file metadata inside the worktree
/// without opening a file descriptor.
#[derive(Debug)]
pub(crate) enum SafeStat {
    /// A verified regular file's stat metadata, byte length, and (on Unix)
    /// owner-executable bit.
    Regular {
        stat: StatFields,
        len: u64,
        #[cfg(unix)]
        is_executable: bool,
    },
    /// The file, an ancestor directory, or its exact-cased component is absent.
    NotFound,
    /// An ancestor directory was a symlink, Windows reparse point/junction, or
    /// non-directory entry.
    Blocked,
    /// The final target exists but is not a regular file (e.g. symlink, FIFO,
    /// directory, or reparse point).
    NotRegular,
    /// The relative path was empty or contained non-normal components.
    InvalidPath,
    /// An unexpected OS I/O error occurred (or stat metadata was unrepresentable).
    Io,
}

/// Result of safely inspecting a symlink inside the worktree on Unix.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum SafeSymlink {
    /// Verified symlink stat metadata and raw target bytes.
    Symlink { stat: StatFields, target: Vec<u8> },
    /// The symlink, an ancestor directory, or its exact-cased component is absent.
    NotFound,
    /// An ancestor directory was a symlink or non-directory entry.
    Blocked,
    /// The final target exists but is not a symlink.
    NotSymlink,
    /// The relative path was empty or contained non-normal components.
    InvalidPath,
    /// An unexpected OS I/O error occurred.
    Io,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NegativeDir {
    Missing,
    Blocked,
}

#[cfg(not(unix))]
#[derive(Debug, Clone)]
enum NonUnixDirState {
    Verified(PathBuf),
    Missing,
    Blocked,
}

/// Cached, worktree-confined path resolver scoped to one refresh pass.
pub(crate) struct WorktreeResolver {
    root: PathBuf,
    ignore_case: bool,
    #[cfg(unix)]
    root_fd: Option<OwnedFd>,
    #[cfg(unix)]
    dir_fds: HashMap<Vec<u8>, OwnedFd>,
    #[cfg(unix)]
    dir_fd_order: VecDeque<Vec<u8>>,
    #[cfg(unix)]
    negative_dirs: HashMap<Vec<u8>, NegativeDir>,
    #[cfg(unix)]
    exact_entries: HashMap<Vec<u8>, HashSet<Vec<u8>>>,
    #[cfg(not(unix))]
    dirs: HashMap<Vec<u8>, NonUnixDirState>,
    #[cfg(not(unix))]
    exact_entries: HashMap<Vec<u8>, HashSet<OsString>>,
}

impl fmt::Debug for WorktreeResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorktreeResolver")
            .field("root", &self.root)
            .field("ignore_case", &self.ignore_case)
            .finish_non_exhaustive()
    }
}

impl WorktreeResolver {
    /// Creates a new worktree-confined resolver rooted at `root`.
    pub(crate) fn new(root: &Path, ignore_case: bool) -> Self {
        Self {
            root: root.to_path_buf(),
            ignore_case,
            #[cfg(unix)]
            root_fd: None,
            #[cfg(unix)]
            dir_fds: HashMap::new(),
            #[cfg(unix)]
            dir_fd_order: VecDeque::new(),
            #[cfg(unix)]
            negative_dirs: HashMap::new(),
            #[cfg(unix)]
            exact_entries: HashMap::new(),
            #[cfg(not(unix))]
            dirs: HashMap::new(),
            #[cfg(not(unix))]
            exact_entries: HashMap::new(),
        }
    }

    /// Safely inspects regular-file metadata at `rel_path` (Git `/`-separated
    /// relative path) without opening a file descriptor, traversing
    /// symlink/junction ancestors, or following a symlink/reparse leaf.
    pub(crate) fn stat_regular_file(&mut self, rel_path: &[u8]) -> SafeStat {
        #[cfg(debug_assertions)]
        record_regular_file_stat();
        let Some((ancestors, leaf)) = split_validated_components(rel_path) else {
            return SafeStat::InvalidPath;
        };
        #[cfg(unix)]
        {
            self.stat_regular_file_unix(&ancestors, leaf)
        }
        #[cfg(not(unix))]
        {
            self.stat_regular_file_non_unix(&ancestors, leaf)
        }
    }

    /// Safely opens a regular file at `rel_path` (Git `/`-separated relative
    /// path) without traversing symlink/junction ancestors or following a
    /// symlink/reparse leaf.
    pub(crate) fn open_regular_file(&mut self, rel_path: &[u8]) -> SafeOpen {
        let Some((ancestors, leaf)) = split_validated_components(rel_path) else {
            return SafeOpen::InvalidPath;
        };
        #[cfg(unix)]
        {
            self.open_regular_file_unix(&ancestors, leaf)
        }
        #[cfg(not(unix))]
        {
            self.open_regular_file_non_unix(&ancestors, leaf)
        }
    }

    /// Safely opens and reads at most `max_bytes` from a regular file at
    /// `rel_path`.
    pub(crate) fn read_regular_file(&mut self, rel_path: &[u8], max_bytes: u64) -> SafeRead {
        match self.open_regular_file(rel_path) {
            SafeOpen::File(opened) => opened.read_bounded(max_bytes),
            SafeOpen::NotFound => SafeRead::NotFound,
            SafeOpen::Blocked => SafeRead::Blocked,
            SafeOpen::NotRegular => SafeRead::NotRegular,
            SafeOpen::InvalidPath => SafeRead::InvalidPath,
            SafeOpen::Io(err) => SafeRead::Io(err),
        }
    }

    /// Safely inspects a symlink at `rel_path` on Unix via `statat`
    /// (`AT_SYMLINK_NOFOLLOW`) and `readlinkat`.
    #[cfg(unix)]
    pub(crate) fn read_symlink(&mut self, rel_path: &[u8]) -> SafeSymlink {
        let Some((ancestors, leaf)) = split_validated_components(rel_path) else {
            return SafeSymlink::InvalidPath;
        };
        let parent_key = match self.ensure_ancestor_dir_unix(&ancestors) {
            Ok(key) => key,
            Err(DirError::Missing) => return SafeSymlink::NotFound,
            Err(DirError::Blocked) => return SafeSymlink::Blocked,
            Err(DirError::Io(_)) => return SafeSymlink::Io,
        };
        let leaf_os = OsStr::from_bytes(leaf);
        let st = {
            let Some(parent_fd) = self.cached_dir_fd(&parent_key) else {
                return SafeSymlink::NotFound;
            };
            match statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::NOENT) => return SafeSymlink::NotFound,
                Err(_) => return SafeSymlink::Io,
            }
        };
        #[allow(clippy::unnecessary_cast)]
        let ft = FileType::from_raw_mode(st.st_mode as _);
        if ft != FileType::Symlink {
            return SafeSymlink::NotSymlink;
        }
        if self.ignore_case {
            match self.verify_exact_entry_unix(&parent_key, leaf, stat_dev_ino(&st), false) {
                Ok(true) => {}
                Ok(false) => return SafeSymlink::NotFound,
                Err(_) => return SafeSymlink::Io,
            }
        }
        let Some(parent_fd) = self.cached_dir_fd(&parent_key) else {
            return SafeSymlink::NotFound;
        };
        let target = match readlinkat(parent_fd, leaf_os, Vec::new()) {
            Ok(raw) => raw.into_bytes(),
            Err(Errno::NOENT) => return SafeSymlink::NotFound,
            Err(Errno::INVAL) => return SafeSymlink::NotSymlink,
            Err(_) => return SafeSymlink::Io,
        };
        let Some(stat) = StatFields::from_unix_stat(&st) else {
            return SafeSymlink::Io;
        };
        SafeSymlink::Symlink { stat, target }
    }
}

enum DirError {
    Missing,
    Blocked,
    Io(io::Error),
}

#[cfg(unix)]
impl WorktreeResolver {
    fn ensure_root_fd(&mut self) -> Result<(), DirError> {
        if self.root_fd.is_some() {
            return Ok(());
        }
        let fd = open(
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| match err {
            Errno::NOENT => DirError::Missing,
            Errno::NOTDIR => DirError::Blocked,
            other => DirError::Io(io::Error::from(other)),
        })?;
        self.root_fd = Some(fd);
        Ok(())
    }

    fn cached_dir_fd(&self, key: &[u8]) -> Option<rustix::fd::BorrowedFd<'_>> {
        if key.is_empty() {
            self.root_fd.as_ref().map(AsFd::as_fd)
        } else {
            self.dir_fds.get(key).map(AsFd::as_fd)
        }
    }

    fn evict_one_fd(&mut self, protect: &[u8]) -> bool {
        let len = self.dir_fd_order.len();
        for _ in 0..len {
            let Some(candidate) = self.dir_fd_order.pop_front() else {
                return false;
            };
            if candidate.as_slice() == protect {
                self.dir_fd_order.push_back(candidate);
                continue;
            }
            if self.dir_fds.remove(&candidate).is_some() {
                return true;
            }
        }
        false
    }

    fn evict_half_fds(&mut self, protect: &[u8]) -> bool {
        let target = (self.dir_fds.len() / 2).max(1);
        let mut evicted = false;
        for _ in 0..target {
            if !self.evict_one_fd(protect) {
                break;
            }
            evicted = true;
        }
        evicted
    }

    fn insert_dir_fd(&mut self, key: Vec<u8>, fd: OwnedFd, protect: &[u8]) {
        if self.dir_fds.len() >= MAX_CACHED_DIR_FDS {
            self.evict_one_fd(protect);
        }
        if !self.dir_fds.contains_key(&key) {
            self.dir_fd_order.push_back(key.clone());
        }
        self.dir_fds.insert(key, fd);
    }

    fn verify_exact_entry_unix(
        &mut self,
        dir_key: &[u8],
        name: &[u8],
        opened_dev_ino: (u64, u64),
        #[allow(unused_variables)] allow_macos_canonicalize: bool,
    ) -> Result<bool, io::Error> {
        if let Some(entries) = self.exact_entries.get(dir_key) {
            return Ok(entries.contains(name));
        }
        if is_case_invariant_ascii(name) {
            return Ok(true);
        }
        if name.is_ascii() {
            let Some(parent_fd) = self.cached_dir_fd(dir_key) else {
                return Ok(false);
            };
            let flipped = flip_ascii_case(name);
            let flipped_os = OsStr::from_bytes(&flipped);
            match statat(parent_fd, flipped_os, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => return Ok(true),
                Ok(probe_st) if stat_dev_ino(&probe_st) != opened_dev_ino => return Ok(true),
                Ok(_) | Err(_) => {}
            }
        }
        #[cfg(target_os = "macos")]
        if allow_macos_canonicalize {
            let mut candidate = self.root.clone();
            if !dir_key.is_empty() {
                candidate.push(OsStr::from_bytes(dir_key));
            }
            candidate.push(OsStr::from_bytes(name));
            if let Ok(canonical) = fs::canonicalize(&candidate)
                && let Some(actual_name) = canonical.file_name()
            {
                return Ok(actual_name.as_bytes() == name);
            }
        }
        self.has_exact_entry_unix(dir_key, name)
    }

    fn has_exact_entry_unix(&mut self, dir_key: &[u8], name: &[u8]) -> Result<bool, io::Error> {
        if let Some(entries) = self.exact_entries.get(dir_key) {
            return Ok(entries.contains(name));
        }
        let Some(dir_fd) = self.cached_dir_fd(dir_key) else {
            return Ok(false);
        };
        let mut names = HashSet::new();
        let mut dir_iter = Dir::read_from(dir_fd).map_err(io::Error::from)?;
        while let Some(next) = dir_iter.read() {
            let entry = match next {
                Ok(entry) => entry,
                Err(Errno::INTR) => continue,
                Err(err) => return Err(io::Error::from(err)),
            };
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            names.insert(bytes.to_vec());
        }
        let present = names.contains(name);
        self.exact_entries.insert(dir_key.to_vec(), names);
        Ok(present)
    }

    fn ensure_ancestor_dir_unix(&mut self, ancestors: &[&[u8]]) -> Result<Vec<u8>, DirError> {
        self.ensure_root_fd()?;
        let mut current_key = Vec::new();
        for &comp in ancestors {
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

            if let Some(&neg) = self.negative_dirs.get(&next_key) {
                return Err(match neg {
                    NegativeDir::Missing => DirError::Missing,
                    NegativeDir::Blocked => DirError::Blocked,
                });
            }
            if self.dir_fds.contains_key(&next_key) {
                current_key = next_key;
                continue;
            }

            let comp_os = OsStr::from_bytes(comp);
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let open_res = {
                let Some(parent_fd) = self.cached_dir_fd(&current_key) else {
                    return Err(DirError::Missing);
                };
                openat(parent_fd, comp_os, flags, Mode::empty())
            };
            let fd = match open_res {
                Ok(fd) => fd,
                Err(Errno::MFILE | Errno::NFILE) if self.evict_half_fds(&current_key) => {
                    let Some(parent_fd) = self.cached_dir_fd(&current_key) else {
                        return Err(DirError::Missing);
                    };
                    openat(parent_fd, comp_os, flags, Mode::empty())
                        .map_err(|err| self.classify_dir_open_errno(&next_key, err))?
                }
                Err(err) => return Err(self.classify_dir_open_errno(&next_key, err)),
            };

            if self.ignore_case && !is_case_invariant_ascii(comp) {
                let st = fstat(&fd).map_err(|err| DirError::Io(io::Error::from(err)))?;
                match self.verify_exact_entry_unix(&current_key, comp, stat_dev_ino(&st), true) {
                    Ok(true) => {}
                    Ok(false) => {
                        drop(fd);
                        self.negative_dirs.insert(next_key, NegativeDir::Missing);
                        return Err(DirError::Missing);
                    }
                    Err(err) => {
                        drop(fd);
                        return Err(DirError::Io(err));
                    }
                }
            }

            self.insert_dir_fd(next_key.clone(), fd, &current_key);
            current_key = next_key;
        }
        Ok(current_key)
    }

    fn classify_dir_open_errno(&mut self, dir_key: &[u8], err: Errno) -> DirError {
        match err {
            Errno::NOENT => {
                self.negative_dirs
                    .insert(dir_key.to_vec(), NegativeDir::Missing);
                DirError::Missing
            }
            Errno::LOOP | Errno::NOTDIR | Errno::MLINK => {
                self.negative_dirs
                    .insert(dir_key.to_vec(), NegativeDir::Blocked);
                DirError::Blocked
            }
            other => DirError::Io(io::Error::from(other)),
        }
    }

    fn stat_regular_file_unix(&mut self, ancestors: &[&[u8]], leaf: &[u8]) -> SafeStat {
        let parent_key = match self.ensure_ancestor_dir_unix(ancestors) {
            Ok(key) => key,
            Err(DirError::Missing) => return SafeStat::NotFound,
            Err(DirError::Blocked) => return SafeStat::Blocked,
            Err(DirError::Io(_)) => return SafeStat::Io,
        };
        let leaf_os = OsStr::from_bytes(leaf);
        let st = {
            let Some(parent_fd) = self.cached_dir_fd(&parent_key) else {
                return SafeStat::NotFound;
            };
            match statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::NOENT) => return SafeStat::NotFound,
                Err(Errno::NOTDIR) => return SafeStat::Blocked,
                Err(_) => return SafeStat::Io,
            }
        };
        #[allow(clippy::unnecessary_cast)]
        let ft = FileType::from_raw_mode(st.st_mode as _);
        if ft != FileType::RegularFile {
            return SafeStat::NotRegular;
        }
        if self.ignore_case {
            match self.verify_exact_entry_unix(&parent_key, leaf, stat_dev_ino(&st), true) {
                Ok(true) => {}
                Ok(false) => return SafeStat::NotFound,
                Err(_) => return SafeStat::Io,
            }
        }
        let Some(stat) = StatFields::from_unix_stat(&st) else {
            return SafeStat::Io;
        };
        let Ok(len) = u64::try_from(st.st_size) else {
            return SafeStat::Io;
        };
        #[allow(clippy::unnecessary_cast)]
        let is_executable = (st.st_mode as u32) & 0o100 != 0;
        SafeStat::Regular {
            stat,
            len,
            is_executable,
        }
    }

    fn open_regular_file_unix(&mut self, ancestors: &[&[u8]], leaf: &[u8]) -> SafeOpen {
        let parent_key = match self.ensure_ancestor_dir_unix(ancestors) {
            Ok(key) => key,
            Err(DirError::Missing) => return SafeOpen::NotFound,
            Err(DirError::Blocked) => return SafeOpen::Blocked,
            Err(DirError::Io(err)) => return SafeOpen::Io(err),
        };
        let leaf_os = OsStr::from_bytes(leaf);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let open_res = {
            let Some(parent_fd) = self.cached_dir_fd(&parent_key) else {
                return SafeOpen::NotFound;
            };
            openat(parent_fd, leaf_os, flags, Mode::empty())
        };
        let fd = match open_res {
            Ok(fd) => fd,
            Err(Errno::MFILE | Errno::NFILE) if self.evict_half_fds(&parent_key) => {
                let Some(parent_fd) = self.cached_dir_fd(&parent_key) else {
                    return SafeOpen::NotFound;
                };
                match openat(parent_fd, leaf_os, flags, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(err) => return classify_leaf_open_errno(err),
                }
            }
            Err(err) => return classify_leaf_open_errno(err),
        };
        let file = File::from(fd);
        let metadata = match file.metadata() {
            Ok(meta) => meta,
            Err(err) => return SafeOpen::Io(err),
        };
        if !metadata.file_type().is_file() {
            return SafeOpen::NotRegular;
        }
        if self.ignore_case {
            match self.verify_exact_entry_unix(
                &parent_key,
                leaf,
                (metadata.dev(), metadata.ino()),
                true,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    drop(file);
                    return SafeOpen::NotFound;
                }
                Err(err) => {
                    drop(file);
                    return SafeOpen::Io(err);
                }
            }
        }
        #[cfg(debug_assertions)]
        record_regular_file_open();
        SafeOpen::File(SafeRegularFile { file, metadata })
    }
}

#[cfg(unix)]
fn is_case_invariant_ascii(name: &[u8]) -> bool {
    name.is_ascii() && !name.iter().any(u8::is_ascii_alphabetic)
}

#[cfg(unix)]
fn flip_ascii_case(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&b| {
            if b.is_ascii_lowercase() {
                b.to_ascii_uppercase()
            } else if b.is_ascii_uppercase() {
                b.to_ascii_lowercase()
            } else {
                b
            }
        })
        .collect()
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_cast,
    clippy::cast_sign_loss,
    clippy::cast_lossless
)]
fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

#[cfg(unix)]
fn classify_leaf_open_errno(err: Errno) -> SafeOpen {
    match err {
        Errno::NOENT => SafeOpen::NotFound,
        Errno::LOOP | Errno::MLINK | Errno::ISDIR | Errno::NXIO | Errno::OPNOTSUPP => {
            SafeOpen::NotRegular
        }
        other => SafeOpen::Io(io::Error::from(other)),
    }
}

#[cfg(not(unix))]
impl WorktreeResolver {
    fn verify_exact_entry_non_unix(
        &mut self,
        dir_key: &[u8],
        dir_path: &Path,
        target_path: &Path,
        name: &std::ffi::OsStr,
    ) -> Result<bool, io::Error> {
        if let Some(entries) = self.exact_entries.get(dir_key) {
            return Ok(entries.contains(name));
        }
        if name
            .to_str()
            .is_some_and(|s| s.is_ascii() && !s.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            return Ok(true);
        }
        if let Ok(canonical) = fs::canonicalize(target_path)
            && let Some(actual_name) = canonical.file_name()
        {
            return Ok(actual_name == name);
        }
        self.has_exact_entry_non_unix(dir_key, dir_path, name)
    }

    fn has_exact_entry_non_unix(
        &mut self,
        dir_key: &[u8],
        dir_path: &Path,
        name: &std::ffi::OsStr,
    ) -> Result<bool, io::Error> {
        if let Some(entries) = self.exact_entries.get(dir_key) {
            return Ok(entries.contains(name));
        }
        let mut names = HashSet::new();
        for entry in fs::read_dir(dir_path)? {
            let entry = entry?;
            names.insert(entry.file_name());
        }
        let present = names.contains(name);
        self.exact_entries.insert(dir_key.to_vec(), names);
        Ok(present)
    }

    fn ensure_ancestor_dir_non_unix(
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
                    if self.ignore_case {
                        match self.verify_exact_entry_non_unix(
                            &current_key,
                            &current_path,
                            &next_path,
                            std::ffi::OsStr::new(comp_str),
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

    fn stat_regular_file_non_unix(&mut self, ancestors: &[&[u8]], leaf: &[u8]) -> SafeStat {
        let Ok(leaf_str) = std::str::from_utf8(leaf) else {
            return SafeStat::InvalidPath;
        };
        let (parent_key, parent_path) = match self.ensure_ancestor_dir_non_unix(ancestors) {
            Ok(dir) => dir,
            Err(DirError::Missing) => return SafeStat::NotFound,
            Err(DirError::Blocked) => return SafeStat::Blocked,
            Err(DirError::Io(_)) => return SafeStat::Io,
        };
        let target_path = parent_path.join(leaf_str);
        match fs::symlink_metadata(&target_path) {
            Ok(metadata) => {
                if !metadata.file_type().is_file()
                    || pqvcs_cli_core::helpers::is_symlink_or_reparse(&metadata)
                {
                    return SafeStat::NotRegular;
                }
                if self.ignore_case {
                    match self.verify_exact_entry_non_unix(
                        &parent_key,
                        &parent_path,
                        &target_path,
                        std::ffi::OsStr::new(leaf_str),
                    ) {
                        Ok(true) => {}
                        Ok(false) => return SafeStat::NotFound,
                        Err(err) if err.kind() == ErrorKind::NotFound => return SafeStat::NotFound,
                        Err(_) => return SafeStat::Io,
                    }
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

    fn open_regular_file_non_unix(&mut self, ancestors: &[&[u8]], leaf: &[u8]) -> SafeOpen {
        let Ok(leaf_str) = std::str::from_utf8(leaf) else {
            return SafeOpen::InvalidPath;
        };
        let (parent_key, parent_path) = match self.ensure_ancestor_dir_non_unix(ancestors) {
            Ok(dir) => dir,
            Err(DirError::Missing) => return SafeOpen::NotFound,
            Err(DirError::Blocked) => return SafeOpen::Blocked,
            Err(DirError::Io(err)) => return SafeOpen::Io(err),
        };
        let target_path = parent_path.join(leaf_str);
        match pqvcs_kernel::regular_file::open_with_metadata(&target_path, false) {
            Ok((file, metadata)) => {
                if !metadata.file_type().is_file()
                    || pqvcs_cli_core::helpers::is_symlink_or_reparse(&metadata)
                {
                    return SafeOpen::NotRegular;
                }
                if self.ignore_case {
                    match self.verify_exact_entry_non_unix(
                        &parent_key,
                        &parent_path,
                        &target_path,
                        std::ffi::OsStr::new(leaf_str),
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            drop(file);
                            return SafeOpen::NotFound;
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            drop(file);
                            return SafeOpen::NotFound;
                        }
                        Err(err) => {
                            drop(file);
                            return SafeOpen::Io(err);
                        }
                    }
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

/// Validates and splits a Git `/`-separated relative path into `(ancestors, leaf)`.
/// Rejects empty paths, leading/trailing/empty segments, `.`, `..`, NUL bytes,
/// and (on non-Unix) non-UTF-8 or non-normal `Path` components.
fn split_validated_components(rel_path: &[u8]) -> Option<(Vec<&[u8]>, &[u8])> {
    if rel_path.is_empty() || rel_path.contains(&0) {
        return None;
    }
    let mut parts = Vec::new();
    for segment in rel_path.split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return None;
        }
        #[cfg(not(unix))]
        {
            let text = std::str::from_utf8(segment).ok()?;
            let mut comps = Path::new(text).components();
            match (comps.next(), comps.next()) {
                (Some(std::path::Component::Normal(_)), None) => {}
                _ => return None,
            }
        }
        parts.push(segment);
    }
    let leaf = parts.pop()?;
    Some((parts, leaf))
}
