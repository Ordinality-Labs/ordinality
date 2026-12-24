//! Warning/report types and directory helpers for working-copy snapshot scanning.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, View};

use crate::wc::portable::Problem;
use crate::wc::state::{Entry, PathState, WcState};
use pqvcs_cli_core::display::escape;

use super::os_bytes;

/// Something a Snapshot skipped or kept, named for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A file or directory couldn't be read; its previous entries were kept
    /// (Requirement 8.8).
    Unreadable {
        /// The path, `/`-separated.
        path: Vec<u8>,
        /// The error, as text.
        error: String,
    },
    /// A directory below the root holds `.ord` or `.git`; its previous
    /// entries were kept (Requirement 8.5).
    NestedRepository {
        /// The directory.
        path: Vec<u8>,
    },
    /// A socket, device or FIFO; its previous entries were kept.
    OtherKind {
        /// The path.
        path: Vec<u8>,
    },
    /// A name a Tree can't hold, a repository alias, or on Windows one
    /// that isn't valid Unicode (Requirement 10.6); skipped.
    BadName {
        /// The path, escaped where it isn't UTF-8.
        path: Vec<u8>,
    },
    /// An Unmaterialized_Path's entry was kept over what the disk has there
    /// (Requirement 8.9).
    UnmaterializedKept {
        /// The path.
        path: Vec<u8>,
    },
    /// A new path that another supported platform can't hold as it is
    /// (Requirement 10.9). It is still recorded.
    Portability {
        /// The path.
        path: Vec<u8>,
        /// Why.
        problem: Problem,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, error } => {
                write!(f, "can't read {}, keeping it as it was: {error}", escape(path))
            }
            Self::NestedRepository { path } => write!(
                f,
                "{} holds another repository, keeping it as it was",
                escape(path)
            ),
            Self::OtherKind { path } => write!(
                f,
                "{} is not a file, directory or symlink, keeping it as it was",
                escape(path)
            ),
            Self::BadName { path } => write!(f, "skipping {}: name not allowed", escape(path)),
            Self::UnmaterializedKept { path } => write!(
                f,
                "{} couldn't be written on this disk; keeping the recorded version, not what is there now",
                escape(path)
            ),
            Self::Portability { path, problem } => write!(
                f,
                "{} may not work on other systems: {}",
                escape(path),
                problem.reason()
            ),
        }
    }
}

/// What a Snapshot did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotReport {
    /// The snapshot Operation's Op_ID, or `None` when nothing changed
    /// (Requirements 8.2, 8.3).
    pub op: Option<ObjectId>,
    /// Untracked files over `max_new_file_size` that weren't added, with
    /// their sizes (Requirement 8.11).
    pub too_large: Vec<(Vec<u8>, u64)>,
    /// Warnings, in the order found.
    pub warnings: Vec<Warning>,
}

/// What [`super::scan_revision`] found, before any Operation is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionScan {
    /// When the Working_Copy's Tree differs: the new View and the new
    /// Revision it names, both already stored and flushed.
    pub changed: Option<(View, ObjectId)>,
    /// The new WC_State, not yet saved. Save it only after the Operation
    /// naming the Revision is appended: until then it describes files the
    /// Operation_Log doesn't hold, and Checkout would replace them unrescued.
    pub state: WcState,
    /// Whether [`super::record_scan`] must save `state` to disk: true when the
    /// working copy changed, `wc-state` did not yet exist on disk, `records`
    /// differ, or any record newly satisfies [`WcState::is_fresh`] under the
    /// new `written_ms`.
    pub(crate) save_state: bool,
    /// Warnings and too-large files; `op` is `None`.
    pub report: SnapshotReport,
}

impl RevisionScan {
    /// Whether `state` should be persisted to disk even when the working copy
    /// did not change.
    pub fn save_state(&self) -> bool {
        self.save_state
    }
}

#[cfg(any(test, debug_assertions))]
impl RevisionScan {
    /// Constructs a synthetic [`RevisionScan`] for tests without widening
    /// `save_state` visibility in production builds.
    pub fn synthetic(
        changed: Option<(View, ObjectId)>,
        state: WcState,
        report: SnapshotReport,
    ) -> Self {
        Self {
            changed,
            state,
            save_state: true,
            report,
        }
    }
}

/// One entry returned by [`list_dir`], retaining the cached file type (and
/// cached metadata on Windows, where `FindNextFile` already provides it).
pub(super) struct DirListingEntry {
    pub(super) name: Option<Vec<u8>>,
    pub(super) os: OsString,
    pub(super) file_type: Option<fs::FileType>,
    #[cfg(windows)]
    pub(super) metadata: Option<fs::Metadata>,
}

impl DirListingEntry {
    #[cfg(windows)]
    pub(super) fn take_metadata(&mut self) -> Option<fs::Metadata> {
        self.metadata.take()
    }

    #[cfg(not(windows))]
    pub(super) fn take_metadata(&mut self) -> Option<fs::Metadata> {
        None
    }
}

/// The entries of `dir`, sorted by name bytes; a name is `None` where it
/// isn't valid Unicode on Windows. Any error listing it is returned.
pub(super) fn list_dir(dir: &Path) -> io::Result<Vec<DirListingEntry>> {
    let mut entries = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let os = e.file_name();
        let file_type = e.file_type().ok();
        #[cfg(windows)]
        let metadata = e.metadata().ok();
        entries.push(DirListingEntry {
            name: os_bytes(&os),
            os,
            file_type,
            #[cfg(windows)]
            metadata,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    Ok(entries)
}

/// Whether the directory `dir` holds a `.ord` or `.git` entry of any kind.
pub(super) fn nested_repository(dir: &Path) -> io::Result<bool> {
    for name in [".ord", ".git"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

pub(super) const READ_BUF_CAPACITY: usize = 256 << 10;

#[cfg(test)]
thread_local! {
    pub(super) static SYMLINK_METADATA_LOG: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn symlink_metadata(path: &Path) -> io::Result<fs::Metadata> {
    #[cfg(test)]
    SYMLINK_METADATA_LOG.with(|log| {
        if let Some(paths) = log.borrow_mut().as_mut() {
            paths.push(path.to_path_buf());
        }
    });
    fs::symlink_metadata(path)
}

pub(super) struct ReusableBufReader<'a, R> {
    inner: R,
    buf: &'a mut [u8],
    pos: usize,
    cap: usize,
    pub(super) read_err: Option<io::Error>,
}

impl<'a, R> ReusableBufReader<'a, R> {
    pub(super) fn new(inner: R, buf: &'a mut [u8]) -> Self {
        Self {
            inner,
            buf,
            pos: 0,
            cap: 0,
            read_err: None,
        }
    }
}

impl<R: io::Read> io::Read for ReusableBufReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(avail) = self.buf.get(self.pos..self.cap) {
            if !avail.is_empty() {
                let n = avail.len().min(out.len());
                if let (Some(dst), Some(src)) = (out.get_mut(..n), avail.get(..n)) {
                    dst.copy_from_slice(src);
                }
                self.pos = self.pos.saturating_add(n);
                return Ok(n);
            }
        }
        if out.len() >= self.buf.len() {
            return match self.inner.read(out) {
                Ok(n) => Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
                Err(e) => {
                    let kind = e.kind();
                    let msg = e.to_string();
                    self.read_err = Some(e);
                    Err(io::Error::new(kind, msg))
                }
            };
        }
        match self.inner.read(self.buf) {
            Ok(0) => Ok(0),
            Ok(n) => {
                let to_copy = n.min(out.len());
                if let (Some(dst), Some(src)) = (out.get_mut(..to_copy), self.buf.get(..to_copy)) {
                    dst.copy_from_slice(src);
                }
                self.pos = to_copy;
                self.cap = n;
                Ok(to_copy)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Err(e),
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                self.read_err = Some(e);
                Err(io::Error::new(kind, msg))
            }
        }
    }
}

pub(super) fn build_watch_seen<'a>(
    opaque: &'a [Vec<u8>],
    old: &'a BTreeMap<Vec<u8>, Entry>,
    old_state: &'a WcState,
) -> HashSet<&'a [u8]> {
    let mut watch_seen: HashSet<&'a [u8]> = HashSet::new();
    for path in opaque {
        if old
            .get(path)
            .is_some_and(|entry| entry.kind == EntryKind::Submodule)
        {
            watch_seen.insert(path.as_slice());
        }
    }
    for (path, rec) in &old_state.records {
        if matches!(
            rec.state,
            PathState::Unmaterialized { .. }
                | PathState::Pending { .. }
                | PathState::ConflictWritten { written: None, .. }
        ) {
            watch_seen.insert(path.as_slice());
        }
    }
    watch_seen
}
