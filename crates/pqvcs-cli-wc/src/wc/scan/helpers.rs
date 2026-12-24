//! Warning/report types and directory helpers for working-copy snapshot scanning.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, View};

use crate::wc::portable::Problem;
use crate::wc::state::{Entry, PathState, WcRecord, WcState, WcStateDelta};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;

use super::{os_bytes, Scan};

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
    /// Optional incremental delta against the previously loaded on-disk
    /// `.ord/wc-state` snapshot. `None` when no base snapshot existed on disk
    /// or when no persistence is needed.
    pub(crate) state_delta: Option<WcStateDelta>,
    /// Warnings and too-large files; `op` is `None`.
    pub report: SnapshotReport,
}

impl RevisionScan {
    /// Whether `state` should be persisted to disk even when the working copy
    /// did not change.
    pub fn save_state(&self) -> bool {
        self.save_state
    }

    /// The incremental delta to append to `.ord/wc-state.journal`, if any.
    pub fn state_delta(&self) -> Option<&WcStateDelta> {
        self.state_delta.as_ref()
    }

    /// Persists `self.state` to `.ord/`, appending a journal delta frame when
    /// possible or compacting / writing a full `.ord/wc-state` snapshot.
    pub fn persist_state(&mut self, repo: &Repo) -> Result<(), CliError> {
        self.state.save_with_delta(repo, self.state_delta.as_ref())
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
            state_delta: None,
            report,
        }
    }
}

/// The entries of `dir`, sorted by name bytes; a name is `None` where it
/// isn't valid Unicode on Windows. Any error listing it is returned.
pub(super) fn list_dir(dir: &Path) -> io::Result<Vec<(Option<Vec<u8>>, OsString)>> {
    let mut names = Vec::new();
    for e in fs::read_dir(dir)? {
        let os = e?.file_name();
        names.push((os_bytes(&os), os));
    }
    names.sort();
    Ok(names)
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

/// Whether a directory with listing `names` at `abs` holds a `.ord` or `.git`
/// entry, using `names` to skip `symlink_metadata` probes on the common path.
pub(super) fn has_nested_repository(
    abs: &Path,
    names: &[(Option<Vec<u8>>, OsString)],
) -> io::Result<bool> {
    let mut case_variant_marker = false;
    for (name, _) in names {
        let Some(n) = name.as_deref() else {
            continue;
        };
        if n == b".ord" || n == b".git" {
            return Ok(true);
        }
        if n.eq_ignore_ascii_case(b".ord") || n.eq_ignore_ascii_case(b".git") {
            case_variant_marker = true;
        }
    }
    if case_variant_marker {
        nested_repository(abs)
    } else {
        Ok(false)
    }
}

/// Applies the tracked scan delta onto `old_state` when persistence is needed
/// and returns `(save_state, state_delta)`.
pub(super) fn finalize_state_delta(
    old_state: &mut WcState,
    visited_records: &[bool],
    upserts: BTreeMap<Vec<u8>, WcRecord>,
    gains_freshness: bool,
    changed: bool,
    state_existed: bool,
    started: u64,
) -> (bool, Option<WcStateDelta>) {
    let deletes: Vec<Vec<u8>> = old_state
        .records
        .as_slice()
        .iter()
        .zip(visited_records.iter())
        .filter(|(_, &visited)| !visited)
        .map(|((path, _), _)| path.clone())
        .collect();
    let records_changed = !upserts.is_empty() || !deletes.is_empty();
    let gains_freshness = !records_changed && gains_freshness;
    let save_state = changed || !state_existed || records_changed || gains_freshness;
    let state_delta = if save_state {
        let upserts_vec: Vec<(Vec<u8>, WcRecord)> = upserts.into_iter().collect();
        old_state.written_ms = started;
        if records_changed {
            old_state.records.apply_delta(&upserts_vec, &deletes);
        }
        if state_existed {
            Some(if records_changed {
                WcStateDelta::Records {
                    written_ms: started,
                    upserts: upserts_vec,
                    deletes,
                }
            } else {
                WcStateDelta::TimestampOnly {
                    written_ms: started,
                }
            })
        } else {
            None
        }
    } else {
        None
    };
    (save_state, state_delta)
}

impl Scan<'_> {
    /// Restores entries and state records for unmaterialized, pending, or
    /// unwritten-conflict paths that were not visited during the walk.
    pub(super) fn add_back_unvisited_records(&mut self) {
        let old_state = self.old_state;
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
