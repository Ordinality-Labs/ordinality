use pqvcs_kernel::git::HeadState;

use crate::git::refs::RefUpdate;

/// Kind of Git ref change applied during export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefChangeKind {
    /// A new Git ref was created.
    Created,
    /// An existing Git ref was moved to a new commit.
    Updated,
    /// An existing Git ref was deleted.
    Deleted,
}

/// One Git ref update applied during export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRefChange {
    /// The full Git ref name (for example, `refs/heads/main`).
    pub name: Vec<u8>,
    /// Whether the ref was created, updated, or deleted.
    pub kind: RefChangeKind,
}

/// Summary of commits, refs, `HEAD` changes, and warnings from a Git export.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportSummary {
    /// Number of commits exported to Git.
    pub commits: usize,
    /// Git refs created, updated, or deleted during export.
    pub updates: Vec<ExportRefChange>,
    /// Applied `HEAD` update, if `HEAD` changed.
    pub head: Option<HeadState>,
    /// Warnings reported during export planning.
    pub warnings: Vec<String>,
    /// Commits and parked refs imported during export-retry loops.
    pub reimported: crate::git::import::ImportSummary,
    /// Whether export was skipped because Git was unavailable or refused ownership.
    pub unavailable: bool,
}

impl ExportSummary {
    /// Returns `true` when no commits, refs, `HEAD` changes, warnings,
    /// retry imports, or unavailability degradation were produced.
    pub fn is_empty(&self) -> bool {
        self.commits == 0
            && self.updates.is_empty()
            && self.head.is_none()
            && self.warnings.is_empty()
            && self.reimported.is_empty()
            && !self.unavailable
    }
}

pub(super) fn summarize_ref_updates(updates: &[RefUpdate]) -> Vec<ExportRefChange> {
    updates
        .iter()
        .map(|update| {
            let kind = match (&update.old, &update.new) {
                (None, Some(_)) => RefChangeKind::Created,
                (Some(_), Some(_)) => RefChangeKind::Updated,
                (_, None) => RefChangeKind::Deleted,
            };
            ExportRefChange {
                name: update.name.clone(),
                kind,
            }
        })
        .collect()
}
