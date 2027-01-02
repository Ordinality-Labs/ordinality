//! Typed `Tab::Diff` targets and JSON payload normalizers for `ord op show --patch`,
//! `ord op diff --patch`, and `ord agent diff`.

use serde::Deserialize;

use crate::model::{short_id, DiffData, DiffFile, DiffSummary, OpWorkingCopyDelta};

/// Payload of `ord show --stat -- <rev> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ShowStatData {
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub files: Vec<DiffFile>,
    #[serde(default)]
    pub summary: DiffSummary,
}

/// Typed source for the active patch shown in `Tab::Diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffTarget {
    /// Live working-copy diff (`ord diff [-- <path>]`). Mutable (hunk actions allowed).
    WorkingCopy { path: Option<String> },
    /// Single-revision diff (`ord diff -r <rev>`). Mutable when opened from `Tab::Log`,
    /// read-only when opened from `Tab::Evolog` (e.g., an initial snapshot with no predecessor).
    Revision { rev: String, read_only: bool },
    /// Revision-range diff (`ord diff --from <from> --to <to>`). Always read-only.
    RevisionRange { from: String, to: String },
    /// Single-operation working-copy diff (`ord op show <op_id> --patch`). Always read-only.
    OpShow { op_id: String },
    /// Operation-to-operation working-copy diff (`ord op diff <from> [to] --patch`). Always read-only.
    OpDiff { from: String, to: Option<String> },
    /// Agent-run unified diff (`ord agent diff <run_id>`). Always read-only.
    AgentRun { run_id: String },
}

impl Default for DiffTarget {
    fn default() -> Self {
        Self::WorkingCopy { path: None }
    }
}

impl DiffTarget {
    /// Returns `true` when hunk selection and mutation actions (`Space`, `x`, `L`, `S`)
    /// must be blocked for this target.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        match self {
            Self::WorkingCopy { .. } => false,
            Self::Revision { read_only, .. } => *read_only,
            Self::RevisionRange { .. }
            | Self::OpShow { .. }
            | Self::OpDiff { .. }
            | Self::AgentRun { .. } => true,
        }
    }

    /// Returns the single target revision when this target refers to a specific revision.
    #[must_use]
    pub fn revision(&self) -> Option<&str> {
        match self {
            Self::Revision { rev, .. } => Some(rev.as_str()),
            Self::RevisionRange { to, .. } => Some(to.as_str()),
            Self::WorkingCopy { .. }
            | Self::OpShow { .. }
            | Self::OpDiff { .. }
            | Self::AgentRun { .. } => None,
        }
    }

    /// Formats a concise default display label for this diff target.
    #[must_use]
    pub fn default_label(&self) -> String {
        match self {
            Self::WorkingCopy { path: None } => "working copy (@)".to_owned(),
            Self::WorkingCopy { path: Some(path) } => format!("working copy: {path}"),
            Self::Revision { rev, .. } => format!("revision {}", short_id(rev, 12)),
            Self::RevisionRange { from, to } => {
                format!("range {}..{}", short_id(from, 12), short_id(to, 12))
            }
            Self::OpShow { op_id } => format!("op {}", short_id(op_id, 12)),
            Self::OpDiff { from, to: Some(to) } => {
                format!("op {}..{}", short_id(from, 12), short_id(to, 12))
            }
            Self::OpDiff { from, to: None } => format!("op {}..@", short_id(from, 12)),
            Self::AgentRun { run_id } => format!("agent run {}", short_id(run_id, 12)),
        }
    }
}

/// Single file diff entry inside `stat` from `ord op show --patch --json` or
/// `ord op diff --patch --json`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct OpFileDiff {
    pub(crate) status: String,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) insertions: Option<u64>,
    #[serde(default)]
    pub(crate) deletions: Option<u64>,
    #[serde(default)]
    pub(crate) binary: bool,
    #[serde(default)]
    pub(crate) patch: Option<String>,
}

/// Subset of `ord op show <op> --patch --json` needed to populate `Tab::Diff`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct OpShowPatchData {
    #[serde(default)]
    pub(crate) working_copy: OpWorkingCopyDelta,
    #[serde(default)]
    pub(crate) stat: Vec<OpFileDiff>,
}

impl OpShowPatchData {
    /// Normalizes `ord op show --patch --json` into [`DiffData`] for `Tab::Diff`.
    #[must_use]
    pub(crate) fn into_diff_data(self) -> DiffData {
        normalize_op_file_diffs(self.working_copy, self.stat)
    }
}

/// Subset of `ord op diff <from> [to] --patch --json` needed to populate `Tab::Diff`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct OpDiffData {
    #[serde(default)]
    pub(crate) working_copy: OpWorkingCopyDelta,
    #[serde(default)]
    pub(crate) stat: Vec<OpFileDiff>,
}

impl OpDiffData {
    /// Normalizes `ord op diff --patch --json` into [`DiffData`] for `Tab::Diff`.
    #[must_use]
    pub(crate) fn into_diff_data(self) -> DiffData {
        normalize_op_file_diffs(self.working_copy, self.stat)
    }
}

/// Payload of `ord agent diff <run> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct AgentDiffData {
    #[serde(default)]
    pub(crate) run_id: String,
    #[serde(default)]
    pub(crate) files: Vec<DiffFile>,
    #[serde(default)]
    pub(crate) summary: Option<DiffSummary>,
}

impl AgentDiffData {
    /// Normalizes `ord agent diff <run> --json` into [`DiffData`] for `Tab::Diff`.
    #[must_use]
    pub(crate) fn into_diff_data(self) -> DiffData {
        let summary = self
            .summary
            .unwrap_or_else(|| summarize_diff_files(&self.files));
        DiffData {
            from: None,
            to: self.run_id,
            to_tree: None,
            files: self.files,
            summary,
        }
    }
}

fn normalize_op_file_diffs(working_copy: OpWorkingCopyDelta, stat: Vec<OpFileDiff>) -> DiffData {
    let files: Vec<DiffFile> = stat
        .into_iter()
        .map(|entry| DiffFile {
            path: entry.path,
            change: entry.status,
            binary: entry.binary,
            insertions: entry.insertions,
            deletions: entry.deletions,
            old_path: None,
            patch: entry.patch,
        })
        .collect();
    let summary = summarize_diff_files(&files);
    DiffData {
        from: working_copy.before,
        to: working_copy.after,
        to_tree: None,
        files,
        summary,
    }
}

fn summarize_diff_files(files: &[DiffFile]) -> DiffSummary {
    let mut insertions = 0u64;
    let mut deletions = 0u64;
    for file in files {
        insertions = insertions.saturating_add(file.insertions.unwrap_or(0));
        deletions = deletions.saturating_add(file.deletions.unwrap_or(0));
    }
    DiffSummary {
        files: u64::try_from(files.len()).unwrap_or(u64::MAX),
        insertions,
        deletions,
    }
}
