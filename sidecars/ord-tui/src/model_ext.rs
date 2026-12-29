//! Extended `ordinality.cli.v1` response models for Git sync, history/clean workflows,
//! Stash operations, and the Operation Log tab in `ord-tui`.

use serde::Deserialize;

use crate::model::{RevisionConflicts, UndoFilePlan};

/// `ord git colocate --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GitColocateData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub already_colocated: bool,
    #[serde(default)]
    pub colocated: bool,
}

/// Ref update entry returned by `ord git sync --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GitSyncRefUpdate {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub name: String,
}

/// `ord git sync --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GitSyncData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub changed: bool,
    #[serde(default)]
    pub imported_commits: usize,
    #[serde(default)]
    pub parked_refs: Vec<String>,
    #[serde(default)]
    pub exported_commits: usize,
    #[serde(default)]
    pub updated_refs: Vec<GitSyncRefUpdate>,
}

/// `ord git fetch --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GitFetchData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub refspecs: Vec<String>,
    #[serde(default)]
    pub imported_commits: usize,
    #[serde(default)]
    pub parked_refs: Vec<String>,
}

/// `ord git pull --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GitPullData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub stack_branches: Vec<String>,
    #[serde(default)]
    pub rebased_count: usize,
    #[serde(default)]
    pub auto_resolved: Vec<String>,
    #[serde(default)]
    pub pruned_branches: Vec<String>,
    #[serde(default)]
    pub skipped_prune_branches: Vec<String>,
}

/// `ord git push --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct GitPushData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub up_to_date: bool,
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub force_with_lease: bool,
    #[serde(default)]
    pub refspecs: Vec<String>,
    #[serde(default)]
    pub exported_commits: usize,
}

/// `ord merge --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MergeData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub up_to_date: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub created_revisions: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<RevisionConflicts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
}

/// `ord split --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SplitData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub target_change_prefix: String,
    #[serde(default)]
    pub first_change_prefix: String,
    #[serde(default)]
    pub first_revision_prefix: String,
    #[serde(default)]
    pub second_change_prefix: String,
    #[serde(default)]
    pub second_revision_prefix: String,
    #[serde(default)]
    pub conflicts: Vec<RevisionConflicts>,
}

/// `ord revert --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RevertData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub no_commit: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub advanced_branch: Option<String>,
    #[serde(default)]
    pub created_revisions: Vec<String>,
    #[serde(default)]
    pub summary: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<RevisionConflicts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
}

/// Single untracked candidate reported by `ord clean --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CleanCandidate {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub bytes: u64,
}

/// `ord clean --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CleanData {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub removed: usize,
    #[serde(default)]
    pub paths: Vec<CleanCandidate>,
}

/// Single stash entry returned by `ord stash list --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StashEntry {
    #[serde(default)]
    pub index: Option<usize>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub change_id: Option<String>,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub time: u64,
    #[serde(default)]
    pub legacy: bool,
}

/// `ord stash list --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StashListData {
    #[serde(default)]
    pub stashes: Vec<StashEntry>,
}

/// `ord stash push --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StashPushData {
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub change_id: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

/// `ord stash pop|apply --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StashApplyData {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub dropped: bool,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub name: Option<String>,
}

/// `ord stash drop --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StashDropData {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub dropped: bool,
    #[serde(default)]
    pub name: Option<String>,
}

/// Single operation entry returned by `ord op log --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpLogEntry {
    #[serde(default)]
    pub op_id: String,
    #[serde(default)]
    pub position: usize,
    #[serde(default)]
    pub time: u64,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub op_type: String,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub signer_key_id: String,
    #[serde(default)]
    pub agent_run: Option<String>,
    #[serde(default)]
    pub workload: Option<String>,
    #[serde(default)]
    pub input_view: Option<String>,
    #[serde(default)]
    pub output_view: String,
    #[serde(default)]
    pub created: Vec<String>,
    #[serde(default)]
    pub undone: bool,
}

/// `ord op log --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpLogData {
    #[serde(default)]
    pub operations: Vec<OpLogEntry>,
}

/// Created revision summary inside `ord op show --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpCreatedRevision {
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub description: String,
}

/// Working-copy delta inside `ord op show --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpWorkingCopyDelta {
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: String,
    #[serde(default)]
    pub changed: bool,
}

/// Branch delta inside `ord op show` and `ord op restore`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpBranchDelta {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
}

/// File diff stat entry inside `ord op show --stat --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpFileDiff {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub insertions: Option<usize>,
    #[serde(default)]
    pub deletions: Option<usize>,
    #[serde(default)]
    pub binary: bool,
}

/// `ord op show --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpShowData {
    #[serde(default)]
    pub op_id: String,
    #[serde(default)]
    pub position: usize,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub op_type: String,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub agent_run: Option<String>,
    #[serde(default)]
    pub workload: Option<String>,
    #[serde(default)]
    pub undone: bool,
    #[serde(default)]
    pub created_revisions: Vec<OpCreatedRevision>,
    #[serde(default)]
    pub working_copy: OpWorkingCopyDelta,
    #[serde(default)]
    pub branches: Vec<OpBranchDelta>,
    #[serde(default)]
    pub stat: Vec<OpFileDiff>,
}

/// `ord op restore --json` response payload.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpRestoreData {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub target_op_id: String,
    #[serde(default)]
    pub target_op_type: String,
    #[serde(default)]
    pub working_copy: String,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
    #[serde(default)]
    pub branches: Vec<OpBranchDelta>,
}
