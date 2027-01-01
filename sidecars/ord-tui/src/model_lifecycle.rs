//! Typed `serde::Deserialize` models for `ord agent` and `ord workspace` lifecycle actions.

use serde::Deserialize;

use crate::model::UndoFilePlan;

/// Summary of an agent checkpoint returned inside `ord agent show --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentCheckpointSummary {
    pub name: String,
    #[serde(default)]
    pub message: Option<String>,
}

/// Payload of `ord agent close --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentCloseData {
    #[serde(default)]
    pub closed: Vec<AgentClosedEntry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentClosedEntry {
    pub run_id: String,
    #[serde(default)]
    pub op_id: String,
    #[serde(default)]
    pub snapshot: bool,
    #[serde(default)]
    pub revision: Option<String>,
}

/// Payload of `ord agent checkpoint <name> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentCheckpointData {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub op_id: String,
    #[serde(default)]
    pub view_id: String,
}

/// Payload of `ord agent rollback --json` (both `--dry-run` and live).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentRollbackData {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub to_start: bool,
    #[serde(default)]
    pub checkpoint: Option<String>,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub target_op_id: String,
    #[serde(default)]
    pub view_id: String,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
}

/// Payload of `ord agent compare --stat --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentCompareData {
    #[serde(default)]
    pub runs: Vec<AgentComparedRun>,
    #[serde(default)]
    pub overlapping_paths: Vec<AgentCompareOverlap>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentComparedRun {
    pub run_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub workload: Option<String>,
    #[serde(default)]
    pub workspace: String,
    #[serde(default)]
    pub changed_file_count: u64,
    #[serde(default)]
    pub added_lines: u64,
    #[serde(default)]
    pub removed_lines: u64,
    #[serde(default)]
    pub binary_files: u64,
    #[serde(default)]
    pub checkpoint_count: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentCompareOverlap {
    pub path: String,
    #[serde(default)]
    pub runs: Vec<String>,
}

/// Payload of `ord agent promote --json` (both `--dry-run` and live).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentPromoteData {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub workspace: String,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub target_op_id: String,
    #[serde(default)]
    pub view_id: String,
    #[serde(default)]
    pub save: bool,
    #[serde(default)]
    pub discarded_runs: Vec<String>,
    #[serde(default)]
    pub keep_workspaces: bool,
    #[serde(default)]
    pub removed_workspaces: Vec<AgentRemovedWorkspace>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentRemovedWorkspace {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
}

/// Payload of `ord workspace add --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceAddData {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub git_worktree: bool,
    #[serde(default)]
    pub operation: String,
}

/// Payload of `ord workspace rename --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceRenameData {
    #[serde(default)]
    pub old_name: String,
    #[serde(default)]
    pub new_name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub operation: String,
}

/// Payload of `ord workspace remove --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceRemoveData {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub removed_directory: bool,
    #[serde(default)]
    pub git_worktree_removed: bool,
    #[serde(default)]
    pub operation: String,
}

/// Payload of `ord workspace forget --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceForgetData {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub operation: String,
}

/// Payload of `ord workspace prune --json` (both `--dry-run` and live).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspacePruneData {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub pruned: Vec<WorkspacePrunedEntry>,
    #[serde(default)]
    pub operation: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspacePrunedEntry {
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub in_view: bool,
}

/// Payload of `ord workspace update-stale --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WorkspaceUpdateStaleData {
    #[serde(default)]
    pub workspace: String,
    #[serde(default)]
    pub updated: bool,
    #[serde(default)]
    pub revision: Option<String>,
}
