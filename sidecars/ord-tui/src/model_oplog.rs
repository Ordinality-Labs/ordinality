//! Operation log and restore JSON payload models for `ord op {log,show,restore} --json`.

use serde::Deserialize;

use crate::model::{CheckoutCounts, UndoFilePlan, WcDiffSummary};

/// Git-sync metadata attached to an operation log entry.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpGitSync {
    #[serde(default)]
    pub commits: u64,
    #[serde(default)]
    pub refs_since_previous_sync: Vec<String>,
}

/// Single operation entry emitted by `ord op log --json` and flattened in `ord op show --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpEntry {
    pub op_id: String,
    #[serde(default)]
    pub position: u64,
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
    pub second_input: Option<String>,
    #[serde(default)]
    pub created: Vec<String>,
    #[serde(default)]
    pub undone: bool,
    #[serde(default)]
    pub git_sync: Option<OpGitSync>,
}

/// Payload of `ord op log -n <limit> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpLogData {
    #[serde(default)]
    pub operations: Vec<OpEntry>,
}

/// Revision created by an operation, emitted by `ord op show --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpCreatedRevision {
    pub change_id: String,
    pub revision: String,
    #[serde(default)]
    pub description: String,
}

/// Working-copy revision transition emitted by `ord op show --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpWorkingCopyDelta {
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: String,
    #[serde(default)]
    pub changed: bool,
}

/// Branch delta emitted by `ord op show --json` and `ord op restore --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BranchDelta {
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub after: Option<String>,
}

/// Payload of `ord op show <op> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpShowData {
    #[serde(flatten)]
    pub entry: OpEntry,
    #[serde(default)]
    pub created_revisions: Vec<OpCreatedRevision>,
    #[serde(default)]
    pub working_copy: OpWorkingCopyDelta,
    #[serde(default)]
    pub branches: Vec<BranchDelta>,
}

/// Payload of `ord op restore <op> [--dry-run] --json`.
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
    pub working_copy_summary: Option<WcDiffSummary>,
    #[serde(default)]
    pub checkout: Option<CheckoutCounts>,
    #[serde(default)]
    pub branches: Vec<BranchDelta>,
}
