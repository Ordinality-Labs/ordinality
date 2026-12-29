//! Typed data models for `ordinality.cli.v1` JSON responses emitted by `ord --json`.

use serde::Deserialize;

/// Expected `schema` field on every `ord --json` envelope.
pub const ENVELOPE_SCHEMA: &str = "ordinality.cli.v1";

/// Structured error payload from an `ordinality.cli.v1` error envelope.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EnvelopeError {
    pub kind: String,
    pub message: String,
    #[serde(default)]
    pub hint: Option<String>,
}

/// Top-level `ordinality.cli.v1` envelope.
#[derive(Debug, Clone, Deserialize)]
pub struct CliEnvelope<T> {
    pub schema: String,
    pub command: String,
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<EnvelopeError>,
}

/// Payload of `ord status --no-snapshot --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct StatusData {
    #[serde(default)]
    pub working_copy: String,
    #[serde(default)]
    pub working_copy_prefix: String,
    #[serde(default)]
    pub parent: Option<String>,
    #[serde(default)]
    pub parent_prefix: Option<String>,
    #[serde(default)]
    pub changes: Vec<StatusChange>,
    #[serde(default)]
    pub conflicts: Vec<StatusConflict>,
    #[serde(default)]
    pub rescues: Vec<StatusRescue>,
    #[serde(default)]
    pub git: Option<StatusGit>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusChange {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub line_endings: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusConflict {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub current: String,
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub other: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusRescue {
    pub change_id: String,
    pub change_id_prefix: String,
    pub files_count: u64,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusGit {
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub head: Option<StatusGitHead>,
    #[serde(default)]
    pub pending_index: Option<bool>,
    #[serde(default)]
    pub operation: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusGitHead {
    pub state: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub oid_prefix: Option<String>,
}

/// Payload of `ord log --all --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LogData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub revisions: Vec<LogRevision>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LogRevision {
    pub change_id: String,
    pub revision: String,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub effective_parents: Vec<String>,
    #[serde(default)]
    pub time: u64,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub agent_run: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub working_copy: bool,
    #[serde(default)]
    pub has_conflict: bool,
    #[serde(default)]
    pub branches: Vec<String>,
    #[serde(default)]
    pub remotes: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Payload of `ord diff --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DiffData {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub files: Vec<DiffFile>,
    #[serde(default)]
    pub summary: DiffSummary,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DiffFile {
    pub path: String,
    pub change: String,
    #[serde(default)]
    pub binary: bool,
    #[serde(default)]
    pub insertions: Option<u64>,
    #[serde(default)]
    pub deletions: Option<u64>,
    #[serde(default)]
    pub old_path: Option<String>,
    #[serde(default)]
    pub patch: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DiffSummary {
    #[serde(default)]
    pub files: u64,
    #[serde(default)]
    pub insertions: u64,
    #[serde(default)]
    pub deletions: u64,
}

/// Payload of `ord file list --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FileListData {
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub conflicted: Vec<String>,
}

/// Payload of `ord blame <path> --json` (`file annotate`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BlameData {
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub lines: Vec<BlameLine>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlameLine {
    pub line_number: u64,
    pub change_id: String,
    pub revision: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub content: String,
}

/// Payload of `ord evolog -r <rev> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct EvologData {
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub entries: Vec<EvologEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvologEntry {
    pub change_id: String,
    pub revision: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub signer: String,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub op_type: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub predecessors: Vec<String>,
    #[serde(default)]
    pub is_working_copy: bool,
}

/// Payload of `ord resolve --list --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ResolveListData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub is_working_copy: bool,
    #[serde(default)]
    pub conflicts: Vec<ResolveConflict>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolveConflict {
    pub path: String,
    pub kind: String,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub modified: bool,
    #[serde(default)]
    pub current: Option<String>,
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub other: Option<String>,
}

/// Payload of `ord agent list --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentListData {
    #[serde(default)]
    pub runs: Vec<AgentRunSummary>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentRunSummary {
    pub run_id: String,
    #[serde(default)]
    pub workload: Option<String>,
    pub status: String,
    #[serde(default)]
    pub started_at: String,
    #[serde(default)]
    pub ended_at: Option<String>,
    #[serde(default)]
    pub operations: u64,
    #[serde(default)]
    pub undone: bool,
    #[serde(default)]
    pub duration_secs: Option<u64>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

/// Payload of `ord agent show <run> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentShowData {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub workload: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub started_at: String,
    #[serde(default)]
    pub ended_at: Option<String>,
    #[serde(default)]
    pub operations: u64,
    #[serde(default)]
    pub undone: bool,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub changes: Vec<AgentFileChange>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentFileChange {
    pub path: String,
    pub action: String,
    #[serde(default)]
    pub added_lines: Option<u64>,
    #[serde(default)]
    pub removed_lines: Option<u64>,
    #[serde(default)]
    pub binary: bool,
}

/// Payload of `ord undo --run <id> [--dry-run | --yes] --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UndoPlanData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub noop: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub plans: Vec<UndoFilePlan>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UndoFilePlan {
    pub path: String,
    pub action: String,
}

/// Payload of `ord verify --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct VerifyData {
    #[serde(default)]
    pub operations: u64,
    #[serde(default)]
    pub signers: Vec<VerifiedSigner>,
    #[serde(default)]
    pub objects: u64,
    #[serde(default)]
    pub unknown_kind_objects: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VerifiedSigner {
    pub key_id: String,
    pub kind: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub trusted: bool,
    #[serde(default)]
    pub run: Option<String>,
}

/// Payload of `ord proof show <path> --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProofShowData {
    #[serde(default)]
    pub diagnostic_only: bool,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub ids: Option<ProofIds>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProofIds {
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub proof_digest: Option<String>,
    #[serde(default)]
    pub change_id: Option<String>,
}

/// Payload of `ord rehearse plan --json` (`pqvcs/rehearsal/v1`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RehearsePlanData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub incomplete_reason: Option<String>,
    #[serde(default)]
    pub candidates: Vec<RehearseCandidate>,
    #[serde(default)]
    pub totals: RehearseTotals,
    #[serde(default)]
    pub waves: Option<RehearseWavePlan>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RehearseCandidate {
    pub index: usize,
    pub source: String,
    pub name: String,
    #[serde(default)]
    pub head: Option<String>,
    pub availability: String,
    pub state: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RehearseTotals {
    #[serde(default)]
    pub candidates: u64,
    #[serde(default)]
    pub pairs: u64,
    #[serde(default)]
    pub clean_disjoint: u64,
    #[serde(default)]
    pub clean_overlap: u64,
    #[serde(default)]
    pub conflict: u64,
    #[serde(default)]
    pub error: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RehearseWavePlan {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub real_conflict_waves: u64,
    #[serde(default)]
    pub file_overlap_waves: u64,
    #[serde(default)]
    pub waves: Vec<RehearseWaveRow>,
    #[serde(default)]
    pub excluded: Vec<RehearseExcluded>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RehearseWaveRow {
    pub wave: u64,
    #[serde(default)]
    pub members: Vec<RehearseWavePlacement>,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RehearseWavePlacement {
    pub index: usize,
    pub explanation: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RehearseExcluded {
    pub index: usize,
    pub state: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Summary counts for `ord save --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SaveSummary {
    #[serde(default)]
    pub added: u64,
    #[serde(default)]
    pub modified: u64,
    #[serde(default)]
    pub deleted: u64,
}

/// Payload of `ord save --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SaveData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub working_copy: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub summary: SaveSummary,
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub modified: Vec<String>,
    #[serde(default)]
    pub deleted: Vec<String>,
    #[serde(default)]
    pub proof_path: Option<String>,
}

/// Conflict summary per revision emitted by `describe`, `squash`, `rebase`, and `resolve --dry-run`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RevisionConflicts {
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

/// Payload of `ord describe --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DescribeData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub change_prefix: String,
    #[serde(default)]
    pub revision_prefix: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub replayed_descendants: u64,
    #[serde(default)]
    pub conflicts: Vec<RevisionConflicts>,
}

/// Local HEAD state emitted by `ord branch list --json` and `ord switch --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BranchHead {
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub branch: Option<String>,
}

/// Single local branch entry emitted by `ord branch list --json`.
#[derive(Debug, Clone, Deserialize)]
pub struct BranchInfo {
    pub name: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub active: bool,
}

/// Payload of `ord branch list --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BranchListData {
    #[serde(default)]
    pub head: BranchHead,
    #[serde(default)]
    pub branches: Vec<BranchInfo>,
}

/// Payload of `ord branch create --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BranchCreateData {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub created: bool,
    #[serde(default)]
    pub previous_revision: Option<String>,
    #[serde(default)]
    pub op_id: Option<String>,
}

/// Payload of `ord branch delete --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct BranchDeleteData {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub previous_revision: String,
    #[serde(default)]
    pub detached_head: bool,
    #[serde(default)]
    pub op_id: Option<String>,
}

/// Payload of `ord switch --json` (both dry-run and apply).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SwitchData {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub head: BranchHead,
    #[serde(default)]
    pub created_branch: bool,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub change_id: String,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub updated: Option<u64>,
    #[serde(default)]
    pub removed: Option<u64>,
    #[serde(default)]
    pub carried_edits: bool,
    #[serde(default)]
    pub orphaned_change_id: Option<String>,
    #[serde(default)]
    pub orphaned_revision: Option<String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<UndoFilePlan>,
}

/// Checkout statistics emitted by `restore`, `resolve`, `undo`, and `redo`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CheckoutCounts {
    #[serde(default)]
    pub written: u64,
    #[serde(default)]
    pub removed: u64,
    #[serde(default)]
    pub rescued: u64,
    #[serde(default)]
    pub unmaterialized: u64,
    #[serde(default)]
    pub pending: u64,
}

/// Working-copy diff summary emitted by dry-run previews (`write_wc_diff_fields`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct WcDiffSummary {
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub revert: u64,
    #[serde(default)]
    pub remove: u64,
    #[serde(default)]
    pub restore: u64,
}

/// Payload of `ord restore --json` (both dry-run and apply).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RestoreData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub checkout: Option<CheckoutCounts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
    #[serde(default)]
    pub working_copy_summary: Option<WcDiffSummary>,
}

/// Single resolved path entry emitted by `ord resolve --take` / `--mark-resolved`.
#[derive(Debug, Clone, Deserialize)]
pub struct ResolvedPathEntry {
    pub path: String,
    pub action: String,
}

/// Payload of `ord resolve --take` or `ord resolve --mark-resolved` (both dry-run and apply).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ResolveApplyData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub revision: String,
    #[serde(default)]
    pub is_working_copy: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub resolved_revision: String,
    #[serde(default)]
    pub created_revisions: Vec<String>,
    #[serde(default)]
    pub replayed_descendants: u64,
    #[serde(default)]
    pub replay_conflicts: Vec<RevisionConflicts>,
    #[serde(default)]
    pub resolved: Vec<ResolvedPathEntry>,
    #[serde(default)]
    pub checkout: Option<CheckoutCounts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
    #[serde(default)]
    pub working_copy_summary: Option<WcDiffSummary>,
}

/// Payload of `ord squash --json` (both dry-run and apply).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SquashData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub source_change_prefix: String,
    #[serde(default)]
    pub dest_change_prefix: String,
    #[serde(default)]
    pub dest_revision_prefix: String,
    #[serde(default)]
    pub conflicts: Vec<RevisionConflicts>,
}

/// Payload of `ord rebase --json` (both dry-run and apply).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RebaseData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub noop: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub rebased_count: u64,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub created_revisions: Vec<String>,
    #[serde(default)]
    pub conflicts: Vec<RevisionConflicts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
    #[serde(default)]
    pub working_copy_summary: Option<WcDiffSummary>,
}

/// Payload of general `ord undo [--dry-run] --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UndoOpData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub target_op_id: Option<String>,
    #[serde(default)]
    pub target_op_type: String,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub checkout: Option<CheckoutCounts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
    #[serde(default)]
    pub working_copy_summary: Option<WcDiffSummary>,
}

/// Payload of `ord redo [--dry-run] --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RedoOpData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub target_op_id: Option<String>,
    #[serde(default)]
    pub target_op_type: String,
    #[serde(default)]
    pub working_copy: Option<String>,
    #[serde(default)]
    pub checkout: Option<CheckoutCounts>,
    #[serde(default)]
    pub working_copy_changes: Vec<UndoFilePlan>,
    #[serde(default)]
    pub working_copy_summary: Option<WcDiffSummary>,
}

/// Payload of `ord abandon [--dry-run] --json`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AbandonData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub op_id: Option<String>,
    #[serde(default)]
    pub abandoned_count: usize,
    #[serde(default)]
    pub replayed_descendants: usize,
    #[serde(default)]
    pub conflicts: Vec<String>,
}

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

/// Shorten a hex, digest (`sha384:...`), or change ID for compact terminal display.
pub fn short_id(id: &str, len: usize) -> &str {
    let body = id.split_once(':').map_or(id, |(_, rest)| rest);
    body.get(..len).unwrap_or(body)
}
