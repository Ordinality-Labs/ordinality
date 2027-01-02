//! Typed deserialization models for remote sync (`ord git`, `ord pull`) and
//! pull request (`ord pr`) `ordinality.cli.v1` JSON payloads.

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct GitSyncRefUpdate {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct GitSyncData {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub changed: bool,
    #[serde(default)]
    pub imported_commits: u64,
    #[serde(default)]
    pub parked_refs: Vec<String>,
    #[serde(default)]
    pub exported_commits: u64,
    #[serde(default)]
    pub updated_refs: Vec<GitSyncRefUpdate>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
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
    pub imported_commits: u64,
    #[serde(default)]
    pub parked_refs: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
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
    pub exported_commits: u64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PullData {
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
    pub rebased_count: u64,
    #[serde(default)]
    pub auto_resolved: Vec<String>,
    #[serde(default)]
    pub pruned_branches: Vec<String>,
    #[serde(default)]
    pub skipped_prune_branches: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrSummary {
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub head_oid: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrStatusData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub current_branch: Option<PrSummary>,
    #[serde(default)]
    pub created_by_you: Vec<PrSummary>,
    #[serde(default)]
    pub review_requested: Vec<PrSummary>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrCheckBuckets {
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub pass: u64,
    #[serde(default)]
    pub fail: u64,
    #[serde(default)]
    pub pending: u64,
    #[serde(default)]
    pub skipping: u64,
    #[serde(default)]
    pub cancel: u64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrStackPrInfo {
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrStackEntry {
    #[serde(default)]
    pub position: u64,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub is_current: bool,
    #[serde(default)]
    pub pr: Option<PrStackPrInfo>,
    #[serde(default)]
    pub checks: PrCheckBuckets,
    #[serde(default)]
    pub review_decision: Option<String>,
    #[serde(default)]
    pub unresolved_threads: u64,
    #[serde(default)]
    pub ready: bool,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrStackStatusData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub trunk: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub stack: bool,
    #[serde(default)]
    pub entries: Vec<PrStackEntry>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrListData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub requests: Vec<PrSummary>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReviewEntry {
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub submitted_at: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrTopLevelComment {
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrInlineComment {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrInlineThread {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub line: Option<u64>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub comments: Vec<PrInlineComment>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrViewData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub head_oid: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub diff: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrCheckItem {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrChecksData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub checks: Vec<PrCheckItem>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrCommentsData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub unresolved_only: bool,
    #[serde(default)]
    pub review_decision: Option<String>,
    #[serde(default)]
    pub reviews: Vec<PrReviewEntry>,
    #[serde(default)]
    pub comments: Vec<PrTopLevelComment>,
    #[serde(default)]
    pub threads: Vec<PrInlineThread>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReadinessVerification {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub operations: u64,
    #[serde(default)]
    pub signers: u64,
    #[serde(default)]
    pub objects: u64,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReadinessBranch {
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub branch_conflicts: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReadinessData {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub stack: bool,
    #[serde(default)]
    pub advisory_note: String,
    #[serde(default)]
    pub verification: PrReadinessVerification,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub working_copy_conflicts: Vec<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub branches: Vec<PrReadinessBranch>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrCreateOutcome {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub proof_digest: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrCreateData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub stack: bool,
    #[serde(default)]
    pub pushed_branches: Vec<String>,
    #[serde(default)]
    pub requests: Vec<PrCreateOutcome>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrSyncStackBranch {
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrSyncRetarget {
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrSyncRefresh {
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub head_ref: String,
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub stack_updated: bool,
    #[serde(default)]
    pub proof_digest: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrSyncData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub trunk: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub stack_branches: Vec<PrSyncStackBranch>,
    #[serde(default)]
    pub pruned_branches: Vec<String>,
    #[serde(default)]
    pub rebased_branches: Vec<String>,
    #[serde(default)]
    pub pushed_branches: Vec<String>,
    #[serde(default)]
    pub retargeted: Vec<PrSyncRetarget>,
    #[serde(default)]
    pub refreshed_descriptions: Vec<PrSyncRefresh>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub auto_resolved: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrCheckoutData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub colocated_synced: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReadyData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub command: Vec<String>,
}

/// Active right-hand detail sub-view in `Tab::PullRequests`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PrDetailView {
    #[default]
    Overview,
    Diff,
    Threads,
}

impl PrDetailView {
    /// Cycles to the next PR detail sub-view (`Overview -> Diff -> Threads -> Overview`).
    pub const fn next(self) -> Self {
        match self {
            Self::Overview => Self::Diff,
            Self::Diff => Self::Threads,
            Self::Threads => Self::Overview,
        }
    }

    /// Human-readable label for the sub-view.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Diff => "Diff",
            Self::Threads => "Threads",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrDiffData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub diff: String,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReviewData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub comment_count: u64,
    #[serde(default)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrReplyData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub thread_id: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrResolveThreadData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub thread_id: String,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct PrMergeData {
    #[serde(default)]
    pub forge: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub number: u64,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub delete_branch: bool,
    #[serde(default)]
    pub auto: bool,
    #[serde(default)]
    pub queue: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
}

/// Parameters for `ord pr review`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrReviewParams {
    pub number: u64,
    pub action: String,
    pub body: Option<String>,
}

/// Parameters for `ord pr reply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrReplyParams {
    pub number: u64,
    pub thread_id: String,
    pub body: String,
}

/// Parameters for `ord pr resolve-thread`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrResolveThreadParams {
    pub number: u64,
    pub thread_id: String,
    pub undo: bool,
}

/// Parameters for `ord pr merge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrMergeParams {
    pub number: u64,
    pub method: String,
    pub delete_branch: bool,
    pub auto: bool,
    pub queue: bool,
}
