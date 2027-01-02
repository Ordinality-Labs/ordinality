//! Worker request, response, and cancellation slot types for `ord-tui`.

use std::path::PathBuf;

use crate::client::ClientError;
use crate::client_ext::SplitOptions;
use crate::model::{
    AbandonData, AgentListData, AgentShowData, BlameData, BranchCreateData, BranchDeleteData,
    BranchListData, DescribeData, DiffData, EvologData, FileListData, LogData, OpLogData,
    OpRestoreData, OpShowData, ProofShowData, RebaseData, RedoOpData, RehearsePlanData,
    ResolveApplyData, ResolveListData, ResolveShowData, RestoreData, SaveData, SquashData,
    StatusData, SwitchData, UndoOpData, UndoPlanData, VerifyData, WorkspaceListData,
};
use crate::model_diff::DiffTarget;
use crate::model_ext::{
    CleanData, GitColocateData, MergeData, RevertData, SplitData, StashApplyData, StashDropData,
    StashListData, StashPushData,
};
use crate::model_lifecycle::{
    AgentCheckpointData, AgentCloseData, AgentCompareData, AgentPromoteData, AgentRollbackData,
    WorkspaceAddData, WorkspaceForgetData, WorkspacePruneData, WorkspaceRemoveData,
    WorkspaceRenameData, WorkspaceUpdateStaleData,
};
use crate::model_remote::{
    GitFetchData, GitPushData, GitSyncData, PrCheckoutData, PrChecksData, PrCommentsData,
    PrCreateData, PrDiffData, PrListData, PrMergeData, PrMergeParams, PrReadinessData, PrReadyData,
    PrReplyData, PrReplyParams, PrResolveThreadData, PrResolveThreadParams, PrReviewData,
    PrReviewParams, PrStackStatusData, PrStatusData, PrSyncData, PrViewData, PullData,
};

/// Monotonic identifier assigned to every background request.
pub type RequestId = u64;

/// Cancellation slot grouping mutually superseding requests for the same pane or section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CancelSlot {
    Status,
    StatusPreview,
    Log,
    Diff,
    Files,
    Blame,
    Evolog,
    EvologPreview,
    Conflicts,
    ConflictShow,
    Agents,
    AgentShow,
    Verify,
    ProofShow,
    RehearsePlan,
    OpLog,
    OpShow,
    UndoDryRun,
    UndoConfirm,
    Workspaces,
    RemoteSync,
    PrStatus,
    PrStackStatus,
    PrList,
    PrDetail,
    PrDiff,
    PrChecks,
    PrComments,
    PrCheck,
    PrAction,
    ModalRead,
    ModalDryRun,
    WriteMutation,
}

/// Purpose for which `ord branch list` was requested by a modal workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchListPurpose {
    Switch,
    Delete,
}

/// Kind of `ord --json` query or action to execute on the background worker pool.
#[derive(Debug, Clone)]
pub enum RequestKind {
    Status,
    StatusPreview {
        path: String,
    },
    Log {
        revset: Option<String>,
        limit: usize,
    },
    Diff {
        target: DiffTarget,
        label: String,
    },
    Files,
    Blame {
        path: String,
    },
    Evolog {
        target: String,
    },
    EvologPreview {
        revision: String,
        predecessor: Option<String>,
    },
    Conflicts,
    ConflictShow {
        path: String,
    },
    Agents,
    AgentShow {
        run_id: String,
    },
    Verify,
    ProofShow {
        path: PathBuf,
    },
    RehearsePlan,
    OpLog {
        limit: usize,
    },
    OpShow {
        op_id: String,
    },
    UndoDryRun {
        run_id: String,
    },
    UndoConfirm {
        run_id: String,
    },
    GitColocate,
    Workspaces,
    GitFetch {
        prune: bool,
    },
    Pull {
        stack: bool,
        dry_run: bool,
    },
    GitPush {
        dry_run: bool,
        force_with_lease: bool,
    },
    GitSync,
    PrStatus,
    PrStackStatus,
    PrList {
        state: String,
        limit: usize,
    },
    PrView {
        number: u64,
    },
    PrChecks {
        number: u64,
    },
    PrComments {
        number: u64,
    },
    PrCheck {
        stack: bool,
    },
    PrCreate {
        title: Option<String>,
        stack: bool,
        draft: bool,
        push: bool,
        dry_run: bool,
    },
    PrSync {
        dry_run: bool,
    },
    PrCheckout {
        number: u64,
        dry_run: bool,
    },
    PrReady {
        number: u64,
        undo: bool,
        dry_run: bool,
    },
    PrDiff {
        number: u64,
    },
    PrReview {
        params: PrReviewParams,
        dry_run: bool,
    },
    PrReply {
        params: PrReplyParams,
        dry_run: bool,
    },
    PrResolveThread {
        params: PrResolveThreadParams,
        dry_run: bool,
    },
    PrMerge {
        params: PrMergeParams,
        dry_run: bool,
    },
    // Modal read-only loads
    DescribePrefill,
    BranchList {
        purpose: BranchListPurpose,
    },
    LogRevsetFilter {
        revset: Option<String>,
        limit: usize,
    },
    SwitchStatusCheck {
        target: String,
    },
    StashList {
        op: String,
    },
    // Modal dry-run previews
    RestoreDryRun {
        path: Option<String>,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    },
    ResolveMarkResolvedDryRun {
        path: String,
    },
    ResolveTakeDryRun {
        path: String,
        side: String,
        hunk: Option<usize>,
    },
    UndoOpDryRun,
    RedoOpDryRun,
    OpRestoreDryRun {
        op_id: String,
    },
    SwitchDryRun {
        target: String,
        carry: bool,
        discard: bool,
    },
    SquashDryRun {
        source: String,
        into: String,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    },
    RebaseDryRun {
        revision: String,
        destination: String,
    },
    AbandonDryRun {
        revision: String,
        short_change_id: String,
    },
    MergeDryRun {
        revsets: Vec<String>,
    },
    SplitDryRun {
        options: SplitOptions,
    },
    RevertDryRun {
        revsets: Vec<String>,
    },
    CleanDryRun {
        ignored: bool,
    },
    StashPopDryRun {
        target: String,
    },
    StashApplyDryRun {
        target: String,
    },
    StashDropDryRun {
        target: String,
    },
    // Modal write mutations
    Save {
        message: String,
    },
    Describe {
        revision: Option<String>,
        message: String,
    },
    BranchCreate {
        name: String,
        revision: Option<String>,
    },
    BranchDelete {
        name: String,
    },
    Switch {
        target: String,
        carry: bool,
        discard: bool,
    },
    Restore {
        path: Option<String>,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    },
    ResolveTake {
        path: String,
        side: String,
        hunk: Option<usize>,
    },
    ResolveMarkResolved {
        path: String,
    },
    Squash {
        source: String,
        into: String,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    },
    Rebase {
        revision: String,
        destination: String,
    },
    Abandon {
        revision: String,
    },
    UndoOp,
    RedoOp,
    OpRestore {
        op_id: String,
    },
    Merge {
        revsets: Vec<String>,
    },
    Split {
        options: SplitOptions,
    },
    Revert {
        revsets: Vec<String>,
    },
    Clean {
        ignored: bool,
    },
    StashPush {
        message: Option<String>,
    },
    StashPop {
        target: String,
    },
    StashApply {
        target: String,
    },
    StashDrop {
        target: String,
    },
    // Agent lifecycle actions
    AgentClose {
        run_id: Option<String>,
        all: bool,
        snapshot: bool,
    },
    AgentCheckpoint {
        name: String,
        message: Option<String>,
    },
    AgentRollback {
        run_id: String,
        checkpoint: Option<String>,
        to_start: bool,
        dry_run: bool,
    },
    AgentCompare {
        run_a: String,
        run_b: String,
    },
    AgentPromote {
        run_id: String,
        save: bool,
        message: Option<String>,
        dry_run: bool,
    },
    // Workspace lifecycle actions
    WorkspaceAdd {
        path: String,
        name: Option<String>,
        revision: Option<String>,
    },
    WorkspaceRename {
        old_name: String,
        new_name: String,
    },
    WorkspaceRemove {
        name: String,
        force: bool,
    },
    WorkspaceForget {
        name: String,
    },
    WorkspacePrune {
        dry_run: bool,
    },
    WorkspaceUpdateStale,
}

impl RequestKind {
    /// Returns the cancellation slot for this request kind.
    pub const fn cancel_slot(&self) -> CancelSlot {
        match self {
            Self::Status => CancelSlot::Status,
            Self::StatusPreview { .. } => CancelSlot::StatusPreview,
            Self::Log { .. } => CancelSlot::Log,
            Self::Diff { .. } => CancelSlot::Diff,
            Self::Files => CancelSlot::Files,
            Self::Blame { .. } => CancelSlot::Blame,
            Self::Evolog { .. } => CancelSlot::Evolog,
            Self::EvologPreview { .. } => CancelSlot::EvologPreview,
            Self::Conflicts => CancelSlot::Conflicts,
            Self::ConflictShow { .. } => CancelSlot::ConflictShow,
            Self::Agents => CancelSlot::Agents,
            Self::AgentShow { .. } => CancelSlot::AgentShow,
            Self::Verify => CancelSlot::Verify,
            Self::ProofShow { .. } => CancelSlot::ProofShow,
            Self::RehearsePlan => CancelSlot::RehearsePlan,
            Self::OpLog { .. } => CancelSlot::OpLog,
            Self::OpShow { .. } => CancelSlot::OpShow,
            Self::UndoDryRun { .. } => CancelSlot::UndoDryRun,
            Self::UndoConfirm { .. } => CancelSlot::UndoConfirm,
            Self::Workspaces => CancelSlot::Workspaces,
            Self::GitFetch { .. }
            | Self::Pull { dry_run: true, .. }
            | Self::GitPush { dry_run: true, .. } => CancelSlot::RemoteSync,
            Self::PrStatus => CancelSlot::PrStatus,
            Self::PrStackStatus => CancelSlot::PrStackStatus,
            Self::PrList { .. } => CancelSlot::PrList,
            Self::PrView { .. } => CancelSlot::PrDetail,
            Self::PrDiff { .. } => CancelSlot::PrDiff,
            Self::PrChecks { .. } => CancelSlot::PrChecks,
            Self::PrComments { .. } => CancelSlot::PrComments,
            Self::PrCheck { .. } => CancelSlot::PrCheck,
            Self::PrCreate { dry_run: true, .. }
            | Self::PrSync { dry_run: true }
            | Self::PrCheckout { dry_run: true, .. }
            | Self::PrReady { dry_run: true, .. }
            | Self::PrReview { dry_run: true, .. }
            | Self::PrReply { dry_run: true, .. }
            | Self::PrResolveThread { dry_run: true, .. }
            | Self::PrMerge { dry_run: true, .. } => CancelSlot::PrAction,
            Self::DescribePrefill
            | Self::BranchList { .. }
            | Self::LogRevsetFilter { .. }
            | Self::SwitchStatusCheck { .. }
            | Self::StashList { .. }
            | Self::AgentCompare { .. } => CancelSlot::ModalRead,
            Self::RestoreDryRun { .. }
            | Self::ResolveMarkResolvedDryRun { .. }
            | Self::ResolveTakeDryRun { .. }
            | Self::UndoOpDryRun
            | Self::RedoOpDryRun
            | Self::OpRestoreDryRun { .. }
            | Self::SwitchDryRun { .. }
            | Self::SquashDryRun { .. }
            | Self::RebaseDryRun { .. }
            | Self::AbandonDryRun { .. }
            | Self::MergeDryRun { .. }
            | Self::SplitDryRun { .. }
            | Self::RevertDryRun { .. }
            | Self::CleanDryRun { .. }
            | Self::StashPopDryRun { .. }
            | Self::StashApplyDryRun { .. }
            | Self::StashDropDryRun { .. }
            | Self::AgentRollback { dry_run: true, .. }
            | Self::AgentPromote { dry_run: true, .. }
            | Self::WorkspacePrune { dry_run: true } => CancelSlot::ModalDryRun,
            Self::GitColocate
            | Self::GitSync
            | Self::Pull { dry_run: false, .. }
            | Self::GitPush { dry_run: false, .. }
            | Self::PrCreate { dry_run: false, .. }
            | Self::PrSync { dry_run: false }
            | Self::PrCheckout { dry_run: false, .. }
            | Self::PrReady { dry_run: false, .. }
            | Self::PrReview { dry_run: false, .. }
            | Self::PrReply { dry_run: false, .. }
            | Self::PrResolveThread { dry_run: false, .. }
            | Self::PrMerge { dry_run: false, .. }
            | Self::Save { .. }
            | Self::Describe { .. }
            | Self::BranchCreate { .. }
            | Self::BranchDelete { .. }
            | Self::Switch { .. }
            | Self::Restore { .. }
            | Self::ResolveTake { .. }
            | Self::ResolveMarkResolved { .. }
            | Self::Squash { .. }
            | Self::Rebase { .. }
            | Self::Abandon { .. }
            | Self::UndoOp
            | Self::RedoOp
            | Self::OpRestore { .. }
            | Self::Merge { .. }
            | Self::Split { .. }
            | Self::Revert { .. }
            | Self::Clean { .. }
            | Self::StashPush { .. }
            | Self::StashPop { .. }
            | Self::StashApply { .. }
            | Self::StashDrop { .. }
            | Self::AgentClose { .. }
            | Self::AgentCheckpoint { .. }
            | Self::AgentRollback { dry_run: false, .. }
            | Self::AgentPromote { dry_run: false, .. }
            | Self::WorkspaceAdd { .. }
            | Self::WorkspaceRename { .. }
            | Self::WorkspaceRemove { .. }
            | Self::WorkspaceForget { .. }
            | Self::WorkspacePrune { dry_run: false }
            | Self::WorkspaceUpdateStale => CancelSlot::WriteMutation,
        }
    }
}

/// Request sent from the UI thread to the background worker pool.
#[derive(Debug, Clone)]
pub struct WorkerRequest {
    pub id: RequestId,
    pub kind: RequestKind,
}

/// Result payload returned by the background worker pool for a [`WorkerRequest`].
#[derive(Debug)]
pub enum WorkerPayload {
    Status(Result<StatusData, ClientError>),
    StatusPreview {
        path: String,
        result: Result<DiffData, ClientError>,
    },
    Log(Result<LogData, ClientError>),
    Diff {
        label: String,
        result: Result<DiffData, ClientError>,
    },
    Files(Result<FileListData, ClientError>),
    Blame(Result<BlameData, ClientError>),
    Evolog {
        target: String,
        result: Result<EvologData, ClientError>,
    },
    EvologPreview {
        revision: String,
        predecessor: Option<String>,
        result: Result<DiffData, ClientError>,
    },
    Conflicts(Result<ResolveListData, ClientError>),
    ConflictShow(Result<ResolveShowData, ClientError>),
    Agents(Result<AgentListData, ClientError>),
    AgentShow(Result<AgentShowData, ClientError>),
    Verify(Result<VerifyData, ClientError>),
    ProofShow(Result<ProofShowData, ClientError>),
    RehearsePlan(Result<RehearsePlanData, ClientError>),
    OpLog(Result<OpLogData, ClientError>),
    OpShow(Result<OpShowData, ClientError>),
    UndoDryRun {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    UndoConfirm {
        run_id: String,
        result: Result<UndoPlanData, ClientError>,
    },
    GitColocate(Result<GitColocateData, ClientError>),
    Workspaces(Result<WorkspaceListData, ClientError>),
    GitFetch(Result<GitFetchData, ClientError>),
    Pull {
        stack: bool,
        dry_run: bool,
        result: Result<PullData, ClientError>,
    },
    GitPush {
        dry_run: bool,
        force_with_lease: bool,
        result: Result<GitPushData, ClientError>,
    },
    GitSync(Result<GitSyncData, ClientError>),
    PrStatus(Result<PrStatusData, ClientError>),
    PrStackStatus(Result<PrStackStatusData, ClientError>),
    PrList(Result<PrListData, ClientError>),
    PrView(Result<PrViewData, ClientError>),
    PrChecks(Result<PrChecksData, ClientError>),
    PrComments(Result<PrCommentsData, ClientError>),
    PrCheck(Result<PrReadinessData, ClientError>),
    PrCreate {
        title: Option<String>,
        stack: bool,
        draft: bool,
        push: bool,
        dry_run: bool,
        result: Result<PrCreateData, ClientError>,
    },
    PrSync {
        dry_run: bool,
        result: Result<PrSyncData, ClientError>,
    },
    PrCheckout {
        number: u64,
        dry_run: bool,
        result: Result<PrCheckoutData, ClientError>,
    },
    PrReady {
        number: u64,
        undo: bool,
        dry_run: bool,
        result: Result<PrReadyData, ClientError>,
    },
    PrDiff(Result<PrDiffData, ClientError>),
    PrReview {
        params: PrReviewParams,
        dry_run: bool,
        result: Result<PrReviewData, ClientError>,
    },
    PrReply {
        params: PrReplyParams,
        dry_run: bool,
        result: Result<PrReplyData, ClientError>,
    },
    PrResolveThread {
        params: PrResolveThreadParams,
        dry_run: bool,
        result: Result<PrResolveThreadData, ClientError>,
    },
    PrMerge {
        params: PrMergeParams,
        dry_run: bool,
        result: Result<PrMergeData, ClientError>,
    },
    DescribePrefill(Result<LogData, ClientError>),
    BranchList {
        purpose: BranchListPurpose,
        result: Result<BranchListData, ClientError>,
    },
    LogRevsetFilter {
        revset: Option<String>,
        result: Result<LogData, ClientError>,
    },
    SwitchStatusCheck {
        target: String,
        result: Result<StatusData, ClientError>,
    },
    StashList {
        op: String,
        result: Result<StashListData, ClientError>,
    },
    RestoreDryRun {
        path: Option<String>,
        hunks: Vec<String>,
        expected_tree: Option<String>,
        result: Result<RestoreData, ClientError>,
    },
    ResolveMarkResolvedDryRun {
        path: String,
        result: Result<ResolveApplyData, ClientError>,
    },
    ResolveTakeDryRun {
        path: String,
        side: String,
        hunk: Option<usize>,
        result: Result<ResolveApplyData, ClientError>,
    },
    UndoOpDryRun(Result<UndoOpData, ClientError>),
    RedoOpDryRun(Result<RedoOpData, ClientError>),
    OpRestoreDryRun {
        op_id: String,
        result: Result<OpRestoreData, ClientError>,
    },
    SwitchDryRun {
        target: String,
        carry: bool,
        discard: bool,
        result: Result<SwitchData, ClientError>,
    },
    SquashDryRun {
        source: String,
        into: String,
        hunks: Vec<String>,
        expected_tree: Option<String>,
        result: Result<SquashData, ClientError>,
    },
    RebaseDryRun {
        revision: String,
        destination: String,
        result: Result<RebaseData, ClientError>,
    },
    AbandonDryRun {
        revision: String,
        short_change_id: String,
        result: Result<AbandonData, ClientError>,
    },
    MergeDryRun {
        revsets: Vec<String>,
        result: Result<MergeData, ClientError>,
    },
    SplitDryRun {
        options: SplitOptions,
        result: Result<SplitData, ClientError>,
    },
    RevertDryRun {
        revsets: Vec<String>,
        result: Result<RevertData, ClientError>,
    },
    CleanDryRun {
        ignored: bool,
        result: Result<CleanData, ClientError>,
    },
    StashPopDryRun {
        target: String,
        result: Result<StashApplyData, ClientError>,
    },
    StashApplyDryRun {
        target: String,
        result: Result<StashApplyData, ClientError>,
    },
    StashDropDryRun {
        target: String,
        result: Result<StashDropData, ClientError>,
    },
    Save(Result<SaveData, ClientError>),
    Describe(Result<DescribeData, ClientError>),
    BranchCreate(Result<BranchCreateData, ClientError>),
    BranchDelete(Result<BranchDeleteData, ClientError>),
    Switch {
        target: String,
        result: Result<SwitchData, ClientError>,
    },
    Restore {
        label: String,
        result: Result<RestoreData, ClientError>,
    },
    ResolveTake {
        path: String,
        side: String,
        hunk: Option<usize>,
        result: Result<ResolveApplyData, ClientError>,
    },
    ResolveMarkResolved {
        path: String,
        result: Result<ResolveApplyData, ClientError>,
    },
    Squash(Result<SquashData, ClientError>),
    Rebase {
        destination: String,
        result: Result<RebaseData, ClientError>,
    },
    Abandon(Result<AbandonData, ClientError>),
    UndoOp(Result<UndoOpData, ClientError>),
    RedoOp(Result<RedoOpData, ClientError>),
    OpRestore(Result<OpRestoreData, ClientError>),
    Merge {
        revsets: Vec<String>,
        result: Result<MergeData, ClientError>,
    },
    Split(Result<SplitData, ClientError>),
    Revert {
        revsets: Vec<String>,
        result: Result<RevertData, ClientError>,
    },
    Clean(Result<CleanData, ClientError>),
    StashPush(Result<StashPushData, ClientError>),
    StashPop(Result<StashApplyData, ClientError>),
    StashApply(Result<StashApplyData, ClientError>),
    StashDrop(Result<StashDropData, ClientError>),
    AgentClose(Result<AgentCloseData, ClientError>),
    AgentCheckpoint(Result<AgentCheckpointData, ClientError>),
    AgentRollback {
        run_id: String,
        checkpoint: Option<String>,
        to_start: bool,
        dry_run: bool,
        result: Result<AgentRollbackData, ClientError>,
    },
    AgentCompare {
        run_a: String,
        run_b: String,
        result: Result<AgentCompareData, ClientError>,
    },
    AgentPromote {
        run_id: String,
        save: bool,
        message: Option<String>,
        dry_run: bool,
        result: Result<AgentPromoteData, ClientError>,
    },
    WorkspaceAdd(Result<WorkspaceAddData, ClientError>),
    WorkspaceRename(Result<WorkspaceRenameData, ClientError>),
    WorkspaceRemove(Result<WorkspaceRemoveData, ClientError>),
    WorkspaceForget(Result<WorkspaceForgetData, ClientError>),
    WorkspacePrune {
        dry_run: bool,
        result: Result<WorkspacePruneData, ClientError>,
    },
    WorkspaceUpdateStale(Result<WorkspaceUpdateStaleData, ClientError>),
    /// Request was superseded or cancelled before completing.
    Skipped,
}
