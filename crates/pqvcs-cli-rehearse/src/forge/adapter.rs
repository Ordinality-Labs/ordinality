//! Multi-forge adapter trait and factory dispatch.

use pqvcs_cli_runtime::RemoteActionApproval;

use crate::error::CliError;
use crate::forge::{
    azure, bitbucket, bitbucket_dc, github, gitlab, tea, ChangeRequestSummary, ChangeRequestView,
    CheckStatus, CloseChangeRequest, CreateChangeRequest, EditChangeRequest, ForgeCapabilities,
    ForgeKind, ForgeStatus, ForgeTarget, ListChangeRequestFilters, MergeOutcome,
    MergeRequestOptions, PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest,
    ResolveThreadRequest, ReviewFeedback, ReviewRequest, ThreadReplyRequest,
};

/// Multi-forge adapter trait abstracting pull/merge request operations across
/// GitHub (`gh`), GitLab (`glab`), Gitea/Forgejo (`tea`), and Azure DevOps (`az`).
pub(crate) trait ForgeAdapter: std::fmt::Debug + Send + Sync {
    /// Advertises optional workflows supported by this adapter for `target`.
    fn capabilities(&self, target: &ForgeTarget) -> ForgeCapabilities;

    /// Lists up to `limit` change requests in `state` (`open`, `closed`, `merged`, `all`).
    fn list(
        &self,
        target: &ForgeTarget,
        state: &str,
        limit: usize,
        filters: &ListChangeRequestFilters,
    ) -> Result<Vec<ChangeRequestSummary>, CliError>;

    /// Finds change requests matching `head_ref` in `state` (`open`, `closed`, `merged`, `all`).
    fn find_by_head(
        &self,
        target: &ForgeTarget,
        head_ref: &str,
        state: &str,
    ) -> Result<Vec<ChangeRequestSummary>, CliError>;

    /// Fetches metadata for a single change request.
    fn view(&self, target: &ForgeTarget, number: u64) -> Result<ChangeRequestView, CliError>;

    /// Fetches the unified diff for a single change request.
    fn diff(&self, target: &ForgeTarget, number: u64) -> Result<String, CliError>;

    /// Checks out the source branch of a pull/merge request locally (optionally in `working_dir`).
    fn checkout(
        &self,
        target: &ForgeTarget,
        number: u64,
        working_dir: Option<&std::path::Path>,
    ) -> Result<(), CliError>;

    /// Fetches CI check / pipeline statuses for a pull/merge request.
    fn checks(
        &self,
        target: &ForgeTarget,
        number: u64,
        required_only: bool,
    ) -> Result<Vec<CheckStatus>, CliError>;

    /// Creates a new change request and returns its metadata.
    fn create(
        &self,
        target: &ForgeTarget,
        request: &CreateChangeRequest,
        approval: &RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError>;

    /// Edits metadata (title, body, base branch, labels) of an existing change request.
    fn edit(
        &self,
        target: &ForgeTarget,
        request: &EditChangeRequest,
        approval: &RemoteActionApproval,
    ) -> Result<ChangeRequestView, CliError>;

    /// Closes an open change request.
    fn close(
        &self,
        target: &ForgeTarget,
        request: &CloseChangeRequest,
        approval: &RemoteActionApproval,
    ) -> Result<(), CliError>;

    /// Reopens a closed change request.
    fn reopen(
        &self,
        target: &ForgeTarget,
        request: &ReopenChangeRequest,
        approval: &RemoteActionApproval,
    ) -> Result<(), CliError>;

    /// Marks a draft change request ready for review (or converts back to draft).
    fn ready(
        &self,
        target: &ForgeTarget,
        request: &ReadyChangeRequest,
        approval: &RemoteActionApproval,
    ) -> Result<(), CliError>;

    /// Returns PR/MR status for the current branch and authenticated user.
    fn status(
        &self,
        target: &ForgeTarget,
        current_branch: Option<&str>,
    ) -> Result<ForgeStatus, CliError>;

    /// Submits a review (approve, comment, or request changes) on a change request.
    fn review(
        &self,
        target: &ForgeTarget,
        request: &ReviewRequest,
        approval: &RemoteActionApproval,
    ) -> Result<(), CliError>;

    /// Fetches normalized review decision, top-level reviews/comments, and inline diff threads.
    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError>;

    /// Posts a reply to an existing inline review thread.
    fn reply_thread(
        &self,
        target: &ForgeTarget,
        request: &ThreadReplyRequest,
        approval: &RemoteActionApproval,
    ) -> Result<(), CliError>;

    /// Marks an existing inline review thread resolved or unresolved.
    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
        approval: &RemoteActionApproval,
    ) -> Result<(), CliError>;

    /// Fetches failure logs for a single CI check or pipeline job.
    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError>;

    /// Merges (or enqueues / schedules auto-merge for) a change request.
    fn merge(
        &self,
        target: &ForgeTarget,
        options: &MergeRequestOptions,
        approval: &RemoteActionApproval,
    ) -> Result<MergeOutcome, CliError>;

    /// Returns the argv that would be executed for a mutating operation (used by `--dry-run`).
    fn plan_command(
        &self,
        target: &ForgeTarget,
        op: PlannedForgeOp<'_>,
    ) -> Result<Vec<String>, CliError>;
}

/// Constructs the [`ForgeAdapter`] implementation for `kind`.
pub(crate) fn adapter_for(kind: ForgeKind) -> Box<dyn ForgeAdapter> {
    match kind {
        ForgeKind::GitHub => Box::new(github::GitHubAdapter),
        ForgeKind::GitLab => Box::new(gitlab::GitLabAdapter),
        ForgeKind::Gitea | ForgeKind::Forgejo => Box::new(tea::TeaAdapter { kind }),
        ForgeKind::AzureDevOps => Box::new(azure::AzureDevOpsAdapter),
        ForgeKind::Bitbucket => Box::new(bitbucket::BitbucketCloudAdapter),
        ForgeKind::BitbucketDataCenter => Box::new(bitbucket_dc::BitbucketDataCenterAdapter),
    }
}
