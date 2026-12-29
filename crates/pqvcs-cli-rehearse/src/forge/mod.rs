//! Multi-forge adapter trait and shared types for pull/merge request workflows.
//!
//! Authentication and network transport are delegated exclusively to external
//! forge CLIs (`gh` via `ORD_GH`, `glab` via `ORD_GLAB`, `tea` via `ORD_TEA`,
//! `az` via `ORD_AZ`) with interactive prompts disabled. No HTTP client crate
//! or credential store is linked.

pub(crate) mod azure;
#[cfg(test)]
mod azure_tests;
#[cfg(test)]
mod failure_tests;
pub(crate) mod github;
pub(crate) mod gitlab;
pub(crate) mod gitlab_parse;
pub(crate) mod gitlab_reviews;
#[cfg(test)]
mod gitlab_tests;
pub(crate) mod parallel;
pub mod remote;
#[cfg(test)]
mod remote_tests;
pub(crate) mod reviews;
#[cfg(test)]
mod reviews_tests;
pub(crate) mod tea;
#[cfg(test)]
mod tea_tests;
#[cfg(test)]
mod thread_and_checks_tests;

pub(crate) use self::reviews::{
    derive_decision_from_reviews, InlineComment, InlineThread, ReviewEntry, ReviewFeedback,
    TopLevelComment,
};

use clap::ValueEnum;
use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

use crate::display::escape;
use crate::error::CliError;

const FORGE_JSON_OPTIONS: ParseOptions = ParseOptions {
    max_depth: 64,
    duplicate_keys: DuplicateKeyPolicy::Overwrite,
    surrogates: SurrogatePolicy::Decode,
    leading_zeros: LeadingZeroPolicy::Reject,
    numbers: NumberMode::AnyJsonNumber,
};

/// Parses one UTF-8 JSON document from forge CLI output (`gh`/`glab`).
pub(crate) fn parse_forge_json(input: &str) -> Result<JsonValue, CliError> {
    parse_with_options(input, FORGE_JSON_OPTIONS).map_err(|err| {
        CliError::Forge(format!(
            "invalid forge JSON at byte {}: {}",
            err.offset, err.message
        ))
    })
}

/// Supported Git hosting forges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ForgeKind {
    /// GitHub or GitHub Enterprise (`gh`).
    #[value(name = "github")]
    GitHub,
    /// GitLab or self-hosted GitLab (`glab`).
    #[value(name = "gitlab")]
    GitLab,
    /// Gitea (`tea`).
    #[value(name = "gitea")]
    Gitea,
    /// Forgejo / Codeberg (`tea`).
    #[value(name = "forgejo")]
    Forgejo,
    /// Azure DevOps Repos (`az`).
    #[value(name = "azure-devops", alias = "azdo")]
    AzureDevOps,
}

impl ForgeKind {
    /// Stable lowercase identifier for JSON output and CLI flags.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Gitea => "gitea",
            Self::Forgejo => "forgejo",
            Self::AzureDevOps => "azure-devops",
        }
    }

    /// Short uppercase label for human output (`PR` vs `MR`).
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::GitLab => "MR",
            Self::GitHub | Self::Gitea | Self::Forgejo | Self::AzureDevOps => "PR",
        }
    }
}

/// Capability descriptor advertising which optional workflows a forge adapter supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForgeCapabilities {
    pub checks: bool,
    pub reviews: bool,
    pub inline_comments: bool,
    pub thread_actions: bool,
    pub merge_queue: bool,
    pub draft_toggle: bool,
    pub diff: bool,
    pub edit: bool,
}

impl ForgeCapabilities {
    /// Full capability set supported by GitHub and GitLab adapters.
    pub(crate) const fn full() -> Self {
        Self {
            checks: true,
            reviews: true,
            inline_comments: true,
            thread_actions: true,
            merge_queue: true,
            draft_toggle: true,
            diff: true,
            edit: true,
        }
    }
}

/// Fails fast with a clear message when an adapter does not support `operation`.
pub(crate) fn require_capability(
    kind: ForgeKind,
    supported: bool,
    operation: &str,
) -> Result<(), CliError> {
    if supported {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "{operation} is not supported by the {} adapter",
            kind.as_str()
        )))
    }
}

/// Resolved target forge, optional host (for self-hosted instances), and
/// repository path (`owner/repo` on GitHub or `group/[sub/]project` on GitLab).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeTarget {
    /// Detected or explicitly selected forge.
    pub kind: ForgeKind,
    /// Optional non-default host (e.g. `ghe.corp.example` or `gitlab.corp.example`).
    pub host: Option<String>,
    /// Repository path (`owner/repo` or `group/subgroup/project`).
    pub repo: String,
}

impl ForgeTarget {
    /// Returns the `[HOST/]REPO` argument suitable for `--repo` on `gh` and `glab`.
    pub fn repo_arg(&self) -> String {
        match &self.host {
            Some(host) => format!("{host}/{}", self.repo),
            None => self.repo.clone(),
        }
    }

    /// Validates host and repository path before invoking an external forge CLI.
    pub(crate) fn validate(&self) -> Result<(), CliError> {
        if let Some(host) = &self.host {
            validate_host(host)?;
        }
        validate_repo_path(self.kind, &self.repo)
    }
}

/// Summary row for one pull/merge request returned by [`ForgeAdapter::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestSummary {
    /// Request number (GitHub PR number or GitLab MR IID).
    pub number: u64,
    /// Request title (may be empty if legacy TSV output omitted it).
    pub title: String,
    /// Request state (`OPEN`, `CLOSED`, `MERGED`, ...).
    pub state: String,
    /// Author login handle.
    pub author: String,
    /// Target / base branch name.
    pub base_ref: String,
    /// Source / head branch name.
    pub head_ref: String,
    /// Head commit object id (lowercase hex, empty if unavailable).
    pub head_oid: String,
    /// Canonical web URL of the request.
    pub url: String,
    /// Optional request description / body text when returned by the forge list query.
    pub body: Option<String>,
}

/// Optional filters for [`ForgeAdapter::list`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ListChangeRequestFilters {
    /// Filter by author login/handle.
    pub author: Option<String>,
    /// Filter by assignee login/handle.
    pub assignee: Option<String>,
    /// Filter by one or more labels.
    pub labels: Vec<String>,
    /// Filter by target / base branch name.
    pub base: Option<String>,
    /// Filter by source / head branch name.
    pub head: Option<String>,
    /// Filter to draft requests only.
    pub draft: bool,
    /// Free-text search query.
    pub search: Option<String>,
}

impl ListChangeRequestFilters {
    /// Validates all filter fields before invoking an external forge CLI.
    pub(crate) fn validate(&self) -> Result<(), CliError> {
        if let Some(author) = self.author.as_deref() {
            validate_handle(author, "author")?;
        }
        if let Some(assignee) = self.assignee.as_deref() {
            validate_handle(assignee, "assignee")?;
        }
        for label in &self.labels {
            validate_label_name(label)?;
        }
        if let Some(base) = self.base.as_deref() {
            validate_branch_name(base)?;
        }
        if let Some(head) = self.head.as_deref() {
            validate_branch_name(head)?;
        }
        if let Some(search) = self.search.as_deref() {
            validate_search_query(search)?;
        }
        Ok(())
    }
}

/// One CI check or pipeline status entry returned by [`ForgeAdapter::checks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckStatus {
    /// Check or pipeline job name.
    pub name: String,
    /// Raw or normalized status (`PASS`, `FAIL`, `PENDING`, `SKIPPED`, ...).
    pub state: String,
    /// Normalized category (`pass`, `fail`, `pending`, `skipping`, `cancel`, ...).
    pub bucket: String,
    /// Optional web URL for the check run or pipeline job.
    pub url: String,
    /// Optional forge job identifier (e.g. GitHub Actions job ID or GitLab job ID).
    pub job_id: Option<String>,
    /// Optional forge workflow run or pipeline identifier.
    pub run_id: Option<String>,
    /// Whether this check is required (when reported by the forge).
    pub required: Option<bool>,
}

/// Aggregated pull/merge request status returned by [`ForgeAdapter::status`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ForgeStatus {
    /// Open pull/merge request associated with the current branch, if any.
    pub current_branch: Option<ChangeRequestSummary>,
    /// Pull/merge requests created by the authenticated user.
    pub created_by_you: Vec<ChangeRequestSummary>,
    /// Pull/merge requests awaiting review from the authenticated user.
    pub review_requested: Vec<ChangeRequestSummary>,
}

/// Detailed metadata for one pull/merge request returned by [`ForgeAdapter::view`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequestView {
    /// Request number (GitHub PR number or GitLab MR IID).
    pub number: u64,
    /// Request title.
    pub title: String,
    /// Request state (`OPEN`, `CLOSED`, `MERGED`, ...).
    pub state: String,
    /// Author login handle (empty if unavailable).
    pub author: String,
    /// Target / base branch name.
    pub base_ref: String,
    /// Source / head branch name.
    pub head_ref: String,
    /// Head commit object id (lowercase hex).
    pub head_oid: String,
    /// Canonical web URL of the request.
    pub url: String,
    /// Request description / body text.
    pub body: String,
    /// Whether the request is marked as a draft / WIP.
    pub is_draft: bool,
}

/// Parameters for opening a new pull/merge request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CreateChangeRequest {
    /// Request title.
    pub title: String,
    /// Request description / body.
    pub body: String,
    /// Target / base branch name.
    pub base_ref: String,
    /// Source / head branch name.
    pub head_ref: String,
    /// Create as draft.
    pub draft: bool,
    /// Requested reviewer handles.
    pub reviewers: Vec<String>,
    /// Assignee handles.
    pub assignees: Vec<String>,
    /// Labels to attach.
    pub labels: Vec<String>,
    /// Optional milestone name or number.
    pub milestone: Option<String>,
    /// Open creation flow in the web browser.
    pub web: bool,
    /// Populate title/body from commit history.
    pub fill: bool,
}

/// Review decision for [`ForgeAdapter::review`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewAction {
    /// Approve the change request.
    Approve,
    /// Post a review comment without approving or requesting changes.
    Comment,
    /// Request changes on the change request.
    RequestChanges,
}

impl ReviewAction {
    /// Stable lowercase name for JSON output and display.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Comment => "comment",
            Self::RequestChanges => "request-changes",
        }
    }
}

/// Parameters for reviewing a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewRequest {
    /// Request number.
    pub number: u64,
    /// Review action.
    pub action: ReviewAction,
    /// Optional review body / comment.
    pub body: Option<String>,
    /// Optional repository-relative file path for an inline review comment.
    pub path: Option<String>,
    /// Optional 1-based line number for an inline review comment.
    pub line: Option<u64>,
    /// Optional inline review thread ID to reply to.
    pub reply_to: Option<String>,
    /// Optional inline review thread ID to mark resolved.
    pub resolve: Option<String>,
    /// Optional inline review thread ID to mark unresolved.
    pub unresolve: Option<String>,
}

/// Parameters for editing an existing pull/merge request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EditChangeRequest {
    /// Request number.
    pub number: u64,
    /// Optional new request title.
    pub title: Option<String>,
    /// Optional new request description / body.
    pub body: Option<String>,
    /// Optional new target / base branch name.
    pub base_ref: Option<String>,
    /// Labels to add.
    pub add_labels: Vec<String>,
    /// Labels to remove.
    pub remove_labels: Vec<String>,
    /// Reviewers to add.
    pub add_reviewers: Vec<String>,
    /// Reviewers to remove.
    pub remove_reviewers: Vec<String>,
    /// Assignees to add.
    pub add_assignees: Vec<String>,
    /// Assignees to remove.
    pub remove_assignees: Vec<String>,
    /// Optional milestone name or number.
    pub milestone: Option<String>,
    /// Open in web browser.
    pub web: bool,
}

/// Parameters for closing a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CloseChangeRequest {
    /// Request number.
    pub number: u64,
    /// Optional closing comment.
    pub comment: Option<String>,
    /// Delete the source/head branch after closing.
    pub delete_branch: bool,
}

/// Parameters for reopening a closed pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReopenChangeRequest {
    /// Request number.
    pub number: u64,
    /// Optional comment when reopening.
    pub comment: Option<String>,
}

/// Parameters for toggling draft / ready-for-review state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadyChangeRequest {
    /// Request number.
    pub number: u64,
    /// When true, convert back to draft instead of marking ready.
    pub undo: bool,
}

/// Merge strategy for [`ForgeAdapter::merge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum MergeMethod {
    /// Standard merge commit.
    #[default]
    Merge,
    /// Squash and merge.
    Squash,
    /// Rebase and merge.
    Rebase,
}

impl MergeMethod {
    /// Stable lowercase name for JSON output and display.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
        }
    }
}

/// Parameters for merging a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MergeRequestOptions {
    /// Request number.
    pub number: u64,
    /// Merge strategy.
    pub method: MergeMethod,
    /// Delete the source/head branch after merging.
    pub delete_branch: bool,
    /// Enable auto-merge when checks pass.
    pub auto: bool,
    /// Enqueue in the forge merge queue / merge train.
    pub queue: bool,
}

/// Parameters for replying to an existing inline review thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ThreadReplyRequest {
    /// Pull request or merge request number.
    pub number: u64,
    /// Stable forge thread or discussion identifier.
    pub thread_id: String,
    /// Reply body text.
    pub body: String,
}

/// Parameters for resolving or unresolving an inline review thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolveThreadRequest {
    /// Pull request or merge request number.
    pub number: u64,
    /// Stable forge thread or discussion identifier.
    pub thread_id: String,
    /// When true, mark the thread resolved; when false, mark it unresolved.
    pub resolved: bool,
}

/// Abstract forge operation for `--dry-run` command planning.
#[derive(Debug, Clone)]
pub(crate) enum PlannedForgeOp<'a> {
    /// Create a pull/merge request.
    Create(&'a CreateChangeRequest),
    /// Edit metadata (title, body, base, labels) on an existing pull/merge request.
    Edit(&'a EditChangeRequest),
    /// Check out a pull/merge request branch locally.
    Checkout {
        /// Request number.
        number: u64,
    },
    /// Close a pull/merge request.
    Close(&'a CloseChangeRequest),
    /// Reopen a closed pull/merge request.
    Reopen(&'a ReopenChangeRequest),
    /// Mark a pull/merge request ready for review (or convert back to draft).
    Ready(&'a ReadyChangeRequest),
    /// Submit a review on a pull/merge request.
    Review(&'a ReviewRequest),
    /// Reply to an existing inline review thread.
    ReplyThread(&'a ThreadReplyRequest),
    /// Resolve or unresolve an existing inline review thread.
    ResolveThread(&'a ResolveThreadRequest),
    /// Merge a pull/merge request.
    Merge(&'a MergeRequestOptions),
}

/// Multi-forge adapter trait abstracting pull/merge request operations across
/// GitHub (`gh`), GitLab (`glab`), Gitea/Forgejo (`tea`), and Azure DevOps (`az`).
pub(crate) trait ForgeAdapter: std::fmt::Debug + Send + Sync {
    /// Advertises optional workflows supported by this adapter.
    fn capabilities(&self) -> ForgeCapabilities;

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

    /// Checks out the source branch of a pull/merge request locally.
    fn checkout(&self, target: &ForgeTarget, number: u64) -> Result<(), CliError>;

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
    ) -> Result<ChangeRequestView, CliError>;

    /// Edits metadata (title, body, base branch, labels) of an existing change request.
    fn edit(
        &self,
        target: &ForgeTarget,
        request: &EditChangeRequest,
    ) -> Result<ChangeRequestView, CliError>;

    /// Closes an open change request.
    fn close(&self, target: &ForgeTarget, request: &CloseChangeRequest) -> Result<(), CliError>;

    /// Reopens a closed change request.
    fn reopen(&self, target: &ForgeTarget, request: &ReopenChangeRequest) -> Result<(), CliError>;

    /// Marks a draft change request ready for review (or converts back to draft).
    fn ready(&self, target: &ForgeTarget, request: &ReadyChangeRequest) -> Result<(), CliError>;

    /// Returns PR/MR status for the current branch and authenticated user.
    fn status(
        &self,
        target: &ForgeTarget,
        current_branch: Option<&str>,
    ) -> Result<ForgeStatus, CliError>;

    /// Submits a review (approve, comment, or request changes) on a change request.
    fn review(&self, target: &ForgeTarget, request: &ReviewRequest) -> Result<(), CliError>;

    /// Fetches normalized review decision, top-level reviews/comments, and inline diff threads.
    fn reviews(&self, target: &ForgeTarget, number: u64) -> Result<ReviewFeedback, CliError>;

    /// Posts a reply to an existing inline review thread.
    fn reply_thread(
        &self,
        target: &ForgeTarget,
        request: &ThreadReplyRequest,
    ) -> Result<(), CliError>;

    /// Marks an existing inline review thread resolved or unresolved.
    fn set_thread_resolved(
        &self,
        target: &ForgeTarget,
        request: &ResolveThreadRequest,
    ) -> Result<(), CliError>;

    /// Fetches failure logs for a single CI check or pipeline job.
    fn check_logs(&self, target: &ForgeTarget, check: &CheckStatus) -> Result<String, CliError>;

    /// Merges a change request.
    fn merge(&self, target: &ForgeTarget, options: &MergeRequestOptions) -> Result<(), CliError>;

    /// Returns the argv that would be executed for a mutating operation (used by `--dry-run`).
    fn plan_command(&self, target: &ForgeTarget, op: PlannedForgeOp<'_>) -> Vec<String>;
}

/// Constructs the [`ForgeAdapter`] implementation for `kind`.
pub(crate) fn adapter_for(kind: ForgeKind) -> Box<dyn ForgeAdapter> {
    match kind {
        ForgeKind::GitHub => Box::new(github::GitHubAdapter),
        ForgeKind::GitLab => Box::new(gitlab::GitLabAdapter),
        ForgeKind::Gitea | ForgeKind::Forgejo => Box::new(tea::TeaAdapter { kind }),
        ForgeKind::AzureDevOps => Box::new(azure::AzureDevOpsAdapter),
    }
}

/// Lists up to `limit` change requests in `state` (`open`, `closed`, `merged`, `all`).
pub fn list_change_requests(
    target: &ForgeTarget,
    state: &str,
    limit: usize,
) -> Result<Vec<ChangeRequestSummary>, CliError> {
    adapter_for(target.kind).list(target, state, limit, &ListChangeRequestFilters::default())
}

/// Fetches metadata for a single change request.
pub fn view_change_request(
    target: &ForgeTarget,
    number: u64,
) -> Result<ChangeRequestView, CliError> {
    adapter_for(target.kind).view(target, number)
}

/// Fetches the unified diff for a single change request.
pub fn diff_change_request(target: &ForgeTarget, number: u64) -> Result<String, CliError> {
    adapter_for(target.kind).diff(target, number)
}

/// Validates that a pull/merge request number is strictly positive.
pub fn validate_pr_number(number: u64) -> Result<(), CliError> {
    if number == 0 {
        return Err(CliError::Forge(
            "request number must be a positive integer".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a forge hostname (no leading `-`, no whitespace or slashes).
pub(crate) fn validate_host(host: &str) -> Result<(), CliError> {
    let ok = !host.is_empty()
        && !host.starts_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'));
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid forge host '{}'",
            escape(host.as_bytes())
        )))
    }
}

/// Validates a repository path for `kind` so the value cannot inject CLI flags.
///
/// - GitHub, Gitea, and Forgejo require two segments (`owner/repo`).
/// - GitLab accepts two or more segments (`group/project` or `group/subgroup/project`).
/// - Azure DevOps requires three segments (`org/project/repo`).
pub(crate) fn validate_repo_path(kind: ForgeKind, spec: &str) -> Result<(), CliError> {
    let segments: Vec<&str> = spec.split('/').collect();
    let valid_count = match kind {
        ForgeKind::GitHub | ForgeKind::Gitea | ForgeKind::Forgejo => segments.len() == 2,
        ForgeKind::GitLab => segments.len() >= 2,
        ForgeKind::AzureDevOps => segments.len() == 3,
    };
    let valid_segments = segments.iter().all(|part| {
        !part.is_empty()
            && !part.starts_with('-')
            && *part != "."
            && *part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    });
    if valid_count && valid_segments {
        Ok(())
    } else {
        let expected = match kind {
            ForgeKind::GitHub | ForgeKind::Gitea | ForgeKind::Forgejo => "OWNER/REPO",
            ForgeKind::GitLab => "GROUP/[SUBGROUP/]PROJECT",
            ForgeKind::AzureDevOps => "ORG/PROJECT/REPO",
        };
        Err(CliError::Forge(format!(
            "invalid {} repository '{}': expected {expected}",
            kind.as_str(),
            escape(spec.as_bytes())
        )))
    }
}

/// Validates a Git branch name before passing it to an external forge CLI.
pub(crate) fn validate_branch_name(branch: &str) -> Result<(), CliError> {
    let bad = branch.is_empty()
        || branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || branch.ends_with(".lock")
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.bytes().any(|b| {
            b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        });
    if bad {
        return Err(CliError::Forge(format!(
            "invalid branch name '{}'",
            escape(branch.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a Git remote name before passing it to `git`.
pub(crate) fn validate_remote_name(remote: &str) -> Result<(), CliError> {
    let ok = !remote.is_empty()
        && !remote.starts_with('-')
        && !remote.contains("..")
        && remote.bytes().all(|b| {
            b > 0x20 && b != 0x7f && !matches!(b, b'\\' | b'?' | b'*' | b'[' | b'~' | b'^')
        });
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid remote name '{}'",
            escape(remote.as_bytes())
        )))
    }
}

/// Validates the request state filter for `list`.
pub(crate) fn validate_list_state(state: &str) -> Result<(), CliError> {
    if matches!(state, "open" | "closed" | "merged" | "all") {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid state '{}': expected open, closed, merged, or all",
            escape(state.as_bytes())
        )))
    }
}

/// Validates a repository-relative file path for an inline review comment
/// to prevent flag injection and path traversal.
pub(crate) fn validate_review_path(path: &str) -> Result<(), CliError> {
    let bad = path.is_empty()
        || path.starts_with('-')
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if bad {
        return Err(CliError::Forge(format!(
            "invalid review file path '{}'",
            escape(path.as_bytes())
        )));
    }
    Ok(())
}

/// Validates that an inline review line number is strictly positive.
pub(crate) fn validate_line_number(line: u64) -> Result<(), CliError> {
    if line == 0 {
        return Err(CliError::Forge(
            "review line number must be a positive integer".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a forge label name to prevent flag injection.
pub(crate) fn validate_label_name(label: &str) -> Result<(), CliError> {
    let bad =
        label.is_empty() || label.starts_with('-') || label.bytes().any(|b| b < 0x20 || b == 0x7f);
    if bad {
        return Err(CliError::Forge(format!(
            "invalid label name '{}'",
            escape(label.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a forge user/team handle (e.g. `alice`, `@alice`, `org/team`).
pub(crate) fn validate_handle(handle: &str, field: &str) -> Result<(), CliError> {
    let bad = handle.is_empty()
        || handle.starts_with('-')
        || handle
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'"' | b'\''));
    if bad {
        return Err(CliError::Forge(format!(
            "invalid {field} '{}'",
            escape(handle.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a milestone name or identifier.
pub(crate) fn validate_milestone(milestone: &str) -> Result<(), CliError> {
    let bad = milestone.is_empty()
        || milestone.starts_with('-')
        || milestone.bytes().any(|b| b < 0x20 || b == 0x7f);
    if bad {
        return Err(CliError::Forge(format!(
            "invalid milestone '{}'",
            escape(milestone.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a list search query string.
pub(crate) fn validate_search_query(query: &str) -> Result<(), CliError> {
    let bad = query.trim().is_empty()
        || query.starts_with('-')
        || query.bytes().any(|b| b < 0x20 || b == 0x7f);
    if bad {
        return Err(CliError::Forge(format!(
            "invalid search query '{}'",
            escape(query.as_bytes())
        )));
    }
    Ok(())
}

/// Validates a forge review thread or discussion identifier to prevent CLI flag
/// or URL path injection.
pub(crate) fn validate_thread_id(id: &str) -> Result<(), CliError> {
    let ok = !id.is_empty()
        && id.len() <= 256
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'+' | b':'));
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid thread id '{}'",
            escape(id.as_bytes())
        )))
    }
}

/// Validates a positive numeric forge run or job identifier.
pub(crate) fn validate_numeric_id(kind: &str, id: &str) -> Result<(), CliError> {
    let ok = !id.is_empty()
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.bytes().any(|b| b != b'0');
    if ok {
        Ok(())
    } else {
        Err(CliError::Forge(format!(
            "invalid {kind} id '{}'",
            escape(id.as_bytes())
        )))
    }
}

/// Maximum number of raw stderr bytes preserved from a failed forge CLI invocation.
pub(crate) const MAX_FORGE_STDERR_BYTES: usize = 4096;

/// Formats a failed external forge CLI invocation (`gh`/`glab`), preserving the
/// exit status and bounded, control-escaped multi-line stderr.
pub(crate) fn format_forge_command_failure(
    tool: &str,
    status: std::process::ExitStatus,
    stderr: &[u8],
) -> CliError {
    let exit_desc = match status.code() {
        Some(code) => format!("exit status {code}"),
        None => "terminated by signal".to_owned(),
    };
    let truncated = stderr.len() > MAX_FORGE_STDERR_BYTES;
    let slice = stderr.get(..MAX_FORGE_STDERR_BYTES).unwrap_or(stderr);
    let mut lines = Vec::new();
    for raw_line in slice.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let trimmed = trim_ascii_spaces(line);
        if !trimmed.is_empty() {
            lines.push(escape(trimmed));
        }
    }
    let detail = if lines.is_empty() {
        "no error output".to_owned()
    } else if truncated {
        format!("{} ... (stderr truncated)", lines.join(" | "))
    } else {
        lines.join(" | ")
    };
    CliError::Forge(format!("{tool} failed ({exit_desc}): {detail}"))
}

fn trim_ascii_spaces(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |idx| idx.saturating_add(1));
    bytes.get(start..end).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repo_paths_and_rejects_flag_injection() {
        assert!(validate_repo_path(ForgeKind::GitHub, "Ordinality-Labs/ordinality").is_ok());
        assert!(validate_repo_path(ForgeKind::GitHub, "a/b/c").is_err());
        assert!(validate_repo_path(ForgeKind::GitHub, "--flag/repo").is_err());
        assert!(validate_repo_path(ForgeKind::GitHub, "owner/-repo").is_err());
        assert!(validate_repo_path(ForgeKind::GitHub, "owner/..").is_err());

        assert!(validate_repo_path(ForgeKind::GitLab, "group/project").is_ok());
        assert!(validate_repo_path(ForgeKind::GitLab, "group/sub/project").is_ok());
        assert!(validate_repo_path(ForgeKind::GitLab, "--flag/project").is_err());
        assert!(validate_repo_path(ForgeKind::GitLab, "group").is_err());
    }

    #[test]
    fn validates_branch_host_remote_and_number() {
        assert!(validate_branch_name("feat/stack-1").is_ok());
        assert!(validate_branch_name("main").is_ok());
        assert!(validate_branch_name("--base").is_err());
        assert!(validate_branch_name("feat..bad").is_err());
        assert!(validate_branch_name("feat bad").is_err());
        assert!(validate_branch_name("feat.lock").is_err());

        assert!(validate_host("github.com").is_ok());
        assert!(validate_host("gitlab.corp.example:8443").is_ok());
        assert!(validate_host("--evil").is_err());
        assert!(validate_host("host/path").is_err());

        assert!(validate_remote_name("origin").is_ok());
        assert!(validate_remote_name("--upload-pack=evil").is_err());

        assert!(validate_pr_number(0).is_err());
        assert!(validate_pr_number(42).is_ok());

        assert!(validate_review_path("src/main.rs").is_ok());
        assert!(validate_review_path("README.md").is_ok());
        assert!(validate_review_path("").is_err());
        assert!(validate_review_path("--evil").is_err());
        assert!(validate_review_path("/etc/passwd").is_err());
        assert!(validate_review_path("../secret").is_err());
        assert!(validate_review_path("src/../secret").is_err());
        assert!(validate_review_path("src\\main.rs").is_err());

        assert!(validate_line_number(0).is_err());
        assert!(validate_line_number(12).is_ok());

        assert!(validate_label_name("bug").is_ok());
        assert!(validate_label_name("needs review").is_ok());
        assert!(validate_label_name("").is_err());
        assert!(validate_label_name("--evil").is_err());
    }
}
