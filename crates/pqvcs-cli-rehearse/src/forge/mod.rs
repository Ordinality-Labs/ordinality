//! Multi-forge adapter trait and shared types for pull/merge request workflows.
//!
//! Native synchronous HTTPS transport (`rustls` + `aws-lc-rs`) with deterministic
//! credential resolution (environment tokens -> `git credential fill`) is used by
//! default, with automatic fallback to external forge CLIs (`gh`/`ORD_GH`,
//! `glab`/`ORD_GLAB`, `tea`/`ORD_TEA`, `az`/`ORD_AZ`) when native credentials are
//! absent.

mod adapter;
pub(crate) mod auth;
pub(crate) mod azure;
pub(crate) mod azure_api;
pub(crate) mod azure_http;
pub(crate) mod azure_parse;
#[cfg(test)]
mod azure_tests;
#[cfg(test)]
mod batch_review_tests;
pub(crate) mod bitbucket;
pub(crate) mod bitbucket_dc;
mod bitbucket_dc_parse;
mod bitbucket_parse;
pub(crate) mod capabilities;
#[cfg(test)]
mod failure_tests;
pub(crate) mod gitea_http;
pub(crate) mod github;
pub(crate) mod gitlab;
mod gitlab_args;
pub(crate) mod gitlab_http;
pub(crate) mod gitlab_parse;
pub(crate) mod gitlab_reviews;
#[cfg(test)]
mod gitlab_tests;
pub(crate) mod http;
pub(crate) mod http_paginate;
#[cfg(test)]
mod http_pagination_tests;
pub(crate) mod http_proxy;
pub(crate) mod http_retry;
pub(crate) mod http_tls;
#[cfg(target_os = "windows")]
mod http_tls_windows;
#[cfg(test)]
mod http_transport_tests;
mod http_util;
mod http_wire;
#[cfg(test)]
mod native_http_bitbucket_tests;
#[cfg(test)]
mod native_http_tests;
pub(crate) mod parallel;
pub mod remote;
#[cfg(test)]
mod remote_tests;
pub(crate) mod reviews;
#[cfg(test)]
mod reviews_tests;
pub(crate) mod runner;
#[cfg(test)]
mod runner_tests;
pub(crate) mod tea;
mod tea_parse;
#[cfg(test)]
mod tea_tests;
#[cfg(test)]
mod thread_and_checks_tests;
pub(crate) mod validate;

pub(crate) use self::adapter::{adapter_for, ForgeAdapter};
pub(crate) use self::capabilities::{
    require_capability, require_planned_op_capability, ForgeCapabilities,
};
pub(crate) use self::reviews::{
    derive_decision_from_reviews, InlineComment, InlineThread, ReviewEntry, ReviewFeedback,
    TopLevelComment,
};
#[cfg(any(test, debug_assertions))]
pub use self::runner::test_hook;
pub use self::validate::validate_pr_number;
pub(crate) use self::validate::{
    validate_branch_name, validate_handle, validate_host, validate_label_name,
    validate_line_number, validate_list_state, validate_milestone, validate_numeric_id,
    validate_remote_name, validate_repo_path, validate_review_path, validate_search_query,
    validate_thread_id,
};

use pqvcs_kernel::json::{
    parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode, ParseOptions,
    SurrogatePolicy,
};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgeKind {
    /// GitHub or GitHub Enterprise.
    GitHub,
    /// GitLab or self-hosted GitLab.
    GitLab,
    /// Gitea.
    Gitea,
    /// Forgejo / Codeberg.
    Forgejo,
    /// Azure DevOps Repos.
    AzureDevOps,
    /// Bitbucket Cloud (`bitbucket.org`).
    Bitbucket,
    /// Bitbucket Data Center / Server.
    BitbucketDataCenter,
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
            Self::Bitbucket => "bitbucket",
            Self::BitbucketDataCenter => "bitbucket-dc",
        }
    }

    /// Short uppercase label for human output (`PR` vs `MR`).
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::GitLab => "MR",
            Self::GitHub
            | Self::Gitea
            | Self::Forgejo
            | Self::AzureDevOps
            | Self::Bitbucket
            | Self::BitbucketDataCenter => "PR",
        }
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

/// Behavioral options for client-side [`ChangeRequestSummary`] filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SummaryFilterOptions {
    /// Whether to filter by `base` client-side (skip when already sent as an API query parameter).
    pub(crate) check_base: bool,
    /// Whether to strip leading `@` characters from `author` before matching.
    pub(crate) strip_author_at: bool,
    /// Whether to search `title` and `body` separately instead of as a combined string.
    pub(crate) split_search_fields: bool,
}

impl SummaryFilterOptions {
    /// Standard client-side filtering used by Bitbucket Cloud, Bitbucket Data Center, and Gitea HTTP.
    pub(crate) const STANDARD: Self = Self {
        check_base: true,
        strip_author_at: false,
        split_search_fields: false,
    };

    /// Client-side filtering without a `base` branch check (used by GitHub HTTP).
    pub(crate) const WITHOUT_BASE: Self = Self {
        check_base: false,
        strip_author_at: false,
        split_search_fields: false,
    };

    /// Client-side filtering matching the `tea` CLI fallback.
    pub(crate) const TEA_CLI: Self = Self {
        check_base: true,
        strip_author_at: true,
        split_search_fields: true,
    };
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

    /// Filters `items` in place according to this filter set and backend-specific `options`.
    pub(crate) fn apply_to_summaries(
        &self,
        items: &mut Vec<ChangeRequestSummary>,
        options: SummaryFilterOptions,
    ) {
        let wanted_author = self.author.as_deref().map(|author| {
            if options.strip_author_at {
                author.trim_start_matches('@')
            } else {
                author
            }
        });
        let search_needle = self.search.as_deref().map(str::to_ascii_lowercase);
        items.retain(|item| {
            if let Some(author) = wanted_author
                && !item.author.eq_ignore_ascii_case(author)
            {
                return false;
            }
            if options.check_base
                && let Some(base) = self.base.as_deref()
                && item.base_ref != base
            {
                return false;
            }
            if let Some(head) = self.head.as_deref()
                && item.head_ref != head
            {
                return false;
            }
            if let Some(needle) = search_needle.as_deref() {
                let matched = if options.split_search_fields {
                    item.title.to_ascii_lowercase().contains(needle)
                        || item
                            .body
                            .as_deref()
                            .is_some_and(|b| b.to_ascii_lowercase().contains(needle))
                } else {
                    format!("{} {}", item.title, item.body.as_deref().unwrap_or(""))
                        .to_ascii_lowercase()
                        .contains(needle)
                };
                if !matched {
                    return false;
                }
            }
            true
        });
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

/// A single inline review comment attached to a repository file and 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewComment {
    /// Repository-relative file path.
    pub path: String,
    /// 1-based line number on the new/right side of the diff.
    pub line: u64,
    /// Inline comment body text.
    pub body: String,
}

/// Parameters for reviewing a pull/merge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewRequest {
    /// Request number.
    pub number: u64,
    /// Review action.
    pub action: ReviewAction,
    /// Optional top-level review summary body (or legacy inline comment body when
    /// `comments` is empty and `path`/`line` are set).
    pub body: Option<String>,
    /// Optional repository-relative file path for a legacy single inline review comment.
    pub path: Option<String>,
    /// Optional 1-based line number for a legacy single inline review comment.
    pub line: Option<u64>,
    /// Inline review comments submitted as part of this review.
    pub comments: Vec<ReviewComment>,
    /// Optional inline review thread ID to reply to.
    pub reply_to: Option<String>,
    /// Optional inline review thread ID to mark resolved.
    pub resolve: Option<String>,
    /// Optional inline review thread ID to mark unresolved.
    pub unresolve: Option<String>,
}

pub(crate) use self::http_util::with_partial_review_context;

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

#[cfg(test)]
mod tests;

mod cli_args;
