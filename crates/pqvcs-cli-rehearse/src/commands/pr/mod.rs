//! Top-level `ord pr` command: multi-forge pull request and merge request
//! workflows (`check`, `list`, `view`, `comments`, `create`, `sync`, `checkout`,
//! `checks`, `edit`, `close`, `reopen`, `ready`, `diff`, `status`, `review`, `merge`).
//!
//! All network transport and authentication are delegated to `gh` (`ORD_GH`)
//! and `glab` (`ORD_GLAB`) subprocesses through [`crate::forge::ForgeAdapter`].
//! Repository locks are always released before invoking external forge CLIs.

pub(crate) mod checks;
#[cfg(test)]
mod checks_watch;
#[cfg(test)]
mod checks_watch_tests;
mod comments;
mod create;
mod lifecycle;
mod proof;
mod render;
#[cfg(test)]
mod render_tests;
mod resolve;
#[cfg(test)]
mod resolve_tests;
mod stack;
mod stack_merge;
#[cfg(test)]
mod stack_ops_tests;
mod stack_status;
#[cfg(test)]
mod stack_tests;
mod sync;
mod sync_render;
mod templates;
#[cfg(test)]
mod templates_tests;
mod threads;

use std::fmt::Write as _;
use std::path::PathBuf;

use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand};

pub use self::checks::PrChecksArgs;
pub use self::comments::PrCommentsArgs;
pub use self::lifecycle::{
    PrCheckoutArgs, PrCloseArgs, PrDiffArgs, PrEditArgs, PrReadyArgs, PrReopenArgs, PrStatusArgs,
};
pub use self::proof::{check_proof_for_branch, ProofCheckOutcome};
pub use self::stack::{
    branch_revision_and_description, collect_ordered_stack, collect_ordered_stack_without_git,
    git_rev_parse_head,
};
pub use self::sync::PrSyncArgs;
pub use self::threads::{PrReplyArgs, PrResolveThreadArgs};
use pqvcs_cli_engine::commands::diff_core::render::{render_unified_patch_styled, PatchRenderMode};

use self::render::{
    escape_command, sanitize_multiline, style_branch, style_pr_id, style_pr_id_padded,
    style_refs_left, style_request_state, style_state_badge,
};
use self::resolve::resolve_pr_number;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::forge::remote::{resolve_explicit_target, resolve_from_git, ForgeOverrides};
use crate::forge::{
    adapter_for, require_capability, validate_line_number, validate_list_state,
    validate_review_path, validate_thread_id, ChangeRequestSummary, ForgeKind, ForgeTarget,
    ListChangeRequestFilters, MergeMethod, MergeRequestOptions, PlannedForgeOp, ReviewAction,
    ReviewRequest,
};
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::repo::LockMode;

const DEFAULT_LIST_LIMIT: usize = 30;
const MAX_LIST_LIMIT: usize = 1000;

/// Subcommands of `ord pr`.
#[derive(Debug, Subcommand)]
pub enum PrCommand {
    /// Run local read-only readiness checks (verify, provenance, rehearsal, proof).
    Check(PrCheckArgs),
    /// List pull requests or merge requests on the detected forge.
    List(PrListArgs),
    /// View metadata and diff for a pull request or merge request.
    View(PrViewArgs),
    /// Inspect review decisions, top-level comments, and inline review threads.
    Comments(PrCommentsArgs),
    /// Create a single or stacked pull request / merge request.
    Create(PrCreateArgs),
    /// Sync a local PR/MR stack after upstream merges (fetch, prune, rebase, push, retarget).
    Sync(PrSyncArgs),
    /// Check out a pull request or merge request branch locally.
    Checkout(PrCheckoutArgs),
    /// Show CI check or pipeline statuses for a pull request or merge request.
    Checks(PrChecksArgs),
    /// Edit title, body, base branch, or labels on a pull request or merge request.
    Edit(PrEditArgs),
    /// Close an open pull request or merge request.
    Close(PrCloseArgs),
    /// Reopen a closed pull request or merge request.
    Reopen(PrReopenArgs),
    /// Mark a draft pull request or merge request ready for review (or convert back to draft).
    Ready(PrReadyArgs),
    /// Print the unified diff for a pull request or merge request.
    Diff(PrDiffArgs),
    /// Show pull/merge request status for the current branch and authenticated user.
    Status(PrStatusArgs),
    /// Submit a review (approve, comment, request changes, or inline comment) on a request.
    Review(PrReviewArgs),
    /// Reply to an existing inline review thread.
    Reply(PrReplyArgs),
    /// Resolve or unresolve an existing inline review thread.
    ResolveThread(PrResolveThreadArgs),
    /// Merge a pull request or merge request.
    Merge(PrMergeArgs),
}

/// Arguments of `ord pr check`.
#[derive(Debug, Clone, Args)]
pub struct PrCheckArgs {
    /// Source / head branch to check (defaults to the current branch; conflicts with `--stack`).
    #[arg(long, value_name = "BRANCH", conflicts_with = "stack")]
    pub head: Option<String>,
    /// Check every branch in the local branch stack in topological order.
    #[arg(long)]
    pub stack: bool,
    /// Target / base branch (defaults to remote trunk or `main`).
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,
    /// Also rehearse pairwise merges against sibling candidate revision(s). May be repeated.
    #[arg(long = "against", value_name = "REV")]
    pub against: Vec<String>,
    /// Compare the branch revisions against an older revset using `Change_ID`-aware range-diff.
    #[arg(long, value_name = "OLD_REVSET", conflicts_with = "predecessors")]
    pub compare: Option<String>,
    /// Summarize inter-revision changes against each revision's first predecessor.
    #[arg(long, conflicts_with = "compare")]
    pub predecessors: bool,
    /// Fail readiness (`blocked`) if no verified offline `.ocp` proof bundle is present.
    #[arg(long)]
    pub require_proof: bool,
    /// Explicit path to an `.ocp` proof bundle to verify offline.
    #[arg(long, value_name = "PATH")]
    pub proof: Option<PathBuf>,
    /// Stop rehearsal with `incomplete` after this many MiB of new in-memory overlay objects.
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = crate::rehearse::capped::DEFAULT_CAP_BYTES >> 20,
        value_parser = clap::value_parser!(u32).range(1..=65536).map(u64::from)
    )]
    pub overlay_cap_mib: u64,
    /// Override the Git remote name used when resolving the default trunk branch.
    #[arg(long, value_name = "REMOTE")]
    pub remote: Option<String>,
    /// Fail readiness (`blocked`) if any human signer or agent delegator in `base..head` is untrusted or revoked.
    #[arg(long)]
    pub require_trusted: bool,
    /// Fail readiness (`blocked`) if any human signer or agent delegator in `base..head` is revoked.
    #[arg(long)]
    pub fail_on_revoked: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    #[arg(long)]
    pub local_trust_only: bool,
}

/// Shared forge override flags for self-hosted and multi-forge instances.
#[derive(Debug, Clone, Default, Args)]
pub struct ForgeOverrideArgs {
    /// Override the detected forge (`github`, `gitlab`, `gitea`, `forgejo`, or `azure-devops`).
    #[arg(long, value_enum)]
    pub forge: Option<ForgeKind>,
    /// Override the Git remote used to detect the forge repository.
    #[arg(long, value_name = "REMOTE")]
    pub remote: Option<String>,
    /// Override the forge repository (`OWNER/REPO`, `GROUP/SUB/PROJECT`, or `HOST/OWNER/REPO`).
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
}

impl ForgeOverrideArgs {
    /// Converts CLI override flags into [`ForgeOverrides`].
    pub fn to_overrides(&self) -> ForgeOverrides {
        ForgeOverrides {
            forge: self.forge,
            remote: self.remote.clone(),
            repo: self.repo.clone(),
        }
    }
}

/// Arguments of `ord pr list`.
#[derive(Debug, Args)]
pub struct PrListArgs {
    /// Filter by request state (`open`, `closed`, `merged`, `all`).
    #[arg(long, default_value = "open", value_name = "STATE")]
    pub state: String,
    /// Maximum number of requests to list (default 30, maximum 1000).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_LIST_LIMIT,
        value_parser = clap::value_parser!(u16).range(1..=1000).map(usize::from)
    )]
    pub limit: usize,
    /// Filter by author login/handle.
    #[arg(long, value_name = "USER")]
    pub author: Option<String>,
    /// Filter by assignee login/handle.
    #[arg(long, value_name = "USER")]
    pub assignee: Option<String>,
    /// Filter by label (may be repeated).
    #[arg(long = "label", value_name = "LABEL")]
    pub labels: Vec<String>,
    /// Filter by target / base branch name.
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,
    /// Filter by source / head branch name.
    #[arg(long, value_name = "BRANCH")]
    pub head: Option<String>,
    /// Filter to draft requests only.
    #[arg(long)]
    pub draft: bool,
    /// Filter using a free-text search query.
    #[arg(long, value_name = "QUERY")]
    pub search: Option<String>,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr view`.
#[derive(Debug, Args)]
pub struct PrViewArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
    /// Show only metadata without fetching the unified diff.
    #[arg(long)]
    pub no_diff: bool,
    /// Include review decision, top-level comments, and inline review threads.
    #[arg(long)]
    pub comments: bool,
    /// Show only unresolved inline review threads (requires `--comments`).
    #[arg(long, requires = "comments")]
    pub unresolved: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr create`.
#[derive(Debug, Args)]
pub struct PrCreateArgs {
    /// Request title (defaults to the revision description first line or branch name).
    #[arg(short = 't', long, value_name = "TITLE")]
    pub title: Option<String>,
    /// Request description body.
    #[arg(short = 'b', long, value_name = "BODY")]
    pub body: Option<String>,
    /// Target / base branch (defaults to remote trunk, or parent branch under `--stack`).
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,
    /// Source / head branch (defaults to the current Git branch; conflicts with `--stack`).
    #[arg(long, value_name = "BRANCH", conflicts_with = "stack")]
    pub head: Option<String>,
    /// Open or update linked requests for the entire local branch stack in topological order.
    #[arg(long)]
    pub stack: bool,
    /// Push unpushed branch(es) to the remote before opening requests.
    #[arg(long)]
    pub push: bool,
    /// Open the request(s) as draft.
    #[arg(long)]
    pub draft: bool,
    /// Request review from user(s) or team(s) (may be repeated).
    #[arg(short = 'r', long = "reviewer", value_name = "USER")]
    pub reviewers: Vec<String>,
    /// Assign user(s) to the request (may be repeated).
    #[arg(short = 'a', long = "assignee", value_name = "USER")]
    pub assignees: Vec<String>,
    /// Add label(s) to the request (may be repeated).
    #[arg(short = 'l', long = "label", value_name = "LABEL")]
    pub labels: Vec<String>,
    /// Associate the request with a milestone.
    #[arg(short = 'm', long = "milestone", value_name = "MILESTONE")]
    pub milestone: Option<String>,
    /// Open the pull/merge request creation flow in the web browser.
    #[arg(short = 'w', long)]
    pub web: bool,
    /// Populate title and body from commit history.
    #[arg(short = 'f', long)]
    pub fill: bool,
    /// Attach a verified `.ocp` proof receipt summary and digest to the request description.
    #[arg(long)]
    pub attach_proof: bool,
    /// Explicit path to an `.ocp` proof bundle (implies `--attach-proof`).
    #[arg(long, value_name = "PATH")]
    pub proof: Option<PathBuf>,
    /// Run local readiness checks (`ord pr check`) before pushing or contacting the forge.
    #[arg(long)]
    pub check: bool,
    /// Print the planned forge operations without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr review`.
#[derive(Debug, Args)]
pub struct PrReviewArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
    /// Approve the request.
    #[arg(long, conflicts_with = "request_changes")]
    pub approve: bool,
    /// Request changes on the request.
    #[arg(long, conflicts_with = "approve")]
    pub request_changes: bool,
    /// Leave a review comment without approving or requesting changes.
    #[arg(long, conflicts_with_all = ["approve", "request_changes"])]
    pub comment: bool,
    /// Review comment body.
    #[arg(short = 'b', long, value_name = "TEXT")]
    pub body: Option<String>,
    /// Repository-relative file path for an inline review comment (requires `--line`).
    #[arg(long, alias = "file", value_name = "PATH", requires = "line")]
    pub path: Option<String>,
    /// 1-based line number for an inline review comment (requires `--path`).
    #[arg(long, value_name = "LINE", requires = "path")]
    pub line: Option<u64>,
    /// Reply to an inline review thread by its thread ID (requires `--body`).
    #[arg(long = "reply-to", value_name = "THREAD_ID")]
    pub reply_to: Option<String>,
    /// Mark an inline review thread resolved (defaults to `--reply-to` ID if omitted).
    #[arg(
        long,
        value_name = "THREAD_ID",
        num_args = 0..=1,
        default_missing_value = "",
        conflicts_with = "unresolve"
    )]
    pub resolve: Option<String>,
    /// Mark an inline review thread unresolved (defaults to `--reply-to` ID if omitted).
    #[arg(
        long,
        value_name = "THREAD_ID",
        num_args = 0..=1,
        default_missing_value = "",
        conflicts_with = "resolve"
    )]
    pub unresolve: Option<String>,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr merge`.
#[derive(Debug, Args)]
pub struct PrMergeArgs {
    /// Pull request or merge request number (inferred from current branch when omitted; conflicts with `--stack`).
    #[arg(value_name = "NUMBER", conflicts_with = "stack")]
    pub number: Option<u64>,
    /// Merge ready pull/merge requests in the local branch stack bottom-to-top.
    #[arg(long, conflicts_with = "number")]
    pub stack: bool,
    /// Stop merging the stack after this branch name or PR/MR number (requires `--stack`).
    #[arg(
        long,
        alias = "up-to",
        value_name = "BRANCH|NUMBER",
        requires = "stack"
    )]
    pub upto: Option<String>,
    /// Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`).
    #[arg(long, value_name = "BRANCH", requires = "stack")]
    pub base: Option<String>,
    /// Skip CI check / pipeline preflight validation during `--stack` merge (requires `--stack`).
    #[arg(long, requires = "stack")]
    pub skip_checks: bool,
    /// Create a merge commit (default).
    #[arg(long, conflicts_with_all = ["squash", "rebase"])]
    pub merge: bool,
    /// Squash commits when merging.
    #[arg(long, conflicts_with_all = ["merge", "rebase"])]
    pub squash: bool,
    /// Rebase commits when merging.
    #[arg(long, conflicts_with_all = ["merge", "squash"])]
    pub rebase: bool,
    /// Delete the source/head branch after merging.
    #[arg(long)]
    pub delete_branch: bool,
    /// Enable auto-merge once checks pass.
    #[arg(long)]
    pub auto: bool,
    /// Enqueue the request in the forge merge queue / merge train.
    #[arg(long)]
    pub queue: bool,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Dispatches an `ord pr` subcommand.
pub fn pr(command: &PrCommand, ctx: &RunContext) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    match command {
        PrCommand::Check(_) => Err(CliError::Forge(
            "pr check must be invoked through the ord CLI orchestrator".to_owned(),
        )),
        PrCommand::List(args) => list(args, ctx),
        PrCommand::View(args) => view(args, ctx),
        PrCommand::Comments(args) => comments::comments(args, ctx),
        PrCommand::Create(args) => create::create(args, ctx),
        PrCommand::Sync(args) => sync::sync(args, ctx),
        PrCommand::Checkout(args) => lifecycle::checkout(args, ctx),
        PrCommand::Checks(args) => checks::checks(args, ctx),
        PrCommand::Edit(args) => lifecycle::edit(args, ctx),
        PrCommand::Close(args) => lifecycle::close(args, ctx),
        PrCommand::Reopen(args) => lifecycle::reopen(args, ctx),
        PrCommand::Ready(args) => lifecycle::ready(args, ctx),
        PrCommand::Diff(args) => lifecycle::diff(args, ctx),
        PrCommand::Status(args) => lifecycle::status(args, ctx),
        PrCommand::Review(args) => review(args, ctx),
        PrCommand::Reply(args) => threads::reply(args, ctx),
        PrCommand::ResolveThread(args) => threads::resolve_thread(args, ctx),
        PrCommand::Merge(args) => merge(args, ctx),
    }
}

/// Resolves a [`ForgeTarget`] from explicit overrides or the colocated Git remote,
/// releasing any Ordinality repository lock before returning.
pub fn resolve_target_releasing_lock(
    ctx: &RunContext,
    overrides: &ForgeOverrides,
) -> Result<(ForgeTarget, Option<String>), CliError> {
    if let Some(target) = resolve_explicit_target(overrides)? {
        return Ok((target, overrides.remote.clone()));
    }
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::Forge(
            "repository is not colocated with Git; pass --forge and --repo explicitly or run 'ord git colocate'"
                .to_owned(),
        ));
    }
    let git = Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let resolved = resolve_from_git(&git, overrides)?;
    drop(repo);
    Ok(resolved)
}

fn list(args: &PrListArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_list_state(&args.state)?;
    let filters = ListChangeRequestFilters {
        author: args.author.clone(),
        assignee: args.assignee.clone(),
        labels: args.labels.clone(),
        base: args.base.clone(),
        head: args.head.clone(),
        draft: args.draft,
        search: args.search.clone(),
    };
    filters.validate()?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let limit = args.limit.clamp(1, MAX_LIST_LIMIT);
    let items = adapter.list(&target, &args.state, limit, &filters)?;

    if ctx.is_json() {
        let requests = items.iter().map(summary_to_json).collect::<Vec<_>>();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("state", Json::text(&args.state)),
            ("requests", Json::Array(requests)),
        ]);
        ctx.print_stdout(&json::success("pr list", data))
    } else {
        let style = ctx.presentation().style();
        let mut out = String::new();
        if items.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                style.dim(&format!(
                    "No {} {}s found in {}.",
                    escape(args.state.as_bytes()),
                    target.kind.short_label(),
                    escape(target.repo_arg().as_bytes())
                ))
            );
        } else {
            for item in &items {
                let id = style_pr_id_padded(style, target.kind.short_label(), item.number);
                let badge = style_state_badge(style, &item.state, false);
                let title = escape(item.title.as_bytes());
                let refs = if !item.base_ref.is_empty() && !item.head_ref.is_empty() {
                    format!(
                        " ({})",
                        style_refs_left(style, &item.base_ref, &item.head_ref)
                    )
                } else if !item.head_ref.is_empty() {
                    format!(" ({})", style_branch(style, &item.head_ref))
                } else {
                    String::new()
                };
                let _ = writeln!(out, "{id} {badge} {title}{refs}");
            }
        }
        ctx.print_paged(&out)
    }
}

fn view(args: &PrViewArgs, ctx: &RunContext) -> Result<(), CliError> {
    view_with_command_name(args, ctx, "pr view")
}

pub(super) fn view_with_command_name(
    args: &PrViewArgs,
    ctx: &RunContext,
    command_name: &str,
) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let item = adapter.view(&target, number)?;
    let diff = if args.no_diff {
        None
    } else if adapter.capabilities().diff {
        Some(adapter.diff(&target, number)?)
    } else {
        None
    };
    let reviews = if args.comments {
        Some(adapter.reviews(&target, number)?)
    } else {
        None
    };

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(item.number)),
            ("title", Json::text(&item.title)),
            ("state", Json::text(&item.state)),
            ("author", Json::text(&item.author)),
            ("base_ref", Json::text(&item.base_ref)),
            ("head_ref", Json::text(&item.head_ref)),
            ("head_oid", Json::text(&item.head_oid)),
            ("url", Json::text(&item.url)),
            ("body", Json::text(&item.body)),
            ("draft", Json::Bool(item.is_draft)),
            ("diff", diff.as_deref().map_or(Json::Null, Json::text)),
        ];
        if let Some(ref feedback) = reviews {
            fields.extend(comments::reviews_json_fields(feedback, args.unresolved));
        }
        ctx.print_stdout(&json::success(command_name, Json::Object(fields)))
    } else {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!(
                "{} #{}: {}",
                target.kind.short_label(),
                item.number,
                escape(item.title.as_bytes())
            ))
        );
        let _ = writeln!(out, "{}  {}", style.dim("Forge:"), target.kind.as_str());
        let _ = writeln!(
            out,
            "{}   {}",
            style.dim("Repo:"),
            escape(target.repo_arg().as_bytes())
        );
        let _ = writeln!(
            out,
            "{}  {}",
            style.dim("State:"),
            style_request_state(style, &item.state, item.is_draft)
        );
        if !item.author.is_empty() {
            let _ = writeln!(
                out,
                "{} {}",
                style.dim("Author:"),
                escape(item.author.as_bytes())
            );
        }
        let _ = writeln!(
            out,
            "{}   {}",
            style.dim("Refs:"),
            style_refs_left(style, &item.base_ref, &item.head_ref)
        );
        if !item.head_oid.is_empty() {
            let _ = writeln!(
                out,
                "{}   {}",
                style.dim("Head:"),
                style.revision_id_unique(&escape(item.head_oid.as_bytes()))
            );
        }
        if !item.url.is_empty() {
            let _ = writeln!(
                out,
                "{}    {}",
                style.dim("URL:"),
                style.dim(&escape(item.url.as_bytes()))
            );
        }
        if !item.body.trim().is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", sanitize_multiline(item.body.trim_end()));
        }
        if let Some(ref feedback) = reviews {
            let _ = writeln!(out);
            comments::append_reviews_human(&mut out, feedback, args.unresolved, style);
        }
        if let Some(ref patch) = diff
            && !patch.is_empty()
        {
            let _ = writeln!(out);
            let mode = PatchRenderMode::from_context(ctx);
            render_unified_patch_styled(&mut out, patch, style, mode);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        ctx.print_paged(&out)
    }
}

pub(super) fn run_approved_git_push(
    git: &Git,
    args: &[&std::ffi::OsStr],
    _approval: &pqvcs_cli_runtime::RemoteActionApproval,
) -> Result<Vec<u8>, CliError> {
    git.run(args, b"")
}

fn review(args: &PrReviewArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(path) = args.path.as_deref() {
        validate_review_path(path)?;
    }
    if let Some(line) = args.line {
        validate_line_number(line)?;
    }
    let reply_to = args.reply_to.clone();
    let resolve = match args.resolve.as_deref() {
        Some("") => Some(reply_to.clone().ok_or_else(|| {
            CliError::Forge(
                "--resolve requires a <THREAD_ID> unless paired with --reply-to <THREAD_ID>"
                    .to_owned(),
            )
        })?),
        Some(id) => Some(id.to_owned()),
        None => None,
    };
    let unresolve = match args.unresolve.as_deref() {
        Some("") => Some(reply_to.clone().ok_or_else(|| {
            CliError::Forge(
                "--unresolve requires a <THREAD_ID> unless paired with --reply-to <THREAD_ID>"
                    .to_owned(),
            )
        })?),
        Some(id) => Some(id.to_owned()),
        None => None,
    };
    if let Some(id) = reply_to.as_deref() {
        validate_thread_id(id)?;
        if args.body.as_deref().is_none_or(|b| b.trim().is_empty()) {
            return Err(CliError::Forge(
                "--reply-to requires a non-empty --body <TEXT>".to_owned(),
            ));
        }
    }
    if let Some(id) = resolve.as_deref() {
        validate_thread_id(id)?;
    }
    if let Some(id) = unresolve.as_deref() {
        validate_thread_id(id)?;
    }

    let is_thread_action = reply_to.is_some() || resolve.is_some() || unresolve.is_some();
    let is_inline = args.path.is_some() || args.line.is_some();
    if is_inline && args.body.as_deref().is_none_or(|b| b.trim().is_empty()) {
        return Err(CliError::Forge(
            "inline review comments (--path/--line) require a non-empty --body <TEXT>".to_owned(),
        ));
    }
    let action = if args.approve {
        ReviewAction::Approve
    } else if args.request_changes {
        ReviewAction::RequestChanges
    } else if args.comment
        || is_inline
        || is_thread_action
        || args.body.as_deref().is_some_and(|b| !b.is_empty())
    {
        ReviewAction::Comment
    } else {
        return Err(CliError::Forge(
            "specify one of --approve, --request-changes, --comment, --body <TEXT>, --reply-to, --resolve, or --unresolve".to_owned(),
        ));
    };
    if action == ReviewAction::Comment
        && !is_thread_action
        && args.body.as_deref().is_none_or(|b| b.trim().is_empty())
    {
        return Err(CliError::Forge(
            "--comment requires a non-empty --body <TEXT>".to_owned(),
        ));
    }

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    if is_inline {
        require_capability(
            target.kind,
            adapter.capabilities().inline_comments,
            "inline review comments",
        )?;
    }
    if is_thread_action {
        require_capability(
            target.kind,
            adapter.capabilities().thread_actions,
            "review thread actions",
        )?;
    }
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = ReviewRequest {
        number,
        action,
        body: args.body.clone(),
        path: args.path.clone(),
        line: args.line,
        reply_to: reply_to.clone(),
        resolve: resolve.clone(),
        unresolve: unresolve.clone(),
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Review(&request));

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} ({}) in {} [{}]",
            target.kind.short_label(),
            number,
            action.as_str(),
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr review", &summary)?;
        adapter.review(&target, &request, &approval)?;
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(number)),
            ("action", Json::text(action.as_str())),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if let Some(path) = &args.path {
            fields.push(("path", Json::text(path)));
        }
        if let Some(line) = args.line {
            fields.push(("line", Json::Number(line)));
        }
        if let Some(id) = &reply_to {
            fields.push(("reply_to", Json::text(id)));
        }
        if let Some(id) = &resolve {
            fields.push(("resolve", Json::text(id)));
        }
        if let Some(id) = &unresolve {
            fields.push(("unresolve", Json::text(id)));
        }
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr review", Json::Object(fields)))
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let loc = match (&args.path, args.line) {
            (Some(path), Some(line)) => format!(
                " at {}:{}",
                style.path(&escape(path.as_bytes())),
                style.line_number(&line.to_string())
            ),
            _ => String::new(),
        };
        let action_styled = match action {
            ReviewAction::Approve => style.ok(action.as_str()),
            ReviewAction::RequestChanges => style.warning(action.as_str()),
            ReviewAction::Comment => style.dim(action.as_str()),
        };
        let _ = writeln!(
            out,
            "{} {} ({action_styled}){loc} in {}.",
            style.warning("Would review"),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        );
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!("  command: {}", escape_command(&planned_cmd)))
        );
        ctx.print_human(&out)
    } else {
        let style = ctx.presentation().style();
        let loc = match (&args.path, args.line) {
            (Some(path), Some(line)) => format!(
                " at {}:{}",
                style.path(&escape(path.as_bytes())),
                style.line_number(&line.to_string())
            ),
            _ => String::new(),
        };
        let action_styled = match action {
            ReviewAction::Approve => style.ok(action.as_str()),
            ReviewAction::RequestChanges => style.warning(action.as_str()),
            ReviewAction::Comment => style.dim(action.as_str()),
        };
        ctx.print_human(&format!(
            "{} {} ({action_styled}){loc} in {}.\n",
            style.ok("Reviewed"),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

fn merge(args: &PrMergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let method = if args.squash {
        MergeMethod::Squash
    } else if args.rebase {
        MergeMethod::Rebase
    } else {
        MergeMethod::Merge
    };
    if args.stack {
        return stack_merge::merge_stack(args, method, ctx);
    }

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    if args.queue {
        require_capability(
            target.kind,
            adapter.capabilities().merge_queue,
            "merge queue",
        )?;
    }
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let options = MergeRequestOptions {
        number,
        method,
        delete_branch: args.delete_branch,
        auto: args.auto,
        queue: args.queue,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Merge(&options));

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} ({}) in {} [{}]",
            target.kind.short_label(),
            number,
            method.as_str(),
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr merge", &summary)?;
        adapter.merge(&target, &options, &approval)?;
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(number)),
            ("method", Json::text(method.as_str())),
            ("delete_branch", Json::Bool(args.delete_branch)),
            ("auto", Json::Bool(args.auto)),
            ("queue", Json::Bool(args.queue)),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr merge", Json::Object(fields)))
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let verb = if args.queue {
            "Would enqueue"
        } else {
            "Would merge"
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} ({}) in {}.",
            style.warning(verb),
            style_pr_id(style, target.kind.short_label(), number),
            style.dim(method.as_str()),
            escape(target.repo_arg().as_bytes())
        );
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!("  command: {}", escape_command(&planned_cmd)))
        );
        ctx.print_human(&out)
    } else {
        let style = ctx.presentation().style();
        let verb = if args.queue { "Enqueued" } else { "Merged" };
        ctx.print_human(&format!(
            "{} {} ({}) in {}.\n",
            style.ok(verb),
            style_pr_id(style, target.kind.short_label(), number),
            style.dim(method.as_str()),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

fn summary_to_json(item: &ChangeRequestSummary) -> Json {
    Json::Object(vec![
        ("number", Json::Number(item.number)),
        ("title", Json::text(&item.title)),
        ("state", Json::text(&item.state)),
        ("author", Json::text(&item.author)),
        ("base_ref", Json::text(&item.base_ref)),
        ("head_ref", Json::text(&item.head_ref)),
        ("head_oid", Json::text(&item.head_oid)),
        ("url", Json::text(&item.url)),
    ])
}
