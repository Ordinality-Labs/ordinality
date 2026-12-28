//! Daily pull/merge request lifecycle subcommands for `ord pr`:
//! `checkout`, `checks`, `edit`, `close`, `reopen`, `ready`, standalone `diff`,
//! and `status`.

use std::fmt::Write as _;

use clap::Args;
use pqvcs_cli_git::git::remotes::current_attached_branch;
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_kernel::clock::{Clock, SystemClock};

use super::{resolve_target_releasing_lock, summary_to_json, ForgeOverrideArgs, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{
    adapter_for, validate_branch_name, validate_label_name, validate_pr_number, CheckStatus,
    CloseChangeRequest, EditChangeRequest, PlannedForgeOp, ReadyChangeRequest, ReopenChangeRequest,
};
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::repo::LockMode;

/// Arguments of `ord pr checkout`.
#[derive(Debug, Args)]
pub struct PrCheckoutArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Print the planned forge command without contacting the network or mutating local state.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr checks`.
#[derive(Debug, Args)]
pub struct PrChecksArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr edit`.
#[derive(Debug, Args)]
pub struct PrEditArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Update the request title.
    #[arg(short = 't', long, value_name = "TITLE")]
    pub title: Option<String>,
    /// Update the request description body.
    #[arg(short = 'b', long, value_name = "BODY")]
    pub body: Option<String>,
    /// Update the target / base branch.
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,
    /// Add one or more labels.
    #[arg(long = "add-label", value_name = "LABEL")]
    pub add_labels: Vec<String>,
    /// Remove one or more labels.
    #[arg(long = "remove-label", value_name = "LABEL")]
    pub remove_labels: Vec<String>,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr close`.
#[derive(Debug, Args)]
pub struct PrCloseArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Optional closing comment.
    #[arg(short = 'c', long, value_name = "TEXT")]
    pub comment: Option<String>,
    /// Delete the source/head branch after closing.
    #[arg(long)]
    pub delete_branch: bool,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr reopen`.
#[derive(Debug, Args)]
pub struct PrReopenArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Optional comment when reopening.
    #[arg(short = 'c', long, value_name = "TEXT")]
    pub comment: Option<String>,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr ready`.
#[derive(Debug, Args)]
pub struct PrReadyArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Convert the request back to draft instead of marking it ready.
    #[arg(long)]
    pub undo: bool,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of standalone `ord pr diff`.
#[derive(Debug, Args)]
pub struct PrDiffArgs {
    /// Pull request or merge request number.
    #[arg(value_name = "NUMBER")]
    pub number: u64,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr status`.
#[derive(Debug, Args)]
pub struct PrStatusArgs {
    /// Show the local branch stack in bottom-to-top order with PR state, CI checks, and reviews.
    #[arg(long)]
    pub stack: bool,
    /// Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`).
    #[arg(long, value_name = "BRANCH", requires = "stack")]
    pub base: Option<String>,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

pub(super) fn checkout(args: &PrCheckoutArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let planned_cmd = adapter.plan_command(
        &target,
        PlannedForgeOp::Checkout {
            number: args.number,
        },
    );

    let mut colocated_synced = false;
    let mut warnings: Vec<String> = Vec::new();
    if !args.dry_run {
        adapter.checkout(&target, args.number)?;
        match sync_colocated_after_checkout(ctx) {
            Ok(synced) => colocated_synced = synced,
            Err(err) => {
                warnings.push(format!(
                    "colocated Ordinality sync failed after checkout ({err}); run 'ord git sync' to synchronize"
                ));
            }
        }
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("dry_run", Json::Bool(args.dry_run)),
            ("colocated_synced", Json::Bool(colocated_synced)),
            (
                "warnings",
                Json::Array(warnings.iter().map(Json::text).collect()),
            ),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr checkout", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would check out {} #{} in {}.",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &warnings {
                ctx.write_warning(warning);
            }
        }
        ctx.print_human(&format!(
            "Checked out {} #{} in {}.\n",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        ))
    }
}

/// Attempts to import checked-out Git state back into a colocated Ordinality
/// repository. Returns `Ok(true)` when a colocated repository was synced,
/// `Ok(false)` when outside an Ordinality repository or not colocated, and
/// `Err(err)` when opening or synchronizing failed.
fn sync_colocated_after_checkout(ctx: &RunContext) -> Result<bool, CliError> {
    let repo = match ctx.open_repo(LockMode::Write) {
        Ok(repo) => repo,
        Err(CliError::NoRepository) => return Ok(false),
        Err(err) => return Err(err),
    };
    if !crate::git::colocate::is_colocated(&repo) {
        return Ok(false);
    }
    let mut idx = pqvcs_cli_engine::commands::open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let mut bridge = pqvcs_cli_engine::commands::BridgeContext::default();
    let _ = crate::git::sync::import_before_snapshot_with_context_and_policy(
        &repo,
        &mut idx,
        &signer,
        &mut bridge,
        GitUnavailablePolicy::Fail,
    )?;
    Ok(true)
}

pub(super) fn checks(args: &PrChecksArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let items = adapter.checks(&target, args.number)?;

    if ctx.is_json() {
        let rows = items.iter().map(check_to_json).collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("checks", Json::Array(rows)),
        ]);
        ctx.print_stdout(&json::success("pr checks", data))
    } else {
        let mut out = String::new();
        if items.is_empty() {
            let _ = writeln!(
                out,
                "No checks found for {} #{} in {}.",
                target.kind.short_label(),
                args.number,
                target.repo_arg()
            );
        } else {
            for check in &items {
                let name = escape(check.name.as_bytes());
                let url_part = if check.url.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", escape(check.url.as_bytes()))
                };
                let _ = writeln!(out, "[{}] {name}{url_part}", check.state);
            }
        }
        ctx.print_human(&out)
    }
}

pub(super) fn edit(args: &PrEditArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    if args.title.is_none()
        && args.body.is_none()
        && args.base.is_none()
        && args.add_labels.is_empty()
        && args.remove_labels.is_empty()
    {
        return Err(CliError::Forge(
            "specify at least one of --title, --body, --base, --add-label, or --remove-label"
                .to_owned(),
        ));
    }
    if let Some(base) = args.base.as_deref() {
        validate_branch_name(base)?;
    }
    for label in args.add_labels.iter().chain(&args.remove_labels) {
        validate_label_name(label)?;
    }

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let request = EditChangeRequest {
        number: args.number,
        title: args.title.clone(),
        body: args.body.clone(),
        base_ref: args.base.clone(),
        add_labels: args.add_labels.clone(),
        remove_labels: args.remove_labels.clone(),
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Edit(&request));

    let url = if args.dry_run {
        String::new()
    } else {
        adapter.edit(&target, &request)?.url
    };

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("dry_run", Json::Bool(args.dry_run)),
            ("url", Json::text(&url)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr edit", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would edit {} #{} in {}.",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        let url_part = if url.is_empty() {
            String::new()
        } else {
            format!(" ({url})")
        };
        ctx.print_human(&format!(
            "Edited {} #{} in {}{url_part}.\n",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        ))
    }
}

pub(super) fn close(args: &PrCloseArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let request = CloseChangeRequest {
        number: args.number,
        comment: args.comment.clone(),
        delete_branch: args.delete_branch,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Close(&request));

    if !args.dry_run {
        adapter.close(&target, &request)?;
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("delete_branch", Json::Bool(args.delete_branch)),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr close", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would close {} #{} in {}.",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        ctx.print_human(&format!(
            "Closed {} #{} in {}.\n",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        ))
    }
}

pub(super) fn reopen(args: &PrReopenArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let request = ReopenChangeRequest {
        number: args.number,
        comment: args.comment.clone(),
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Reopen(&request));

    if !args.dry_run {
        adapter.reopen(&target, &request)?;
    }

    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr reopen", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would reopen {} #{} in {}.",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        ctx.print_human(&format!(
            "Reopened {} #{} in {}.\n",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        ))
    }
}

pub(super) fn ready(args: &PrReadyArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let request = ReadyChangeRequest {
        number: args.number,
        undo: args.undo,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Ready(&request));

    if !args.dry_run {
        adapter.ready(&target, &request)?;
    }

    let state_label = if args.undo { "draft" } else { "ready" };
    if ctx.is_json() {
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("draft", Json::Bool(args.undo)),
            ("dry_run", Json::Bool(args.dry_run)),
        ];
        if args.dry_run {
            fields.push((
                "command",
                Json::Array(planned_cmd.iter().map(Json::text).collect()),
            ));
        }
        ctx.print_stdout(&json::success("pr ready", Json::Object(fields)))
    } else if args.dry_run {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would mark {} #{} as {state_label} in {}.",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        );
        let _ = writeln!(out, "  command: {}", planned_cmd.join(" "));
        ctx.print_human(&out)
    } else {
        ctx.print_human(&format!(
            "Marked {} #{} as {state_label} in {}.\n",
            target.kind.short_label(),
            args.number,
            target.repo_arg()
        ))
    }
}

pub(super) fn diff(args: &PrDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_pr_number(args.number)?;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let patch = adapter.diff(&target, args.number)?;

    if ctx.is_json() {
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("number", Json::Number(args.number)),
            ("diff", Json::text(&patch)),
        ]);
        ctx.print_stdout(&json::success("pr diff", data))
    } else {
        let mut out = patch;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        ctx.print_human(&out)
    }
}

pub(super) fn status(args: &PrStatusArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.stack {
        return super::stack_status::status_stack(args, ctx);
    }
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;

    // Read current branch (if in a colocated repo) under a brief read lock, then release.
    let (current_branch, branch_warning) = detect_status_branch(ctx);
    let warnings: Vec<String> = branch_warning.into_iter().collect();

    let adapter = adapter_for(target.kind);
    let forge_status = adapter.status(&target, current_branch.as_deref())?;

    if ctx.is_json() {
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            (
                "branch",
                current_branch.as_deref().map_or(Json::Null, Json::text),
            ),
            (
                "current_branch",
                forge_status
                    .current_branch
                    .as_ref()
                    .map_or(Json::Null, summary_to_json),
            ),
            (
                "created_by_you",
                Json::Array(
                    forge_status
                        .created_by_you
                        .iter()
                        .map(summary_to_json)
                        .collect(),
                ),
            ),
            (
                "review_requested",
                Json::Array(
                    forge_status
                        .review_requested
                        .iter()
                        .map(summary_to_json)
                        .collect(),
                ),
            ),
            (
                "warnings",
                Json::Array(warnings.iter().map(Json::text).collect()),
            ),
        ]);
        ctx.print_stdout(&json::success("pr status", data))
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &warnings {
                ctx.write_warning(warning);
            }
        }
        let label = target.kind.short_label();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Status for {} ({}):",
            target.repo_arg(),
            target.kind.as_str()
        );
        let _ = writeln!(out, "Current branch:");
        if let Some(item) = &forge_status.current_branch {
            let _ = writeln!(
                out,
                "  {label} #{} [{}] {} ({} <- {})",
                item.number,
                item.state,
                escape(item.title.as_bytes()),
                item.base_ref,
                item.head_ref
            );
        } else {
            let _ = writeln!(out, "  (none)");
        }
        let _ = writeln!(out, "Created by you:");
        if forge_status.created_by_you.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for item in &forge_status.created_by_you {
                let _ = writeln!(
                    out,
                    "  {label} #{} [{}] {}",
                    item.number,
                    item.state,
                    escape(item.title.as_bytes())
                );
            }
        }
        let _ = writeln!(out, "Review requested:");
        if forge_status.review_requested.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for item in &forge_status.review_requested {
                let _ = writeln!(
                    out,
                    "  {label} #{} [{}] {}",
                    item.number,
                    item.state,
                    escape(item.title.as_bytes())
                );
            }
        }
        ctx.print_human(&out)
    }
}

fn detect_status_branch(ctx: &RunContext) -> (Option<String>, Option<String>) {
    let repo = match ctx.open_repo(LockMode::Read) {
        Ok(repo) => repo,
        Err(CliError::NoRepository) => return (None, None),
        Err(err) => {
            return (
                None,
                Some(format!(
                    "could not detect current branch from local Ordinality repository ({err}); showing status without current branch"
                )),
            );
        }
    };
    let result = if crate::git::colocate::is_colocated(&repo) {
        match Git::find(repo.root()) {
            Ok(git) => (current_attached_branch(&git), None),
            Err(reason) => (
                None,
                Some(format!(
                    "could not detect current branch because Git is unavailable ({}); showing status without current branch",
                    reason.0
                )),
            ),
        }
    } else {
        (None, None)
    };
    drop(repo);
    result
}

fn check_to_json(check: &CheckStatus) -> Json {
    Json::Object(vec![
        ("name", Json::text(&check.name)),
        ("state", Json::text(&check.state)),
        ("bucket", Json::text(&check.bucket)),
        ("url", Json::text(&check.url)),
    ])
}
