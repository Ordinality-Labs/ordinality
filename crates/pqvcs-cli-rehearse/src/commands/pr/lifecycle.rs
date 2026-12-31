//! Daily pull/merge request lifecycle subcommands for `ord pr`:
//! `checkout`, `checks`, `edit`, `close`, `reopen`, `ready`, standalone `diff`,
//! and `status`.

use std::fmt::Write as _;

use clap::Args;
use pqvcs_cli_engine::commands::diff_core::render::{render_unified_patch_styled, PatchRenderMode};
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_kernel::clock::{Clock, SystemClock};

use super::render::{escape_command, style_pr_id, style_refs_left, style_state_badge};
use super::resolve::{detect_status_branch, resolve_pr_number};
use super::{resolve_target_releasing_lock, write_summary_json, ForgeOverrideArgs, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{
    adapter_for, require_capability, validate_branch_name, validate_handle, validate_label_name,
    validate_milestone, validate_pr_number, CloseChangeRequest, EditChangeRequest, PlannedForgeOp,
    ReadyChangeRequest, ReopenChangeRequest,
};
use crate::json;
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

/// Arguments of `ord pr edit`.
#[derive(Debug, Args)]
pub struct PrEditArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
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
    #[arg(long = "add-label", alias = "label", value_name = "LABEL")]
    pub add_labels: Vec<String>,
    /// Remove one or more labels.
    #[arg(long = "remove-label", value_name = "LABEL")]
    pub remove_labels: Vec<String>,
    /// Add one or more reviewers.
    #[arg(long = "add-reviewer", alias = "reviewer", value_name = "USER")]
    pub add_reviewers: Vec<String>,
    /// Remove one or more reviewers.
    #[arg(long = "remove-reviewer", value_name = "USER")]
    pub remove_reviewers: Vec<String>,
    /// Add one or more assignees.
    #[arg(long = "add-assignee", alias = "assignee", value_name = "USER")]
    pub add_assignees: Vec<String>,
    /// Remove one or more assignees.
    #[arg(long = "remove-assignee", value_name = "USER")]
    pub remove_assignees: Vec<String>,
    /// Update the milestone.
    #[arg(short = 'm', long = "milestone", value_name = "MILESTONE")]
    pub milestone: Option<String>,
    /// Open in the web browser.
    #[arg(short = 'w', long)]
    pub web: bool,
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
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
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
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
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
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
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
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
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
    )?;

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
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr checkout", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", args.number);
                obj.field_bool("dry_run", args.dry_run);
                obj.field_bool("colocated_synced", colocated_synced);
                obj.field_array("warnings", |arr| {
                    for warning in &warnings {
                        arr.str(warning);
                    }
                });
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} in {}.",
            style.warning("Would check out"),
            style_pr_id(style, target.kind.short_label(), args.number),
            escape(target.repo_arg().as_bytes())
        );
        let _ = writeln!(
            out,
            "{}",
            style.dim(&format!("  command: {}", escape_command(&planned_cmd)))
        );
        ctx.print_human(&out)
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &warnings {
                ctx.write_warning(warning);
            }
        }
        let style = ctx.presentation().style();
        ctx.print_human(&format!(
            "{} {} in {}.\n",
            style.ok("Checked out"),
            style_pr_id(style, target.kind.short_label(), args.number),
            escape(target.repo_arg().as_bytes())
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

pub(super) fn edit(args: &PrEditArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.title.is_none()
        && args.body.is_none()
        && args.base.is_none()
        && args.add_labels.is_empty()
        && args.remove_labels.is_empty()
        && args.add_reviewers.is_empty()
        && args.remove_reviewers.is_empty()
        && args.add_assignees.is_empty()
        && args.remove_assignees.is_empty()
        && args.milestone.is_none()
        && !args.web
    {
        return Err(CliError::Forge(
            "specify at least one of --title, --body, --base, --add-label, --remove-label, --add-reviewer, --remove-reviewer, --add-assignee, --remove-assignee, --milestone, or --web"
                .to_owned(),
        ));
    }
    if let Some(base) = args.base.as_deref() {
        validate_branch_name(base)?;
    }
    for label in args.add_labels.iter().chain(&args.remove_labels) {
        validate_label_name(label)?;
    }
    for r in args.add_reviewers.iter().chain(&args.remove_reviewers) {
        validate_handle(r, "reviewer")?;
    }
    for a in args.add_assignees.iter().chain(&args.remove_assignees) {
        validate_handle(a, "assignee")?;
    }
    if let Some(m) = args.milestone.as_deref() {
        validate_milestone(m)?;
    }

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    require_capability(target.kind, adapter.capabilities().edit, "pr edit")?;
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = EditChangeRequest {
        number,
        title: args.title.clone(),
        body: args.body.clone(),
        base_ref: args.base.clone(),
        add_labels: args.add_labels.clone(),
        remove_labels: args.remove_labels.clone(),
        add_reviewers: args.add_reviewers.clone(),
        remove_reviewers: args.remove_reviewers.clone(),
        add_assignees: args.add_assignees.clone(),
        remove_assignees: args.remove_assignees.clone(),
        milestone: args.milestone.clone(),
        web: args.web,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Edit(&request))?;

    let url = if args.dry_run {
        String::new()
    } else {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} in {} [{}]",
            target.kind.short_label(),
            number,
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval = ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr edit", &summary)?;
        adapter.edit(&target, &request, &approval)?.url
    };

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr edit", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_bool("dry_run", args.dry_run);
                obj.field_str("url", &url);
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} in {}.",
            style.warning("Would edit"),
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
        let url_part = if url.is_empty() {
            String::new()
        } else {
            format!(" {}", style.dim(&format!("({})", escape(url.as_bytes()))))
        };
        ctx.print_human(&format!(
            "{} {} in {}{url_part}.\n",
            style.ok("Edited"),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

pub(super) fn close(args: &PrCloseArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = CloseChangeRequest {
        number,
        comment: args.comment.clone(),
        delete_branch: args.delete_branch,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Close(&request))?;

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} in {} [{}]",
            target.kind.short_label(),
            number,
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr close", &summary)?;
        adapter.close(&target, &request, &approval)?;
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr close", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_bool("delete_branch", args.delete_branch);
                obj.field_bool("dry_run", args.dry_run);
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} in {}.",
            style.warning("Would close"),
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
        ctx.print_human(&format!(
            "{} {} in {}.\n",
            style.warning("Closed"),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

pub(super) fn reopen(args: &PrReopenArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = ReopenChangeRequest {
        number,
        comment: args.comment.clone(),
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Reopen(&request))?;

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} in {} [{}]",
            target.kind.short_label(),
            number,
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr reopen", &summary)?;
        adapter.reopen(&target, &request, &approval)?;
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr reopen", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_bool("dry_run", args.dry_run);
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} in {}.",
            style.warning("Would reopen"),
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
        ctx.print_human(&format!(
            "{} {} in {}.\n",
            style.ok("Reopened"),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

pub(super) fn ready(args: &PrReadyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    require_capability(target.kind, adapter.capabilities().draft_toggle, "pr ready")?;
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = ReadyChangeRequest {
        number,
        undo: args.undo,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Ready(&request))?;

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} in {} [{}]",
            target.kind.short_label(),
            number,
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr ready", &summary)?;
        adapter.ready(&target, &request, &approval)?;
    }

    let state_label = if args.undo { "draft" } else { "ready" };
    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr ready", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_bool("draft", args.undo);
                obj.field_bool("dry_run", args.dry_run);
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else if args.dry_run {
        let style = ctx.presentation().style();
        let state_styled = if args.undo {
            style.dim(state_label)
        } else {
            style.ok(state_label)
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} as {state_styled} in {}.",
            style.warning("Would mark"),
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
        let state_styled = if args.undo {
            style.dim(state_label)
        } else {
            style.ok(state_label)
        };
        ctx.print_human(&format!(
            "{} {} as {state_styled} in {}.\n",
            style.ok("Marked"),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

pub(super) fn diff(args: &PrDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let patch = adapter.diff(&target, number)?;

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr diff", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_str("diff", &patch);
            });
        })
    } else {
        let style = ctx.presentation().style();
        let mode = PatchRenderMode::from_context(ctx);
        let mut out = String::new();
        render_unified_patch_styled(&mut out, &patch, style, mode);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        ctx.print_paged(&out)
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
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr status", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_opt_str("branch", current_branch.as_deref());
                match &forge_status.current_branch {
                    Some(item) => obj.field_object("current_branch", |o| {
                        write_summary_json(o, item);
                    }),
                    None => obj.field_null("current_branch"),
                }
                obj.field_array("created_by_you", |arr| {
                    for item in &forge_status.created_by_you {
                        arr.object(|o| write_summary_json(o, item));
                    }
                });
                obj.field_array("review_requested", |arr| {
                    for item in &forge_status.review_requested {
                        arr.object(|o| write_summary_json(o, item));
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warning in &warnings {
                        arr.str(warning);
                    }
                });
            });
        })
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &warnings {
                ctx.write_warning(warning);
            }
        }
        let style = ctx.presentation().style();
        let label = target.kind.short_label();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!(
                "Status for {} ({}):",
                escape(target.repo_arg().as_bytes()),
                target.kind.as_str()
            ))
        );
        let _ = writeln!(out, "{}", style.header("Current branch:"));
        if let Some(item) = &forge_status.current_branch {
            let _ = writeln!(
                out,
                "  {} {} {} ({})",
                style_pr_id(style, label, item.number),
                style_state_badge(style, &item.state, false),
                escape(item.title.as_bytes()),
                style_refs_left(style, &item.base_ref, &item.head_ref)
            );
        } else {
            let _ = writeln!(out, "{}", style.dim("  (none)"));
        }
        let _ = writeln!(out, "{}", style.header("Created by you:"));
        if forge_status.created_by_you.is_empty() {
            let _ = writeln!(out, "{}", style.dim("  (none)"));
        } else {
            for item in &forge_status.created_by_you {
                let _ = writeln!(
                    out,
                    "  {} {} {}",
                    style_pr_id(style, label, item.number),
                    style_state_badge(style, &item.state, false),
                    escape(item.title.as_bytes())
                );
            }
        }
        let _ = writeln!(out, "{}", style.header("Review requested:"));
        if forge_status.review_requested.is_empty() {
            let _ = writeln!(out, "{}", style.dim("  (none)"));
        } else {
            for item in &forge_status.review_requested {
                let _ = writeln!(
                    out,
                    "  {} {} {}",
                    style_pr_id(style, label, item.number),
                    style_state_badge(style, &item.state, false),
                    escape(item.title.as_bytes())
                );
            }
        }
        ctx.print_human(&out)
    }
}
