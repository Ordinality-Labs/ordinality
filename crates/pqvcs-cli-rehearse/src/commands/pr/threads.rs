//! Inline review thread mutation subcommands for `ord pr`:
//! `reply` and `resolve-thread`.

use std::fmt::Write as _;

use clap::Args;

use super::render::{escape_command, style_pr_id};
use super::resolve::resolve_pr_number;
use super::{resolve_target_releasing_lock, ForgeOverrideArgs, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{
    adapter_for, require_capability, validate_pr_number, validate_thread_id, PlannedForgeOp,
    ResolveThreadRequest, ThreadReplyRequest,
};
use crate::json;

/// Arguments of `ord pr reply`.
#[derive(Debug, Args)]
pub struct PrReplyArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
    /// Inline review thread identifier (from `ord pr comments`).
    #[arg(long, value_name = "ID")]
    pub thread: String,
    /// Reply body text.
    #[arg(short = 'b', long, value_name = "TEXT")]
    pub body: String,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

/// Arguments of `ord pr resolve-thread`.
#[derive(Debug, Args)]
pub struct PrResolveThreadArgs {
    /// Pull request or merge request number (inferred from current branch when omitted).
    #[arg(value_name = "NUMBER")]
    pub number: Option<u64>,
    /// Inline review thread identifier (from `ord pr comments`).
    #[arg(long, value_name = "ID")]
    pub thread: String,
    /// Unresolve the thread instead of marking it resolved.
    #[arg(long)]
    pub undo: bool,
    /// Print the planned forge command without contacting the network.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

pub(super) fn reply(args: &PrReplyArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(number) = args.number {
        validate_pr_number(number)?;
    }
    validate_thread_id(&args.thread)?;
    if args.body.trim().is_empty() {
        return Err(CliError::Forge(
            "reply requires a non-empty --body <TEXT>".to_owned(),
        ));
    }

    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    require_capability(
        target.kind,
        adapter.capabilities(&target).thread_actions,
        "pr reply",
    )?;
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = ThreadReplyRequest {
        number,
        thread_id: args.thread.clone(),
        body: args.body.clone(),
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::ReplyThread(&request))?;

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} thread {} in {} [{}]",
            target.kind.short_label(),
            number,
            args.thread,
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr reply", &summary)?;
        adapter.reply_thread(&target, &request, &approval)?;
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr reply", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_str("thread_id", &args.thread);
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
            "{} to thread {} on {} in {}.",
            style.warning("Would reply"),
            escape(args.thread.as_bytes()),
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
            "{} to thread {} on {} in {}.\n",
            style.ok("Replied"),
            escape(args.thread.as_bytes()),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}

pub(super) fn resolve_thread(args: &PrResolveThreadArgs, ctx: &RunContext) -> Result<(), CliError> {
    if let Some(number) = args.number {
        validate_pr_number(number)?;
    }
    validate_thread_id(&args.thread)?;

    let resolved = !args.undo;
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    require_capability(
        target.kind,
        adapter.capabilities(&target).thread_actions,
        "pr resolve-thread",
    )?;
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;
    let request = ResolveThreadRequest {
        number,
        thread_id: args.thread.clone(),
        resolved,
    };
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::ResolveThread(&request))?;

    if !args.dry_run {
        let repo_dir = ctx.discover_repo_dir()?;
        let summary = format!(
            "{} #{} thread {} in {} [{}]",
            target.kind.short_label(),
            number,
            args.thread,
            target.repo_arg(),
            planned_cmd.join(" "),
        );
        let approval =
            ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr resolve-thread", &summary)?;
        adapter.set_thread_resolved(&target, &request, &approval)?;
    }

    let verb = if resolved { "resolve" } else { "unresolve" };
    let past_verb = if resolved { "Resolved" } else { "Unresolved" };
    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr resolve-thread", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_str("thread_id", &args.thread);
                obj.field_bool("resolved", resolved);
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
            "{} thread {} on {} in {}.",
            style.warning(&format!("Would {verb}")),
            escape(args.thread.as_bytes()),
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
            "{} thread {} on {} in {}.\n",
            style.ok(past_verb),
            escape(args.thread.as_bytes()),
            style_pr_id(style, target.kind.short_label(), number),
            escape(target.repo_arg().as_bytes())
        ))
    }
}
