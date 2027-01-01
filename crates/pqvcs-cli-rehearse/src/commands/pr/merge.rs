//! Single-PR merge execution (`ord pr merge` without `--stack`).

use std::fmt::Write as _;

use super::render::{escape_command, style_pr_id};
use super::resolve::resolve_pr_number;
use super::stack_merge;
use super::{resolve_target_releasing_lock, PrMergeArgs};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::forge::{
    adapter_for, require_capability, MergeMethod, MergeOutcome, MergeRequestOptions, PlannedForgeOp,
};
use crate::json;

pub(super) fn merge(args: &PrMergeArgs, ctx: &RunContext) -> Result<(), CliError> {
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
            adapter.capabilities(&target).merge_queue,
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
    let planned_cmd = adapter.plan_command(&target, PlannedForgeOp::Merge(&options))?;

    let outcome = if !args.dry_run {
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
        Some(adapter.merge(&target, &options, &approval)?)
    } else {
        None
    };

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr merge", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_str("method", method.as_str());
                obj.field_bool("delete_branch", args.delete_branch);
                obj.field_bool("auto", args.auto);
                obj.field_bool("queue", args.queue);
                obj.field_bool("dry_run", args.dry_run);
                if let Some(outcome) = outcome {
                    obj.field_str("outcome", outcome.as_str());
                }
                if args.dry_run {
                    obj.field_array("command", |arr| {
                        for arg in &planned_cmd {
                            arr.str(arg);
                        }
                    });
                }
            });
        })
    } else {
        let style = ctx.presentation().style();
        let verb = match (args.dry_run, outcome, args.queue, args.auto) {
            (true, _, true, _) => style.warning("Would enqueue"),
            (true, _, false, true) => style.warning("Would schedule auto-merge for"),
            (true, _, false, false) => style.warning("Would merge"),
            (false, Some(MergeOutcome::Queued), _, _) => style.ok("Enqueued"),
            (false, Some(MergeOutcome::AutoMergeScheduled), _, _) => {
                style.ok("Scheduled auto-merge for")
            }
            (false, _, _, _) => style.ok("Merged"),
        };
        let mut out = format!(
            "{verb} {} ({}) in {}.\n",
            style_pr_id(style, target.kind.short_label(), number),
            style.dim(method.as_str()),
            escape(target.repo_arg().as_bytes())
        );
        if args.dry_run {
            let _ = writeln!(
                out,
                "{}",
                style.dim(&format!("  command: {}", escape_command(&planned_cmd)))
            );
        }
        ctx.print_human(&out)
    }
}
