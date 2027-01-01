//! Human, JSON, and `--dry-run` rendering for `ord pr merge --stack`.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::RunContext;

use super::orchestrate::StackMergeExecution;
use crate::commands::pr::PrMergeArgs;
use crate::error::CliError;
use crate::forge::{ForgeTarget, MergeMethod, MergeOutcome};
use crate::json;

/// One planned step in `ord pr merge --stack --dry-run`.
pub(super) struct PlannedStep {
    pub kind: &'static str,
    pub number: u64,
    pub head_ref: String,
    pub base_ref: Option<String>,
    pub command: Vec<String>,
}

pub(super) fn render_merge_stack_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    trunk: &str,
    args: &PrMergeArgs,
    method: MergeMethod,
    exec: &StackMergeExecution,
) -> Result<(), CliError> {
    let label = target.kind.short_label();
    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr merge", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_bool("stack", true);
                obj.field_str("trunk", trunk);
                obj.field_opt_str("upto", args.upto.as_deref());
                obj.field_str("method", method.as_str());
                obj.field_bool("delete_branch", args.delete_branch);
                obj.field_bool("auto", args.auto);
                obj.field_bool("queue", args.queue);
                obj.field_bool("no_wait", args.no_wait);
                obj.field_bool("dry_run", false);
                obj.field_str("status", exec.status.as_str());
                obj.field_array("merged", |arr| {
                    for m in &exec.merged {
                        arr.object(|o| {
                            o.field_u64("number", m.number);
                            o.field_str("head_ref", &m.head_ref);
                        });
                    }
                });
                obj.field_array("queued", |arr| {
                    for q in &exec.queued {
                        arr.object(|o| {
                            o.field_u64("number", q.number);
                            o.field_str("head_ref", &q.head_ref);
                            o.field_str("outcome", q.outcome.as_str());
                        });
                    }
                });
                obj.field_array("rebased", |arr| {
                    for branch in &exec.rebased {
                        arr.str(branch);
                    }
                });
                obj.field_array("pushed", |arr| {
                    for branch in &exec.pushed {
                        arr.str(branch);
                    }
                });
                obj.field_array("retargeted", |arr| {
                    for r in &exec.retargeted {
                        arr.object(|o| {
                            o.field_u64("number", r.number);
                            o.field_str("head_ref", &r.head_ref);
                            o.field_str("base_ref", &r.base_ref);
                        });
                    }
                });
                obj.field_array("refreshed_descriptions", |arr| {
                    for r in &exec.refreshed {
                        arr.object(|o| {
                            o.field_u64("number", r.number);
                            o.field_str("head_ref", &r.head_ref);
                        });
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warning in &exec.warnings {
                        arr.str(warning);
                    }
                });
            });
        })
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &exec.warnings {
                ctx.write_warning(warning);
            }
        }
        let mut out = String::new();
        let header = match exec.status {
            MergeOutcome::Merged => format!(
                "Merged stack ({}) into {trunk} in {}:",
                method.as_str(),
                target.repo_arg()
            ),
            MergeOutcome::Queued => format!(
                "Queued bottom of stack ({}) into {trunk} in {}:",
                method.as_str(),
                target.repo_arg()
            ),
            MergeOutcome::AutoMergeScheduled => format!(
                "Scheduled auto-merge for bottom of stack ({}) into {trunk} in {}:",
                method.as_str(),
                target.repo_arg()
            ),
        };
        let _ = writeln!(out, "{header}");
        for m in &exec.merged {
            let _ = writeln!(out, "  merged {label} #{} ({})", m.number, m.head_ref);
        }
        for q in &exec.queued {
            let verb = match q.outcome {
                MergeOutcome::Queued => "queued",
                MergeOutcome::AutoMergeScheduled => "scheduled auto-merge for",
                MergeOutcome::Merged => "merged",
            };
            let _ = writeln!(out, "  {verb} {label} #{} ({})", q.number, q.head_ref);
        }
        if !exec.queued.is_empty() {
            let _ = writeln!(
                out,
                "  child pull/merge requests were left untouched (--no-wait); run 'ord pr sync' after merge completes"
            );
        }
        if !exec.rebased.is_empty() {
            let _ = writeln!(out, "  rebased: {}", exec.rebased.join(", "));
        }
        if !exec.pushed.is_empty() {
            let _ = writeln!(out, "  pushed: {}", exec.pushed.join(", "));
        }
        for r in &exec.retargeted {
            let _ = writeln!(
                out,
                "  retargeted {label} #{} ({}) -> {}",
                r.number, r.head_ref, r.base_ref
            );
        }
        for r in &exec.refreshed {
            let _ = writeln!(
                out,
                "  refreshed stack links on {label} #{} ({})",
                r.number, r.head_ref
            );
        }
        ctx.print_human(&out)
    }
}

pub(super) fn render_merge_stack_dry_run(
    ctx: &RunContext,
    target: &ForgeTarget,
    trunk: &str,
    args: &PrMergeArgs,
    method: MergeMethod,
    steps: &[PlannedStep],
    warnings: &[String],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr merge", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_bool("stack", true);
                obj.field_str("trunk", trunk);
                obj.field_opt_str("upto", args.upto.as_deref());
                obj.field_str("method", method.as_str());
                obj.field_bool("delete_branch", args.delete_branch);
                obj.field_bool("auto", args.auto);
                obj.field_bool("queue", args.queue);
                obj.field_bool("no_wait", args.no_wait);
                obj.field_bool("dry_run", true);
                obj.field_array("steps", |arr| {
                    for step in steps {
                        arr.object(|o| {
                            o.field_str("action", step.kind);
                            o.field_u64("number", step.number);
                            o.field_str("head_ref", &step.head_ref);
                            o.field_opt_str("base_ref", step.base_ref.as_deref());
                            o.field_array("command", |cmd_arr| {
                                for arg in &step.command {
                                    cmd_arr.str(arg);
                                }
                            });
                        });
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warning in warnings {
                        arr.str(warning);
                    }
                });
            });
        })
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in warnings {
                ctx.write_warning(warning);
            }
        }
        let label = target.kind.short_label();
        let mut out = String::new();
        let header = if args.no_wait && args.queue {
            format!(
                "Would enqueue bottom of stack ({}) into {trunk} in {}:",
                method.as_str(),
                target.repo_arg()
            )
        } else if args.no_wait && args.auto {
            format!(
                "Would schedule auto-merge for bottom of stack ({}) into {trunk} in {}:",
                method.as_str(),
                target.repo_arg()
            )
        } else {
            format!(
                "Would merge stack ({}) into {trunk} in {}:",
                method.as_str(),
                target.repo_arg()
            )
        };
        let _ = writeln!(out, "{header}");
        for step in steps {
            let base_part = match &step.base_ref {
                Some(b) => format!(" -> {b}"),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "  {}: {label} #{} ({}){base_part}",
                step.kind, step.number, step.head_ref
            );
            if !step.command.is_empty() {
                let _ = writeln!(out, "    command: {}", step.command.join(" "));
            }
        }
        ctx.print_human(&out)
    }
}
