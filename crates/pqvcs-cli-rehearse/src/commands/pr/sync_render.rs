//! Human and JSON output rendering for `ord pr sync`.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::RunContext;

use crate::error::CliError;
use crate::forge::ForgeTarget;
use crate::json;

#[derive(Debug, Clone)]
pub(super) struct RetargetOutcome {
    pub(super) number: u64,
    pub(super) head_ref: String,
    pub(super) base_ref: String,
}

#[derive(Debug, Clone)]
pub(super) struct RefreshOutcome {
    pub(super) number: u64,
    pub(super) head_ref: String,
    pub(super) base_ref: String,
    pub(super) stack_updated: bool,
    pub(super) proof_digest: Option<String>,
    pub(super) provenance_updated: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_sync_dry_run(
    ctx: &RunContext,
    target: &ForgeTarget,
    remote: &str,
    trunk: &str,
    stack: &[(String, String)],
    will_push: bool,
    refresh_provenance: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr sync", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_str("remote", remote);
                obj.field_str("trunk", trunk);
                obj.field_bool("dry_run", true);
                obj.field_bool("push", will_push);
                obj.field_bool("refresh_provenance", refresh_provenance);
                obj.field_array("stack_branches", |arr| {
                    for (head, base) in stack {
                        arr.object(|o| {
                            o.field_str("head_ref", head);
                            o.field_str("base_ref", base);
                        });
                    }
                });
                obj.field_array("pruned_branches", |_| {});
                obj.field_array("rebased_branches", |_| {});
                obj.field_array("pushed_branches", |_| {});
                obj.field_array("retargeted", |_| {});
                obj.field_array("refreshed_descriptions", |_| {});
            });
        })
    } else {
        let style = ctx.presentation().style();
        let mut out = String::new();
        let remote_trunk = format!(
            "{}/{}",
            crate::display::escape(remote.as_bytes()),
            crate::display::escape(trunk.as_bytes())
        );
        let _ = writeln!(
            out,
            "{} {} for {}.",
            style.warning("Would fetch"),
            style.branch_badge(&remote_trunk),
            crate::display::escape(target.repo_arg().as_bytes())
        );
        if stack.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                style.dim(&format!(
                    "No local stack branches ahead of {}.",
                    crate::display::escape(trunk.as_bytes())
                ))
            );
        } else {
            for (head, base) in stack {
                let _ = writeln!(
                    out,
                    "{} stack branch {} (base {})",
                    style.warning("Would check"),
                    super::render::style_branch(style, head),
                    super::render::style_branch(style, base)
                );
            }
            if refresh_provenance {
                let _ = writeln!(
                    out,
                    "{}",
                    style.dim(
                        "Would refresh verified provenance summaries on open pull/merge requests."
                    )
                );
            }
        }
        ctx.print_human(&out)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_sync_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    remote: &str,
    trunk: &str,
    pruned: &[String],
    rebased: &[String],
    pushed: &[String],
    retargeted: &[RetargetOutcome],
    refreshed: &[RefreshOutcome],
    conflicts: &[String],
    auto_resolved: &[String],
    warnings: &[String],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr sync", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_str("remote", remote);
                obj.field_str("trunk", trunk);
                obj.field_bool("dry_run", false);
                obj.field_array("pruned_branches", |arr| {
                    for b in pruned {
                        arr.str(b);
                    }
                });
                obj.field_array("rebased_branches", |arr| {
                    for b in rebased {
                        arr.str(b);
                    }
                });
                obj.field_array("pushed_branches", |arr| {
                    for b in pushed {
                        arr.str(b);
                    }
                });
                obj.field_array("retargeted", |arr| {
                    for r in retargeted {
                        arr.object(|o| {
                            o.field_u64("number", r.number);
                            o.field_str("head_ref", &r.head_ref);
                            o.field_str("base_ref", &r.base_ref);
                        });
                    }
                });
                obj.field_array("refreshed_descriptions", |arr| {
                    for r in refreshed {
                        arr.object(|o| {
                            o.field_u64("number", r.number);
                            o.field_str("head_ref", &r.head_ref);
                            o.field_str("base_ref", &r.base_ref);
                            o.field_bool("stack_updated", r.stack_updated);
                            o.field_opt_str("proof_digest", r.proof_digest.as_deref());
                            o.field_bool("provenance_updated", r.provenance_updated);
                        });
                    }
                });
                obj.field_array("conflicts", |arr| {
                    for c in conflicts {
                        arr.str(c);
                    }
                });
                obj.field_array("auto_resolved", |arr| {
                    for a in auto_resolved {
                        arr.str(a);
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warn in warnings {
                        arr.str(warn);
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
        let style = ctx.presentation().style();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!(
                "Synced stack against {}/{}:",
                crate::display::escape(remote.as_bytes()),
                crate::display::escape(trunk.as_bytes())
            ))
        );
        if pruned.is_empty()
            && rebased.is_empty()
            && pushed.is_empty()
            && retargeted.is_empty()
            && refreshed.is_empty()
        {
            let _ = writeln!(out, "{}", style.ok("  Stack is already up to date."));
        }
        for branch in pruned {
            let _ = writeln!(
                out,
                "{} {}",
                style.dim("  pruned merged branch:"),
                super::render::style_branch(style, branch)
            );
        }
        for branch in rebased {
            let _ = writeln!(
                out,
                "{} {}",
                style.modified("  rebased branch:"),
                super::render::style_branch(style, branch)
            );
        }
        for path in auto_resolved {
            let _ = writeln!(
                out,
                "{} {}",
                style.ok("  auto-resolved from cache:"),
                style.path(&crate::display::escape(path.as_bytes()))
            );
        }
        for branch in pushed {
            let _ = writeln!(
                out,
                "{} {}",
                style.ok("  pushed branch:"),
                super::render::style_branch(style, branch)
            );
        }
        for item in retargeted {
            let _ = writeln!(
                out,
                "{} {} ({}) -> {}",
                style.ok("  retargeted"),
                super::render::style_pr_id(style, target.kind.short_label(), item.number),
                super::render::style_branch(style, &item.head_ref),
                super::render::style_branch(style, &item.base_ref)
            );
        }
        for item in refreshed {
            let mut tags = Vec::new();
            if item.provenance_updated {
                tags.push("[provenance]".to_owned());
            }
            if let Some(digest) = &item.proof_digest {
                tags.push(format!(
                    "[proof: {}]",
                    crate::display::escape(digest.as_bytes())
                ));
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!(" {}", style.dim(&tags.join(" ")))
            };
            let _ = writeln!(
                out,
                "{} {} ({}) description{suffix}",
                style.ok("  refreshed"),
                super::render::style_pr_id(style, target.kind.short_label(), item.number),
                super::render::style_branch(style, &item.head_ref)
            );
        }
        for branch in conflicts {
            let _ = writeln!(
                out,
                "{}",
                style.conflict(&format!(
                    "  conflict in branch {}; run 'ord resolve --list' before pushing",
                    crate::display::escape(branch.as_bytes())
                ))
            );
        }
        ctx.print_human(&out)
    }
}
