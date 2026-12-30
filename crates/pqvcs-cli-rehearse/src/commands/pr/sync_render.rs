//! Human and JSON output rendering for `ord pr sync`.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::RunContext;

use crate::error::CliError;
use crate::forge::ForgeTarget;
use crate::json::{self, Json};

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
        let branches: Vec<Json> = stack
            .iter()
            .map(|(head, base)| {
                Json::Object(vec![
                    ("head_ref", Json::text(head)),
                    ("base_ref", Json::text(base)),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("remote", Json::text(remote)),
            ("trunk", Json::text(trunk)),
            ("dry_run", Json::Bool(true)),
            ("push", Json::Bool(will_push)),
            ("refresh_provenance", Json::Bool(refresh_provenance)),
            ("stack_branches", Json::Array(branches)),
            ("pruned_branches", Json::Array(Vec::new())),
            ("rebased_branches", Json::Array(Vec::new())),
            ("pushed_branches", Json::Array(Vec::new())),
            ("retargeted", Json::Array(Vec::new())),
            ("refreshed_descriptions", Json::Array(Vec::new())),
        ]);
        ctx.print_stdout(&json::success("pr sync", data))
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
        let retarget_json: Vec<Json> = retargeted
            .iter()
            .map(|r| {
                Json::Object(vec![
                    ("number", Json::Number(r.number)),
                    ("head_ref", Json::text(&r.head_ref)),
                    ("base_ref", Json::text(&r.base_ref)),
                ])
            })
            .collect();
        let refreshed_json: Vec<Json> = refreshed
            .iter()
            .map(|r| {
                Json::Object(vec![
                    ("number", Json::Number(r.number)),
                    ("head_ref", Json::text(&r.head_ref)),
                    ("base_ref", Json::text(&r.base_ref)),
                    ("stack_updated", Json::Bool(r.stack_updated)),
                    (
                        "proof_digest",
                        r.proof_digest.as_deref().map_or(Json::Null, Json::text),
                    ),
                    ("provenance_updated", Json::Bool(r.provenance_updated)),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("remote", Json::text(remote)),
            ("trunk", Json::text(trunk)),
            ("dry_run", Json::Bool(false)),
            (
                "pruned_branches",
                Json::Array(pruned.iter().map(Json::text).collect()),
            ),
            (
                "rebased_branches",
                Json::Array(rebased.iter().map(Json::text).collect()),
            ),
            (
                "pushed_branches",
                Json::Array(pushed.iter().map(Json::text).collect()),
            ),
            ("retargeted", Json::Array(retarget_json)),
            ("refreshed_descriptions", Json::Array(refreshed_json)),
            (
                "conflicts",
                Json::Array(conflicts.iter().map(Json::text).collect()),
            ),
            (
                "auto_resolved",
                Json::Array(auto_resolved.iter().map(Json::text).collect()),
            ),
            (
                "warnings",
                Json::Array(warnings.iter().map(Json::text).collect()),
            ),
        ]);
        ctx.print_stdout(&json::success("pr sync", data))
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
