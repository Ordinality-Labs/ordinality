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
}

pub(super) fn render_sync_dry_run(
    ctx: &RunContext,
    target: &ForgeTarget,
    remote: &str,
    trunk: &str,
    stack: &[(String, String)],
    will_push: bool,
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
            ("stack_branches", Json::Array(branches)),
            ("pruned_branches", Json::Array(Vec::new())),
            ("rebased_branches", Json::Array(Vec::new())),
            ("pushed_branches", Json::Array(Vec::new())),
            ("retargeted", Json::Array(Vec::new())),
            ("refreshed_descriptions", Json::Array(Vec::new())),
        ]);
        ctx.print_stdout(&json::success("pr sync", data))
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would fetch {remote}/{trunk} for {}.",
            target.repo_arg()
        );
        if stack.is_empty() {
            let _ = writeln!(out, "No local stack branches ahead of {trunk}.");
        } else {
            for (head, base) in stack {
                let _ = writeln!(out, "Would check stack branch {head} (base {base})");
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
        let mut out = String::new();
        let _ = writeln!(out, "Synced stack against {remote}/{trunk}:");
        if pruned.is_empty() && rebased.is_empty() && retargeted.is_empty() && refreshed.is_empty()
        {
            let _ = writeln!(out, "  Stack is already up to date.");
        }
        for branch in pruned {
            let _ = writeln!(out, "  pruned merged branch: {branch}");
        }
        for branch in rebased {
            let _ = writeln!(out, "  rebased branch: {branch}");
        }
        for path in auto_resolved {
            let _ = writeln!(out, "  auto-resolved from cache: {path}");
        }
        for branch in pushed {
            let _ = writeln!(out, "  pushed branch: {branch}");
        }
        for item in retargeted {
            let _ = writeln!(
                out,
                "  retargeted {} #{} ({}) -> {}",
                target.kind.short_label(),
                item.number,
                item.head_ref,
                item.base_ref
            );
        }
        for item in refreshed {
            let proof_part = match &item.proof_digest {
                Some(digest) => format!(" [proof: {digest}]"),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "  refreshed {} #{} ({}) description{proof_part}",
                target.kind.short_label(),
                item.number,
                item.head_ref
            );
        }
        for branch in conflicts {
            let _ = writeln!(
                out,
                "  conflict in branch {branch}; run 'ord resolve --list' before pushing"
            );
        }
        ctx.print_human(&out)
    }
}
