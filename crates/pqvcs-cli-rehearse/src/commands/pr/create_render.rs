//! Text and JSON output rendering for `ord pr create`.

use std::fmt::Write as _;

use super::render::{escape_command, style_branch, style_pr_id, style_refs_right};
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::forge::ForgeTarget;
use crate::json;

/// Result of executing or planning one branch request in `ord pr create`.
#[derive(Debug, Clone)]
pub(super) struct CreateOutcome {
    pub action: &'static str,
    pub number: u64,
    pub head_ref: String,
    pub base_ref: String,
    pub title: String,
    pub url: String,
    pub draft: bool,
    pub reviewers: Vec<String>,
    pub proof_digest: Option<String>,
    pub provenance_attached: bool,
    pub command: Option<Vec<String>>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_create_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    dry_run: bool,
    stack: bool,
    pushed: &[String],
    outcomes: &[CreateOutcome],
    warnings: &[String],
    as_json: bool,
) -> Result<(), CliError> {
    if as_json {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr create", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_bool("dry_run", dry_run);
                obj.field_bool("stack", stack);
                obj.field_array("pushed_branches", |arr| {
                    for b in pushed {
                        arr.str(b);
                    }
                });
                obj.field_array("requests", |arr| {
                    for o in outcomes {
                        arr.object(|item| {
                            item.field_str("action", o.action);
                            item.field_u64("number", o.number);
                            item.field_str("head_ref", &o.head_ref);
                            item.field_str("base_ref", &o.base_ref);
                            item.field_str("title", &o.title);
                            item.field_str("url", &o.url);
                            item.field_bool("draft", o.draft);
                            item.field_array("reviewers", |rev_arr| {
                                for reviewer in &o.reviewers {
                                    rev_arr.str(reviewer);
                                }
                            });
                            item.field_opt_str("proof_digest", o.proof_digest.as_deref());
                            item.field_bool("provenance_attached", o.provenance_attached);
                            if let Some(cmd) = &o.command {
                                item.field_array("command", |cmd_arr| {
                                    for arg in cmd {
                                        cmd_arr.str(arg);
                                    }
                                });
                            }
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
        let style = ctx.presentation().style();
        let mut out = String::new();
        if dry_run && !pushed.is_empty() {
            let branch_list = pushed
                .iter()
                .map(|b| style_branch(style, b))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "{} {branch_list}",
                style.warning("Would push branches:")
            );
        }
        for o in outcomes {
            if dry_run {
                let _ = writeln!(
                    out,
                    "{} {} for {}: {}",
                    style.warning("Would create"),
                    target.kind.short_label(),
                    style_refs_right(style, &o.head_ref, &o.base_ref),
                    escape(o.title.as_bytes())
                );
            } else {
                let action_styled = match o.action {
                    "created" | "updated" => style.ok(o.action),
                    _ => style.dim(o.action),
                };
                let pr_part = if o.number > 0 {
                    style_pr_id(style, target.kind.short_label(), o.number)
                } else {
                    target.kind.short_label().to_owned()
                };
                let url_part = if o.url.is_empty() {
                    String::new()
                } else {
                    format!(" {}", style.dim(&format!("({})", escape(o.url.as_bytes()))))
                };
                let _ = writeln!(
                    out,
                    "{action_styled} {pr_part}: {}{url_part}",
                    style_refs_right(style, &o.head_ref, &o.base_ref)
                );
            }
            if !o.reviewers.is_empty() {
                let reviewers = o
                    .reviewers
                    .iter()
                    .map(|r| escape(r.as_bytes()))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "{} {reviewers}", style.dim("  reviewers:"));
            }
            if let Some(digest) = &o.proof_digest {
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.dim("  proof:"),
                    style.revision_id_unique(&escape(digest.as_bytes()))
                );
            }
            if o.provenance_attached {
                let label = if dry_run {
                    "verified offline (would attach)"
                } else {
                    "verified offline (attached)"
                };
                let _ = writeln!(out, "{} {}", style.dim("  provenance:"), style.ok(label));
            }
            if dry_run && let Some(cmd) = &o.command {
                let cmd_str = escape_command(cmd);
                let _ = writeln!(out, "{}", style.dim(&format!("  command: {cmd_str}")));
            }
        }
        ctx.print_human(&out)
    }
}
