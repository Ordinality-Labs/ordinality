//! Stack topology status (`ord pr status --stack`) joining local bottom-to-top
//! stack order with forge PR state, CI check buckets, and review decisions.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::{open_index_read_only, RunContext};
use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_remote_trunk};

use super::lifecycle::PrStatusArgs;
use super::render::{
    style_pr_id, style_refs_right, style_review_decision, style_stack_checks_summary,
    style_state_badge,
};
use super::stack::{collect_ordered_stack, StackEntry};
use super::sync::select_best_pr;
use crate::display::escape;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, validate_remote_name, ChangeRequestView, CheckStatus,
    ReviewFeedback,
};
use crate::git::binary::Git;
use crate::json::{self, JsonObject, JsonSink};
use crate::repo::LockMode;

/// Aggregated CI check counts by normalized bucket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct CheckBucketSummary {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub pending: usize,
    pub skipping: usize,
    pub cancel: usize,
}

impl CheckBucketSummary {
    pub(super) fn from_checks(checks: &[CheckStatus]) -> Self {
        let mut summary = Self {
            total: checks.len(),
            ..Self::default()
        };
        for check in checks {
            match check.bucket.as_str() {
                "pass" => summary.pass = summary.pass.saturating_add(1),
                "fail" => summary.fail = summary.fail.saturating_add(1),
                "skipping" => summary.skipping = summary.skipping.saturating_add(1),
                "cancel" => summary.cancel = summary.cancel.saturating_add(1),
                _ => summary.pending = summary.pending.saturating_add(1),
            }
        }
        summary
    }

    pub(super) fn overall_status(&self) -> &'static str {
        if self.total == 0 {
            "none"
        } else if self.fail > 0 || self.cancel > 0 {
            "fail"
        } else if self.pending > 0 {
            "pending"
        } else {
            "pass"
        }
    }

    pub(super) fn has_blocking_checks(&self) -> bool {
        self.fail > 0 || self.pending > 0 || self.cancel > 0
    }

    pub(super) fn write_json<S: JsonSink>(&self, obj: &mut JsonObject<'_, S>) {
        self.write_json_with_status(obj, self.overall_status());
    }

    pub(super) fn write_json_with_status<S: JsonSink>(
        &self,
        obj: &mut JsonObject<'_, S>,
        summary: &str,
    ) {
        obj.field_str("summary", summary);
        obj.field_u64("total", self.total as u64);
        obj.field_u64("pass", self.pass as u64);
        obj.field_u64("fail", self.fail as u64);
        obj.field_u64("pending", self.pending as u64);
        obj.field_u64("skipping", self.skipping as u64);
        obj.field_u64("cancel", self.cancel as u64);
    }
}

struct StackStatusRow {
    position: usize,
    entry: StackEntry,
    is_current: bool,
    pr: Option<ChangeRequestView>,
    checks: CheckBucketSummary,
    checks_available: bool,
    reviews_available: bool,
    review_decision: Option<String>,
    unresolved_threads: usize,
    ready: bool,
}

pub(super) fn status_stack(args: &PrStatusArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();

    // Phase 1: open repo under LockMode::Read, gather target, trunk, current
    // branch, and ordered local stack, then release the lock before forge calls.
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let repo_root = repo.root().to_path_buf();
    let git = Git::find(&repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let (target, remote_opt) = resolve_from_git(&git, &overrides)?;
    let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
    validate_remote_name(&remote)?;
    let trunk = match args.base.as_deref() {
        Some(base) => {
            validate_branch_name(base)?;
            base.to_owned()
        }
        None => resolve_remote_trunk(&git, &remote).unwrap_or_else(|| "main".to_owned()),
    };
    validate_branch_name(&trunk)?;
    let current_branch = current_attached_branch(&git);
    let idx = open_index_read_only(&repo)?;
    let stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
    drop(idx);
    drop(repo);

    // Phase 2: query forge PRs, metadata, CI checks, and review decisions in
    // bounded parallel with no repository lock held.
    let adapter = adapter_for(target.kind);
    let caps = adapter.capabilities(&target);
    let lookup_results = run_bounded_parallel(&stack, DEFAULT_FORGE_CONCURRENCY, |entry| {
        adapter.find_by_head(&target, &entry.head_ref, "all")
    })?;

    let matched_numbers: Vec<Option<u64>> = lookup_results
        .iter()
        .map(|matches| select_best_pr(matches).map(|pr| pr.number))
        .collect();

    type StackNodeDetails = Option<(
        ChangeRequestView,
        Option<Vec<CheckStatus>>,
        Option<ReviewFeedback>,
    )>;
    let details: Vec<StackNodeDetails> =
        run_bounded_parallel(&matched_numbers, DEFAULT_FORGE_CONCURRENCY, |num_opt| {
            let Some(number) = *num_opt else {
                return Ok(None);
            };
            let view = adapter.view(&target, number)?;
            let checks = if caps.checks {
                Some(adapter.checks(&target, number, false)?)
            } else {
                None
            };
            let reviews = if caps.reviews {
                Some(adapter.reviews(&target, number)?)
            } else {
                None
            };
            Ok(Some((view, checks, reviews)))
        })?;

    let mut rows = Vec::with_capacity(stack.len());
    for (idx, (entry, detail_opt)) in stack.into_iter().zip(details).enumerate() {
        let is_current = current_branch.as_deref() == Some(entry.head_ref.as_str());
        let (pr, checks, review_decision, unresolved_threads, ready) =
            if let Some((view, check_list_opt, feedback_opt)) = detail_opt {
                let bucket_summary = check_list_opt
                    .as_deref()
                    .map(CheckBucketSummary::from_checks)
                    .unwrap_or_default();
                let (decision, unresolved) = match feedback_opt {
                    Some(feedback) => {
                        let unresolved = feedback.unresolved_thread_count();
                        (feedback.review_decision, unresolved)
                    }
                    None => (None, 0),
                };
                let is_open = view.state.eq_ignore_ascii_case("OPEN");
                let is_approved = decision.as_deref() == Some("APPROVED");
                let ready = caps.checks
                    && caps.reviews
                    && is_open
                    && !view.is_draft
                    && is_approved
                    && !bucket_summary.has_blocking_checks();
                (Some(view), bucket_summary, decision, unresolved, ready)
            } else {
                (None, CheckBucketSummary::default(), None, 0, false)
            };
        rows.push(StackStatusRow {
            position: idx.saturating_add(1),
            entry,
            is_current,
            pr,
            checks,
            checks_available: caps.checks,
            reviews_available: caps.reviews,
            review_decision,
            unresolved_threads,
            ready,
        });
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr status", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_str("trunk", &trunk);
                obj.field_opt_str("branch", current_branch.as_deref());
                obj.field_bool("stack", true);
                obj.field_array("entries", |arr| {
                    for row in &rows {
                        arr.object(|o| {
                            o.field_u64("position", row.position as u64);
                            o.field_str("head_ref", &row.entry.head_ref);
                            o.field_str("base_ref", &row.entry.base_ref);
                            o.field_bool("is_current", row.is_current);
                            match &row.pr {
                                Some(view) => o.field_object("pr", |pr| {
                                    pr.field_u64("number", view.number);
                                    pr.field_str("title", &view.title);
                                    pr.field_str("state", &view.state);
                                    pr.field_bool("draft", view.is_draft);
                                    pr.field_str("base_ref", &view.base_ref);
                                    pr.field_str("head_ref", &view.head_ref);
                                    pr.field_str("url", &view.url);
                                }),
                                None => o.field_null("pr"),
                            }
                            o.field_object("checks", |c| {
                                if row.checks_available {
                                    row.checks.write_json(c);
                                } else {
                                    row.checks.write_json_with_status(c, "unavailable");
                                }
                            });
                            o.field_bool("checks_supported", row.checks_available);
                            o.field_bool("reviews_supported", row.reviews_available);
                            o.field_opt_str("review_decision", row.review_decision.as_deref());
                            o.field_u64("unresolved_threads", row.unresolved_threads as u64);
                            o.field_bool("ready", row.ready);
                        });
                    }
                });
            });
        })
    } else {
        let style = ctx.presentation().style();
        let label = target.kind.short_label();
        let repo_escaped = escape(target.repo_arg().as_bytes());
        let trunk_escaped = escape(trunk.as_bytes());
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{}",
            style.header(&format!(
                "Stack status for {repo_escaped} ({}, trunk: {trunk_escaped}):",
                target.kind.as_str()
            ))
        );
        if rows.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                style.dim(&format!(
                    "  No local stack branches ahead of {trunk_escaped}."
                ))
            );
        } else {
            let sep = style.dim("|");
            let checks_label = style.dim("checks:");
            let review_label = style.dim("review:");
            for row in &rows {
                let marker = if row.is_current {
                    style.working_copy("*")
                } else {
                    " ".to_owned()
                };
                let refs = style_refs_right(style, &row.entry.head_ref, &row.entry.base_ref);
                let pr_part = match &row.pr {
                    Some(view) => {
                        let state = if view.is_draft {
                            "DRAFT"
                        } else {
                            view.state.as_str()
                        };
                        format!(
                            "{} {} {}",
                            style_pr_id(style, label, view.number),
                            style_state_badge(style, state, view.is_draft),
                            escape(view.title.as_bytes())
                        )
                    }
                    None => style.dim(&format!("(no {label})")),
                };
                let checks_part = if row.checks_available {
                    style_stack_checks_summary(
                        style,
                        row.checks.overall_status(),
                        row.checks.total,
                        row.checks.pass,
                        row.checks.fail,
                        row.checks.pending,
                    )
                } else {
                    style.dim("unavailable")
                };
                let review_part = if row.reviews_available {
                    style_review_decision(style, row.review_decision.as_deref())
                } else {
                    style.dim("unavailable")
                };
                let unresolved_part = if row.unresolved_threads > 0 {
                    format!(
                        " {}",
                        style.warning(&format!("unresolved={}", row.unresolved_threads))
                    )
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    " {marker}{}. {refs} {sep} {pr_part} {sep} {checks_label} {checks_part} {sep} {review_label} {review_part}{unresolved_part}",
                    row.position
                );
            }
        }
        ctx.print_paged(&out)
    }
}
