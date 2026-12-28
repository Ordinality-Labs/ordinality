//! Preflight-validated bottom-to-top stacked PR/MR merge (`ord pr merge --stack`).
//!
//! Discovers the ordered local branch stack under a read lock, releases all
//! Ordinality locks, validates that every targeted PR/MR is open, non-draft,
//! and free of failing checks (unless `--skip-checks` is passed), then merges
//! each PR sequentially from bottom to top while retargeting each immediate
//! child PR onto trunk and refreshing surviving stack navigation links.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::{open_index_read_only, RunContext};
use pqvcs_cli_git::git::remotes::resolve_remote_trunk;
use pqvcs_cli_runtime::term::ProgressReporter;

use super::stack::{
    collect_ordered_stack, plan_stack_nav_edits, select_best_pr, StackEntry, StackPrEdit,
    StackPrSnapshot,
};
use super::PrMergeArgs;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel_with_progress, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, validate_remote_name, ChangeRequestSummary,
    ChangeRequestView, CheckStatus, ForgeTarget, MergeMethod, MergeRequestOptions, PlannedForgeOp,
};
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::repo::LockMode;

#[derive(Debug, Clone)]
struct TargetedPr {
    number: u64,
    head_ref: String,
    base_ref: String,
    url: String,
}

#[derive(Debug, Clone)]
struct PlannedEditCommand {
    number: u64,
    head_ref: String,
    base_ref: String,
    base_changed: bool,
    body_changed: bool,
    command: Vec<String>,
}

#[derive(Debug, Clone)]
struct PlannedMergeStep {
    number: u64,
    head_ref: String,
    base_ref: String,
    url: String,
    command: Vec<String>,
    follow_up_edits: Vec<PlannedEditCommand>,
}

#[derive(Debug, Clone)]
struct RetargetRecord {
    number: u64,
    head_ref: String,
    base_ref: String,
}

/// Splits an ordered stack into `(targeted, remaining_above)` using `--up-to`.
pub(super) fn slice_stack_up_to<'a>(
    stack: &'a [StackEntry],
    up_to: Option<&str>,
) -> Result<(&'a [StackEntry], &'a [StackEntry]), CliError> {
    let Some(target_branch) = up_to else {
        return Ok((stack, &[]));
    };
    let Some(pos) = stack
        .iter()
        .position(|entry| entry.head_ref == target_branch)
    else {
        let available: Vec<&str> = stack.iter().map(|e| e.head_ref.as_str()).collect();
        return Err(CliError::Forge(format!(
            "--up-to branch '{target_branch}' was not found in the current stack (available: {})",
            available.join(", ")
        )));
    };
    Ok(stack.split_at(pos.saturating_add(1)))
}

/// Returns checks whose normalized bucket indicates failure or cancellation.
pub(super) fn failing_checks(checks: &[CheckStatus]) -> Vec<&CheckStatus> {
    checks
        .iter()
        .filter(|check| {
            check.bucket.eq_ignore_ascii_case("fail") || check.bucket.eq_ignore_ascii_case("cancel")
        })
        .collect()
}

pub(super) fn merge_stack(
    args: &PrMergeArgs,
    method: MergeMethod,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if let Some(up_to) = args.up_to.as_deref() {
        validate_branch_name(up_to)?;
    }

    // Phase 1: open repo under LockMode::Read, resolve target/remote/trunk and
    // ordered stack, then release all locks before invoking external forge CLIs.
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("discovering local stack...");
    let overrides = args.overrides.to_overrides();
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

    let idx = open_index_read_only(&repo)?;
    let stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
    drop(idx);
    drop(repo);

    if stack.is_empty() {
        return Err(CliError::Forge(format!(
            "no local stack branches found ahead of '{trunk}'"
        )));
    }
    let (targeted_entries, upper_entries) = slice_stack_up_to(&stack, args.up_to.as_deref())?;

    // Phase 2: discover PR/MR metadata and validate readiness in bounded parallel
    // (no Ordinality repository lock held).
    let adapter = adapter_for(target.kind);
    let label = target.kind.short_label();
    let stack_total = u64::try_from(stack.len()).unwrap_or(u64::MAX);
    progress.phase_with_count("querying forge pull requests...", 0, Some(stack_total));
    let lookup_results = run_bounded_parallel_with_progress(
        &stack,
        DEFAULT_FORGE_CONCURRENCY,
        |entry| adapter.find_by_head(&target, &entry.head_ref, "all"),
        |done, total| progress.set_count(done, Some(total)),
    )?;
    let mut summary_by_head: BTreeMap<String, ChangeRequestSummary> = BTreeMap::new();
    for (entry, matches) in stack.iter().zip(lookup_results) {
        if let Some(best) = select_best_pr(&matches) {
            summary_by_head.insert(entry.head_ref.clone(), best.clone());
        }
    }

    let mut blockers: Vec<String> = Vec::new();
    let mut open_targeted: Vec<(usize, u64)> = Vec::new();
    for (idx, entry) in targeted_entries.iter().enumerate() {
        match summary_by_head.get(&entry.head_ref) {
            None => {
                blockers.push(format!(
                    "branch '{}' has no {label} on {}",
                    entry.head_ref,
                    target.repo_arg()
                ));
            }
            Some(summary) if !summary.state.eq_ignore_ascii_case("OPEN") => {
                blockers.push(format!(
                    "{label} #{} ({}) is {}, not OPEN",
                    summary.number, entry.head_ref, summary.state
                ));
            }
            Some(summary) => {
                open_targeted.push((idx, summary.number));
            }
        }
    }

    // Fetch full views (for `is_draft`, fresh body, and url) in bounded parallel.
    let open_total = u64::try_from(open_targeted.len()).unwrap_or(u64::MAX);
    if !open_targeted.is_empty() {
        progress.phase_with_count("inspecting pull requests...", 0, Some(open_total));
    }
    let views = run_bounded_parallel_with_progress(
        &open_targeted,
        DEFAULT_FORGE_CONCURRENCY,
        |(_, number)| adapter.view(&target, *number),
        |done, total| progress.set_count(done, Some(total)),
    )?;
    let mut view_by_idx: BTreeMap<usize, ChangeRequestView> = BTreeMap::new();
    for ((idx, _), view) in open_targeted.iter().zip(views) {
        if let Some(entry) = targeted_entries.get(*idx) {
            if !view.state.eq_ignore_ascii_case("OPEN") {
                blockers.push(format!(
                    "{label} #{} ({}) is {}, not OPEN",
                    view.number, entry.head_ref, view.state
                ));
            } else if view.is_draft {
                blockers.push(format!(
                    "{label} #{} ({}) is a draft",
                    view.number, entry.head_ref
                ));
            }
        }
        view_by_idx.insert(*idx, view);
    }

    // Fetch CI checks in bounded parallel unless `--skip-checks` was passed.
    if !args.skip_checks && !open_targeted.is_empty() {
        progress.phase_with_count(
            "checking pull request status checks...",
            0,
            Some(open_total),
        );
        let check_results = run_bounded_parallel_with_progress(
            &open_targeted,
            DEFAULT_FORGE_CONCURRENCY,
            |(_, number)| adapter.checks(&target, *number),
            |done, total| progress.set_count(done, Some(total)),
        )?;
        for ((idx, number), checks) in open_targeted.iter().zip(check_results) {
            let failed = failing_checks(&checks);
            if !failed.is_empty() {
                let head = targeted_entries
                    .get(*idx)
                    .map(|e| e.head_ref.as_str())
                    .unwrap_or_default();
                let names: Vec<String> = failed
                    .iter()
                    .map(|c| format!("{} [{}]", c.name, c.state))
                    .collect();
                blockers.push(format!(
                    "{label} #{number} ({head}) has failing checks: {}",
                    names.join(", ")
                ));
            }
        }
    }

    if !blockers.is_empty() {
        let mut msg = String::from("stack merge aborted by preflight validation:");
        for blocker in &blockers {
            let _ = write!(msg, "\n  - {blocker}");
        }
        msg.push_str(
            "\nhint: resolve the blocking items, pass --up-to <BRANCH> to merge a ready bottom prefix, or pass --skip-checks to bypass CI checks",
        );
        return Err(CliError::Forge(msg));
    }

    // Build ordered targeted list and initial surviving stack snapshots.
    let mut targeted_prs: Vec<TargetedPr> = Vec::with_capacity(targeted_entries.len());
    let mut surviving: Vec<StackPrSnapshot> = Vec::with_capacity(stack.len());
    for (idx, entry) in targeted_entries.iter().enumerate() {
        let Some(view) = view_by_idx.get(&idx) else {
            continue;
        };
        let url = if !view.url.is_empty() {
            view.url.clone()
        } else {
            summary_by_head
                .get(&entry.head_ref)
                .map(|s| s.url.clone())
                .unwrap_or_default()
        };
        let current_base_ref = if !view.base_ref.is_empty() {
            view.base_ref.clone()
        } else {
            summary_by_head
                .get(&entry.head_ref)
                .map(|s| s.base_ref.clone())
                .unwrap_or_else(|| entry.base_ref.clone())
        };
        targeted_prs.push(TargetedPr {
            number: view.number,
            head_ref: entry.head_ref.clone(),
            base_ref: entry.base_ref.clone(),
            url: url.clone(),
        });
        surviving.push(StackPrSnapshot {
            number: view.number,
            head_ref: entry.head_ref.clone(),
            base_ref: entry.base_ref.clone(),
            current_base_ref,
            url,
            body: Some(view.body.clone()),
        });
    }
    for entry in upper_entries {
        if let Some(summary) = summary_by_head.get(&entry.head_ref)
            && summary.state.eq_ignore_ascii_case("OPEN")
        {
            surviving.push(StackPrSnapshot {
                number: summary.number,
                head_ref: entry.head_ref.clone(),
                base_ref: entry.base_ref.clone(),
                current_base_ref: summary.base_ref.clone(),
                url: summary.url.clone(),
                body: summary.body.clone(),
            });
        }
    }

    if args.dry_run {
        let mut sim_surviving = surviving.clone();
        let mut steps: Vec<PlannedMergeStep> = Vec::with_capacity(targeted_prs.len());
        for pr in &targeted_prs {
            let options = MergeRequestOptions {
                number: pr.number,
                method,
                delete_branch: args.delete_branch,
                auto: args.auto,
            };
            let command = adapter.plan_command(&target, PlannedForgeOp::Merge(&options));
            let edits = advance_surviving_after_merge(&mut sim_surviving, &pr.head_ref, &trunk);
            let follow_up_edits = edits
                .iter()
                .map(|edit| PlannedEditCommand {
                    number: edit.number,
                    head_ref: edit.head_ref.clone(),
                    base_ref: edit.base_ref.clone(),
                    base_changed: edit.base_changed,
                    body_changed: edit.body_changed,
                    command: adapter.plan_command(&target, PlannedForgeOp::Edit(&edit.request)),
                })
                .collect();
            apply_edits_in_memory(&mut sim_surviving, &edits);
            steps.push(PlannedMergeStep {
                number: pr.number,
                head_ref: pr.head_ref.clone(),
                base_ref: pr.base_ref.clone(),
                url: pr.url.clone(),
                command,
                follow_up_edits,
            });
        }
        progress.finish();
        return render_stack_dry_run(ctx, &target, &trunk, args, method, &steps, &sim_surviving);
    }

    // Phase 3: merge validated PRs sequentially bottom to top, retargeting the
    // immediate child PR onto trunk and refreshing surviving stack navigation
    // blocks after each successful merge.
    let merge_total = u64::try_from(targeted_prs.len()).unwrap_or(u64::MAX);
    let mut merged: Vec<TargetedPr> = Vec::new();
    let mut retargeted: Vec<RetargetRecord> = Vec::new();
    for (pos, pr) in targeted_prs.iter().enumerate() {
        let done_before = u64::try_from(pos).unwrap_or(u64::MAX);
        progress.phase_with_count(
            "merging stacked pull requests...",
            done_before,
            Some(merge_total),
        );
        let options = MergeRequestOptions {
            number: pr.number,
            method,
            delete_branch: args.delete_branch,
            auto: args.auto,
        };
        if let Err(err) = adapter.merge(&target, &options) {
            return Err(format_mid_stack_failure(
                label,
                pr,
                &err,
                &merged,
                targeted_prs.get(pos..).unwrap_or_default(),
            ));
        }
        merged.push(pr.clone());
        progress.set_count(done_before.saturating_add(1), Some(merge_total));

        let edits = advance_surviving_after_merge(&mut surviving, &pr.head_ref, &trunk);
        if !edits.is_empty() {
            let edit_total = u64::try_from(edits.len()).unwrap_or(u64::MAX);
            progress.phase_with_count("updating pull requests...", 0, Some(edit_total));
            let _ = run_bounded_parallel_with_progress(
                &edits,
                DEFAULT_FORGE_CONCURRENCY,
                |edit| adapter.edit(&target, &edit.request),
                |done, total| progress.set_count(done, Some(total)),
            )?;
            for edit in &edits {
                if edit.base_changed {
                    retargeted.push(RetargetRecord {
                        number: edit.number,
                        head_ref: edit.head_ref.clone(),
                        base_ref: edit.base_ref.clone(),
                    });
                }
            }
            apply_edits_in_memory(&mut surviving, &edits);
        }
    }

    progress.finish();
    render_stack_live(
        ctx,
        &target,
        &trunk,
        args,
        method,
        &merged,
        &retargeted,
        &surviving,
    )
}

fn advance_surviving_after_merge(
    surviving: &mut Vec<StackPrSnapshot>,
    merged_head: &str,
    trunk: &str,
) -> Vec<StackPrEdit> {
    surviving.retain(|item| item.head_ref != merged_head);
    for item in surviving.iter_mut() {
        if item.base_ref == merged_head {
            item.base_ref = trunk.to_owned();
        }
    }
    plan_stack_nav_edits(surviving)
}

fn apply_edits_in_memory(surviving: &mut [StackPrSnapshot], edits: &[StackPrEdit]) {
    for edit in edits {
        if let Some(item) = surviving.iter_mut().find(|s| s.number == edit.number) {
            if let Some(base) = edit.request.base_ref.as_deref() {
                item.current_base_ref = base.to_owned();
            }
            if let Some(body) = edit.request.body.as_deref() {
                item.body = Some(body.to_owned());
            }
        }
    }
}

fn format_mid_stack_failure(
    label: &str,
    failed: &TargetedPr,
    err: &CliError,
    merged: &[TargetedPr],
    remaining: &[TargetedPr],
) -> CliError {
    let mut msg = format!(
        "stack merge stopped at {label} #{} ({}): {err}",
        failed.number, failed.head_ref
    );
    if !merged.is_empty() {
        let merged_list: Vec<String> = merged
            .iter()
            .map(|p| format!("#{} ({})", p.number, p.head_ref))
            .collect();
        let _ = write!(msg, "\n  already merged: {}", merged_list.join(", "));
    }
    if !remaining.is_empty() {
        let rem_list: Vec<String> = remaining
            .iter()
            .map(|p| format!("#{} ({})", p.number, p.head_ref))
            .collect();
        let _ = write!(msg, "\n  remaining stack: {}", rem_list.join(", "));
    }
    msg.push_str(
        "\nhint: run 'ord pr sync' to rebase remaining branches onto trunk and refresh pull requests before retrying",
    );
    CliError::Forge(msg)
}

#[allow(clippy::too_many_arguments)]
fn render_stack_dry_run(
    ctx: &RunContext,
    target: &ForgeTarget,
    trunk: &str,
    args: &PrMergeArgs,
    method: MergeMethod,
    steps: &[PlannedMergeStep],
    remaining: &[StackPrSnapshot],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let planned_json: Vec<Json> = steps
            .iter()
            .map(|step| {
                let edits_json: Vec<Json> = step
                    .follow_up_edits
                    .iter()
                    .map(|edit| {
                        Json::Object(vec![
                            ("number", Json::Number(edit.number)),
                            ("head_ref", Json::text(&edit.head_ref)),
                            ("base_ref", Json::text(&edit.base_ref)),
                            ("base_changed", Json::Bool(edit.base_changed)),
                            ("body_changed", Json::Bool(edit.body_changed)),
                            (
                                "command",
                                Json::Array(edit.command.iter().map(Json::text).collect()),
                            ),
                        ])
                    })
                    .collect();
                Json::Object(vec![
                    ("number", Json::Number(step.number)),
                    ("head_ref", Json::text(&step.head_ref)),
                    ("base_ref", Json::text(&step.base_ref)),
                    ("url", Json::text(&step.url)),
                    (
                        "command",
                        Json::Array(step.command.iter().map(Json::text).collect()),
                    ),
                    ("follow_up_edits", Json::Array(edits_json)),
                ])
            })
            .collect();
        let rem_json: Vec<Json> = remaining
            .iter()
            .map(|item| {
                Json::Object(vec![
                    ("number", Json::Number(item.number)),
                    ("head_ref", Json::text(&item.head_ref)),
                    ("base_ref", Json::text(&item.base_ref)),
                ])
            })
            .collect();
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("trunk", Json::text(trunk)),
            ("stack", Json::Bool(true)),
            ("method", Json::text(method.as_str())),
            ("delete_branch", Json::Bool(args.delete_branch)),
            ("auto", Json::Bool(args.auto)),
            ("skip_checks", Json::Bool(args.skip_checks)),
            ("dry_run", Json::Bool(true)),
            ("planned", Json::Array(planned_json)),
            ("merged", Json::Array(Vec::new())),
            ("retargeted", Json::Array(Vec::new())),
            ("remaining", Json::Array(rem_json)),
        ];
        if let Some(up_to) = args.up_to.as_deref() {
            fields.push(("up_to", Json::text(up_to)));
        }
        ctx.print_stdout(&json::success("pr merge", Json::Object(fields)))
    } else {
        let label = target.kind.short_label();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would merge {} stacked {label}(s) into {trunk} ({}) in {}:",
            steps.len(),
            method.as_str(),
            target.repo_arg()
        );
        for (idx, step) in steps.iter().enumerate() {
            let pos = idx.saturating_add(1);
            let _ = writeln!(
                out,
                "  {pos}. merge {label} #{} ({}) <- {}",
                step.number, step.head_ref, step.base_ref
            );
            let _ = writeln!(out, "     command: {}", step.command.join(" "));
            for edit in &step.follow_up_edits {
                let _ = writeln!(
                    out,
                    "     follow-up edit {label} #{} ({}): {}",
                    edit.number,
                    edit.head_ref,
                    edit.command.join(" ")
                );
            }
        }
        ctx.print_human(&out)
    }
}

#[allow(clippy::too_many_arguments)]
fn render_stack_live(
    ctx: &RunContext,
    target: &ForgeTarget,
    trunk: &str,
    args: &PrMergeArgs,
    method: MergeMethod,
    merged: &[TargetedPr],
    retargeted: &[RetargetRecord],
    remaining: &[StackPrSnapshot],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let merged_json: Vec<Json> = merged
            .iter()
            .map(|pr| {
                Json::Object(vec![
                    ("number", Json::Number(pr.number)),
                    ("head_ref", Json::text(&pr.head_ref)),
                    ("base_ref", Json::text(&pr.base_ref)),
                    ("url", Json::text(&pr.url)),
                ])
            })
            .collect();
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
        let rem_json: Vec<Json> = remaining
            .iter()
            .map(|item| {
                Json::Object(vec![
                    ("number", Json::Number(item.number)),
                    ("head_ref", Json::text(&item.head_ref)),
                    ("base_ref", Json::text(&item.base_ref)),
                ])
            })
            .collect();
        let mut fields = vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("trunk", Json::text(trunk)),
            ("stack", Json::Bool(true)),
            ("method", Json::text(method.as_str())),
            ("delete_branch", Json::Bool(args.delete_branch)),
            ("auto", Json::Bool(args.auto)),
            ("skip_checks", Json::Bool(args.skip_checks)),
            ("dry_run", Json::Bool(false)),
            ("merged", Json::Array(merged_json)),
            ("retargeted", Json::Array(retarget_json)),
            ("remaining", Json::Array(rem_json)),
        ];
        if let Some(up_to) = args.up_to.as_deref() {
            fields.push(("up_to", Json::text(up_to)));
        }
        ctx.print_stdout(&json::success("pr merge", Json::Object(fields)))
    } else {
        let label = target.kind.short_label();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Merged {} stacked {label}(s) into {trunk} ({}) in {}:",
            merged.len(),
            method.as_str(),
            target.repo_arg()
        );
        for pr in merged {
            let _ = writeln!(out, "  merged {label} #{} ({})", pr.number, pr.head_ref);
        }
        for r in retargeted {
            let _ = writeln!(
                out,
                "  retargeted {label} #{} ({}) -> {}",
                r.number, r.head_ref, r.base_ref
            );
        }
        for item in remaining {
            let _ = writeln!(
                out,
                "  remaining {label} #{} ({}) -> {}",
                item.number, item.head_ref, item.base_ref
            );
        }
        ctx.print_human(&out)
    }
}
