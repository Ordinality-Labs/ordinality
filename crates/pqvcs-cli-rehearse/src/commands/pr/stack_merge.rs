//! Stack landing (`ord pr merge --stack [--upto <BRANCH|NUMBER>]`):
//! fail-closed preflight validation, `--dry-run` command planning, layer-by-layer
//! merging with queue/auto-merge polling, between-layer restack & `--force-with-lease`
//! push, child retargeting + CI check waits, and surviving stack link refreshes.

mod cli_args;
pub(super) mod orchestrate;
#[cfg(test)]
mod orchestrate_tests;
mod render;

use std::fmt::Write as _;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli_engine::commands::{open_index_read_only, RunContext};
use pqvcs_cli_git::git::remotes::resolve_remote_trunk;
use pqvcs_cli_runtime::RemoteActionApproval;

use self::orchestrate::{orchestrate_stack_merge, OrchestrateConfig, StackRestacker};
use self::render::{render_merge_stack_dry_run, render_merge_stack_output, PlannedStep};
use super::checks::{WATCH_INTERVAL_ENV, WATCH_TIMEOUT_ENV};
use super::stack::{collect_ordered_stack, upsert_stack_section, StackEntry, StackLink};
use super::stack_status::CheckBucketSummary;
use super::sync::{restack_after_layer_merge, select_best_pr, LayerRestackOutcome};
use super::{
    escape_command, resolve_pr_number, resolve_target_releasing_lock, style_pr_id, PrMergeArgs,
};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, require_capability, validate_branch_name, validate_remote_name, ChangeRequestView,
    CheckStatus, EditChangeRequest, MergeMethod, MergeOutcome, MergeRequestOptions, PlannedForgeOp,
    ReviewFeedback,
};
use crate::git::binary::Git;
use crate::json;
use crate::repo::LockMode;

/// Entrypoint for `ord pr merge` (single PR or `--stack`).
pub(super) fn merge_single_or_stack(args: &PrMergeArgs, ctx: &RunContext) -> Result<(), CliError> {
    let method = if args.squash {
        MergeMethod::Squash
    } else if args.rebase {
        MergeMethod::Rebase
    } else {
        MergeMethod::Merge
    };
    if args.stack {
        return merge_stack(args, method, ctx);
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

/// One stack branch joined with its forge PR details for stack landing.
#[derive(Debug, Clone)]
pub(super) struct StackMergeNode {
    pub head_ref: String,
    pub base_ref: String,
    pub pr: Option<ChangeRequestView>,
    pub checks: Vec<CheckStatus>,
    pub reviews: Option<ReviewFeedback>,
}

/// Resolves `--upto <BRANCH|NUMBER>` against an ordered stack, returning the
/// inclusive end index of the target prefix.
pub(super) fn resolve_upto_index(
    nodes: &[(String, Option<u64>)],
    upto: Option<&str>,
) -> Result<usize, CliError> {
    if nodes.is_empty() {
        return Err(CliError::Forge(
            "no local stack branches found ahead of trunk".to_owned(),
        ));
    }
    let Some(raw) = upto else {
        return Ok(nodes.len().saturating_sub(1));
    };
    let trimmed = raw.trim();
    if let Some(idx) = nodes.iter().position(|(head, _)| head == trimmed) {
        return Ok(idx);
    }
    let num_candidate = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if let Ok(number) = num_candidate.parse::<u64>()
        && let Some(idx) = nodes.iter().position(|(_, pr_num)| *pr_num == Some(number))
    {
        return Ok(idx);
    }
    Err(CliError::Forge(format!(
        "--upto target '{trimmed}' was not found in the local stack"
    )))
}

/// Options governing fail-closed preflight validation during stack merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PreflightOptions {
    pub checks_supported: bool,
    pub reviews_supported: bool,
    pub skip_checks: bool,
    pub skip_reviews: bool,
}

#[cfg(test)]
impl PreflightOptions {
    pub(super) const fn strict() -> Self {
        Self {
            checks_supported: true,
            reviews_supported: true,
            skip_checks: false,
            skip_reviews: false,
        }
    }
}

/// Evaluates fail-closed preflight readiness for one targeted stack node.
/// Returns a list of blocking reasons (empty means ready to merge).
#[cfg(test)]
pub(super) fn preflight_blockers(node: &StackMergeNode) -> Vec<String> {
    preflight_blockers_with_options(node, PreflightOptions::strict())
}

/// Evaluates fail-closed preflight readiness for one targeted stack node,
/// honoring adapter capabilities and explicit `--skip-checks` / `--skip-reviews` flags.
pub(super) fn preflight_blockers_with_options(
    node: &StackMergeNode,
    opts: PreflightOptions,
) -> Vec<String> {
    let mut reasons = Vec::new();
    let Some(view) = &node.pr else {
        reasons.push("no linked pull/merge request found".to_owned());
        return reasons;
    };
    if !view.state.eq_ignore_ascii_case("OPEN") {
        reasons.push(format!("state is {} (expected OPEN)", view.state));
    }
    if view.is_draft {
        reasons.push("marked as draft".to_owned());
    }
    if !opts.skip_reviews {
        if !opts.reviews_supported {
            reasons.push(
                "review approval verification is not supported by this forge adapter (pass --skip-reviews to proceed)"
                    .to_owned(),
            );
        } else {
            let decision = node
                .reviews
                .as_ref()
                .and_then(|r| r.review_decision.as_deref());
            if decision != Some("APPROVED") {
                let label = decision.unwrap_or("NONE");
                reasons.push(format!("review decision is {label} (expected APPROVED)"));
            }
        }
    }
    if !opts.skip_checks {
        if !opts.checks_supported {
            reasons.push(
                "CI check verification is not supported by this forge adapter (pass --skip-checks to proceed)"
                    .to_owned(),
            );
        } else {
            let buckets = CheckBucketSummary::from_checks(&node.checks);
            if buckets.fail > 0 || buckets.cancel > 0 {
                let names: Vec<&str> = node
                    .checks
                    .iter()
                    .filter(|c| matches!(c.bucket.as_str(), "fail" | "cancel"))
                    .map(|c| c.name.as_str())
                    .collect();
                reasons.push(format!("failing CI checks ({})", names.join(", ")));
            }
            if buckets.pending > 0 {
                let names: Vec<&str> = node
                    .checks
                    .iter()
                    .filter(|c| {
                        !matches!(c.bucket.as_str(), "pass" | "fail" | "skipping" | "cancel")
                    })
                    .map(|c| c.name.as_str())
                    .collect();
                reasons.push(format!("pending CI checks ({})", names.join(", ")));
            }
        }
    }
    reasons
}

pub(super) fn build_surviving_edit(
    rel_idx: usize,
    node: &StackMergeNode,
    trunk: &str,
    surviving_links: &[StackLink],
) -> Option<EditChangeRequest> {
    let view = node.pr.as_ref()?;
    let new_base = if rel_idx == 0 { Some(trunk) } else { None };
    let base_changed = new_base.is_some_and(|expected| view.base_ref != expected);
    let should_update_stack =
        surviving_links.len() > 1 || view.body.contains("<!-- ord-stack:begin -->");
    let updated_body = if should_update_stack && !surviving_links.is_empty() {
        let mut desired = view.body.clone();
        upsert_stack_section(&mut desired, surviving_links, &node.head_ref);
        (desired != view.body).then_some(desired)
    } else {
        None
    };
    if !base_changed && updated_body.is_none() {
        return None;
    }
    Some(EditChangeRequest {
        number: view.number,
        base_ref: base_changed.then(|| trunk.to_owned()),
        body: updated_body,
        ..EditChangeRequest::default()
    })
}

struct LiveStackRestacker<'a> {
    ctx: &'a RunContext,
    git: &'a Git,
    remote: &'a str,
    trunk: &'a str,
}

impl StackRestacker for LiveStackRestacker<'_> {
    fn restack_after_merge(
        &mut self,
        stack_pairs: &[(String, String)],
        merged_head: &str,
        approval: &RemoteActionApproval,
    ) -> Result<LayerRestackOutcome, CliError> {
        restack_after_layer_merge(
            self.ctx,
            self.git,
            self.remote,
            self.trunk,
            stack_pairs,
            merged_head,
            approval,
        )
    }
}

fn effective_poll_interval(args: &PrMergeArgs) -> Duration {
    if let Ok(raw) = std::env::var(WATCH_INTERVAL_ENV)
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(args.poll_interval)
}

fn effective_timeout(args: &PrMergeArgs) -> Duration {
    if let Ok(raw) = std::env::var(WATCH_TIMEOUT_ENV)
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(args.timeout)
}

pub(super) fn merge_stack(
    args: &PrMergeArgs,
    method: MergeMethod,
    ctx: &RunContext,
) -> Result<(), CliError> {
    if args.no_wait && !args.queue && !args.auto {
        return Err(CliError::Forge(
            "--no-wait requires --queue or --auto".to_owned(),
        ));
    }
    if args.poll_interval == 0 {
        return Err(CliError::Forge(
            "--poll-interval must be at least 1 second".to_owned(),
        ));
    }
    if args.timeout == 0 {
        return Err(CliError::Forge(
            "--timeout must be at least 1 second".to_owned(),
        ));
    }

    let overrides = args.overrides.to_overrides();

    // Phase 1: open repo under LockMode::Read, resolve target, trunk, and
    // ordered local stack, then release the lock before any forge calls.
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
    let stack: Vec<StackEntry> = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
    drop(idx);
    drop(repo);

    if stack.is_empty() {
        return Err(CliError::Forge(
            "no local stack branches found ahead of trunk".to_owned(),
        ));
    }

    let approval = if args.dry_run {
        None
    } else {
        let repo_dir = ctx.discover_repo_dir()?;
        let branch_list = stack
            .iter()
            .map(|entry| entry.head_ref.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let upto_note = args
            .upto
            .as_deref()
            .map(|u| format!(", upto: {u}"))
            .unwrap_or_default();
        let summary = format!(
            "stack {} merge in {} (method: {}, base: {trunk}{upto_note}, branches: {branch_list})",
            target.kind.short_label(),
            target.repo_arg(),
            method.as_str(),
        );
        Some(ctx.authorize_remote_action(repo_dir.as_deref(), "ord pr merge --stack", &summary)?)
    };

    // Phase 2: resolve linked PRs across the stack and slice `--upto`.
    let adapter = adapter_for(target.kind);
    let caps = adapter.capabilities(&target);
    if args.queue {
        require_capability(target.kind, caps.merge_queue, "merge queue")?;
    }
    let lookup_results = run_bounded_parallel(&stack, DEFAULT_FORGE_CONCURRENCY, |entry| {
        adapter.find_by_head(&target, &entry.head_ref, "all")
    })?;
    let matched_numbers: Vec<(String, Option<u64>)> = stack
        .iter()
        .zip(&lookup_results)
        .map(|(entry, matches)| {
            (
                entry.head_ref.clone(),
                select_best_pr(matches).map(|pr| pr.number),
            )
        })
        .collect();

    let upto_idx = resolve_upto_index(&matched_numbers, args.upto.as_deref())?;
    let target_count = if args.no_wait {
        1
    } else {
        upto_idx.saturating_add(1)
    };

    // Phase 3: fetch views/checks/reviews for targeted PRs (and views for
    // surviving PRs so we can refresh their stack navigation links).
    let fetched = run_bounded_parallel(
        &(0..stack.len()).collect::<Vec<_>>(),
        DEFAULT_FORGE_CONCURRENCY,
        |&pos| {
            let Some(number) = matched_numbers.get(pos).and_then(|(_, n)| *n) else {
                return Ok((None, Vec::new(), None));
            };
            let view = adapter.view(&target, number)?;
            if pos < target_count {
                let checks = if args.skip_checks || !caps.checks {
                    Vec::new()
                } else {
                    adapter.checks(&target, number, false)?
                };
                let reviews = if args.skip_reviews || !caps.reviews {
                    None
                } else {
                    Some(adapter.reviews(&target, number)?)
                };
                Ok((Some(view), checks, reviews))
            } else {
                Ok((Some(view), Vec::new(), None))
            }
        },
    )?;

    let nodes: Vec<StackMergeNode> = stack
        .into_iter()
        .zip(fetched)
        .map(|(entry, (pr, checks, reviews))| StackMergeNode {
            head_ref: entry.head_ref,
            base_ref: entry.base_ref,
            pr,
            checks,
            reviews,
        })
        .collect();

    // Fail closed before executing any merge if any target PR fails preflight.
    let preflight_opts = PreflightOptions {
        checks_supported: caps.checks,
        reviews_supported: caps.reviews,
        skip_checks: args.skip_checks,
        skip_reviews: args.skip_reviews,
    };
    let mut preflight_errors = Vec::new();
    for node in nodes.iter().take(target_count) {
        let blockers = preflight_blockers_with_options(node, preflight_opts);
        if !blockers.is_empty() {
            let pr_label = match &node.pr {
                Some(v) => format!(
                    "{} #{} ({})",
                    target.kind.short_label(),
                    v.number,
                    node.head_ref
                ),
                None => format!("branch {}", node.head_ref),
            };
            preflight_errors.push(format!("{pr_label}: {}", blockers.join("; ")));
        }
    }
    if !preflight_errors.is_empty() {
        return Err(CliError::Forge(format!(
            "stack merge preflight failed:\n  {}",
            preflight_errors.join("\n  ")
        )));
    }

    // Build surviving StackLink list for PRs above `--upto` (if any).
    let surviving_nodes = nodes.get(target_count..).unwrap_or(&[]);
    let surviving_links: Vec<StackLink> = surviving_nodes
        .iter()
        .enumerate()
        .filter_map(|(rel_idx, node)| {
            let view = node.pr.as_ref()?;
            let new_base = if rel_idx == 0 {
                trunk.clone()
            } else {
                node.base_ref.clone()
            };
            Some(StackLink {
                number: view.number,
                head_ref: node.head_ref.clone(),
                base_ref: new_base,
                url: view.url.clone(),
            })
        })
        .collect();

    if args.dry_run {
        let mut steps = Vec::new();
        let mut warnings = Vec::new();
        let label = target.kind.short_label();
        for pos in 0..target_count {
            let Some(node) = nodes.get(pos) else {
                continue;
            };
            let Some(view) = &node.pr else {
                continue;
            };
            let opts = MergeRequestOptions {
                number: view.number,
                method,
                delete_branch: args.delete_branch,
                auto: args.auto,
                queue: args.queue,
            };
            let merge_action = if args.no_wait && args.queue {
                "enqueue"
            } else if args.no_wait && args.auto {
                "schedule-auto-merge"
            } else {
                "merge"
            };
            steps.push(PlannedStep {
                kind: merge_action,
                number: view.number,
                head_ref: node.head_ref.clone(),
                base_ref: None,
                command: adapter.plan_command(&target, PlannedForgeOp::Merge(&opts))?,
            });

            if args.no_wait {
                break;
            }

            steps.push(PlannedStep {
                kind: "wait-merge",
                number: view.number,
                head_ref: node.head_ref.clone(),
                base_ref: None,
                command: Vec::new(),
            });

            let remaining_branches: Vec<String> = nodes
                .get(pos.saturating_add(1)..)
                .unwrap_or(&[])
                .iter()
                .map(|n| n.head_ref.clone())
                .collect();
            steps.push(PlannedStep {
                kind: "restack",
                number: view.number,
                head_ref: node.head_ref.clone(),
                base_ref: Some(trunk.clone()),
                command: vec![
                    "git".to_owned(),
                    "fetch".to_owned(),
                    "--prune".to_owned(),
                    remote.clone(),
                    trunk.clone(),
                ],
            });
            if !remaining_branches.is_empty() {
                let mut push_cmd = vec![
                    "git".to_owned(),
                    "push".to_owned(),
                    "--force-with-lease".to_owned(),
                    remote.clone(),
                ];
                push_cmd.extend(remaining_branches.iter().cloned());
                steps.push(PlannedStep {
                    kind: "push",
                    number: view.number,
                    head_ref: remaining_branches
                        .first()
                        .cloned()
                        .unwrap_or_else(|| node.head_ref.clone()),
                    base_ref: Some(remote.clone()),
                    command: push_cmd,
                });
            }

            let next_pos = pos.saturating_add(1);
            if next_pos < target_count
                && let Some(child) = nodes.get(next_pos)
                && let Some(child_view) = &child.pr
            {
                if child_view.base_ref != trunk {
                    if caps.edit {
                        let retarget_req = EditChangeRequest {
                            number: child_view.number,
                            base_ref: Some(trunk.clone()),
                            ..EditChangeRequest::default()
                        };
                        steps.push(PlannedStep {
                            kind: "retarget",
                            number: child_view.number,
                            head_ref: child.head_ref.clone(),
                            base_ref: Some(trunk.clone()),
                            command: adapter
                                .plan_command(&target, PlannedForgeOp::Edit(&retarget_req))?,
                        });
                    } else {
                        warnings.push(format!(
                            "would skip retargeting {label} #{} ({}) -> {trunk}: pr edit is not supported by the {} adapter",
                            child_view.number,
                            child.head_ref,
                            target.kind.as_str()
                        ));
                    }
                }
                if !args.skip_checks && caps.checks {
                    steps.push(PlannedStep {
                        kind: "wait-checks",
                        number: child_view.number,
                        head_ref: child.head_ref.clone(),
                        base_ref: None,
                        command: Vec::new(),
                    });
                }
            }
        }

        if !args.no_wait {
            for (rel_idx, node) in surviving_nodes.iter().enumerate() {
                if let Some(edit_req) =
                    build_surviving_edit(rel_idx, node, &trunk, &surviving_links)
                {
                    if caps.edit {
                        let kind = if edit_req.base_ref.is_some() && edit_req.body.is_some() {
                            "retarget-and-refresh"
                        } else if edit_req.base_ref.is_some() {
                            "retarget"
                        } else {
                            "refresh-links"
                        };
                        steps.push(PlannedStep {
                            kind,
                            number: edit_req.number,
                            head_ref: node.head_ref.clone(),
                            base_ref: edit_req.base_ref.clone(),
                            command: adapter
                                .plan_command(&target, PlannedForgeOp::Edit(&edit_req))?,
                        });
                    } else {
                        warnings.push(format!(
                            "would skip updating {label} #{} ({}): pr edit is not supported by the {} adapter",
                            edit_req.number,
                            node.head_ref,
                            target.kind.as_str()
                        ));
                    }
                }
            }
        }

        return render_merge_stack_dry_run(ctx, &target, &trunk, args, method, &steps, &warnings);
    }

    let Some(approval) = approval else {
        return Ok(());
    };

    // Phase 4: orchestrate bottom-to-top merges with polling, restack, push,
    // child retargeting, CI check waits, and post-merge surviving stack edits.
    let config = OrchestrateConfig {
        trunk: trunk.clone(),
        method,
        delete_branch: args.delete_branch,
        auto: args.auto,
        queue: args.queue,
        no_wait: args.no_wait,
        skip_checks: args.skip_checks,
        poll_interval: effective_poll_interval(args),
        timeout: effective_timeout(args),
    };
    let mut restacker = LiveStackRestacker {
        ctx,
        git: &git,
        remote: &remote,
        trunk: &trunk,
    };
    let started = Instant::now();
    let exec = orchestrate_stack_merge(
        adapter.as_ref(),
        &target,
        &nodes,
        target_count,
        &surviving_links,
        &config,
        &approval,
        &mut restacker,
        thread::sleep,
        || started.elapsed(),
    )?;

    render_merge_stack_output(ctx, &target, &trunk, args, method, &exec)
}
