//! Stack landing (`ord pr merge --stack [--upto <BRANCH|NUMBER>]`):
//! fail-closed preflight validation, `--dry-run` command planning, bottom-to-top
//! merging, immediate child base retargeting to trunk, and surviving stack link
//! refreshes.

use std::fmt::Write as _;

use pqvcs_cli_engine::commands::{open_index_read_only, RunContext};
use pqvcs_cli_git::git::remotes::resolve_remote_trunk;

use super::stack::{collect_ordered_stack, upsert_stack_section, StackEntry, StackLink};
use super::stack_status::CheckBucketSummary;
use super::sync::select_best_pr;
use super::PrMergeArgs;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, validate_remote_name, ChangeRequestView, CheckStatus,
    EditChangeRequest, MergeMethod, MergeRequestOptions, PlannedForgeOp, ReviewFeedback,
};
use crate::git::binary::Git;
use crate::json;
use crate::repo::LockMode;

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

struct PlannedStep {
    kind: &'static str,
    number: u64,
    head_ref: String,
    base_ref: Option<String>,
    command: Vec<String>,
}

struct RetargetRecord {
    number: u64,
    head_ref: String,
    base_ref: String,
}

struct MergedRecord {
    number: u64,
    head_ref: String,
}

pub(super) fn merge_stack(
    args: &PrMergeArgs,
    method: MergeMethod,
    ctx: &RunContext,
) -> Result<(), CliError> {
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
    let target_count = upto_idx.saturating_add(1);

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

    let build_surviving_edit =
        |rel_idx: usize, node: &StackMergeNode| -> Option<EditChangeRequest> {
            let view = node.pr.as_ref()?;
            let new_base = if rel_idx == 0 {
                Some(trunk.clone())
            } else {
                None
            };
            let base_changed = new_base
                .as_deref()
                .is_some_and(|expected| view.base_ref != expected);
            let should_update_stack =
                surviving_links.len() > 1 || view.body.contains("<!-- ord-stack:begin -->");
            let updated_body = if should_update_stack && !surviving_links.is_empty() {
                let mut desired = view.body.clone();
                upsert_stack_section(&mut desired, &surviving_links, &node.head_ref);
                (desired != view.body).then_some(desired)
            } else {
                None
            };
            if !base_changed && updated_body.is_none() {
                return None;
            }
            Some(EditChangeRequest {
                number: view.number,
                base_ref: base_changed.then(|| trunk.clone()),
                body: updated_body,
                ..EditChangeRequest::default()
            })
        };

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
            steps.push(PlannedStep {
                kind: "merge",
                number: view.number,
                head_ref: node.head_ref.clone(),
                base_ref: None,
                command: adapter.plan_command(&target, PlannedForgeOp::Merge(&opts))?,
            });

            let next_pos = pos.saturating_add(1);
            if next_pos < target_count
                && let Some(child) = nodes.get(next_pos)
                && let Some(child_view) = &child.pr
                && child_view.base_ref != trunk
            {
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
        }

        for (rel_idx, node) in surviving_nodes.iter().enumerate() {
            if let Some(edit_req) = build_surviving_edit(rel_idx, node) {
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
                        command: adapter.plan_command(&target, PlannedForgeOp::Edit(&edit_req))?,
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

        return render_merge_stack_dry_run(ctx, &target, &trunk, args, method, &steps, &warnings);
    }

    let Some(approval) = approval else {
        return Ok(());
    };

    // Phase 4: execute bottom-to-top merges, retargeting each immediate child
    // to trunk and stopping immediately on any failure.
    let mut merged: Vec<MergedRecord> = Vec::new();
    let mut retargeted = Vec::new();
    let mut refreshed = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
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
        if let Err(err) = adapter.merge(&target, &opts, &approval) {
            let merged_summary = if merged.is_empty() {
                "none".to_owned()
            } else {
                merged
                    .iter()
                    .map(|m| format!("{label} #{} ({})", m.number, m.head_ref))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let remaining_summary = nodes
                .get(pos..)
                .unwrap_or(&[])
                .iter()
                .filter_map(|rem| {
                    rem.pr
                        .as_ref()
                        .map(|v| format!("{label} #{} ({})", v.number, rem.head_ref))
                })
                .collect::<Vec<_>>()
                .join(", ");
            return Err(CliError::Forge(format!(
                "stack merge stopped at {label} #{} ({}): {err}\n  already merged: {merged_summary}\n  remaining: {remaining_summary}\n  run 'ord pr sync' to reconcile remaining branches and pull/merge requests",
                view.number, node.head_ref
            )));
        }
        merged.push(MergedRecord {
            number: view.number,
            head_ref: node.head_ref.clone(),
        });

        let next_pos = pos.saturating_add(1);
        if next_pos < target_count
            && let Some(child) = nodes.get(next_pos)
            && let Some(child_view) = &child.pr
            && child_view.base_ref != trunk
        {
            if caps.edit {
                let retarget_req = EditChangeRequest {
                    number: child_view.number,
                    base_ref: Some(trunk.clone()),
                    ..EditChangeRequest::default()
                };
                let _ = adapter.edit(&target, &retarget_req, &approval)?;
                retargeted.push(RetargetRecord {
                    number: child_view.number,
                    head_ref: child.head_ref.clone(),
                    base_ref: trunk.clone(),
                });
            } else {
                warnings.push(format!(
                    "skipped retargeting {label} #{} ({}) -> {trunk}: pr edit is not supported by the {} adapter",
                    child_view.number,
                    child.head_ref,
                    target.kind.as_str()
                ));
            }
        }
    }

    // Retarget first surviving PR (if any) and refresh surviving stack links.
    for (rel_idx, node) in surviving_nodes.iter().enumerate() {
        if let Some(edit_req) = build_surviving_edit(rel_idx, node) {
            if caps.edit {
                let did_retarget = edit_req.base_ref.is_some();
                let did_refresh = edit_req.body.is_some();
                let _ = adapter.edit(&target, &edit_req, &approval)?;
                if did_retarget {
                    retargeted.push(RetargetRecord {
                        number: edit_req.number,
                        head_ref: node.head_ref.clone(),
                        base_ref: trunk.clone(),
                    });
                }
                if did_refresh {
                    refreshed.push(MergedRecord {
                        number: edit_req.number,
                        head_ref: node.head_ref.clone(),
                    });
                }
            } else {
                warnings.push(format!(
                    "skipped updating {label} #{} ({}): pr edit is not supported by the {} adapter",
                    edit_req.number,
                    node.head_ref,
                    target.kind.as_str()
                ));
            }
        }
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr merge", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_bool("stack", true);
                obj.field_str("trunk", &trunk);
                obj.field_opt_str("upto", args.upto.as_deref());
                obj.field_str("method", method.as_str());
                obj.field_bool("delete_branch", args.delete_branch);
                obj.field_bool("auto", args.auto);
                obj.field_bool("dry_run", false);
                obj.field_array("merged", |arr| {
                    for m in &merged {
                        arr.object(|o| {
                            o.field_u64("number", m.number);
                            o.field_str("head_ref", &m.head_ref);
                        });
                    }
                });
                obj.field_array("retargeted", |arr| {
                    for r in &retargeted {
                        arr.object(|o| {
                            o.field_u64("number", r.number);
                            o.field_str("head_ref", &r.head_ref);
                            o.field_str("base_ref", &r.base_ref);
                        });
                    }
                });
                obj.field_array("refreshed_descriptions", |arr| {
                    for r in &refreshed {
                        arr.object(|o| {
                            o.field_u64("number", r.number);
                            o.field_str("head_ref", &r.head_ref);
                        });
                    }
                });
                obj.field_array("warnings", |arr| {
                    for warning in &warnings {
                        arr.str(warning);
                    }
                });
            });
        })
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in &warnings {
                ctx.write_warning(warning);
            }
        }
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Merged stack ({}) into {trunk} in {}:",
            method.as_str(),
            target.repo_arg()
        );
        for m in &merged {
            let _ = writeln!(out, "  merged {label} #{} ({})", m.number, m.head_ref);
        }
        for r in &retargeted {
            let _ = writeln!(
                out,
                "  retargeted {label} #{} ({}) -> {}",
                r.number, r.head_ref, r.base_ref
            );
        }
        for r in &refreshed {
            let _ = writeln!(
                out,
                "  refreshed stack links on {label} #{} ({})",
                r.number, r.head_ref
            );
        }
        ctx.print_human(&out)
    }
}

fn render_merge_stack_dry_run(
    ctx: &RunContext,
    target: &crate::forge::ForgeTarget,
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
        let _ = writeln!(
            out,
            "Would merge stack ({}) into {trunk} in {}:",
            method.as_str(),
            target.repo_arg()
        );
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
            let _ = writeln!(out, "    command: {}", step.command.join(" "));
        }
        ctx.print_human(&out)
    }
}
