//! Injectable layer-by-layer stack merge orchestrator: merge/enqueue -> poll
//! PR state until `MERGED` -> restack/push remaining layers -> retarget
//! immediate child -> wait for child CI checks -> repeat -> retarget surviving
//! stack above `--upto`.

use std::time::Duration;

use pqvcs_cli_runtime::RemoteActionApproval;

use super::{build_surviving_edit, StackMergeNode};
use crate::commands::pr::checks_watch::{is_failed_check, watch_checks_loop_with_timeout};
use crate::commands::pr::stack::StackLink;
use crate::commands::pr::sync::LayerRestackOutcome;
use crate::error::CliError;
use crate::forge::{
    ChangeRequestView, EditChangeRequest, ForgeAdapter, ForgeTarget, MergeMethod, MergeOutcome,
    MergeRequestOptions,
};

/// One layer confirmed merged during stack landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands::pr) struct MergedRecord {
    pub number: u64,
    pub head_ref: String,
}

/// One layer submitted without waiting (`--no-wait` with `--queue` or `--auto`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands::pr) struct QueuedRecord {
    pub number: u64,
    pub head_ref: String,
    pub outcome: MergeOutcome,
}

/// One PR/MR whose base branch was retargeted to trunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands::pr) struct RetargetRecord {
    pub number: u64,
    pub head_ref: String,
    pub base_ref: String,
}

/// Aggregated result of executing Phase 4 of `ord pr merge --stack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands::pr) struct StackMergeExecution {
    /// Overall terminal status (`MergeOutcome::Merged`, `Queued`, or `AutoMergeScheduled`).
    pub status: MergeOutcome,
    pub merged: Vec<MergedRecord>,
    pub queued: Vec<QueuedRecord>,
    pub rebased: Vec<String>,
    pub pushed: Vec<String>,
    pub retargeted: Vec<RetargetRecord>,
    pub refreshed: Vec<MergedRecord>,
    pub warnings: Vec<String>,
}

/// Configuration for the layer-by-layer stack merge orchestrator.
#[derive(Debug, Clone)]
pub(in crate::commands::pr) struct OrchestrateConfig {
    pub trunk: String,
    pub method: MergeMethod,
    pub delete_branch: bool,
    pub auto: bool,
    pub queue: bool,
    pub no_wait: bool,
    pub skip_checks: bool,
    pub poll_interval: Duration,
    pub timeout: Duration,
}

/// Injectable local restack + push runner invoked after each confirmed layer merge.
pub(in crate::commands::pr) trait StackRestacker {
    /// Fetches remote trunk, prunes `merged_head`, rebases remaining layers in
    /// `remaining_stack_pairs` (starting from the merged layer), exports to Git,
    /// and pushes updated branches with `--force-with-lease`.
    fn restack_after_merge(
        &mut self,
        stack_pairs: &[(String, String)],
        merged_head: &str,
        approval: &RemoteActionApproval,
    ) -> Result<LayerRestackOutcome, CliError>;
}

/// Polls `adapter.view(target, number)` until the PR/MR reports `MERGED`,
/// aborting on `CLOSED`, unexpected/dequeued states, or `timeout`.
pub(in crate::commands::pr) fn poll_until_merged<S, E>(
    adapter: &dyn ForgeAdapter,
    target: &ForgeTarget,
    number: u64,
    interval: Duration,
    timeout: Duration,
    mut sleep: S,
    mut elapsed: E,
) -> Result<ChangeRequestView, CliError>
where
    S: FnMut(Duration),
    E: FnMut() -> Duration,
{
    let label = target.kind.short_label();
    loop {
        let view = adapter.view(target, number)?;
        let state = view.state.trim();
        if state.eq_ignore_ascii_case("MERGED") {
            return Ok(view);
        }
        if state.eq_ignore_ascii_case("CLOSED") {
            return Err(CliError::Forge(format!(
                "{label} #{number} was closed before merging"
            )));
        }
        if !is_waiting_pr_state(state) {
            return Err(CliError::Forge(format!(
                "{label} #{number} left the merge queue with state '{state}'"
            )));
        }
        if elapsed() >= timeout {
            return Err(CliError::Forge(format!(
                "timed out after {}s waiting for {label} #{number} to reach MERGED (last state: {state})",
                timeout.as_secs()
            )));
        }
        sleep(interval);
    }
}

fn is_waiting_pr_state(state: &str) -> bool {
    state.eq_ignore_ascii_case("OPEN")
        || state.eq_ignore_ascii_case("OPENED")
        || state.eq_ignore_ascii_case("ACTIVE")
        || state.eq_ignore_ascii_case("QUEUED")
}

/// Orchestrates Phase 4 of `ord pr merge --stack` bottom-to-top.
///
/// Must be called with no Ordinality repository lock held; any local repo write
/// happens inside `restacker.restack_after_merge` which acquires and releases
/// its own lock before returning.
#[allow(clippy::too_many_arguments)]
pub(in crate::commands::pr) fn orchestrate_stack_merge<S, E>(
    adapter: &dyn ForgeAdapter,
    target: &ForgeTarget,
    nodes: &[StackMergeNode],
    target_count: usize,
    surviving_links: &[StackLink],
    config: &OrchestrateConfig,
    approval: &RemoteActionApproval,
    restacker: &mut dyn StackRestacker,
    mut sleep: S,
    mut elapsed: E,
) -> Result<StackMergeExecution, CliError>
where
    S: FnMut(Duration),
    E: FnMut() -> Duration,
{
    let caps = adapter.capabilities(target);
    let label = target.kind.short_label();
    let mut merged: Vec<MergedRecord> = Vec::new();
    let mut queued: Vec<QueuedRecord> = Vec::new();
    let mut rebased: Vec<String> = Vec::new();
    let mut pushed: Vec<String> = Vec::new();
    let mut retargeted: Vec<RetargetRecord> = Vec::new();
    let mut refreshed: Vec<MergedRecord> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // `--no-wait` with `--queue` or `--auto`: submit only layer 0 (bottom-most
    // trunk-targeted PR), skip polling, restack, and all child/surviving edits.
    if config.no_wait && (config.queue || config.auto) {
        let Some(bottom) = nodes.first() else {
            return Err(CliError::Forge(
                "no local stack branches found ahead of trunk".to_owned(),
            ));
        };
        let Some(view) = &bottom.pr else {
            return Err(CliError::Forge(format!(
                "branch {} has no linked pull/merge request",
                bottom.head_ref
            )));
        };
        let opts = MergeRequestOptions {
            number: view.number,
            method: config.method,
            delete_branch: config.delete_branch,
            auto: config.auto,
            queue: config.queue,
        };
        let outcome = adapter.merge(target, &opts, approval)?;
        match outcome {
            MergeOutcome::Merged => {
                merged.push(MergedRecord {
                    number: view.number,
                    head_ref: bottom.head_ref.clone(),
                });
            }
            MergeOutcome::Queued | MergeOutcome::AutoMergeScheduled => {
                queued.push(QueuedRecord {
                    number: view.number,
                    head_ref: bottom.head_ref.clone(),
                    outcome,
                });
            }
        }
        return Ok(StackMergeExecution {
            status: outcome,
            merged,
            queued,
            rebased,
            pushed,
            retargeted,
            refreshed,
            warnings,
        });
    }

    // Track remaining `(head_ref, base_ref)` pairs for between-layer restacking.
    let mut remaining_pairs: Vec<(String, String)> = nodes
        .iter()
        .map(|n| (n.head_ref.clone(), n.base_ref.clone()))
        .collect();

    for pos in 0..target_count {
        let Some(node) = nodes.get(pos) else {
            continue;
        };
        let Some(view) = &node.pr else {
            continue;
        };
        let opts = MergeRequestOptions {
            number: view.number,
            method: config.method,
            delete_branch: config.delete_branch,
            auto: config.auto,
            queue: config.queue,
        };
        if let Err(err) = adapter.merge(target, &opts, approval) {
            return Err(format_stop_error(
                label,
                view.number,
                &node.head_ref,
                &err.to_string(),
                &merged,
                &[],
                nodes.get(pos..).unwrap_or(&[]),
            ));
        }

        // Poll until the forge reports `MERGED` (or abort on close/dequeue/timeout).
        let wait_start = elapsed();
        let poll_res = poll_until_merged(
            adapter,
            target,
            view.number,
            config.poll_interval,
            config.timeout,
            &mut sleep,
            || elapsed().saturating_sub(wait_start),
        );
        if let Err(err) = poll_res {
            return Err(format_stop_error(
                label,
                view.number,
                &node.head_ref,
                &err.to_string(),
                &merged,
                &[],
                nodes.get(pos..).unwrap_or(&[]),
            ));
        }

        merged.push(MergedRecord {
            number: view.number,
            head_ref: node.head_ref.clone(),
        });

        // Restack remaining stack layers onto updated trunk and push with `--force-with-lease`.
        let restack_outcome =
            match restacker.restack_after_merge(&remaining_pairs, &node.head_ref, approval) {
                Ok(outcome) => outcome,
                Err(err) => {
                    return Err(format_stop_error(
                        label,
                        view.number,
                        &node.head_ref,
                        &format!("restack after merge failed: {err}"),
                        &merged,
                        &[],
                        nodes.get(pos.saturating_add(1)..).unwrap_or(&[]),
                    ));
                }
            };
        warnings.extend(restack_outcome.warnings);
        extend_unique(&mut rebased, restack_outcome.rebased);
        extend_unique(&mut pushed, restack_outcome.pushed);

        if !restack_outcome.conflicts.is_empty() {
            let next_pos = pos.saturating_add(1);
            let next_node = nodes.get(next_pos);
            let stop_num = next_node
                .and_then(|n| n.pr.as_ref().map(|p| p.number))
                .unwrap_or(view.number);
            let stop_head = next_node
                .map(|n| n.head_ref.as_str())
                .unwrap_or(node.head_ref.as_str());
            return Err(format_stop_error(
                label,
                stop_num,
                stop_head,
                &format!("rebase conflict while restacking onto {}", config.trunk),
                &merged,
                &restack_outcome.conflicts,
                nodes.get(next_pos..).unwrap_or(&[]),
            ));
        }

        // Advance remaining_pairs: remove the merged bottom layer and reparent its child onto trunk.
        if !remaining_pairs.is_empty() {
            remaining_pairs.remove(0);
            if let Some((_, child_base)) = remaining_pairs.first_mut() {
                *child_base = config.trunk.clone();
            }
        }

        // Retarget immediate targeted child onto trunk and wait for its CI checks to settle.
        let next_pos = pos.saturating_add(1);
        if next_pos < target_count
            && let Some(child) = nodes.get(next_pos)
            && let Some(child_view) = &child.pr
        {
            if child_view.base_ref != config.trunk {
                if caps.edit {
                    let retarget_req = EditChangeRequest {
                        number: child_view.number,
                        base_ref: Some(config.trunk.clone()),
                        ..EditChangeRequest::default()
                    };
                    if let Err(err) = adapter.edit(target, &retarget_req, approval) {
                        return Err(format_stop_error(
                            label,
                            child_view.number,
                            &child.head_ref,
                            &format!("failed to retarget onto {}: {err}", config.trunk),
                            &merged,
                            &[],
                            nodes.get(next_pos..).unwrap_or(&[]),
                        ));
                    }
                    retargeted.push(RetargetRecord {
                        number: child_view.number,
                        head_ref: child.head_ref.clone(),
                        base_ref: config.trunk.clone(),
                    });
                } else {
                    warnings.push(format!(
                        "skipped retargeting {label} #{} ({}) -> {}: pr edit is not supported by the {} adapter",
                        child_view.number,
                        child.head_ref,
                        config.trunk,
                        target.kind.as_str()
                    ));
                }
            }

            if !config.skip_checks && caps.checks {
                let checks_start = elapsed();
                let watch_res = watch_checks_loop_with_timeout(
                    || adapter.checks(target, child_view.number, false),
                    &mut sleep,
                    |_, _| {},
                    || elapsed().saturating_sub(checks_start),
                    config.poll_interval,
                    Some(config.timeout),
                    true,
                );
                match watch_res {
                    Ok(res) if res.timed_out => {
                        return Err(format_stop_error(
                            label,
                            child_view.number,
                            &child.head_ref,
                            &format!(
                                "timed out after {}s waiting for CI checks to settle",
                                config.timeout.as_secs()
                            ),
                            &merged,
                            &[],
                            nodes.get(next_pos..).unwrap_or(&[]),
                        ));
                    }
                    Ok(res) if res.failed => {
                        let failed_names: Vec<&str> = res
                            .checks
                            .iter()
                            .filter(|c| is_failed_check(c))
                            .map(|c| c.name.as_str())
                            .collect();
                        let detail = if failed_names.is_empty() {
                            "CI checks failed after restack".to_owned()
                        } else {
                            format!(
                                "CI checks failed after restack ({})",
                                failed_names.join(", ")
                            )
                        };
                        return Err(format_stop_error(
                            label,
                            child_view.number,
                            &child.head_ref,
                            &detail,
                            &merged,
                            &[],
                            nodes.get(next_pos..).unwrap_or(&[]),
                        ));
                    }
                    Ok(_) => {}
                    Err(err) => {
                        return Err(format_stop_error(
                            label,
                            child_view.number,
                            &child.head_ref,
                            &format!("failed to poll CI checks: {err}"),
                            &merged,
                            &[],
                            nodes.get(next_pos..).unwrap_or(&[]),
                        ));
                    }
                }
            }
        }
    }

    // All targeted layers are confirmed MERGED and surviving branches are restacked/pushed.
    // Now retarget the first surviving PR above `--upto` and refresh surviving stack links.
    let surviving_nodes = nodes.get(target_count..).unwrap_or(&[]);
    for (rel_idx, node) in surviving_nodes.iter().enumerate() {
        if let Some(edit_req) = build_surviving_edit(rel_idx, node, &config.trunk, surviving_links)
        {
            if caps.edit {
                let did_retarget = edit_req.base_ref.is_some();
                let did_refresh = edit_req.body.is_some();
                let _ = adapter.edit(target, &edit_req, approval)?;
                if did_retarget {
                    retargeted.push(RetargetRecord {
                        number: edit_req.number,
                        head_ref: node.head_ref.clone(),
                        base_ref: config.trunk.clone(),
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

    Ok(StackMergeExecution {
        status: MergeOutcome::Merged,
        merged,
        queued,
        rebased,
        pushed,
        retargeted,
        refreshed,
        warnings,
    })
}

fn extend_unique(target: &mut Vec<String>, items: Vec<String>) {
    for item in items {
        if !target.contains(&item) {
            target.push(item);
        }
    }
}

fn format_stop_error(
    label: &str,
    stop_number: u64,
    stop_head: &str,
    reason: &str,
    merged: &[MergedRecord],
    conflicted: &[String],
    remaining: &[StackMergeNode],
) -> CliError {
    let merged_summary = if merged.is_empty() {
        "none".to_owned()
    } else {
        merged
            .iter()
            .map(|m| format!("{label} #{} ({})", m.number, m.head_ref))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let remaining_summary = if remaining.is_empty() {
        "none".to_owned()
    } else {
        let items: Vec<String> = remaining
            .iter()
            .map(|rem| match &rem.pr {
                Some(v) => format!("{label} #{} ({})", v.number, rem.head_ref),
                None => rem.head_ref.clone(),
            })
            .collect();
        items.join(", ")
    };
    let conflict_line = if conflicted.is_empty() {
        String::new()
    } else {
        format!("\n  conflicted: {}", conflicted.join(", "))
    };
    CliError::Forge(format!(
        "stack merge stopped at {label} #{stop_number} ({stop_head}): {reason}\n  already merged: {merged_summary}{conflict_line}\n  remaining: {remaining_summary}\n  run 'ord pr sync' to reconcile remaining branches and pull/merge requests"
    ))
}
