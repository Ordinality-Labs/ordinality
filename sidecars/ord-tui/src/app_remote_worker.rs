//! Background worker response handlers for remote sync (`git fetch`, `pull`,
//! `git push`, `git sync`) and pull request (`ord pr`) workflows on [`App`].

use crate::app::{App, Tab, TabLoadState};
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use crate::sanitize::sanitize_display;
use crate::worker::{RequestId, WorkerPayload};

impl App {
    pub(crate) fn apply_remote_worker_payload(&mut self, id: RequestId, payload: WorkerPayload) {
        match payload {
            WorkerPayload::GitFetch(result) => {
                if self.latest_remote_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        self.set_info(format!(
                            "fetched {} ({} imported commit(s))",
                            data.remote.as_deref().unwrap_or("default remote"),
                            data.imported_commits
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::Pull {
                stack,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_remote_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let mut lines = vec![
                            format!("Remote: {}", data.remote),
                            format!("Branch: {}", data.branch.as_deref().unwrap_or("(detached)")),
                            format!("Upstream: {}", data.upstream),
                            format!("Action: {}", data.action),
                        ];
                        if stack {
                            lines.push(format!(
                                "Stack branches ({}): {}",
                                data.stack_branches.len(),
                                if data.stack_branches.is_empty() {
                                    "(none)".to_owned()
                                } else {
                                    data.stack_branches.join(", ")
                                }
                            ));
                            lines.push(format!("Rebased count: {}", data.rebased_count));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: if stack {
                                " Confirm Pull Stack ".to_owned()
                            } else {
                                " Confirm Pull ".to_owned()
                            },
                            header: if stack {
                                "Dry-Run Preview: ord pull --stack --dry-run".to_owned()
                            } else {
                                "Dry-Run Preview: ord pull --dry-run".to_owned()
                            },
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord pull`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Pull { stack },
                        }));
                    }
                    Ok(data) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        self.set_info(format!(
                            "pulled {} ({})",
                            data.branch.as_deref().unwrap_or(&data.upstream),
                            data.action
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::GitPush {
                dry_run,
                force_with_lease,
                result,
            } => {
                if dry_run {
                    if self.latest_remote_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let lines = vec![
                            format!("Remote: {}", data.remote),
                            format!("Up to date: {}", if data.up_to_date { "yes" } else { "no" }),
                            format!(
                                "Force with lease: {}",
                                if force_with_lease { "yes" } else { "no" }
                            ),
                            format!("Exported commits: {}", data.exported_commits),
                            format!(
                                "Refspecs: {}",
                                if data.refspecs.is_empty() {
                                    "(default)".to_owned()
                                } else {
                                    data.refspecs.join(", ")
                                }
                            ),
                        ];
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Git Push ".to_owned(),
                            header: "Dry-Run Preview: ord git push --dry-run".to_owned(),
                            lines,
                            confirm_prompt: "Press [y] to push to remote, or [n]/[Esc] to cancel."
                                .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::GitPush { force_with_lease },
                        }));
                    }
                    Ok(data) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        if data.up_to_date {
                            self.set_info(format!(
                                "remote '{}' is already up to date",
                                data.remote
                            ));
                        } else {
                            self.set_info(format!(
                                "pushed to '{}' ({} exported commit(s))",
                                data.remote, data.exported_commits
                            ));
                        }
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::GitSync(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        if data.changed {
                            self.set_info(format!(
                                "git sync complete: imported {}, exported {}, updated {} ref(s)",
                                data.imported_commits,
                                data.exported_commits,
                                data.updated_refs.len()
                            ));
                        } else {
                            self.set_info("git sync complete: already in sync");
                        }
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::PrStatus(result) => {
                if self.latest_pr_status_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.pr_status = Some(data);
                        self.clamp_selection(Tab::PullRequests);
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
                self.update_pr_tab_state();
            }
            WorkerPayload::PrStackStatus(result) => {
                if self.latest_pr_stack_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => self.pr_stack = Some(data),
                    Err(_) => {
                        // Stack status may be unavailable on non-stacked branches; keep non-fatal.
                        self.pr_stack = None;
                    }
                }
                self.update_pr_tab_state();
            }
            WorkerPayload::PrList(result) => {
                if self.latest_pr_list_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.pr_list = data;
                        self.clamp_selection(Tab::PullRequests);
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
                self.update_pr_tab_state();
            }
            WorkerPayload::PrView(result) => {
                if self.latest_pr_view_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        let number = data.number;
                        let is_draft = data.draft;
                        self.pr_detail = Some(data);
                        if self.pending_pr_ready_number == Some(number) {
                            self.pending_pr_ready_number = None;
                            self.dispatch_pr_ready_preview(number, is_draft);
                        }
                    }
                    Err(err) => {
                        self.pending_pr_ready_number = None;
                        self.set_error(Tab::PullRequests, &err);
                    }
                }
            }
            WorkerPayload::PrChecks(result) => {
                if self.latest_pr_checks_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => self.pr_checks = Some(data),
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrComments(result) => {
                if self.latest_pr_comments_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.pr_comments = Some(data);
                        self.clamp_pr_thread_selection();
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrDiff(result) => {
                if self.latest_pr_diff_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        let number = data.number;
                        self.pr_diff = Some(data);
                        self.pr_scroll = 0;
                        self.pr_diff_hscroll = 0;
                        self.clear_cached_pane_scroll_bounds();
                        self.set_info(format!("loaded diff for PR #{number}"));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrCheck(result) => {
                if self.latest_pr_check_req != Some(id) {
                    return;
                }
                match result {
                    Ok(report) => {
                        let status = report.status.clone();
                        let count = report.branches.len();
                        self.pr_check_report = Some(report);
                        self.set_info(format!(
                            "offline PR readiness: {status} ({count} branch(es) checked)"
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrSync { dry_run, result } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let mut lines = vec![
                            format!("Forge: {} ({})", data.forge, data.repo),
                            format!("Remote/Trunk: {}/{}", data.remote, data.trunk),
                            format!("Stack branches ({}):", data.stack_branches.len()),
                        ];
                        if data.stack_branches.is_empty() {
                            lines.push("  (none)".to_owned());
                        } else {
                            for b in &data.stack_branches {
                                lines.push(format!("  {} -> {}", b.head_ref, b.base_ref));
                            }
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm PR Stack Sync ".to_owned(),
                            header: "Dry-Run Preview: ord pr sync --dry-run".to_owned(),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord pr sync`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrSync,
                        }));
                    }
                    Ok(data) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        if self.pr_loaded_from_forge {
                            self.refresh_pull_requests_from_forge();
                        }
                        self.set_info(format!(
                            "PR sync complete: pruned {}, rebased {}, pushed {}, retargeted {}",
                            data.pruned_branches.len(),
                            data.rebased_branches.len(),
                            data.pushed_branches.len(),
                            data.retargeted.len()
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrCreate {
                title,
                stack,
                draft,
                push,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let mut lines = vec![format!("Forge: {} ({})", data.forge, data.repo)];
                        if !data.pushed_branches.is_empty() {
                            lines.push(format!(
                                "Branches to push: {}",
                                data.pushed_branches.join(", ")
                            ));
                        }
                        for req in &data.requests {
                            lines.push(format!(
                                "  [{}] {} -> {}: {}",
                                req.action, req.head_ref, req.base_ref, req.title
                            ));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Create PR ".to_owned(),
                            header: "Dry-Run Preview: ord pr create --dry-run".to_owned(),
                            lines,
                            confirm_prompt: "Press [y] to create PR(s), or [n]/[Esc] to cancel."
                                .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrCreate {
                                title,
                                stack,
                                draft,
                                push,
                            },
                        }));
                    }
                    Ok(data) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        if self.pr_loaded_from_forge {
                            self.refresh_pull_requests_from_forge();
                        }
                        let summary: Vec<String> = data
                            .requests
                            .iter()
                            .map(|r| format!("#{} ({})", r.number, r.action))
                            .collect();
                        self.set_info(format!("PR create complete: {}", summary.join(", ")));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrCheckout {
                number,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let lines = vec![
                            format!("Forge: {} ({})", data.forge, data.repo),
                            format!("PR: #{number}"),
                            format!("Planned command: {}", data.command.join(" ")),
                        ];
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm PR Checkout ".to_owned(),
                            header: format!("Dry-Run Preview: ord pr checkout {number} --dry-run"),
                            lines,
                            confirm_prompt:
                                "Press [y] to check out PR branch, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrCheckout { number },
                        }));
                    }
                    Ok(_) => {
                        self.refresh_local_tabs_after_remote_mutation();
                        self.set_info(format!("checked out PR #{number}"));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrReady {
                number,
                undo,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let lines = vec![
                            format!("Forge: {} ({})", data.forge, data.repo),
                            format!(
                                "Action: mark PR #{number} as {}",
                                if undo { "draft" } else { "ready for review" }
                            ),
                            format!("Planned command: {}", data.command.join(" ")),
                        ];
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm PR Ready State ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord pr ready {number}{} --dry-run",
                                if undo { " --undo" } else { "" }
                            ),
                            lines,
                            confirm_prompt: "Press [y] to update PR state, or [n]/[Esc] to cancel."
                                .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrReady { number, undo },
                        }));
                    }
                    Ok(data) => {
                        if let Some(detail) = self.pr_detail.as_mut()
                            && detail.number == data.number
                        {
                            detail.draft = data.draft;
                        }
                        if let Some(stack) = self.pr_stack.as_mut() {
                            for entry in &mut stack.entries {
                                if let Some(pr) = entry.pr.as_mut()
                                    && pr.number == data.number
                                {
                                    pr.draft = data.draft;
                                }
                            }
                        }
                        if self.pr_loaded_from_forge {
                            self.refresh_pull_requests_from_forge();
                        }
                        self.set_info(format!(
                            "PR #{} marked as {}",
                            data.number,
                            if data.draft { "draft" } else { "ready" }
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrReview {
                params,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let mut lines = vec![
                            format!(
                                "Forge: {} ({})",
                                sanitize_display(&data.forge),
                                sanitize_display(&data.repo)
                            ),
                            format!("PR: #{}", data.number),
                            format!("Verdict: {}", sanitize_display(&data.action)),
                        ];
                        if let Some(body) = &params.body {
                            lines.push(format!("Body: {}", sanitize_display(body)));
                        }
                        lines.push(format!(
                            "Planned command: {}",
                            sanitize_display(&data.command.join(" "))
                        ));
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm PR Review ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord pr review {} --{} --dry-run",
                                params.number, params.action
                            ),
                            lines,
                            confirm_prompt: "Press [y] to submit review, or [n]/[Esc] to cancel."
                                .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrReview(params),
                        }));
                    }
                    Ok(data) => {
                        self.refresh_pr_after_mutation(data.number, false);
                        self.set_info(format!(
                            "submitted {} review on PR #{}",
                            sanitize_display(&data.action),
                            data.number
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrReply {
                params,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let lines = vec![
                            format!(
                                "Forge: {} ({})",
                                sanitize_display(&data.forge),
                                sanitize_display(&data.repo)
                            ),
                            format!("PR: #{}", data.number),
                            format!("Thread ID: {}", sanitize_display(&data.thread_id)),
                            format!("Reply: {}", sanitize_display(&params.body)),
                            format!(
                                "Planned command: {}",
                                sanitize_display(&data.command.join(" "))
                            ),
                        ];
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Thread Reply ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord pr reply {} --dry-run",
                                params.number
                            ),
                            lines,
                            confirm_prompt: "Press [y] to post reply, or [n]/[Esc] to cancel."
                                .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrReply(params),
                        }));
                    }
                    Ok(data) => {
                        self.refresh_pr_after_mutation(data.number, false);
                        self.set_info(format!(
                            "replied to thread {} on PR #{}",
                            sanitize_display(&data.thread_id),
                            data.number
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrResolveThread {
                params,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let verb = if params.undo { "unresolve" } else { "resolve" };
                        let lines = vec![
                            format!(
                                "Forge: {} ({})",
                                sanitize_display(&data.forge),
                                sanitize_display(&data.repo)
                            ),
                            format!("PR: #{}", data.number),
                            format!("Thread ID: {}", sanitize_display(&data.thread_id)),
                            format!("Action: {verb} thread"),
                            format!(
                                "Planned command: {}",
                                sanitize_display(&data.command.join(" "))
                            ),
                        ];
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Thread Resolution ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord pr resolve-thread {}{} --dry-run",
                                params.number,
                                if params.undo { " --undo" } else { "" }
                            ),
                            lines,
                            confirm_prompt: format!(
                                "Press [y] to {verb} thread, or [n]/[Esc] to cancel."
                            ),
                            scroll: 0,
                            action: ConfirmAction::PrResolveThread(params),
                        }));
                    }
                    Ok(data) => {
                        self.refresh_pr_after_mutation(data.number, false);
                        self.set_info(format!(
                            "{} thread {} on PR #{}",
                            if data.resolved {
                                "resolved"
                            } else {
                                "unresolved"
                            },
                            sanitize_display(&data.thread_id),
                            data.number
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            WorkerPayload::PrMerge {
                params,
                dry_run,
                result,
            } => {
                if dry_run {
                    if self.latest_pr_action_req != Some(id) {
                        return;
                    }
                } else if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) if dry_run => {
                        let mut flags = Vec::new();
                        if data.auto {
                            flags.push("auto-merge");
                        }
                        if data.queue {
                            flags.push("merge-queue");
                        }
                        if data.delete_branch {
                            flags.push("delete-branch");
                        }
                        let mode_suffix = if flags.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", flags.join(", "))
                        };
                        let lines = vec![
                            format!(
                                "Forge: {} ({})",
                                sanitize_display(&data.forge),
                                sanitize_display(&data.repo)
                            ),
                            format!("PR: #{}", data.number),
                            format!("Method: {}{mode_suffix}", sanitize_display(&data.method)),
                            format!(
                                "Planned command: {}",
                                sanitize_display(&data.command.join(" "))
                            ),
                        ];
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm PR Merge ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord pr merge {} --{} --dry-run",
                                params.number, params.method
                            ),
                            lines,
                            confirm_prompt: "Press [y] to merge PR, or [n]/[Esc] to cancel."
                                .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::PrMerge(params),
                        }));
                    }
                    Ok(data) => {
                        self.refresh_pr_after_mutation(data.number, true);
                        let outcome = data
                            .outcome
                            .as_deref()
                            .map(|o| sanitize_display(o).into_owned())
                            .unwrap_or_else(|| "merged".to_owned());
                        self.set_info(format!(
                            "PR #{} ({}, {outcome})",
                            data.number,
                            sanitize_display(&data.method)
                        ));
                    }
                    Err(err) => self.set_error(Tab::PullRequests, &err),
                }
            }
            _ => {}
        }
    }

    fn update_pr_tab_state(&mut self) {
        let loading = [
            self.latest_pr_status_req,
            self.latest_pr_stack_req,
            self.latest_pr_list_req,
        ]
        .into_iter()
        .flatten()
        .any(|req_id| self.in_flight.contains(&req_id));
        if !loading {
            self.tab_states[Tab::PullRequests.index()] = TabLoadState::Loaded;
        }
    }

    pub(crate) fn refresh_local_tabs_after_remote_mutation(&mut self) {
        for tab in Tab::ALL {
            if tab != Tab::PullRequests {
                self.tab_states[tab.index()] = TabLoadState::Dirty;
                self.loaded_tabs[tab.index()] = false;
            }
        }
        if self.active_tab != Tab::PullRequests {
            self.refresh_tab(self.active_tab);
        } else {
            self.refresh_tab(Tab::Status);
        }
    }
}
