//! Remote sync (`git fetch`, `pull`, `git push`, `git sync`) and pull request
//! (`ord pr`) background workflows, dry-run modals, and cancellation for [`App`].

use crate::app::{App, Tab, TabLoadState};
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model_remote::PrSummary;
use crate::worker::{CancelSlot, RequestId, RequestKind, WorkerPayload};

const REMOTE_SLOTS: [CancelSlot; 9] = [
    CancelSlot::RemoteSync,
    CancelSlot::PrStatus,
    CancelSlot::PrStackStatus,
    CancelSlot::PrList,
    CancelSlot::PrDetail,
    CancelSlot::PrChecks,
    CancelSlot::PrComments,
    CancelSlot::PrCheck,
    CancelSlot::PrAction,
];

impl App {
    /// Returns the combined list of PRs displayed in `Tab::PullRequests` (current branch PR
    /// first if present and not duplicated in `pr_list`, followed by open PRs).
    pub fn visible_prs(&self) -> Vec<PrSummary> {
        let mut out = Vec::new();
        if let Some(current) = &self
            .pr_status
            .as_ref()
            .and_then(|s| s.current_branch.clone())
        {
            out.push(current.clone());
        }
        for req in &self.pr_list.requests {
            if !out.iter().any(|existing| existing.number == req.number) {
                out.push(req.clone());
            }
        }
        out
    }

    /// Returns filtered indices into `self.visible_prs()`.
    pub fn filtered_pr_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::PullRequests).to_lowercase();
        let prs = self.visible_prs();
        prs.iter()
            .enumerate()
            .filter(|(_, pr)| {
                if q.is_empty() {
                    return true;
                }
                pr.number.to_string().contains(&q)
                    || pr.title.to_lowercase().contains(&q)
                    || pr.head_ref.to_lowercase().contains(&q)
                    || pr.base_ref.to_lowercase().contains(&q)
                    || pr.author.to_lowercase().contains(&q)
                    || pr.state.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns the currently selected PR summary in `Tab::PullRequests`.
    pub fn selected_pr(&self) -> Option<PrSummary> {
        let prs = self.visible_prs();
        let idx = *self.filtered_pr_indices().get(self.pr_selected)?;
        prs.get(idx).cloned()
    }

    /// Returns `true` if any remote sync or forge PR request is currently in flight.
    pub fn has_in_flight_remote(&self) -> bool {
        [
            self.latest_remote_req,
            self.latest_pr_status_req,
            self.latest_pr_stack_req,
            self.latest_pr_list_req,
            self.latest_pr_view_req,
            self.latest_pr_checks_req,
            self.latest_pr_comments_req,
            self.latest_pr_check_req,
            self.latest_pr_action_req,
        ]
        .into_iter()
        .flatten()
        .any(|id| self.in_flight.contains(&id))
    }

    /// Cancels all in-flight remote sync and forge PR subprocesses cleanly.
    /// Returns `true` if at least one remote/PR request was in flight.
    pub fn cancel_in_flight_remote(&mut self) -> bool {
        if !self.has_in_flight_remote() {
            return false;
        }
        for slot in REMOTE_SLOTS {
            self.worker.cancel_slot(slot);
        }
        for id in [
            self.latest_remote_req.take(),
            self.latest_pr_status_req.take(),
            self.latest_pr_stack_req.take(),
            self.latest_pr_list_req.take(),
            self.latest_pr_view_req.take(),
            self.latest_pr_checks_req.take(),
            self.latest_pr_comments_req.take(),
            self.latest_pr_check_req.take(),
            self.latest_pr_action_req.take(),
        ]
        .into_iter()
        .flatten()
        {
            self.in_flight.remove(&id);
        }
        if self.tab_states[Tab::PullRequests.index()] == TabLoadState::Loading {
            self.tab_states[Tab::PullRequests.index()] = TabLoadState::Loaded;
        }
        self.set_info("cancelled in-flight remote request");
        true
    }

    /// Dispatches `ord git fetch --prune --json` on the background worker pool.
    pub fn request_remote_fetch(&mut self) {
        let id = self.dispatch(RequestKind::GitFetch { prune: true });
        self.latest_remote_req = Some(id);
        self.set_info("fetching from remote via `ord git fetch --prune` (Esc to cancel)...");
    }

    /// Opens a picker to choose single-branch `ord pull` or `ord pull --stack`.
    pub fn open_pull_picker(&mut self) {
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Pull from Remote ".to_owned(),
            subtitle: "Choose pull mode (runs `--dry-run` preview before applying):".to_owned(),
            items: vec![
                PickerItem {
                    label: "Pull Current Branch".to_owned(),
                    detail: "ord pull --dry-run".to_owned(),
                    value: "branch".to_owned(),
                },
                PickerItem {
                    label: "Pull Stack".to_owned(),
                    detail: "ord pull --stack --dry-run".to_owned(),
                    value: "stack".to_owned(),
                },
            ],
            selected: 0,
            action: PickerAction::PullMode,
        }));
    }

    /// Opens a picker to choose `ord git push` or `ord git push --force-with-lease`.
    pub fn open_push_picker(&mut self) {
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Push to Remote ".to_owned(),
            subtitle: "Choose push mode (runs `--dry-run` preview before pushing):".to_owned(),
            items: vec![
                PickerItem {
                    label: "Push".to_owned(),
                    detail: "ord git push --dry-run".to_owned(),
                    value: "normal".to_owned(),
                },
                PickerItem {
                    label: "Push (--force-with-lease)".to_owned(),
                    detail: "ord git push --force-with-lease --dry-run".to_owned(),
                    value: "force-with-lease".to_owned(),
                },
            ],
            selected: 0,
            action: PickerAction::PushMode,
        }));
    }

    /// Dispatches `ord git sync --json` on the background worker pool.
    pub fn request_git_sync(&mut self) {
        let id = self.dispatch(RequestKind::GitSync);
        self.latest_remote_req = Some(id);
        self.set_info("syncing colocated Git bridge via `ord git sync` (Esc to cancel)...");
    }

    /// Opt-in forge refresh for `Tab::PullRequests` (`pr status`, `pr status --stack`, `pr list`).
    pub fn refresh_pull_requests_from_forge(&mut self) {
        self.pr_loaded_from_forge = true;
        self.tab_states[Tab::PullRequests.index()] = TabLoadState::Loading;
        self.loaded_tabs[Tab::PullRequests.index()] = true;
        self.pane_error_counts[Tab::PullRequests.index()] = 0;

        let status_id = self.dispatch(RequestKind::PrStatus);
        let stack_id = self.dispatch(RequestKind::PrStackStatus);
        let list_id = self.dispatch(RequestKind::PrList {
            state: "open".to_owned(),
            limit: 30,
        });
        self.latest_pr_status_req = Some(status_id);
        self.latest_pr_stack_req = Some(stack_id);
        self.latest_pr_list_req = Some(list_id);
        self.latest_tab_req[Tab::PullRequests.index()] = Some(list_id);
        self.set_info("fetching PRs & stack from forge (Esc to cancel)...");
    }

    /// Fetches `pr view --no-diff`, `pr checks`, and `pr comments` for the selected PR.
    pub fn request_selected_pr_details(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected");
            return;
        };
        let number = pr.number;
        self.pr_scroll = 0;
        let view_id = self.dispatch(RequestKind::PrView { number });
        let checks_id = self.dispatch(RequestKind::PrChecks { number });
        let comments_id = self.dispatch(RequestKind::PrComments { number });
        self.latest_pr_view_req = Some(view_id);
        self.latest_pr_checks_req = Some(checks_id);
        self.latest_pr_comments_req = Some(comments_id);
        self.set_info(format!(
            "loading PR #{number} details, checks, and comments (Esc to cancel)..."
        ));
    }

    /// Dispatches offline `ord pr check --json` on the background worker pool.
    pub fn request_pr_check(&mut self, stack: bool) {
        let id = self.dispatch(RequestKind::PrCheck { stack });
        self.latest_pr_check_req = Some(id);
        self.set_info("running offline `ord pr check`...");
    }

    /// Dispatches `ord pr sync --dry-run --json` to preview stack sync before confirming.
    pub fn request_pr_sync_preview(&mut self) {
        let id = self.dispatch(RequestKind::PrSync { dry_run: true });
        self.latest_pr_action_req = Some(id);
        self.set_info("previewing `ord pr sync --dry-run` (Esc to cancel)...");
    }

    /// Dispatches `ord pr checkout <number> --dry-run --json` for the selected PR.
    pub fn request_pr_checkout_preview(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected to check out");
            return;
        };
        let id = self.dispatch(RequestKind::PrCheckout {
            number: pr.number,
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr checkout {} --dry-run`...",
            pr.number
        ));
    }

    /// Opens a picker for `ord pr create` mode (single/stack, ready/draft).
    pub fn open_pr_create_picker(&mut self) {
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Create Pull Request ".to_owned(),
            subtitle: "Choose PR creation mode (will prompt for optional title + `--dry-run`):"
                .to_owned(),
            items: vec![
                PickerItem {
                    label: "Current Branch PR".to_owned(),
                    detail: "ord pr create --push".to_owned(),
                    value: "single".to_owned(),
                },
                PickerItem {
                    label: "Current Branch Draft PR".to_owned(),
                    detail: "ord pr create --draft --push".to_owned(),
                    value: "single-draft".to_owned(),
                },
                PickerItem {
                    label: "Stacked PRs".to_owned(),
                    detail: "ord pr create --stack --push".to_owned(),
                    value: "stack".to_owned(),
                },
                PickerItem {
                    label: "Stacked Draft PRs".to_owned(),
                    detail: "ord pr create --stack --draft --push".to_owned(),
                    value: "stack-draft".to_owned(),
                },
            ],
            selected: 0,
            action: PickerAction::PrCreateMode,
        }));
    }

    /// Dispatches `ord pr ready <number> [--undo] --dry-run --json` for the selected PR.
    pub fn request_pr_ready_preview(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected");
            return;
        };
        let is_draft = self
            .pr_detail
            .as_ref()
            .filter(|d| d.number == pr.number)
            .is_some_and(|d| d.draft);
        let undo = !is_draft;
        let id = self.dispatch(RequestKind::PrReady {
            number: pr.number,
            undo,
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr ready {}{} --dry-run`...",
            pr.number,
            if undo { " --undo" } else { "" }
        ));
    }

    pub(crate) fn handle_remote_picker_submit(&mut self, action: PickerAction, value: String) {
        match action {
            PickerAction::PullMode => {
                let stack = value == "stack";
                let id = self.dispatch(RequestKind::Pull {
                    stack,
                    dry_run: true,
                });
                self.latest_remote_req = Some(id);
                self.set_info(if stack {
                    "previewing `ord pull --stack --dry-run` (Esc to cancel)..."
                } else {
                    "previewing `ord pull --dry-run` (Esc to cancel)..."
                });
            }
            PickerAction::PushMode => {
                let force_with_lease = value == "force-with-lease";
                let id = self.dispatch(RequestKind::GitPush {
                    dry_run: true,
                    force_with_lease,
                });
                self.latest_remote_req = Some(id);
                self.set_info("previewing `ord git push --dry-run` (Esc to cancel)...");
            }
            PickerAction::PrCreateMode => {
                let (stack, draft) = match value.as_str() {
                    "single-draft" => (false, true),
                    "stack" => (true, false),
                    "stack-draft" => (true, true),
                    _ => (false, false),
                };
                self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
                    title: " Create Pull Request Title ".to_owned(),
                    prompt: "Optional PR title (leave blank to use revision description):"
                        .to_owned(),
                    input: String::new(),
                    hint: "Enter: Preview `--dry-run` | Esc: Cancel".to_owned(),
                    action: PromptAction::PrCreateTitle { stack, draft },
                }));
            }
            _ => {}
        }
    }

    pub(crate) fn handle_pr_create_title_submit(
        &mut self,
        title: String,
        stack: bool,
        draft: bool,
    ) {
        let title_opt = (!title.trim().is_empty()).then(|| title.trim().to_owned());
        let id = self.dispatch(RequestKind::PrCreate {
            title: title_opt,
            stack,
            draft,
            push: true,
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info("previewing `ord pr create --dry-run` (Esc to cancel)...");
    }

    pub(crate) fn execute_remote_confirm(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::Pull { stack } => {
                let id = self.dispatch(RequestKind::Pull {
                    stack,
                    dry_run: false,
                });
                self.latest_remote_req = Some(id);
                self.set_info("executing `ord pull` (Esc to cancel)...");
            }
            ConfirmAction::GitPush { force_with_lease } => {
                let id = self.dispatch(RequestKind::GitPush {
                    dry_run: false,
                    force_with_lease,
                });
                self.latest_remote_req = Some(id);
                self.set_info("executing `ord git push` (Esc to cancel)...");
            }
            ConfirmAction::PrSync => {
                let id = self.dispatch(RequestKind::PrSync { dry_run: false });
                self.latest_pr_action_req = Some(id);
                self.set_info("executing `ord pr sync` (Esc to cancel)...");
            }
            ConfirmAction::PrCreate {
                title,
                stack,
                draft,
                push,
            } => {
                let id = self.dispatch(RequestKind::PrCreate {
                    title,
                    stack,
                    draft,
                    push,
                    dry_run: false,
                });
                self.latest_pr_action_req = Some(id);
                self.set_info("executing `ord pr create` (Esc to cancel)...");
            }
            ConfirmAction::PrCheckout { number } => {
                let id = self.dispatch(RequestKind::PrCheckout {
                    number,
                    dry_run: false,
                });
                self.latest_pr_action_req = Some(id);
                self.set_info(format!("executing `ord pr checkout {number}`..."));
            }
            ConfirmAction::PrReady { number, undo } => {
                let id = self.dispatch(RequestKind::PrReady {
                    number,
                    undo,
                    dry_run: false,
                });
                self.latest_pr_action_req = Some(id);
                self.set_info(format!("executing `ord pr ready {number}`..."));
            }
            _ => {}
        }
    }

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
                if self.latest_remote_req != Some(id) {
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
                if self.latest_remote_req != Some(id) {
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
                if self.latest_remote_req != Some(id) {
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
                    Ok(data) => self.pr_detail = Some(data),
                    Err(err) => self.set_error(Tab::PullRequests, &err),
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
                    Ok(data) => self.pr_comments = Some(data),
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
                if self.latest_pr_action_req != Some(id) {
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
                if self.latest_pr_action_req != Some(id) {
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
                if self.latest_pr_action_req != Some(id) {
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
                if self.latest_pr_action_req != Some(id) {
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

    fn refresh_local_tabs_after_remote_mutation(&mut self) {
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
