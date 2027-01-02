//! Remote sync (`git fetch`, `pull`, `git push`, `git sync`) and pull request
//! (`ord pr`) background workflows, dry-run modals, and cancellation for [`App`].

use crate::app::{App, Tab, TabLoadState};
use crate::modal::{
    ActiveModal, ConfirmAction, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model_remote::{PrDetailView, PrSummary};
use crate::worker::{CancelSlot, RequestKind};

const REMOTE_SLOTS: [CancelSlot; 10] = [
    CancelSlot::RemoteSync,
    CancelSlot::PrStatus,
    CancelSlot::PrStackStatus,
    CancelSlot::PrList,
    CancelSlot::PrDetail,
    CancelSlot::PrDiff,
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
            self.latest_pr_diff_req,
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
        self.pending_pr_ready_number = None;
        for slot in REMOTE_SLOTS {
            self.worker.cancel_slot(slot);
        }
        for id in [
            self.latest_remote_req.take(),
            self.latest_pr_status_req.take(),
            self.latest_pr_stack_req.take(),
            self.latest_pr_list_req.take(),
            self.latest_pr_view_req.take(),
            self.latest_pr_diff_req.take(),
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

    /// Clears cached PR details, diff, checks, and comments and cancels their in-flight read slots.
    pub(crate) fn clear_pr_selection_details(&mut self) {
        self.pr_detail = None;
        self.pr_diff = None;
        self.pr_diff_hscroll = 0;
        self.pr_checks = None;
        self.pr_comments = None;
        self.pr_thread_selected = 0;
        self.pending_pr_ready_number = None;
        self.worker.cancel_slot(CancelSlot::PrDetail);
        self.worker.cancel_slot(CancelSlot::PrDiff);
        self.worker.cancel_slot(CancelSlot::PrChecks);
        self.worker.cancel_slot(CancelSlot::PrComments);
        for id in [
            self.latest_pr_view_req.take(),
            self.latest_pr_diff_req.take(),
            self.latest_pr_checks_req.take(),
            self.latest_pr_comments_req.take(),
        ]
        .into_iter()
        .flatten()
        {
            self.in_flight.remove(&id);
        }
    }

    /// Dispatches `ord git fetch --prune --json` on the background worker pool.
    pub fn request_remote_fetch(&mut self) {
        let id = self.dispatch(RequestKind::GitFetch { prune: true });
        self.latest_remote_req = Some(id);
        self.set_info("fetching from remote via `ord git fetch --prune` (Esc to cancel)...");
    }

    /// Opens a picker to choose single-branch `ord pull` or `ord pull --stack`.
    pub fn open_pull_picker(&mut self) {
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            " Pull from Remote ",
            "Choose pull mode (runs `--dry-run` preview before applying):",
            vec![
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
            PickerAction::PullMode,
        )));
    }

    /// Opens a picker to choose `ord git push` or `ord git push --force-with-lease`.
    pub fn open_push_picker(&mut self) {
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            " Push to Remote ",
            "Choose push mode (runs `--dry-run` preview before pushing):",
            vec![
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
            PickerAction::PushMode,
        )));
    }

    /// Dispatches `ord git sync --json` under the write mutation lock.
    pub fn request_git_sync(&mut self) {
        self.dispatch_write_mutation(
            RequestKind::GitSync,
            " Syncing Git Bridge ",
            "Running `ord git sync`...",
        );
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
        self.pending_pr_ready_number = None;
        self.pr_scroll = 0;
        let view_id = self.dispatch(RequestKind::PrView { number });
        let checks_id = self.dispatch(RequestKind::PrChecks { number });
        let comments_id = self.dispatch(RequestKind::PrComments { number });
        self.latest_pr_view_req = Some(view_id);
        self.latest_pr_checks_req = Some(checks_id);
        self.latest_pr_comments_req = Some(comments_id);
        if self.pr_detail_view == PrDetailView::Diff {
            let diff_id = self.dispatch(RequestKind::PrDiff { number });
            self.latest_pr_diff_req = Some(diff_id);
        }
        self.set_info(format!(
            "loading PR #{number} details, checks, and comments (Esc to cancel)..."
        ));
    }

    /// Dispatches offline `ord pr check --json` on the background worker pool.
    pub fn request_pr_check(&mut self, stack: bool) {
        let id = self.dispatch(RequestKind::PrCheck { stack });
        self.latest_pr_check_req = Some(id);
        self.set_info("running offline `ord pr check` (Esc to cancel)...");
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
            "previewing `ord pr checkout {} --dry-run` (Esc to cancel)...",
            pr.number
        ));
    }

    /// Opens a picker for `ord pr create` mode (single/stack, ready/draft).
    pub fn open_pr_create_picker(&mut self) {
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            " Create Pull Request ",
            "Choose PR creation mode (will prompt for optional title + `--dry-run`):",
            vec![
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
            PickerAction::PrCreateMode,
        )));
    }

    fn known_pr_draft_state(&self, number: u64) -> Option<bool> {
        if let Some(detail) = self.pr_detail.as_ref().filter(|d| d.number == number) {
            return Some(detail.draft);
        }
        self.pr_stack.as_ref().and_then(|stack| {
            stack.entries.iter().find_map(|entry| {
                entry
                    .pr
                    .as_ref()
                    .filter(|p| p.number == number)
                    .map(|p| p.draft)
            })
        })
    }

    pub(crate) fn dispatch_pr_ready_preview(&mut self, number: u64, is_draft: bool) {
        let undo = !is_draft;
        let id = self.dispatch(RequestKind::PrReady {
            number,
            undo,
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr ready {number}{} --dry-run` (Esc to cancel)...",
            if undo { " --undo" } else { "" }
        ));
    }

    /// Dispatches `ord pr ready <number> [--undo] --dry-run --json` for the selected PR.
    /// When `draft` is not yet known from `pr_detail` or `pr_stack`, fetches `PrView` first.
    pub fn request_pr_ready_preview(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected");
            return;
        };
        if let Some(is_draft) = self.known_pr_draft_state(pr.number) {
            self.pending_pr_ready_number = None;
            self.dispatch_pr_ready_preview(pr.number, is_draft);
            return;
        }
        self.pending_pr_ready_number = Some(pr.number);
        let view_id = self.dispatch(RequestKind::PrView { number: pr.number });
        self.latest_pr_view_req = Some(view_id);
        self.set_info(format!(
            "loading PR #{} draft state before previewing `ord pr ready` (Esc to cancel)...",
            pr.number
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
                self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
                    " Create Pull Request Title ",
                    "Optional PR title (leave blank to use revision description):",
                    String::new(),
                    "Enter: Preview `--dry-run` | Esc: Cancel",
                    PromptAction::PrCreateTitle { stack, draft },
                    false,
                )));
            }
            PickerAction::PrReviewVerdict { number } => {
                self.handle_pr_review_verdict_pick(number, value);
            }
            PickerAction::PrMergeMode { number } => {
                self.handle_pr_merge_mode_pick(number, value);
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
                let message = if stack {
                    "Running `ord pull --stack`..."
                } else {
                    "Running `ord pull`..."
                };
                self.dispatch_write_mutation(
                    RequestKind::Pull {
                        stack,
                        dry_run: false,
                    },
                    " Pulling from Remote ",
                    message,
                );
            }
            ConfirmAction::GitPush { force_with_lease } => {
                let message = if force_with_lease {
                    "Running `ord git push --force-with-lease`..."
                } else {
                    "Running `ord git push`..."
                };
                self.dispatch_write_mutation(
                    RequestKind::GitPush {
                        dry_run: false,
                        force_with_lease,
                    },
                    " Pushing to Remote ",
                    message,
                );
            }
            ConfirmAction::PrSync => {
                self.dispatch_write_mutation(
                    RequestKind::PrSync { dry_run: false },
                    " Syncing PR Stack ",
                    "Running `ord pr sync`...",
                );
            }
            ConfirmAction::PrCreate {
                title,
                stack,
                draft,
                push,
            } => {
                self.dispatch_write_mutation(
                    RequestKind::PrCreate {
                        title,
                        stack,
                        draft,
                        push,
                        dry_run: false,
                    },
                    " Creating Pull Request ",
                    "Running `ord pr create`...",
                );
            }
            ConfirmAction::PrCheckout { number } => {
                self.dispatch_write_mutation(
                    RequestKind::PrCheckout {
                        number,
                        dry_run: false,
                    },
                    " Checking Out PR ",
                    format!("Running `ord pr checkout {number}`..."),
                );
            }
            ConfirmAction::PrReady { number, undo } => {
                let message = if undo {
                    format!("Running `ord pr ready {number} --undo`...")
                } else {
                    format!("Running `ord pr ready {number}`...")
                };
                self.dispatch_write_mutation(
                    RequestKind::PrReady {
                        number,
                        undo,
                        dry_run: false,
                    },
                    " Updating PR State ",
                    message,
                );
            }
            ConfirmAction::PrReview(params) => {
                let msg = format!(
                    "Running `ord pr review {} --{}`...",
                    params.number, params.action
                );
                self.dispatch_write_mutation(
                    RequestKind::PrReview {
                        params,
                        dry_run: false,
                    },
                    " Submitting PR Review ",
                    msg,
                );
            }
            ConfirmAction::PrReply(params) => {
                let msg = format!("Running `ord pr reply {}`...", params.number);
                self.dispatch_write_mutation(
                    RequestKind::PrReply {
                        params,
                        dry_run: false,
                    },
                    " Replying to Review Thread ",
                    msg,
                );
            }
            ConfirmAction::PrResolveThread(params) => {
                let verb = if params.undo {
                    "Unresolving"
                } else {
                    "Resolving"
                };
                let msg = format!("Running `ord pr resolve-thread {}`...", params.number);
                self.dispatch_write_mutation(
                    RequestKind::PrResolveThread {
                        params,
                        dry_run: false,
                    },
                    format!(" {verb} Review Thread "),
                    msg,
                );
            }
            ConfirmAction::PrMerge(params) => {
                let msg = format!(
                    "Running `ord pr merge {} --{}`...",
                    params.number, params.method
                );
                self.dispatch_write_mutation(
                    RequestKind::PrMerge {
                        params,
                        dry_run: false,
                    },
                    " Merging Pull Request ",
                    msg,
                );
            }
            _ => {}
        }
    }
}
