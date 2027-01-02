//! PR detail sub-views (Overview / Diff / Threads), inline thread selection,
//! lazy `ord pr diff` loading, and dry-run modal workflows for `ord pr review`,
//! `ord pr reply`, `ord pr resolve-thread`, and `ord pr merge`.

use crate::app::{App, PaneFocus, Tab};
use crate::keymap::Action;
use crate::modal::{
    ActiveModal, PickerAction, PickerItem, PickerModal, PromptAction, TextPromptModal,
};
use crate::model_remote::{
    PrDetailView, PrInlineThread, PrMergeParams, PrReplyParams, PrResolveThreadParams,
    PrReviewParams,
};
use crate::worker::RequestKind;

impl App {
    /// Returns the inline review threads for the currently selected PR, if loaded.
    pub fn selected_pr_threads(&self) -> &[PrInlineThread] {
        let Some(pr) = self.selected_pr() else {
            return &[];
        };
        self.pr_comments
            .as_ref()
            .filter(|c| c.number == pr.number)
            .map(|c| c.threads.as_slice())
            .unwrap_or(&[])
    }

    /// Returns the currently selected inline review thread in the Threads sub-view.
    pub fn selected_pr_inline_thread(&self) -> Option<&PrInlineThread> {
        let threads = self.selected_pr_threads();
        if threads.is_empty() {
            return None;
        }
        threads.get(self.pr_thread_selected.min(threads.len() - 1))
    }

    /// Clamps `pr_thread_selected` to the loaded inline threads of the selected PR.
    pub(crate) fn clamp_pr_thread_selection(&mut self) {
        let len = self.selected_pr_threads().len();
        if len == 0 {
            self.pr_thread_selected = 0;
        } else if self.pr_thread_selected >= len {
            self.pr_thread_selected = len - 1;
        }
    }

    /// Returns `true` when `Tab::PullRequests` right pane is focused on `PrDetailView::Threads`.
    pub(crate) fn is_pr_threads_right_focused(&self) -> bool {
        self.active_tab == Tab::PullRequests
            && self.focused_pane == PaneFocus::Right
            && self.pr_detail_view == PrDetailView::Threads
    }

    /// Switches the right-hand PR detail pane sub-view, lazily fetching diff or comments.
    pub fn set_pr_detail_view(&mut self, view: PrDetailView) {
        self.pr_detail_view = view;
        self.pr_scroll = 0;
        self.pr_diff_hscroll = 0;
        self.clear_cached_pane_scroll_bounds();
        match view {
            PrDetailView::Overview => {}
            PrDetailView::Diff => self.ensure_pr_diff_loaded(),
            PrDetailView::Threads => {
                self.clamp_pr_thread_selection();
                self.ensure_pr_comments_loaded();
            }
        }
        self.refresh_pane_search_on_content_change(Tab::PullRequests);
    }

    /// Cycles the PR detail sub-view (`Overview -> Diff -> Threads -> Overview`).
    pub fn cycle_pr_detail_view(&mut self) {
        let next = self.pr_detail_view.next();
        self.set_pr_detail_view(next);
    }

    /// Lazily dispatches `ord pr diff <number> --json` for the selected PR if not already loaded.
    pub fn ensure_pr_diff_loaded(&mut self) {
        let Some(pr) = self.selected_pr() else {
            return;
        };
        let number = pr.number;
        if self.pr_diff.as_ref().is_some_and(|d| d.number == number) {
            return;
        }
        if self
            .latest_pr_diff_req
            .is_some_and(|id| self.in_flight.contains(&id))
        {
            return;
        }
        let id = self.dispatch(RequestKind::PrDiff { number });
        self.latest_pr_diff_req = Some(id);
        self.set_info(format!(
            "loading PR #{number} diff via `ord pr diff` (Esc to cancel)..."
        ));
    }

    /// Lazily dispatches `ord pr comments <number> --json` when opening Threads without comments.
    pub(crate) fn ensure_pr_comments_loaded(&mut self) {
        let Some(pr) = self.selected_pr() else {
            return;
        };
        let number = pr.number;
        if self
            .pr_comments
            .as_ref()
            .is_some_and(|c| c.number == number)
        {
            return;
        }
        if self
            .latest_pr_comments_req
            .is_some_and(|id| self.in_flight.contains(&id))
        {
            return;
        }
        let id = self.dispatch(RequestKind::PrComments { number });
        self.latest_pr_comments_req = Some(id);
        self.set_info(format!(
            "loading PR #{number} review threads via `ord pr comments` (Esc to cancel)..."
        ));
    }

    /// Moves the inline thread cursor by `delta` in `PrDetailView::Threads`.
    pub(crate) fn move_pr_thread_by(&mut self, delta: isize) {
        let len = self.selected_pr_threads().len();
        if len == 0 {
            self.pr_thread_selected = 0;
            self.pr_scroll = 0;
            return;
        }
        let max_idx = len - 1;
        let current = self.pr_thread_selected.min(max_idx);
        let next = if delta >= 0 {
            current.saturating_add(delta as usize).min(max_idx)
        } else {
            current.saturating_sub(delta.unsigned_abs())
        };
        self.pr_thread_selected = next;
        self.ensure_selected_pr_thread_visible();
    }

    pub(crate) fn jump_pr_thread_top(&mut self) {
        self.pr_thread_selected = 0;
        self.pr_scroll = 0;
    }

    pub(crate) fn jump_pr_thread_bottom(&mut self) {
        let len = self.selected_pr_threads().len();
        if len == 0 {
            self.pr_thread_selected = 0;
            self.pr_scroll = 0;
            return;
        }
        self.pr_thread_selected = len - 1;
        self.ensure_selected_pr_thread_visible();
    }

    /// Scrolls the Threads sub-view so the selected inline thread header is in view.
    pub(crate) fn ensure_selected_pr_thread_visible(&mut self) {
        let threads = self.selected_pr_threads();
        if threads.is_empty() {
            self.pr_scroll = 0;
            return;
        }
        let selected = self.pr_thread_selected.min(threads.len() - 1);
        // Header takes 2 lines; each thread takes 1 header + comments + 1 blank separator.
        let mut row: usize = 2;
        for thread in &threads[..selected] {
            row = row.saturating_add(1 + thread.comments.len().max(1) + 1);
        }
        let row_u16 = u16::try_from(row).unwrap_or(u16::MAX);
        let viewport = self.viewport_height.get().max(1);
        if row_u16 < self.pr_scroll {
            self.pr_scroll = row_u16;
        } else if row_u16 >= self.pr_scroll.saturating_add(viewport) {
            self.pr_scroll = row_u16.saturating_sub(viewport.saturating_sub(1));
        }
    }

    /// Opens the review verdict picker for the selected PR.
    pub fn open_pr_review_picker(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected to review");
            return;
        };
        let number = pr.number;
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            format!(" Review PR #{number} "),
            "Choose review verdict (will prompt for optional body + `--dry-run`):",
            vec![
                PickerItem {
                    label: "Approve".to_owned(),
                    detail: format!("ord pr review {number} --approve"),
                    value: "approve".to_owned(),
                },
                PickerItem {
                    label: "Request Changes".to_owned(),
                    detail: format!("ord pr review {number} --request-changes"),
                    value: "request-changes".to_owned(),
                },
                PickerItem {
                    label: "Comment".to_owned(),
                    detail: format!("ord pr review {number} --comment"),
                    value: "comment".to_owned(),
                },
            ],
            PickerAction::PrReviewVerdict { number },
        )));
    }

    /// Opens the multi-line review body prompt after picking a review verdict.
    pub(crate) fn handle_pr_review_verdict_pick(&mut self, number: u64, action: String) {
        let label = match action.as_str() {
            "approve" => "Approve",
            "request-changes" => "Request Changes",
            _ => "Comment",
        };
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            format!(" Review PR #{number} ({label}) "),
            "Optional review body (Shift+Enter / Ctrl+J for newline):",
            String::new(),
            "Enter: Preview `--dry-run` | Shift+Enter: Newline | Esc: Cancel",
            PromptAction::PrReviewBody { number, action },
            true,
        )));
    }

    /// Dispatches `ord pr review --dry-run` after the review body prompt is submitted.
    pub(crate) fn handle_pr_review_body_submit(
        &mut self,
        number: u64,
        action: String,
        body: String,
    ) {
        let trimmed = body.trim();
        if trimmed.is_empty() && matches!(action.as_str(), "request-changes" | "comment") {
            self.set_info(format!("review body is required for --{action}"));
            return;
        }
        let body_opt = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        let id = self.dispatch(RequestKind::PrReview {
            params: PrReviewParams {
                number,
                action: action.clone(),
                body: body_opt,
            },
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr review {number} --{action} --dry-run` (Esc to cancel)..."
        ));
    }

    /// Opens the reply text prompt for the currently selected inline thread.
    pub fn open_pr_reply_prompt(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected");
            return;
        };
        let number = pr.number;
        let Some(thread) = self.selected_pr_inline_thread().cloned() else {
            self.set_info(
                "no inline review thread selected (open Threads view `t` after loading PR details)",
            );
            return;
        };
        let Some(thread_id) = thread.id.filter(|id| !id.trim().is_empty()) else {
            self.set_info(
                "selected thread has no thread ID (forge may not support thread replies)",
            );
            return;
        };
        let loc = match thread.line {
            Some(line) => format!("{}:{line}", thread.path),
            None => thread.path,
        };
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            format!(" Reply to Thread on PR #{number} "),
            format!("Reply to {loc} (Shift+Enter / Ctrl+J for newline):"),
            String::new(),
            "Enter: Preview `--dry-run` | Shift+Enter: Newline | Esc: Cancel",
            PromptAction::PrReplyBody { number, thread_id },
            true,
        )));
    }

    /// Dispatches `ord pr reply --dry-run` after the thread reply prompt is submitted.
    pub(crate) fn handle_pr_reply_body_submit(
        &mut self,
        number: u64,
        thread_id: String,
        body: String,
    ) {
        let trimmed = body.trim().to_owned();
        if trimmed.is_empty() {
            self.set_info("reply canceled: body cannot be empty");
            return;
        }
        let id = self.dispatch(RequestKind::PrReply {
            params: PrReplyParams {
                number,
                thread_id: thread_id.clone(),
                body: trimmed,
            },
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr reply {number} --thread {thread_id} --dry-run` (Esc to cancel)..."
        ));
    }

    /// Dispatches `ord pr resolve-thread [--undo] --dry-run` for the selected inline thread.
    pub fn request_pr_resolve_thread_preview(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected");
            return;
        };
        let number = pr.number;
        let Some(thread) = self.selected_pr_inline_thread().cloned() else {
            self.set_info(
                "no inline review thread selected (open Threads view `t` after loading PR details)",
            );
            return;
        };
        let Some(thread_id) = thread.id.filter(|id| !id.trim().is_empty()) else {
            self.set_info(
                "selected thread has no thread ID (forge may not support thread resolution)",
            );
            return;
        };
        let undo = thread.resolved;
        let id = self.dispatch(RequestKind::PrResolveThread {
            params: PrResolveThreadParams {
                number,
                thread_id: thread_id.clone(),
                undo,
            },
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr resolve-thread {number} --thread {thread_id}{} --dry-run` (Esc to cancel)...",
            if undo { " --undo" } else { "" }
        ));
    }

    /// Opens the merge strategy picker for the selected PR.
    pub fn open_pr_merge_picker(&mut self) {
        let Some(pr) = self.selected_pr() else {
            self.set_info("no pull request selected to merge");
            return;
        };
        let number = pr.number;
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            format!(" Merge PR #{number} "),
            "Choose merge strategy (runs `--dry-run` preview before merging):",
            vec![
                PickerItem {
                    label: "Merge Commit".to_owned(),
                    detail: format!("ord pr merge {number} --merge"),
                    value: "merge".to_owned(),
                },
                PickerItem {
                    label: "Squash & Merge".to_owned(),
                    detail: format!("ord pr merge {number} --squash"),
                    value: "squash".to_owned(),
                },
                PickerItem {
                    label: "Rebase & Merge".to_owned(),
                    detail: format!("ord pr merge {number} --rebase"),
                    value: "rebase".to_owned(),
                },
                PickerItem {
                    label: "Squash & Delete Branch".to_owned(),
                    detail: format!("ord pr merge {number} --squash --delete-branch"),
                    value: "squash:delete".to_owned(),
                },
                PickerItem {
                    label: "Auto-Merge (Merge)".to_owned(),
                    detail: format!("ord pr merge {number} --merge --auto"),
                    value: "merge:auto".to_owned(),
                },
                PickerItem {
                    label: "Auto-Merge (Squash)".to_owned(),
                    detail: format!("ord pr merge {number} --squash --auto"),
                    value: "squash:auto".to_owned(),
                },
                PickerItem {
                    label: "Auto-Merge (Rebase)".to_owned(),
                    detail: format!("ord pr merge {number} --rebase --auto"),
                    value: "rebase:auto".to_owned(),
                },
                PickerItem {
                    label: "Enqueue in Merge Queue".to_owned(),
                    detail: format!("ord pr merge {number} --queue"),
                    value: "merge:queue".to_owned(),
                },
            ],
            PickerAction::PrMergeMode { number },
        )));
    }

    /// Dispatches `ord pr merge --dry-run` after choosing a merge strategy.
    pub(crate) fn handle_pr_merge_mode_pick(&mut self, number: u64, value: String) {
        let (method, delete_branch, auto, queue) = match value.as_str() {
            "squash" => ("squash", false, false, false),
            "rebase" => ("rebase", false, false, false),
            "squash:delete" => ("squash", true, false, false),
            "merge:auto" => ("merge", false, true, false),
            "squash:auto" => ("squash", false, true, false),
            "rebase:auto" => ("rebase", false, true, false),
            "merge:queue" => ("merge", false, false, true),
            _ => ("merge", false, false, false),
        };
        let id = self.dispatch(RequestKind::PrMerge {
            params: PrMergeParams {
                number,
                method: method.to_owned(),
                delete_branch,
                auto,
                queue,
            },
            dry_run: true,
        });
        self.latest_pr_action_req = Some(id);
        self.set_info(format!(
            "previewing `ord pr merge {number} --{method} --dry-run` (Esc to cancel)..."
        ));
    }

    /// Refreshes PR details, comments, and PR list state after a confirmed forge mutation.
    pub(crate) fn refresh_pr_after_mutation(&mut self, number: u64, refresh_local: bool) {
        if refresh_local {
            self.refresh_local_tabs_after_remote_mutation();
        }
        if self.pr_loaded_from_forge {
            self.refresh_pull_requests_from_forge();
        }
        let view_id = self.dispatch(RequestKind::PrView { number });
        let checks_id = self.dispatch(RequestKind::PrChecks { number });
        let comments_id = self.dispatch(RequestKind::PrComments { number });
        self.latest_pr_view_req = Some(view_id);
        self.latest_pr_checks_req = Some(checks_id);
        self.latest_pr_comments_req = Some(comments_id);
    }

    /// Dispatches `Tab::PullRequests`-scoped actions.
    pub(crate) fn dispatch_pr_action(&mut self, action: Action) {
        if self.active_tab != Tab::PullRequests {
            return;
        }
        match action {
            Action::PrSync => self.request_pr_sync_preview(),
            Action::PrCheck => self.request_pr_check(true),
            Action::PrCheckout => self.request_pr_checkout_preview(),
            Action::PrCreate => self.open_pr_create_picker(),
            Action::PrReady => self.request_pr_ready_preview(),
            Action::PrCycleDetailView => self.cycle_pr_detail_view(),
            Action::PrViewDiff => self.set_pr_detail_view(PrDetailView::Diff),
            Action::PrViewThreads => self.set_pr_detail_view(PrDetailView::Threads),
            Action::PrReview => self.open_pr_review_picker(),
            Action::PrReply => self.open_pr_reply_prompt(),
            Action::PrResolveThread => self.request_pr_resolve_thread_preview(),
            Action::PrMerge => self.open_pr_merge_picker(),
            _ => {}
        }
    }
}
