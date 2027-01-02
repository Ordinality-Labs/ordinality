//! Read-only and mutable `Tab::Diff` drill-down navigation helpers for [`App`].

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::short_id;
use crate::model_diff::DiffTarget;
use crate::worker::{CancelSlot, RequestKind};

impl App {
    /// Dispatches a background diff request for a typed [`DiffTarget`] through `CancelSlot::Diff`.
    pub fn request_diff_target(&mut self, target: DiffTarget, label: String) {
        self.diff_target = target.clone();
        self.diff_target_label = label.clone();
        self.diff_selected_hunks.clear();
        self.tab_states[Tab::Diff.index()] = TabLoadState::Loading;
        self.loaded_tabs[Tab::Diff.index()] = true;
        let id = self.dispatch(RequestKind::Diff { target, label });
        self.latest_tab_req[Tab::Diff.index()] = Some(id);
    }

    /// Switches to `Tab::Diff` from `return_tab`, recording `diff_return_tab` so `Esc`
    /// returns to the originating tab with its selection intact.
    pub(crate) fn open_diff_drill_down(
        &mut self,
        return_tab: Tab,
        target: DiffTarget,
        label: String,
    ) {
        if self.active_tab == Tab::Oplog {
            self.pending_oplog_debounce = None;
            self.latest_oplog_detail_req = None;
            self.worker.cancel_slot(CancelSlot::OpShow);
        }
        self.diff_return_tab = Some(return_tab);
        self.active_tab = Tab::Diff;
        self.focused_pane = PaneFocus::Left;
        self.filter_editing = false;
        self.stop_pane_search_editing();
        self.clear_cached_pane_scroll_bounds();
        self.request_diff_target(target, label);
    }

    /// Opens `Tab::Diff` for the currently selected `Tab::Status` change.
    pub(crate) fn open_diff_for_selected_status(&mut self) {
        if let Some(change) = self.selected_status_change() {
            let path = change.path.clone();
            let label = format!("working copy: {path}");
            self.open_diff_drill_down(
                Tab::Status,
                DiffTarget::WorkingCopy { path: Some(path) },
                label,
            );
        }
    }

    /// Opens `Tab::Diff` for the currently selected `Tab::Log` revision.
    pub(crate) fn open_diff_for_selected_log(&mut self) {
        if let Some(rev) = self.selected_log_revision() {
            let rev_id = rev.revision.clone();
            let label = format!("revision {}", short_id(&rev_id, 12));
            self.open_diff_drill_down(
                Tab::Log,
                DiffTarget::Revision {
                    rev: rev_id,
                    read_only: false,
                },
                label,
            );
        }
    }

    /// Opens `Tab::Diff` in read-only mode for the currently selected `Tab::Oplog` entry.
    pub(crate) fn open_diff_for_selected_oplog(&mut self) {
        let Some(op) = self.selected_op_entry() else {
            self.set_info("no operation selected");
            return;
        };
        let op_id = op.op_id.clone();
        let label = format!("op {} ({})", short_id(&op_id, 12), op.op_type);
        self.open_diff_drill_down(Tab::Oplog, DiffTarget::OpShow { op_id }, label);
    }

    /// Opens `Tab::Diff` in read-only mode for the currently selected `Tab::Agents` run.
    pub(crate) fn open_diff_for_selected_agent(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected");
            return;
        };
        let run_id = run.run_id.clone();
        let target = DiffTarget::AgentRun { run_id };
        let label = target.default_label();
        self.open_diff_drill_down(Tab::Agents, target, label);
    }

    /// Opens `Tab::Diff` in read-only mode for the currently selected `Tab::Evolog` entry.
    ///
    /// Uses `ord diff --from <predecessor> --to <revision>` when `predecessors` is non-empty,
    /// or a read-only single-revision `ord diff -r <revision>` when no predecessor exists.
    pub(crate) fn open_diff_for_selected_evolog(&mut self) {
        let Some(entry) = self.selected_evolog_entry() else {
            self.set_info("no evolution log entry selected");
            return;
        };
        let rev = entry.revision.clone();
        let predecessor = entry
            .predecessors
            .iter()
            .find(|p| !p.trim().is_empty())
            .cloned();
        let (target, label) = match predecessor {
            Some(from) => {
                let target = DiffTarget::RevisionRange { from, to: rev };
                let label = target.default_label();
                (target, label)
            }
            None => {
                let label = format!("evolog {}", short_id(&rev, 12));
                let target = DiffTarget::Revision {
                    rev,
                    read_only: true,
                };
                (target, label)
            }
        };
        self.open_diff_drill_down(Tab::Evolog, target, label);
    }

    /// Dispatches `Action::OpenDiff` for the currently active tab.
    pub(crate) fn open_diff_for_active_tab(&mut self) {
        match self.active_tab {
            Tab::Oplog => self.open_diff_for_selected_oplog(),
            Tab::Agents => self.open_diff_for_selected_agent(),
            Tab::Evolog => self.open_diff_for_selected_evolog(),
            _ => {}
        }
    }

    /// Returns from a drill-down `Tab::Diff` to the originating tab, preserving its selection.
    pub(crate) fn return_from_diff(&mut self) -> bool {
        if self.active_tab != Tab::Diff {
            return false;
        }
        let Some(return_tab) = self.diff_return_tab.take() else {
            return false;
        };
        self.active_tab = return_tab;
        self.focused_pane = PaneFocus::Left;
        self.filter_editing = false;
        self.stop_pane_search_editing();
        self.clear_cached_pane_scroll_bounds();
        self.ensure_tab_loaded(return_tab);
        if return_tab == Tab::Status
            && self.tab_states[Tab::Status.index()] == TabLoadState::Loaded
            && self.status_has_preview()
            && self.status_preview.path() != self.selected_status_change().map(|c| c.path.as_str())
        {
            self.schedule_status_preview_debounce();
        }
        true
    }
}
