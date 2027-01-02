//! Read-only and mutable `Tab::Diff` drill-down navigation helpers for [`App`],
//! plus visual two-operation target selection on `Tab::Oplog`.

use crossterm::event::{KeyCode, KeyEvent};

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::app_log_preview::LogStatPreview;
use crate::model::short_id;
use crate::model_diff::DiffTarget;
use crate::worker::{CancelSlot, RequestKind};

/// Active visual two-operation comparison selection state on `Tab::Oplog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OplogTargetSelection {
    pub(crate) source_op_id: String,
    /// Filtered list index of the source operation.
    pub(crate) source_index: usize,
    /// Filtered list index of the currently highlighted target operation.
    pub(crate) target_index: usize,
}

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
        if self.active_tab == Tab::Log {
            self.cancel_log_stat_preview_request();
        }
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

    /// Opens `Tab::Diff` in read-only mode comparing two revisions from `Tab::Log`.
    pub(crate) fn open_diff_for_log_range(&mut self, from: String, to: String) {
        if from == to {
            self.set_info("destination revision cannot be the same as source revision");
            return;
        }
        let target = DiffTarget::RevisionRange { from, to };
        let label = target.default_label();
        self.open_diff_drill_down(Tab::Log, target, label);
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

    /// Opens `Tab::Diff` in read-only mode showing cumulative working-copy changes
    /// from `op_id` to the current state (`@`).
    pub(crate) fn open_op_diff_to_current(&mut self, op_id: String) {
        let target = DiffTarget::OpDiff {
            from: op_id,
            to: None,
        };
        let label = target.default_label();
        self.open_diff_drill_down(Tab::Oplog, target, label);
    }

    /// Opens `Tab::Diff` in read-only mode showing cumulative working-copy changes
    /// from the currently selected `Tab::Oplog` operation to `@`.
    pub(crate) fn open_op_diff_for_selected_oplog(&mut self) {
        let Some(op) = self.selected_op_entry() else {
            self.set_info("no operation selected");
            return;
        };
        let op_id = op.op_id.clone();
        self.open_op_diff_to_current(op_id);
    }

    /// Opens `Tab::Diff` in read-only mode comparing two distinct operations from `Tab::Oplog`.
    pub(crate) fn open_op_diff_range(&mut self, from: String, to: String) {
        if from == to {
            self.set_info("target operation cannot be the same as source operation");
            return;
        }
        let target = DiffTarget::OpDiff { from, to: Some(to) };
        let label = target.default_label();
        self.open_diff_drill_down(Tab::Oplog, target, label);
    }

    /// Starts visual two-operation comparison selection on `Tab::Oplog`.
    pub(crate) fn start_oplog_target_selection(&mut self) {
        let filtered = self.filtered_oplog_indices();
        let Some(&op_idx) = filtered.get(self.oplog_selected) else {
            self.set_info("no operation selected to compare");
            return;
        };
        let op = &self.oplog.operations[op_idx];
        let source_index = self.oplog_selected;
        let target_index = if source_index + 1 < filtered.len() {
            source_index + 1
        } else {
            source_index.saturating_sub(1)
        };
        let short = short_id(&op.op_id, 10).to_owned();
        self.oplog_target_select = Some(OplogTargetSelection {
            source_op_id: op.op_id.clone(),
            source_index,
            target_index,
        });
        self.set_info(format!(
            "Compare op {short}: move target with j/k, Enter to diff, Esc to cancel"
        ));
    }

    /// Handles keyboard input while visual two-operation selection is active on `Tab::Oplog`.
    pub(crate) fn handle_oplog_target_select_key(&mut self, key: KeyEvent) {
        let Some(mut sel) = self.oplog_target_select.take() else {
            return;
        };
        let filtered = self.filtered_oplog_indices();
        if filtered.is_empty() {
            self.set_info("operation comparison canceled (no visible operations)");
            return;
        }
        let max_idx = filtered.len() - 1;
        sel.target_index = sel.target_index.min(max_idx);

        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.oplog_selected = sel.source_index.min(max_idx);
                self.set_info("canceled (no repository changes made)");
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if sel.target_index < max_idx {
                    sel.target_index += 1;
                }
                self.oplog_selected = sel.target_index;
                self.oplog_target_select = Some(sel);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                sel.target_index = sel.target_index.saturating_sub(1);
                self.oplog_selected = sel.target_index;
                self.oplog_target_select = Some(sel);
            }
            KeyCode::Char('g') => {
                sel.target_index = 0;
                self.oplog_selected = 0;
                self.oplog_target_select = Some(sel);
            }
            KeyCode::Char('G') => {
                sel.target_index = max_idx;
                self.oplog_selected = max_idx;
                self.oplog_target_select = Some(sel);
            }
            KeyCode::Enter => {
                let target_op = self.oplog.operations[filtered[sel.target_index]]
                    .op_id
                    .clone();
                if target_op == sel.source_op_id {
                    self.set_info("target operation cannot be the same as source operation");
                    self.oplog_target_select = Some(sel);
                    return;
                }
                self.oplog_selected = sel.source_index.min(max_idx);
                self.open_op_diff_range(sel.source_op_id, target_op);
            }
            _ => {
                self.oplog_target_select = Some(sel);
            }
        }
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
                let label = format!("evolog {}..{}", short_id(&from, 12), short_id(&rev, 12));
                let target = DiffTarget::RevisionRange { from, to: rev };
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
        if return_tab == Tab::Log
            && self.tab_states[Tab::Log.index()] == TabLoadState::Loaded
            && self.selected_log_revision().is_some()
            && !matches!(
                &self.log_stat_preview,
                LogStatPreview::Loaded { revision, .. }
                    if self.selected_log_revision().is_some_and(|r| r.revision == *revision)
            )
        {
            self.schedule_log_stat_preview_debounce();
        }
        true
    }
}
