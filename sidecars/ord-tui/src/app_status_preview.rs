//! Debounced inline working-copy diff preview state and worker lifecycle for `Tab::Status`.

use std::time::Instant;

use crate::app::{App, Tab};
use crate::client::ClientError;
use crate::model::DiffData;
use crate::worker::{CancelSlot, RequestId, RequestKind};

/// State of the inline single-file working-copy diff preview rendered on `Tab::Status`.
#[derive(Debug, Clone, Default)]
pub(crate) enum StatusDiffPreview {
    /// No preview is loaded or pending (e.g., clean working copy or invalidated).
    #[default]
    Idle,
    /// A debounced or in-flight `ord diff -- <path>` fetch is active for `path`.
    Loading { path: String },
    /// A single-file `DiffData` response has been loaded for `path`.
    Loaded { path: String, data: DiffData },
    /// The preview diff command failed for `path`.
    Error { path: String, message: String },
}

impl StatusDiffPreview {
    pub(crate) fn path(&self) -> Option<&str> {
        match self {
            Self::Idle => None,
            Self::Loading { path } | Self::Loaded { path, .. } | Self::Error { path, .. } => {
                Some(path.as_str())
            }
        }
    }
}

impl App {
    /// Returns `true` when `Tab::Status` has uncommitted changes and should display
    /// the stacked inline diff preview below the compact Repository Summary.
    pub(crate) fn status_has_preview(&self) -> bool {
        !self.status.changes.is_empty()
    }

    /// Returns `true` while a `Tab::Status` inline diff preview fetch is debounced or in flight.
    pub(crate) fn is_status_preview_loading(&self) -> bool {
        self.pending_status_preview_debounce.is_some()
            || self
                .latest_status_preview_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Cancels any pending or in-flight `CancelSlot::StatusPreview` request and clears
    /// cached preview data and scroll offsets without affecting `Tab::Diff`.
    pub(crate) fn invalidate_status_preview(&mut self) {
        self.pending_status_preview_debounce = None;
        self.latest_status_preview_req = None;
        self.worker.cancel_slot(CancelSlot::StatusPreview);
        self.status_preview = StatusDiffPreview::Idle;
        self.status_scroll = 0;
        self.status_hscroll = 0;
        self.clear_cached_pane_scroll_bounds();
    }

    /// Schedules a debounced single-path working-copy diff fetch for the currently
    /// selected `Tab::Status` file, cancelling any superseded `CancelSlot::StatusPreview`
    /// subprocess.
    pub(crate) fn schedule_status_preview_debounce(&mut self) {
        self.latest_status_preview_req = None;
        self.worker.cancel_slot(CancelSlot::StatusPreview);
        let Some(change) = self.selected_status_change() else {
            self.pending_status_preview_debounce = None;
            self.status_preview = StatusDiffPreview::Idle;
            self.status_scroll = 0;
            self.status_hscroll = 0;
            self.clear_cached_pane_scroll_bounds();
            return;
        };
        let path = change.path.clone();
        self.status_preview = StatusDiffPreview::Loading { path: path.clone() };
        self.pending_status_preview_debounce =
            Some((path, Instant::now() + self.selection_debounce));
    }

    /// Reschedules the Status diff preview if the active filter changed the selected file
    /// (or clears it if no files match the filter).
    pub(crate) fn sync_status_preview_after_filter(&mut self) {
        let selected_path = self.selected_status_change().map(|c| c.path.as_str());
        let active_path = self
            .pending_status_preview_debounce
            .as_ref()
            .map(|(p, _)| p.as_str())
            .or_else(|| self.status_preview.path());
        if selected_path == active_path {
            return;
        }
        self.status_scroll = 0;
        self.status_hscroll = 0;
        self.schedule_status_preview_debounce();
    }

    /// Immediately dispatches a `CancelSlot::StatusPreview` worker request for `path`.
    pub(crate) fn request_status_preview(&mut self, path: String) {
        self.pending_status_preview_debounce = None;
        self.status_preview = StatusDiffPreview::Loading { path: path.clone() };
        let id = self.dispatch(RequestKind::StatusPreview { path });
        self.latest_status_preview_req = Some(id);
    }

    /// Flushes the Status preview debounce timer if its deadline has elapsed.
    pub(crate) fn flush_due_status_preview_debounce(&mut self, now: Instant) -> bool {
        if self
            .pending_status_preview_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((path, _)) = self.pending_status_preview_debounce.take()
        {
            self.request_status_preview(path);
            return true;
        }
        false
    }

    /// Immediately dispatches any pending Status preview debounce without waiting.
    pub(crate) fn flush_status_preview_debounce(&mut self) -> bool {
        if let Some((path, _)) = self.pending_status_preview_debounce.take() {
            self.request_status_preview(path);
            return true;
        }
        false
    }

    pub(crate) fn flush_due_debounces(&mut self, now: Instant) -> bool {
        let mut dispatched = self.flush_due_status_preview_debounce(now);
        dispatched |= self.flush_due_evolog_preview_debounce(now);
        if self
            .pending_blame_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((path, _)) = self.pending_blame_debounce.take()
        {
            self.request_blame(&path);
            dispatched = true;
        }
        if self
            .pending_conflict_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((path, _)) = self.pending_conflict_debounce.take()
        {
            self.request_conflict_preview(path);
            dispatched = true;
        }
        if self
            .pending_agent_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((run_id, _)) = self.pending_agent_debounce.take()
        {
            self.request_agent_detail(run_id);
            dispatched = true;
        }
        if self
            .pending_oplog_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((op_id, _)) = self.pending_oplog_debounce.take()
        {
            self.request_oplog_detail(op_id);
            dispatched = true;
        }
        dispatched
    }

    /// Immediately dispatches any pending debounced fetches without waiting for the timer.
    pub fn flush_debounced(&mut self) -> bool {
        let mut dispatched = self.flush_status_preview_debounce();
        dispatched |= self.flush_evolog_preview_debounce();
        if let Some((path, _)) = self.pending_blame_debounce.take() {
            self.request_blame(&path);
            dispatched = true;
        }
        if let Some((path, _)) = self.pending_conflict_debounce.take() {
            self.request_conflict_preview(path);
            dispatched = true;
        }
        if let Some((run_id, _)) = self.pending_agent_debounce.take() {
            self.request_agent_detail(run_id);
            dispatched = true;
        }
        if let Some((op_id, _)) = self.pending_oplog_debounce.take() {
            self.request_oplog_detail(op_id);
            dispatched = true;
        }
        dispatched
    }

    /// Applies a `WorkerPayload::StatusPreview` response, discarding stale or mismatched paths.
    pub(crate) fn apply_status_preview_response(
        &mut self,
        id: RequestId,
        path: String,
        result: Result<DiffData, ClientError>,
    ) {
        if self.latest_status_preview_req != Some(id) {
            return;
        }
        if self.selected_status_change().map(|c| c.path.as_str()) != Some(path.as_str()) {
            return;
        }
        match result {
            Ok(data) => {
                self.status_preview = StatusDiffPreview::Loaded { path, data };
            }
            Err(err) => {
                let message = match err.hint() {
                    Some(h) => format!("{err} (hint: {h})"),
                    None => err.to_string(),
                };
                self.status_preview = StatusDiffPreview::Error { path, message };
            }
        }
        self.status_scroll = 0;
        self.status_hscroll = 0;
        self.clear_cached_pane_scroll_bounds();
        self.refresh_pane_search_on_content_change(Tab::Status);
    }

    /// Returns the number of rendered logical lines in the `Tab::Status` inline diff preview.
    pub(crate) fn status_preview_rendered_line_count(&self) -> usize {
        let width = self.diff_right_pane_inner_width();
        crate::ui_status_preview::build_status_preview_lines(self, &self.theme, width)
            .len()
            .max(1)
    }
}
