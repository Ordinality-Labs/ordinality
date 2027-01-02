//! Debounced inline revision diffstat preview state, bounded cache, and worker lifecycle
//! for `Tab::Log`.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::app::{App, Tab};
use crate::client::ClientError;
use crate::model::ShowStatData;
use crate::worker::{CancelSlot, RequestId, RequestKind};

/// Maximum number of immutable revision diffstat responses retained in memory.
pub(crate) const LOG_STAT_CACHE_CAPACITY: usize = 64;

/// State of the inline diffstat and changed-file list rendered in `Tab::Log` Revision Details.
#[derive(Debug, Clone, Default)]
pub(crate) enum LogStatPreview {
    /// No diffstat preview is loaded or pending.
    #[default]
    Idle,
    /// A debounced or in-flight `ord show --stat -- <rev>` fetch is active for `revision`.
    Loading { revision: String },
    /// A `ShowStatData` response has been loaded for `revision`.
    Loaded {
        revision: String,
        data: ShowStatData,
    },
    /// The `ord show --stat` command failed for `revision`.
    Error { revision: String, message: String },
}

impl LogStatPreview {
    pub(crate) fn revision(&self) -> Option<&str> {
        match self {
            Self::Idle => None,
            Self::Loading { revision }
            | Self::Loaded { revision, .. }
            | Self::Error { revision, .. } => Some(revision.as_str()),
        }
    }
}

/// Bounded in-memory cache of `ShowStatData` keyed by immutable revision ID.
#[derive(Debug, Clone, Default)]
pub(crate) struct LogStatCache {
    entries: HashMap<String, ShowStatData>,
    order: VecDeque<String>,
}

impl LogStatCache {
    pub(crate) fn get(&self, revision: &str) -> Option<&ShowStatData> {
        self.entries.get(revision)
    }

    pub(crate) fn insert(&mut self, revision: String, data: ShowStatData) {
        if let Some(existing) = self.entries.get_mut(&revision) {
            *existing = data;
            return;
        }
        while self.entries.len() >= LOG_STAT_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(revision.clone());
        self.entries.insert(revision, data);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl App {
    /// Returns `true` while a `Tab::Log` inline diffstat fetch is debounced or in flight.
    pub(crate) fn is_log_stat_loading(&self) -> bool {
        self.pending_log_stat_debounce.is_some()
            || self
                .latest_log_stat_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Cancels any pending or in-flight `CancelSlot::LogShow` request without clearing
    /// the immutable revision stat cache. Used when switching away from `Tab::Log` or
    /// drilling down into `Tab::Diff`.
    pub(crate) fn cancel_log_stat_preview_request(&mut self) {
        self.pending_log_stat_debounce = None;
        self.latest_log_stat_req = None;
        self.worker.cancel_slot(CancelSlot::LogShow);
        if matches!(self.log_stat_preview, LogStatPreview::Loading { .. }) {
            self.log_stat_preview = LogStatPreview::Idle;
        }
    }

    /// Applies a `WorkerPayload::LogRevsetFilter` success payload and refreshes the log stat preview.
    pub(crate) fn apply_log_revset_filter(
        &mut self,
        revset: Option<String>,
        data: crate::model::LogData,
    ) {
        self.log_revset = revset.clone();
        self.log_graph_prefixes = crate::graph::render_graph_prefixes(&data.revisions);
        self.log = data;
        self.log_selected = 0;
        self.log_scroll = 0;
        self.tab_states[Tab::Log.index()] = crate::app::TabLoadState::Loaded;
        self.loaded_tabs[Tab::Log.index()] = true;
        self.reset_log_stat_preview_after_load();
        match revset {
            Some(expr) => self.set_info(format!("log filtered by revset: {expr}")),
            None => self.set_info("cleared log revset filter (showing --all)"),
        }
    }

    /// Cancels any pending or in-flight `CancelSlot::LogShow` request, clears the cache,
    /// schedules a debounced preview for the selected revision, and refreshes pane search.
    pub(crate) fn reset_log_stat_preview_after_load(&mut self) {
        self.invalidate_log_stat_preview();
        self.schedule_log_stat_preview_debounce();
        self.refresh_pane_search_on_content_change(Tab::Log);
    }

    /// Cancels any pending or in-flight `CancelSlot::LogShow` request and clears both
    /// the active preview state and the bounded revision stat cache.
    pub(crate) fn invalidate_log_stat_preview(&mut self) {
        self.pending_log_stat_debounce = None;
        self.latest_log_stat_req = None;
        self.worker.cancel_slot(CancelSlot::LogShow);
        self.log_stat_preview = LogStatPreview::Idle;
        self.log_stat_cache.clear();
        self.clear_cached_pane_scroll_bounds();
    }

    /// Schedules a debounced `ord show --stat -- <rev>` fetch for the currently selected
    /// `Tab::Log` revision, cancelling any superseded `CancelSlot::LogShow` subprocess.
    ///
    /// Immutable revisions (`!working_copy`) are served immediately from `log_stat_cache`
    /// when present; the mutable working copy revision (`working_copy == true`) is always
    /// refreshed.
    pub(crate) fn schedule_log_stat_preview_debounce(&mut self) {
        self.latest_log_stat_req = None;
        self.worker.cancel_slot(CancelSlot::LogShow);
        let Some(rev) = self.selected_log_revision() else {
            self.pending_log_stat_debounce = None;
            self.log_stat_preview = LogStatPreview::Idle;
            self.clear_cached_pane_scroll_bounds();
            return;
        };
        let revision = rev.revision.clone();
        let is_working_copy = rev.working_copy;
        if !is_working_copy && let Some(cached) = self.log_stat_cache.get(&revision).cloned() {
            self.pending_log_stat_debounce = None;
            self.log_stat_preview = LogStatPreview::Loaded {
                revision,
                data: cached,
            };
            self.clear_cached_pane_scroll_bounds();
            return;
        }
        self.log_stat_preview = LogStatPreview::Loading {
            revision: revision.clone(),
        };
        self.pending_log_stat_debounce = Some((revision, Instant::now() + self.selection_debounce));
    }

    /// Reschedules the Log diffstat preview if the active filter changed the selected
    /// revision (or clears it if no revisions match the filter).
    pub(crate) fn sync_log_stat_preview_after_filter(&mut self) {
        let selected_rev = self.selected_log_revision().map(|r| r.revision.as_str());
        let active_rev = self
            .pending_log_stat_debounce
            .as_ref()
            .map(|(rev, _)| rev.as_str())
            .or_else(|| self.log_stat_preview.revision());
        if selected_rev == active_rev {
            return;
        }
        self.log_scroll = 0;
        self.schedule_log_stat_preview_debounce();
    }

    /// Immediately dispatches a `CancelSlot::LogShow` worker request for `revision`.
    pub(crate) fn request_log_stat(&mut self, revision: String) {
        self.pending_log_stat_debounce = None;
        self.log_stat_preview = LogStatPreview::Loading {
            revision: revision.clone(),
        };
        let id = self.dispatch(RequestKind::LogShow { revision });
        self.latest_log_stat_req = Some(id);
    }

    /// Flushes the Log diffstat debounce timer if its deadline has elapsed.
    pub(crate) fn flush_due_log_stat_debounce(&mut self, now: Instant) -> bool {
        if self
            .pending_log_stat_debounce
            .as_ref()
            .is_some_and(|(_, due)| now >= *due)
            && let Some((revision, _)) = self.pending_log_stat_debounce.take()
        {
            self.request_log_stat(revision);
            return true;
        }
        false
    }

    /// Immediately dispatches any pending Log diffstat debounce without waiting.
    pub(crate) fn flush_log_stat_debounce(&mut self) -> bool {
        if let Some((revision, _)) = self.pending_log_stat_debounce.take() {
            self.request_log_stat(revision);
            return true;
        }
        false
    }

    /// Applies a `WorkerPayload::LogShow` response, discarding stale request IDs or
    /// responses whose revision no longer matches the selected `Tab::Log` revision.
    pub(crate) fn apply_log_stat_response(
        &mut self,
        id: RequestId,
        revision: String,
        result: Result<ShowStatData, ClientError>,
    ) {
        if self.latest_log_stat_req != Some(id) {
            return;
        }
        let Some(selected) = self.selected_log_revision() else {
            return;
        };
        if selected.revision != revision {
            return;
        }
        let is_working_copy = selected.working_copy;
        match result {
            Ok(data) => {
                if !is_working_copy {
                    self.log_stat_cache.insert(revision.clone(), data.clone());
                }
                self.log_stat_preview = LogStatPreview::Loaded { revision, data };
            }
            Err(err) => {
                let message = match err.hint() {
                    Some(h) => format!("{err} (hint: {h})"),
                    None => err.to_string(),
                };
                self.log_stat_preview = LogStatPreview::Error { revision, message };
            }
        }
        self.clear_cached_pane_scroll_bounds();
        self.refresh_pane_search_on_content_change(Tab::Log);
    }
}
