//! Debounced inline interdiff preview state and worker lifecycle for `Tab::Evolog`.

use std::time::Instant;

use crate::app::{App, Tab};
use crate::client::ClientError;
use crate::model::{DiffData, EvologEntry};
use crate::ui_evolog_preview::{MIN_EVOLOG_METADATA_HEIGHT, MIN_EVOLOG_PREVIEW_HEIGHT};
use crate::worker::{CancelSlot, RequestId, RequestKind};

/// Resolved diff target `(revision, predecessor)` for an [`EvologEntry`].
pub(crate) fn evolog_entry_diff_target(entry: &EvologEntry) -> (String, Option<String>) {
    let predecessor = entry
        .predecessors
        .iter()
        .find(|p| !p.trim().is_empty())
        .cloned();
    (entry.revision.clone(), predecessor)
}

/// State of the inline interdiff preview rendered below Entry Metadata on `Tab::Evolog`.
#[derive(Debug, Clone, Default)]
pub(crate) enum EvologDiffPreview {
    /// No preview is loaded or pending (e.g., empty evolog or invalidated).
    #[default]
    Idle,
    /// A debounced or in-flight interdiff/single-revision diff fetch is active.
    Loading {
        revision: String,
        predecessor: Option<String>,
    },
    /// A `DiffData` response has been loaded for `(revision, predecessor)`.
    Loaded {
        revision: String,
        predecessor: Option<String>,
        data: DiffData,
    },
    /// The preview diff command failed for `(revision, predecessor)`.
    Error {
        revision: String,
        predecessor: Option<String>,
        message: String,
    },
}

impl EvologDiffPreview {
    pub(crate) fn target(&self) -> Option<(&str, Option<&str>)> {
        match self {
            Self::Idle => None,
            Self::Loading {
                revision,
                predecessor,
            }
            | Self::Loaded {
                revision,
                predecessor,
                ..
            }
            | Self::Error {
                revision,
                predecessor,
                ..
            } => Some((revision.as_str(), predecessor.as_deref())),
        }
    }
}

impl App {
    /// Returns `true` while a `Tab::Evolog` inline interdiff preview fetch is debounced or in flight.
    pub(crate) fn is_evolog_preview_loading(&self) -> bool {
        self.pending_evolog_preview_debounce.is_some()
            || self
                .latest_evolog_preview_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` when `Tab::Evolog` renders the stacked interdiff preview pane
    /// (i.e., an entry is selected and the right pane is tall enough not to collapse
    /// to the single scrollable metadata view).
    pub(crate) fn evolog_uses_preview_pane(&self) -> bool {
        if self.selected_evolog_entry().is_none() {
            return false;
        }
        let min_total = MIN_EVOLOG_METADATA_HEIGHT.saturating_add(MIN_EVOLOG_PREVIEW_HEIGHT);
        self.mouse
            .layout
            .borrow()
            .right_pane
            .is_none_or(|rect| rect.height >= min_total)
    }

    /// Cancels any pending or in-flight `CancelSlot::EvologPreview` request and clears
    /// cached preview data and scroll offsets without affecting `Tab::Diff`.
    pub(crate) fn invalidate_evolog_preview(&mut self) {
        self.pending_evolog_preview_debounce = None;
        self.latest_evolog_preview_req = None;
        self.worker.cancel_slot(CancelSlot::EvologPreview);
        self.evolog_preview = EvologDiffPreview::Idle;
        self.evolog_scroll = 0;
        self.evolog_hscroll = 0;
        self.clear_cached_pane_scroll_bounds();
    }

    /// Schedules a debounced interdiff fetch for the currently selected `Tab::Evolog` entry,
    /// cancelling any superseded `CancelSlot::EvologPreview` subprocess.
    pub(crate) fn schedule_evolog_preview_debounce(&mut self) {
        self.latest_evolog_preview_req = None;
        self.worker.cancel_slot(CancelSlot::EvologPreview);
        let Some(entry) = self.selected_evolog_entry() else {
            self.pending_evolog_preview_debounce = None;
            self.evolog_preview = EvologDiffPreview::Idle;
            self.evolog_scroll = 0;
            self.evolog_hscroll = 0;
            self.clear_cached_pane_scroll_bounds();
            return;
        };
        let (revision, predecessor) = evolog_entry_diff_target(entry);
        self.evolog_preview = EvologDiffPreview::Loading {
            revision: revision.clone(),
            predecessor: predecessor.clone(),
        };
        self.pending_evolog_preview_debounce = Some((
            revision,
            predecessor,
            Instant::now() + self.selection_debounce,
        ));
    }

    /// Reschedules the Evolog interdiff preview if the active filter changed the selected
    /// entry (or clears it if no entries match the filter).
    pub(crate) fn sync_evolog_preview_after_filter(&mut self) {
        let selected = self.selected_evolog_entry().map(evolog_entry_diff_target);
        let active = self
            .pending_evolog_preview_debounce
            .as_ref()
            .map(|(rev, pred, _)| (rev.as_str(), pred.as_deref()))
            .or_else(|| self.evolog_preview.target());
        let selected_ref = selected
            .as_ref()
            .map(|(rev, pred)| (rev.as_str(), pred.as_deref()));
        if selected_ref == active {
            return;
        }
        self.evolog_scroll = 0;
        self.evolog_hscroll = 0;
        self.schedule_evolog_preview_debounce();
    }

    /// Immediately dispatches a `CancelSlot::EvologPreview` worker request.
    pub(crate) fn request_evolog_preview(&mut self, revision: String, predecessor: Option<String>) {
        self.pending_evolog_preview_debounce = None;
        self.evolog_preview = EvologDiffPreview::Loading {
            revision: revision.clone(),
            predecessor: predecessor.clone(),
        };
        let id = self.dispatch(RequestKind::EvologPreview {
            revision,
            predecessor,
        });
        self.latest_evolog_preview_req = Some(id);
    }

    /// Flushes the Evolog preview debounce timer if its deadline has elapsed.
    pub(crate) fn flush_due_evolog_preview_debounce(&mut self, now: Instant) -> bool {
        if self
            .pending_evolog_preview_debounce
            .as_ref()
            .is_some_and(|(_, _, due)| now >= *due)
            && let Some((revision, predecessor, _)) = self.pending_evolog_preview_debounce.take()
        {
            self.request_evolog_preview(revision, predecessor);
            return true;
        }
        false
    }

    /// Immediately dispatches any pending Evolog preview debounce without waiting.
    pub(crate) fn flush_evolog_preview_debounce(&mut self) -> bool {
        if let Some((revision, predecessor, _)) = self.pending_evolog_preview_debounce.take() {
            self.request_evolog_preview(revision, predecessor);
            return true;
        }
        false
    }

    /// Applies a `WorkerPayload::EvologPreview` response, discarding stale or mismatched revisions.
    pub(crate) fn apply_evolog_preview_response(
        &mut self,
        id: RequestId,
        revision: String,
        predecessor: Option<String>,
        result: Result<DiffData, ClientError>,
    ) {
        if self.latest_evolog_preview_req != Some(id) {
            return;
        }
        let selected = self.selected_evolog_entry().map(evolog_entry_diff_target);
        if selected.as_ref() != Some(&(revision.clone(), predecessor.clone())) {
            return;
        }
        match result {
            Ok(data) => {
                self.evolog_preview = EvologDiffPreview::Loaded {
                    revision,
                    predecessor,
                    data,
                };
            }
            Err(err) => {
                let message = match err.hint() {
                    Some(h) => format!("{err} (hint: {h})"),
                    None => err.to_string(),
                };
                self.evolog_preview = EvologDiffPreview::Error {
                    revision,
                    predecessor,
                    message,
                };
            }
        }
        self.evolog_scroll = 0;
        self.evolog_hscroll = 0;
        self.clear_cached_pane_scroll_bounds();
        self.refresh_pane_search_on_content_change(Tab::Evolog);
    }

    /// Returns the number of rendered logical lines in the active `Tab::Evolog` right pane.
    pub(crate) fn evolog_right_pane_rendered_line_count(&self) -> usize {
        crate::ui_evolog_preview::build_evolog_right_pane_lines(self, &self.theme)
            .len()
            .max(1)
    }
}
