//! Application state machine and keyboard interaction logic for `ord-tui`.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app_commands::{LogTargetSelection, PendingExternalCommand};
use crate::app_diff::OplogTargetSelection;
use crate::app_log_preview::{LogStatCache, LogStatPreview};
use crate::app_mouse::MouseState;
use crate::app_status_preview::StatusDiffPreview;
use crate::client::OrdClient;
use crate::config::DiffLayout;
use crate::custom_commands::CustomCommand;
use crate::graph::GraphRow;
use crate::keymap::{Action, Keymap};
use crate::modal::ActiveModal;
use crate::model::{
    AgentListData, AgentShowData, BlameData, DiffData, EvologData, FileListData, LogData,
    OpLogData, OpShowData, ProofShowData, RehearsePlanData, ResolveListData, ResolveShowEntry,
    StatusData, VerifyData, WatchEvent, WorkspaceListData,
};
use crate::model_diff::DiffTarget;
use crate::model_remote::{
    PrChecksData, PrCommentsData, PrDetailView, PrDiffData, PrListData, PrReadinessData,
    PrStackStatusData, PrStatusData, PrViewData,
};
use crate::pane_search::PaneSearchState;
use crate::theme::Theme;
use crate::ui_diff::CachedDiffProjection;
use crate::worker::{CancelSlot, RequestId, WorkerHandle};

/// Debounce window for selection-triggered fetches in `Tab::Blame`, `Tab::Conflicts`, `Tab::Agents`, and `Tab::Oplog`.
pub const SELECTION_DEBOUNCE: Duration = Duration::from_millis(120);
/// Maximum number of live watch events retained in memory for `Tab::Workspaces`.
pub const MAX_WATCH_EVENTS: usize = 500;
/// Maximum number of recent errors retained in memory for the interactive error inspector (`E`).
pub const MAX_ERROR_HISTORY: usize = 100;
/// Default polling interval passed to `ord agent watch --all --json`.
pub const DEFAULT_WATCH_INTERVAL: &str = "500ms";

/// Top-level navigation tabs in `ord-tui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Status,
    Log,
    Diff,
    Blame,
    Evolog,
    Conflicts,
    Agents,
    ProofAndWaves,
    PullRequests,
    Workspaces,
    Oplog,
}

impl Tab {
    pub const ALL: [Self; 11] = [
        Self::Status,
        Self::Log,
        Self::Diff,
        Self::Blame,
        Self::Evolog,
        Self::Conflicts,
        Self::Agents,
        Self::ProofAndWaves,
        Self::PullRequests,
        Self::Workspaces,
        Self::Oplog,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Status => "1:Status",
            Self::Log => "2:Log",
            Self::Diff => "3:Diff",
            Self::Blame => "4:Blame",
            Self::Evolog => "5:Evolog",
            Self::Conflicts => "6:Conflicts",
            Self::Agents => "7:Agents",
            Self::ProofAndWaves => "8:Proof/Waves",
            Self::PullRequests => "9:PRs",
            Self::Workspaces => "0:Workspaces",
            Self::Oplog => "-:Oplog",
        }
    }

    /// Compact tab title used on narrow terminals (e.g., 80 columns).
    pub const fn compact_title(self) -> &'static str {
        match self {
            Self::Status => "1:Status",
            Self::Log => "2:Log",
            Self::Diff => "3:Diff",
            Self::Blame => "4:Blame",
            Self::Evolog => "5:Evo",
            Self::Conflicts => "6:Conf",
            Self::Agents => "7:Agents",
            Self::ProofAndWaves => "8:Proof",
            Self::PullRequests => "9:PRs",
            Self::Workspaces => "0:Ws",
            Self::Oplog => "-:Ops",
        }
    }

    pub const fn index(self) -> usize {
        match self {
            Self::Status => 0,
            Self::Log => 1,
            Self::Diff => 2,
            Self::Blame => 3,
            Self::Evolog => 4,
            Self::Conflicts => 5,
            Self::Agents => 6,
            Self::ProofAndWaves => 7,
            Self::PullRequests => 8,
            Self::Workspaces => 9,
            Self::Oplog => 10,
        }
    }

    pub const fn next(self) -> Self {
        let next_idx = (self.index() + 1) % Self::ALL.len();
        Self::ALL[next_idx]
    }

    pub const fn prev(self) -> Self {
        let idx = self.index();
        let prev_idx = if idx == 0 {
            Self::ALL.len() - 1
        } else {
            idx - 1
        };
        Self::ALL[prev_idx]
    }

    /// Returns `true` if this tab renders a left/right split view.
    pub const fn is_split(self) -> bool {
        !matches!(self, Self::Evolog)
    }

    /// Returns `true` if this tab has a filterable list pane.
    pub const fn has_list(self) -> bool {
        !matches!(self, Self::ProofAndWaves)
    }
}

/// Per-tab background loading lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabLoadState {
    Unloaded,
    Loading,
    Loaded,
    Dirty,
}

/// Active pane focus for split-view tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneFocus {
    Left,
    Right,
}

impl PaneFocus {
    pub const fn toggle(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
        }
    }
}

/// Non-fatal status or structured error banner shown in the footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub is_error: bool,
    pub message: String,
    pub hint: Option<String>,
}

/// Single recorded error entry retained in bounded history for the error inspector (`E`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedError {
    pub tab: Tab,
    pub message: String,
    pub hint: Option<String>,
}

/// Full TUI state backed exclusively by `ord --json` responses via a background worker.
#[derive(Debug)]
pub struct App {
    pub client: OrdClient,
    pub proof_bundle_path: Option<PathBuf>,
    pub theme: Theme,
    pub keymap: Keymap,
    pub custom_commands: Vec<CustomCommand>,
    pub(crate) pending_external_command: Option<PendingExternalCommand>,
    pub active_tab: Tab,
    pub focused_pane: PaneFocus,
    pub should_quit: bool,
    pub show_help: bool,
    pub help_scroll: u16,
    pub(crate) help_max_scroll: Cell<Option<u16>>,
    pub show_error_inspector: bool,
    pub error_inspector_scroll: u16,
    pub(crate) error_inspector_max_scroll: Cell<Option<u16>>,
    pub(crate) confirm_max_scroll: Cell<Option<u16>>,
    pub banner: Option<Banner>,
    pub error_history: VecDeque<RecordedError>,
    pub fatal_error_locked: bool,
    pub loaded_tabs: [bool; Tab::ALL.len()],
    pub pane_error_counts: [usize; Tab::ALL.len()],

    pub tab_states: [TabLoadState; Tab::ALL.len()],
    pub tab_filters: [String; Tab::ALL.len()],
    pub filter_editing: bool,
    pub pane_searches: [PaneSearchState; Tab::ALL.len()],
    pub viewport_height: Cell<u16>,
    pub(crate) mouse: MouseState,
    pub(crate) pending_clipboard: Option<String>,

    pub status: StatusData,
    pub status_selected: usize,
    pub status_scroll: u16,
    pub(crate) status_hscroll: u16,
    pub(crate) status_preview: StatusDiffPreview,

    pub log: LogData,
    pub log_graph_prefixes: Vec<GraphRow>,
    pub log_selected: usize,
    pub log_scroll: u16,
    pub log_revset: Option<String>,
    pub log_target_select: Option<LogTargetSelection>,
    pub(crate) log_stat_preview: LogStatPreview,
    pub(crate) log_stat_cache: LogStatCache,

    pub diff: DiffData,
    pub diff_selected: usize,
    pub diff_scroll: u16,
    pub diff_hscroll: u16,
    pub diff_layout: DiffLayout,
    pub diff_focused_hunk: usize,
    pub diff_selected_hunks: BTreeMap<String, BTreeSet<usize>>,
    pub diff_target_label: String,
    pub diff_target: DiffTarget,
    pub diff_return_tab: Option<Tab>,
    pub(crate) diff_projection_cache: RefCell<Option<CachedDiffProjection>>,

    pub files: FileListData,
    pub blame_file_selected: usize,
    pub blame: BlameData,
    pub blame_line_selected: usize,
    pub blame_scroll: u16,
    pub blame_hscroll: u16,
    pub wrap_code: bool,
    pub(crate) blame_override_path: Option<String>,

    pub evolog: EvologData,
    pub evolog_target: String,
    pub evolog_selected: usize,

    pub conflicts: ResolveListData,
    pub conflict_selected: usize,
    pub conflict_hunk_selected: usize,
    pub conflict_preview: Option<ResolveShowEntry>,
    pub conflict_scroll: u16,
    pub conflict_hscroll: u16,

    pub agents: AgentListData,
    pub agent_selected: usize,
    pub agent_detail: Option<AgentShowData>,
    pub agent_scroll: u16,
    pub modal: Option<ActiveModal>,

    pub verify: Option<VerifyData>,
    pub proof_show: Option<ProofShowData>,
    pub rehearse: Option<RehearsePlanData>,
    pub rehearse_error: Option<String>,
    pub proof_scroll: u16,
    pub waves_scroll: u16,

    pub workspaces: WorkspaceListData,
    pub workspace_selected: usize,
    pub watch_events: VecDeque<WatchEvent>,
    pub watch_active: bool,
    pub watch_filter_selected: bool,
    pub watch_scroll: u16,
    pub watch_error: Option<String>,
    pub watch_interval: String,

    pub pr_loaded_from_forge: bool,
    pub pr_status: Option<PrStatusData>,
    pub pr_stack: Option<PrStackStatusData>,
    pub pr_list: PrListData,
    pub pr_selected: usize,
    pub pr_detail: Option<PrViewData>,
    pub pr_detail_view: PrDetailView,
    pub pr_diff: Option<PrDiffData>,
    pub pr_diff_hscroll: u16,
    pub pr_checks: Option<PrChecksData>,
    pub pr_comments: Option<PrCommentsData>,
    pub pr_thread_selected: usize,
    pub pr_check_report: Option<PrReadinessData>,
    pub pr_scroll: u16,

    pub oplog: OpLogData,
    pub oplog_selected: usize,
    pub oplog_detail: Option<OpShowData>,
    pub oplog_scroll: u16,
    pub(crate) oplog_target_select: Option<OplogTargetSelection>,

    pub(crate) worker: WorkerHandle,
    pub(crate) next_request_id: RequestId,
    pub(crate) in_flight: HashSet<RequestId>,
    pub(crate) latest_tab_req: [Option<RequestId>; Tab::ALL.len()],
    pub(crate) latest_status_preview_req: Option<RequestId>,
    pub(crate) latest_log_stat_req: Option<RequestId>,
    pub(crate) latest_blame_req: Option<RequestId>,
    pub(crate) latest_conflict_preview_req: Option<RequestId>,
    pub(crate) latest_agent_detail_req: Option<RequestId>,
    pub(crate) latest_oplog_detail_req: Option<RequestId>,
    pub(crate) latest_verify_req: Option<RequestId>,
    pub(crate) latest_proof_show_req: Option<RequestId>,
    pub(crate) latest_rehearse_req: Option<RequestId>,
    pub(crate) latest_undo_dry_run_req: Option<RequestId>,
    pub(crate) latest_undo_confirm_req: Option<RequestId>,
    pub(crate) latest_remote_req: Option<RequestId>,
    pub(crate) latest_pr_status_req: Option<RequestId>,
    pub(crate) latest_pr_stack_req: Option<RequestId>,
    pub(crate) latest_pr_list_req: Option<RequestId>,
    pub(crate) latest_pr_view_req: Option<RequestId>,
    pub(crate) latest_pr_diff_req: Option<RequestId>,
    pub(crate) latest_pr_checks_req: Option<RequestId>,
    pub(crate) latest_pr_comments_req: Option<RequestId>,
    pub(crate) latest_pr_check_req: Option<RequestId>,
    pub(crate) latest_pr_action_req: Option<RequestId>,
    pub(crate) pending_pr_ready_number: Option<u64>,
    pub(crate) latest_modal_read_req: Option<RequestId>,
    pub(crate) active_write_mutation: Option<RequestId>,
    pub spinner_tick: u64,
    pub(crate) selection_debounce: Duration,
    pub(crate) pending_status_preview_debounce: Option<(String, Instant)>,
    pub(crate) pending_log_stat_debounce: Option<(String, Instant)>,
    pub(crate) pending_blame_debounce: Option<(String, Instant)>,
    pub(crate) pending_conflict_debounce: Option<(String, Instant)>,
    pub(crate) pending_agent_debounce: Option<(String, Instant)>,
    pub(crate) pending_oplog_debounce: Option<(String, Instant)>,
}

impl App {
    /// Creates a new `App` bound to `client`, spawns the background worker, and
    /// immediately dispatches only the initial `Tab::Status` fetch without blocking.
    pub fn new(client: OrdClient, proof_bundle_path: Option<PathBuf>) -> Self {
        let worker = WorkerHandle::spawn(client.clone());
        let mut app = Self::with_worker(client, proof_bundle_path, worker);
        app.ensure_tab_loaded(Tab::Status);
        app
    }

    /// Creates an offline `App` with no background worker or initial fetches (for unit tests).
    pub fn new_offline(client: OrdClient, proof_bundle_path: Option<PathBuf>) -> Self {
        Self::with_worker(client, proof_bundle_path, WorkerHandle::disconnected())
    }

    fn with_worker(
        client: OrdClient,
        proof_bundle_path: Option<PathBuf>,
        worker: WorkerHandle,
    ) -> Self {
        Self {
            client,
            proof_bundle_path,
            theme: Theme::dark(),
            keymap: Keymap::default(),
            custom_commands: Vec::new(),
            pending_external_command: None,
            active_tab: Tab::Status,
            focused_pane: PaneFocus::Left,
            should_quit: false,
            show_help: false,
            help_scroll: 0,
            help_max_scroll: Cell::new(None),
            show_error_inspector: false,
            error_inspector_scroll: 0,
            error_inspector_max_scroll: Cell::new(None),
            confirm_max_scroll: Cell::new(None),
            banner: None,
            error_history: VecDeque::new(),
            fatal_error_locked: false,
            loaded_tabs: [false; Tab::ALL.len()],
            pane_error_counts: [0; Tab::ALL.len()],
            tab_states: [TabLoadState::Unloaded; Tab::ALL.len()],
            tab_filters: std::array::from_fn(|_| String::new()),
            filter_editing: false,
            pane_searches: std::array::from_fn(|_| PaneSearchState::default()),
            viewport_height: Cell::new(20),
            mouse: MouseState::new(),
            pending_clipboard: None,
            status: StatusData::default(),
            status_selected: 0,
            status_scroll: 0,
            status_hscroll: 0,
            status_preview: StatusDiffPreview::Idle,
            log: LogData::default(),
            log_graph_prefixes: Vec::new(),
            log_selected: 0,
            log_scroll: 0,
            log_revset: None,
            log_target_select: None,
            log_stat_preview: LogStatPreview::Idle,
            log_stat_cache: LogStatCache::default(),
            diff: DiffData::default(),
            diff_selected: 0,
            diff_scroll: 0,
            diff_hscroll: 0,
            diff_layout: DiffLayout::Unified,
            diff_focused_hunk: 0,
            diff_selected_hunks: BTreeMap::new(),
            diff_target_label: "working copy (@)".to_owned(),
            diff_target: DiffTarget::default(),
            diff_return_tab: None,
            diff_projection_cache: RefCell::new(None),
            files: FileListData::default(),
            blame_file_selected: 0,
            blame: BlameData::default(),
            blame_line_selected: 0,
            blame_scroll: 0,
            blame_hscroll: 0,
            wrap_code: false,
            blame_override_path: None,
            evolog: EvologData::default(),
            evolog_target: "@".to_owned(),
            evolog_selected: 0,
            conflicts: ResolveListData::default(),
            conflict_selected: 0,
            conflict_hunk_selected: 0,
            conflict_preview: None,
            conflict_scroll: 0,
            conflict_hscroll: 0,
            agents: AgentListData::default(),
            agent_selected: 0,
            agent_detail: None,
            agent_scroll: 0,
            modal: None,
            verify: None,
            proof_show: None,
            rehearse: None,
            rehearse_error: None,
            proof_scroll: 0,
            waves_scroll: 0,
            workspaces: WorkspaceListData::default(),
            workspace_selected: 0,
            watch_events: VecDeque::new(),
            watch_active: false,
            watch_filter_selected: false,
            watch_scroll: 0,
            watch_error: None,
            watch_interval: DEFAULT_WATCH_INTERVAL.to_owned(),
            pr_loaded_from_forge: false,
            pr_status: None,
            pr_stack: None,
            pr_list: PrListData::default(),
            pr_selected: 0,
            pr_detail: None,
            pr_detail_view: PrDetailView::Overview,
            pr_diff: None,
            pr_diff_hscroll: 0,
            pr_checks: None,
            pr_comments: None,
            pr_thread_selected: 0,
            pr_check_report: None,
            pr_scroll: 0,
            oplog: OpLogData::default(),
            oplog_selected: 0,
            oplog_detail: None,
            oplog_scroll: 0,
            oplog_target_select: None,
            worker,
            next_request_id: 1,
            in_flight: HashSet::new(),
            latest_tab_req: [None; Tab::ALL.len()],
            latest_status_preview_req: None,
            latest_log_stat_req: None,
            latest_blame_req: None,
            latest_conflict_preview_req: None,
            latest_agent_detail_req: None,
            latest_oplog_detail_req: None,
            latest_verify_req: None,
            latest_proof_show_req: None,
            latest_rehearse_req: None,
            latest_undo_dry_run_req: None,
            latest_undo_confirm_req: None,
            latest_remote_req: None,
            latest_pr_status_req: None,
            latest_pr_stack_req: None,
            latest_pr_list_req: None,
            latest_pr_view_req: None,
            latest_pr_diff_req: None,
            latest_pr_checks_req: None,
            latest_pr_comments_req: None,
            latest_pr_check_req: None,
            latest_pr_action_req: None,
            pending_pr_ready_number: None,
            latest_modal_read_req: None,
            active_write_mutation: None,
            spinner_tick: 0,
            selection_debounce: SELECTION_DEBOUNCE,
            pending_status_preview_debounce: None,
            pending_log_stat_debounce: None,
            pending_blame_debounce: None,
            pending_conflict_debounce: None,
            pending_agent_debounce: None,
            pending_oplog_debounce: None,
        }
    }

    /// Returns `true` while any background `ord --json` request is in flight or debounced.
    pub fn is_loading(&self) -> bool {
        !self.in_flight.is_empty()
            || self.pending_status_preview_debounce.is_some()
            || self.pending_log_stat_debounce.is_some()
            || self.pending_blame_debounce.is_some()
            || self.pending_conflict_debounce.is_some()
            || self.pending_agent_debounce.is_some()
            || self.pending_oplog_debounce.is_some()
    }

    /// Returns `true` while a `Tab::Blame` line-blame request is pending or in flight.
    pub fn is_blame_loading(&self) -> bool {
        self.pending_blame_debounce.is_some()
            || self
                .latest_blame_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while a `Tab::Conflicts` preview fetch is pending or in flight.
    pub fn is_conflict_preview_loading(&self) -> bool {
        self.pending_conflict_debounce.is_some()
            || self
                .latest_conflict_preview_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while a `Tab::Agents` detail fetch is pending or in flight.
    pub fn is_agent_detail_loading(&self) -> bool {
        self.pending_agent_debounce.is_some()
            || self
                .latest_agent_detail_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while a `Tab::Oplog` detail fetch is pending or in flight.
    pub fn is_oplog_detail_loading(&self) -> bool {
        self.pending_oplog_debounce.is_some()
            || self
                .latest_oplog_detail_req
                .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while `ord verify` is running for `Tab::ProofAndWaves`.
    pub fn is_verify_loading(&self) -> bool {
        self.latest_verify_req
            .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while `ord proof show` is running for `Tab::ProofAndWaves`.
    pub fn is_proof_show_loading(&self) -> bool {
        self.latest_proof_show_req
            .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while `ord rehearse plan` is running for `Tab::ProofAndWaves`.
    pub fn is_rehearse_loading(&self) -> bool {
        self.latest_rehearse_req
            .is_some_and(|id| self.in_flight.contains(&id))
    }

    /// Returns `true` while a write mutation is actively running in the background.
    pub fn has_active_write_mutation(&self) -> bool {
        self.active_write_mutation.is_some()
    }

    /// Takes any pending sanitized clipboard text queued for OSC 52 emission.
    pub fn take_pending_clipboard(&mut self) -> Option<String> {
        self.pending_clipboard.take()
    }

    /// Terminates and reaps all active background child processes cleanly.
    pub fn shutdown(&mut self) {
        self.pending_status_preview_debounce = None;
        self.latest_status_preview_req = None;
        self.pending_log_stat_debounce = None;
        self.latest_log_stat_req = None;
        self.pending_blame_debounce = None;
        self.pending_conflict_debounce = None;
        self.pending_agent_debounce = None;
        self.pending_oplog_debounce = None;
        self.watch_active = false;
        self.worker.shutdown();
    }

    /// Starts (or restarts) the background `ord agent watch --all --json` stream.
    pub fn start_watch(&mut self) {
        self.watch_error = None;
        self.watch_active = self.worker.start_watch_stream(&self.watch_interval);
    }

    /// Stops and reaps any active `ord agent watch --all --json` child process.
    pub fn stop_watch(&mut self) {
        self.watch_active = false;
        self.worker.stop_watch_stream();
    }

    /// Returns the active filter string for `tab`.
    pub fn filter_for(&self, tab: Tab) -> &str {
        &self.tab_filters[tab.index()]
    }

    /// Returns the active filter string for the currently visible tab.
    pub fn active_filter(&self) -> &str {
        self.filter_for(self.active_tab)
    }

    /// Returns the recorded error count for a specific pane.
    pub fn pane_error_count(&self, tab: Tab) -> usize {
        self.pane_error_counts[tab.index()]
    }

    /// Returns the total error count recorded across all panes.
    pub fn total_error_count(&self) -> usize {
        self.pane_error_counts.iter().sum()
    }

    /// Switches to `tab`, resets pane focus and filter edit mode, and lazily fetches if needed.
    pub fn select_tab(&mut self, tab: Tab) {
        if self.active_tab == Tab::Diff && tab != Tab::Diff {
            self.diff_return_tab = None;
        }
        if self.active_tab == Tab::Log && tab != Tab::Log {
            self.cancel_log_stat_preview_request();
        }
        if self.active_tab == Tab::Oplog && tab != Tab::Oplog {
            self.pending_oplog_debounce = None;
            self.latest_oplog_detail_req = None;
            self.worker.cancel_slot(CancelSlot::OpShow);
        }
        self.active_tab = tab;
        self.focused_pane = PaneFocus::Left;
        self.filter_editing = false;
        self.log_target_select = None;
        self.oplog_target_select = None;
        self.stop_pane_search_editing();
        self.clear_cached_pane_scroll_bounds();
        self.ensure_tab_loaded(tab);
        if tab == Tab::Log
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
    }

    /// Dispatches a background fetch for `tab` only if it is `Unloaded` or `Dirty`.
    pub fn ensure_tab_loaded(&mut self, tab: Tab) {
        if matches!(
            self.tab_states[tab.index()],
            TabLoadState::Unloaded | TabLoadState::Dirty
        ) {
            self.refresh_tab(tab);
        }
    }

    /// Marks all tabs other than `except` as `Dirty`.
    pub fn mark_other_tabs_dirty(&mut self, except: Tab) {
        for tab in Tab::ALL {
            if tab != except {
                self.tab_states[tab.index()] = TabLoadState::Dirty;
                self.loaded_tabs[tab.index()] = false;
            }
        }
    }

    /// Marks all tabs as `Dirty`.
    pub fn mark_all_tabs_dirty(&mut self) {
        self.tab_states.fill(TabLoadState::Dirty);
        self.loaded_tabs = [false; Tab::ALL.len()];
        self.invalidate_status_preview();
        self.invalidate_log_stat_preview();
    }

    /// Marks all tabs dirty and refreshes only the currently active tab in the background.
    /// Preserves `diff_target_label` so inspecting a specific diff target is not reset.
    pub fn invalidate_and_refresh_active(&mut self) {
        self.banner = None;
        self.fatal_error_locked = false;
        self.pane_error_counts = [0; Tab::ALL.len()];
        self.mark_all_tabs_dirty();
        self.refresh_tab(self.active_tab);
    }

    /// Handles a single keyboard event.
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.should_quit = true;
            self.shutdown();
            return;
        }
        if self.try_handle_mouse_toggle_key(key) {
            return;
        }

        if self.modal.is_some() {
            self.handle_modal_key(key);
            return;
        }

        if self.show_help {
            self.handle_help_key(key);
            return;
        }

        if self.show_error_inspector {
            self.handle_error_inspector_key(key);
            return;
        }

        if self.filter_editing {
            self.handle_filter_key(key);
            return;
        }

        if self.pane_search_editing() {
            self.handle_pane_search_key(key);
            return;
        }

        if self.log_target_select.is_some() {
            self.handle_log_target_select_key(key);
            return;
        }

        if self.oplog_target_select.is_some() {
            self.handle_oplog_target_select_key(key);
            return;
        }

        if self.active_tab.is_split() && self.focused_pane == PaneFocus::Right {
            if self.keymap.matches_action(key, Action::PaneSearch) {
                self.start_pane_search();
                return;
            }
            if self.has_active_pane_search() {
                if self.keymap.matches_action(key, Action::SearchNext) {
                    self.step_pane_search_next();
                    return;
                }
                if self.keymap.matches_action(key, Action::SearchPrev) {
                    self.step_pane_search_prev();
                    return;
                }
            }
        }

        if self.try_dispatch_custom_command_key(key) {
            return;
        }

        if let Some(action) = self.keymap.resolve(key, self.active_tab) {
            self.dispatch_action(action);
        }
    }
}
