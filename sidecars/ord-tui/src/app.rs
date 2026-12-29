//! Application state machine and keyboard interaction logic for `ord-tui`.

use std::cell::Cell;
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::client::{ClientError, OrdClient};
use crate::modal::ActiveModal;
use crate::model::{
    AgentListData, AgentShowData, BlameData, DiffData, EvologData, FileListData, LogData,
    OpLogData, OpShowData, ProofShowData, RehearsePlanData, ResolveListData, ResolveShowEntry,
    StatusData, VerifyData, WatchEvent, WorkspaceListData,
};
use crate::model_remote::{
    PrChecksData, PrCommentsData, PrListData, PrReadinessData, PrStackStatusData, PrStatusData,
    PrViewData,
};
use crate::worker::{CancelSlot, RequestId, RequestKind, WorkerHandle};

/// Debounce window for selection-triggered fetches in `Tab::Blame`, `Tab::Conflicts`, `Tab::Agents`, and `Tab::Oplog`.
pub const SELECTION_DEBOUNCE: Duration = Duration::from_millis(120);
/// Maximum number of live watch events retained in memory for `Tab::Workspaces`.
pub const MAX_WATCH_EVENTS: usize = 500;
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

/// Full TUI state backed exclusively by `ord --json` responses via a background worker.
#[derive(Debug)]
pub struct App {
    pub client: OrdClient,
    pub proof_bundle_path: Option<PathBuf>,
    pub active_tab: Tab,
    pub focused_pane: PaneFocus,
    pub should_quit: bool,
    pub show_help: bool,
    pub banner: Option<Banner>,
    pub fatal_error_locked: bool,
    pub loaded_tabs: [bool; Tab::ALL.len()],
    pub pane_error_counts: [usize; Tab::ALL.len()],

    pub tab_states: [TabLoadState; Tab::ALL.len()],
    pub tab_filters: [String; Tab::ALL.len()],
    pub filter_editing: bool,
    pub viewport_height: Cell<u16>,

    pub status: StatusData,
    pub status_selected: usize,
    pub status_scroll: u16,

    pub log: LogData,
    pub log_graph_prefixes: Vec<String>,
    pub log_selected: usize,
    pub log_scroll: u16,
    pub log_revset: Option<String>,

    pub diff: DiffData,
    pub diff_selected: usize,
    pub diff_scroll: u16,
    pub diff_target_label: String,
    pub diff_rev: Option<String>,
    pub diff_path: Option<String>,

    pub files: FileListData,
    pub blame_file_selected: usize,
    pub blame: BlameData,
    pub blame_scroll: u16,
    pub(crate) blame_override_path: Option<String>,

    pub evolog: EvologData,
    pub evolog_target: String,
    pub evolog_selected: usize,

    pub conflicts: ResolveListData,
    pub conflict_selected: usize,
    pub conflict_preview: Option<ResolveShowEntry>,
    pub conflict_scroll: u16,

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
    pub pr_checks: Option<PrChecksData>,
    pub pr_comments: Option<PrCommentsData>,
    pub pr_check_report: Option<PrReadinessData>,
    pub pr_scroll: u16,

    pub oplog: OpLogData,
    pub oplog_selected: usize,
    pub oplog_detail: Option<OpShowData>,
    pub oplog_scroll: u16,

    pub(crate) worker: WorkerHandle,
    pub(crate) next_request_id: RequestId,
    pub(crate) in_flight: HashSet<RequestId>,
    pub(crate) latest_tab_req: [Option<RequestId>; Tab::ALL.len()],
    pub(crate) latest_blame_req: Option<RequestId>,
    pub(crate) latest_conflict_preview_req: Option<RequestId>,
    pub(crate) latest_agent_detail_req: Option<RequestId>,
    pub(crate) latest_oplog_detail_req: Option<RequestId>,
    pub(crate) latest_git_remote_req: Option<RequestId>,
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
    pub(crate) latest_pr_checks_req: Option<RequestId>,
    pub(crate) latest_pr_comments_req: Option<RequestId>,
    pub(crate) latest_pr_check_req: Option<RequestId>,
    pub(crate) latest_pr_action_req: Option<RequestId>,
    pub(crate) latest_modal_read_req: Option<RequestId>,
    pub(crate) active_write_mutation: Option<RequestId>,
    pub spinner_tick: u64,
    pub(crate) selection_debounce: Duration,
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
            active_tab: Tab::Status,
            focused_pane: PaneFocus::Left,
            should_quit: false,
            show_help: false,
            banner: None,
            fatal_error_locked: false,
            loaded_tabs: [false; Tab::ALL.len()],
            pane_error_counts: [0; Tab::ALL.len()],
            tab_states: [TabLoadState::Unloaded; Tab::ALL.len()],
            tab_filters: std::array::from_fn(|_| String::new()),
            filter_editing: false,
            viewport_height: Cell::new(20),
            status: StatusData::default(),
            status_selected: 0,
            status_scroll: 0,
            log: LogData::default(),
            log_graph_prefixes: Vec::new(),
            log_selected: 0,
            log_scroll: 0,
            log_revset: None,
            diff: DiffData::default(),
            diff_selected: 0,
            diff_scroll: 0,
            diff_target_label: "working copy (@)".to_owned(),
            diff_rev: None,
            diff_path: None,
            files: FileListData::default(),
            blame_file_selected: 0,
            blame: BlameData::default(),
            blame_scroll: 0,
            blame_override_path: None,
            evolog: EvologData::default(),
            evolog_target: "@".to_owned(),
            evolog_selected: 0,
            conflicts: ResolveListData::default(),
            conflict_selected: 0,
            conflict_preview: None,
            conflict_scroll: 0,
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
            pr_checks: None,
            pr_comments: None,
            pr_check_report: None,
            pr_scroll: 0,
            oplog: OpLogData::default(),
            oplog_selected: 0,
            oplog_detail: None,
            oplog_scroll: 0,
            worker,
            next_request_id: 1,
            in_flight: HashSet::new(),
            latest_tab_req: [None; Tab::ALL.len()],
            latest_blame_req: None,
            latest_conflict_preview_req: None,
            latest_agent_detail_req: None,
            latest_oplog_detail_req: None,
            latest_git_remote_req: None,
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
            latest_pr_checks_req: None,
            latest_pr_comments_req: None,
            latest_pr_check_req: None,
            latest_pr_action_req: None,
            latest_modal_read_req: None,
            active_write_mutation: None,
            spinner_tick: 0,
            selection_debounce: SELECTION_DEBOUNCE,
            pending_blame_debounce: None,
            pending_conflict_debounce: None,
            pending_agent_debounce: None,
            pending_oplog_debounce: None,
        }
    }

    /// Returns `true` while any background `ord --json` request is in flight or debounced.
    pub fn is_loading(&self) -> bool {
        !self.in_flight.is_empty()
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

    /// Terminates and reaps all active background child processes cleanly.
    pub fn shutdown(&mut self) {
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

    fn is_fatal_error(err: &ClientError) -> bool {
        matches!(
            err.kind(),
            "no_repository"
                | "not_a_repository"
                | "spawn_failed"
                | "repo_corrupt"
                | "unsupported_format"
        )
    }

    /// Returns the recorded error count for a specific pane.
    pub fn pane_error_count(&self, tab: Tab) -> usize {
        self.pane_error_counts[tab.index()]
    }

    /// Returns the total error count recorded across all panes.
    pub fn total_error_count(&self) -> usize {
        self.pane_error_counts.iter().sum()
    }

    pub(crate) fn set_active_error(&mut self, err: &ClientError) {
        self.set_error(self.active_tab, err);
    }
    pub(crate) fn set_error(&mut self, tab: Tab, err: &ClientError) {
        self.pane_error_counts[tab.index()] = self.pane_error_counts[tab.index()].saturating_add(1);
        if self.fatal_error_locked {
            return;
        }
        self.banner = Some(Banner {
            is_error: true,
            message: err.to_string(),
            hint: err.hint().map(str::to_owned),
        });
        if Self::is_fatal_error(err) {
            self.fatal_error_locked = true;
        }
    }

    pub(crate) fn set_info(&mut self, message: impl Into<String>) {
        self.banner = Some(Banner {
            is_error: false,
            message: message.into(),
            hint: None,
        });
    }

    /// Switches to `tab`, resets pane focus and filter edit mode, and lazily fetches if needed.
    pub fn select_tab(&mut self, tab: Tab) {
        if self.active_tab == Tab::Oplog && tab != Tab::Oplog {
            self.pending_oplog_debounce = None;
            self.latest_oplog_detail_req = None;
            self.worker.cancel_slot(CancelSlot::OpShow);
        }
        self.active_tab = tab;
        self.focused_pane = PaneFocus::Left;
        self.filter_editing = false;
        self.ensure_tab_loaded(tab);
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

    /// Marks all tabs dirty and refreshes the currently active tab in the background.
    pub fn refresh_all(&mut self) {
        self.invalidate_and_refresh_active();
    }

    /// Triggers a read-only dry-run preview for `ord undo --run <selected>` in the background.
    pub fn preview_undo_selected_run(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected");
            return;
        };
        let run_id = run.run_id.clone();
        let id = self.dispatch_modal_read(
            RequestKind::UndoDryRun {
                run_id: run_id.clone(),
            },
            " Loading Agent Undo Preview ",
            format!("Running `ord undo --run {run_id} --dry-run`..."),
        );
        self.latest_undo_dry_run_req = Some(id);
    }

    pub(crate) fn dispatch_undo_run_confirm(&mut self, run_id: String) {
        let label = format!("Running `ord undo --run {run_id} --yes`...");
        if let Some(id) = self.dispatch_write_mutation(
            RequestKind::UndoConfirm { run_id },
            " Undoing Agent Run ",
            label,
        ) {
            self.latest_undo_confirm_req = Some(id);
        }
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

        if self.modal.is_some() {
            self.handle_modal_key(key);
            return;
        }

        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
            ) {
                self.show_help = false;
            }
            return;
        }

        if self.filter_editing {
            self.handle_filter_key(key);
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('d') | KeyCode::Char('D') => self.half_page_down(),
                KeyCode::Char('u') | KeyCode::Char('U') => self.half_page_up(),
                KeyCode::Char('x') | KeyCode::Char('X') => self.cancel_git_remote(),
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                self.shutdown();
            }
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Esc => {
                if self.cancel_in_flight_remote() {
                    return;
                }
                if !self.tab_filters[self.active_tab.index()].is_empty() {
                    self.tab_filters[self.active_tab.index()].clear();
                    self.on_filter_changed();
                }
            }
            KeyCode::Char('/') if self.active_tab == Tab::Log => {
                self.open_log_revset_prompt();
            }
            KeyCode::Char('/') | KeyCode::Char('f') if self.active_tab.has_list() => {
                self.filter_editing = true;
                self.focused_pane = PaneFocus::Left;
            }
            KeyCode::Char('r') if self.active_tab == Tab::PullRequests => {
                self.banner = None;
                self.fatal_error_locked = false;
                self.refresh_pull_requests_from_forge();
            }
            KeyCode::Char('r') => {
                self.banner = None;
                self.fatal_error_locked = false;
                self.pane_error_counts[self.active_tab.index()] = 0;
                self.mark_other_tabs_dirty(self.active_tab);
                self.refresh_tab(self.active_tab);
                self.set_info("refreshing active tab from ord --json");
            }
            KeyCode::Tab | KeyCode::BackTab => {
                if self.active_tab.is_split() {
                    self.focused_pane = self.focused_pane.toggle();
                }
            }
            KeyCode::Char(']') => self.select_tab(self.active_tab.next()),
            KeyCode::Char('[') => self.select_tab(self.active_tab.prev()),
            KeyCode::Char('1') => self.select_tab(Tab::Status),
            KeyCode::Char('2') => self.select_tab(Tab::Log),
            KeyCode::Char('3') => self.select_tab(Tab::Diff),
            KeyCode::Char('4') => self.select_tab(Tab::Blame),
            KeyCode::Char('5') => self.select_tab(Tab::Evolog),
            KeyCode::Char('6') => self.select_tab(Tab::Conflicts),
            KeyCode::Char('7') => self.select_tab(Tab::Agents),
            KeyCode::Char('8') => self.select_tab(Tab::ProofAndWaves),
            KeyCode::Char('9') => self.select_tab(Tab::PullRequests),
            KeyCode::Char('0') => self.select_tab(Tab::Workspaces),
            KeyCode::Char('-') => self.select_tab(Tab::Oplog),
            KeyCode::Char('y') if self.active_tab == Tab::PullRequests => {
                self.request_pr_sync_preview();
            }
            KeyCode::Char('y') => self.open_git_menu(),
            KeyCode::Down | KeyCode::Char('j') => self.move_down(),
            KeyCode::Up | KeyCode::Char('k') => self.move_up(),
            KeyCode::Char('g') => self.jump_top(),
            KeyCode::Char('G') => self.jump_bottom(),
            KeyCode::PageDown => self.scroll_detail_down(10),
            KeyCode::PageUp => self.scroll_detail_up(10),
            KeyCode::Enter => self.activate_selected(),
            KeyCode::Char('b') => self.open_blame_for_selected_status(),
            KeyCode::Char('e') => self.open_evolog_for_selected_log(),
            KeyCode::Char('u') if self.active_tab == Tab::Agents => {
                self.preview_undo_selected_run();
            }
            KeyCode::Char('u') => self.preview_undo(),
            KeyCode::Char('U') => self.preview_redo(),
            KeyCode::Char('s') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_save_prompt();
            }
            KeyCode::Char('d') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_describe_prompt();
            }
            KeyCode::Char('c') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_branch_switch_picker();
            }
            KeyCode::Char('n') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_branch_create_prompt();
            }
            KeyCode::Char('D') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_branch_delete_picker();
            }
            KeyCode::Char('x') if self.active_tab == Tab::Status => {
                self.preview_restore_selected_status();
            }
            KeyCode::Char('S') if self.active_tab == Tab::Log => {
                self.open_squash_prompt();
            }
            KeyCode::Char('R') if self.active_tab == Tab::Log => {
                self.open_rebase_prompt();
            }
            KeyCode::Char('R') if self.active_tab == Tab::Oplog => {
                self.preview_op_restore_selected();
            }
            KeyCode::Char('A') if self.active_tab == Tab::Log => {
                self.preview_abandon_selected();
            }
            KeyCode::Char('t') if self.active_tab == Tab::Conflicts => {
                self.open_resolve_take_picker();
            }
            KeyCode::Char('m') if self.active_tab == Tab::Conflicts => {
                self.preview_resolve_mark_resolved();
            }
            KeyCode::Char('z') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_stash_menu();
            }
            KeyCode::Char('M') if self.active_tab == Tab::PullRequests => {
                self.request_pr_ready_preview();
            }
            KeyCode::Char('M') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_merge_prompt();
            }
            KeyCode::Char('L') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_split_prompt();
            }
            KeyCode::Char('v') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.preview_revert_selected();
            }
            KeyCode::Char('X') if self.active_tab == Tab::Status => {
                self.preview_clean();
            }
            KeyCode::Char('w') if self.active_tab == Tab::Workspaces => {
                if self.watch_active {
                    self.stop_watch();
                    self.set_info("stopped live agent watch stream");
                } else {
                    self.start_watch();
                    self.set_info("started live agent watch stream (`ord agent watch --all`)");
                }
            }
            KeyCode::Char('a') if self.active_tab == Tab::Workspaces => {
                self.watch_filter_selected = !self.watch_filter_selected;
                self.watch_scroll = 0;
            }
            KeyCode::Char('c') if self.active_tab == Tab::Workspaces => {
                self.watch_events.clear();
                self.watch_scroll = 0;
            }
            KeyCode::Char('F') => self.request_remote_fetch(),
            KeyCode::Char('p') => self.open_pull_picker(),
            KeyCode::Char('P') => self.open_push_picker(),
            KeyCode::Char('Y') => self.request_git_sync(),
            KeyCode::Char('K') if self.active_tab == Tab::PullRequests => {
                self.request_pr_check(true);
            }
            KeyCode::Char('o') if self.active_tab == Tab::PullRequests => {
                self.request_pr_checkout_preview();
            }
            KeyCode::Char('N') if self.active_tab == Tab::PullRequests => {
                self.open_pr_create_picker();
            }
            _ => {}
        }
    }
}
