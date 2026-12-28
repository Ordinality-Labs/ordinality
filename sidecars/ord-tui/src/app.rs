//! Application state machine and keyboard interaction logic for `ord-tui`.

use std::cell::Cell;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::client::{ClientError, OrdClient};
use crate::graph::render_graph_prefixes;
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use crate::model::{
    AgentListData, AgentShowData, BlameData, DiffData, EvologData, FileListData, LogData,
    ProofShowData, RehearsePlanData, ResolveListData, StatusData, VerifyData,
};
use crate::worker::{
    ProofAndWavesPayload, RequestId, RequestKind, WorkerHandle, WorkerPayload, WorkerRequest,
    WorkerResponse,
};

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
}

impl Tab {
    pub const ALL: [Self; 8] = [
        Self::Status,
        Self::Log,
        Self::Diff,
        Self::Blame,
        Self::Evolog,
        Self::Conflicts,
        Self::Agents,
        Self::ProofAndWaves,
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
        !matches!(self, Self::Evolog | Self::Conflicts)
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
    pub loaded_tabs: [bool; 8],
    pub pane_error_counts: [usize; 8],

    pub tab_states: [TabLoadState; 8],
    pub tab_filters: [String; 8],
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

    worker: WorkerHandle,
    next_request_id: RequestId,
    in_flight: HashSet<RequestId>,
    latest_tab_req: [Option<RequestId>; 8],
    latest_blame_req: Option<RequestId>,
    latest_agent_detail_req: Option<RequestId>,
    latest_undo_dry_run_req: Option<RequestId>,
    latest_undo_confirm_req: Option<RequestId>,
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
            loaded_tabs: [false; 8],
            pane_error_counts: [0; 8],
            tab_states: [TabLoadState::Unloaded; 8],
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
            worker,
            next_request_id: 1,
            in_flight: HashSet::new(),
            latest_tab_req: [None; 8],
            latest_blame_req: None,
            latest_agent_detail_req: None,
            latest_undo_dry_run_req: None,
            latest_undo_confirm_req: None,
        }
    }

    /// Returns `true` while any background `ord --json` request is in flight.
    pub fn is_loading(&self) -> bool {
        !self.in_flight.is_empty()
    }

    /// Returns the number of background requests currently in flight.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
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

    fn alloc_request_id(&mut self) -> RequestId {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1);
        id
    }

    fn dispatch(&mut self, kind: RequestKind) -> RequestId {
        let id = self.alloc_request_id();
        if self.worker.send(WorkerRequest { id, kind }) {
            self.in_flight.insert(id);
        }
        id
    }

    /// Switches to `tab`, resets pane focus and filter edit mode, and lazily fetches if needed.
    pub fn select_tab(&mut self, tab: Tab) {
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
        self.loaded_tabs = [false; 8];
    }

    /// Marks all tabs dirty and refreshes only the currently active tab in the background.
    /// Preserves `diff_target_label` so inspecting a specific diff target is not reset.
    pub fn invalidate_and_refresh_active(&mut self) {
        self.banner = None;
        self.fatal_error_locked = false;
        self.pane_error_counts = [0; 8];
        self.mark_all_tabs_dirty();
        self.refresh_tab(self.active_tab);
    }

    /// Ensures `Tab::Status` holds up-to-date data synchronously before checking dirty-state guards.
    pub(crate) fn ensure_status_loaded_sync(&mut self) -> bool {
        if self.tab_states[Tab::Status.index()] == TabLoadState::Loaded {
            return true;
        }
        match self.client.status() {
            Ok(data) => {
                self.pane_error_counts[Tab::Status.index()] = 0;
                self.status = data;
                self.clamp_selection(Tab::Status);
                self.tab_states[Tab::Status.index()] = TabLoadState::Loaded;
                self.loaded_tabs[Tab::Status.index()] = true;
                true
            }
            Err(err) => {
                self.set_active_error(&err);
                false
            }
        }
    }

    /// Marks all tabs dirty and refreshes the currently active tab in the background.
    pub fn refresh_all(&mut self) {
        self.invalidate_and_refresh_active();
    }

    /// Forces a background refresh of `tab`.
    pub fn refresh_tab(&mut self, tab: Tab) {
        self.tab_states[tab.index()] = TabLoadState::Loading;
        self.loaded_tabs[tab.index()] = true;
        match tab {
            Tab::Status => {
                let id = self.dispatch(RequestKind::Status);
                self.latest_tab_req[Tab::Status.index()] = Some(id);
            }
            Tab::Log => {
                let id = self.dispatch(RequestKind::Log {
                    revset: self.log_revset.clone(),
                    limit: 100,
                });
                self.latest_tab_req[Tab::Log.index()] = Some(id);
            }
            Tab::Diff => {
                let id = self.dispatch(RequestKind::Diff {
                    rev: self.diff_rev.clone(),
                    path: self.diff_path.clone(),
                    label: self.diff_target_label.clone(),
                });
                self.latest_tab_req[Tab::Diff.index()] = Some(id);
            }
            Tab::Blame => {
                let id = self.dispatch(RequestKind::Files);
                self.latest_tab_req[Tab::Blame.index()] = Some(id);
            }
            Tab::Evolog => {
                let id = self.dispatch(RequestKind::Evolog {
                    target: self.evolog_target.clone(),
                });
                self.latest_tab_req[Tab::Evolog.index()] = Some(id);
            }
            Tab::Conflicts => {
                let id = self.dispatch(RequestKind::Conflicts);
                self.latest_tab_req[Tab::Conflicts.index()] = Some(id);
            }
            Tab::Agents => {
                let id = self.dispatch(RequestKind::Agents);
                self.latest_tab_req[Tab::Agents.index()] = Some(id);
            }
            Tab::ProofAndWaves => {
                let id = self.dispatch(RequestKind::ProofAndWaves {
                    proof_bundle_path: self.proof_bundle_path.clone(),
                });
                self.latest_tab_req[Tab::ProofAndWaves.index()] = Some(id);
            }
        }
    }

    /// Dispatches a background diff request for a specific revision or path.
    pub fn request_diff(&mut self, rev: Option<String>, path: Option<String>, label: String) {
        self.diff_rev = rev.clone();
        self.diff_path = path.clone();
        self.diff_target_label = label.clone();
        self.tab_states[Tab::Diff.index()] = TabLoadState::Loading;
        self.loaded_tabs[Tab::Diff.index()] = true;
        let id = self.dispatch(RequestKind::Diff { rev, path, label });
        self.latest_tab_req[Tab::Diff.index()] = Some(id);
    }

    /// Dispatches a background blame request for `path`, tagging it with a monotonic ID.
    pub fn request_blame(&mut self, path: &str) {
        let id = self.dispatch(RequestKind::Blame {
            path: path.to_owned(),
        });
        self.latest_blame_req = Some(id);
    }

    /// Dispatches a background evolog request for `target`.
    pub fn request_evolog(&mut self, target: &str) {
        self.evolog_target = target.to_owned();
        self.tab_states[Tab::Evolog.index()] = TabLoadState::Loading;
        self.loaded_tabs[Tab::Evolog.index()] = true;
        let id = self.dispatch(RequestKind::Evolog {
            target: target.to_owned(),
        });
        self.latest_tab_req[Tab::Evolog.index()] = Some(id);
    }

    /// Dispatches a background `ord agent show` request for the currently selected agent run.
    pub fn request_selected_agent_detail(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.agent_detail = None;
            self.latest_agent_detail_req = None;
            return;
        };
        let run_id = run.run_id.clone();
        let id = self.dispatch(RequestKind::AgentShow { run_id });
        self.latest_agent_detail_req = Some(id);
    }

    /// Non-blocking drain of all completed responses from the background worker.
    /// Returns `true` if at least one response was processed.
    pub fn poll_worker(&mut self) -> bool {
        let mut processed = false;
        while let Ok(resp) = self.worker.try_recv() {
            self.apply_worker_response(resp);
            processed = true;
        }
        processed
    }

    /// Blocks until all in-flight background requests complete or `timeout` elapses.
    /// Returns `true` if the worker reached idle before the deadline.
    pub fn wait_for_idle(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        self.poll_worker();
        while !self.in_flight.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match self.worker.recv_timeout(remaining) {
                Some(resp) => {
                    self.apply_worker_response(resp);
                    self.poll_worker();
                }
                None => return false,
            }
        }
        true
    }

    /// Applies a single [`WorkerResponse`], discarding stale or superseded responses.
    pub fn apply_worker_response(&mut self, resp: WorkerResponse) {
        let id = resp.id;
        self.in_flight.remove(&id);

        match resp.payload {
            WorkerPayload::Skipped => {}
            WorkerPayload::Status(result) => {
                if self.latest_tab_req[Tab::Status.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Status.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Status.index()] = 0;
                        self.status = data;
                        self.clamp_selection(Tab::Status);
                    }
                    Err(err) => self.set_error(Tab::Status, &err),
                }
            }
            WorkerPayload::Log(result) => {
                if self.latest_tab_req[Tab::Log.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Log.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Log.index()] = 0;
                        self.log_graph_prefixes = render_graph_prefixes(&data.revisions);
                        self.log = data;
                        self.clamp_selection(Tab::Log);
                    }
                    Err(err) => self.set_error(Tab::Log, &err),
                }
            }
            WorkerPayload::Diff { label, result } => {
                if self.latest_tab_req[Tab::Diff.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Diff.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Diff.index()] = 0;
                        self.diff = data;
                        self.diff_selected = 0;
                        self.diff_scroll = 0;
                        self.diff_target_label = label;
                    }
                    Err(err) => self.set_error(Tab::Diff, &err),
                }
            }
            WorkerPayload::Files(result) => {
                if self.latest_tab_req[Tab::Blame.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Blame.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Blame.index()] = 0;
                        self.files = data;
                        if let Some(target_path) = self.blame_override_path.take() {
                            let filtered = self.filtered_blame_file_indices();
                            if let Some(pos) = filtered
                                .iter()
                                .position(|&raw_idx| self.files.files[raw_idx] == target_path)
                            {
                                self.blame_file_selected = pos;
                            } else {
                                self.clamp_selection(Tab::Blame);
                            }
                        } else {
                            self.clamp_selection(Tab::Blame);
                            if let Some(path) = self.selected_blame_file().map(str::to_owned) {
                                self.request_blame(&path);
                            }
                        }
                    }
                    Err(err) => self.set_error(Tab::Blame, &err),
                }
            }
            WorkerPayload::Blame(result) => {
                if self.latest_blame_req != Some(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.blame = data;
                        self.blame_scroll = 0;
                    }
                    Err(err) => self.set_error(Tab::Blame, &err),
                }
            }
            WorkerPayload::Evolog { target, result } => {
                if self.latest_tab_req[Tab::Evolog.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Evolog.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Evolog.index()] = 0;
                        self.evolog_target = target;
                        self.evolog = data;
                        self.evolog_selected = 0;
                    }
                    Err(err) => self.set_error(Tab::Evolog, &err),
                }
            }
            WorkerPayload::Conflicts(result) => {
                if self.latest_tab_req[Tab::Conflicts.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Conflicts.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Conflicts.index()] = 0;
                        self.conflicts = data;
                        self.clamp_selection(Tab::Conflicts);
                    }
                    Err(err) => self.set_error(Tab::Conflicts, &err),
                }
            }
            WorkerPayload::Agents(result) => {
                if self.latest_tab_req[Tab::Agents.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::Agents.index()] = TabLoadState::Loaded;
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Agents.index()] = 0;
                        self.agents = data;
                        self.clamp_selection(Tab::Agents);
                        self.request_selected_agent_detail();
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::AgentShow(result) => {
                if self.latest_agent_detail_req != Some(id) {
                    return;
                }
                match result {
                    Ok(detail) => {
                        self.agent_detail = Some(detail);
                        self.agent_scroll = 0;
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::ProofAndWaves(payload) => {
                if self.latest_tab_req[Tab::ProofAndWaves.index()] != Some(id) {
                    return;
                }
                self.tab_states[Tab::ProofAndWaves.index()] = TabLoadState::Loaded;
                self.apply_proof_and_waves(*payload);
            }
            WorkerPayload::UndoDryRun { run_id, result } => {
                if self.latest_undo_dry_run_req != Some(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = Vec::new();
                        if plan.noop || plan.plans.is_empty() {
                            lines.push("Nothing to undo for this run.".to_owned());
                        } else {
                            lines.push("Planned file actions:".to_owned());
                            for p in &plan.plans {
                                lines.push(format!("  - [{}] {}", p.action, p.path));
                            }
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Selective Agent Run Undo ".to_owned(),
                            header: format!("Dry-Run Preview: ord undo --run {run_id}"),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord undo --run --yes --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::AgentUndo { run_id, plan },
                        }));
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
            WorkerPayload::UndoConfirm { run_id, result } => {
                if self.latest_undo_confirm_req != Some(id) {
                    return;
                }
                match result {
                    Ok(undo_result) => {
                        let op = undo_result.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "undid agent run {} (op {})",
                            run_id,
                            crate::model::short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(Tab::Agents, &err),
                }
            }
        }
    }

    fn apply_proof_and_waves(&mut self, payload: ProofAndWavesPayload) {
        self.pane_error_counts[Tab::ProofAndWaves.index()] = 0;
        match payload.verify {
            Ok(data) => self.verify = Some(data),
            Err(err) => self.set_error(Tab::ProofAndWaves, &err),
        }
        if let Some(proof_res) = payload.proof_show {
            match proof_res {
                Ok(data) => self.proof_show = Some(data),
                Err(err) => self.set_error(Tab::ProofAndWaves, &err),
            }
        }
        match payload.rehearse {
            Ok(data) => {
                self.rehearse = Some(data);
                self.rehearse_error = None;
            }
            Err(err) => {
                self.rehearse = None;
                let msg = match err.hint() {
                    Some(h) => format!("{err} (hint: {h})"),
                    None => err.to_string(),
                };
                self.rehearse_error = Some(msg);
            }
        }
    }

    /// Triggers a read-only dry-run preview for `ord undo --run <selected>` in the background.
    pub fn preview_undo_selected_run(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected");
            return;
        };
        let run_id = run.run_id.clone();
        let id = self.dispatch(RequestKind::UndoDryRun { run_id });
        self.latest_undo_dry_run_req = Some(id);
    }

    pub(crate) fn dispatch_undo_run_confirm(&mut self, run_id: String) {
        let id = self.dispatch(RequestKind::UndoConfirm { run_id });
        self.latest_undo_confirm_req = Some(id);
    }
    /// Handles a single keyboard event.
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.should_quit = true;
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
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Esc => {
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
            KeyCode::Char('A') if self.active_tab == Tab::Log => {
                self.preview_abandon_selected();
            }
            KeyCode::Char('t') if self.active_tab == Tab::Conflicts => {
                self.open_resolve_take_picker();
            }
            KeyCode::Char('m') if self.active_tab == Tab::Conflicts => {
                self.preview_resolve_mark_resolved();
            }
            _ => {}
        }
    }
}
