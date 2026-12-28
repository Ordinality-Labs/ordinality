//! Application state machine and keyboard interaction logic for `ord-tui`.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::client::{ClientError, OrdClient};
use crate::graph::render_graph_prefixes;
use crate::modal::WriteModal;
use crate::model::{
    AgentListData, AgentShowData, BlameData, DiffData, EvologData, FileListData, LogData,
    ProofShowData, RehearsePlanData, ResolveListData, StatusData, UndoPlanData, VerifyData,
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
}

/// Active confirmation modal for dry-run-first `ord undo --run`.
#[derive(Debug, Clone)]
pub struct UndoPreviewModal {
    pub run_id: String,
    pub plan: UndoPlanData,
}

/// Non-fatal status or structured error banner shown in the footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub is_error: bool,
    pub message: String,
    pub hint: Option<String>,
}

/// Full TUI state backed exclusively by `ord --json` responses.
#[derive(Debug)]
pub struct App {
    pub client: OrdClient,
    pub proof_bundle_path: Option<PathBuf>,
    pub active_tab: Tab,
    pub should_quit: bool,
    pub show_help: bool,
    pub banner: Option<Banner>,
    pub fatal_error_locked: bool,
    pub loaded_tabs: [bool; 8],
    pub pane_error_counts: [usize; 8],

    pub status: StatusData,
    pub status_selected: usize,

    pub log: LogData,
    pub log_graph_prefixes: Vec<String>,
    pub log_selected: usize,

    pub diff: DiffData,
    pub diff_selected: usize,
    pub diff_scroll: u16,
    pub diff_target_label: String,

    pub files: FileListData,
    pub blame_file_selected: usize,
    pub blame: BlameData,
    pub blame_scroll: u16,

    pub evolog: EvologData,
    pub evolog_target: String,
    pub evolog_selected: usize,

    pub conflicts: ResolveListData,
    pub conflict_selected: usize,

    pub agents: AgentListData,
    pub agent_selected: usize,
    pub agent_detail: Option<AgentShowData>,
    pub undo_modal: Option<UndoPreviewModal>,
    pub write_modal: Option<WriteModal>,

    pub verify: Option<VerifyData>,
    pub proof_show: Option<ProofShowData>,
    pub rehearse: Option<RehearsePlanData>,
    pub rehearse_error: Option<String>,
    pub proof_scroll: u16,
}

impl App {
    /// Creates a new `App` bound to `client` and loads only the initial Status pane.
    pub fn new(client: OrdClient, proof_bundle_path: Option<PathBuf>) -> Self {
        let mut app = Self {
            client,
            proof_bundle_path,
            active_tab: Tab::Status,
            should_quit: false,
            show_help: false,
            banner: None,
            fatal_error_locked: false,
            loaded_tabs: [false; 8],
            pane_error_counts: [0; 8],
            status: StatusData::default(),
            status_selected: 0,
            log: LogData::default(),
            log_graph_prefixes: Vec::new(),
            log_selected: 0,
            diff: DiffData::default(),
            diff_selected: 0,
            diff_scroll: 0,
            diff_target_label: "working copy (@)".to_owned(),
            files: FileListData::default(),
            blame_file_selected: 0,
            blame: BlameData::default(),
            blame_scroll: 0,
            evolog: EvologData::default(),
            evolog_target: "@".to_owned(),
            evolog_selected: 0,
            conflicts: ResolveListData::default(),
            conflict_selected: 0,
            agents: AgentListData::default(),
            agent_selected: 0,
            agent_detail: None,
            undo_modal: None,
            write_modal: None,
            verify: None,
            proof_show: None,
            rehearse: None,
            rehearse_error: None,
            proof_scroll: 0,
        };
        app.ensure_tab_loaded(Tab::Status);
        app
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

    /// Switches to `tab` and lazily loads its data on first visit.
    pub fn select_tab(&mut self, tab: Tab) {
        self.active_tab = tab;
        self.ensure_tab_loaded(tab);
    }

    /// Ensures `tab` has been loaded at least once, caching its data until refreshed.
    pub fn ensure_tab_loaded(&mut self, tab: Tab) {
        if !self.loaded_tabs[tab.index()] {
            self.refresh_tab(tab);
        }
    }

    /// Refreshes only the specified read-only pane via `ord --json`.
    pub fn refresh_tab(&mut self, tab: Tab) {
        self.loaded_tabs[tab.index()] = true;
        match tab {
            Tab::Status => self.refresh_status(),
            Tab::Log => self.refresh_log(),
            Tab::Diff => self.refresh_diff(None, None, "working copy (@)"),
            Tab::Blame => self.refresh_files(),
            Tab::Evolog => {
                let target = self.evolog_target.clone();
                self.refresh_evolog(&target);
            }
            Tab::Conflicts => self.refresh_conflicts(),
            Tab::Agents => self.refresh_agents(),
            Tab::ProofAndWaves => self.refresh_proof_and_waves(),
        }
    }

    /// Refreshes all read-only panes via `ord --json`.
    pub fn refresh_all(&mut self) {
        self.banner = None;
        self.fatal_error_locked = false;
        self.pane_error_counts = [0; 8];
        for tab in Tab::ALL {
            self.refresh_tab(tab);
        }
    }

    pub fn refresh_status(&mut self) {
        match self.client.status() {
            Ok(data) => {
                self.pane_error_counts[Tab::Status.index()] = 0;
                self.status = data;
                if self.status_selected >= self.status.changes.len() {
                    self.status_selected = self.status.changes.len().saturating_sub(1);
                }
            }
            Err(err) => self.set_error(Tab::Status, &err),
        }
    }

    pub fn refresh_log(&mut self) {
        match self.client.log(100) {
            Ok(data) => {
                self.pane_error_counts[Tab::Log.index()] = 0;
                self.log_graph_prefixes = render_graph_prefixes(&data.revisions);
                self.log = data;
                if self.log_selected >= self.log.revisions.len() {
                    self.log_selected = self.log.revisions.len().saturating_sub(1);
                }
            }
            Err(err) => self.set_error(Tab::Log, &err),
        }
    }

    pub fn refresh_diff(&mut self, rev: Option<&str>, path: Option<&str>, label: &str) {
        match self.client.diff(rev, path) {
            Ok(data) => {
                self.pane_error_counts[Tab::Diff.index()] = 0;
                self.diff = data;
                self.diff_selected = 0;
                self.diff_scroll = 0;
                self.diff_target_label = label.to_owned();
            }
            Err(err) => self.set_error(Tab::Diff, &err),
        }
    }

    pub fn refresh_files(&mut self) {
        match self.client.file_list() {
            Ok(data) => {
                self.pane_error_counts[Tab::Blame.index()] = 0;
                self.files = data;
                if self.blame_file_selected >= self.files.files.len() {
                    self.blame_file_selected = self.files.files.len().saturating_sub(1);
                }
                if let Some(first) = self.files.files.get(self.blame_file_selected) {
                    let path = first.clone();
                    self.load_blame(&path);
                }
            }
            Err(err) => self.set_error(Tab::Blame, &err),
        }
    }

    pub fn load_blame(&mut self, path: &str) {
        match self.client.blame(path) {
            Ok(data) => {
                self.blame = data;
                self.blame_scroll = 0;
            }
            Err(err) => self.set_error(Tab::Blame, &err),
        }
    }

    pub fn refresh_evolog(&mut self, target: &str) {
        self.evolog_target = target.to_owned();
        match self.client.evolog(target) {
            Ok(data) => {
                self.pane_error_counts[Tab::Evolog.index()] = 0;
                self.evolog = data;
                self.evolog_selected = 0;
            }
            Err(err) => self.set_error(Tab::Evolog, &err),
        }
    }

    pub fn refresh_conflicts(&mut self) {
        match self.client.conflicts() {
            Ok(data) => {
                self.pane_error_counts[Tab::Conflicts.index()] = 0;
                self.conflicts = data;
                if self.conflict_selected >= self.conflicts.conflicts.len() {
                    self.conflict_selected = self.conflicts.conflicts.len().saturating_sub(1);
                }
            }
            Err(err) => self.set_error(Tab::Conflicts, &err),
        }
    }

    pub fn refresh_agents(&mut self) {
        match self.client.agent_list() {
            Ok(data) => {
                self.pane_error_counts[Tab::Agents.index()] = 0;
                self.agents = data;
                if self.agent_selected >= self.agents.runs.len() {
                    self.agent_selected = self.agents.runs.len().saturating_sub(1);
                }
                self.load_selected_agent_detail();
            }
            Err(err) => self.set_error(Tab::Agents, &err),
        }
    }

    pub fn load_selected_agent_detail(&mut self) {
        let Some(run) = self.agents.runs.get(self.agent_selected) else {
            self.agent_detail = None;
            return;
        };
        let run_id = run.run_id.clone();
        match self.client.agent_show(&run_id) {
            Ok(detail) => self.agent_detail = Some(detail),
            Err(err) => self.set_error(Tab::Agents, &err),
        }
    }

    pub fn refresh_proof_and_waves(&mut self) {
        self.pane_error_counts[Tab::ProofAndWaves.index()] = 0;
        match self.client.verify() {
            Ok(data) => self.verify = Some(data),
            Err(err) => self.set_error(Tab::ProofAndWaves, &err),
        }
        if let Some(path) = self.proof_bundle_path.clone() {
            match self.client.proof_show(&path) {
                Ok(data) => self.proof_show = Some(data),
                Err(err) => self.set_error(Tab::ProofAndWaves, &err),
            }
        }
        match self.client.rehearse_plan() {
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

    /// Triggers a read-only dry-run preview for `ord undo --run <selected>`.
    pub fn preview_undo_selected_run(&mut self) {
        let Some(run) = self.agents.runs.get(self.agent_selected) else {
            self.set_info("no agent run selected");
            return;
        };
        let run_id = run.run_id.clone();
        match self.client.undo_run_dry_run(&run_id) {
            Ok(plan) => {
                self.undo_modal = Some(UndoPreviewModal { run_id, plan });
            }
            Err(err) => self.set_error(Tab::Agents, &err),
        }
    }

    /// Confirms and executes the previewed `ord undo --run <id> --yes --json`.
    pub fn confirm_undo_modal(&mut self) {
        let Some(modal) = self.undo_modal.take() else {
            return;
        };
        if modal.plan.noop {
            self.set_info(format!("nothing to undo for run {}", modal.run_id));
            return;
        }
        match self.client.undo_run_confirm(&modal.run_id) {
            Ok(result) => {
                let op = result.op_id.as_deref().unwrap_or("-");
                self.loaded_tabs = [false; 8];
                self.banner = None;
                self.fatal_error_locked = false;
                self.pane_error_counts = [0; 8];
                self.refresh_tab(Tab::Status);
                if self.active_tab != Tab::Status {
                    self.refresh_tab(self.active_tab);
                }
                self.set_info(format!(
                    "undid agent run {} (op {})",
                    modal.run_id,
                    crate::model::short_id(op, 12)
                ));
            }
            Err(err) => self.set_error(Tab::Agents, &err),
        }
    }

    /// Handles a single keyboard event.
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.should_quit = true;
            return;
        }

        if self.undo_modal.is_some() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.confirm_undo_modal(),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.undo_modal = None;
                    self.set_info("agent run undo canceled (no repository changes made)");
                }
                _ => {}
            }
            return;
        }

        if self.write_modal.is_some() {
            self.handle_write_modal_key(key);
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

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('r') => {
                self.banner = None;
                self.fatal_error_locked = false;
                self.pane_error_counts[self.active_tab.index()] = 0;
                self.refresh_tab(self.active_tab);
                if self.banner.is_none() {
                    self.set_info(format!(
                        "refreshed {} from ord --json",
                        self.active_tab.title()
                    ));
                }
            }
            KeyCode::Tab => self.select_tab(self.active_tab.next()),
            KeyCode::BackTab => self.select_tab(self.active_tab.prev()),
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
            KeyCode::PageDown => self.scroll_detail_down(10),
            KeyCode::PageUp => self.scroll_detail_up(10),
            KeyCode::Enter => self.activate_selected(),
            KeyCode::Char('b') => self.open_blame_for_selected_status(),
            KeyCode::Char('e') => self.open_evolog_for_selected_log(),
            KeyCode::Char('s') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_save_modal();
            }
            KeyCode::Char('d') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_describe_modal();
            }
            KeyCode::Char('B') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_branch_create_modal();
            }
            KeyCode::Char('D') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_branch_delete_picker();
            }
            KeyCode::Char('w') if matches!(self.active_tab, Tab::Status | Tab::Log) => {
                self.open_switch_picker();
            }
            KeyCode::Char('x') if self.active_tab == Tab::Status => {
                self.preview_restore_selected();
            }
            KeyCode::Char('S') if self.active_tab == Tab::Log => {
                self.open_squash_modal();
            }
            KeyCode::Char('R') if self.active_tab == Tab::Log => {
                self.open_rebase_picker();
            }
            KeyCode::Char('A') if self.active_tab == Tab::Log => {
                self.preview_abandon_selected();
            }
            KeyCode::Char('u') if self.active_tab == Tab::Agents => {
                self.preview_undo_selected_run();
            }
            _ => {}
        }
    }

    fn move_down(&mut self) {
        match self.active_tab {
            Tab::Status => {
                if self.status_selected + 1 < self.status.changes.len() {
                    self.status_selected += 1;
                }
            }
            Tab::Log => {
                if self.log_selected + 1 < self.log.revisions.len() {
                    self.log_selected += 1;
                }
            }
            Tab::Diff => {
                if self.diff_selected + 1 < self.diff.files.len() {
                    self.diff_selected += 1;
                    self.diff_scroll = 0;
                }
            }
            Tab::Blame => {
                if self.blame_file_selected + 1 < self.files.files.len() {
                    self.blame_file_selected += 1;
                    if let Some(entry) = self.files.files.get(self.blame_file_selected) {
                        let path = entry.clone();
                        self.load_blame(&path);
                    }
                }
            }
            Tab::Evolog => {
                if self.evolog_selected + 1 < self.evolog.entries.len() {
                    self.evolog_selected += 1;
                }
            }
            Tab::Conflicts => {
                if self.conflict_selected + 1 < self.conflicts.conflicts.len() {
                    self.conflict_selected += 1;
                }
            }
            Tab::Agents => {
                if self.agent_selected + 1 < self.agents.runs.len() {
                    self.agent_selected += 1;
                    self.load_selected_agent_detail();
                }
            }
            Tab::ProofAndWaves => {
                self.proof_scroll = self.proof_scroll.saturating_add(1);
            }
        }
    }

    fn move_up(&mut self) {
        match self.active_tab {
            Tab::Status => self.status_selected = self.status_selected.saturating_sub(1),
            Tab::Log => self.log_selected = self.log_selected.saturating_sub(1),
            Tab::Diff => {
                self.diff_selected = self.diff_selected.saturating_sub(1);
                self.diff_scroll = 0;
            }
            Tab::Blame => {
                if self.blame_file_selected > 0 {
                    self.blame_file_selected -= 1;
                    if let Some(entry) = self.files.files.get(self.blame_file_selected) {
                        let path = entry.clone();
                        self.load_blame(&path);
                    }
                }
            }
            Tab::Evolog => self.evolog_selected = self.evolog_selected.saturating_sub(1),
            Tab::Conflicts => self.conflict_selected = self.conflict_selected.saturating_sub(1),
            Tab::Agents => {
                if self.agent_selected > 0 {
                    self.agent_selected -= 1;
                    self.load_selected_agent_detail();
                }
            }
            Tab::ProofAndWaves => {
                self.proof_scroll = self.proof_scroll.saturating_sub(1);
            }
        }
    }

    fn scroll_detail_down(&mut self, lines: u16) {
        match self.active_tab {
            Tab::Diff => self.diff_scroll = self.diff_scroll.saturating_add(lines),
            Tab::Blame => self.blame_scroll = self.blame_scroll.saturating_add(lines),
            Tab::ProofAndWaves => self.proof_scroll = self.proof_scroll.saturating_add(lines),
            _ => {}
        }
    }

    fn scroll_detail_up(&mut self, lines: u16) {
        match self.active_tab {
            Tab::Diff => self.diff_scroll = self.diff_scroll.saturating_sub(lines),
            Tab::Blame => self.blame_scroll = self.blame_scroll.saturating_sub(lines),
            Tab::ProofAndWaves => self.proof_scroll = self.proof_scroll.saturating_sub(lines),
            _ => {}
        }
    }

    fn activate_selected(&mut self) {
        match self.active_tab {
            Tab::Status => {
                if let Some(change) = self.status.changes.get(self.status_selected) {
                    let path = change.path.clone();
                    let label = format!("working copy: {path}");
                    self.loaded_tabs[Tab::Diff.index()] = true;
                    self.refresh_diff(None, Some(&path), &label);
                    self.active_tab = Tab::Diff;
                }
            }
            Tab::Log => {
                if let Some(rev) = self.log.revisions.get(self.log_selected) {
                    let rev_id = rev.revision.clone();
                    let label = format!("revision {}", crate::model::short_id(&rev_id, 12));
                    self.loaded_tabs[Tab::Diff.index()] = true;
                    self.refresh_diff(Some(&rev_id), None, &label);
                    self.active_tab = Tab::Diff;
                }
            }
            Tab::Agents => self.load_selected_agent_detail(),
            _ => {}
        }
    }

    fn open_blame_for_selected_status(&mut self) {
        if self.active_tab == Tab::Status
            && let Some(change) = self.status.changes.get(self.status_selected)
        {
            let path = change.path.clone();
            if !self.loaded_tabs[Tab::Blame.index()] {
                self.loaded_tabs[Tab::Blame.index()] = true;
                match self.client.file_list() {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Blame.index()] = 0;
                        self.files = data;
                    }
                    Err(err) => self.set_error(Tab::Blame, &err),
                }
            }
            if let Some(idx) = self.files.files.iter().position(|f| f == &path) {
                self.blame_file_selected = idx;
            }
            self.load_blame(&path);
            self.active_tab = Tab::Blame;
        }
    }

    fn open_evolog_for_selected_log(&mut self) {
        if self.active_tab == Tab::Log
            && let Some(rev) = self.log.revisions.get(self.log_selected)
        {
            let rev_id = rev.revision.clone();
            self.loaded_tabs[Tab::Evolog.index()] = true;
            self.refresh_evolog(&rev_id);
            self.active_tab = Tab::Evolog;
        }
    }
}
