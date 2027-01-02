//! Filtering, selection navigation, jumping, and pane-scrolling helpers for [`App`].

use crate::app::{App, PaneFocus, Tab};
use crate::model::{
    AgentRunSummary, DiffFile, EvologEntry, LogRevision, OpEntry, ResolveConflict, StatusChange,
    WatchEvent, WorkspaceStatusEntry,
};

fn contains_icase(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(needle_lower)
}

impl App {
    /// Returns filtered indices into `self.status.changes`.
    pub fn filtered_status_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Status).to_lowercase();
        self.status
            .changes
            .iter()
            .enumerate()
            .filter(|(_, c)| contains_icase(&c.path, &q) || contains_icase(&c.kind, &q))
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.log.revisions`.
    pub fn filtered_log_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Log).to_lowercase();
        self.log
            .revisions
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                contains_icase(&r.change_id, &q)
                    || contains_icase(&r.revision, &q)
                    || contains_icase(&r.description, &q)
                    || contains_icase(&r.signer, &q)
                    || r.branches.iter().any(|b| contains_icase(b, &q))
                    || r.tags.iter().any(|t| contains_icase(t, &q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.diff.files`.
    pub fn filtered_diff_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Diff).to_lowercase();
        self.diff
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| contains_icase(&f.path, &q) || contains_icase(&f.change, &q))
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.files.files`.
    pub fn filtered_blame_file_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Blame).to_lowercase();
        self.files
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| contains_icase(f, &q))
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.evolog.entries`.
    pub fn filtered_evolog_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Evolog).to_lowercase();
        self.evolog
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                contains_icase(&e.change_id, &q)
                    || contains_icase(&e.revision, &q)
                    || contains_icase(&e.description, &q)
                    || contains_icase(&e.signer, &q)
                    || e.op_type
                        .as_deref()
                        .is_some_and(|op| contains_icase(op, &q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.conflicts.conflicts`.
    pub fn filtered_conflict_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Conflicts).to_lowercase();
        self.conflicts
            .conflicts
            .iter()
            .enumerate()
            .filter(|(_, c)| contains_icase(&c.path, &q) || contains_icase(&c.kind, &q))
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.agents.runs`.
    pub fn filtered_agent_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Agents).to_lowercase();
        self.agents
            .runs
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                contains_icase(&r.run_id, &q)
                    || contains_icase(&r.status, &q)
                    || r.workload.as_deref().is_some_and(|w| contains_icase(w, &q))
                    || r.description
                        .as_deref()
                        .is_some_and(|d| contains_icase(d, &q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Returns filtered indices into `self.oplog.operations`.
    pub fn filtered_oplog_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Oplog).to_lowercase();
        self.oplog
            .operations
            .iter()
            .enumerate()
            .filter(|(_, op)| {
                contains_icase(&op.op_id, &q)
                    || contains_icase(&op.op_type, &q)
                    || contains_icase(&op.signer, &q)
                    || op
                        .workload
                        .as_deref()
                        .is_some_and(|w| contains_icase(w, &q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn selected_status_change(&self) -> Option<&StatusChange> {
        let idx = *self.filtered_status_indices().get(self.status_selected)?;
        self.status.changes.get(idx)
    }

    pub fn selected_log_revision(&self) -> Option<&LogRevision> {
        let idx = *self.filtered_log_indices().get(self.log_selected)?;
        self.log.revisions.get(idx)
    }

    pub fn selected_diff_file(&self) -> Option<&DiffFile> {
        let idx = *self.filtered_diff_indices().get(self.diff_selected)?;
        self.diff.files.get(idx)
    }

    pub fn selected_blame_file(&self) -> Option<&str> {
        let idx = *self
            .filtered_blame_file_indices()
            .get(self.blame_file_selected)?;
        self.files.files.get(idx).map(String::as_str)
    }

    pub fn selected_evolog_entry(&self) -> Option<&EvologEntry> {
        let idx = *self.filtered_evolog_indices().get(self.evolog_selected)?;
        self.evolog.entries.get(idx)
    }

    pub fn selected_conflict(&self) -> Option<&ResolveConflict> {
        let idx = *self
            .filtered_conflict_indices()
            .get(self.conflict_selected)?;
        self.conflicts.conflicts.get(idx)
    }

    pub fn selected_agent_run(&self) -> Option<&AgentRunSummary> {
        let idx = *self.filtered_agent_indices().get(self.agent_selected)?;
        self.agents.runs.get(idx)
    }

    pub fn selected_op_entry(&self) -> Option<&OpEntry> {
        let idx = *self.filtered_oplog_indices().get(self.oplog_selected)?;
        self.oplog.operations.get(idx)
    }

    /// Returns filtered indices into `self.workspaces.workspaces`.
    pub fn filtered_workspace_indices(&self) -> Vec<usize> {
        let q = self.filter_for(Tab::Workspaces).to_lowercase();
        self.workspaces
            .workspaces
            .iter()
            .enumerate()
            .filter(|(_, w)| {
                contains_icase(&w.name, &q)
                    || contains_icase(&w.description, &q)
                    || w.active_runs.iter().any(|r| contains_icase(r, &q))
                    || w.path.as_deref().is_some_and(|p| contains_icase(p, &q))
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub fn selected_workspace(&self) -> Option<&WorkspaceStatusEntry> {
        let idx = *self
            .filtered_workspace_indices()
            .get(self.workspace_selected)?;
        self.workspaces.workspaces.get(idx)
    }

    /// Returns live watch events visible in the right pane of `Tab::Workspaces`
    /// (all workspaces, or filtered to the currently selected workspace).
    pub fn visible_watch_events(&self) -> Vec<&WatchEvent> {
        if !self.watch_filter_selected {
            return self.watch_events.iter().collect();
        }
        let Some(ws) = self.selected_workspace() else {
            return self.watch_events.iter().collect();
        };
        self.watch_events
            .iter()
            .filter(|ev| ev.workspace == ws.name)
            .collect()
    }

    pub(crate) fn active_list_len(&self, tab: Tab) -> usize {
        match tab {
            Tab::Status => self.filtered_status_indices().len(),
            Tab::Log => self.filtered_log_indices().len(),
            Tab::Diff => self.filtered_diff_indices().len(),
            Tab::Blame => self.filtered_blame_file_indices().len(),
            Tab::Evolog => self.filtered_evolog_indices().len(),
            Tab::Conflicts => self.filtered_conflict_indices().len(),
            Tab::Agents => self.filtered_agent_indices().len(),
            Tab::ProofAndWaves => 0,
            Tab::PullRequests => self.filtered_pr_indices().len(),
            Tab::Workspaces => self.filtered_workspace_indices().len(),
            Tab::Oplog => self.filtered_oplog_indices().len(),
        }
    }

    pub(crate) fn clamp_selection(&mut self, tab: Tab) {
        let max_idx = self.active_list_len(tab).saturating_sub(1);
        let slot = match tab {
            Tab::Status => &mut self.status_selected,
            Tab::Log => &mut self.log_selected,
            Tab::Diff => &mut self.diff_selected,
            Tab::Blame => &mut self.blame_file_selected,
            Tab::Evolog => &mut self.evolog_selected,
            Tab::Conflicts => &mut self.conflict_selected,
            Tab::Agents => &mut self.agent_selected,
            Tab::ProofAndWaves => return,
            Tab::PullRequests => &mut self.pr_selected,
            Tab::Workspaces => &mut self.workspace_selected,
            Tab::Oplog => &mut self.oplog_selected,
        };
        if *slot > max_idx {
            *slot = max_idx;
            self.clear_cached_pane_scroll_bounds();
        }
    }

    pub(crate) fn on_filter_changed(&mut self) {
        let tab = self.active_tab;
        self.clamp_selection(tab);
        self.clear_cached_pane_scroll_bounds();
        self.mouse.list_scroll_offsets[tab.index()].set(0);
        match tab {
            Tab::Status => self.sync_status_preview_after_filter(),
            Tab::Log => self.log_scroll = 0,
            Tab::Diff => {
                self.diff_scroll = 0;
                self.diff_hscroll = 0;
                self.diff_focused_hunk = 0;
            }
            Tab::Blame => {
                self.blame_line_selected = 0;
                self.blame_scroll = 0;
                self.blame_hscroll = 0;
                if let Some(path) = self.selected_blame_file().map(str::to_owned) {
                    self.schedule_blame_debounce(path);
                }
            }
            Tab::Conflicts => {
                self.conflict_hunk_selected = 0;
                self.conflict_scroll = 0;
                self.conflict_hscroll = 0;
                self.schedule_conflict_preview_debounce();
            }
            Tab::Agents => {
                self.schedule_agent_detail_debounce();
            }
            Tab::PullRequests => {
                self.pr_scroll = 0;
                let selected_num = self.selected_pr().map(|p| p.number);
                let mismatched = self
                    .pr_detail
                    .as_ref()
                    .is_some_and(|d| selected_num != Some(d.number))
                    || self
                        .pr_checks
                        .as_ref()
                        .is_some_and(|c| selected_num != Some(c.number))
                    || self
                        .pr_comments
                        .as_ref()
                        .is_some_and(|c| selected_num != Some(c.number));
                if mismatched || selected_num.is_none() {
                    self.clear_pr_selection_details();
                }
            }
            Tab::Oplog => {
                self.oplog_scroll = 0;
                self.schedule_oplog_detail_debounce();
            }
            _ => {}
        }
        self.refresh_pane_search_on_content_change(tab);
    }

    fn is_focused_on_detail(&self) -> bool {
        self.active_tab == Tab::ProofAndWaves
            || (self.active_tab.is_split() && self.focused_pane == PaneFocus::Right)
    }

    fn focused_scroll_mut(&mut self) -> Option<&mut u16> {
        self.pane_scroll_mut(self.focused_pane)
    }

    pub(crate) fn pane_scroll_mut(&mut self, pane: PaneFocus) -> Option<&mut u16> {
        match (self.active_tab, pane) {
            (Tab::Status, PaneFocus::Right) => Some(&mut self.status_scroll),
            (Tab::Log, PaneFocus::Right) => Some(&mut self.log_scroll),
            (Tab::Diff, PaneFocus::Right) => Some(&mut self.diff_scroll),
            (Tab::Blame, PaneFocus::Right) => Some(&mut self.blame_scroll),
            (Tab::Conflicts, PaneFocus::Right) => Some(&mut self.conflict_scroll),
            (Tab::Agents, PaneFocus::Right) => Some(&mut self.agent_scroll),
            (Tab::ProofAndWaves, PaneFocus::Left) => Some(&mut self.proof_scroll),
            (Tab::ProofAndWaves, PaneFocus::Right) => Some(&mut self.waves_scroll),
            (Tab::PullRequests, PaneFocus::Right) => Some(&mut self.pr_scroll),
            (Tab::Workspaces, PaneFocus::Right) => Some(&mut self.watch_scroll),
            (Tab::Oplog, PaneFocus::Right) => Some(&mut self.oplog_scroll),
            _ => None,
        }
    }

    fn detail_pane(&self) -> PaneFocus {
        if self.active_tab == Tab::ProofAndWaves {
            self.focused_pane
        } else {
            PaneFocus::Right
        }
    }

    fn detail_scroll_mut(&mut self) -> Option<&mut u16> {
        self.pane_scroll_mut(self.detail_pane())
    }

    pub(crate) fn detail_content_lines(&self, pane: PaneFocus) -> usize {
        match (self.active_tab, pane) {
            (Tab::Status, _) => {
                if self.status_has_preview() {
                    self.status_preview_rendered_line_count()
                } else {
                    let mut count = 4;
                    if self.status.git.is_some() {
                        count += 1;
                    }
                    if !self.status.warnings.is_empty() {
                        count += 2 + self.status.warnings.len();
                    }
                    count
                }
            }
            (Tab::Log, _) => match self.selected_log_revision() {
                Some(rev) => {
                    let header = 5 + usize::from(rev.agent_run.is_some());
                    let desc = if rev.description.is_empty() {
                        1
                    } else {
                        rev.description.lines().count()
                    };
                    header + desc
                }
                None => 1,
            },
            (Tab::Diff, _) => self.diff_rendered_line_count(),
            (Tab::Blame, _) => self.blame.lines.len().max(1),
            (Tab::Conflicts, _) => self.conflict_rendered_line_count(),
            (Tab::Agents, _) => match &self.agent_detail {
                Some(detail) => 8 + detail.changes.len().max(1),
                None => 1,
            },
            (Tab::ProofAndWaves, PaneFocus::Left) => {
                let mut count = match &self.verify {
                    Some(v) => {
                        5 + v.signers.len()
                            + if v.warnings.is_empty() {
                                0
                            } else {
                                1 + v.warnings.len()
                            }
                    }
                    None => 1,
                };
                if let Some(proof) = &self.proof_show {
                    count += 3;
                    if proof.ids.is_some() {
                        count += 2;
                    }
                }
                count
            }
            (Tab::ProofAndWaves, PaneFocus::Right) => match &self.rehearse {
                Some(plan) => {
                    let mut count = 2;
                    if let Some(waves) = &plan.waves {
                        count += 2;
                        for w in &waves.waves {
                            count += 1 + w.members.len();
                        }
                        if !waves.excluded.is_empty() {
                            count += 1 + waves.excluded.len();
                        }
                    }
                    count
                }
                None => {
                    if self.rehearse_error.is_some() {
                        2
                    } else {
                        1
                    }
                }
            },
            (Tab::PullRequests, _) => {
                let mut count = 0usize;
                if self.pr_status.is_some() {
                    count += 1;
                }
                if let Some(stack) = &self.pr_stack
                    && !stack.entries.is_empty()
                {
                    count += 2 + stack.entries.len();
                }
                if let Some(detail) = &self.pr_detail {
                    count += 3 + usize::from(!detail.url.is_empty());
                    if !detail.body.trim().is_empty() {
                        count += 1 + detail.body.lines().take(12).count();
                    }
                } else if self.selected_pr().is_some() {
                    count += 4;
                }
                if let Some(checks) = &self.pr_checks {
                    count += 2 + checks.checks.len().max(1);
                }
                if let Some(comments) = &self.pr_comments {
                    count += 2 + comments.reviews.len() + comments.comments.len();
                    for thread in &comments.threads {
                        count += 1 + thread.comments.len();
                    }
                }
                if let Some(report) = &self.pr_check_report {
                    count += 2 + report.reasons.len() + report.branches.len();
                }
                count.max(1)
            }
            (Tab::Workspaces, _) => {
                let events = self.visible_watch_events();
                let mut count = 2usize;
                for ev in events {
                    count += 1 + ev.files.len() + ev.reverted.len();
                }
                count.max(1)
            }
            (Tab::Oplog, _) => match &self.oplog_detail {
                Some(detail) => {
                    12 + detail.created_revisions.len().max(1) + detail.branches.len().max(1)
                }
                None => 1,
            },
            _ => 0,
        }
    }

    fn max_detail_scroll(&self) -> u16 {
        self.max_pane_scroll(self.detail_pane())
    }

    pub(crate) fn max_pane_scroll(&self, pane: PaneFocus) -> u16 {
        if let Some(cached) = self.cached_pane_max_scroll(pane) {
            return cached;
        }
        let total = self.detail_content_lines(pane);
        let viewport = usize::from(self.viewport_height.get().max(1));
        u16::try_from(total.saturating_sub(viewport)).unwrap_or(u16::MAX)
    }

    fn half_page_step(&self) -> usize {
        usize::from((self.viewport_height.get() / 2).max(1))
    }

    pub(crate) fn move_list_by(&mut self, delta: isize) {
        let tab = self.active_tab;
        let len = self.active_list_len(tab);
        if len == 0 {
            return;
        }
        let max_idx = len - 1;
        let current = match tab {
            Tab::Status => self.status_selected,
            Tab::Log => self.log_selected,
            Tab::Diff => self.diff_selected,
            Tab::Blame => self.blame_file_selected,
            Tab::Evolog => self.evolog_selected,
            Tab::Conflicts => self.conflict_selected,
            Tab::Agents => self.agent_selected,
            Tab::ProofAndWaves => return,
            Tab::PullRequests => self.pr_selected,
            Tab::Workspaces => self.workspace_selected,
            Tab::Oplog => self.oplog_selected,
        };
        let next = if delta >= 0 {
            current.saturating_add(delta as usize).min(max_idx)
        } else {
            current.saturating_sub(delta.unsigned_abs())
        };
        self.select_list_index(next);
    }

    pub(crate) fn select_list_index(&mut self, target: usize) {
        let tab = self.active_tab;
        let len = self.active_list_len(tab);
        if len == 0 {
            return;
        }
        let next = target.min(len - 1);

        match tab {
            Tab::Status => {
                if next != self.status_selected {
                    self.status_selected = next;
                    self.status_scroll = 0;
                    self.status_hscroll = 0;
                    self.clear_cached_pane_scroll_bounds();
                    self.schedule_status_preview_debounce();
                }
            }
            Tab::Log => {
                if next != self.log_selected {
                    self.log_selected = next;
                    self.log_scroll = 0;
                    self.clear_cached_pane_scroll_bounds();
                }
            }
            Tab::Diff => {
                if next != self.diff_selected {
                    self.diff_selected = next;
                    self.diff_scroll = 0;
                    self.diff_hscroll = 0;
                    self.diff_focused_hunk = 0;
                    self.clear_cached_pane_scroll_bounds();
                }
            }
            Tab::Blame => {
                if next != self.blame_file_selected {
                    self.blame_file_selected = next;
                    self.blame_line_selected = 0;
                    self.blame_scroll = 0;
                    self.blame_hscroll = 0;
                    self.clear_cached_pane_scroll_bounds();
                    if let Some(path) = self.selected_blame_file().map(str::to_owned) {
                        self.schedule_blame_debounce(path);
                    }
                }
            }
            Tab::Evolog => self.evolog_selected = next,
            Tab::Conflicts => {
                if next != self.conflict_selected {
                    self.conflict_selected = next;
                    self.conflict_hunk_selected = 0;
                    self.conflict_scroll = 0;
                    self.conflict_hscroll = 0;
                    self.clear_cached_pane_scroll_bounds();
                    self.schedule_conflict_preview_debounce();
                }
            }
            Tab::Agents => {
                if next != self.agent_selected {
                    self.agent_selected = next;
                    self.agent_scroll = 0;
                    self.clear_cached_pane_scroll_bounds();
                    self.schedule_agent_detail_debounce();
                }
            }
            Tab::ProofAndWaves => {}
            Tab::PullRequests => {
                if next != self.pr_selected {
                    self.pr_selected = next;
                    self.pr_scroll = 0;
                    self.clear_pr_selection_details();
                    self.clear_cached_pane_scroll_bounds();
                }
            }
            Tab::Workspaces => {
                if next != self.workspace_selected {
                    self.workspace_selected = next;
                    if self.watch_filter_selected {
                        self.watch_scroll = 0;
                        self.clear_cached_pane_scroll_bounds();
                    }
                }
            }
            Tab::Oplog => {
                if next != self.oplog_selected {
                    self.oplog_selected = next;
                    self.oplog_scroll = 0;
                    self.clear_cached_pane_scroll_bounds();
                    self.schedule_oplog_detail_debounce();
                }
            }
        }
        self.refresh_pane_search_on_content_change(tab);
    }

    pub(crate) fn move_down(&mut self) {
        if self.is_blame_right_focused() {
            self.move_blame_line_by(1);
        } else if self.is_pr_threads_right_focused() {
            self.move_pr_thread_by(1);
        } else if self.is_focused_on_detail() {
            let max_scroll = self.max_detail_scroll();
            if let Some(scroll) = self.focused_scroll_mut() {
                *scroll = scroll.saturating_add(1).min(max_scroll);
            }
            self.sync_diff_focused_hunk_to_scroll();
        } else {
            self.move_list_by(1);
        }
    }

    pub(crate) fn move_up(&mut self) {
        if self.is_blame_right_focused() {
            self.move_blame_line_by(-1);
        } else if self.is_pr_threads_right_focused() {
            self.move_pr_thread_by(-1);
        } else if self.is_focused_on_detail() {
            let cached_max = self.cached_pane_max_scroll(self.focused_pane);
            if let Some(scroll) = self.focused_scroll_mut() {
                let clamped = cached_max.map_or(*scroll, |max| (*scroll).min(max));
                *scroll = clamped.saturating_sub(1);
            }
            self.sync_diff_focused_hunk_to_scroll();
        } else {
            self.move_list_by(-1);
        }
    }

    pub(crate) fn jump_top(&mut self) {
        if self.is_blame_right_focused() {
            self.jump_blame_line_top();
        } else if self.is_pr_threads_right_focused() {
            self.jump_pr_thread_top();
        } else if self.is_focused_on_detail() {
            if let Some(scroll) = self.focused_scroll_mut() {
                *scroll = 0;
            }
            self.sync_diff_focused_hunk_to_scroll();
        } else {
            let len = self.active_list_len(self.active_tab);
            if len > 0 {
                self.move_list_by(-(len as isize));
            }
        }
    }

    pub(crate) fn jump_bottom(&mut self) {
        if self.is_blame_right_focused() {
            self.jump_blame_line_bottom();
        } else if self.is_pr_threads_right_focused() {
            self.jump_pr_thread_bottom();
        } else if self.is_focused_on_detail() {
            let target = self.max_detail_scroll();
            if let Some(scroll) = self.focused_scroll_mut() {
                *scroll = target;
            }
            self.sync_diff_focused_hunk_to_scroll();
        } else {
            let len = self.active_list_len(self.active_tab);
            if len > 0 {
                self.move_list_by(len as isize);
            }
        }
    }

    pub(crate) fn half_page_down(&mut self) {
        let step = self.half_page_step();
        if self.is_blame_right_focused() {
            self.half_page_blame_line_by(step as isize);
        } else if self.is_focused_on_detail() {
            let delta = u16::try_from(step).unwrap_or(u16::MAX);
            let max_scroll = self.max_detail_scroll();
            if let Some(scroll) = self.focused_scroll_mut() {
                *scroll = scroll.saturating_add(delta).min(max_scroll);
            }
            self.sync_diff_focused_hunk_to_scroll();
        } else {
            self.move_list_by(step as isize);
        }
    }

    pub(crate) fn half_page_up(&mut self) {
        let step = self.half_page_step();
        if self.is_blame_right_focused() {
            self.half_page_blame_line_by(-(step as isize));
        } else if self.is_focused_on_detail() {
            let delta = step.min(usize::from(u16::MAX)) as u16;
            let cached_max = self.cached_pane_max_scroll(self.focused_pane);
            if let Some(scroll) = self.focused_scroll_mut() {
                let clamped = cached_max.map_or(*scroll, |max| (*scroll).min(max));
                *scroll = clamped.saturating_sub(delta);
            }
            self.sync_diff_focused_hunk_to_scroll();
        } else {
            self.move_list_by(-(step as isize));
        }
    }

    pub(crate) fn scroll_detail_down(&mut self, lines: u16) {
        let max_scroll = self.max_detail_scroll();
        if let Some(scroll) = self.detail_scroll_mut() {
            *scroll = scroll.saturating_add(lines).min(max_scroll);
        }
        self.sync_diff_focused_hunk_to_scroll();
    }

    pub(crate) fn scroll_detail_up(&mut self, lines: u16) {
        let cached_max = self.cached_pane_max_scroll(self.detail_pane());
        if let Some(scroll) = self.detail_scroll_mut() {
            let clamped = cached_max.map_or(*scroll, |max| (*scroll).min(max));
            *scroll = clamped.saturating_sub(lines);
        }
        self.sync_diff_focused_hunk_to_scroll();
    }

    /// Jumps `log_selected` to the visible working-copy (`@`) revision in `Tab::Log`,
    /// or displays an informative banner when `@` is not in the filtered list.
    pub(crate) fn jump_to_log_working_copy(&mut self) {
        let filtered = self.filtered_log_indices();
        if let Some(vis_idx) = filtered
            .iter()
            .position(|&rev_idx| self.log.revisions[rev_idx].working_copy)
        {
            self.select_list_index(vis_idx);
            self.set_info("jumped to working copy (@)");
        } else {
            self.set_info("working copy (@) is not visible in the current log view");
        }
    }

    /// Advances `log_selected` to the next visible conflicted revision in `Tab::Log`
    /// with wrap-around, or displays an informative banner when none exist.
    pub(crate) fn jump_to_next_log_conflict(&mut self) {
        let filtered = self.filtered_log_indices();
        let conflicts: Vec<usize> = filtered
            .iter()
            .enumerate()
            .filter_map(|(vis_idx, &rev_idx)| {
                self.log.revisions[rev_idx].has_conflict.then_some(vis_idx)
            })
            .collect();
        if conflicts.is_empty() {
            self.set_info("no conflicted revisions visible in the current log view");
            return;
        }
        let next_idx = conflicts
            .iter()
            .copied()
            .find(|&idx| idx > self.log_selected)
            .unwrap_or(conflicts[0]);
        self.select_list_index(next_idx);
        let ordinal = conflicts.iter().position(|&i| i == next_idx).unwrap_or(0) + 1;
        self.set_info(format!("jumped to conflict {ordinal}/{}", conflicts.len()));
    }

    pub(crate) fn activate_selected(&mut self) {
        match self.active_tab {
            Tab::Status => self.open_diff_for_selected_status(),
            Tab::Log => self.open_diff_for_selected_log(),
            Tab::Blame => self.activate_selected_blame(),
            Tab::Evolog => self.open_diff_for_selected_evolog(),
            Tab::Conflicts => self.request_selected_conflict_preview(),
            Tab::Agents => self.request_selected_agent_detail(),
            Tab::PullRequests => self.request_selected_pr_details(),
            Tab::Oplog => self.preview_op_restore_selected(),
            _ => {}
        }
    }
}
