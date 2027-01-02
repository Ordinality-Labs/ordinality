//! Horizontal scrolling, wrap toggling, hunk/conflict block jump helpers,
//! and focus-aware in-pane search management for code and detail panes.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::model::BlameLine;
use crate::pane_search::{find_matches_in_lines, PaneSearchState, SearchMatch};

/// Horizontal scroll column step for `h`/`l` and `Left`/`Right` in code views.
const HSCROLL_STEP: u16 = 4;

impl App {
    /// Returns the in-pane search state for `tab`.
    pub fn pane_search(&self, tab: Tab) -> &PaneSearchState {
        &self.pane_searches[tab.index()]
    }

    /// Returns the in-pane search state for the currently active tab.
    pub fn active_pane_search(&self) -> &PaneSearchState {
        self.pane_search(self.active_tab)
    }

    /// Returns `true` when the active tab's inline search prompt is being edited.
    pub fn pane_search_editing(&self) -> bool {
        self.active_pane_search().editing
    }

    /// Returns `true` when the active tab has a non-empty in-pane search query.
    pub fn has_active_pane_search(&self) -> bool {
        self.active_pane_search().is_active()
    }

    /// Opens the inline in-pane search prompt for the active split tab without
    /// changing `focused_pane`.
    pub(crate) fn start_pane_search(&mut self) {
        if !self.active_tab.is_split() {
            return;
        }
        let tab = self.active_tab;
        self.filter_editing = false;
        self.pane_searches[tab.index()].editing = true;
        if !self.pane_searches[tab.index()].query.is_empty() {
            self.recompute_pane_search(tab, false);
        }
    }

    /// Exits inline search editing across all tabs while preserving active queries.
    pub(crate) fn stop_pane_search_editing(&mut self) {
        for state in &mut self.pane_searches {
            state.editing = false;
        }
    }

    /// Clears the active in-pane search state for `tab`.
    pub(crate) fn clear_pane_search(&mut self, tab: Tab) {
        self.pane_searches[tab.index()].clear();
    }

    /// Handles keyboard input while the footer `SEARCH:` prompt is open.
    pub(crate) fn handle_pane_search_key(&mut self, key: KeyEvent) {
        let tab = self.active_tab;
        match key.code {
            KeyCode::Enter => {
                self.pane_searches[tab.index()].editing = false;
            }
            KeyCode::Esc => {
                self.pane_searches[tab.index()].clear();
            }
            KeyCode::Backspace => {
                self.pane_searches[tab.index()].query.pop();
                self.pane_searches[tab.index()].active_match = 0;
                self.recompute_pane_search(tab, true);
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.pane_searches[tab.index()].query.push(c);
                self.pane_searches[tab.index()].active_match = 0;
                self.recompute_pane_search(tab, true);
            }
            _ => {}
        }
    }

    /// Recomputes in-pane matches for `tab` from its current sanitized rendered
    /// right-hand pane lines, optionally scrolling to the active match.
    pub(crate) fn recompute_pane_search(&mut self, tab: Tab, scroll_to_match: bool) {
        let query = self.pane_searches[tab.index()].query.clone();
        if query.is_empty() {
            let state = &mut self.pane_searches[tab.index()];
            state.matches.clear();
            state.active_match = 0;
            return;
        }
        let lines = crate::ui::right_pane_lines_for_tab(self, tab);
        let line_count = lines.len();
        let matches = find_matches_in_lines(&lines, &query);
        let state = &mut self.pane_searches[tab.index()];
        state.line_count = line_count;
        state.matches = matches;
        if state.matches.is_empty() || state.active_match >= state.matches.len() {
            state.active_match = 0;
        }
        let target = state.current_match();
        if scroll_to_match && let Some(m) = target {
            self.scroll_to_pane_match(tab, m, line_count, query.chars().count());
        }
    }

    /// Resets match index to 0 and recomputes matches whenever the selected
    /// file, revision, or right-pane content changes for `tab`.
    pub(crate) fn refresh_pane_search_on_content_change(&mut self, tab: Tab) {
        if self.pane_searches[tab.index()].query.is_empty() {
            return;
        }
        self.pane_searches[tab.index()].active_match = 0;
        self.recompute_pane_search(tab, false);
    }

    /// Steps forward to the next match (wrapping around) and scrolls it into view.
    pub(crate) fn step_pane_search_next(&mut self) {
        let tab = self.active_tab;
        if self.pane_searches[tab.index()].query.is_empty() {
            return;
        }
        let (target, line_count, query_chars) = {
            let state = &mut self.pane_searches[tab.index()];
            if state.matches.is_empty() {
                return;
            }
            state.active_match = (state.active_match + 1) % state.matches.len();
            (
                state.current_match(),
                state.line_count,
                state.query.chars().count(),
            )
        };
        if let Some(m) = target {
            self.scroll_to_pane_match(tab, m, line_count, query_chars);
        }
    }

    /// Steps backward to the previous match (wrapping around) and scrolls it into view.
    pub(crate) fn step_pane_search_prev(&mut self) {
        let tab = self.active_tab;
        if self.pane_searches[tab.index()].query.is_empty() {
            return;
        }
        let (target, line_count, query_chars) = {
            let state = &mut self.pane_searches[tab.index()];
            if state.matches.is_empty() {
                return;
            }
            state.active_match = if state.active_match == 0 {
                state.matches.len() - 1
            } else {
                state.active_match - 1
            };
            (
                state.current_match(),
                state.line_count,
                state.query.chars().count(),
            )
        };
        if let Some(m) = target {
            self.scroll_to_pane_match(tab, m, line_count, query_chars);
        }
    }

    fn right_pane_scroll_mut_for_tab(&mut self, tab: Tab) -> Option<&mut u16> {
        match tab {
            Tab::Status => Some(&mut self.status_scroll),
            Tab::Log => Some(&mut self.log_scroll),
            Tab::Diff => Some(&mut self.diff_scroll),
            Tab::Blame => Some(&mut self.blame_scroll),
            Tab::Conflicts => Some(&mut self.conflict_scroll),
            Tab::Agents => Some(&mut self.agent_scroll),
            Tab::ProofAndWaves => Some(&mut self.waves_scroll),
            Tab::PullRequests => Some(&mut self.pr_scroll),
            Tab::Workspaces => Some(&mut self.watch_scroll),
            Tab::Oplog => Some(&mut self.oplog_scroll),
            Tab::Evolog => Some(&mut self.evolog_scroll),
        }
    }

    fn scroll_to_pane_match(
        &mut self,
        tab: Tab,
        m: SearchMatch,
        line_count: usize,
        match_chars: usize,
    ) {
        let viewport = usize::from(self.viewport_height.get().max(1));
        let (match_row, total_rows, is_split_view) = if tab == Tab::Diff {
            let width = self.diff_right_pane_inner_width();
            let projected =
                crate::ui_diff::project_selected_diff_geometry(self, &self.theme, width);
            let is_split =
                projected.effective_layout == crate::ui_diff_split::EffectiveDiffLayout::SideBySide;
            if projected.paragraph_wrap {
                let prefix = m.line.min(projected.lines.len());
                let row = crate::ui_modals::wrapped_lines_rows(&projected.lines[..prefix], width);
                let total = row.saturating_add(crate::ui_modals::wrapped_lines_rows(
                    &projected.lines[prefix..],
                    width,
                ));
                (row, total, is_split)
            } else {
                (m.line, projected.lines.len(), is_split)
            }
        } else if tab == Tab::Status && self.status_has_preview() && self.wrap_code {
            let width = self.diff_right_pane_inner_width();
            let lines =
                crate::ui_status_preview::build_status_preview_lines(self, &self.theme, width);
            let prefix = m.line.min(lines.len());
            let row = crate::ui_modals::wrapped_lines_rows(&lines[..prefix], width);
            let total = row.saturating_add(crate::ui_modals::wrapped_lines_rows(
                &lines[prefix..],
                width,
            ));
            (row, total, false)
        } else if tab == Tab::Evolog && self.evolog_uses_preview_pane() && self.wrap_code {
            let width = self.diff_right_pane_inner_width();
            let lines =
                crate::ui_evolog_preview::build_evolog_preview_lines(self, &self.theme, width);
            let prefix = m.line.min(lines.len());
            let row = crate::ui_modals::wrapped_lines_rows(&lines[..prefix], width);
            let total = row.saturating_add(crate::ui_modals::wrapped_lines_rows(
                &lines[prefix..],
                width,
            ));
            (row, total, false)
        } else if tab == Tab::Conflicts {
            let width = self.diff_right_pane_inner_width();
            let projected = crate::ui_conflicts::project_conflict_preview(self, &self.theme, width);
            let is_split = projected.effective_layout
                == crate::ui_conflicts_split::EffectiveConflictLayout::SideBySide;
            if projected.paragraph_wrap {
                let prefix = m.line.min(projected.lines.len());
                let row = crate::ui_modals::wrapped_lines_rows(&projected.lines[..prefix], width);
                let total = row.saturating_add(crate::ui_modals::wrapped_lines_rows(
                    &projected.lines[prefix..],
                    width,
                ));
                (row, total, is_split)
            } else {
                (m.line, projected.lines.len(), is_split)
            }
        } else {
            (m.line, line_count, false)
        };
        let max_scroll = total_rows
            .saturating_sub(viewport)
            .min(usize::from(u16::MAX));
        if let Some(scroll) = self.right_pane_scroll_mut_for_tab(tab) {
            let cur = usize::from(*scroll);
            if match_row < cur || match_row >= cur + viewport {
                let target = match_row.saturating_sub(viewport / 4).min(max_scroll);
                *scroll = target as u16;
            }
        }
        if tab == Tab::Diff {
            self.sync_diff_focused_hunk_to_scroll();
        } else if tab == Tab::Blame && !self.blame.lines.is_empty() {
            self.blame_line_selected = m.line.min(self.blame.lines.len().saturating_sub(1));
        }

        if !self.wrap_code
            && !is_split_view
            && (matches!(tab, Tab::Diff | Tab::Blame | Tab::Conflicts)
                || (tab == Tab::Status && self.status_has_preview())
                || (tab == Tab::Evolog && self.evolog_uses_preview_pane()))
        {
            let pane_width = self
                .mouse
                .layout
                .borrow()
                .right_pane
                .map_or(80usize, |r| usize::from(r.width.saturating_sub(2).max(1)));
            let hscroll_slot = match tab {
                Tab::Status => &mut self.status_hscroll,
                Tab::Diff => &mut self.diff_hscroll,
                Tab::Blame => &mut self.blame_hscroll,
                Tab::Evolog => &mut self.evolog_hscroll,
                Tab::Conflicts => &mut self.conflict_hscroll,
                _ => return,
            };
            let cur_h = usize::from(*hscroll_slot);
            let match_end_col = m.col.saturating_add(match_chars.max(1));
            if m.col < cur_h {
                if match_end_col <= pane_width {
                    *hscroll_slot = 0;
                } else {
                    *hscroll_slot = m.col.saturating_sub(4).min(usize::from(u16::MAX)) as u16;
                }
            } else if match_end_col > cur_h.saturating_add(pane_width) {
                *hscroll_slot = m
                    .col
                    .saturating_sub(pane_width / 4)
                    .min(usize::from(u16::MAX)) as u16;
            }
        }
    }

    pub(crate) fn active_tab_supports_code_view(&self) -> bool {
        matches!(
            self.active_tab,
            Tab::Diff | Tab::Blame | Tab::Conflicts | Tab::PullRequests
        ) || (self.active_tab == Tab::Status && self.status_has_preview())
            || (self.active_tab == Tab::Evolog && self.evolog_uses_preview_pane())
    }

    fn active_hscroll_mut(&mut self) -> Option<&mut u16> {
        match self.active_tab {
            Tab::Status if self.status_has_preview() => Some(&mut self.status_hscroll),
            Tab::Diff => Some(&mut self.diff_hscroll),
            Tab::Blame => Some(&mut self.blame_hscroll),
            Tab::Evolog if self.evolog_uses_preview_pane() => Some(&mut self.evolog_hscroll),
            Tab::Conflicts => Some(&mut self.conflict_hscroll),
            Tab::PullRequests if self.pr_detail_view == crate::model_remote::PrDetailView::Diff => {
                Some(&mut self.pr_diff_hscroll)
            }
            _ => None,
        }
    }

    pub(crate) fn scroll_code_left(&mut self) {
        if self.wrap_code {
            return;
        }
        if let Some(hscroll) = self.active_hscroll_mut() {
            *hscroll = hscroll.saturating_sub(HSCROLL_STEP);
        }
        if matches!(self.active_tab, Tab::Diff | Tab::Conflicts)
            && self.diff_layout == crate::config::DiffLayout::SideBySide
        {
            self.refresh_pane_search_on_content_change(self.active_tab);
        }
    }

    pub(crate) fn scroll_code_right(&mut self) {
        if self.wrap_code {
            return;
        }
        if let Some(hscroll) = self.active_hscroll_mut() {
            *hscroll = hscroll.saturating_add(HSCROLL_STEP);
        }
        if matches!(self.active_tab, Tab::Diff | Tab::Conflicts)
            && self.diff_layout == crate::config::DiffLayout::SideBySide
        {
            self.refresh_pane_search_on_content_change(self.active_tab);
        }
    }

    pub(crate) fn reset_code_hscroll(&mut self) {
        if let Some(hscroll) = self.active_hscroll_mut() {
            *hscroll = 0;
        }
        if matches!(self.active_tab, Tab::Diff | Tab::Conflicts)
            && self.diff_layout == crate::config::DiffLayout::SideBySide
        {
            self.refresh_pane_search_on_content_change(self.active_tab);
        }
    }

    pub(crate) fn toggle_wrap_code(&mut self) {
        self.wrap_code = !self.wrap_code;
        self.clear_cached_pane_scroll_bounds();
        self.resync_diff_scroll_after_wrap_toggle();
        self.resync_conflict_scroll_after_layout_change();
        if self.active_tab == Tab::Diff {
            self.refresh_pane_search_on_content_change(Tab::Diff);
        } else if self.active_tab == Tab::Status && self.status_has_preview() {
            self.refresh_pane_search_on_content_change(Tab::Status);
        } else if self.active_tab == Tab::Evolog && self.evolog_uses_preview_pane() {
            self.refresh_pane_search_on_content_change(Tab::Evolog);
        } else if self.active_tab == Tab::Conflicts {
            self.refresh_pane_search_on_content_change(Tab::Conflicts);
        } else if self.active_tab == Tab::Blame {
            self.ensure_blame_line_visible();
        } else if self.active_tab == Tab::PullRequests {
            self.refresh_pane_search_on_content_change(Tab::PullRequests);
        }
    }

    pub(crate) fn toggle_diff_layout(&mut self) {
        self.diff_layout = self.diff_layout.toggle();
        self.diff_hscroll = 0;
        self.conflict_hscroll = 0;
        self.pr_diff_hscroll = 0;
        self.clear_cached_pane_scroll_bounds();
        self.resync_diff_scroll_after_wrap_toggle();
        self.resync_conflict_scroll_after_layout_change();
        if matches!(
            self.active_tab,
            Tab::Diff | Tab::Conflicts | Tab::PullRequests
        ) {
            self.refresh_pane_search_on_content_change(self.active_tab);
        }
        let prefix = if self.active_tab == Tab::Conflicts {
            "conflict layout"
        } else {
            "diff layout"
        };
        self.set_info(format!("{prefix}: {}", self.diff_layout.label()));
    }

    /// Returns the currently selected blame line in the right pane, if any.
    pub fn selected_blame_line(&self) -> Option<&BlameLine> {
        self.blame.lines.get(self.blame_line_selected)
    }

    pub(crate) fn is_blame_right_focused(&self) -> bool {
        self.active_tab == Tab::Blame && self.focused_pane == PaneFocus::Right
    }

    pub(crate) fn move_blame_line_by(&mut self, delta: isize) {
        let len = self.blame.lines.len();
        if len == 0 {
            self.blame_line_selected = 0;
            self.blame_scroll = 0;
            return;
        }
        let max_idx = len - 1;
        let current = self.blame_line_selected.min(max_idx);
        let next = if delta >= 0 {
            current.saturating_add(delta as usize).min(max_idx)
        } else {
            current.saturating_sub(delta.unsigned_abs())
        };
        self.blame_line_selected = next;
        self.ensure_blame_line_visible();
    }

    pub(crate) fn half_page_blame_line_by(&mut self, delta: isize) {
        let len = self.blame.lines.len();
        if len == 0 {
            self.blame_line_selected = 0;
            self.blame_scroll = 0;
            return;
        }
        let scroll_delta = u16::try_from(delta.unsigned_abs()).unwrap_or(u16::MAX);
        if delta >= 0 {
            let max_scroll = self.max_pane_scroll(PaneFocus::Right);
            self.blame_scroll = self
                .blame_scroll
                .saturating_add(scroll_delta)
                .min(max_scroll);
        } else {
            let cached_max = self.cached_pane_max_scroll(PaneFocus::Right);
            let clamped = cached_max.map_or(self.blame_scroll, |max| self.blame_scroll.min(max));
            self.blame_scroll = clamped.saturating_sub(scroll_delta);
        }
        self.move_blame_line_by(delta);
    }

    pub(crate) fn jump_blame_line_top(&mut self) {
        self.blame_line_selected = 0;
        self.blame_scroll = 0;
    }

    pub(crate) fn jump_blame_line_bottom(&mut self) {
        let len = self.blame.lines.len();
        if len == 0 {
            self.blame_line_selected = 0;
            self.blame_scroll = 0;
            return;
        }
        self.blame_line_selected = len - 1;
        self.ensure_blame_line_visible();
    }

    pub(crate) fn ensure_blame_line_visible(&mut self) {
        let len = self.blame.lines.len();
        if len == 0 {
            self.blame_line_selected = 0;
            self.blame_scroll = 0;
            return;
        }
        let selected = self.blame_line_selected.min(len - 1);
        self.blame_line_selected = selected;
        let viewport = usize::from(self.viewport_height.get().max(1));
        let (line_start, line_end, max_scroll) = if self.wrap_code {
            let lines = crate::ui_blame::render_blame_lines(&self.blame, None, &self.theme);
            let width = self.diff_right_pane_inner_width();
            let prefix = selected.min(lines.len());
            let start = crate::ui_modals::wrapped_lines_rows(&lines[..prefix], width);
            let line_rows = lines.get(prefix).map_or(1, |line| {
                crate::ui_modals::wrapped_lines_rows(std::slice::from_ref(line), width).max(1)
            });
            let total = start.saturating_add(crate::ui_modals::wrapped_lines_rows(
                &lines[prefix..],
                width,
            ));
            let max_s = total.saturating_sub(viewport).min(usize::from(u16::MAX));
            (start, start.saturating_add(line_rows), max_s)
        } else {
            let max_s = usize::from(self.max_pane_scroll(PaneFocus::Right));
            (selected, selected.saturating_add(1), max_s)
        };
        let cur = usize::from(self.blame_scroll).min(max_scroll);
        let next_scroll = if line_start < cur {
            line_start.min(max_scroll)
        } else if line_end > cur.saturating_add(viewport) {
            line_end.saturating_sub(viewport).min(max_scroll)
        } else {
            cur
        };
        self.blame_scroll = u16::try_from(next_scroll).unwrap_or(u16::MAX);
    }

    pub(crate) fn activate_selected_blame(&mut self) {
        if self.focused_pane == PaneFocus::Left {
            if !self.blame.lines.is_empty() {
                self.focused_pane = PaneFocus::Right;
            }
            return;
        }
        if let Some(line) = self.selected_blame_line()
            && !line.revision.is_empty()
        {
            let rev_id = line.revision.clone();
            let label = format!("revision {}", crate::model::short_id(&rev_id, 12));
            self.active_tab = Tab::Diff;
            self.focused_pane = PaneFocus::Left;
            self.clear_cached_pane_scroll_bounds();
            self.request_diff(Some(rev_id), None, label);
        }
    }

    pub(crate) fn open_blame_for_selected_status(&mut self) {
        if self.active_tab == Tab::Status
            && let Some(change) = self.selected_status_change()
        {
            let path = change.path.clone();
            self.active_tab = Tab::Blame;
            self.focused_pane = PaneFocus::Left;
            self.blame_line_selected = 0;
            self.blame_scroll = 0;
            self.clear_cached_pane_scroll_bounds();
            self.request_blame(&path);
            if matches!(
                self.tab_states[Tab::Blame.index()],
                TabLoadState::Unloaded | TabLoadState::Dirty
            ) {
                self.blame_override_path = Some(path);
                self.refresh_tab(Tab::Blame);
            } else {
                let filtered = self.filtered_blame_file_indices();
                if let Some(pos) = filtered
                    .iter()
                    .position(|&raw_idx| self.files.files[raw_idx] == path)
                {
                    self.blame_file_selected = pos;
                }
            }
        }
    }

    pub(crate) fn open_evolog_for_selected_log(&mut self) {
        let rev_id = match self.active_tab {
            Tab::Log => self.selected_log_revision().map(|rev| rev.revision.clone()),
            Tab::Blame if self.focused_pane == PaneFocus::Right => self
                .selected_blame_line()
                .filter(|line| !line.revision.is_empty())
                .map(|line| line.revision.clone()),
            _ => None,
        };
        if let Some(rev_id) = rev_id {
            self.active_tab = Tab::Evolog;
            self.focused_pane = PaneFocus::Left;
            self.clear_cached_pane_scroll_bounds();
            self.request_evolog(&rev_id);
        }
    }

    pub(crate) fn jump_next_block(&mut self) {
        match self.active_tab {
            Tab::Diff => self.focus_next_diff_hunk(),
            Tab::Conflicts => self.jump_next_conflict_hunk(),
            _ => {}
        }
    }

    pub(crate) fn jump_prev_block(&mut self) {
        match self.active_tab {
            Tab::Diff => self.focus_prev_diff_hunk(),
            Tab::Conflicts => self.jump_prev_conflict_hunk(),
            _ => {}
        }
    }

    /// Returns whether the right pane of `tab` currently has focus.
    pub(crate) fn is_right_pane_focused(&self) -> bool {
        self.active_tab.is_split() && self.focused_pane == PaneFocus::Right
    }

    pub(crate) fn handle_filter_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter => {
                self.filter_editing = false;
            }
            KeyCode::Esc => {
                self.tab_filters[self.active_tab.index()].clear();
                self.filter_editing = false;
                self.on_filter_changed();
            }
            KeyCode::Backspace => {
                self.tab_filters[self.active_tab.index()].pop();
                self.on_filter_changed();
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.tab_filters[self.active_tab.index()].push(c);
                self.on_filter_changed();
            }
            _ => {}
        }
    }
}
