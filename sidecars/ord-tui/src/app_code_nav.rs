//! Horizontal scrolling, wrap toggling, and hunk/conflict block jump helpers
//! for code-centric panes (`Tab::Diff`, `Tab::Blame`, `Tab::Conflicts`).

use crossterm::event::KeyCode;

use crate::app::{App, Tab};

/// Horizontal scroll column step for `h`/`l` and `Left`/`Right` in code views.
const HSCROLL_STEP: u16 = 4;

impl App {
    /// Handles code-view navigation and display keys. Returns `true` when `code`
    /// was consumed.
    pub(crate) fn handle_code_nav_key(&mut self, code: KeyCode) -> bool {
        match code {
            KeyCode::Char('h') | KeyCode::Left
                if matches!(self.active_tab, Tab::Diff | Tab::Blame) =>
            {
                self.scroll_code_left();
                true
            }
            KeyCode::Char('l') | KeyCode::Right
                if matches!(self.active_tab, Tab::Diff | Tab::Blame) =>
            {
                self.scroll_code_right();
                true
            }
            KeyCode::Home if matches!(self.active_tab, Tab::Diff | Tab::Blame) => {
                self.reset_code_hscroll();
                true
            }
            KeyCode::Char('W') if matches!(self.active_tab, Tab::Diff | Tab::Blame) => {
                self.toggle_wrap_code();
                true
            }
            KeyCode::Char('}') if matches!(self.active_tab, Tab::Diff | Tab::Conflicts) => {
                self.jump_next_block();
                true
            }
            KeyCode::Char('{') if matches!(self.active_tab, Tab::Diff | Tab::Conflicts) => {
                self.jump_prev_block();
                true
            }
            _ => false,
        }
    }

    fn active_hscroll_mut(&mut self) -> Option<&mut u16> {
        match self.active_tab {
            Tab::Diff => Some(&mut self.diff_hscroll),
            Tab::Blame => Some(&mut self.blame_hscroll),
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
    }

    pub(crate) fn scroll_code_right(&mut self) {
        if self.wrap_code {
            return;
        }
        if let Some(hscroll) = self.active_hscroll_mut() {
            *hscroll = hscroll.saturating_add(HSCROLL_STEP);
        }
    }

    pub(crate) fn reset_code_hscroll(&mut self) {
        if let Some(hscroll) = self.active_hscroll_mut() {
            *hscroll = 0;
        }
    }

    pub(crate) fn toggle_wrap_code(&mut self) {
        self.wrap_code = !self.wrap_code;
    }

    fn active_block_offsets(&self) -> Vec<u16> {
        match self.active_tab {
            Tab::Diff => self
                .selected_diff_file()
                .and_then(|file| file.patch.as_deref())
                .map(crate::ui_diff::hunk_line_offsets)
                .unwrap_or_default(),
            Tab::Conflicts => self
                .conflict_preview
                .as_ref()
                .map(crate::ui_conflicts::conflict_block_offsets)
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn jump_next_block(&mut self) {
        let targets = self.active_block_offsets();
        let Some(&last) = targets.last() else {
            return;
        };
        match self.active_tab {
            Tab::Diff => {
                let cur = self.diff_scroll;
                self.diff_scroll = targets.iter().copied().find(|&t| t > cur).unwrap_or(last);
            }
            Tab::Conflicts => {
                let cur = self.conflict_scroll;
                self.conflict_scroll = targets.iter().copied().find(|&t| t > cur).unwrap_or(last);
            }
            _ => {}
        }
    }

    pub(crate) fn jump_prev_block(&mut self) {
        let targets = self.active_block_offsets();
        let Some(&first) = targets.first() else {
            return;
        };
        match self.active_tab {
            Tab::Diff => {
                let cur = self.diff_scroll;
                self.diff_scroll = targets.iter().copied().rfind(|&t| t < cur).unwrap_or(first);
            }
            Tab::Conflicts => {
                let cur = self.conflict_scroll;
                self.conflict_scroll = targets.iter().copied().rfind(|&t| t < cur).unwrap_or(first);
            }
            _ => {}
        }
    }
}
