//! Overlay key handling (Help and Error Inspector) and error-history recording for [`App`].

use std::cell::Cell;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Banner, RecordedError, Tab, MAX_ERROR_HISTORY};
use crate::client::ClientError;
use crate::keymap::Action;
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal};

impl App {
    /// Records a failure into the bounded in-memory error history (`MAX_ERROR_HISTORY`).
    pub fn record_error(&mut self, tab: Tab, message: impl Into<String>, hint: Option<String>) {
        if self.error_history.len() >= MAX_ERROR_HISTORY {
            self.error_history.pop_front();
        }
        self.error_history.push_back(RecordedError {
            tab,
            message: message.into(),
            hint,
        });
    }

    pub(crate) fn is_fatal_error(err: &ClientError) -> bool {
        matches!(
            err.kind(),
            "no_repository"
                | "not_a_repository"
                | "spawn_failed"
                | "repo_corrupt"
                | "unsupported_format"
        )
    }

    pub(crate) fn set_active_error(&mut self, err: &ClientError) {
        self.set_error(self.active_tab, err);
    }

    pub(crate) fn set_error(&mut self, tab: Tab, err: &ClientError) {
        self.pane_error_counts[tab.index()] = self.pane_error_counts[tab.index()].saturating_add(1);
        let message = err.to_string();
        let hint = err.hint().map(str::to_owned);
        self.record_error(tab, message.clone(), hint.clone());
        if self.fatal_error_locked {
            return;
        }
        self.banner = Some(Banner {
            is_error: true,
            message,
            hint,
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

    pub(crate) fn open_help_overlay(&mut self) {
        self.show_help = true;
        self.help_scroll = 0;
        self.help_max_scroll.set(None);
    }

    pub(crate) fn open_error_inspector(&mut self) {
        self.show_error_inspector = true;
        self.error_inspector_scroll = 0;
        self.error_inspector_max_scroll.set(None);
    }

    pub(crate) fn handle_help_key(&mut self, key: KeyEvent) {
        if Self::handle_scrollable_overlay_key(
            &self.keymap,
            key,
            Action::Help,
            &mut self.help_scroll,
            &self.help_max_scroll,
        ) {
            self.show_help = false;
        }
    }

    pub(crate) fn handle_error_inspector_key(&mut self, key: KeyEvent) {
        if Self::handle_scrollable_overlay_key(
            &self.keymap,
            key,
            Action::ErrorInspector,
            &mut self.error_inspector_scroll,
            &self.error_inspector_max_scroll,
        ) {
            self.show_error_inspector = false;
        }
    }

    /// Returns `true` if the overlay should close.
    fn handle_scrollable_overlay_key(
        keymap: &crate::keymap::Keymap,
        key: KeyEvent,
        toggle_action: Action,
        scroll: &mut u16,
        max_scroll: &Cell<Option<u16>>,
    ) -> bool {
        if keymap.matches_action(key, Action::CancelOrClear)
            || keymap.matches_action(key, toggle_action)
            || keymap.matches_action(key, Action::Quit)
        {
            return true;
        }
        if keymap.matches_action(key, Action::MoveDown) {
            Self::scroll_overlay_down(scroll, max_scroll, 1);
            return false;
        }
        if keymap.matches_action(key, Action::MoveUp) {
            Self::scroll_overlay_up(scroll, max_scroll, 1);
            return false;
        }
        if keymap.matches_action(key, Action::PageDown) {
            Self::scroll_overlay_down(scroll, max_scroll, 10);
            return false;
        }
        if keymap.matches_action(key, Action::PageUp) {
            Self::scroll_overlay_up(scroll, max_scroll, 10);
            return false;
        }
        if keymap.matches_action(key, Action::HalfPageDown) {
            Self::scroll_overlay_down(scroll, max_scroll, 5);
            return false;
        }
        if keymap.matches_action(key, Action::HalfPageUp) {
            Self::scroll_overlay_up(scroll, max_scroll, 5);
            return false;
        }
        if keymap.matches_action(key, Action::JumpTop) {
            *scroll = 0;
            return false;
        }
        if keymap.matches_action(key, Action::JumpBottom) {
            *scroll = max_scroll.get().unwrap_or(u16::MAX);
            return false;
        }
        match key.code {
            KeyCode::Esc => true,
            KeyCode::Down => {
                Self::scroll_overlay_down(scroll, max_scroll, 1);
                false
            }
            KeyCode::Up => {
                Self::scroll_overlay_up(scroll, max_scroll, 1);
                false
            }
            KeyCode::PageDown => {
                Self::scroll_overlay_down(scroll, max_scroll, 10);
                false
            }
            KeyCode::PageUp => {
                Self::scroll_overlay_up(scroll, max_scroll, 10);
                false
            }
            _ => false,
        }
    }

    pub(crate) fn handle_confirm_key(&mut self, mut confirm: ConfirmModal, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let max_scroll = self.confirm_max_scroll.get();
        if !ctrl && !alt && matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
            self.confirm_max_scroll.set(None);
            self.execute_confirm_modal(confirm);
        } else if (!ctrl && !alt && matches!(key.code, KeyCode::Char('n') | KeyCode::Char('N')))
            || self.keymap.matches_action(key, Action::CancelOrClear)
            || self.keymap.matches_action(key, Action::Quit)
        {
            self.confirm_max_scroll.set(None);
            self.set_info("canceled (no repository changes made)");
        } else if !ctrl
            && !alt
            && matches!(key.code, KeyCode::Char('d') | KeyCode::Char('D'))
            && let ConfirmAction::OpRestore { op_id } = confirm.action
        {
            self.confirm_max_scroll.set(None);
            self.open_op_diff_to_current(op_id);
        } else if self.keymap.matches_action(key, Action::MoveDown) {
            confirm.scroll_down(1, max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::MoveUp) {
            confirm.scroll_up(1, max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::PageDown) {
            confirm.scroll_down(10, max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::PageUp) {
            confirm.scroll_up(10, max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::HalfPageDown) {
            confirm.scroll_down(5, max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::HalfPageUp) {
            confirm.scroll_up(5, max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::JumpTop) {
            confirm.jump_top();
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else if self.keymap.matches_action(key, Action::JumpBottom) {
            confirm.jump_bottom(max_scroll);
            self.modal = Some(ActiveModal::Confirm(confirm));
        } else {
            match key.code {
                KeyCode::Esc => {
                    self.confirm_max_scroll.set(None);
                    self.set_info("canceled (no repository changes made)");
                }
                KeyCode::Down => {
                    confirm.scroll_down(1, max_scroll);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::Up => {
                    confirm.scroll_up(1, max_scroll);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::PageDown => {
                    confirm.scroll_down(10, max_scroll);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::PageUp => {
                    confirm.scroll_up(10, max_scroll);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                _ => {
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
            }
        }
    }

    fn scroll_overlay_down(scroll: &mut u16, max_scroll: &Cell<Option<u16>>, amount: u16) {
        let next = scroll.saturating_add(amount);
        *scroll = match max_scroll.get() {
            Some(max) => next.min(max),
            None => next,
        };
    }

    fn scroll_overlay_up(scroll: &mut u16, max_scroll: &Cell<Option<u16>>, amount: u16) {
        let clamped = match max_scroll.get() {
            Some(max) => (*scroll).min(max),
            None => *scroll,
        };
        *scroll = clamped.saturating_sub(amount);
    }
}
