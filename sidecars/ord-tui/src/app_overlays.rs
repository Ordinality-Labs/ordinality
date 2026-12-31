//! Overlay key handling (Help and Error Inspector) and error-history recording for [`App`].

use std::cell::Cell;

use crossterm::event::{KeyCode, KeyEvent};

use crate::app::{App, Banner, RecordedError, Tab, MAX_ERROR_HISTORY};
use crate::client::ClientError;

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
        match key.code {
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                self.show_help = false;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                Self::scroll_overlay_down(&mut self.help_scroll, &self.help_max_scroll, 1);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                Self::scroll_overlay_up(&mut self.help_scroll, &self.help_max_scroll, 1);
            }
            KeyCode::PageDown => {
                Self::scroll_overlay_down(&mut self.help_scroll, &self.help_max_scroll, 10);
            }
            KeyCode::PageUp => {
                Self::scroll_overlay_up(&mut self.help_scroll, &self.help_max_scroll, 10);
            }
            KeyCode::Char('g') => {
                self.help_scroll = 0;
            }
            KeyCode::Char('G') => {
                self.help_scroll = self.help_max_scroll.get().unwrap_or(u16::MAX);
            }
            _ => {}
        }
    }

    pub(crate) fn handle_error_inspector_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc | KeyCode::Char('E') | KeyCode::Char('q') => {
                self.show_error_inspector = false;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                Self::scroll_overlay_down(
                    &mut self.error_inspector_scroll,
                    &self.error_inspector_max_scroll,
                    1,
                );
            }
            KeyCode::Up | KeyCode::Char('k') => {
                Self::scroll_overlay_up(
                    &mut self.error_inspector_scroll,
                    &self.error_inspector_max_scroll,
                    1,
                );
            }
            KeyCode::PageDown => {
                Self::scroll_overlay_down(
                    &mut self.error_inspector_scroll,
                    &self.error_inspector_max_scroll,
                    10,
                );
            }
            KeyCode::PageUp => {
                Self::scroll_overlay_up(
                    &mut self.error_inspector_scroll,
                    &self.error_inspector_max_scroll,
                    10,
                );
            }
            KeyCode::Char('g') => {
                self.error_inspector_scroll = 0;
            }
            KeyCode::Char('G') => {
                self.error_inspector_scroll =
                    self.error_inspector_max_scroll.get().unwrap_or(u16::MAX);
            }
            _ => {}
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
