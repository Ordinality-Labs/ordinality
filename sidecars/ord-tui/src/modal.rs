//! Reusable modal state types for `ord-tui` prompts, pickers, and dry-run confirmations.

use std::time::Instant;

use crate::model::UndoPlanData;
use crate::worker::CancelSlot;

/// Active modal overlay blocking normal tab navigation until confirmed or canceled.
#[derive(Debug, Clone)]
pub enum ActiveModal {
    TextPrompt(TextPromptModal),
    Picker(PickerModal),
    Confirm(ConfirmModal),
    Loading(LoadingModal),
}

/// Non-blocking loading overlay shown while a modal CLI read, preview, or mutation runs.
#[derive(Debug, Clone)]
pub struct LoadingModal {
    pub title: String,
    pub message: String,
    /// When `Some`, pressing `Esc` cancels the request via `WorkerHandle::cancel_slot`.
    /// When `None`, the request is an active write mutation protected from `Esc` cancellation.
    pub cancel_slot: Option<CancelSlot>,
    pub started_at: Instant,
}

/// Single-line or multi-line text entry modal (save/describe messages, branch names, revsets, targets).
#[derive(Debug, Clone)]
pub struct TextPromptModal {
    pub title: String,
    pub prompt: String,
    pub input: String,
    /// UTF-8 character index (`0..=input.chars().count()`) of the editing cursor.
    pub cursor: usize,
    /// Enables multi-line editing (`Up`/`Down` navigation and `Shift+Enter`/`Ctrl+J` newlines).
    pub multiline: bool,
    pub hint: String,
    pub action: PromptAction,
}

impl TextPromptModal {
    /// Returns the total number of UTF-8 scalar values in `self.input`.
    pub fn char_len(&self) -> usize {
        self.input.chars().count()
    }

    fn clamp_cursor(&mut self) {
        self.cursor = self.cursor.min(self.char_len());
    }

    fn byte_index(&self, char_idx: usize) -> usize {
        self.input
            .char_indices()
            .nth(char_idx)
            .map_or(self.input.len(), |(idx, _)| idx)
    }

    fn line_bounds(&self, char_idx: usize) -> (usize, usize) {
        let clamped = char_idx.min(self.char_len());
        let chars: Vec<char> = self.input.chars().collect();
        let mut start = clamped;
        while start > 0 && chars[start - 1] != '\n' {
            start -= 1;
        }
        let mut end = clamped;
        while end < chars.len() && chars[end] != '\n' {
            end += 1;
        }
        (start, end)
    }

    /// Returns `(line_index, column_char_index)` for the current cursor position.
    pub fn cursor_line_col(&self) -> (usize, usize) {
        let clamped = self.cursor.min(self.char_len());
        let mut line = 0usize;
        let mut col = 0usize;
        for ch in self.input.chars().take(clamped) {
            if ch == '\n' {
                line += 1;
                col = 0;
            } else {
                col += 1;
            }
        }
        (line, col)
    }

    /// Inserts `ch` at the current UTF-8 character cursor position and advances the cursor.
    pub fn insert_char(&mut self, ch: char) {
        self.clamp_cursor();
        let byte_idx = self.byte_index(self.cursor);
        self.input.insert(byte_idx, ch);
        self.cursor += 1;
    }

    /// Deletes the character immediately before the cursor (`Backspace`).
    pub fn backspace(&mut self) {
        self.clamp_cursor();
        if self.cursor == 0 {
            return;
        }
        self.cursor -= 1;
        let byte_idx = self.byte_index(self.cursor);
        self.input.remove(byte_idx);
    }

    /// Deletes the character at the cursor (`Delete`).
    pub fn delete(&mut self) {
        self.clamp_cursor();
        if self.cursor >= self.char_len() {
            return;
        }
        let byte_idx = self.byte_index(self.cursor);
        self.input.remove(byte_idx);
    }

    /// Moves the cursor one UTF-8 character left.
    pub fn move_left(&mut self) {
        self.clamp_cursor();
        self.cursor = self.cursor.saturating_sub(1);
    }

    /// Moves the cursor one UTF-8 character right.
    pub fn move_right(&mut self) {
        self.clamp_cursor();
        if self.cursor < self.char_len() {
            self.cursor += 1;
        }
    }

    /// Moves the cursor to the start of the current line (`Home` / `Ctrl+A`).
    pub fn move_home(&mut self) {
        self.clamp_cursor();
        if self.multiline {
            let (start, _) = self.line_bounds(self.cursor);
            self.cursor = start;
        } else {
            self.cursor = 0;
        }
    }

    /// Moves the cursor to the end of the current line (`End` / `Ctrl+E`).
    pub fn move_end(&mut self) {
        self.clamp_cursor();
        if self.multiline {
            let (_, end) = self.line_bounds(self.cursor);
            self.cursor = end;
        } else {
            self.cursor = self.char_len();
        }
    }

    /// Moves the cursor up one line in multi-line mode, preserving column where possible.
    pub fn move_up(&mut self) {
        if !self.multiline {
            return;
        }
        self.clamp_cursor();
        let (cur_start, _) = self.line_bounds(self.cursor);
        if cur_start == 0 {
            return;
        }
        let col = self.cursor - cur_start;
        let prev_end = cur_start - 1;
        let (prev_start, _) = self.line_bounds(prev_end);
        let prev_len = prev_end - prev_start;
        self.cursor = prev_start + col.min(prev_len);
    }

    /// Moves the cursor down one line in multi-line mode, preserving column where possible.
    pub fn move_down(&mut self) {
        if !self.multiline {
            return;
        }
        self.clamp_cursor();
        let total = self.char_len();
        let (cur_start, cur_end) = self.line_bounds(self.cursor);
        if cur_end >= total {
            return;
        }
        let col = self.cursor - cur_start;
        let next_start = cur_end + 1;
        let (_, next_end) = self.line_bounds(next_start);
        let next_len = next_end - next_start;
        self.cursor = next_start + col.min(next_len);
    }

    /// Deletes the word immediately before the cursor (`Ctrl+W`).
    pub fn delete_word_backward(&mut self) {
        self.clamp_cursor();
        if self.cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.input.chars().collect();
        let mut new_cursor = self.cursor;
        if chars[new_cursor - 1] == '\n' {
            new_cursor -= 1;
        } else {
            while new_cursor > 0 && matches!(chars[new_cursor - 1], ' ' | '\t') {
                new_cursor -= 1;
            }
            while new_cursor > 0 && !matches!(chars[new_cursor - 1], ' ' | '\t' | '\n') {
                new_cursor -= 1;
            }
        }
        let start_byte = self.byte_index(new_cursor);
        let end_byte = self.byte_index(self.cursor);
        self.input.replace_range(start_byte..end_byte, "");
        self.cursor = new_cursor;
    }

    /// Deletes from the start of the current line up to the cursor (`Ctrl+U`).
    pub fn delete_to_line_start(&mut self) {
        self.clamp_cursor();
        let line_start = if self.multiline {
            self.line_bounds(self.cursor).0
        } else {
            0
        };
        if self.cursor <= line_start {
            return;
        }
        let start_byte = self.byte_index(line_start);
        let end_byte = self.byte_index(self.cursor);
        self.input.replace_range(start_byte..end_byte, "");
        self.cursor = line_start;
    }
}

/// Action executed when a [`TextPromptModal`] is submitted via `Enter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptAction {
    Save,
    Describe { revision: Option<String> },
    BranchCreate { revision: Option<String> },
    LogRevset,
    SquashDest { source: String },
    RebaseDest { revision: String },
}

/// Single selectable option inside a [`PickerModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerItem {
    pub label: String,
    pub detail: String,
    pub value: String,
}

/// Selectable list picker modal (branches, dirty-switch strategies, conflict sides).
#[derive(Debug, Clone)]
pub struct PickerModal {
    pub title: String,
    pub subtitle: String,
    pub items: Vec<PickerItem>,
    pub selected: usize,
    pub action: PickerAction,
}

impl PickerModal {
    pub fn move_down(&mut self) {
        if self.selected + 1 < self.items.len() {
            self.selected += 1;
        }
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn selected_item(&self) -> Option<&PickerItem> {
        self.items.get(self.selected)
    }
}

/// Action executed when an item in a [`PickerModal`] is chosen via `Enter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerAction {
    SwitchBranch,
    SwitchDirtyStrategy { target: String },
    DeleteBranch,
    ResolveTakeSide { path: String },
}

/// Dry-run confirmation preview modal before applying destructive or history-rewriting mutations.
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub title: String,
    pub header: String,
    pub lines: Vec<String>,
    pub confirm_prompt: String,
    pub scroll: u16,
    pub action: ConfirmAction,
}

impl ConfirmModal {
    pub fn scroll_down(&mut self, amount: u16) {
        let max_scroll = u16::try_from(self.lines.len().saturating_sub(1)).unwrap_or(u16::MAX);
        self.scroll = self.scroll.saturating_add(amount).min(max_scroll);
    }

    pub fn scroll_up(&mut self, amount: u16) {
        self.scroll = self.scroll.saturating_sub(amount);
    }
}

/// Concrete mutation executed when a [`ConfirmModal`] is confirmed via `y`/`Y`.
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    AgentUndo {
        run_id: String,
        plan: UndoPlanData,
    },
    Restore {
        path: String,
    },
    Switch {
        target: String,
        carry: bool,
        discard: bool,
    },
    BranchDelete {
        name: String,
    },
    Squash {
        source: String,
        into: String,
    },
    Rebase {
        revision: String,
        destination: String,
    },
    Abandon {
        revision: String,
    },
    Undo,
    Redo,
    ResolveTake {
        path: String,
        side: String,
    },
    ResolveMarkResolved {
        path: String,
    },
}
