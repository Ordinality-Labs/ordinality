//! Reusable modal state types for `ord-tui` prompts, pickers, and dry-run confirmations.

use crate::client_ext::SplitOptions;
use crate::command_palette::CommandPaletteModal;
use crate::model::UndoPlanData;
use crate::model_remote::{PrMergeParams, PrReplyParams, PrResolveThreadParams, PrReviewParams};
use crate::worker::{CancelSlot, RequestId};

/// Active modal overlay blocking normal tab navigation until confirmed or canceled.
#[derive(Debug, Clone)]
pub enum ActiveModal {
    Loading(LoadingModal),
    TextPrompt(TextPromptModal),
    Picker(PickerModal),
    Confirm(ConfirmModal),
    CommandPalette(CommandPaletteModal),
    Output(OutputModal),
}

/// Scrollable read-only text output modal (used for `agent compare` and `output = "modal"` commands).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputModal {
    pub title: String,
    pub header: String,
    pub lines: Vec<String>,
    pub scroll: u16,
}

impl OutputModal {
    pub fn scroll_down(&mut self, amount: u16, max_scroll: Option<u16>) {
        let max = max_scroll.unwrap_or_else(|| {
            u16::try_from(self.lines.len().saturating_sub(1)).unwrap_or(u16::MAX)
        });
        self.scroll = self.scroll.saturating_add(amount).min(max);
    }

    pub fn scroll_up(&mut self, amount: u16, max_scroll: Option<u16>) {
        let clamped = match max_scroll {
            Some(max) => self.scroll.min(max),
            None => self.scroll,
        };
        self.scroll = clamped.saturating_sub(amount);
    }

    pub fn jump_top(&mut self) {
        self.scroll = 0;
    }

    pub fn jump_bottom(&mut self, max_scroll: Option<u16>) {
        self.scroll = max_scroll.unwrap_or_else(|| {
            u16::try_from(self.lines.len().saturating_sub(1)).unwrap_or(u16::MAX)
        });
    }
}

/// Non-blocking loading overlay shown while a modal read, dry-run preview, or write mutation runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadingModal {
    pub title: String,
    pub message: String,
    pub request_id: RequestId,
    /// `Some(slot)` for cancellable reads/previews (`Esc` cancels); `None` for active writes.
    pub cancel_slot: Option<CancelSlot>,
}

/// Text entry modal supporting UTF-8 cursor navigation and optional multi-line editing.
#[derive(Debug, Clone)]
pub struct TextPromptModal {
    pub title: String,
    pub prompt: String,
    pub input: String,
    /// UTF-8 character index (`0..=input.chars().count()`) of the editing cursor.
    pub cursor: usize,
    /// When `true`, allows `Up`/`Down` line navigation and `Shift+Enter`/`Ctrl+J` newlines.
    pub multiline: bool,
    pub hint: String,
    pub action: PromptAction,
}

impl TextPromptModal {
    /// Creates a new [`TextPromptModal`] with the cursor placed at the end of `input`.
    pub fn new(
        title: impl Into<String>,
        prompt: impl Into<String>,
        input: impl Into<String>,
        hint: impl Into<String>,
        action: PromptAction,
        multiline: bool,
    ) -> Self {
        let input = input.into();
        let cursor = input.chars().count();
        Self {
            title: title.into(),
            prompt: prompt.into(),
            input,
            cursor,
            multiline,
            hint: hint.into(),
            action,
        }
    }

    fn char_len(&self) -> usize {
        self.input.chars().count()
    }

    fn clamped_cursor(&self) -> usize {
        self.cursor.min(self.char_len())
    }

    fn byte_index_for_char(&self, char_idx: usize) -> usize {
        self.input
            .char_indices()
            .nth(char_idx)
            .map(|(byte_idx, _)| byte_idx)
            .unwrap_or(self.input.len())
    }

    /// Inserts `ch` at the current UTF-8 character cursor position and advances the cursor.
    pub fn insert_char(&mut self, ch: char) {
        let cursor = self.clamped_cursor();
        let byte_idx = self.byte_index_for_char(cursor);
        self.input.insert(byte_idx, ch);
        self.cursor = cursor + 1;
    }

    /// Deletes the character immediately before the cursor (`Backspace`).
    pub fn backspace(&mut self) {
        let cursor = self.clamped_cursor();
        if cursor == 0 {
            self.cursor = 0;
            return;
        }
        let start = self.byte_index_for_char(cursor - 1);
        let end = self.byte_index_for_char(cursor);
        self.input.replace_range(start..end, "");
        self.cursor = cursor - 1;
    }

    /// Deletes the character at the cursor (`Delete`).
    pub fn delete(&mut self) {
        let cursor = self.clamped_cursor();
        let len = self.char_len();
        self.cursor = cursor;
        if cursor >= len {
            return;
        }
        let start = self.byte_index_for_char(cursor);
        let end = self.byte_index_for_char(cursor + 1);
        self.input.replace_range(start..end, "");
    }

    /// Moves the cursor one character to the left.
    pub fn move_left(&mut self) {
        self.cursor = self.clamped_cursor().saturating_sub(1);
    }

    /// Moves the cursor one character to the right.
    pub fn move_right(&mut self) {
        let len = self.char_len();
        self.cursor = (self.clamped_cursor() + 1).min(len);
    }

    /// Moves the cursor to the start of the current line (or start of input in single-line mode).
    pub fn move_home(&mut self) {
        let cursor = self.clamped_cursor();
        if !self.multiline {
            self.cursor = 0;
            return;
        }
        self.cursor = self.current_line_start(cursor);
    }

    /// Moves the cursor to the end of the current line (or end of input in single-line mode).
    pub fn move_end(&mut self) {
        let cursor = self.clamped_cursor();
        if !self.multiline {
            self.cursor = self.char_len();
            return;
        }
        self.cursor = self.current_line_end(cursor);
    }

    /// Moves the cursor up one line in multi-line mode, preserving column where possible.
    pub fn move_up(&mut self) {
        let cursor = self.clamped_cursor();
        let line_start = self.current_line_start(cursor);
        if line_start == 0 {
            self.cursor = cursor;
            return;
        }
        let col = cursor - line_start;
        let prev_line_end = line_start - 1; // index of '\n'
        let prev_line_start = self.current_line_start(prev_line_end);
        let prev_line_len = prev_line_end - prev_line_start;
        self.cursor = prev_line_start + col.min(prev_line_len);
    }

    /// Moves the cursor down one line in multi-line mode, preserving column where possible.
    pub fn move_down(&mut self) {
        let cursor = self.clamped_cursor();
        let len = self.char_len();
        let line_start = self.current_line_start(cursor);
        let line_end = self.current_line_end(cursor);
        if line_end >= len {
            self.cursor = cursor;
            return;
        }
        let col = cursor - line_start;
        let next_line_start = line_end + 1;
        let next_line_end = self.current_line_end(next_line_start);
        let next_line_len = next_line_end - next_line_start;
        self.cursor = next_line_start + col.min(next_line_len);
    }

    /// Deletes the previous word before the cursor (`Ctrl+W`).
    pub fn delete_word_backward(&mut self) {
        let cursor = self.clamped_cursor();
        if cursor == 0 {
            self.cursor = 0;
            return;
        }
        let chars: Vec<char> = self.input.chars().take(cursor).collect();
        let mut new_cursor = cursor;
        if chars[new_cursor - 1] == '\n' {
            new_cursor -= 1;
        } else {
            while new_cursor > 0 && matches!(chars[new_cursor - 1], ' ' | '\t') {
                new_cursor -= 1;
            }
            while new_cursor > 0 && !chars[new_cursor - 1].is_whitespace() {
                new_cursor -= 1;
            }
        }
        let start = self.byte_index_for_char(new_cursor);
        let end = self.byte_index_for_char(cursor);
        self.input.replace_range(start..end, "");
        self.cursor = new_cursor;
    }

    /// Deletes from the start of the current line up to the cursor (`Ctrl+U`).
    pub fn delete_to_line_start(&mut self) {
        let cursor = self.clamped_cursor();
        let line_start = if self.multiline {
            self.current_line_start(cursor)
        } else {
            0
        };
        if cursor <= line_start {
            self.cursor = cursor;
            return;
        }
        let start = self.byte_index_for_char(line_start);
        let end = self.byte_index_for_char(cursor);
        self.input.replace_range(start..end, "");
        self.cursor = line_start;
    }

    /// Returns the 0-based `(line_index, column_char_index)` of the cursor.
    pub fn cursor_line_col(&self) -> (usize, usize) {
        let cursor = self.clamped_cursor();
        let mut line = 0usize;
        let mut col = 0usize;
        for ch in self.input.chars().take(cursor) {
            if ch == '\n' {
                line += 1;
                col = 0;
            } else {
                col += 1;
            }
        }
        (line, col)
    }

    fn current_line_start(&self, cursor: usize) -> usize {
        let mut line_start = 0usize;
        for (idx, ch) in self.input.chars().take(cursor).enumerate() {
            if ch == '\n' {
                line_start = idx + 1;
            }
        }
        line_start
    }

    fn current_line_end(&self, cursor: usize) -> usize {
        let mut idx = cursor;
        for ch in self.input.chars().skip(cursor) {
            if ch == '\n' {
                return idx;
            }
            idx += 1;
        }
        idx
    }
}

/// Action executed when a [`TextPromptModal`] is submitted via `Enter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptAction {
    Save,
    Describe {
        revision: Option<String>,
    },
    BranchCreate {
        revision: Option<String>,
    },
    LogRevset,
    SquashDest {
        source: String,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    },
    RebaseDest {
        revision: String,
    },
    CompareDest {
        from: String,
    },
    MergeRevsets,
    SplitPaths {
        revision: String,
    },
    StashPushMessage,
    PrCreateTitle {
        stack: bool,
        draft: bool,
    },
    PrReviewBody {
        number: u64,
        action: String,
    },
    PrReplyBody {
        number: u64,
        thread_id: String,
    },
    AdHocCommand,
    CustomCommandPrompt {
        command_id: String,
    },
    AgentCheckpoint,
    WorkspaceAdd,
    WorkspaceRename {
        old_name: String,
    },
}

/// Single selectable option inside a [`PickerModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerItem {
    pub label: String,
    pub detail: String,
    pub value: String,
}

/// Selectable list picker modal with toggleable incremental filtering (branches, dirty-switch
/// strategies, conflict sides, theme presets, commands).
#[derive(Debug, Clone)]
pub struct PickerModal {
    pub title: String,
    pub subtitle: String,
    pub items: Vec<PickerItem>,
    pub query: String,
    /// Whether the picker is currently in explicit filter input mode.
    pub filter_active: bool,
    /// Indices into `items` matching `query`, ordered by relevance.
    pub filtered: Vec<usize>,
    /// Selected index into `filtered`.
    pub selected: usize,
    pub action: PickerAction,
}

impl PickerModal {
    /// Creates a new [`PickerModal`] with an empty filter query, browsing mode, and all items visible.
    pub fn new(
        title: impl Into<String>,
        subtitle: impl Into<String>,
        items: Vec<PickerItem>,
        action: PickerAction,
    ) -> Self {
        let filtered: Vec<usize> = (0..items.len()).collect();
        Self {
            title: title.into(),
            subtitle: subtitle.into(),
            items,
            query: String::new(),
            filter_active: false,
            filtered,
            selected: 0,
            action,
        }
    }

    /// Sets the initial selected index (clamped to the visible filtered list).
    pub fn with_selected(mut self, selected: usize) -> Self {
        if self.filtered.is_empty() {
            self.selected = 0;
        } else {
            self.selected = selected.min(self.filtered.len() - 1);
        }
        self
    }

    pub fn filter_query(&self) -> &str {
        &self.query
    }

    pub fn start_filter(&mut self) {
        self.filter_active = true;
    }

    pub fn stop_filter(&mut self) {
        self.filter_active = false;
    }

    pub fn move_down(&mut self) {
        if self.selected + 1 < self.filtered.len() {
            self.selected += 1;
        }
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn page_down(&mut self, amount: usize) {
        if self.filtered.is_empty() {
            self.selected = 0;
            return;
        }
        let max_idx = self.filtered.len() - 1;
        self.selected = self.selected.saturating_add(amount).min(max_idx);
    }

    pub fn page_up(&mut self, amount: usize) {
        self.selected = self.selected.saturating_sub(amount);
    }

    pub fn jump_top(&mut self) {
        self.selected = 0;
    }

    pub fn jump_bottom(&mut self) {
        if self.filtered.is_empty() {
            self.selected = 0;
        } else {
            self.selected = self.filtered.len() - 1;
        }
    }

    pub fn selected_item(&self) -> Option<&PickerItem> {
        let idx = *self.filtered.get(self.selected)?;
        self.items.get(idx)
    }

    pub fn insert_char(&mut self, ch: char) {
        self.query.push(ch);
        self.refilter();
    }

    pub fn backspace(&mut self) {
        self.query.pop();
        self.refilter();
    }

    pub fn delete_word_backward(&mut self) {
        while self
            .query
            .chars()
            .last()
            .is_some_and(|c| matches!(c, ' ' | '\t'))
        {
            self.query.pop();
        }
        while self
            .query
            .chars()
            .last()
            .is_some_and(|c| !c.is_whitespace())
        {
            self.query.pop();
        }
        self.refilter();
    }

    pub fn clear_query(&mut self) {
        self.query.clear();
        self.refilter();
    }

    pub fn refilter(&mut self) {
        let q = self.query.trim();
        if q.is_empty() {
            self.filtered = (0..self.items.len()).collect();
            self.selected = 0;
            return;
        }
        let mut scored: Vec<(i32, usize)> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| score_picker_item(item, q).map(|score| (score, idx)))
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        self.filtered = scored.into_iter().map(|(_, idx)| idx).collect();
        self.selected = 0;
    }
}

fn substring_or_subsequence_score(haystack: &str, query: &str, weight: i32) -> Option<i32> {
    let h_lower = haystack.to_ascii_lowercase();
    let q_lower = query.to_ascii_lowercase();
    if let Some(pos) = h_lower.find(&q_lower) {
        let prefix_bonus = if pos == 0 { 40 } else { 0 };
        let len_penalty = i32::try_from(h_lower.len().min(60)).unwrap_or(60) / 4;
        return Some(200 + weight + prefix_bonus - len_penalty);
    }
    crate::command_palette::fuzzy_score(haystack, query).map(|s| s + weight)
}

fn score_picker_item(item: &PickerItem, query: &str) -> Option<i32> {
    let label_score = substring_or_subsequence_score(&item.label, query, 40);
    let value_score = substring_or_subsequence_score(&item.value, query, 20);
    let detail_score = substring_or_subsequence_score(&item.detail, query, 0);
    let visible_score = if item.detail.is_empty() {
        None
    } else {
        let visible = format!("{} {}", item.label, item.detail);
        crate::command_palette::fuzzy_score(&visible, query)
    };
    [label_score, value_score, detail_score, visible_score]
        .into_iter()
        .flatten()
        .max()
}

/// Action executed when an item in a [`PickerModal`] is chosen via `Enter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerAction {
    SwitchBranch,
    SwitchDirtyStrategy { target: String },
    DeleteBranch,
    ResolveTakeSide { path: String, hunk: Option<usize> },
    GitMenu,
    StashMenu,
    StashSelect { op: String },
    CleanMode,
    PullMode,
    PushMode,
    PrCreateMode,
    PrReviewVerdict { number: u64 },
    PrMergeMode { number: u64 },
    AgentRollbackTarget { run_id: String },
    AgentCompareSelect { first_run: String },
    RunCommand,
    SelectTheme,
    SelectLogRevset,
    LogJumpRef,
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
    pub fn scroll_down(&mut self, amount: u16, max_scroll: Option<u16>) {
        let max = max_scroll.unwrap_or_else(|| {
            u16::try_from(self.lines.len().saturating_sub(1)).unwrap_or(u16::MAX)
        });
        self.scroll = self.scroll.saturating_add(amount).min(max);
    }

    pub fn scroll_up(&mut self, amount: u16, max_scroll: Option<u16>) {
        let clamped = match max_scroll {
            Some(max) => self.scroll.min(max),
            None => self.scroll,
        };
        self.scroll = clamped.saturating_sub(amount);
    }

    pub fn jump_top(&mut self) {
        self.scroll = 0;
    }

    pub fn jump_bottom(&mut self, max_scroll: Option<u16>) {
        self.scroll = max_scroll.unwrap_or_else(|| {
            u16::try_from(self.lines.len().saturating_sub(1)).unwrap_or(u16::MAX)
        });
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
        path: Option<String>,
        hunks: Vec<String>,
        expected_tree: Option<String>,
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
        hunks: Vec<String>,
        expected_tree: Option<String>,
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
    OpRestore {
        op_id: String,
    },
    ResolveTake {
        path: String,
        side: String,
        hunk: Option<usize>,
    },
    ResolveMarkResolved {
        path: String,
    },
    GitColocate,
    Merge {
        revsets: Vec<String>,
    },
    Split {
        options: SplitOptions,
    },
    Revert {
        revsets: Vec<String>,
    },
    Clean {
        ignored: bool,
    },
    StashPop {
        target: String,
    },
    StashApply {
        target: String,
    },
    StashDrop {
        target: String,
    },
    Pull {
        stack: bool,
    },
    GitPush {
        force_with_lease: bool,
    },
    PrSync,
    PrCreate {
        title: Option<String>,
        stack: bool,
        draft: bool,
        push: bool,
    },
    PrCheckout {
        number: u64,
    },
    PrReady {
        number: u64,
        undo: bool,
    },
    PrReview(PrReviewParams),
    PrReply(PrReplyParams),
    PrResolveThread(PrResolveThreadParams),
    PrMerge(PrMergeParams),
    AgentClose {
        run_id: String,
        snapshot: bool,
    },
    AgentRollback {
        run_id: String,
        checkpoint: Option<String>,
        to_start: bool,
    },
    AgentPromote {
        run_id: String,
        save: bool,
        message: Option<String>,
    },
    WorkspaceAdd {
        path: String,
        name: Option<String>,
        revision: Option<String>,
    },
    WorkspaceRename {
        old_name: String,
        new_name: String,
    },
    WorkspaceRemove {
        name: String,
        force: bool,
    },
    WorkspaceForget {
        name: String,
    },
    WorkspacePrune,
    WorkspaceUpdateStale,
}
