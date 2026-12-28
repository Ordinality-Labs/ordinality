//! Reusable modal state types for `ord-tui` prompts, pickers, and dry-run confirmations.

use crate::model::UndoPlanData;

/// Active modal overlay blocking normal tab navigation until confirmed or canceled.
#[derive(Debug, Clone)]
pub enum ActiveModal {
    TextPrompt(TextPromptModal),
    Picker(PickerModal),
    Confirm(ConfirmModal),
}

/// Single-line text entry modal (save/describe messages, branch names, revset filters, targets).
#[derive(Debug, Clone)]
pub struct TextPromptModal {
    pub title: String,
    pub prompt: String,
    pub input: String,
    pub hint: String,
    pub action: PromptAction,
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
    pub action: ConfirmAction,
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
    ResolveMarkResolved {
        path: String,
    },
}
