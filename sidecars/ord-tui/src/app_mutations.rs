//! Contextual daily VCS mutation workflows and modal interaction handlers for [`App`].

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Tab, TabLoadState};
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model::short_id;
use crate::worker::{BranchPickerPurpose, CancelSlot, RequestKind};

impl App {
    /// Routes a keyboard event to the active modal overlay.
    pub(crate) fn handle_modal_key(&mut self, key: KeyEvent) {
        let Some(modal) = self.modal.take() else {
            return;
        };
        match modal {
            ActiveModal::Loading(loading) => match key.code {
                KeyCode::Esc => {
                    if let Some(slot) = loading.cancel_slot {
                        self.worker.cancel_slot(slot);
                        self.active_modal_read_req = None;
                        if slot == CancelSlot::UndoDryRun {
                            self.latest_undo_dry_run_req = None;
                        }
                        self.set_info("canceled (no repository changes made)");
                    } else {
                        self.modal = Some(ActiveModal::Loading(loading));
                        self.set_info("write mutation in progress (Esc disabled; Ctrl+C to quit)");
                    }
                }
                _ => {
                    self.modal = Some(ActiveModal::Loading(loading));
                }
            },
            ActiveModal::TextPrompt(mut prompt) => {
                if key.modifiers.contains(KeyModifiers::CONTROL) {
                    match key.code {
                        KeyCode::Char('a') | KeyCode::Char('A') => prompt.move_home(),
                        KeyCode::Char('e') | KeyCode::Char('E') => prompt.move_end(),
                        KeyCode::Char('w') | KeyCode::Char('W') => prompt.delete_word_backward(),
                        KeyCode::Char('u') | KeyCode::Char('U') => prompt.delete_to_line_start(),
                        KeyCode::Char('j') | KeyCode::Char('J') if prompt.multiline => {
                            prompt.insert_char('\n');
                        }
                        _ => {}
                    }
                    self.modal = Some(ActiveModal::TextPrompt(prompt));
                    return;
                }
                match key.code {
                    KeyCode::Esc => {
                        self.set_info("canceled (no repository changes made)");
                    }
                    KeyCode::Enter
                        if prompt.multiline && key.modifiers.contains(KeyModifiers::SHIFT) =>
                    {
                        prompt.insert_char('\n');
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Enter => self.submit_text_prompt(prompt),
                    KeyCode::Left => {
                        prompt.move_left();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Right => {
                        prompt.move_right();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Up if prompt.multiline => {
                        prompt.move_up();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Down if prompt.multiline => {
                        prompt.move_down();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Home => {
                        prompt.move_home();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::End => {
                        prompt.move_end();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Backspace => {
                        prompt.backspace();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Delete => {
                        prompt.delete();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Char(c) => {
                        prompt.insert_char(c);
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    _ => {
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                }
            }
            ActiveModal::Picker(mut picker) => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.set_info("canceled (no repository changes made)");
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    picker.move_down();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    picker.move_up();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Enter => self.submit_picker(picker),
                _ => {
                    self.modal = Some(ActiveModal::Picker(picker));
                }
            },
            ActiveModal::Confirm(mut confirm) => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.execute_confirm_modal(confirm),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.set_info("canceled (no repository changes made)");
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    confirm.scroll_down(1);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    confirm.scroll_up(1);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::PageDown => {
                    confirm.scroll_down(10);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::PageUp => {
                    confirm.scroll_up(10);
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                _ => {
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
            },
        }
    }

    pub(crate) fn open_save_prompt(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Save Working Copy ".to_owned(),
            prompt: "Commit message for `ord save -m <msg> --non-interactive`:".to_owned(),
            input: String::new(),
            cursor: 0,
            multiline: false,
            hint: "Enter: Save | Esc: Cancel".to_owned(),
            action: PromptAction::Save,
        }));
    }

    pub(crate) fn open_describe_prompt(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        match self.active_tab {
            Tab::Log => {
                let Some(rev) = self.selected_log_revision() else {
                    self.set_info("no revision selected");
                    return;
                };
                let short = short_id(&rev.revision, 12);
                let revision = Some(rev.revision.clone());
                let prompt = format!("New description for revision {short}:");
                let existing = rev.description.trim_end_matches(['\r', '\n']).to_owned();
                let cursor = existing.chars().count();
                self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
                    title: " Describe Revision ".to_owned(),
                    prompt,
                    input: existing,
                    cursor,
                    multiline: true,
                    hint: "Enter: Apply `ord describe` | Shift+Enter/Ctrl+J: Newline | Esc: Cancel"
                        .to_owned(),
                    action: PromptAction::Describe { revision },
                }));
            }
            _ => {
                if self.tab_states[Tab::Log.index()] == TabLoadState::Loaded {
                    let existing = self
                        .log
                        .revisions
                        .iter()
                        .find(|r| r.working_copy)
                        .map(|r| r.description.trim_end_matches(['\r', '\n']).to_owned())
                        .unwrap_or_default();
                    let cursor = existing.chars().count();
                    self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
                        title: " Describe Revision ".to_owned(),
                        prompt: "New description for working copy (@):".to_owned(),
                        input: existing,
                        cursor,
                        multiline: true,
                        hint:
                            "Enter: Apply `ord describe` | Shift+Enter/Ctrl+J: Newline | Esc: Cancel"
                                .to_owned(),
                        action: PromptAction::Describe { revision: None },
                    }));
                } else {
                    self.dispatch_modal_read(
                        RequestKind::DescribePrefill,
                        " Loading Description ",
                        "Fetching current working copy (@) description...",
                    );
                }
            }
        }
    }

    pub(crate) fn open_branch_create_prompt(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let (revision, prompt) = if self.active_tab == Tab::Log {
            if let Some(rev) = self.selected_log_revision() {
                let short = short_id(&rev.revision, 12);
                (
                    Some(rev.revision.clone()),
                    format!("New branch name at revision {short}:"),
                )
            } else {
                (None, "New branch name at working copy (@):".to_owned())
            }
        } else {
            (None, "New branch name at working copy (@):".to_owned())
        };
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Create Branch ".to_owned(),
            prompt,
            input: String::new(),
            cursor: 0,
            multiline: false,
            hint: "Enter: Create branch | Esc: Cancel".to_owned(),
            action: PromptAction::BranchCreate { revision },
        }));
    }

    pub(crate) fn open_branch_switch_picker(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        self.dispatch_modal_read(
            RequestKind::BranchList {
                purpose: BranchPickerPurpose::Switch,
            },
            " Loading Branches ",
            "Running `ord branch list`...",
        );
    }

    pub(crate) fn open_branch_delete_picker(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        self.dispatch_modal_read(
            RequestKind::BranchList {
                purpose: BranchPickerPurpose::Delete,
            },
            " Loading Branches ",
            "Running `ord branch list`...",
        );
    }

    pub(crate) fn open_log_revset_prompt(&mut self) {
        let input = self.log_revset.clone().unwrap_or_default();
        let cursor = input.chars().count();
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Filter Log by Revset ".to_owned(),
            prompt: "Revset expression for `ord log -r <revset>` (leave empty for `--all`):"
                .to_owned(),
            input,
            cursor,
            multiline: false,
            hint: "Enter: Apply filter | Esc: Cancel".to_owned(),
            action: PromptAction::LogRevset,
        }));
    }

    pub(crate) fn open_squash_prompt(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to squash");
            return;
        };
        let short = short_id(&rev.revision, 12);
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Squash Revision ".to_owned(),
            prompt: format!("Destination revset to squash {short} into (empty = `@-`):"),
            input: String::new(),
            cursor: 0,
            multiline: false,
            hint: "Enter: Dry-run preview | Esc: Cancel".to_owned(),
            action: PromptAction::SquashDest {
                source: rev.revision.clone(),
            },
        }));
    }

    pub(crate) fn open_rebase_prompt(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to rebase");
            return;
        };
        let short = short_id(&rev.revision, 12);
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Rebase Revision ".to_owned(),
            prompt: format!("Destination revset (`-d`) to rebase {short} onto:"),
            input: String::new(),
            cursor: 0,
            multiline: false,
            hint: "Enter: Dry-run preview | Esc: Cancel".to_owned(),
            action: PromptAction::RebaseDest {
                revision: rev.revision.clone(),
            },
        }));
    }

    pub(crate) fn preview_restore_selected_status(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let Some(change) = self.selected_status_change() else {
            self.set_info("no modified file selected to restore");
            return;
        };
        let path = change.path.clone();
        let msg = format!("Running dry-run preview: ord restore -- {path}...");
        self.dispatch_modal_read(
            RequestKind::RestoreDryRun { path },
            " Loading Preview ",
            msg,
        );
    }

    pub(crate) fn open_resolve_take_picker(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let Some(conflict) = self.selected_conflict() else {
            self.set_info("no active conflict selected");
            return;
        };
        let path = conflict.path.clone();
        let items = vec![
            PickerItem {
                label: "current (ours)".to_owned(),
                detail: conflict.current.clone().unwrap_or_else(|| "-".to_owned()),
                value: "current".to_owned(),
            },
            PickerItem {
                label: "after (base)".to_owned(),
                detail: conflict.base.clone().unwrap_or_else(|| "-".to_owned()),
                value: "after".to_owned(),
            },
            PickerItem {
                label: "before (theirs)".to_owned(),
                detail: conflict.other.clone().unwrap_or_else(|| "-".to_owned()),
                value: "before".to_owned(),
            },
        ];
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Resolve Conflict (--take) ".to_owned(),
            subtitle: format!("Choose conflict side to keep for `{path}`:"),
            items,
            selected: 0,
            action: PickerAction::ResolveTakeSide { path },
        }));
    }

    pub(crate) fn preview_resolve_mark_resolved(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let Some(conflict) = self.selected_conflict() else {
            self.set_info("no active conflict selected");
            return;
        };
        let path = conflict.path.clone();
        let msg = format!("Running dry-run preview: ord resolve --mark-resolved -- {path}...");
        self.dispatch_modal_read(
            RequestKind::ResolveMarkResolvedDryRun { path },
            " Loading Preview ",
            msg,
        );
    }

    pub(crate) fn preview_undo(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        self.dispatch_modal_read(
            RequestKind::UndoOpDryRun,
            " Loading Preview ",
            "Running dry-run preview: ord undo...",
        );
    }

    pub(crate) fn preview_redo(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        self.dispatch_modal_read(
            RequestKind::RedoOpDryRun,
            " Loading Preview ",
            "Running dry-run preview: ord redo...",
        );
    }

    pub(crate) fn preview_switch(&mut self, target: String, carry: bool, discard: bool) {
        let mode = if carry {
            " --carry"
        } else if discard {
            " --discard"
        } else {
            ""
        };
        let msg = format!("Running dry-run preview: ord switch{mode} -- {target}...");
        self.dispatch_modal_read(
            RequestKind::SwitchDryRun {
                target,
                carry,
                discard,
            },
            " Loading Preview ",
            msg,
        );
    }

    fn preview_squash(&mut self, source: String, into: String) {
        let short = short_id(&source, 12);
        let msg = format!("Running dry-run preview: ord squash --from {short} --into {into}...");
        self.dispatch_modal_read(
            RequestKind::SquashDryRun { source, into },
            " Loading Preview ",
            msg,
        );
    }

    fn preview_rebase(&mut self, revision: String, destination: String) {
        let short = short_id(&revision, 12);
        let msg = format!("Running dry-run preview: ord rebase -r {short} -d {destination}...");
        self.dispatch_modal_read(
            RequestKind::RebaseDryRun {
                revision,
                destination,
            },
            " Loading Preview ",
            msg,
        );
    }

    fn submit_text_prompt(&mut self, prompt: TextPromptModal) {
        let trimmed = prompt.input.trim().to_owned();
        match prompt.action {
            PromptAction::Save => {
                if trimmed.is_empty() {
                    self.set_info("save canceled: message cannot be empty");
                    return;
                }
                self.dispatch_write_mutation(
                    RequestKind::Save { message: trimmed },
                    " Saving Working Copy ",
                    "Running `ord save --non-interactive`...",
                );
            }
            PromptAction::Describe { revision } => {
                if trimmed.is_empty() {
                    self.set_info("describe canceled: description cannot be empty");
                    return;
                }
                self.dispatch_write_mutation(
                    RequestKind::Describe {
                        revision,
                        message: trimmed,
                    },
                    " Updating Description ",
                    "Running `ord describe`...",
                );
            }
            PromptAction::BranchCreate { revision } => {
                if trimmed.is_empty() {
                    self.set_info("branch create canceled: name cannot be empty");
                    return;
                }
                let msg = format!("Creating branch `{trimmed}`...");
                self.dispatch_write_mutation(
                    RequestKind::BranchCreate {
                        name: trimmed,
                        revision,
                    },
                    " Creating Branch ",
                    msg,
                );
            }
            PromptAction::LogRevset => {
                let next_filter = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                let msg = match next_filter.as_deref() {
                    Some(expr) => format!("Filtering log by revset `{expr}`..."),
                    None => "Loading full log (`--all`)...".to_owned(),
                };
                self.dispatch_modal_read(
                    RequestKind::LogRevsetFilter {
                        revset: next_filter,
                        limit: 100,
                    },
                    " Filtering Log ",
                    msg,
                );
            }
            PromptAction::SquashDest { source } => {
                let into = if trimmed.is_empty() {
                    "@-".to_owned()
                } else {
                    trimmed
                };
                self.preview_squash(source, into);
            }
            PromptAction::RebaseDest { revision } => {
                if trimmed.is_empty() {
                    self.set_info("rebase canceled: destination cannot be empty");
                    return;
                }
                self.preview_rebase(revision, trimmed);
            }
        }
    }

    pub(crate) fn continue_switch_after_status(&mut self, target: String) {
        if !self.status.changes.is_empty() {
            self.modal = Some(ActiveModal::Picker(PickerModal {
                title: " Working Copy Has Changes ".to_owned(),
                subtitle: format!(
                    "Choose how to handle uncommitted edits when switching to `{target}`:",
                ),
                items: vec![
                    PickerItem {
                        label: "Carry edits (--carry)".to_owned(),
                        detail: "Keep working-copy changes on the target branch".to_owned(),
                        value: "carry".to_owned(),
                    },
                    PickerItem {
                        label: "Discard edits (--discard)".to_owned(),
                        detail: "Drop uncommitted working-copy changes".to_owned(),
                        value: "discard".to_owned(),
                    },
                ],
                selected: 0,
                action: PickerAction::SwitchDirtyStrategy { target },
            }));
        } else {
            self.preview_switch(target, false, false);
        }
    }

    fn submit_picker(&mut self, picker: PickerModal) {
        let Some(item) = picker.selected_item().cloned() else {
            return;
        };
        match picker.action {
            PickerAction::SwitchBranch => {
                if self.tab_states[Tab::Status.index()] == TabLoadState::Loaded {
                    self.continue_switch_after_status(item.value);
                } else {
                    let msg = format!(
                        "Checking working-copy status before switching to `{}`...",
                        item.value
                    );
                    self.dispatch_modal_read(
                        RequestKind::SwitchStatusCheck { target: item.value },
                        " Checking Status ",
                        msg,
                    );
                }
            }
            PickerAction::SwitchDirtyStrategy { target } => {
                let carry = item.value == "carry";
                let discard = item.value == "discard";
                self.preview_switch(target, carry, discard);
            }
            PickerAction::DeleteBranch => {
                let name = item.value;
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Delete Branch ".to_owned(),
                    header: format!("Delete local branch `{name}`"),
                    lines: vec![
                        format!("Command: ord branch delete -- {name} --json"),
                        "Revisions remain in history and can be restored via `ord undo`."
                            .to_owned(),
                    ],
                    confirm_prompt: "Press [y] to delete branch, or [n]/[Esc] to cancel."
                        .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::BranchDelete { name },
                }));
            }
            PickerAction::ResolveTakeSide { path } => {
                let side = item.value;
                let msg =
                    format!("Running dry-run preview: ord resolve --take {side} -- {path}...");
                self.dispatch_modal_read(
                    RequestKind::ResolveTakeDryRun { path, side },
                    " Loading Preview ",
                    msg,
                );
            }
        }
    }

    fn execute_confirm_modal(&mut self, modal: ConfirmModal) {
        match modal.action {
            ConfirmAction::AgentUndo { run_id, plan } => {
                if plan.noop {
                    self.set_info(format!("nothing to undo for run {run_id}"));
                    return;
                }
                self.dispatch_undo_run_confirm(run_id);
            }
            ConfirmAction::Restore { path } => {
                let msg = format!("Running `ord restore -- {path}`...");
                self.dispatch_write_mutation(
                    RequestKind::RestoreConfirm { path },
                    " Restoring File ",
                    msg,
                );
            }
            ConfirmAction::Switch {
                target,
                carry,
                discard,
            } => {
                let msg = format!("Switching to `{target}`...");
                self.dispatch_write_mutation(
                    RequestKind::SwitchConfirm {
                        target,
                        carry,
                        discard,
                    },
                    " Switching Branch ",
                    msg,
                );
            }
            ConfirmAction::BranchDelete { name } => {
                let msg = format!("Deleting branch `{name}`...");
                self.dispatch_write_mutation(
                    RequestKind::BranchDelete { name },
                    " Deleting Branch ",
                    msg,
                );
            }
            ConfirmAction::Squash { source, into } => {
                let msg = format!("Squashing {} into {into}...", short_id(&source, 12));
                self.dispatch_write_mutation(
                    RequestKind::SquashConfirm { source, into },
                    " Squashing Revision ",
                    msg,
                );
            }
            ConfirmAction::Rebase {
                revision,
                destination,
            } => {
                let msg = format!("Rebasing {} onto {destination}...", short_id(&revision, 12));
                self.dispatch_write_mutation(
                    RequestKind::RebaseConfirm {
                        revision,
                        destination,
                    },
                    " Rebasing Revision ",
                    msg,
                );
            }
            ConfirmAction::Abandon { revision } => {
                let msg = format!("Abandoning {}...", short_id(&revision, 12));
                self.dispatch_write_mutation(
                    RequestKind::AbandonConfirm { revision },
                    " Abandoning Revision ",
                    msg,
                );
            }
            ConfirmAction::Undo => {
                self.dispatch_write_mutation(
                    RequestKind::UndoOpConfirm,
                    " Undoing Operation ",
                    "Running `ord undo`...",
                );
            }
            ConfirmAction::Redo => {
                self.dispatch_write_mutation(
                    RequestKind::RedoOpConfirm,
                    " Redoing Operation ",
                    "Running `ord redo`...",
                );
            }
            ConfirmAction::ResolveTake { path, side } => {
                let msg = format!("Resolving `{path}` via --take {side}...");
                self.dispatch_write_mutation(
                    RequestKind::ResolveTakeConfirm { path, side },
                    " Resolving Conflict ",
                    msg,
                );
            }
            ConfirmAction::ResolveMarkResolved { path } => {
                let msg = format!("Marking `{path}` resolved...");
                self.dispatch_write_mutation(
                    RequestKind::ResolveMarkResolvedConfirm { path },
                    " Marking Resolved ",
                    msg,
                );
            }
        }
    }

    /// Runs `ord abandon --dry-run --json` for the selected Log revision and opens confirmation modal.
    pub(crate) fn preview_abandon_selected(&mut self) {
        if !self.guard_write_mutation() {
            return;
        }
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to abandon");
            return;
        };
        let revision = rev.revision.clone();
        let short_change = short_id(&rev.change_id, 8).to_owned();
        let msg = format!("Running dry-run preview: ord abandon {short_change}...");
        self.dispatch_modal_read(
            RequestKind::AbandonDryRun {
                revision,
                short_change,
            },
            " Loading Preview ",
            msg,
        );
    }
}
