//! Contextual daily VCS mutation workflows and modal interaction handlers for [`App`].

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Tab, TabLoadState};
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model::short_id;
use crate::worker::{BranchListPurpose, RequestKind};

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
                        if self.latest_modal_read_req == Some(loading.request_id) {
                            self.latest_modal_read_req = None;
                        }
                        if self.latest_undo_dry_run_req == Some(loading.request_id) {
                            self.latest_undo_dry_run_req = None;
                        }
                        self.set_info("canceled (no repository changes made)");
                    } else {
                        self.set_info("write operation in progress; cannot cancel with Esc");
                        self.modal = Some(ActiveModal::Loading(loading));
                    }
                }
                _ => {
                    self.modal = Some(ActiveModal::Loading(loading));
                }
            },
            ActiveModal::TextPrompt(mut prompt) => {
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                let alt = key.modifiers.contains(KeyModifiers::ALT);
                let shift = key.modifiers.contains(KeyModifiers::SHIFT);
                match key.code {
                    KeyCode::Esc => {
                        self.set_info("canceled (no repository changes made)");
                    }
                    KeyCode::Enter if prompt.multiline && shift => {
                        prompt.insert_char('\n');
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Char('j') | KeyCode::Char('J') if prompt.multiline && ctrl => {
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
                    KeyCode::Char('a') | KeyCode::Char('A') if ctrl => {
                        prompt.move_home();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Char('e') | KeyCode::Char('E') if ctrl => {
                        prompt.move_end();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Char('w') | KeyCode::Char('W') if ctrl => {
                        prompt.delete_word_backward();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Char('u') | KeyCode::Char('U') if ctrl => {
                        prompt.delete_to_line_start();
                        self.modal = Some(ActiveModal::TextPrompt(prompt));
                    }
                    KeyCode::Char(c) if !ctrl && !alt => {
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
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.confirm_max_scroll.set(None);
                    self.execute_confirm_modal(confirm);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.confirm_max_scroll.set(None);
                    self.set_info("canceled (no repository changes made)");
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    confirm.scroll_down(1, self.confirm_max_scroll.get());
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    confirm.scroll_up(1, self.confirm_max_scroll.get());
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::PageDown => {
                    confirm.scroll_down(10, self.confirm_max_scroll.get());
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                KeyCode::PageUp => {
                    confirm.scroll_up(10, self.confirm_max_scroll.get());
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
                _ => {
                    self.modal = Some(ActiveModal::Confirm(confirm));
                }
            },
            ActiveModal::CommandPalette(palette) => {
                self.handle_command_palette_key(palette, key);
            }
            ActiveModal::Output(output) => {
                self.handle_output_modal_key(output, key);
            }
        }
    }

    pub(crate) fn open_save_prompt(&mut self) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Save Working Copy ",
            "Commit message for `ord save -m <msg> --non-interactive`:",
            String::new(),
            "Enter: Save | Esc: Cancel",
            PromptAction::Save,
            false,
        )));
    }

    pub(crate) fn open_describe_prompt(&mut self) {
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
                self.open_describe_prompt_modal(revision, prompt, existing);
            }
            _ => {
                if self.tab_states[Tab::Log.index()] == TabLoadState::Loaded {
                    let description = self.cached_working_copy_description().unwrap_or_default();
                    self.open_describe_prompt_modal(
                        None,
                        "New description for working copy (@):".to_owned(),
                        description,
                    );
                } else {
                    self.dispatch_modal_read(
                        RequestKind::DescribePrefill,
                        " Loading Description ",
                        "Fetching current working-copy description (`ord log -r @ -n 1`)...",
                    );
                }
            }
        }
    }

    pub(crate) fn open_branch_create_prompt(&mut self) {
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
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Create Branch ",
            prompt,
            String::new(),
            "Enter: Create branch | Esc: Cancel",
            PromptAction::BranchCreate { revision },
            false,
        )));
    }

    pub(crate) fn open_branch_switch_picker(&mut self) {
        self.dispatch_modal_read(
            RequestKind::BranchList {
                purpose: BranchListPurpose::Switch,
            },
            " Loading Branches ",
            "Running `ord branch list`...",
        );
    }

    pub(crate) fn open_branch_delete_picker(&mut self) {
        self.dispatch_modal_read(
            RequestKind::BranchList {
                purpose: BranchListPurpose::Delete,
            },
            " Loading Branches ",
            "Running `ord branch list`...",
        );
    }

    pub(crate) fn open_log_revset_prompt(&mut self) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Filter Log by Revset ",
            "Revset expression for `ord log -r <revset>` (leave empty for `--all`):",
            self.log_revset.clone().unwrap_or_default(),
            "Enter: Apply filter | Esc: Cancel",
            PromptAction::LogRevset,
            false,
        )));
    }

    pub(crate) fn open_squash_prompt(&mut self) {
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to squash");
            return;
        };
        let short = short_id(&rev.revision, 12);
        let source = rev.revision.clone();
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Squash Revision ",
            format!("Destination revset to squash {short} into (empty = `@-`):"),
            String::new(),
            "Enter: Dry-run preview | Esc: Cancel",
            PromptAction::SquashDest {
                source,
                hunks: Vec::new(),
                expected_tree: None,
            },
            false,
        )));
    }

    pub(crate) fn open_rebase_prompt(&mut self) {
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to rebase");
            return;
        };
        let short = short_id(&rev.revision, 12);
        let revision = rev.revision.clone();
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Rebase Revision ",
            format!("Destination revset (`-d`) to rebase {short} onto:"),
            String::new(),
            "Enter: Dry-run preview | Esc: Cancel",
            PromptAction::RebaseDest { revision },
            false,
        )));
    }

    pub(crate) fn preview_restore_selected_status(&mut self) {
        let Some(change) = self.selected_status_change() else {
            self.set_info("no modified file selected to restore");
            return;
        };
        let path = change.path.clone();
        let message = format!("Running `ord restore --dry-run -- {path}`...");
        self.dispatch_modal_read(
            RequestKind::RestoreDryRun {
                path: Some(path),
                hunks: Vec::new(),
                expected_tree: None,
            },
            " Loading Restore Preview ",
            message,
        );
    }

    pub(crate) fn preview_resolve_mark_resolved(&mut self) {
        let Some(conflict) = self.selected_conflict() else {
            self.set_info("no active conflict selected");
            return;
        };
        let path = conflict.path.clone();
        let message = format!("Running `ord resolve --mark-resolved --dry-run -- {path}`...");
        self.dispatch_modal_read(
            RequestKind::ResolveMarkResolvedDryRun { path },
            " Loading Resolve Preview ",
            message,
        );
    }

    pub(crate) fn preview_undo(&mut self) {
        self.dispatch_modal_read(
            RequestKind::UndoOpDryRun,
            " Loading Undo Preview ",
            "Running `ord undo --dry-run`...",
        );
    }

    pub(crate) fn preview_redo(&mut self) {
        self.dispatch_modal_read(
            RequestKind::RedoOpDryRun,
            " Loading Redo Preview ",
            "Running `ord redo --dry-run`...",
        );
    }

    pub(crate) fn preview_op_restore_selected(&mut self) {
        let Some(entry) = self.selected_op_entry() else {
            self.set_info("no operation selected to restore");
            return;
        };
        let op_id = entry.op_id.clone();
        let short = short_id(&op_id, 12);
        let message = format!("Running `ord op restore --dry-run -- {short}`...");
        self.dispatch_modal_read(
            RequestKind::OpRestoreDryRun { op_id },
            " Loading Op Restore Preview ",
            message,
        );
    }

    pub(crate) fn continue_switch_branch_after_status(&mut self, target: String) {
        if !self.status.changes.is_empty() {
            self.modal = Some(ActiveModal::Picker(PickerModal {
                title: " Working Copy Has Changes ".to_owned(),
                subtitle: format!(
                    "Choose how to handle uncommitted edits when switching to `{target}`:"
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

    fn preview_switch(&mut self, target: String, carry: bool, discard: bool) {
        let message = format!("Running `ord switch --non-interactive --dry-run -- {target}`...");
        self.dispatch_modal_read(
            RequestKind::SwitchDryRun {
                target,
                carry,
                discard,
            },
            " Loading Switch Preview ",
            message,
        );
    }

    pub(crate) fn preview_squash(
        &mut self,
        source: String,
        into: String,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    ) {
        let message = if hunks.is_empty() {
            format!(
                "Running `ord squash --from {} --into {into} --dry-run`...",
                short_id(&source, 12)
            )
        } else {
            format!(
                "Running `ord squash --from {} --into {into} --hunk {} --dry-run`...",
                short_id(&source, 12),
                hunks.join(" ")
            )
        };
        self.dispatch_modal_read(
            RequestKind::SquashDryRun {
                source,
                into,
                hunks,
                expected_tree,
            },
            " Loading Squash Preview ",
            message,
        );
    }

    pub(crate) fn preview_rebase(&mut self, revision: String, destination: String) {
        let message = format!(
            "Running `ord rebase -r {} -d {destination} --dry-run`...",
            short_id(&revision, 12)
        );
        self.dispatch_modal_read(
            RequestKind::RebaseDryRun {
                revision,
                destination,
            },
            " Loading Rebase Preview ",
            message,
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
                let message = format!("Running `ord branch create -- {trimmed}`...");
                self.dispatch_write_mutation(
                    RequestKind::BranchCreate {
                        name: trimmed,
                        revision,
                    },
                    " Creating Branch ",
                    message,
                );
            }
            PromptAction::LogRevset => {
                let next_filter = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                let message = match &next_filter {
                    Some(expr) => format!("Running `ord log -r {expr}`..."),
                    None => "Running `ord log --all`...".to_owned(),
                };
                self.dispatch_modal_read(
                    RequestKind::LogRevsetFilter {
                        revset: next_filter,
                        limit: 100,
                    },
                    " Filtering Log ",
                    message,
                );
            }
            PromptAction::SquashDest {
                source,
                hunks,
                expected_tree,
            } => {
                let into = if trimmed.is_empty() {
                    "@-".to_owned()
                } else {
                    trimmed
                };
                self.preview_squash(source, into, hunks, expected_tree);
            }
            PromptAction::RebaseDest { revision } => {
                if trimmed.is_empty() {
                    self.set_info("rebase canceled: destination cannot be empty");
                    return;
                }
                self.preview_rebase(revision, trimmed);
            }
            PromptAction::PrCreateTitle { stack, draft } => {
                self.handle_pr_create_title_submit(trimmed, stack, draft);
            }
            _ => self.submit_lifecycle_or_ops_prompt(prompt),
        }
    }

    pub(crate) fn submit_picker(&mut self, picker: PickerModal) {
        let Some(item) = picker.selected_item().cloned() else {
            return;
        };
        match picker.action {
            PickerAction::SwitchBranch => {
                if self.tab_states[Tab::Status.index()] == TabLoadState::Loaded {
                    self.continue_switch_branch_after_status(item.value);
                } else {
                    let target = item.value;
                    self.dispatch_modal_read(
                        RequestKind::SwitchStatusCheck { target },
                        " Checking Working Copy ",
                        "Running `ord status --no-snapshot` before switch...",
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
            PickerAction::ResolveTakeSide { path, hunk } => {
                let side = item.value;
                let message = match hunk {
                    Some(n) => format!(
                        "Running `ord resolve --take {side} --hunk {n} --dry-run -- {path}`..."
                    ),
                    None => format!("Running `ord resolve --take {side} --dry-run -- {path}`..."),
                };
                self.dispatch_modal_read(
                    RequestKind::ResolveTakeDryRun { path, side, hunk },
                    " Loading Resolve Preview ",
                    message,
                );
            }
            action @ (PickerAction::PullMode
            | PickerAction::PushMode
            | PickerAction::PrCreateMode) => {
                self.handle_remote_picker_submit(action, item.value);
            }
            other => self.submit_lifecycle_or_ops_picker(other, item),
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
            ConfirmAction::Restore {
                path,
                hunks,
                expected_tree,
            } => self.execute_restore_confirm(path, hunks, expected_tree),
            ConfirmAction::Switch {
                target,
                carry,
                discard,
            } => {
                let message = format!("Running `ord switch --non-interactive -- {target}`...");
                self.dispatch_write_mutation(
                    RequestKind::Switch {
                        target,
                        carry,
                        discard,
                    },
                    " Switching Branch ",
                    message,
                );
            }
            ConfirmAction::BranchDelete { name } => {
                let message = format!("Running `ord branch delete -- {name}`...");
                self.dispatch_write_mutation(
                    RequestKind::BranchDelete { name },
                    " Deleting Branch ",
                    message,
                );
            }
            ConfirmAction::Squash {
                source,
                into,
                hunks,
                expected_tree,
            } => {
                let message = format!(
                    "Running `ord squash --from {} --into {into}`...",
                    short_id(&source, 12)
                );
                self.dispatch_write_mutation(
                    RequestKind::Squash {
                        source,
                        into,
                        hunks,
                        expected_tree,
                    },
                    " Squashing Revision ",
                    message,
                );
            }
            ConfirmAction::Rebase {
                revision,
                destination,
            } => {
                let message = format!(
                    "Running `ord rebase -r {} -d {destination}`...",
                    short_id(&revision, 12)
                );
                self.dispatch_write_mutation(
                    RequestKind::Rebase {
                        revision,
                        destination,
                    },
                    " Rebasing Revision ",
                    message,
                );
            }
            ConfirmAction::Abandon { revision } => {
                let message = format!("Running `ord abandon -- {}`...", short_id(&revision, 12));
                self.dispatch_write_mutation(
                    RequestKind::Abandon { revision },
                    " Abandoning Revision ",
                    message,
                );
            }
            ConfirmAction::Undo => {
                self.dispatch_write_mutation(
                    RequestKind::UndoOp,
                    " Undoing Operation ",
                    "Running `ord undo`...",
                );
            }
            ConfirmAction::Redo => {
                self.dispatch_write_mutation(
                    RequestKind::RedoOp,
                    " Redoing Operation ",
                    "Running `ord redo`...",
                );
            }
            ConfirmAction::OpRestore { op_id } => {
                let message = format!("Running `ord op restore -- {}`...", short_id(&op_id, 12));
                self.dispatch_write_mutation(
                    RequestKind::OpRestore { op_id },
                    " Restoring Operation ",
                    message,
                );
            }
            ConfirmAction::ResolveTake { path, side, hunk } => {
                let message = match hunk {
                    Some(n) => {
                        format!("Running `ord resolve --take {side} --hunk {n} -- {path}`...")
                    }
                    None => format!("Running `ord resolve --take {side} -- {path}`..."),
                };
                self.dispatch_write_mutation(
                    RequestKind::ResolveTake { path, side, hunk },
                    if hunk.is_some() {
                        " Resolving Hunk "
                    } else {
                        " Resolving Conflict "
                    },
                    message,
                );
            }
            ConfirmAction::ResolveMarkResolved { path } => {
                let message = format!("Running `ord resolve --mark-resolved -- {path}`...");
                self.dispatch_write_mutation(
                    RequestKind::ResolveMarkResolved { path },
                    " Marking Resolved ",
                    message,
                );
            }
            action @ (ConfirmAction::Pull { .. }
            | ConfirmAction::GitPush { .. }
            | ConfirmAction::PrSync
            | ConfirmAction::PrCreate { .. }
            | ConfirmAction::PrCheckout { .. }
            | ConfirmAction::PrReady { .. }) => {
                self.execute_remote_confirm(action);
            }
            other => self.execute_lifecycle_or_ops_confirm(other),
        }
    }

    /// Runs `ord abandon --dry-run --json` in the background for the selected Log revision.
    pub(crate) fn preview_abandon_selected(&mut self) {
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to abandon");
            return;
        };
        let revision = rev.revision.clone();
        let short_change_id = short_id(&rev.change_id, 8).to_owned();
        let message = format!("Running `ord abandon --dry-run -- {short_change_id}`...");
        self.dispatch_modal_read(
            RequestKind::AbandonDryRun {
                revision,
                short_change_id,
            },
            " Loading Abandon Preview ",
            message,
        );
    }

    /// Triggers a read-only dry-run preview for `ord undo --run <selected>` in the background.
    pub fn preview_undo_selected_run(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected");
            return;
        };
        let run_id = run.run_id.clone();
        let id = self.dispatch_modal_read(
            RequestKind::UndoDryRun {
                run_id: run_id.clone(),
            },
            " Loading Agent Undo Preview ",
            format!("Running `ord undo --run {run_id} --dry-run`..."),
        );
        self.latest_undo_dry_run_req = Some(id);
    }

    pub(crate) fn dispatch_undo_run_confirm(&mut self, run_id: String) {
        let label = format!("Running `ord undo --run {run_id} --yes`...");
        if let Some(id) = self.dispatch_write_mutation(
            RequestKind::UndoConfirm { run_id },
            " Undoing Agent Run ",
            label,
        ) {
            self.latest_undo_confirm_req = Some(id);
        }
    }
}
