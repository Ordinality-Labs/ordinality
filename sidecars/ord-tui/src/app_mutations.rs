//! Contextual daily VCS mutation workflows and modal interaction handlers for [`App`].

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Tab, TabLoadState};
use crate::client::SwitchOptions;
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model::{short_id, UndoFilePlan};

impl App {
    /// Routes a keyboard event to the active modal overlay.
    pub(crate) fn handle_modal_key(&mut self, key: KeyEvent) {
        let Some(modal) = self.modal.take() else {
            return;
        };
        match modal {
            ActiveModal::TextPrompt(mut prompt) => match key.code {
                KeyCode::Esc => {
                    self.set_info("canceled (no repository changes made)");
                }
                KeyCode::Enter => self.submit_text_prompt(prompt),
                KeyCode::Backspace => {
                    prompt.input.pop();
                    self.modal = Some(ActiveModal::TextPrompt(prompt));
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    prompt.input.push(c);
                    self.modal = Some(ActiveModal::TextPrompt(prompt));
                }
                _ => {
                    self.modal = Some(ActiveModal::TextPrompt(prompt));
                }
            },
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
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Save Working Copy ".to_owned(),
            prompt: "Commit message for `ord save -m <msg> --non-interactive`:".to_owned(),
            input: String::new(),
            hint: "Enter: Save | Esc: Cancel".to_owned(),
            action: PromptAction::Save,
        }));
    }

    pub(crate) fn open_describe_prompt(&mut self) {
        let (revision, prompt, existing_description) = match self.active_tab {
            Tab::Log => {
                let Some(rev) = self.selected_log_revision() else {
                    self.set_info("no revision selected");
                    return;
                };
                let short = short_id(&rev.revision, 12);
                (
                    Some(rev.revision.clone()),
                    format!("New description for revision {short}:"),
                    rev.description.trim_end_matches(['\r', '\n']).to_owned(),
                )
            }
            _ => {
                let cached = || {
                    self.log
                        .revisions
                        .iter()
                        .find(|r| r.working_copy)
                        .map(|r| r.description.trim_end_matches(['\r', '\n']).to_owned())
                };
                let description = if self.tab_states[Tab::Log.index()] == TabLoadState::Loaded {
                    cached().unwrap_or_default()
                } else {
                    self.client
                        .log_revset(Some("@"), 1)
                        .ok()
                        .and_then(|data| {
                            data.revisions
                                .into_iter()
                                .next()
                                .map(|r| r.description.trim_end_matches(['\r', '\n']).to_owned())
                        })
                        .or_else(cached)
                        .unwrap_or_default()
                };
                (
                    None,
                    "New description for working copy (@):".to_owned(),
                    description,
                )
            }
        };
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Describe Revision ".to_owned(),
            prompt,
            input: existing_description,
            hint: "Enter: Apply `ord describe` | Esc: Cancel".to_owned(),
            action: PromptAction::Describe { revision },
        }));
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
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Create Branch ".to_owned(),
            prompt,
            input: String::new(),
            hint: "Enter: Create branch | Esc: Cancel".to_owned(),
            action: PromptAction::BranchCreate { revision },
        }));
    }

    pub(crate) fn open_branch_switch_picker(&mut self) {
        match self.client.branch_list() {
            Ok(data) => {
                if data.branches.is_empty() {
                    self.set_info("no local branches found (press `n` to create one)");
                    return;
                }
                let items: Vec<PickerItem> = data
                    .branches
                    .iter()
                    .map(|b| {
                        let marker = if b.active { "* " } else { "  " };
                        PickerItem {
                            label: format!("{marker}{}", b.name),
                            detail: format!(
                                "{} ({})",
                                short_id(&b.change_id, 8),
                                short_id(&b.revision, 8)
                            ),
                            value: b.name.clone(),
                        }
                    })
                    .collect();
                let selected = data.branches.iter().position(|b| b.active).unwrap_or(0);
                self.modal = Some(ActiveModal::Picker(PickerModal {
                    title: " Switch Branch ".to_owned(),
                    subtitle:
                        "Select a branch to preview `ord switch --non-interactive --dry-run`:"
                            .to_owned(),
                    items,
                    selected,
                    action: PickerAction::SwitchBranch,
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn open_branch_delete_picker(&mut self) {
        match self.client.branch_list() {
            Ok(data) => {
                if data.branches.is_empty() {
                    self.set_info("no local branches to delete");
                    return;
                }
                let items: Vec<PickerItem> = data
                    .branches
                    .iter()
                    .map(|b| {
                        let active_note = if b.active { " [active]" } else { "" };
                        PickerItem {
                            label: format!("{}{active_note}", b.name),
                            detail: short_id(&b.revision, 8).to_owned(),
                            value: b.name.clone(),
                        }
                    })
                    .collect();
                self.modal = Some(ActiveModal::Picker(PickerModal {
                    title: " Delete Branch ".to_owned(),
                    subtitle: "Select a local branch to delete:".to_owned(),
                    items,
                    selected: 0,
                    action: PickerAction::DeleteBranch,
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn open_log_revset_prompt(&mut self) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Filter Log by Revset ".to_owned(),
            prompt: "Revset expression for `ord log -r <revset>` (leave empty for `--all`):"
                .to_owned(),
            input: self.log_revset.clone().unwrap_or_default(),
            hint: "Enter: Apply filter | Esc: Cancel".to_owned(),
            action: PromptAction::LogRevset,
        }));
    }

    pub(crate) fn open_squash_prompt(&mut self) {
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to squash");
            return;
        };
        let short = short_id(&rev.revision, 12);
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Squash Revision ".to_owned(),
            prompt: format!("Destination revset to squash {short} into (empty = `@-`):"),
            input: String::new(),
            hint: "Enter: Dry-run preview | Esc: Cancel".to_owned(),
            action: PromptAction::SquashDest {
                source: rev.revision.clone(),
            },
        }));
    }

    pub(crate) fn open_rebase_prompt(&mut self) {
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to rebase");
            return;
        };
        let short = short_id(&rev.revision, 12);
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal {
            title: " Rebase Revision ".to_owned(),
            prompt: format!("Destination revset (`-d`) to rebase {short} onto:"),
            input: String::new(),
            hint: "Enter: Dry-run preview | Esc: Cancel".to_owned(),
            action: PromptAction::RebaseDest {
                revision: rev.revision.clone(),
            },
        }));
    }

    pub(crate) fn preview_restore_selected_status(&mut self) {
        let Some(change) = self.selected_status_change() else {
            self.set_info("no modified file selected to restore");
            return;
        };
        let path = change.path.clone();
        match self.client.restore(Some(&path), None, true) {
            Ok(plan) => {
                let mut lines = vec![format!("Source revision: {}", plan.from)];
                if plan.working_copy_changes.is_empty() {
                    lines.push("No working-copy file changes would be applied.".to_owned());
                } else {
                    lines.push("Planned file actions:".to_owned());
                    append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Restore ".to_owned(),
                    header: format!("Dry-Run Preview: ord restore -- {path}"),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord restore --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Restore { path },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn open_resolve_take_picker(&mut self) {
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
        let Some(conflict) = self.selected_conflict() else {
            self.set_info("no active conflict selected");
            return;
        };
        let path = conflict.path.clone();
        match self.client.resolve_mark_resolved(&path, true) {
            Ok(plan) => {
                let mut lines = Vec::new();
                for item in &plan.resolved {
                    lines.push(format!("  - [{}] {}", item.action, item.path));
                }
                if plan.replayed_descendants > 0 {
                    lines.push(format!(
                        "Replayed descendants: {}",
                        plan.replayed_descendants
                    ));
                }
                if !plan.working_copy_changes.is_empty() {
                    lines.push("Working-copy actions:".to_owned());
                    append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                }
                if lines.is_empty() {
                    lines.push(format!("Mark `{path}` resolved using its on-disk content."));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Mark Resolved ".to_owned(),
                    header: format!("Dry-Run Preview: ord resolve --mark-resolved -- {path}"),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord resolve --mark-resolved --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::ResolveMarkResolved { path },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn preview_undo(&mut self) {
        match self.client.undo(true) {
            Ok(plan) => {
                let target_id = plan
                    .target_op_id
                    .as_deref()
                    .map(|id| short_id(id, 12))
                    .unwrap_or("-");
                let mut lines = vec![format!(
                    "Target operation: {target_id} ({})",
                    plan.target_op_type
                )];
                if plan.working_copy_changes.is_empty() {
                    lines.push("No working-copy file changes.".to_owned());
                } else {
                    lines.push("Planned working-copy actions:".to_owned());
                    append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Undo ".to_owned(),
                    header: "Dry-Run Preview: ord undo".to_owned(),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord undo --json`, or [n]/[Esc] to cancel.".to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Undo,
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn preview_redo(&mut self) {
        match self.client.redo(true) {
            Ok(plan) => {
                let target_id = plan
                    .target_op_id
                    .as_deref()
                    .map(|id| short_id(id, 12))
                    .unwrap_or("-");
                let mut lines = vec![format!(
                    "Target operation: {target_id} ({})",
                    plan.target_op_type
                )];
                if plan.working_copy_changes.is_empty() {
                    lines.push("No working-copy file changes.".to_owned());
                } else {
                    lines.push("Planned working-copy actions:".to_owned());
                    append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Redo ".to_owned(),
                    header: "Dry-Run Preview: ord redo".to_owned(),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord redo --json`, or [n]/[Esc] to cancel.".to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Redo,
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    fn preview_switch(&mut self, target: String, carry: bool, discard: bool) {
        let options = SwitchOptions {
            create: false,
            detach: false,
            carry,
            discard,
            dry_run: true,
        };
        match self.client.switch(&target, options) {
            Ok(plan) => {
                let mode = if carry {
                    " --carry"
                } else if discard {
                    " --discard"
                } else {
                    ""
                };
                let mut lines = vec![
                    format!(
                        "Target revision: {} ({})",
                        short_id(&plan.change_id, 8),
                        short_id(&plan.revision, 12)
                    ),
                    format!("Carried edits: {}", plan.carried_edits),
                ];
                if !plan.conflicts.is_empty() {
                    lines.push(format!("Potential conflicts: {}", plan.conflicts.len()));
                }
                if !plan.paths.is_empty() {
                    lines.push("Planned file actions:".to_owned());
                    append_file_plan_lines(&mut lines, &plan.paths);
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Switch ".to_owned(),
                    header: format!("Dry-Run Preview: ord switch --non-interactive{mode} -- {target}"),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord switch --non-interactive --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Switch {
                        target,
                        carry,
                        discard,
                    },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    fn preview_squash(&mut self, source: String, into: String) {
        match self
            .client
            .squash(Some(&source), Some(&into), None, None, true)
        {
            Ok(plan) => {
                let mut lines = vec![format!(
                    "Would squash {} into {} (new rev {})",
                    plan.source_change_prefix, plan.dest_change_prefix, plan.dest_revision_prefix
                )];
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Revisions with conflicts: {}",
                        plan.conflicts.len()
                    ));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Squash ".to_owned(),
                    header: format!(
                        "Dry-Run Preview: ord squash --from {} --into {into}",
                        short_id(&source, 12)
                    ),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord squash --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Squash { source, into },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    fn preview_rebase(&mut self, revision: String, destination: String) {
        match self.client.rebase(&destination, Some(&revision), true) {
            Ok(plan) => {
                let mut lines = Vec::new();
                if plan.noop {
                    lines
                        .push("Nothing to rebase (revision is already at destination).".to_owned());
                } else {
                    lines.push(format!("Would rebase {} revision(s).", plan.rebased_count));
                }
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Revisions with conflicts: {}",
                        plan.conflicts.len()
                    ));
                }
                if !plan.working_copy_changes.is_empty() {
                    lines.push("Planned working-copy actions:".to_owned());
                    append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Rebase ".to_owned(),
                    header: format!(
                        "Dry-Run Preview: ord rebase -r {} -d {destination}",
                        short_id(&revision, 12)
                    ),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord rebase --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Rebase {
                        revision,
                        destination,
                    },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    fn submit_text_prompt(&mut self, prompt: TextPromptModal) {
        let trimmed = prompt.input.trim().to_owned();
        match prompt.action {
            PromptAction::Save => {
                if trimmed.is_empty() {
                    self.set_info("save canceled: message cannot be empty");
                    return;
                }
                match self.client.save(&trimmed, false) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "saved change {} (+{}/~{}/-{})",
                            short_id(&res.change_id, 8),
                            res.summary.added,
                            res.summary.modified,
                            res.summary.deleted
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            PromptAction::Describe { revision } => {
                if trimmed.is_empty() {
                    self.set_info("describe canceled: description cannot be empty");
                    return;
                }
                match self.client.describe(revision.as_deref(), &trimmed, false) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "described {} ({})",
                            res.change_prefix, res.revision_prefix
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            PromptAction::BranchCreate { revision } => {
                if trimmed.is_empty() {
                    self.set_info("branch create canceled: name cannot be empty");
                    return;
                }
                match self.client.branch_create(&trimmed, revision.as_deref()) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "created branch {} at {}",
                            res.name,
                            short_id(&res.revision, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            PromptAction::LogRevset => {
                let next_filter = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
                match self.client.log_revset(next_filter.as_deref(), 100) {
                    Ok(data) => {
                        self.log_revset = next_filter.clone();
                        self.log_graph_prefixes =
                            crate::graph::render_graph_prefixes(&data.revisions);
                        self.log = data;
                        self.log_selected = 0;
                        self.log_scroll = 0;
                        self.tab_states[Tab::Log.index()] = TabLoadState::Loaded;
                        self.loaded_tabs[Tab::Log.index()] = true;
                        match next_filter {
                            Some(expr) => self.set_info(format!("log filtered by revset: {expr}")),
                            None => self.set_info("cleared log revset filter (showing --all)"),
                        }
                    }
                    Err(err) => self.set_active_error(&err),
                }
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
            PromptAction::PrCreateTitle { stack, draft } => {
                self.handle_pr_create_title_submit(trimmed, stack, draft);
            }
        }
    }

    fn submit_picker(&mut self, picker: PickerModal) {
        let Some(item) = picker.selected_item().cloned() else {
            return;
        };
        match picker.action {
            PickerAction::SwitchBranch => {
                if !self.ensure_status_loaded_sync() {
                    return;
                }
                if !self.status.changes.is_empty() {
                    self.modal = Some(ActiveModal::Picker(PickerModal {
                        title: " Working Copy Has Changes ".to_owned(),
                        subtitle: format!(
                            "Choose how to handle uncommitted edits when switching to `{}`:",
                            item.value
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
                        action: PickerAction::SwitchDirtyStrategy { target: item.value },
                    }));
                } else {
                    self.preview_switch(item.value, false, false);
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
                match self.client.resolve_take(&path, &side, true) {
                    Ok(plan) => {
                        let mut lines = Vec::new();
                        for resolved_item in &plan.resolved {
                            lines.push(format!(
                                "  - [{}] {}",
                                resolved_item.action, resolved_item.path
                            ));
                        }
                        if plan.replayed_descendants > 0 {
                            lines.push(format!(
                                "Replayed descendants: {}",
                                plan.replayed_descendants
                            ));
                        }
                        if !plan.working_copy_changes.is_empty() {
                            lines.push("Working-copy actions:".to_owned());
                            append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                        }
                        if lines.is_empty() {
                            lines.push(format!("Resolve `{path}` by taking `{side}`."));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Resolve (--take) ".to_owned(),
                            header: format!("Dry-Run Preview: ord resolve --take {side} -- {path}"),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord resolve --take --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::ResolveTake { path, side },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            action @ (PickerAction::PullMode
            | PickerAction::PushMode
            | PickerAction::PrCreateMode) => {
                self.handle_remote_picker_submit(action, item.value);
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
                match self.client.restore(Some(&path), None, false) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("restored {path} (op {})", short_id(op, 12)));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            ConfirmAction::Switch {
                target,
                carry,
                discard,
            } => {
                let options = SwitchOptions {
                    create: false,
                    detach: false,
                    carry,
                    discard,
                    dry_run: false,
                };
                match self.client.switch(&target, options) {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "switched to {} ({})",
                            target,
                            short_id(&res.revision, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            ConfirmAction::BranchDelete { name } => match self.client.branch_delete(&name) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "deleted branch {} (op {})",
                        res.name,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Squash { source, into } => {
                match self
                    .client
                    .squash(Some(&source), Some(&into), None, None, false)
                {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "squashed {} into {} ({})",
                            res.source_change_prefix,
                            res.dest_change_prefix,
                            res.dest_revision_prefix
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            ConfirmAction::Rebase {
                revision,
                destination,
            } => match self.client.rebase(&destination, Some(&revision), false) {
                Ok(res) => {
                    self.invalidate_and_refresh_active();
                    if res.noop {
                        self.set_info("nothing to rebase");
                    } else {
                        self.set_info(format!(
                            "rebased {} revision(s) onto {destination}",
                            res.rebased_count
                        ));
                    }
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Abandon { revision } => match self.client.abandon(&revision, false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "abandoned {} revision(s), replayed {} descendant(s) (op {})",
                        res.abandoned_count,
                        res.replayed_descendants,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Undo => match self.client.undo(false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "undid {} (op {})",
                        res.target_op_type,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::Redo => match self.client.redo(false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.invalidate_and_refresh_active();
                    self.set_info(format!(
                        "redid {} (op {})",
                        res.target_op_type,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_active_error(&err),
            },
            ConfirmAction::ResolveTake { path, side } => {
                match self.client.resolve_take(&path, &side, false) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "resolved {} via --take {} (op {})",
                            path,
                            side,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            ConfirmAction::ResolveMarkResolved { path } => {
                match self.client.resolve_mark_resolved(&path, false) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("marked {path} resolved (op {})", short_id(op, 12)));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            action @ (ConfirmAction::Pull { .. }
            | ConfirmAction::GitPush { .. }
            | ConfirmAction::PrSync
            | ConfirmAction::PrCreate { .. }
            | ConfirmAction::PrCheckout { .. }
            | ConfirmAction::PrReady { .. }) => {
                self.execute_remote_confirm(action);
            }
        }
    }

    /// Runs `ord abandon --dry-run --json` for the selected Log revision and opens confirmation modal.
    pub(crate) fn preview_abandon_selected(&mut self) {
        let Some(rev) = self.selected_log_revision() else {
            self.set_info("no revision selected to abandon");
            return;
        };
        let revision = rev.revision.clone();
        let short = short_id(&rev.change_id, 8).to_owned();
        match self.client.abandon(&revision, true) {
            Ok(plan) => {
                let mut lines = vec![
                    format!(
                        "Would abandon {} revision(s) (change {short}).",
                        plan.abandoned_count
                    ),
                    format!("Would replay {} descendant(s).", plan.replayed_descendants),
                ];
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Warning: {} replayed revision(s) would introduce conflicts.",
                        plan.conflicts.len()
                    ));
                }
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Abandon Revision ".to_owned(),
                    header: format!("Dry-Run Preview: ord abandon {short}"),
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord abandon --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Abandon { revision },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }
}

fn append_file_plan_lines(lines: &mut Vec<String>, plans: &[UndoFilePlan]) {
    for p in plans {
        lines.push(format!("  - [{}] {}", p.action, p.path));
    }
}
