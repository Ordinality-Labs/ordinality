//! Inline write modals (text input, picker, and dry-run confirmation) for `ord-tui`.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Tab};
use crate::client::SwitchOptions;
use crate::model::short_id;

/// Active write modal overlaid on top of the main panes.
#[derive(Debug, Clone)]
pub enum WriteModal {
    TextInput(TextInputModal),
    Picker(PickerModal),
    ConfirmPreview(ConfirmPreviewModal),
}

impl WriteModal {
    pub fn cancel_label(&self) -> &'static str {
        match self {
            Self::TextInput(m) => m.action.cancel_label(),
            Self::Picker(m) => m.action.cancel_label(),
            Self::ConfirmPreview(m) => m.action.cancel_label(),
        }
    }
}

/// Inline single-line text-entry modal.
#[derive(Debug, Clone)]
pub struct TextInputModal {
    pub title: String,
    pub prompt: String,
    pub input: String,
    pub allow_empty: bool,
    pub action: TextInputAction,
}

/// Action triggered when a [`TextInputModal`] is submitted with `Enter`.
#[derive(Debug, Clone)]
pub enum TextInputAction {
    Save,
    Describe { revision: Option<String> },
    BranchCreate { revision: Option<String> },
    SquashMessage { revision: String },
    RebaseDestination { revision: String },
}

impl TextInputAction {
    pub fn cancel_label(&self) -> &'static str {
        match self {
            Self::Save => "save",
            Self::Describe { .. } => "describe",
            Self::BranchCreate { .. } => "branch create",
            Self::SquashMessage { .. } => "squash",
            Self::RebaseDestination { .. } => "rebase",
        }
    }
}

/// One selectable row in a [`PickerModal`].
#[derive(Debug, Clone)]
pub struct PickerItem {
    pub label: String,
    pub value: String,
    pub detail: String,
}

/// Inline list-selection modal.
#[derive(Debug, Clone)]
pub struct PickerModal {
    pub title: String,
    pub prompt: String,
    pub items: Vec<PickerItem>,
    pub selected: usize,
    pub action: PickerAction,
}

/// Action triggered when a [`PickerModal`] item is selected with `Enter`.
#[derive(Debug, Clone)]
pub enum PickerAction {
    SwitchBranch,
    SwitchDirtyStrategy { target: String },
    BranchDelete,
    RebaseDestination { revision: String },
}

impl PickerAction {
    pub fn cancel_label(&self) -> &'static str {
        match self {
            Self::SwitchBranch | Self::SwitchDirtyStrategy { .. } => "switch",
            Self::BranchDelete => "branch delete",
            Self::RebaseDestination { .. } => "rebase",
        }
    }
}

/// Dry-run preview confirmation modal for history-rewriting or destructive operations.
#[derive(Debug, Clone)]
pub struct ConfirmPreviewModal {
    pub title: String,
    pub command_summary: String,
    pub preview_lines: Vec<String>,
    pub is_noop: bool,
    pub action: ConfirmAction,
}

/// Confirmed write action executed when the user presses `y`/`Y` in [`ConfirmPreviewModal`].
#[derive(Debug, Clone)]
pub enum ConfirmAction {
    Squash {
        revision: String,
        message: Option<String>,
    },
    Rebase {
        revision: String,
        destination: String,
    },
    Abandon {
        revision: String,
    },
    Restore {
        from: Option<String>,
        path: Option<String>,
    },
    SwitchDirty {
        target: String,
        carry: bool,
        discard: bool,
    },
    BranchDelete {
        name: String,
    },
}

impl ConfirmAction {
    pub fn cancel_label(&self) -> &'static str {
        match self {
            Self::Squash { .. } => "squash",
            Self::Rebase { .. } => "rebase",
            Self::Abandon { .. } => "abandon",
            Self::Restore { .. } => "restore",
            Self::SwitchDirty { .. } => "switch",
            Self::BranchDelete { .. } => "branch delete",
        }
    }
}

const CUSTOM_REVSET_SENTINEL: &str = "__ord_tui_custom_revset__";

impl App {
    /// Opens the inline `ord save` commit-message modal.
    pub fn open_save_modal(&mut self) {
        self.write_modal = Some(WriteModal::TextInput(TextInputModal {
            title: " Save Working Copy (ord save) ".to_owned(),
            prompt: "Enter commit message for `ord save -m <message>`:".to_owned(),
            input: String::new(),
            allow_empty: false,
            action: TextInputAction::Save,
        }));
    }

    /// Opens the inline `ord describe` modal for the selected revision (Log) or `@` (Status).
    pub fn open_describe_modal(&mut self) {
        let (revision, initial, label) = if self.active_tab == Tab::Log {
            let Some(rev) = self.log.revisions.get(self.log_selected) else {
                self.set_info("no revision selected to describe");
                return;
            };
            (
                Some(rev.revision.clone()),
                rev.description.lines().next().unwrap_or("").to_owned(),
                short_id(&rev.change_id, 8).to_owned(),
            )
        } else {
            (None, String::new(), "@".to_owned())
        };
        self.write_modal = Some(WriteModal::TextInput(TextInputModal {
            title: format!(" Describe Revision ({label}) "),
            prompt: "Enter new description (Enter to apply, Esc to cancel):".to_owned(),
            input: initial,
            allow_empty: true,
            action: TextInputAction::Describe { revision },
        }));
    }

    /// Opens the inline `ord branch create` modal.
    pub fn open_branch_create_modal(&mut self) {
        let (revision, target_label) = if self.active_tab == Tab::Log {
            if let Some(rev) = self.log.revisions.get(self.log_selected) {
                (
                    Some(rev.revision.clone()),
                    short_id(&rev.change_id, 8).to_owned(),
                )
            } else {
                (None, "@-".to_owned())
            }
        } else {
            (None, "@-".to_owned())
        };
        self.write_modal = Some(WriteModal::TextInput(TextInputModal {
            title: format!(" Create Branch at {target_label} "),
            prompt: "Enter new branch name:".to_owned(),
            input: String::new(),
            allow_empty: false,
            action: TextInputAction::BranchCreate { revision },
        }));
    }

    /// Opens the branch picker for `ord branch delete`.
    pub fn open_branch_delete_picker(&mut self) {
        let tab = self.active_tab;
        match self.client.branch_list() {
            Ok(list) => {
                if list.branches.is_empty() {
                    self.set_info("no local branches to delete");
                    return;
                }
                let items = list
                    .branches
                    .iter()
                    .map(|b| {
                        let active = if b.active { " (active)" } else { "" };
                        PickerItem {
                            label: format!("{}{active}", b.name),
                            value: b.name.clone(),
                            detail: format!(
                                "{} {}",
                                short_id(&b.change_id, 8),
                                short_id(&b.revision, 8)
                            ),
                        }
                    })
                    .collect();
                self.write_modal = Some(WriteModal::Picker(PickerModal {
                    title: " Delete Branch (ord branch delete) ".to_owned(),
                    prompt: "Select a branch to delete (Enter to confirm, Esc to cancel):"
                        .to_owned(),
                    items,
                    selected: 0,
                    action: PickerAction::BranchDelete,
                }));
            }
            Err(err) => self.set_error(tab, &err),
        }
    }

    /// Opens the branch picker for `ord switch`.
    pub fn open_switch_picker(&mut self) {
        let tab = self.active_tab;
        match self.client.branch_list() {
            Ok(list) => {
                if list.branches.is_empty() {
                    self.set_info("no local branches to switch to (press B to create one)");
                    return;
                }
                let items = list
                    .branches
                    .iter()
                    .map(|b| {
                        let active = if b.active { " *" } else { "" };
                        PickerItem {
                            label: format!("{}{active}", b.name),
                            value: b.name.clone(),
                            detail: format!(
                                "{} {}",
                                short_id(&b.change_id, 8),
                                short_id(&b.revision, 8)
                            ),
                        }
                    })
                    .collect();
                self.write_modal = Some(WriteModal::Picker(PickerModal {
                    title: " Switch Branch (ord switch) ".to_owned(),
                    prompt: "Select a branch to switch to (Enter to select, Esc to cancel):"
                        .to_owned(),
                    items,
                    selected: 0,
                    action: PickerAction::SwitchBranch,
                }));
            }
            Err(err) => self.set_error(tab, &err),
        }
    }

    /// Opens the optional-message modal for `ord squash` on the selected Log revision.
    pub fn open_squash_modal(&mut self) {
        let Some(rev) = self.log.revisions.get(self.log_selected) else {
            self.set_info("no revision selected to squash");
            return;
        };
        let revision = rev.revision.clone();
        let short = short_id(&rev.change_id, 8).to_owned();
        self.write_modal = Some(WriteModal::TextInput(TextInputModal {
            title: format!(" Squash Revision ({short}) "),
            prompt: "Optional combined message (leave empty to keep default, Enter for dry-run preview):".to_owned(),
            input: String::new(),
            allow_empty: true,
            action: TextInputAction::SquashMessage { revision },
        }));
    }

    /// Opens the destination picker for `ord rebase` on the selected Log revision.
    pub fn open_rebase_picker(&mut self) {
        let Some(rev) = self.log.revisions.get(self.log_selected) else {
            self.set_info("no revision selected to rebase");
            return;
        };
        let revision = rev.revision.clone();
        let short = short_id(&rev.change_id, 8).to_owned();
        let mut items: Vec<PickerItem> = Vec::new();
        if let Ok(branches) = self.client.branch_list() {
            for b in branches.branches {
                items.push(PickerItem {
                    label: format!("branch: {}", b.name),
                    value: b.name,
                    detail: format!("{} {}", short_id(&b.change_id, 8), short_id(&b.revision, 8)),
                });
            }
        }
        for candidate in &self.log.revisions {
            if candidate.revision == revision {
                continue;
            }
            let desc = candidate
                .description
                .lines()
                .next()
                .unwrap_or("(no description)");
            items.push(PickerItem {
                label: format!(
                    "{} {}",
                    short_id(&candidate.change_id, 8),
                    short_id(&candidate.revision, 8)
                ),
                value: candidate.revision.clone(),
                detail: desc.to_owned(),
            });
        }
        items.push(PickerItem {
            label: "[Enter custom destination revset...]".to_owned(),
            value: CUSTOM_REVSET_SENTINEL.to_owned(),
            detail: "type any branch name, change ID, or revset".to_owned(),
        });
        self.write_modal = Some(WriteModal::Picker(PickerModal {
            title: format!(" Rebase {short} onto Destination "),
            prompt: "Select destination revision or branch (Enter for dry-run preview):".to_owned(),
            items,
            selected: 0,
            action: PickerAction::RebaseDestination { revision },
        }));
    }

    /// Runs `ord restore --dry-run` for the selected Status file and opens confirmation modal.
    pub fn preview_restore_selected(&mut self) {
        let Some(change) = self.status.changes.get(self.status_selected) else {
            self.set_info("working copy is clean (nothing to restore)");
            return;
        };
        let path = change.path.clone();
        match self.client.restore(None, &[path.as_str()], true) {
            Ok(plan) => {
                let mut lines = vec![format!("Restore `{path}` from {}", plan.from)];
                if plan.working_copy_changes.is_empty() {
                    lines.push("No working-copy file changes planned.".to_owned());
                } else {
                    lines.push("Planned working-copy actions:".to_owned());
                    for c in &plan.working_copy_changes {
                        lines.push(format!("  - [{}] {}", c.action, c.path));
                    }
                }
                self.write_modal = Some(WriteModal::ConfirmPreview(ConfirmPreviewModal {
                    title: " Confirm Working-Copy Restore ".to_owned(),
                    command_summary: format!("Dry-Run Preview: ord restore -- {path}"),
                    preview_lines: lines,
                    is_noop: plan.working_copy_changes.is_empty(),
                    action: ConfirmAction::Restore {
                        from: None,
                        path: Some(path),
                    },
                }));
            }
            Err(err) => self.set_error(Tab::Status, &err),
        }
    }

    /// Runs `ord abandon --dry-run` for the selected Log revision and opens confirmation modal.
    pub fn preview_abandon_selected(&mut self) {
        let Some(rev) = self.log.revisions.get(self.log_selected) else {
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
                self.write_modal = Some(WriteModal::ConfirmPreview(ConfirmPreviewModal {
                    title: " Confirm Abandon Revision ".to_owned(),
                    command_summary: format!("Dry-Run Preview: ord abandon {short}"),
                    preview_lines: lines,
                    is_noop: plan.abandoned_count == 0,
                    action: ConfirmAction::Abandon { revision },
                }));
            }
            Err(err) => self.set_error(Tab::Log, &err),
        }
    }

    /// Handles a key event while `self.write_modal` is active.
    pub(crate) fn handle_write_modal_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            if let Some(modal) = self.write_modal.take() {
                self.set_info(format!(
                    "{} canceled (no repository changes made)",
                    modal.cancel_label()
                ));
            }
            return;
        }

        let Some(mut modal) = self.write_modal.take() else {
            return;
        };

        match &mut modal {
            WriteModal::TextInput(ti) => match key.code {
                KeyCode::Enter => {
                    let value = ti.input.trim().to_owned();
                    if value.is_empty() && !ti.allow_empty {
                        self.write_modal = Some(modal);
                        self.set_info("input cannot be empty (press Esc to cancel)");
                        return;
                    }
                    let action = ti.action.clone();
                    self.submit_text_input(action, value);
                }
                KeyCode::Backspace => {
                    ti.input.pop();
                    self.write_modal = Some(modal);
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    ti.input.push(c);
                    self.write_modal = Some(modal);
                }
                _ => {
                    self.write_modal = Some(modal);
                }
            },
            WriteModal::Picker(picker) => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    if picker.selected + 1 < picker.items.len() {
                        picker.selected += 1;
                    }
                    self.write_modal = Some(modal);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    picker.selected = picker.selected.saturating_sub(1);
                    self.write_modal = Some(modal);
                }
                KeyCode::Enter => {
                    let chosen = picker.items.get(picker.selected).cloned();
                    let action = picker.action.clone();
                    if let Some(item) = chosen {
                        self.submit_picker(action, item);
                    }
                }
                _ => {
                    self.write_modal = Some(modal);
                }
            },
            WriteModal::ConfirmPreview(confirm) => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if confirm.is_noop {
                        self.set_info(format!(
                            "nothing to do for {}",
                            confirm.action.cancel_label()
                        ));
                        return;
                    }
                    let action = confirm.action.clone();
                    self.execute_confirmed_action(action);
                }
                KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.set_info(format!(
                        "{} canceled (no repository changes made)",
                        confirm.action.cancel_label()
                    ));
                }
                _ => {
                    self.write_modal = Some(modal);
                }
            },
        }
    }

    fn submit_text_input(&mut self, action: TextInputAction, value: String) {
        let tab = self.active_tab;
        match action {
            TextInputAction::Save => match self.client.save(&value, false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.refresh_after_mutation(format!(
                        "saved change {} (op {})",
                        short_id(&res.change_id, 8),
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_error(tab, &err),
            },
            TextInputAction::Describe { revision } => {
                match self.client.describe(&value, revision.as_deref(), false) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.refresh_after_mutation(format!(
                            "described {} (op {})",
                            res.change_prefix,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(tab, &err),
                }
            }
            TextInputAction::BranchCreate { revision } => {
                match self.client.branch_create(&value, revision.as_deref()) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.refresh_after_mutation(format!(
                            "created branch {} at {} (op {})",
                            res.name,
                            short_id(&res.change_id, 8),
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(tab, &err),
                }
            }
            TextInputAction::SquashMessage { revision } => {
                let message = if value.is_empty() { None } else { Some(value) };
                self.preview_squash(revision, message);
            }
            TextInputAction::RebaseDestination { revision } => {
                self.preview_rebase(revision, value);
            }
        }
    }

    fn submit_picker(&mut self, action: PickerAction, item: PickerItem) {
        let tab = self.active_tab;
        match action {
            PickerAction::SwitchBranch => {
                let target = item.value;
                if self.status.changes.is_empty() {
                    match self.client.switch(&target, SwitchOptions::default()) {
                        Ok(res) => {
                            let op = res.op_id.as_deref().unwrap_or("-");
                            self.refresh_after_mutation(format!(
                                "switched to {} (op {})",
                                target,
                                short_id(op, 12)
                            ));
                        }
                        Err(err) => self.set_error(tab, &err),
                    }
                } else {
                    self.write_modal = Some(WriteModal::Picker(PickerModal {
                        title: format!(" Dirty Working Copy: Switch to {target} "),
                        prompt: "Working copy has unsaved edits. Choose how to proceed:"
                            .to_owned(),
                        items: vec![
                            PickerItem {
                                label: "Carry unsaved edits (--carry)".to_owned(),
                                value: "carry".to_owned(),
                                detail: "preview merging working-copy edits onto target".to_owned(),
                            },
                            PickerItem {
                                label: "Discard unsaved edits (--discard)".to_owned(),
                                value: "discard".to_owned(),
                                detail: "preview saving edits to an orphaned snapshot and switching cleanly".to_owned(),
                            },
                        ],
                        selected: 0,
                        action: PickerAction::SwitchDirtyStrategy { target },
                    }));
                }
            }
            PickerAction::SwitchDirtyStrategy { target } => {
                let carry = item.value == "carry";
                let discard = item.value == "discard";
                self.preview_dirty_switch(target, carry, discard);
            }
            PickerAction::BranchDelete => {
                let name = item.value;
                self.write_modal = Some(WriteModal::ConfirmPreview(ConfirmPreviewModal {
                    title: " Confirm Branch Delete ".to_owned(),
                    command_summary: format!("Confirm: ord branch delete -- {name}"),
                    preview_lines: vec![
                        format!("Branch `{name}` ({}) will be deleted.", item.detail),
                        "Commits remain reachable in the operation log.".to_owned(),
                    ],
                    is_noop: false,
                    action: ConfirmAction::BranchDelete { name },
                }));
            }
            PickerAction::RebaseDestination { revision } => {
                if item.value == CUSTOM_REVSET_SENTINEL {
                    self.write_modal = Some(WriteModal::TextInput(TextInputModal {
                        title: " Rebase Destination Revset ".to_owned(),
                        prompt: "Enter destination branch, change ID, or revset:".to_owned(),
                        input: String::new(),
                        allow_empty: false,
                        action: TextInputAction::RebaseDestination { revision },
                    }));
                } else {
                    self.preview_rebase(revision, item.value);
                }
            }
        }
    }

    fn preview_squash(&mut self, revision: String, message: Option<String>) {
        match self
            .client
            .squash(Some(&revision), message.as_deref(), true)
        {
            Ok(plan) => {
                let mut lines = vec![format!(
                    "Would squash {} into {} (new rev {}).",
                    plan.source_change_prefix, plan.dest_change_prefix, plan.dest_revision_prefix
                )];
                if let Some(msg) = &message {
                    lines.push(format!("Message: {msg}"));
                }
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Warning: {} revision(s) would introduce conflicts.",
                        plan.conflicts.len()
                    ));
                }
                self.write_modal = Some(WriteModal::ConfirmPreview(ConfirmPreviewModal {
                    title: " Confirm Squash ".to_owned(),
                    command_summary: format!(
                        "Dry-Run Preview: ord squash -r {}",
                        short_id(&revision, 12)
                    ),
                    preview_lines: lines,
                    is_noop: false,
                    action: ConfirmAction::Squash { revision, message },
                }));
            }
            Err(err) => self.set_error(Tab::Log, &err),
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
                    lines.push(format!(
                        "Would rebase {} revision(s) onto `{destination}`.",
                        plan.rebased_count
                    ));
                    if !plan.conflicts.is_empty() {
                        lines.push(format!(
                            "Warning: {} revision(s) would introduce conflicts.",
                            plan.conflicts.len()
                        ));
                    }
                    if !plan.working_copy_changes.is_empty() {
                        lines.push("Planned working-copy actions:".to_owned());
                        for c in &plan.working_copy_changes {
                            lines.push(format!("  - [{}] {}", c.action, c.path));
                        }
                    }
                }
                self.write_modal = Some(WriteModal::ConfirmPreview(ConfirmPreviewModal {
                    title: " Confirm Rebase ".to_owned(),
                    command_summary: format!(
                        "Dry-Run Preview: ord rebase -r {} -d {}",
                        short_id(&revision, 12),
                        destination
                    ),
                    preview_lines: lines,
                    is_noop: plan.noop,
                    action: ConfirmAction::Rebase {
                        revision,
                        destination,
                    },
                }));
            }
            Err(err) => self.set_error(Tab::Log, &err),
        }
    }

    fn preview_dirty_switch(&mut self, target: String, carry: bool, discard: bool) {
        let tab = self.active_tab;
        let opts = SwitchOptions {
            carry,
            discard,
            dry_run: true,
            ..SwitchOptions::default()
        };
        match self.client.switch(&target, opts) {
            Ok(plan) => {
                let mode = if carry { "--carry" } else { "--discard" };
                let mut lines = vec![format!(
                    "Would switch to `{target}` ({}) with {mode}.",
                    short_id(&plan.change_id, 8)
                )];
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Warning: {} path(s) would conflict: {}",
                        plan.conflicts.len(),
                        plan.conflicts.join(", ")
                    ));
                }
                if !plan.paths.is_empty() {
                    lines.push("Planned working-copy actions:".to_owned());
                    for p in &plan.paths {
                        lines.push(format!("  - [{}] {}", p.action, p.path));
                    }
                }
                self.write_modal = Some(WriteModal::ConfirmPreview(ConfirmPreviewModal {
                    title: " Confirm Dirty Switch ".to_owned(),
                    command_summary: format!("Dry-Run Preview: ord switch {mode} -- {target}"),
                    preview_lines: lines,
                    is_noop: false,
                    action: ConfirmAction::SwitchDirty {
                        target,
                        carry,
                        discard,
                    },
                }));
            }
            Err(err) => self.set_error(tab, &err),
        }
    }

    fn execute_confirmed_action(&mut self, action: ConfirmAction) {
        let tab = self.active_tab;
        match action {
            ConfirmAction::Squash { revision, message } => {
                match self
                    .client
                    .squash(Some(&revision), message.as_deref(), false)
                {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.refresh_after_mutation(format!(
                            "squashed {} into {} (op {})",
                            res.source_change_prefix,
                            res.dest_change_prefix,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(tab, &err),
                }
            }
            ConfirmAction::Rebase {
                revision,
                destination,
            } => match self.client.rebase(&destination, Some(&revision), false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.refresh_after_mutation(format!(
                        "rebased {} revision(s) onto {} (op {})",
                        res.rebased_count,
                        destination,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_error(tab, &err),
            },
            ConfirmAction::Abandon { revision } => match self.client.abandon(&revision, false) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.refresh_after_mutation(format!(
                        "abandoned {} revision(s) (op {})",
                        res.abandoned_count,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_error(tab, &err),
            },
            ConfirmAction::Restore { from, path } => {
                let paths: Vec<&str> = path.iter().map(String::as_str).collect();
                match self.client.restore(from.as_deref(), &paths, false) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.refresh_after_mutation(format!(
                            "restored {} path(s) from {} (op {})",
                            res.paths.len(),
                            res.from,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(tab, &err),
                }
            }
            ConfirmAction::SwitchDirty {
                target,
                carry,
                discard,
            } => {
                let opts = SwitchOptions {
                    carry,
                    discard,
                    ..SwitchOptions::default()
                };
                match self.client.switch(&target, opts) {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.refresh_after_mutation(format!(
                            "switched to {} (op {})",
                            target,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_error(tab, &err),
                }
            }
            ConfirmAction::BranchDelete { name } => match self.client.branch_delete(&name) {
                Ok(res) => {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.refresh_after_mutation(format!(
                        "deleted branch {} (op {})",
                        res.name,
                        short_id(op, 12)
                    ));
                }
                Err(err) => self.set_error(tab, &err),
            },
        }
    }

    pub(crate) fn refresh_after_mutation(&mut self, banner_msg: String) {
        self.loaded_tabs = [false; 8];
        self.banner = None;
        self.fatal_error_locked = false;
        self.pane_error_counts = [0; 8];
        self.refresh_tab(Tab::Status);
        if self.active_tab != Tab::Status {
            self.refresh_tab(self.active_tab);
        }
        self.set_info(banner_msg);
    }
}
