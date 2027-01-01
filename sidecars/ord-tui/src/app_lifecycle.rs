//! `Tab::Agents` and `Tab::Workspaces` lifecycle workflows for [`App`].

use crate::app::{App, Tab};
use crate::keymap::Action;
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal, PromptAction,
    TextPromptModal,
};
use crate::model::short_id;
use crate::worker::RequestKind;

impl App {
    pub(crate) fn dispatch_lifecycle_action(&mut self, action: Action) {
        match action {
            Action::AgentDiff if self.active_tab == Tab::Agents => self.open_agent_diff(),
            Action::AgentClose if self.active_tab == Tab::Agents => self.open_agent_close_confirm(),
            Action::AgentCheckpoint if self.active_tab == Tab::Agents => {
                self.open_agent_checkpoint_prompt();
            }
            Action::AgentRollback if self.active_tab == Tab::Agents => {
                self.open_agent_rollback_picker();
            }
            Action::AgentCompare if self.active_tab == Tab::Agents => {
                self.open_agent_compare_picker();
            }
            Action::AgentPromote if self.active_tab == Tab::Agents => self.preview_agent_promote(),
            Action::WorkspaceAdd if self.active_tab == Tab::Workspaces => {
                self.open_workspace_add_prompt();
            }
            Action::WorkspaceRename if self.active_tab == Tab::Workspaces => {
                self.open_workspace_rename_prompt();
            }
            Action::WorkspaceRemove if self.active_tab == Tab::Workspaces => {
                self.open_workspace_remove_confirm();
            }
            Action::WorkspaceForget if self.active_tab == Tab::Workspaces => {
                self.open_workspace_forget_confirm();
            }
            Action::WorkspacePrune if self.active_tab == Tab::Workspaces => {
                self.preview_workspace_prune();
            }
            Action::WorkspaceUpdateStale if self.active_tab == Tab::Workspaces => {
                self.open_workspace_update_stale_confirm();
            }
            _ => {}
        }
    }

    pub(crate) fn submit_lifecycle_or_ops_prompt(&mut self, prompt: TextPromptModal) {
        let trimmed = prompt.input.trim().to_owned();
        match prompt.action {
            PromptAction::AdHocCommand => self.submit_adhoc_command(&trimmed),
            PromptAction::CustomCommandPrompt { command_id } => {
                self.submit_custom_command_prompt(&command_id, trimmed);
            }
            PromptAction::AgentCheckpoint => self.submit_agent_checkpoint_prompt(trimmed),
            PromptAction::WorkspaceAdd => self.submit_workspace_add_prompt(trimmed),
            PromptAction::WorkspaceRename { old_name } => {
                self.submit_workspace_rename_prompt(old_name, trimmed);
            }
            _ => self.submit_ops_prompt(prompt),
        }
    }

    pub(crate) fn submit_lifecycle_or_ops_picker(
        &mut self,
        action: PickerAction,
        item: PickerItem,
    ) {
        match action {
            PickerAction::AgentRollbackTarget { run_id } => {
                self.submit_agent_rollback_picker(run_id, item.value);
            }
            PickerAction::AgentCompareSelect { first_run } => {
                self.submit_agent_compare_picker(first_run, item.value);
            }
            other => self.submit_ops_picker(other, item),
        }
    }

    // --- Agent lifecycle actions ---

    pub(crate) fn open_agent_diff(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected");
            return;
        };
        let run_id = run.run_id.clone();
        let short = short_id(&run_id, 12).to_owned();
        let label = format!("agent run {short}");
        let message = format!("Running `ord agent diff {short}`...");
        self.dispatch_modal_read(
            RequestKind::AgentDiff { run_id, label },
            " Loading Agent Diff ",
            message,
        );
    }

    pub(crate) fn open_agent_close_confirm(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected to close");
            return;
        };
        let run_id = run.run_id.clone();
        let short = short_id(&run_id, 12);
        let lines = vec![
            format!("Run ID: {run_id}"),
            format!("Status: {}", run.status),
            "Records a Device-signed RUN_CLOSED operation if the run wrapper has died.".to_owned(),
        ];
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title: " Confirm Close Agent Run ".to_owned(),
            header: format!("Preview: ord agent close {short}"),
            lines,
            confirm_prompt:
                "Press [y] to execute `ord agent close --json`, or [n]/[Esc] to cancel.".to_owned(),
            scroll: 0,
            action: ConfirmAction::AgentClose {
                run_id,
                snapshot: false,
            },
        }));
    }

    pub(crate) fn open_agent_checkpoint_prompt(&mut self) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Create Agent Checkpoint ",
            "Checkpoint name (optional note after `:`, e.g. `pre-refactor: before edits`):",
            String::new(),
            "Enter: Record checkpoint | Esc: Cancel",
            PromptAction::AgentCheckpoint,
            false,
        )));
    }

    pub(crate) fn open_agent_rollback_picker(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected to roll back");
            return;
        };
        let run_id = run.run_id.clone();
        let short = short_id(&run_id, 12);
        let mut items = vec![PickerItem {
            label: "Run start (--to-start)".to_owned(),
            detail: "Restore working copy to the run's initial snapshot".to_owned(),
            value: "__to_start__".to_owned(),
        }];
        if let Some(detail) = self.agent_detail.as_ref().filter(|d| d.run_id == run_id) {
            for cp in &detail.checkpoints {
                items.push(PickerItem {
                    label: format!("Checkpoint: {}", cp.name),
                    detail: cp.message.clone().unwrap_or_default(),
                    value: cp.name.clone(),
                });
            }
        }
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Rollback Agent Run ".to_owned(),
            subtitle: format!(
                "Select rollback target for run {short} (previews with `--dry-run --json`):"
            ),
            items,
            selected: 0,
            action: PickerAction::AgentRollbackTarget { run_id },
        }));
    }

    pub(crate) fn open_agent_compare_picker(&mut self) {
        let Some(first) = self.selected_agent_run() else {
            self.set_info("no agent run selected to compare");
            return;
        };
        let first_run = first.run_id.clone();
        let items: Vec<PickerItem> = self
            .agents
            .runs
            .iter()
            .filter(|r| r.run_id != first_run)
            .map(|r| PickerItem {
                label: format!("{} [{}]", short_id(&r.run_id, 12), r.status),
                detail: r
                    .workload
                    .clone()
                    .or_else(|| r.description.clone())
                    .unwrap_or_default(),
                value: r.run_id.clone(),
            })
            .collect();
        if items.is_empty() {
            self.set_info("need at least two recorded agent runs to compare");
            return;
        }
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Compare Agent Runs ".to_owned(),
            subtitle: format!(
                "Select a second run to compare against {}:",
                short_id(&first_run, 12)
            ),
            items,
            selected: 0,
            action: PickerAction::AgentCompareSelect { first_run },
        }));
    }

    pub(crate) fn preview_agent_promote(&mut self) {
        let Some(run) = self.selected_agent_run() else {
            self.set_info("no agent run selected to promote");
            return;
        };
        let run_id = run.run_id.clone();
        let short = short_id(&run_id, 12);
        let message = format!("Running `ord agent promote {short} --dry-run`...");
        self.dispatch_modal_read(
            RequestKind::AgentPromote {
                run_id,
                save: false,
                message: None,
                dry_run: true,
            },
            " Loading Promote Preview ",
            message,
        );
    }

    // --- Workspace lifecycle actions ---

    pub(crate) fn open_workspace_add_prompt(&mut self) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Add Workspace ",
            "Directory path for new workspace (optional `name` after space, e.g. `../ws-feat feat`):",
            String::new(),
            "Enter: Preview workspace add | Esc: Cancel",
            PromptAction::WorkspaceAdd,
            false,
        )));
    }

    pub(crate) fn open_workspace_rename_prompt(&mut self) {
        let Some(ws) = self.selected_workspace() else {
            self.set_info("no workspace selected to rename");
            return;
        };
        if ws.name == "default" {
            self.set_info("cannot rename the primary `default` workspace");
            return;
        }
        let old_name = ws.name.clone();
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Rename Workspace ",
            format!("New name for secondary workspace `{old_name}`:"),
            old_name.clone(),
            "Enter: Preview rename | Esc: Cancel",
            PromptAction::WorkspaceRename { old_name },
            false,
        )));
    }

    pub(crate) fn open_workspace_remove_confirm(&mut self) {
        let Some(ws) = self.selected_workspace() else {
            self.set_info("no workspace selected to remove");
            return;
        };
        if ws.name == "default" {
            self.set_info("cannot remove the primary `default` workspace");
            return;
        }
        let name = ws.name.clone();
        let mut lines = vec![
            format!("Workspace: {name}"),
            format!("Path: {}", ws.path.as_deref().unwrap_or("(unknown)")),
            format!("Dirty files: {}", ws.dirty_count),
        ];
        if ws.has_conflict {
            lines.push("Warning: workspace currently has unresolved conflicts.".to_owned());
        }
        lines.push("Removes the workspace directory, registry entry, and View entry.".to_owned());
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title: " Confirm Remove Workspace ".to_owned(),
            header: format!("Preview: ord workspace remove {name}"),
            lines,
            confirm_prompt:
                "Press [y] to execute `ord workspace remove --json`, or [n]/[Esc] to cancel."
                    .to_owned(),
            scroll: 0,
            action: ConfirmAction::WorkspaceRemove { name, force: false },
        }));
    }

    pub(crate) fn open_workspace_forget_confirm(&mut self) {
        let Some(ws) = self.selected_workspace() else {
            self.set_info("no workspace selected to forget");
            return;
        };
        if ws.name == "default" {
            self.set_info("cannot forget the primary `default` workspace");
            return;
        }
        let name = ws.name.clone();
        let lines = vec![
            format!("Workspace: {name}"),
            format!("Path: {}", ws.path.as_deref().unwrap_or("(unknown)")),
            "Stops tracking this workspace in the repository View (leaves directory on disk)."
                .to_owned(),
        ];
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title: " Confirm Forget Workspace ".to_owned(),
            header: format!("Preview: ord workspace forget {name}"),
            lines,
            confirm_prompt:
                "Press [y] to execute `ord workspace forget --json`, or [n]/[Esc] to cancel."
                    .to_owned(),
            scroll: 0,
            action: ConfirmAction::WorkspaceForget { name },
        }));
    }

    pub(crate) fn preview_workspace_prune(&mut self) {
        self.dispatch_modal_read(
            RequestKind::WorkspacePrune { dry_run: true },
            " Loading Workspace Prune Preview ",
            "Running `ord workspace prune --dry-run`...",
        );
    }

    pub(crate) fn open_workspace_update_stale_confirm(&mut self) {
        let current_name = self
            .workspaces
            .workspaces
            .iter()
            .find(|w| w.current)
            .map(|w| w.name.as_str())
            .unwrap_or("current");
        let lines = vec![
            format!("Target workspace: {current_name}"),
            "Updates a stale workspace working copy to match its current revision in the View."
                .to_owned(),
        ];
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title: " Confirm Update Stale Workspace ".to_owned(),
            header: "Preview: ord workspace update-stale".to_owned(),
            lines,
            confirm_prompt:
                "Press [y] to execute `ord workspace update-stale --json`, or [n]/[Esc] to cancel."
                    .to_owned(),
            scroll: 0,
            action: ConfirmAction::WorkspaceUpdateStale,
        }));
    }

    // --- Prompt / Picker / Confirm submit helpers ---

    pub(crate) fn submit_agent_checkpoint_prompt(&mut self, trimmed: String) {
        if trimmed.is_empty() {
            self.set_info("checkpoint canceled: name cannot be empty");
            return;
        }
        let (name, message) = match trimmed.split_once(':') {
            Some((n, m)) => (n.trim().to_owned(), Some(m.trim().to_owned())),
            None => (trimmed, None),
        };
        if name.is_empty() {
            self.set_info("checkpoint canceled: name cannot be empty");
            return;
        }
        let status_msg = format!("Running `ord agent checkpoint {name}`...");
        self.dispatch_write_mutation(
            RequestKind::AgentCheckpoint { name, message },
            " Recording Agent Checkpoint ",
            status_msg,
        );
    }

    pub(crate) fn submit_workspace_add_prompt(&mut self, trimmed: String) {
        if trimmed.is_empty() {
            self.set_info("workspace add canceled: path cannot be empty");
            return;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(path) = parts.next().map(ToOwned::to_owned) else {
            self.set_info("workspace add canceled: path cannot be empty");
            return;
        };
        let name = parts.next().map(ToOwned::to_owned);
        let revision = parts.next().map(ToOwned::to_owned);
        let mut lines = vec![format!("Path: {path}")];
        if let Some(n) = &name {
            lines.push(format!("Name: {n}"));
        }
        if let Some(r) = &revision {
            lines.push(format!("Base revision: {r}"));
        }
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title: " Confirm Add Workspace ".to_owned(),
            header: format!("Preview: ord workspace add {path}"),
            lines,
            confirm_prompt:
                "Press [y] to execute `ord workspace add --json`, or [n]/[Esc] to cancel."
                    .to_owned(),
            scroll: 0,
            action: ConfirmAction::WorkspaceAdd {
                path,
                name,
                revision,
            },
        }));
    }

    pub(crate) fn submit_workspace_rename_prompt(&mut self, old_name: String, trimmed: String) {
        if trimmed.is_empty() || trimmed == old_name {
            self.set_info("workspace rename canceled");
            return;
        }
        let new_name = trimmed;
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title: " Confirm Rename Workspace ".to_owned(),
            header: format!("Preview: ord workspace rename {old_name} {new_name}"),
            lines: vec![
                format!("Old name: {old_name}"),
                format!("New name: {new_name}"),
            ],
            confirm_prompt:
                "Press [y] to execute `ord workspace rename --json`, or [n]/[Esc] to cancel."
                    .to_owned(),
            scroll: 0,
            action: ConfirmAction::WorkspaceRename { old_name, new_name },
        }));
    }

    pub(crate) fn submit_agent_rollback_picker(&mut self, run_id: String, value: String) {
        let to_start = value == "__to_start__";
        let checkpoint = (!to_start).then_some(value);
        let short = short_id(&run_id, 12);
        let target_label = if to_start {
            "--to-start".to_owned()
        } else {
            checkpoint.clone().unwrap_or_default()
        };
        let message =
            format!("Running `ord agent rollback {target_label} --run {short} --dry-run`...");
        self.dispatch_modal_read(
            RequestKind::AgentRollback {
                run_id,
                checkpoint,
                to_start,
                dry_run: true,
            },
            " Loading Rollback Preview ",
            message,
        );
    }

    pub(crate) fn submit_agent_compare_picker(&mut self, first_run: String, second_run: String) {
        let message = format!(
            "Running `ord agent compare --stat {} {}`...",
            short_id(&first_run, 12),
            short_id(&second_run, 12)
        );
        self.dispatch_modal_read(
            RequestKind::AgentCompare {
                run_a: first_run,
                run_b: second_run,
            },
            " Comparing Agent Runs ",
            message,
        );
    }

    pub(crate) fn execute_lifecycle_or_ops_confirm(&mut self, action: ConfirmAction) {
        match action {
            ConfirmAction::AgentClose { run_id, snapshot } => {
                let short = short_id(&run_id, 12);
                let msg = format!("Running `ord agent close {short}`...");
                self.dispatch_write_mutation(
                    RequestKind::AgentClose {
                        run_id: Some(run_id),
                        all: false,
                        snapshot,
                    },
                    " Closing Agent Run ",
                    msg,
                );
            }
            ConfirmAction::AgentRollback {
                run_id,
                checkpoint,
                to_start,
            } => {
                let short = short_id(&run_id, 12);
                let msg = format!("Running `ord agent rollback --run {short}`...");
                self.dispatch_write_mutation(
                    RequestKind::AgentRollback {
                        run_id,
                        checkpoint,
                        to_start,
                        dry_run: false,
                    },
                    " Rolling Back Agent Run ",
                    msg,
                );
            }
            ConfirmAction::AgentPromote {
                run_id,
                save,
                message,
            } => {
                let short = short_id(&run_id, 12);
                let msg = format!("Running `ord agent promote {short}`...");
                self.dispatch_write_mutation(
                    RequestKind::AgentPromote {
                        run_id,
                        save,
                        message,
                        dry_run: false,
                    },
                    " Promoting Agent Run ",
                    msg,
                );
            }
            ConfirmAction::WorkspaceAdd {
                path,
                name,
                revision,
            } => {
                let msg = format!("Running `ord workspace add {path}`...");
                self.dispatch_write_mutation(
                    RequestKind::WorkspaceAdd {
                        path,
                        name,
                        revision,
                    },
                    " Adding Workspace ",
                    msg,
                );
            }
            ConfirmAction::WorkspaceRename { old_name, new_name } => {
                let msg = format!("Running `ord workspace rename {old_name} {new_name}`...");
                self.dispatch_write_mutation(
                    RequestKind::WorkspaceRename { old_name, new_name },
                    " Renaming Workspace ",
                    msg,
                );
            }
            ConfirmAction::WorkspaceRemove { name, force } => {
                let msg = format!("Running `ord workspace remove {name}`...");
                self.dispatch_write_mutation(
                    RequestKind::WorkspaceRemove { name, force },
                    " Removing Workspace ",
                    msg,
                );
            }
            ConfirmAction::WorkspaceForget { name } => {
                let msg = format!("Running `ord workspace forget {name}`...");
                self.dispatch_write_mutation(
                    RequestKind::WorkspaceForget { name },
                    " Forgetting Workspace ",
                    msg,
                );
            }
            ConfirmAction::WorkspacePrune => {
                self.dispatch_write_mutation(
                    RequestKind::WorkspacePrune { dry_run: false },
                    " Pruning Stale Workspaces ",
                    "Running `ord workspace prune`...",
                );
            }
            ConfirmAction::WorkspaceUpdateStale => {
                self.dispatch_write_mutation(
                    RequestKind::WorkspaceUpdateStale,
                    " Updating Stale Workspace ",
                    "Running `ord workspace update-stale`...",
                );
            }
            other => self.execute_ops_confirm(other),
        }
    }
}
