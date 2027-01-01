//! Background worker payload handlers for `Tab::Agents` and `Tab::Workspaces` lifecycle mutations.

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal, OutputModal};
use crate::model::{short_id, UndoFilePlan};
use crate::worker::{RequestId, WorkerPayload};

fn append_plan_lines(lines: &mut Vec<String>, plans: &[UndoFilePlan]) {
    for p in plans {
        lines.push(format!("  - [{}] {}", p.action, p.path));
    }
}

impl App {
    pub(crate) fn apply_lifecycle_worker_payload(&mut self, id: RequestId, payload: WorkerPayload) {
        match payload {
            WorkerPayload::AgentDiff { label, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.diff = data;
                        self.diff_selected = 0;
                        self.diff_scroll = 0;
                        self.diff_hscroll = 0;
                        self.diff_focused_hunk = 0;
                        self.diff_selected_hunks.clear();
                        self.diff_target_label = label.clone();
                        self.diff_rev = None;
                        self.diff_path = None;
                        self.tab_states[Tab::Diff.index()] = TabLoadState::Loaded;
                        self.loaded_tabs[Tab::Diff.index()] = true;
                        self.active_tab = Tab::Diff;
                        self.focused_pane = PaneFocus::Left;
                        self.set_info(format!("loaded diff for {label}"));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentClose(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("closed {} dead agent run(s)", data.closed.len()));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentCheckpoint(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("recorded agent checkpoint `{}`", data.name));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentRollback {
                run_id,
                checkpoint,
                to_start,
                dry_run: true,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let target_desc = if plan.to_start {
                            "run start (--to-start)".to_owned()
                        } else {
                            format!(
                                "checkpoint `{}`",
                                plan.checkpoint
                                    .as_deref()
                                    .or(checkpoint.as_deref())
                                    .unwrap_or("-")
                            )
                        };
                        let mut lines = vec![
                            format!("Run ID: {}", short_id(&plan.run_id, 12)),
                            format!("Target: {target_desc}"),
                            format!("Target operation: {}", short_id(&plan.target_op_id, 12)),
                        ];
                        if plan.working_copy_changes.is_empty() {
                            lines.push("No working-copy file changes.".to_owned());
                        } else {
                            lines.push("Planned working-copy actions:".to_owned());
                            append_plan_lines(&mut lines, &plan.working_copy_changes);
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Agent Rollback ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord agent rollback --run {}",
                                short_id(&run_id, 12)
                            ),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord agent rollback --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::AgentRollback {
                                run_id,
                                checkpoint,
                                to_start,
                            },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentRollback {
                dry_run: false,
                result,
                ..
            } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "rolled back agent run {}",
                            short_id(&data.run_id, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentCompare {
                run_a,
                run_b,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        let mut lines = Vec::new();
                        for run in &data.runs {
                            lines.push(format!(
                                "Run {} [{}] ws={} | {} file(s) (+{} -{}, {} binary, {} checkpoints)",
                                short_id(&run.run_id, 12),
                                run.status,
                                run.workspace,
                                run.changed_file_count,
                                run.added_lines,
                                run.removed_lines,
                                run.binary_files,
                                run.checkpoint_count
                            ));
                        }
                        if data.overlapping_paths.is_empty() {
                            lines.push(String::new());
                            lines.push("No overlapping changed paths between runs.".to_owned());
                        } else {
                            lines.push(String::new());
                            lines.push(format!(
                                "Overlapping paths ({}):",
                                data.overlapping_paths.len()
                            ));
                            for ov in &data.overlapping_paths {
                                let ids: Vec<&str> =
                                    ov.runs.iter().map(|r| short_id(r, 8)).collect();
                                lines.push(format!("  - {} ({})", ov.path, ids.join(", ")));
                            }
                        }
                        self.modal = Some(ActiveModal::Output(OutputModal {
                            title: " Agent Run Comparison ".to_owned(),
                            header: format!(
                                "ord agent compare --stat {} {}",
                                short_id(&run_a, 12),
                                short_id(&run_b, 12)
                            ),
                            lines,
                            scroll: 0,
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentPromote {
                run_id,
                save,
                message,
                dry_run: true,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = vec![
                            format!("Winning run: {}", short_id(&plan.run_id, 12)),
                            format!("Target workspace: {}", plan.workspace),
                            format!("Target operation: {}", short_id(&plan.target_op_id, 12)),
                        ];
                        if !plan.discarded_runs.is_empty() {
                            lines.push(format!(
                                "Discarded runs: {}",
                                plan.discarded_runs.join(", ")
                            ));
                        }
                        if !plan.removed_workspaces.is_empty() {
                            lines.push("Ephemeral workspaces to clean up:".to_owned());
                            for ws in &plan.removed_workspaces {
                                lines.push(format!("  - {}", ws.name));
                            }
                        }
                        if plan.working_copy_changes.is_empty() {
                            lines.push("No working-copy file changes.".to_owned());
                        } else {
                            lines.push("Planned working-copy actions:".to_owned());
                            append_plan_lines(&mut lines, &plan.working_copy_changes);
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Agent Promote ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord agent promote {}",
                                short_id(&run_id, 12)
                            ),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord agent promote --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::AgentPromote {
                                run_id,
                                save,
                                message,
                            },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::AgentPromote {
                dry_run: false,
                result,
                ..
            } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "promoted agent run {} into `{}`",
                            short_id(&data.run_id, 12),
                            data.workspace
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspaceAdd(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("added workspace `{}` at {}", data.name, data.path));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspaceRename(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "renamed workspace `{}` to `{}`",
                            data.old_name, data.new_name
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspaceRemove(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("removed workspace `{}`", data.name));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspaceForget(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("forgot workspace `{}`", data.name));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspacePrune {
                dry_run: true,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        if plan.pruned.is_empty() {
                            self.set_info("no stale workspaces to prune");
                            return;
                        }
                        let mut lines = vec![format!(
                            "Would prune {} stale workspace(s):",
                            plan.pruned.len()
                        )];
                        for entry in &plan.pruned {
                            lines.push(format!("  - {} ({})", entry.name, entry.path));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Workspace Prune ".to_owned(),
                            header: "Dry-Run Preview: ord workspace prune".to_owned(),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord workspace prune --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::WorkspacePrune,
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspacePrune {
                dry_run: false,
                result,
            } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("pruned {} stale workspace(s)", data.pruned.len()));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::WorkspaceUpdateStale(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.invalidate_and_refresh_active();
                        if data.updated {
                            self.set_info(format!("updated stale workspace `{}`", data.workspace));
                        } else {
                            self.set_info(format!(
                                "workspace `{}` is already up to date",
                                data.workspace
                            ));
                        }
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            _ => {}
        }
    }
}
