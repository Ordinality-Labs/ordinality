//! Background worker response handlers for local VCS operations (`merge`, `split`,
//! `revert`, `clean`, and `stash`) routed through the modal worker.

use crate::app::App;
use crate::client_ext::SplitOptions;
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal,
};
use crate::model::short_id;
use crate::model_ext::StashApplyData;
use crate::worker::{RequestId, WorkerPayload};

impl App {
    pub(crate) fn apply_local_ops_modal_payload(&mut self, id: RequestId, payload: WorkerPayload) {
        match payload {
            // --- Modal read-only load ---
            WorkerPayload::StashList { op, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        if data.stashes.is_empty() {
                            self.set_info("no stashes found");
                            return;
                        }
                        let items: Vec<PickerItem> = data
                            .stashes
                            .iter()
                            .map(|s| {
                                let label = s.label.clone().unwrap_or_else(|| s.name.clone());
                                let detail = if s.message.is_empty() {
                                    short_id(s.revision.as_deref().unwrap_or("-"), 8).to_owned()
                                } else {
                                    s.message.clone()
                                };
                                PickerItem {
                                    label,
                                    detail,
                                    value: s.name.clone(),
                                }
                            })
                            .collect();
                        self.modal = Some(ActiveModal::Picker(PickerModal {
                            title: format!(" Select Stash ({op}) "),
                            subtitle: format!("Choose a stash for `ord stash {op}`:"),
                            items,
                            selected: 0,
                            action: PickerAction::StashSelect { op },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            // --- Dry-run previews ---
            WorkerPayload::MergeDryRun { revsets, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        if plan.up_to_date {
                            self.set_info("already up to date (nothing to merge)");
                            return;
                        }
                        let mut lines = Vec::new();
                        if let Some(summary) = plan.summary.as_deref() {
                            lines.push(summary.to_owned());
                        }
                        if !plan.conflicts.is_empty() {
                            let count: usize = plan.conflicts.iter().map(|c| c.paths.len()).sum();
                            lines
                                .push(format!("Warning: merge would produce {count} conflict(s)."));
                        }
                        for wc in &plan.working_copy_changes {
                            lines.push(format!("  - [{}] {}", wc.action, wc.path));
                        }
                        if lines.is_empty() {
                            lines.push(format!("Merge {} into `@`.", revsets.join(", ")));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Merge ".to_owned(),
                            header: format!("Dry-Run Preview: ord merge {}", revsets.join(" ")),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord merge --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Merge { revsets },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::SplitDryRun { options, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = vec![
                            format!("Target change: {}", plan.target_change_prefix),
                            format!(
                                "First revision:  {} ({})",
                                plan.first_change_prefix, plan.first_revision_prefix
                            ),
                            format!(
                                "Second revision: {} ({})",
                                plan.second_change_prefix, plan.second_revision_prefix
                            ),
                        ];
                        if !options.hunks.is_empty() {
                            lines.push(format!("Hunks: {}", options.hunks.join(", ")));
                        }
                        if !options.paths.is_empty() {
                            lines.push(format!("Paths: {}", options.paths.join(", ")));
                        }
                        if !plan.conflicts.is_empty() {
                            lines.push(format!(
                                "Warning: {} replayed revision(s) would conflict.",
                                plan.conflicts.len()
                            ));
                        }
                        crate::app_hunks::append_preview_diff_lines(
                            &mut lines,
                            plan.preview_diff.as_deref(),
                        );
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Split ".to_owned(),
                            header: format!(
                                "Dry-Run Preview: ord split -r {}",
                                options.revision.as_deref().unwrap_or("@")
                            ),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord split --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Split {
                                options: SplitOptions {
                                    dry_run: false,
                                    ..options
                                },
                            },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::RevertDryRun { revsets, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = Vec::new();
                        for s in &plan.summary {
                            lines.push(format!("  - {s}"));
                        }
                        if !plan.conflicts.is_empty() {
                            let count: usize = plan.conflicts.iter().map(|c| c.paths.len()).sum();
                            lines.push(format!(
                                "Warning: revert would produce {count} conflict(s)."
                            ));
                        }
                        for wc in &plan.working_copy_changes {
                            lines.push(format!("  - [{}] {}", wc.action, wc.path));
                        }
                        if lines.is_empty() {
                            lines.push(format!("Revert revision(s): {}", revsets.join(", ")));
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Revert ".to_owned(),
                            header: format!("Dry-Run Preview: ord revert {}", revsets.join(" ")),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord revert --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Revert { revsets },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::CleanDryRun { ignored, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        if plan.paths.is_empty() {
                            let msg = if ignored {
                                "nothing to clean (no untracked or ignored files)"
                            } else {
                                "nothing to clean (no untracked files)"
                            };
                            self.set_info(msg);
                            return;
                        }
                        let mut lines = vec![format!(
                            "Would permanently remove {} path(s):",
                            plan.paths.len()
                        )];
                        for c in &plan.paths {
                            lines.push(format!("  - [{}] {} ({} B)", c.kind, c.path, c.bytes));
                        }
                        let header = if ignored {
                            "Dry-Run Preview: ord clean --force --ignored"
                        } else {
                            "Dry-Run Preview: ord clean --force"
                        };
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Clean Files ".to_owned(),
                            header: header.to_owned(),
                            lines,
                            confirm_prompt:
                                "Press [y] to permanently delete listed files, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Clean { ignored },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashPopDryRun { target, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        self.open_stash_apply_confirm("pop", target, plan);
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashApplyDryRun { target, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        self.open_stash_apply_confirm("apply", target, plan);
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashDropDryRun { target, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let label = if plan.label.is_empty() {
                            target.as_str()
                        } else {
                            plan.label.as_str()
                        };
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Drop Stash ".to_owned(),
                            header: format!("Dry-Run Preview: ord stash drop {label}"),
                            lines: vec![
                                format!("Would drop stash `{label}` ({target})."),
                                "This removes the stash entry from the stash list.".to_owned(),
                            ],
                            confirm_prompt:
                                "Press [y] to execute `ord stash drop --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::StashDrop { target },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            // --- Write mutations ---
            WorkerPayload::Merge { revsets, result } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "merged {} (op {})",
                            revsets.join(", "),
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::Split(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "split {} into {} + {} (op {})",
                            res.target_change_prefix,
                            res.first_change_prefix,
                            res.second_change_prefix,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::Revert { revsets, result } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "reverted {} (op {})",
                            revsets.join(", "),
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::Clean(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("cleaned {} path(s)", res.removed));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashPush(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let name = res.name.as_deref().unwrap_or("stash");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("stashed working copy as {name}"));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashPop(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("popped stash {}", res.label));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashApply(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("applied stash {}", res.label));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::StashDrop(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("dropped stash {}", res.label));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            _ => {}
        }
    }

    fn open_stash_apply_confirm(&mut self, op: &str, target: String, plan: StashApplyData) {
        let label = if plan.label.is_empty() {
            target.as_str()
        } else {
            plan.label.as_str()
        };
        let is_pop = op == "pop";
        let will_drop = is_pop || plan.dropped;
        let mut lines = vec![
            format!("Stash: {label} ({target})"),
            format!(
                "Drop stash after applying: {}",
                if will_drop { "yes" } else { "no" }
            ),
        ];
        if !plan.conflicts.is_empty() {
            lines.push(format!(
                "Warning: would produce {} conflict(s):",
                plan.conflicts.len()
            ));
            for path in &plan.conflicts {
                lines.push(format!("  - [conflict] {path}"));
            }
        } else {
            lines.push("No conflicts predicted.".to_owned());
        }
        let header = format!("Dry-Run Preview: ord stash {op} {label}");
        let (title, action) = if is_pop {
            (
                " Confirm Pop Stash ".to_owned(),
                ConfirmAction::StashPop { target },
            )
        } else {
            (
                " Confirm Apply Stash ".to_owned(),
                ConfirmAction::StashApply { target },
            )
        };
        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
            title,
            header,
            lines,
            confirm_prompt: format!(
                "Press [y] to execute `ord stash {op} --json`, or [n]/[Esc] to cancel."
            ),
            scroll: 0,
            action,
        }));
    }
}
