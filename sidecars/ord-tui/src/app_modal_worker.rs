//! Background worker response handlers for modal reads, dry-run previews, and write mutations.

use crate::app::{App, Tab, TabLoadState};
use crate::graph::render_graph_prefixes;
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, LoadingModal, PickerAction, PickerItem, PickerModal,
    PromptAction, TextPromptModal,
};
use crate::model::{short_id, UndoFilePlan};
use crate::worker::{BranchListPurpose, RequestId, RequestKind, WorkerPayload};

impl App {
    /// Dispatches a cancellable modal read or dry-run preview request and opens a [`LoadingModal`].
    pub(crate) fn dispatch_modal_read(
        &mut self,
        kind: RequestKind,
        title: impl Into<String>,
        message: impl Into<String>,
    ) -> RequestId {
        let slot = kind.cancel_slot();
        let id = self.dispatch(kind);
        self.latest_modal_read_req = Some(id);
        self.modal = Some(ActiveModal::Loading(LoadingModal {
            title: title.into(),
            message: message.into(),
            request_id: id,
            cancel_slot: Some(slot),
        }));
        id
    }

    /// Dispatches a write mutation if no other write mutation is currently in flight.
    /// Returns `Some(request_id)` if dispatched, or `None` if rejected by the write lock.
    pub(crate) fn dispatch_write_mutation(
        &mut self,
        kind: RequestKind,
        title: impl Into<String>,
        message: impl Into<String>,
    ) -> Option<RequestId> {
        if self.active_write_mutation.is_some() {
            self.set_info("a write operation is already in progress; please wait");
            return None;
        }
        let id = self.dispatch(kind);
        self.active_write_mutation = Some(id);
        self.modal = Some(ActiveModal::Loading(LoadingModal {
            title: title.into(),
            message: message.into(),
            request_id: id,
            cancel_slot: None,
        }));
        Some(id)
    }

    /// Closes the active [`LoadingModal`] if it belongs to `id`.
    pub(crate) fn clear_loading_modal_if_matches(&mut self, id: RequestId) {
        if matches!(
            &self.modal,
            Some(ActiveModal::Loading(loading)) if loading.request_id == id
        ) {
            self.modal = None;
        }
    }

    fn take_modal_read_if_latest(&mut self, id: RequestId) -> bool {
        if self.latest_modal_read_req != Some(id) {
            return false;
        }
        self.latest_modal_read_req = None;
        self.clear_loading_modal_if_matches(id);
        true
    }

    fn take_write_mutation_if_active(&mut self, id: RequestId) -> bool {
        if self.active_write_mutation != Some(id) {
            return false;
        }
        self.active_write_mutation = None;
        self.clear_loading_modal_if_matches(id);
        true
    }

    pub(crate) fn apply_modal_worker_payload(&mut self, id: RequestId, payload: WorkerPayload) {
        match payload {
            // --- 5 Modal read-only loads ---
            WorkerPayload::DescribePrefill(result) => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        let description = data
                            .revisions
                            .into_iter()
                            .next()
                            .map(|r| r.description.trim_end_matches(['\r', '\n']).to_owned())
                            .or_else(|| self.cached_working_copy_description())
                            .unwrap_or_default();
                        self.open_describe_prompt_modal(
                            None,
                            "New description for working copy (@):".to_owned(),
                            description,
                        );
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::BranchList { purpose, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => match purpose {
                        BranchListPurpose::Switch => {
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
                        BranchListPurpose::Delete => {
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
                    },
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::LogRevsetFilter { revset, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.log_revset = revset.clone();
                        self.log_graph_prefixes = render_graph_prefixes(&data.revisions);
                        self.log = data;
                        self.log_selected = 0;
                        self.log_scroll = 0;
                        self.tab_states[Tab::Log.index()] = TabLoadState::Loaded;
                        self.loaded_tabs[Tab::Log.index()] = true;
                        match revset {
                            Some(expr) => self.set_info(format!("log filtered by revset: {expr}")),
                            None => self.set_info("cleared log revset filter (showing --all)"),
                        }
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::SwitchStatusCheck { target, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(data) => {
                        self.pane_error_counts[Tab::Status.index()] = 0;
                        self.status = data;
                        self.clamp_selection(Tab::Status);
                        self.tab_states[Tab::Status.index()] = TabLoadState::Loaded;
                        self.loaded_tabs[Tab::Status.index()] = true;
                        self.continue_switch_branch_after_status(target);
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            // --- 9 Dry-run previews ---
            WorkerPayload::RestoreDryRun { path, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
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
            WorkerPayload::ResolveMarkResolvedDryRun { path, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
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
                            lines
                                .push(format!("Mark `{path}` resolved using its on-disk content."));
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
            WorkerPayload::ResolveTakeDryRun { path, side, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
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
            WorkerPayload::UndoOpDryRun(result) => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let target_id = plan
                            .target_op_id
                            .as_deref()
                            .map(|op| short_id(op, 12))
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
                                "Press [y] to execute `ord undo --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Undo,
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::RedoOpDryRun(result) => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let target_id = plan
                            .target_op_id
                            .as_deref()
                            .map(|op| short_id(op, 12))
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
                                "Press [y] to execute `ord redo --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::Redo,
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::OpRestoreDryRun { op_id, result } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let target_short = short_id(&plan.target_op_id, 12);
                        let mut lines = vec![format!(
                            "Target operation: {target_short} ({})",
                            plan.target_op_type
                        )];
                        if plan.working_copy_changes.is_empty() {
                            lines.push("No working-copy file changes.".to_owned());
                        } else {
                            lines.push("Planned working-copy actions:".to_owned());
                            append_file_plan_lines(&mut lines, &plan.working_copy_changes);
                        }
                        if plan.branches.is_empty() {
                            lines.push("No branch changes.".to_owned());
                        } else {
                            lines.push("Planned branch deltas:".to_owned());
                            for delta in &plan.branches {
                                let before = delta
                                    .before
                                    .as_deref()
                                    .map(|b| short_id(b, 8))
                                    .unwrap_or("-");
                                let after = delta
                                    .after
                                    .as_deref()
                                    .map(|a| short_id(a, 8))
                                    .unwrap_or("-");
                                lines.push(format!(
                                    "  - [{}] {}: {before} -> {after}",
                                    delta.status, delta.name
                                ));
                            }
                        }
                        self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                            title: " Confirm Operation Restore ".to_owned(),
                            header: format!("Dry-Run Preview: ord op restore {target_short}"),
                            lines,
                            confirm_prompt:
                                "Press [y] to execute `ord op restore --json`, or [n]/[Esc] to cancel."
                                    .to_owned(),
                            scroll: 0,
                            action: ConfirmAction::OpRestore { op_id },
                        }));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::SwitchDryRun {
                target,
                carry,
                discard,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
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
                            header: format!(
                                "Dry-Run Preview: ord switch --non-interactive{mode} -- {target}"
                            ),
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
            WorkerPayload::SquashDryRun {
                source,
                into,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = vec![format!(
                            "Would squash {} into {} (new rev {})",
                            plan.source_change_prefix,
                            plan.dest_change_prefix,
                            plan.dest_revision_prefix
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
            WorkerPayload::RebaseDryRun {
                revision,
                destination,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = Vec::new();
                        if plan.noop {
                            lines.push(
                                "Nothing to rebase (revision is already at destination)."
                                    .to_owned(),
                            );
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
            WorkerPayload::AbandonDryRun {
                revision,
                short_change_id,
                result,
            } => {
                if !self.take_modal_read_if_latest(id) {
                    return;
                }
                match result {
                    Ok(plan) => {
                        let mut lines = vec![
                            format!(
                                "Would abandon {} revision(s) (change {short_change_id}).",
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
                            header: format!("Dry-Run Preview: ord abandon {short_change_id}"),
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
            // --- 13 Write mutations ---
            WorkerPayload::Save(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
            WorkerPayload::Describe(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
            WorkerPayload::BranchCreate(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
            WorkerPayload::BranchDelete(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
                }
            }
            WorkerPayload::Switch { target, result } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
            WorkerPayload::Restore { path, result } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("restored {path} (op {})", short_id(op, 12)));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::ResolveTake { path, side, result } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
            WorkerPayload::ResolveMarkResolved { path, result } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!("marked {path} resolved (op {})", short_id(op, 12)));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            WorkerPayload::Squash(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
            WorkerPayload::Rebase {
                destination,
                result,
            } => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
                }
            }
            WorkerPayload::Abandon(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
                }
            }
            WorkerPayload::UndoOp(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
                }
            }
            WorkerPayload::RedoOp(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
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
                }
            }
            WorkerPayload::OpRestore(result) => {
                if !self.take_write_mutation_if_active(id) {
                    return;
                }
                match result {
                    Ok(res) => {
                        let op = res.op_id.as_deref().unwrap_or("-");
                        self.invalidate_and_refresh_active();
                        self.set_info(format!(
                            "restored operation {} ({}) as {}",
                            short_id(&res.target_op_id, 12),
                            res.target_op_type,
                            short_id(op, 12)
                        ));
                    }
                    Err(err) => self.set_active_error(&err),
                }
            }
            // Non-modal payloads are handled in app_worker.rs.
            _ => {}
        }
    }

    pub(crate) fn cached_working_copy_description(&self) -> Option<String> {
        self.log
            .revisions
            .iter()
            .find(|r| r.working_copy)
            .map(|r| r.description.trim_end_matches(['\r', '\n']).to_owned())
    }

    pub(crate) fn open_describe_prompt_modal(
        &mut self,
        revision: Option<String>,
        prompt: String,
        existing_description: String,
    ) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Describe Revision ",
            prompt,
            existing_description,
            "Enter: Apply `ord describe` | Shift+Enter / Ctrl+J: Newline | Esc: Cancel",
            PromptAction::Describe { revision },
            true,
        )));
    }
}

fn append_file_plan_lines(lines: &mut Vec<String>, plans: &[UndoFilePlan]) {
    for p in plans {
        lines.push(format!("  - [{}] {}", p.action, p.path));
    }
}
