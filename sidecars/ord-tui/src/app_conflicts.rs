//! Conflict hunk navigation, resolution pickers, and worker response handlers for `Tab::Conflicts`.

use crossterm::event::KeyCode;

use crate::app::App;
use crate::client::ClientError;
use crate::modal::{
    ActiveModal, ConfirmAction, ConfirmModal, PickerAction, PickerItem, PickerModal,
};
use crate::model::{ResolveApplyData, UndoFilePlan};

fn short_id(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn append_wc_change_lines(lines: &mut Vec<String>, changes: &[UndoFilePlan]) {
    for change in changes.iter().take(20) {
        lines.push(format!("  - [{}] {}", change.action, change.path));
    }
    if changes.len() > 20 {
        lines.push(format!("  ... and {} more", changes.len() - 20));
    }
}

impl App {
    pub(crate) fn handle_conflicts_tab_key(&mut self, code: KeyCode) -> bool {
        match code {
            KeyCode::Char('h') => self.open_resolve_hunk_take_picker(),
            KeyCode::Char('n') => self.select_next_conflict_hunk(),
            KeyCode::Char('N') => self.select_prev_conflict_hunk(),
            KeyCode::Char('t') => self.open_resolve_take_picker(),
            KeyCode::Char('m') => self.preview_resolve_mark_resolved(),
            _ => return false,
        }
        true
    }

    pub(crate) fn select_next_conflict_hunk(&mut self) {
        let count = self
            .conflict_preview
            .as_ref()
            .map_or(0, |entry| entry.hunks.len());
        if count == 0 {
            self.set_info("no conflict hunks available for selected file");
            return;
        }
        self.conflict_hunk_selected = (self.conflict_hunk_selected + 1) % count;
        if let Some(hunk) = self
            .conflict_preview
            .as_ref()
            .and_then(|e| e.hunks.get(self.conflict_hunk_selected))
        {
            self.set_info(format!(
                "selected hunk {}/{} (lines {}-{})",
                hunk.index, count, hunk.start_line, hunk.end_line
            ));
        }
    }

    pub(crate) fn select_prev_conflict_hunk(&mut self) {
        let count = self
            .conflict_preview
            .as_ref()
            .map_or(0, |entry| entry.hunks.len());
        if count == 0 {
            self.set_info("no conflict hunks available for selected file");
            return;
        }
        self.conflict_hunk_selected = if self.conflict_hunk_selected == 0 {
            count - 1
        } else {
            self.conflict_hunk_selected - 1
        };
        if let Some(hunk) = self
            .conflict_preview
            .as_ref()
            .and_then(|e| e.hunks.get(self.conflict_hunk_selected))
        {
            self.set_info(format!(
                "selected hunk {}/{} (lines {}-{})",
                hunk.index, count, hunk.start_line, hunk.end_line
            ));
        }
    }

    pub(crate) fn open_resolve_hunk_take_picker(&mut self) {
        let Some(entry) = self.conflict_preview.as_ref() else {
            self.set_info("conflict preview not loaded yet; press Enter to load hunks");
            return;
        };
        if entry.hunks.is_empty() {
            self.set_info("no text conflict hunks available for per-hunk resolution (use `t` for whole file or `m` to mark resolved)");
            return;
        }
        let idx = self
            .conflict_hunk_selected
            .min(entry.hunks.len().saturating_sub(1));
        let hunk = &entry.hunks[idx];
        let path = entry.path.clone();
        let hunk_num = hunk.index;
        let items: Vec<PickerItem> = hunk
            .available_sides
            .iter()
            .map(|side| PickerItem {
                label: side.clone(),
                detail: format!(
                    "hunk {hunk_num} (lines {}-{})",
                    hunk.start_line, hunk.end_line
                ),
                value: side.clone(),
            })
            .collect();
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: format!(" Resolve Hunk {hunk_num} (--take --hunk {hunk_num}) "),
            subtitle: format!(
                "Choose side for hunk {hunk_num} of `{path}` (lines {}-{}):",
                hunk.start_line, hunk.end_line
            ),
            items,
            selected: 0,
            action: PickerAction::ResolveTakeSide {
                path,
                hunk: Some(hunk_num),
            },
        }));
    }

    pub(crate) fn open_resolve_take_picker(&mut self) {
        let Some(conflict) = self.selected_conflict() else {
            self.set_info("no active conflict selected");
            return;
        };
        let path = conflict.path.clone();
        let side_detail = |labels: &[&str], fallback_idx: usize| -> String {
            conflict
                .sides
                .iter()
                .find(|s| labels.iter().any(|l| s.label.eq_ignore_ascii_case(l)))
                .or_else(|| conflict.sides.get(fallback_idx))
                .map_or_else(|| "-".to_owned(), |s| s.display_summary())
        };
        let items = vec![
            PickerItem {
                label: "current (ours) — whole file".to_owned(),
                detail: side_detail(&["current", "ours"], 0),
                value: "current".to_owned(),
            },
            PickerItem {
                label: "after (base) — whole file".to_owned(),
                detail: side_detail(&["after", "base"], 1),
                value: "after".to_owned(),
            },
            PickerItem {
                label: "before (theirs) — whole file".to_owned(),
                detail: side_detail(&["before", "theirs"], 2),
                value: "before".to_owned(),
            },
        ];
        self.modal = Some(ActiveModal::Picker(PickerModal {
            title: " Resolve Conflict (--take) — Whole File ".to_owned(),
            subtitle: format!("Choose conflict side to overwrite entire file `{path}`:"),
            items,
            selected: 0,
            action: PickerAction::ResolveTakeSide { path, hunk: None },
        }));
    }

    pub(crate) fn handle_resolve_take_dry_run_response(
        &mut self,
        path: String,
        side: String,
        hunk: Option<usize>,
        result: Result<ResolveApplyData, ClientError>,
    ) {
        match result {
            Ok(plan) => {
                let mut lines = Vec::new();
                for resolved_item in &plan.resolved {
                    lines.push(format!(
                        "  - [{}] {}",
                        resolved_item.action, resolved_item.path
                    ));
                }
                if let Some(rem) = plan.remaining_hunks {
                    lines.push(format!("Remaining hunks after edit: {rem}"));
                }
                if plan.replayed_descendants > 0 {
                    lines.push(format!(
                        "Replayed descendants: {}",
                        plan.replayed_descendants
                    ));
                }
                if !plan.working_copy_changes.is_empty() {
                    lines.push("Working-copy actions:".to_owned());
                    append_wc_change_lines(&mut lines, &plan.working_copy_changes);
                }
                if lines.is_empty() {
                    lines.push(match hunk {
                        Some(n) => format!("Resolve hunk {n} of `{path}` by taking `{side}`."),
                        None => format!("Resolve `{path}` by taking `{side}`."),
                    });
                }
                let (title, header, prompt) = match hunk {
                    Some(n) => (
                        format!(" Confirm Resolve Hunk {n} "),
                        format!("Dry-Run Preview: ord resolve --take {side} --hunk {n} -- {path}"),
                        "Press [y] to resolve this hunk on disk, or [n]/[Esc] to cancel."
                            .to_owned(),
                    ),
                    None => (
                        " Confirm Resolve (--take) ".to_owned(),
                        format!("Dry-Run Preview: ord resolve --take {side} -- {path}"),
                        "Press [y] to execute `ord resolve --take --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    ),
                };
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title,
                    header,
                    lines,
                    confirm_prompt: prompt,
                    scroll: 0,
                    action: ConfirmAction::ResolveTake { path, side, hunk },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn handle_resolve_take_apply_response(
        &mut self,
        path: String,
        side: String,
        hunk: Option<usize>,
        result: Result<ResolveApplyData, ClientError>,
    ) {
        match result {
            Ok(res) => {
                self.invalidate_and_refresh_active();
                if let Some(n) = hunk {
                    let rem = res.remaining_hunks.unwrap_or(0);
                    if res.ready_to_mark_resolved || rem == 0 {
                        self.set_info(format!(
                            "resolved hunk {n} of {path} (--take {side}); 0 hunks remaining — press 'm' to mark resolved"
                        ));
                    } else {
                        self.set_info(format!(
                            "resolved hunk {n} of {path} (--take {side}; {rem} hunk(s) remaining)"
                        ));
                    }
                } else {
                    let op = res.op_id.as_deref().unwrap_or("-");
                    self.set_info(format!(
                        "resolved {} via --take {} (op {})",
                        path,
                        side,
                        short_id(op, 12)
                    ));
                }
            }
            Err(err) => self.set_active_error(&err),
        }
    }
}
