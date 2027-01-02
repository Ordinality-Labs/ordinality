//! Hunk selection state, hunk-level mutations (`restore`, `split`, `squash`),
//! configuration application, and action dispatch for [`App`].

use crate::app::{App, PaneFocus, Tab};
use crate::app_commands::LogTargetOp;
use crate::client::ClientError;
use crate::client_ext::SplitOptions;
use crate::config::ConfigLoadResult;
use crate::keymap::Action;
use crate::modal::{ActiveModal, ConfirmAction, ConfirmModal, PromptAction, TextPromptModal};
use crate::model::{short_id, RestoreData, SquashData};
use crate::ui_diff::{hunk_line_offsets, project_selected_diff_geometry};
use crate::ui_modals::wrapped_lines_rows;
use crate::worker::RequestKind;

const MAX_PREVIEW_DIFF_LINES: usize = 120;

/// Appends unified diff preview lines (if present) to a confirmation modal body.
pub(crate) fn append_preview_diff_lines(lines: &mut Vec<String>, preview_diff: Option<&str>) {
    let Some(diff) = preview_diff.map(str::trim_end).filter(|s| !s.is_empty()) else {
        return;
    };
    lines.push(String::new());
    lines.push("Preview diff:".to_owned());
    for (count, line) in diff.lines().enumerate() {
        if count >= MAX_PREVIEW_DIFF_LINES {
            let remaining = diff.lines().count().saturating_sub(MAX_PREVIEW_DIFF_LINES);
            lines.push(format!("... ({remaining} more diff line(s) truncated)"));
            break;
        }
        lines.push(line.to_owned());
    }
}

impl App {
    /// Applies a loaded TOML configuration (theme, keymap, diff defaults, custom commands, and non-fatal warnings).
    pub fn apply_config(&mut self, loaded: ConfigLoadResult) {
        self.theme = loaded.theme;
        self.keymap = loaded.keymap;
        self.custom_commands = loaded.custom_commands;
        self.diff_layout = loaded.diff_layout;
        if let Some(wrap) = loaded.diff_wrap {
            self.wrap_code = wrap;
        }
        if !loaded.warnings.is_empty() {
            self.set_info(format!("config warning: {}", loaded.warnings.join("; ")));
        }
    }

    /// Returns the 1-based index of the currently focused diff hunk in the selected file.
    pub fn focused_diff_hunk_number(&self) -> Option<usize> {
        let patch = self.selected_diff_file()?.patch.as_deref()?;
        let offsets = hunk_line_offsets(patch);
        if offsets.is_empty() {
            return None;
        }
        Some(self.diff_focused_hunk.min(offsets.len() - 1) + 1)
    }

    /// Returns the total number of selected diff hunks across all files.
    pub fn selected_hunk_count(&self) -> usize {
        self.diff_selected_hunks.values().map(|s| s.len()).sum()
    }

    /// Formats selected diff hunks as repeatable CLI `--hunk` specs (`path:1,3`).
    pub fn selected_hunk_specs(&self) -> Vec<String> {
        self.diff_selected_hunks
            .iter()
            .filter(|(_, set)| !set.is_empty())
            .map(|(path, set)| {
                let nums: Vec<String> = set.iter().map(usize::to_string).collect();
                format!("{path}:{}", nums.join(","))
            })
            .collect()
    }

    /// Returns the inner text width of the right-hand pane from the latest layout
    /// cache, defaulting to 80 columns before the first frame is drawn.
    pub(crate) fn diff_right_pane_inner_width(&self) -> u16 {
        self.mouse
            .layout
            .borrow()
            .right_pane
            .map_or(80, |r| r.width.saturating_sub(2).max(1))
    }

    /// Returns the rendered logical/visual line count of the selected diff file
    /// in the active diff layout.
    pub(crate) fn diff_rendered_line_count(&self) -> usize {
        let projected =
            project_selected_diff_geometry(self, &self.theme, self.diff_right_pane_inner_width());
        projected.lines.len().max(1)
    }

    /// Returns 0-based visual row offsets for `@@` hunk headers in the selected diff file
    /// for the active layout (unified or side-by-side) and wrap mode.
    pub(crate) fn diff_hunk_row_offsets(&self) -> Vec<u16> {
        let projected =
            project_selected_diff_geometry(self, &self.theme, self.diff_right_pane_inner_width());
        projected.hunk_row_offsets.clone()
    }

    /// Computes the vertical scroll ceiling for the selected diff file in the
    /// current layout and wrap mode.
    fn diff_max_scroll_for_current_mode(&self) -> u16 {
        if self.active_tab == Tab::Diff
            && let Some(cached) = self.cached_pane_max_scroll(PaneFocus::Right)
        {
            return cached;
        }
        let width = self.diff_right_pane_inner_width();
        let projected = project_selected_diff_geometry(self, &self.theme, width);
        let total_rows = if projected.paragraph_wrap {
            wrapped_lines_rows(&projected.lines, width)
        } else {
            projected.lines.len().max(1)
        };
        let viewport = usize::from(self.viewport_height.get().max(1));
        u16::try_from(total_rows.saturating_sub(viewport)).unwrap_or(u16::MAX)
    }

    /// Aligns `diff_focused_hunk` with the hunk currently visible in the diff viewport.
    pub(crate) fn sync_diff_focused_hunk_to_scroll(&mut self) {
        if self.active_tab != Tab::Diff {
            return;
        }
        let offsets = self.diff_hunk_row_offsets();
        if offsets.is_empty() {
            self.diff_focused_hunk = 0;
            return;
        }
        let view_start = self.diff_scroll;
        let view_end = view_start.saturating_add(self.viewport_height.get().max(1));
        let target_idx = offsets
            .iter()
            .position(|&off| off >= view_start && off < view_end)
            .or_else(|| offsets.iter().rposition(|&off| off <= view_start))
            .unwrap_or(0);
        self.diff_focused_hunk = target_idx;
    }

    /// Recomputes and clamps `diff_scroll` to the focused hunk row after `wrap_code` changes.
    pub(crate) fn resync_diff_scroll_after_wrap_toggle(&mut self) {
        if self.active_tab != Tab::Diff {
            return;
        }
        let offsets = self.diff_hunk_row_offsets();
        let max_scroll = self.diff_max_scroll_for_current_mode();
        if offsets.is_empty() {
            self.diff_focused_hunk = 0;
            self.diff_scroll = self.diff_scroll.min(max_scroll);
            return;
        }
        let focused_idx = self.diff_focused_hunk.min(offsets.len() - 1);
        self.diff_focused_hunk = focused_idx;
        self.diff_scroll = offsets[focused_idx].min(max_scroll);
    }

    /// Toggles selection of the currently focused hunk in `Tab::Diff`.
    pub fn toggle_focused_diff_hunk(&mut self) {
        if self.diff_target.is_read_only() {
            self.set_info("diff is read-only; hunk selection and mutations are disabled");
            return;
        }
        let Some(path) = self.selected_diff_file().map(|f| f.path.clone()) else {
            self.set_info("no diff file selected");
            return;
        };
        let Some(hunk_num) = self.focused_diff_hunk_number() else {
            self.set_info("no selectable text hunk in this file");
            return;
        };
        let entry = self.diff_selected_hunks.entry(path.clone()).or_default();
        let inserted = if entry.contains(&hunk_num) {
            entry.remove(&hunk_num);
            false
        } else {
            entry.insert(hunk_num);
            true
        };
        if entry.is_empty() {
            self.diff_selected_hunks.remove(&path);
        }
        let offsets = self.diff_hunk_row_offsets();
        if let Some(&hunk_offset) = offsets.get(hunk_num.saturating_sub(1)) {
            let view_start = self.diff_scroll;
            let view_end = view_start.saturating_add(self.viewport_height.get().max(1));
            if hunk_offset < view_start || hunk_offset >= view_end {
                let max_scroll = self.diff_max_scroll_for_current_mode();
                self.diff_scroll = hunk_offset.min(max_scroll);
            }
        }
        let total = self.selected_hunk_count();
        let verb = if inserted { "selected" } else { "deselected" };
        self.set_info(format!(
            "{verb} hunk #{hunk_num} in {path} ({total} hunk(s) selected)"
        ));
    }

    /// Clears all selected diff hunks across all files.
    pub fn clear_selected_diff_hunks(&mut self) {
        if !self.diff_selected_hunks.is_empty() {
            self.diff_selected_hunks.clear();
            self.set_info("cleared selected diff hunks");
        }
    }

    /// Advances focus to the next hunk in the selected diff file and scrolls to it.
    pub fn focus_next_diff_hunk(&mut self) {
        let offsets = self.diff_hunk_row_offsets();
        if offsets.is_empty() {
            return;
        }
        let last_idx = offsets.len() - 1;
        let current = self.diff_focused_hunk.min(last_idx);
        let target_idx = current.saturating_add(1).min(last_idx);
        self.diff_focused_hunk = target_idx;
        self.diff_scroll = offsets[target_idx];
    }

    /// Moves focus to the previous hunk in the selected diff file and scrolls to it.
    pub fn focus_prev_diff_hunk(&mut self) {
        let offsets = self.diff_hunk_row_offsets();
        if offsets.is_empty() {
            return;
        }
        let last_idx = offsets.len() - 1;
        let current = self.diff_focused_hunk.min(last_idx);
        let target_idx = current.saturating_sub(1);
        self.diff_focused_hunk = target_idx;
        self.diff_scroll = offsets[target_idx];
    }

    fn effective_diff_hunk_specs(&self) -> Vec<String> {
        let specs = self.selected_hunk_specs();
        if !specs.is_empty() {
            return specs;
        }
        if let (Some(file), Some(hunk_num)) =
            (self.selected_diff_file(), self.focused_diff_hunk_number())
        {
            return vec![format!("{}:{hunk_num}", file.path)];
        }
        Vec::new()
    }

    /// Starts a dry-run preview of `ord restore --hunk ...` from `Tab::Diff`.
    pub fn preview_restore_diff_hunks(&mut self) {
        if self.diff_target.is_read_only() {
            self.set_info("diff is read-only; hunk restore is disabled");
            return;
        }
        let hunks = self.effective_diff_hunk_specs();
        if hunks.is_empty() {
            self.set_info("no diff hunk selected to restore (press Space on a hunk)");
            return;
        }
        let expected_tree = self.diff.to_tree.clone();
        let message = format!(
            "Running `ord restore --hunk {} --dry-run`...",
            hunks.join(" ")
        );
        self.dispatch_modal_read(
            RequestKind::RestoreDryRun {
                path: None,
                hunks,
                expected_tree,
            },
            " Loading Hunk Restore Preview ",
            message,
        );
    }

    /// Starts a dry-run preview of `ord split --hunk ...` from `Tab::Diff`.
    pub fn open_split_from_diff(&mut self) {
        if self.diff_target.is_read_only() {
            self.set_info("diff is read-only; hunk split is disabled");
            return;
        }
        let hunks = self.effective_diff_hunk_specs();
        if hunks.is_empty() {
            self.set_info("no diff hunk selected to split (press Space on a hunk)");
            return;
        }
        let revision = self.diff_target.revision().map(str::to_owned);
        let rev_label = revision.as_deref().unwrap_or("@");
        let message = format!(
            "Running `ord split -r {rev_label} --hunk {} --dry-run`...",
            hunks.join(" ")
        );
        let options = SplitOptions {
            revision,
            message: None,
            paths: Vec::new(),
            hunks,
            expected_tree: self.diff.to_tree.clone(),
            dry_run: true,
        };
        self.dispatch_modal_read(
            RequestKind::SplitDryRun { options },
            " Loading Hunk Split Preview ",
            message,
        );
    }

    /// Opens the destination revset prompt for `ord squash --hunk ...` from `Tab::Diff`.
    pub fn open_squash_from_diff(&mut self) {
        if self.diff_target.is_read_only() {
            self.set_info("diff is read-only; hunk squash is disabled");
            return;
        }
        let hunks = self.effective_diff_hunk_specs();
        if hunks.is_empty() {
            self.set_info("no diff hunk selected to squash (press Space on a hunk)");
            return;
        }
        let source = self.diff_target.revision().unwrap_or("@").to_owned();
        let short = short_id(&source, 12);
        let expected_tree = self.diff.to_tree.clone();
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Squash Selected Hunks ",
            format!(
                "Destination revset to squash {} hunk spec(s) from {short} into (empty = `@-`):",
                hunks.len()
            ),
            String::new(),
            "Enter: Dry-run preview | Esc: Cancel",
            PromptAction::SquashDest {
                source,
                hunks,
                expected_tree,
            },
            false,
        )));
    }

    pub(crate) fn execute_restore_confirm(
        &mut self,
        path: Option<String>,
        hunks: Vec<String>,
        expected_tree: Option<String>,
    ) {
        let is_hunk = !hunks.is_empty();
        let message = if is_hunk {
            format!("Running `ord restore --hunk {}`...", hunks.join(" "))
        } else {
            format!(
                "Running `ord restore -- {}`...",
                path.as_deref().unwrap_or(".")
            )
        };
        self.dispatch_write_mutation(
            RequestKind::Restore {
                path,
                hunks,
                expected_tree,
            },
            if is_hunk {
                " Restoring Hunks "
            } else {
                " Restoring File "
            },
            message,
        );
    }

    pub(crate) fn handle_restore_dry_run_response(
        &mut self,
        path: Option<String>,
        hunks: Vec<String>,
        expected_tree: Option<String>,
        result: Result<RestoreData, ClientError>,
    ) {
        match result {
            Ok(plan) => {
                let mut lines = vec![format!("Source revision: {}", plan.from)];
                if !hunks.is_empty() {
                    lines.push(format!("Hunks: {}", hunks.join(", ")));
                }
                if plan.working_copy_changes.is_empty() {
                    lines.push("No working-copy file changes would be applied.".to_owned());
                } else {
                    lines.push("Planned file actions:".to_owned());
                    for p in &plan.working_copy_changes {
                        lines.push(format!("  - [{}] {}", p.action, p.path));
                    }
                }
                append_preview_diff_lines(&mut lines, plan.preview_diff.as_deref());
                let header = if !hunks.is_empty() {
                    format!("Dry-Run Preview: ord restore --hunk {}", hunks.join(" "))
                } else {
                    format!(
                        "Dry-Run Preview: ord restore -- {}",
                        path.as_deref().unwrap_or(".")
                    )
                };
                self.modal = Some(ActiveModal::Confirm(ConfirmModal {
                    title: " Confirm Restore ".to_owned(),
                    header,
                    lines,
                    confirm_prompt:
                        "Press [y] to execute `ord restore --json`, or [n]/[Esc] to cancel."
                            .to_owned(),
                    scroll: 0,
                    action: ConfirmAction::Restore {
                        path,
                        hunks,
                        expected_tree,
                    },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    pub(crate) fn handle_squash_dry_run_response(
        &mut self,
        source: String,
        into: String,
        hunks: Vec<String>,
        expected_tree: Option<String>,
        result: Result<SquashData, ClientError>,
    ) {
        match result {
            Ok(plan) => {
                let mut lines = vec![format!(
                    "Would squash {} into {} (new rev {})",
                    plan.source_change_prefix, plan.dest_change_prefix, plan.dest_revision_prefix
                )];
                if !hunks.is_empty() {
                    lines.push(format!("Hunks: {}", hunks.join(", ")));
                }
                if !plan.conflicts.is_empty() {
                    lines.push(format!(
                        "Revisions with conflicts: {}",
                        plan.conflicts.len()
                    ));
                }
                append_preview_diff_lines(&mut lines, plan.preview_diff.as_deref());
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
                    action: ConfirmAction::Squash {
                        source,
                        into,
                        hunks,
                        expected_tree,
                    },
                }));
            }
            Err(err) => self.set_active_error(&err),
        }
    }

    /// Dispatches a resolved normal-mode [`Action`] from [`Keymap`].
    pub(crate) fn dispatch_action(&mut self, action: Action) {
        match action {
            Action::Quit => {
                self.should_quit = true;
                self.shutdown();
            }
            Action::Help => self.open_help_overlay(),
            Action::ErrorInspector => self.open_error_inspector(),
            Action::CopyIdentifier => self.yank_selected_identifier(),
            Action::CancelOrClear => {
                if self.cancel_in_flight_remote() {
                    return;
                }
                if self.has_active_pane_search() {
                    self.clear_pane_search(self.active_tab);
                    return;
                }
                if self.active_tab == Tab::Diff && !self.diff_selected_hunks.is_empty() {
                    self.clear_selected_diff_hunks();
                    return;
                }
                if !self.tab_filters[self.active_tab.index()].is_empty() {
                    self.tab_filters[self.active_tab.index()].clear();
                    self.on_filter_changed();
                    return;
                }
                let _ = self.return_from_diff();
            }
            Action::CancelRemote => {
                if !self.cancel_in_flight_remote() {
                    self.set_info("no remote or Git operation in flight");
                }
            }
            Action::Refresh => {
                self.banner = None;
                self.fatal_error_locked = false;
                if self.active_tab == Tab::PullRequests {
                    self.refresh_pull_requests_from_forge();
                } else {
                    self.pane_error_counts[self.active_tab.index()] = 0;
                    self.mark_other_tabs_dirty(self.active_tab);
                    self.refresh_tab(self.active_tab);
                    self.set_info("refreshing active tab from ord --json");
                }
            }
            Action::TogglePane => {
                if self.active_tab.is_split() {
                    self.focused_pane = self.focused_pane.toggle();
                }
            }
            Action::NextTab => self.select_tab(self.active_tab.next()),
            Action::PrevTab => self.select_tab(self.active_tab.prev()),
            Action::TabStatus => self.select_tab(Tab::Status),
            Action::TabLog => self.select_tab(Tab::Log),
            Action::TabDiff => self.select_tab(Tab::Diff),
            Action::TabBlame => self.select_tab(Tab::Blame),
            Action::TabEvolog => self.select_tab(Tab::Evolog),
            Action::TabConflicts => self.select_tab(Tab::Conflicts),
            Action::TabAgents => self.select_tab(Tab::Agents),
            Action::TabProof => self.select_tab(Tab::ProofAndWaves),
            Action::TabPrs => self.select_tab(Tab::PullRequests),
            Action::TabWorkspaces => self.select_tab(Tab::Workspaces),
            Action::TabOplog => self.select_tab(Tab::Oplog),
            Action::MoveDown => self.move_down(),
            Action::MoveUp => self.move_up(),
            Action::JumpTop => self.jump_top(),
            Action::JumpBottom => self.jump_bottom(),
            Action::HalfPageDown => self.half_page_down(),
            Action::HalfPageUp => self.half_page_up(),
            Action::PageDown => self.scroll_detail_down(10),
            Action::PageUp => self.scroll_detail_up(10),
            Action::Activate => self.activate_selected(),
            Action::LogRevset => {
                if self.active_tab == Tab::Log {
                    self.open_log_revset_prompt();
                }
            }
            Action::LogCompare => {
                if self.active_tab == Tab::Log {
                    self.start_log_target_selection(LogTargetOp::Compare);
                }
            }
            Action::Filter => {
                if self.active_tab.has_list() {
                    self.stop_pane_search_editing();
                    self.filter_editing = true;
                    self.focused_pane = PaneFocus::Left;
                }
            }
            Action::PaneSearch => {
                if self.is_right_pane_focused() {
                    self.start_pane_search();
                }
            }
            Action::SearchNext => {
                if self.is_right_pane_focused() && self.has_active_pane_search() {
                    self.step_pane_search_next();
                }
            }
            Action::SearchPrev => {
                if self.is_right_pane_focused() && self.has_active_pane_search() {
                    self.step_pane_search_prev();
                }
            }
            Action::OpenBlame => self.open_blame_for_selected_status(),
            Action::OpenDiff => self.open_diff_for_active_tab(),
            Action::OpenEvolog => self.open_evolog_for_selected_log(),
            Action::ScrollLeft => {
                if matches!(self.active_tab, Tab::Diff | Tab::Blame | Tab::Conflicts)
                    || (self.active_tab == Tab::Status && self.status_has_preview())
                {
                    self.scroll_code_left();
                }
            }
            Action::ScrollRight => {
                if matches!(self.active_tab, Tab::Diff | Tab::Blame | Tab::Conflicts)
                    || (self.active_tab == Tab::Status && self.status_has_preview())
                {
                    self.scroll_code_right();
                }
            }
            Action::ResetHScroll => {
                if matches!(self.active_tab, Tab::Diff | Tab::Blame | Tab::Conflicts)
                    || (self.active_tab == Tab::Status && self.status_has_preview())
                {
                    self.reset_code_hscroll();
                }
            }
            Action::ToggleWrap => {
                if matches!(self.active_tab, Tab::Diff | Tab::Blame | Tab::Conflicts)
                    || (self.active_tab == Tab::Status && self.status_has_preview())
                {
                    self.toggle_wrap_code();
                }
            }
            Action::ToggleDiffLayout => {
                if matches!(self.active_tab, Tab::Diff | Tab::Conflicts) {
                    self.toggle_diff_layout();
                }
            }
            Action::NextBlock => {
                if matches!(self.active_tab, Tab::Diff | Tab::Conflicts) {
                    self.jump_next_block();
                }
            }
            Action::PrevBlock => {
                if matches!(self.active_tab, Tab::Diff | Tab::Conflicts) {
                    self.jump_prev_block();
                }
            }
            Action::ToggleHunk => {
                if self.active_tab == Tab::Diff {
                    self.toggle_focused_diff_hunk();
                }
            }
            Action::ClearHunks => {
                if self.active_tab == Tab::Diff {
                    self.clear_selected_diff_hunks();
                }
            }
            Action::Undo => {
                if self.active_tab == Tab::Agents {
                    self.preview_undo_selected_run();
                } else {
                    self.preview_undo();
                }
            }
            Action::Redo => self.preview_redo(),
            Action::Save => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_save_prompt();
                }
            }
            Action::Describe => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_describe_prompt();
                }
            }
            Action::BranchSwitch => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_branch_switch_picker();
                }
            }
            Action::BranchCreate => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_branch_create_prompt();
                }
            }
            Action::BranchDelete => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_branch_delete_picker();
                }
            }
            Action::Restore => match self.active_tab {
                Tab::Status => self.preview_restore_selected_status(),
                Tab::Diff => self.preview_restore_diff_hunks(),
                _ => {}
            },
            Action::Squash => match self.active_tab {
                Tab::Log => self.start_log_target_selection(LogTargetOp::Squash),
                Tab::Diff => self.open_squash_from_diff(),
                _ => {}
            },
            Action::Split => match self.active_tab {
                Tab::Status | Tab::Log => self.open_split_prompt(),
                Tab::Diff => self.open_split_from_diff(),
                _ => {}
            },
            Action::Rebase => {
                if self.active_tab == Tab::Log {
                    self.start_log_target_selection(LogTargetOp::Rebase);
                }
            }
            Action::Abandon => {
                if self.active_tab == Tab::Log {
                    self.preview_abandon_selected();
                }
            }
            Action::OpRestore => {
                if self.active_tab == Tab::Oplog {
                    self.preview_op_restore_selected();
                }
            }
            Action::OpDiff => {
                if self.active_tab == Tab::Oplog {
                    self.open_op_diff_for_selected_oplog();
                }
            }
            Action::OpCompare => {
                if self.active_tab == Tab::Oplog {
                    self.start_oplog_target_selection();
                }
            }
            Action::Merge => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_merge_prompt();
                }
            }
            Action::Revert => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.preview_revert_selected();
                }
            }
            Action::Clean => {
                if self.active_tab == Tab::Status {
                    self.open_clean_mode_picker();
                }
            }
            Action::Stash => {
                if matches!(self.active_tab, Tab::Status | Tab::Log) {
                    self.open_stash_menu();
                }
            }
            Action::ConflictResolveHunk => {
                if self.active_tab == Tab::Conflicts {
                    self.open_resolve_hunk_take_picker();
                }
            }
            Action::ConflictNextHunk => {
                if self.active_tab == Tab::Conflicts {
                    self.select_next_conflict_hunk();
                }
            }
            Action::ConflictPrevHunk => {
                if self.active_tab == Tab::Conflicts {
                    self.select_prev_conflict_hunk();
                }
            }
            Action::ConflictTakeFile => {
                if self.active_tab == Tab::Conflicts {
                    self.open_resolve_take_picker();
                }
            }
            Action::ConflictMarkResolved => {
                if self.active_tab == Tab::Conflicts {
                    self.preview_resolve_mark_resolved();
                }
            }
            Action::WatchToggle => {
                if self.active_tab == Tab::Workspaces {
                    self.toggle_watch();
                }
            }
            Action::WatchFilterToggle => {
                if self.active_tab == Tab::Workspaces {
                    self.watch_filter_selected = !self.watch_filter_selected;
                    self.watch_scroll = 0;
                    self.refresh_pane_search_on_content_change(Tab::Workspaces);
                    self.clear_cached_pane_scroll_bounds();
                }
            }
            Action::WatchClear => {
                if self.active_tab == Tab::Workspaces {
                    self.watch_events.clear();
                    self.watch_scroll = 0;
                    self.refresh_pane_search_on_content_change(Tab::Workspaces);
                    self.clear_cached_pane_scroll_bounds();
                }
            }
            Action::RemoteFetch => self.request_remote_fetch(),
            Action::RemotePull => self.open_pull_picker(),
            Action::RemotePush => self.open_push_picker(),
            Action::GitSync => self.request_git_sync(),
            Action::GitMenu => self.open_git_menu(),
            Action::PrSync => {
                if self.active_tab == Tab::PullRequests {
                    self.request_pr_sync_preview();
                }
            }
            Action::PrCheck => {
                if self.active_tab == Tab::PullRequests {
                    self.request_pr_check(true);
                }
            }
            Action::PrCheckout => {
                if self.active_tab == Tab::PullRequests {
                    self.request_pr_checkout_preview();
                }
            }
            Action::PrCreate => {
                if self.active_tab == Tab::PullRequests {
                    self.open_pr_create_picker();
                }
            }
            Action::PrReady => {
                if self.active_tab == Tab::PullRequests {
                    self.request_pr_ready_preview();
                }
            }
            Action::CommandPalette => self.open_command_palette(),
            Action::AdHocCommand => self.open_adhoc_command_prompt(),
            Action::SwitchTheme => self.open_theme_picker(),
            Action::OpenEditor => self.open_editor_for_selected_file(),
            other => self.dispatch_lifecycle_action(other),
        }
    }
}
