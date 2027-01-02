//! Filterable [`PickerModal`] key handling and runtime theme preset switcher for [`App`].

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Tab};
use crate::keymap::Action;
use crate::modal::{ActiveModal, PickerAction, PickerItem, PickerModal};
use crate::model::short_id;
use crate::sanitize::sanitize_display;
use crate::theme::{Theme, ThemePreset};
use crate::worker::RequestKind;

/// Maximum number of unique session revset expressions retained in [`App::log_revset_history`].
pub(crate) const MAX_LOG_REVSET_HISTORY: usize = 20;

const REVSET_RESET_VALUE: &str = "__ord_tui_revset_reset__";
const REVSET_CUSTOM_VALUE: &str = "__ord_tui_revset_custom__";

/// Built-in CLI revset presets offered by the `Tab::Log` `/` revset picker.
const LOG_REVSET_PRESETS: &[(&str, &str)] = &[
    ("mine()", "revisions signed by local device key"),
    ("mutable()", "revisions not in immutable()"),
    ("conflicts()", "revisions with tree conflicts"),
    ("trunk()..@", "commits on current branch since trunk()"),
    (
        "mutable() & ancestors(@)",
        "mutable ancestors of working copy (@)",
    ),
    ("heads(all())", "all branch/graph head revisions"),
    ("immutable()", "ancestors of trunk, tags, and remotes"),
];

impl App {
    /// Opens the runtime theme preset switcher (`Dark`, `Light`, `HighContrast`) via [`PickerModal`].
    pub fn open_theme_picker(&mut self) {
        let presets = [
            (
                ThemePreset::Dark,
                "Dark",
                "Default dark terminal color palette",
            ),
            (
                ThemePreset::Light,
                "Light",
                "High-legibility palette for light terminal backgrounds",
            ),
            (
                ThemePreset::HighContrast,
                "High Contrast",
                "Maximum-contrast accessibility palette",
            ),
        ];
        let current_idx = presets
            .iter()
            .position(|(p, _, _)| *p == self.theme.preset)
            .unwrap_or(0);
        let items: Vec<PickerItem> = presets
            .iter()
            .map(|(preset, label, desc)| {
                let detail = if *preset == self.theme.preset {
                    format!("(active) {desc}")
                } else {
                    (*desc).to_owned()
                };
                PickerItem {
                    label: (*label).to_owned(),
                    detail,
                    value: preset.name().to_owned(),
                }
            })
            .collect();
        self.mouse.picker_scroll_offset.set(0);
        self.mouse.last_picker_click = None;
        self.modal = Some(ActiveModal::Picker(
            PickerModal::new(
                " Switch Theme ",
                "Select a theme preset (applies immediately at runtime; does not modify config.toml):",
                items,
                PickerAction::SelectTheme,
            )
            .with_selected(current_idx),
        ));
    }

    pub(crate) fn apply_theme_picker_selection(&mut self, value: &str) {
        match ThemePreset::parse(value) {
            Ok(preset) => {
                self.theme = Theme::from_preset(preset);
                self.set_info(format!("switched theme to `{}`", preset.name()));
            }
            Err(err) => {
                self.set_info(format!("could not switch theme: {err}"));
            }
        }
    }

    pub(crate) fn execute_picker_command(&mut self, action_name: &str) {
        let Some(action) = Action::from_name(action_name) else {
            self.set_info(format!("unknown command `{action_name}`"));
            return;
        };
        self.execute_builtin_palette_action(action);
    }

    /// Opens the filterable `Tab::Log` revset preset & history picker (`/`).
    pub fn open_log_revset_picker(&mut self) {
        let mut items = Vec::new();
        if let Some(active) = &self.log_revset {
            items.push(PickerItem {
                label: "Reset to --all".to_owned(),
                detail: format!("Clear active revset `{}`", sanitize_display(active)),
                value: REVSET_RESET_VALUE.to_owned(),
            });
        }
        for &(expr, desc) in LOG_REVSET_PRESETS {
            let detail = if self.log_revset.as_deref() == Some(expr) {
                format!("(active) {desc}")
            } else {
                desc.to_owned()
            };
            items.push(PickerItem {
                label: expr.to_owned(),
                detail,
                value: expr.to_owned(),
            });
        }
        for expr in &self.log_revset_history {
            if LOG_REVSET_PRESETS.iter().any(|&(preset, _)| preset == expr) {
                continue;
            }
            let detail = if self.log_revset.as_deref() == Some(expr.as_str()) {
                "(active) recent revset".to_owned()
            } else {
                "recent revset".to_owned()
            };
            items.push(PickerItem {
                label: sanitize_display(expr).into_owned(),
                detail,
                value: expr.clone(),
            });
        }
        items.push(PickerItem {
            label: "Custom revset expression...".to_owned(),
            detail: "Enter a custom `ord log -r <revset>` expression".to_owned(),
            value: REVSET_CUSTOM_VALUE.to_owned(),
        });

        self.mouse.picker_scroll_offset.set(0);
        self.mouse.last_picker_click = None;
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            " Filter Log by Revset ",
            "Select a revset preset, recent expression, or enter a custom revset:",
            items,
            PickerAction::SelectLogRevset,
        )));
    }

    pub(crate) fn submit_log_revset_picker(&mut self, value: &str) {
        if value == REVSET_CUSTOM_VALUE {
            self.open_log_revset_prompt();
        } else if value == REVSET_RESET_VALUE {
            self.dispatch_log_revset_filter(None);
        } else {
            self.dispatch_log_revset_filter(Some(value.to_owned()));
        }
    }

    pub(crate) fn dispatch_log_revset_filter(&mut self, revset: Option<String>) {
        let message = match &revset {
            Some(expr) => format!("Running `ord log -r {}`...", sanitize_display(expr)),
            None => "Running `ord log --all`...".to_owned(),
        };
        self.dispatch_modal_read(
            RequestKind::LogRevsetFilter { revset, limit: 100 },
            " Filtering Log ",
            message,
        );
    }

    /// Records a successfully applied revset expression at the front of `log_revset_history`,
    /// deduplicating existing entries and capping the history at [`MAX_LOG_REVSET_HISTORY`].
    pub(crate) fn record_log_revset_history(&mut self, expr: &str) {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return;
        }
        self.log_revset_history.retain(|entry| entry != trimmed);
        self.log_revset_history.push_front(trimmed.to_owned());
        while self.log_revset_history.len() > MAX_LOG_REVSET_HISTORY {
            self.log_revset_history.pop_back();
        }
    }

    pub(crate) fn on_log_revset_filter_applied(&mut self, expr: &str) {
        self.record_log_revset_history(expr);
        self.set_info(format!(
            "log filtered by revset: {}",
            sanitize_display(expr)
        ));
    }

    /// Opens a filterable [`PickerModal`] listing all branches and tags on visible loaded
    /// `Tab::Log` revisions so the user can jump directly to any ref (`b`).
    pub fn open_log_jump_ref_picker(&mut self) {
        let filtered = self.filtered_log_indices();
        let mut items = Vec::new();
        for &rev_idx in &filtered {
            let rev = &self.log.revisions[rev_idx];
            let short = sanitize_display(short_id(&rev.change_id, 8)).into_owned();
            let first_line = rev.description.lines().next().unwrap_or("");
            let desc = if first_line.is_empty() {
                "(no description)".to_owned()
            } else {
                sanitize_display(first_line).into_owned()
            };
            let detail = format!("{short}  {desc}");
            for branch in &rev.branches {
                items.push(PickerItem {
                    label: format!("[branch] {}", sanitize_display(branch)),
                    detail: detail.clone(),
                    value: rev.revision.clone(),
                });
            }
            for tag in &rev.tags {
                items.push(PickerItem {
                    label: format!("[tag] {}", sanitize_display(tag)),
                    detail: detail.clone(),
                    value: rev.revision.clone(),
                });
            }
        }
        if items.is_empty() {
            self.set_info("no branches or tags visible in the current log view");
            return;
        }
        self.mouse.picker_scroll_offset.set(0);
        self.mouse.last_picker_click = None;
        self.modal = Some(ActiveModal::Picker(PickerModal::new(
            " Jump to Branch or Tag ",
            "Select a branch or tag on loaded revisions:",
            items,
            PickerAction::LogJumpRef,
        )));
    }

    pub(crate) fn jump_to_log_ref(&mut self, revision: &str, label: &str) {
        let filtered = self.filtered_log_indices();
        let target = filtered
            .iter()
            .position(|&rev_idx| self.log.revisions[rev_idx].revision == revision);
        let safe_label = sanitize_display(label).into_owned();
        if let Some(vis_idx) = target {
            self.select_list_index(vis_idx);
            self.set_info(format!("jumped to {safe_label}"));
        } else {
            self.set_info(format!(
                "{safe_label} is not visible in the current log view"
            ));
        }
    }

    /// Handles `Action::CancelOrClear` (`Esc`) preserving precedence:
    /// cancel remote -> clear pane search -> clear diff hunks -> clear `tab_filters`
    /// -> clear `log_revset` -> return from diff.
    pub(crate) fn handle_cancel_or_clear(&mut self) {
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
        if self.active_tab == Tab::Log && self.log_revset.is_some() {
            self.dispatch_log_revset_filter(None);
            return;
        }
        let _ = self.return_from_diff();
    }

    /// Handles keyboard input while `ActiveModal::Picker` is open (browsing + explicit filter mode).
    pub(crate) fn handle_picker_key(&mut self, mut picker: PickerModal, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        if picker.filter_active {
            match key.code {
                KeyCode::Esc => {
                    if !picker.query.is_empty() {
                        picker.clear_query();
                        self.mouse.picker_scroll_offset.set(0);
                        self.mouse.last_picker_click = None;
                    }
                    picker.stop_filter();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Enter => {
                    if picker.filtered.is_empty() {
                        self.modal = Some(ActiveModal::Picker(picker));
                    } else {
                        self.mouse.picker_scroll_offset.set(0);
                        self.mouse.last_picker_click = None;
                        self.submit_picker(picker);
                    }
                }
                KeyCode::Down => {
                    picker.move_down();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Up => {
                    picker.move_up();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::PageDown => {
                    picker.page_down(10);
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::PageUp => {
                    picker.page_up(10);
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char('n') | KeyCode::Char('N') if ctrl => {
                    picker.move_down();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char('p') | KeyCode::Char('P') if ctrl => {
                    picker.move_up();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Backspace => {
                    picker.backspace();
                    self.mouse.picker_scroll_offset.set(0);
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char('w') | KeyCode::Char('W') if ctrl => {
                    picker.delete_word_backward();
                    self.mouse.picker_scroll_offset.set(0);
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char('u') | KeyCode::Char('U') if ctrl => {
                    picker.clear_query();
                    self.mouse.picker_scroll_offset.set(0);
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char(c) if !ctrl && !alt => {
                    picker.insert_char(c);
                    self.mouse.picker_scroll_offset.set(0);
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                _ => {
                    self.modal = Some(ActiveModal::Picker(picker));
                }
            }
            return;
        }

        if self.keymap.matches_action(key, Action::Filter)
            || self.keymap.matches_action(key, Action::PaneSearch)
        {
            picker.start_filter();
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::CancelOrClear) {
            if !picker.query.is_empty() {
                picker.clear_query();
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.modal = Some(ActiveModal::Picker(picker));
            } else {
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.set_info("canceled (no repository changes made)");
            }
        } else if self.keymap.matches_action(key, Action::Quit) {
            self.mouse.picker_scroll_offset.set(0);
            self.mouse.last_picker_click = None;
            self.set_info("canceled (no repository changes made)");
        } else if self.keymap.matches_action(key, Action::Activate) {
            if picker.filtered.is_empty() {
                self.modal = Some(ActiveModal::Picker(picker));
            } else {
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.submit_picker(picker);
            }
        } else if self.keymap.matches_action(key, Action::MoveDown) {
            picker.move_down();
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::MoveUp) {
            picker.move_up();
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::PageDown) {
            picker.page_down(10);
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::PageUp) {
            picker.page_up(10);
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::HalfPageDown) {
            picker.page_down(5);
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::HalfPageUp) {
            picker.page_up(5);
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::JumpTop) {
            picker.jump_top();
            self.modal = Some(ActiveModal::Picker(picker));
        } else if self.keymap.matches_action(key, Action::JumpBottom) {
            picker.jump_bottom();
            self.modal = Some(ActiveModal::Picker(picker));
        } else {
            match key.code {
                KeyCode::Esc => {
                    if !picker.query.is_empty() {
                        picker.clear_query();
                        self.mouse.picker_scroll_offset.set(0);
                        self.mouse.last_picker_click = None;
                        self.modal = Some(ActiveModal::Picker(picker));
                    } else {
                        self.mouse.picker_scroll_offset.set(0);
                        self.mouse.last_picker_click = None;
                        self.set_info("canceled (no repository changes made)");
                    }
                }
                KeyCode::Enter => {
                    if picker.filtered.is_empty() {
                        self.modal = Some(ActiveModal::Picker(picker));
                    } else {
                        self.mouse.picker_scroll_offset.set(0);
                        self.mouse.last_picker_click = None;
                        self.submit_picker(picker);
                    }
                }
                KeyCode::Down => {
                    picker.move_down();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Up => {
                    picker.move_up();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::PageDown => {
                    picker.page_down(10);
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::PageUp => {
                    picker.page_up(10);
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char('n') | KeyCode::Char('N') if ctrl => {
                    picker.move_down();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                KeyCode::Char('p') | KeyCode::Char('P') if ctrl => {
                    picker.move_up();
                    self.modal = Some(ActiveModal::Picker(picker));
                }
                _ => {
                    self.modal = Some(ActiveModal::Picker(picker));
                }
            }
        }
    }
}
