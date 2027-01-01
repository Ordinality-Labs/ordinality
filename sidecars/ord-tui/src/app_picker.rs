//! Filterable [`PickerModal`] key handling and runtime theme preset switcher for [`App`].

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::App;
use crate::keymap::Action;
use crate::modal::{ActiveModal, PickerAction, PickerItem, PickerModal};
use crate::theme::{Theme, ThemePreset};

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
