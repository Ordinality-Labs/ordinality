//! Mouse hit-test layout caching, scroll routing, click navigation, and capture toggle for [`App`].

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::{Position, Rect};

use crate::app::{App, PaneFocus, Tab};
use crate::config::DiffLayout;
use crate::modal::ActiveModal;

/// Number of text lines scrolled per mouse wheel tick in detail panes and confirmation previews.
pub const MOUSE_WHEEL_LINES: u16 = 3;
/// Maximum interval between two left clicks on the same item to count as a double-click.
pub const DOUBLE_CLICK_WINDOW: Duration = Duration::from_millis(400);

/// Frame-cached visual scroll ceiling for a pane, tagged with the view state it was measured for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CachedPaneScrollBound {
    pub(crate) tab: Tab,
    pub(crate) wrap_code: bool,
    pub(crate) diff_layout: DiffLayout,
    pub(crate) logical_lines: usize,
    pub(crate) max_scroll: u16,
}

/// Frame-cached screen regions populated during [`crate::ui::draw`] for accurate hit-testing.
#[derive(Debug, Default, Clone)]
pub(crate) struct LayoutCache {
    pub(crate) tab_rects: Vec<(Tab, Rect)>,
    pub(crate) left_pane: Option<Rect>,
    pub(crate) right_pane: Option<Rect>,
    pub(crate) left_pane_max_scroll: Option<CachedPaneScrollBound>,
    pub(crate) right_pane_max_scroll: Option<CachedPaneScrollBound>,
    pub(crate) list_inner_area: Option<Rect>,
    pub(crate) modal_area: Option<Rect>,
    pub(crate) picker_list_area: Option<Rect>,
}

impl LayoutCache {
    pub(crate) fn clear(&mut self) {
        self.tab_rects.clear();
        self.left_pane = None;
        self.right_pane = None;
        self.left_pane_max_scroll = None;
        self.right_pane_max_scroll = None;
        self.list_inner_area = None;
        self.modal_area = None;
        self.picker_list_area = None;
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LastClick {
    tab: Tab,
    index: usize,
    at: Instant,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LastPickerClick {
    index: usize,
    at: Instant,
}

/// Mouse capture state, frame-cached hit-test regions, and persisted list scroll offsets.
#[derive(Debug)]
pub(crate) struct MouseState {
    pub(crate) capture_enabled: bool,
    pub(crate) layout: RefCell<LayoutCache>,
    pub(crate) list_scroll_offsets: [Cell<usize>; Tab::ALL.len()],
    pub(crate) picker_scroll_offset: Cell<usize>,
    pub(crate) last_click: Option<LastClick>,
    pub(crate) last_picker_click: Option<LastPickerClick>,
}

impl MouseState {
    pub(crate) fn new() -> Self {
        Self {
            capture_enabled: true,
            layout: RefCell::new(LayoutCache::default()),
            list_scroll_offsets: std::array::from_fn(|_| Cell::new(0)),
            picker_scroll_offset: Cell::new(0),
            last_click: None,
            last_picker_click: None,
        }
    }
}

impl App {
    /// Returns whether terminal mouse capture is currently enabled.
    pub fn mouse_capture_enabled(&self) -> bool {
        self.mouse.capture_enabled
    }

    /// Sets the initial or synced mouse capture state (e.g. from `--no-mouse`).
    pub fn set_mouse_capture_enabled(&mut self, enabled: bool) {
        self.mouse.capture_enabled = enabled;
    }

    /// Toggles terminal mouse capture at runtime and updates the footer status banner.
    pub fn toggle_mouse_capture(&mut self) {
        self.mouse.capture_enabled = !self.mouse.capture_enabled;
        if self.mouse.capture_enabled {
            self.set_info(
                "mouse capture ON (wheel scroll & click navigation enabled; Alt+m / F2 to disable)",
            );
        } else {
            self.set_info(
                "mouse capture OFF (native terminal text selection enabled; Alt+m / F2 to enable)",
            );
        }
    }

    /// Handles the non-conflicting runtime mouse capture toggle shortcut (`Alt+m` or `F2`).
    pub(crate) fn try_handle_mouse_toggle_key(&mut self, key: KeyEvent) -> bool {
        let is_alt_m = key.modifiers.contains(KeyModifiers::ALT)
            && !key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('m') | KeyCode::Char('M'));
        let is_f2 = key.code == KeyCode::F(2)
            && !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        if is_alt_m || is_f2 {
            self.toggle_mouse_capture();
            return true;
        }
        false
    }

    /// Returns the persisted list scroll offset for `tab`.
    pub fn list_scroll_offset(&self, tab: Tab) -> usize {
        self.mouse.list_scroll_offsets[tab.index()].get()
    }

    /// Returns the cached header tab hit-test rectangles from the last rendered frame.
    pub fn cached_tab_rects(&self) -> Vec<(Tab, Rect)> {
        self.mouse.layout.borrow().tab_rects.clone()
    }

    pub(crate) fn set_cached_pane_max_scroll(&self, pane: PaneFocus, max_scroll: u16) {
        let entry = CachedPaneScrollBound {
            tab: self.active_tab,
            wrap_code: self.wrap_code,
            diff_layout: self.diff_layout,
            logical_lines: self.detail_content_lines(pane),
            max_scroll,
        };
        let mut layout = self.mouse.layout.borrow_mut();
        match pane {
            PaneFocus::Left => layout.left_pane_max_scroll = Some(entry),
            PaneFocus::Right => layout.right_pane_max_scroll = Some(entry),
        }
    }

    pub(crate) fn cached_pane_max_scroll(&self, pane: PaneFocus) -> Option<u16> {
        let entry = {
            let layout = self.mouse.layout.borrow();
            match pane {
                PaneFocus::Left => layout.left_pane_max_scroll,
                PaneFocus::Right => layout.right_pane_max_scroll,
            }
        }?;
        if entry.tab == self.active_tab
            && entry.wrap_code == self.wrap_code
            && entry.diff_layout == self.diff_layout
            && entry.logical_lines == self.detail_content_lines(pane)
        {
            Some(entry.max_scroll)
        } else {
            None
        }
    }

    pub(crate) fn clear_cached_pane_scroll_bounds(&self) {
        let mut layout = self.mouse.layout.borrow_mut();
        layout.left_pane_max_scroll = None;
        layout.right_pane_max_scroll = None;
    }

    /// Handles a single terminal mouse event. Returns `true` if the event was actionable
    /// (and should trigger a redraw), or `false` if it was ignored (e.g. idle move/drag).
    pub fn handle_mouse(&mut self, event: MouseEvent) -> bool {
        match event.kind {
            MouseEventKind::Moved | MouseEventKind::Drag(_) => return false,
            MouseEventKind::Up(_) => return false,
            _ => {}
        }

        let pos = Position::new(event.column, event.row);

        // Trap all mouse events when the help or error inspector overlay is visible.
        if self.show_help || self.show_error_inspector {
            return false;
        }

        // Trap all mouse events when a modal overlay is open.
        if self.modal.is_some() {
            return self.handle_modal_mouse(event.kind, pos);
        }

        match event.kind {
            MouseEventKind::ScrollUp => self.handle_wheel_at(pos, false),
            MouseEventKind::ScrollDown => self.handle_wheel_at(pos, true),
            MouseEventKind::Down(MouseButton::Left) => self.handle_left_click_at(pos),
            _ => false,
        }
    }

    fn handle_modal_mouse(&mut self, kind: MouseEventKind, pos: Position) -> bool {
        let picker_list_area = self.mouse.layout.borrow().picker_list_area;
        let Some(modal) = self.modal.take() else {
            return false;
        };
        match modal {
            ActiveModal::Confirm(mut confirm) => {
                let max_scroll = self.confirm_max_scroll.get();
                let changed = match kind {
                    MouseEventKind::ScrollDown => {
                        confirm.scroll_down(MOUSE_WHEEL_LINES, max_scroll);
                        true
                    }
                    MouseEventKind::ScrollUp => {
                        confirm.scroll_up(MOUSE_WHEEL_LINES, max_scroll);
                        true
                    }
                    _ => false,
                };
                self.modal = Some(ActiveModal::Confirm(confirm));
                changed
            }
            ActiveModal::Picker(mut picker) => match kind {
                MouseEventKind::ScrollDown => {
                    picker.move_down();
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                    true
                }
                MouseEventKind::ScrollUp => {
                    picker.move_up();
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                    true
                }
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(area) = picker_list_area
                        && area.contains(pos)
                    {
                        let row_offset = usize::from(pos.y.saturating_sub(area.y));
                        let target_idx = self.mouse.picker_scroll_offset.get() + row_offset;
                        if target_idx < picker.filtered.len() {
                            let now = Instant::now();
                            let is_double = self.mouse.last_picker_click.is_some_and(|prev| {
                                prev.index == target_idx
                                    && now.duration_since(prev.at) <= DOUBLE_CLICK_WINDOW
                            });
                            picker.selected = target_idx;
                            if is_double {
                                self.mouse.last_picker_click = None;
                                self.mouse.picker_scroll_offset.set(0);
                                self.submit_picker(picker);
                                return true;
                            }
                            self.mouse.last_picker_click = Some(LastPickerClick {
                                index: target_idx,
                                at: now,
                            });
                            self.modal = Some(ActiveModal::Picker(picker));
                            return true;
                        }
                    }
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::Picker(picker));
                    false
                }
                _ => {
                    self.modal = Some(ActiveModal::Picker(picker));
                    false
                }
            },
            ActiveModal::CommandPalette(mut palette) => match kind {
                MouseEventKind::ScrollDown => {
                    palette.move_down();
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::CommandPalette(palette));
                    true
                }
                MouseEventKind::ScrollUp => {
                    palette.move_up();
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::CommandPalette(palette));
                    true
                }
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(area) = picker_list_area
                        && area.contains(pos)
                    {
                        let row_offset = usize::from(pos.y.saturating_sub(area.y));
                        let target_idx = self.mouse.picker_scroll_offset.get() + row_offset;
                        if target_idx < palette.filtered.len() {
                            let now = Instant::now();
                            let is_double = self.mouse.last_picker_click.is_some_and(|prev| {
                                prev.index == target_idx
                                    && now.duration_since(prev.at) <= DOUBLE_CLICK_WINDOW
                            });
                            palette.selected = target_idx;
                            if is_double {
                                self.mouse.last_picker_click = None;
                                self.mouse.picker_scroll_offset.set(0);
                                if let Some(entry) = palette.selected_entry().cloned() {
                                    self.execute_palette_entry(entry);
                                }
                                return true;
                            }
                            self.mouse.last_picker_click = Some(LastPickerClick {
                                index: target_idx,
                                at: now,
                            });
                            self.modal = Some(ActiveModal::CommandPalette(palette));
                            return true;
                        }
                    }
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::CommandPalette(palette));
                    false
                }
                _ => {
                    self.modal = Some(ActiveModal::CommandPalette(palette));
                    false
                }
            },
            ActiveModal::Output(mut output) => {
                let max_scroll = self.confirm_max_scroll.get();
                let changed = match kind {
                    MouseEventKind::ScrollDown => {
                        output.scroll_down(MOUSE_WHEEL_LINES, max_scroll);
                        true
                    }
                    MouseEventKind::ScrollUp => {
                        output.scroll_up(MOUSE_WHEEL_LINES, max_scroll);
                        true
                    }
                    _ => false,
                };
                self.modal = Some(ActiveModal::Output(output));
                changed
            }
            other => {
                // Loading and TextPrompt modals trap all mouse events.
                self.modal = Some(other);
                false
            }
        }
    }

    fn handle_wheel_at(&mut self, pos: Position, down: bool) -> bool {
        let (left_pane, right_pane) = {
            let layout = self.mouse.layout.borrow();
            (layout.left_pane, layout.right_pane)
        };

        if let Some(right) = right_pane
            && right.contains(pos)
        {
            return self.scroll_pane_wheel(PaneFocus::Right, down);
        }

        if let Some(left) = left_pane
            && left.contains(pos)
        {
            if self.active_tab == Tab::ProofAndWaves {
                return self.scroll_pane_wheel(PaneFocus::Left, down);
            }
            let delta = if down { 1 } else { -1 };
            self.move_list_by(delta);
            return true;
        }

        false
    }

    fn scroll_pane_wheel(&mut self, pane: PaneFocus, down: bool) -> bool {
        let max_scroll = self.max_pane_scroll(pane);
        let Some(scroll) = self.pane_scroll_mut(pane) else {
            return false;
        };
        if down {
            *scroll = scroll.saturating_add(MOUSE_WHEEL_LINES).min(max_scroll);
        } else {
            *scroll = (*scroll).min(max_scroll).saturating_sub(MOUSE_WHEEL_LINES);
        }
        if pane == PaneFocus::Right {
            self.sync_diff_focused_hunk_to_scroll();
        }
        true
    }

    fn handle_left_click_at(&mut self, pos: Position) -> bool {
        let (clicked_tab, left_pane, right_pane, list_inner_area) = {
            let layout = self.mouse.layout.borrow();
            let clicked_tab = layout
                .tab_rects
                .iter()
                .find(|(_, rect)| rect.contains(pos))
                .map(|(tab, _)| *tab);
            (
                clicked_tab,
                layout.left_pane,
                layout.right_pane,
                layout.list_inner_area,
            )
        };

        if let Some(tab) = clicked_tab {
            self.mouse.last_click = None;
            self.select_tab(tab);
            return true;
        }

        if let Some(left) = left_pane
            && left.contains(pos)
        {
            self.filter_editing = false;
            self.stop_pane_search_editing();
            if self.active_tab.is_split() {
                self.focused_pane = PaneFocus::Left;
            }
            if let Some(list_area) = list_inner_area
                && list_area.contains(pos)
            {
                let row_offset = usize::from(pos.y.saturating_sub(list_area.y));
                let tab = self.active_tab;
                let target_idx = self.mouse.list_scroll_offsets[tab.index()].get() + row_offset;
                if target_idx < self.active_list_len(tab) {
                    let now = Instant::now();
                    let is_double = self.mouse.last_click.is_some_and(|prev| {
                        prev.tab == tab
                            && prev.index == target_idx
                            && now.duration_since(prev.at) <= DOUBLE_CLICK_WINDOW
                    });
                    self.select_list_index(target_idx);
                    if is_double {
                        self.mouse.last_click = None;
                        self.activate_selected();
                    } else {
                        self.mouse.last_click = Some(LastClick {
                            tab,
                            index: target_idx,
                            at: now,
                        });
                    }
                    return true;
                }
            }
            self.mouse.last_click = None;
            return true;
        }

        if let Some(right) = right_pane
            && right.contains(pos)
        {
            self.filter_editing = false;
            self.stop_pane_search_editing();
            if self.active_tab.is_split() {
                self.focused_pane = PaneFocus::Right;
            }
            if self.active_tab == Tab::Blame && !self.wrap_code && !self.blame.lines.is_empty() {
                let inner_y = right.y.saturating_add(1);
                let inner_bottom = right.y.saturating_add(right.height.saturating_sub(1));
                let inner_x = right.x.saturating_add(1);
                let inner_right = right.x.saturating_add(right.width.saturating_sub(1));
                if pos.y >= inner_y
                    && pos.y < inner_bottom
                    && pos.x >= inner_x
                    && pos.x < inner_right
                {
                    let row_offset = usize::from(pos.y.saturating_sub(inner_y));
                    let target_line = usize::from(self.blame_scroll).saturating_add(row_offset);
                    if target_line < self.blame.lines.len() {
                        self.blame_line_selected = target_line;
                    }
                }
            }
            self.mouse.last_click = None;
            return true;
        }

        self.mouse.last_click = None;
        false
    }
}
