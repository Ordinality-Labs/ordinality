//! Ratatui `TestBackend` rendering helpers for `ord-tui` integration tests.

use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;

use ord_tui::app::App;
use ord_tui::sanitize::is_unsafe_display_char;
use ord_tui::ui;

pub fn render_buffer(app: &App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    terminal.backend().buffer().clone()
}

pub fn buffer_to_string(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

pub fn render_at(app: &App, width: u16, height: u16) -> String {
    buffer_to_string(&render_buffer(app, width, height))
}

pub fn render_to_string(app: &App) -> String {
    render_at(app, 120, 32)
}

pub fn render_safe_at(app: &App, width: u16, height: u16) -> String {
    let buffer = render_buffer(app, width, height);
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            let sym = buffer[(x, y)].symbol();
            assert!(
                !sym.chars().any(is_unsafe_display_char),
                "unsafe display char at ({x}, {y}) on tab {:?}: {sym:?}",
                app.active_tab
            );
            out.push_str(sym);
        }
        out.push('\n');
    }
    out
}

pub fn render_safe(app: &App) -> String {
    render_safe_at(app, 120, 32)
}
