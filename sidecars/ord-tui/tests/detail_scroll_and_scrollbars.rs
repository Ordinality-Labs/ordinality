//! Tests for detail-pane scroll clamping, `Tab::PullRequests` `G` jump, and vertical scrollbars.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use ratatui::Terminal;

use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::client::OrdClient;
use ord_tui::model_remote::{
    PrCheckItem, PrChecksData, PrCommentsData, PrInlineComment, PrInlineThread, PrReadinessBranch,
    PrReadinessData, PrReviewEntry, PrStackEntry, PrStackStatusData, PrStatusData,
    PrTopLevelComment, PrViewData,
};
use ord_tui::ui;

fn dummy_client() -> OrdClient {
    OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-test"),
        PathBuf::from("/tmp/ord-tui-unit"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn draw_buffer(app: &App, width: u16, height: u16) -> ratatui::buffer::Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    terminal.backend().buffer().clone()
}

fn render_to_string(app: &App, width: u16, height: u16) -> String {
    let buffer = draw_buffer(app, width, height);
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn detail_scrolling_clamps_to_content_end_for_j_ctrl_d_and_page_down() {
    let mut app = App::new_offline(dummy_client(), None);
    app.viewport_height.set(10);
    app.active_tab = Tab::Status;
    app.focused_pane = PaneFocus::Right;

    // Short pane (4 lines < viewport 10): max_scroll == 0.
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(ctrl('d'));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.status_scroll, 0);

    // Overflowing pane: 4 base lines + 2 warning header lines + 8 warnings = 14 lines.
    // With viewport 10, max_scroll = 4.
    app.status.warnings = (0..8).map(|i| format!("warning {i}")).collect();
    for _ in 0..20 {
        app.handle_key(key(KeyCode::Char('j')));
    }
    assert_eq!(app.status_scroll, 4);

    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(ctrl('d'));
    assert_eq!(app.status_scroll, 4);

    app.handle_key(key(KeyCode::Char('g')));
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.status_scroll, 4);
}

#[test]
fn pull_requests_jump_bottom_and_downward_scroll_clamp_to_rendered_lines() {
    let mut app = App::new_offline(dummy_client(), None);
    app.viewport_height.set(10);
    app.active_tab = Tab::PullRequests;
    app.focused_pane = PaneFocus::Right;

    app.pr_status = Some(PrStatusData {
        forge: "github".to_owned(),
        repo: "Ordinality-Labs/ordinality".to_owned(),
        branch: Some("feat/scroll".to_owned()),
        ..PrStatusData::default()
    });
    app.pr_stack = Some(PrStackStatusData {
        trunk: "main".to_owned(),
        entries: (1..=3)
            .map(|position| PrStackEntry {
                position,
                head_ref: format!("feat/part-{position}"),
                base_ref: "main".to_owned(),
                ..PrStackEntry::default()
            })
            .collect(),
        ..PrStackStatusData::default()
    });
    app.pr_detail = Some(PrViewData {
        number: 42,
        title: "Clamp detail scrolling".to_owned(),
        state: "OPEN".to_owned(),
        author: "alice".to_owned(),
        head_ref: "feat/scroll".to_owned(),
        base_ref: "main".to_owned(),
        url: "https://github.com/Ordinality-Labs/ordinality/pull/42".to_owned(),
        body: (0..15)
            .map(|i| format!("Body line {i}"))
            .collect::<Vec<_>>()
            .join("\n"),
        ..PrViewData::default()
    });
    app.pr_checks = Some(PrChecksData {
        number: 42,
        checks: (0..4)
            .map(|i| PrCheckItem {
                name: format!("ci-{i}"),
                state: "SUCCESS".to_owned(),
                bucket: "pass".to_owned(),
                ..PrCheckItem::default()
            })
            .collect(),
        ..PrChecksData::default()
    });
    app.pr_comments = Some(PrCommentsData {
        number: 42,
        reviews: vec![PrReviewEntry {
            author: "bob".to_owned(),
            state: "APPROVED".to_owned(),
            body: "LGTM".to_owned(),
            ..PrReviewEntry::default()
        }],
        comments: vec![PrTopLevelComment {
            author: "carol".to_owned(),
            body: "Nice fix".to_owned(),
            ..PrTopLevelComment::default()
        }],
        threads: vec![PrInlineThread {
            path: "src/app_nav.rs".to_owned(),
            line: Some(455),
            resolved: false,
            comments: vec![PrInlineComment {
                author: "dave".to_owned(),
                body: "Check PR arm".to_owned(),
                ..PrInlineComment::default()
            }],
        }],
        ..PrCommentsData::default()
    });
    app.pr_check_report = Some(PrReadinessData {
        status: "ready".to_owned(),
        ready: true,
        reasons: vec!["clean".to_owned()],
        branches: vec![PrReadinessBranch {
            head_ref: "feat/scroll".to_owned(),
            base_ref: "main".to_owned(),
            status: "ready".to_owned(),
            ..PrReadinessBranch::default()
        }],
        ..PrReadinessData::default()
    });

    // Expected rendered lines:
    // status: 1
    // stack: 2 + 3 = 5
    // detail: 3 + 1 (url) + 1 (blank) + 12 (body.take(12)) = 17
    // checks: 2 + 4 = 6
    // comments: 2 + 1 (review) + 1 (comment) + (1 + 1) (thread) = 6
    // report: 2 + 1 (reason) + 1 (branch) = 4
    // total = 39; viewport = 10 => max_scroll = 29.
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.pr_scroll, 29);

    // Downward scrolling stays clamped at 29.
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.pr_scroll, 29);
    app.handle_key(ctrl('d'));
    assert_eq!(app.pr_scroll, 29);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.pr_scroll, 29);

    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.pr_scroll, 0);
}

#[test]
fn detail_panes_render_scrollbar_when_overflowing_and_omit_when_short() {
    let scrollbar_symbols = ["█", "▲", "▼", "║"];
    let right_col_has_scrollbar = |buf: &ratatui::buffer::Buffer, right_x: u16| -> bool {
        (4..buf.area.height.saturating_sub(4))
            .any(|y| scrollbar_symbols.contains(&buf[(right_x, y)].symbol()))
    };

    // Short pane (4 lines) on a 20-row terminal: no scrollbar rendered.
    let mut short_app = App::new_offline(dummy_client(), None);
    short_app.active_tab = Tab::Status;
    short_app.focused_pane = PaneFocus::Right;
    let short_buf = draw_buffer(&short_app, 100, 20);
    assert!(
        !right_col_has_scrollbar(&short_buf, 99),
        "short detail pane must not render a scrollbar"
    );

    // Overflowing pane (40 warnings) on a 20-row terminal: scrollbar rendered in Cyan when focused.
    let mut long_app = App::new_offline(dummy_client(), None);
    long_app.active_tab = Tab::Status;
    long_app.focused_pane = PaneFocus::Right;
    long_app.status.warnings = (0..40).map(|i| format!("warning line {i:02}")).collect();
    let focused_buf = draw_buffer(&long_app, 100, 20);
    assert!(
        right_col_has_scrollbar(&focused_buf, 99),
        "overflowing detail pane must render a vertical scrollbar"
    );
    let focused_thumb_fg = (4..focused_buf.area.height.saturating_sub(4))
        .find(|&y| scrollbar_symbols.contains(&focused_buf[(99, y)].symbol()))
        .map(|y| focused_buf[(99, y)].fg);
    assert_eq!(focused_thumb_fg, Some(Color::Cyan));

    // Unfocused overflowing pane uses DarkGray scrollbar styling.
    long_app.focused_pane = PaneFocus::Left;
    let unfocused_buf = draw_buffer(&long_app, 100, 20);
    let unfocused_thumb_fg = (4..unfocused_buf.area.height.saturating_sub(4))
        .find(|&y| scrollbar_symbols.contains(&unfocused_buf[(99, y)].symbol()))
        .map(|y| unfocused_buf[(99, y)].fg);
    assert_eq!(unfocused_thumb_fg, Some(Color::DarkGray));

    // Oversized scroll offset (e.g. after terminal resize) is clamped during rendering so
    // the final warning line stays visible instead of blank space.
    long_app.status_scroll = 500;
    let resized_screen = render_to_string(&long_app, 120, 32);
    assert!(
        resized_screen.contains("warning line 39"),
        "render-time scroll clamping should keep final content visible:\n{resized_screen}"
    );

    // Tiny terminal height must not panic.
    let _tiny_buf = draw_buffer(&long_app, 40, 8);
}
