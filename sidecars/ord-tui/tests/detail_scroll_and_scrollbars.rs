//! Tests for detail-pane scroll clamping, `Tab::PullRequests` bottom jump,
//! and vertical Ratatui scrollbars across overflowing and short panes.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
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
        PathBuf::from("ord-nonexistent-for-scroll-test"),
        PathBuf::from("/tmp/ord-tui-scroll"),
        "5s".to_owned(),
    )
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn draw_buffer(app: &App, width: u16, height: u16) -> Buffer {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    terminal.backend().buffer().clone()
}

fn buffer_to_string(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn detail_downward_scroll_is_clamped_across_move_half_page_and_page_down() {
    let mut app = App::new_offline(dummy_client(), None);
    app.viewport_height.set(10);
    app.active_tab = Tab::Status;
    app.focused_pane = PaneFocus::Right;

    // Short pane (4 lines < viewport 10): all downward scroll actions stay at 0.
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(ctrl('d'));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.status_scroll, 0);
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.status_scroll, 0);

    // Overflowing pane: 4 header lines + 2 warning header lines + 20 warnings = 26 lines.
    // With viewport 10, max_scroll = 16.
    app.status.warnings = (0..20).map(|i| format!("warning {i}")).collect();
    let expected_max = 16u16;

    // PageDown (scroll_detail_down(10)) twice clamps at 16 rather than 20.
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.status_scroll, 10);
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.status_scroll, expected_max);

    // Further j and Ctrl+d remain clamped at expected_max.
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.status_scroll, expected_max);
    app.handle_key(ctrl('d'));
    assert_eq!(app.status_scroll, expected_max);

    // Upward scrolling and jump_top continue to work normally.
    app.handle_key(key(KeyCode::Char('k')));
    assert_eq!(app.status_scroll, expected_max - 1);
    app.handle_key(ctrl('u'));
    assert_eq!(app.status_scroll, expected_max - 6);
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.status_scroll, 0);
}

#[test]
fn pull_requests_detail_supports_jump_bottom_and_clamped_scrolling() {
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
        entries: vec![
            PrStackEntry {
                position: 1,
                head_ref: "feat/a".to_owned(),
                base_ref: "main".to_owned(),
                ..PrStackEntry::default()
            },
            PrStackEntry {
                position: 2,
                head_ref: "feat/b".to_owned(),
                base_ref: "feat/a".to_owned(),
                ..PrStackEntry::default()
            },
        ],
        ..PrStackStatusData::default()
    });
    app.pr_detail = Some(PrViewData {
        number: 42,
        title: "Clamp scrolling".to_owned(),
        state: "OPEN".to_owned(),
        author: "alice".to_owned(),
        head_ref: "feat/a".to_owned(),
        base_ref: "main".to_owned(),
        url: "https://example.invalid/pr/42".to_owned(),
        body: (0..15)
            .map(|i| format!("body line {i}"))
            .collect::<Vec<_>>()
            .join("\n"),
        ..PrViewData::default()
    });
    app.pr_checks = Some(PrChecksData {
        number: 42,
        checks: vec![
            PrCheckItem {
                name: "ci/test".to_owned(),
                state: "SUCCESS".to_owned(),
                bucket: "pass".to_owned(),
                ..PrCheckItem::default()
            },
            PrCheckItem {
                name: "ci/lint".to_owned(),
                state: "SUCCESS".to_owned(),
                bucket: "pass".to_owned(),
                ..PrCheckItem::default()
            },
        ],
        ..PrChecksData::default()
    });
    app.pr_comments = Some(PrCommentsData {
        number: 42,
        review_decision: Some("APPROVED".to_owned()),
        reviews: vec![PrReviewEntry {
            author: "bob".to_owned(),
            state: "APPROVED".to_owned(),
            body: "LGTM".to_owned(),
            ..PrReviewEntry::default()
        }],
        comments: vec![PrTopLevelComment {
            author: "carol".to_owned(),
            body: "Nice".to_owned(),
            ..PrTopLevelComment::default()
        }],
        threads: vec![PrInlineThread {
            path: "src/app_nav.rs".to_owned(),
            line: Some(42),
            resolved: false,
            comments: vec![PrInlineComment {
                author: "dave".to_owned(),
                body: "Check clamping".to_owned(),
                ..PrInlineComment::default()
            }],
        }],
        ..PrCommentsData::default()
    });
    app.pr_check_report = Some(PrReadinessData {
        status: "ready".to_owned(),
        ready: true,
        reasons: vec!["all checks green".to_owned()],
        branches: vec![PrReadinessBranch {
            head_ref: "feat/a".to_owned(),
            base_ref: "main".to_owned(),
            status: "ready".to_owned(),
            ..PrReadinessBranch::default()
        }],
        ..PrReadinessData::default()
    });

    // Total lines = 1 + 4 + 17 + 4 + 6 + 4 = 36; viewport = 10 => max_scroll = 26.
    app.handle_key(key(KeyCode::Char('G')));
    assert_eq!(app.pr_scroll, 26);
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(ctrl('d'));
    app.handle_key(key(KeyCode::PageDown));
    assert_eq!(app.pr_scroll, 26);
    app.handle_key(key(KeyCode::Char('g')));
    assert_eq!(app.pr_scroll, 0);
}

#[test]
fn vertical_scrollbar_renders_on_overflow_hides_on_short_panes_and_clamps_render_scroll() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::Status;
    app.focused_pane = PaneFocus::Right;

    // Short pane (4 lines in 16-row detail viewport): no scrollbar thumb on right border (x = 99).
    let short_buf = draw_buffer(&app, 100, 24);
    let short_border: Vec<&str> = (4..20).map(|y| short_buf[(99, y)].symbol()).collect();
    assert!(
        short_border.iter().all(|&s| s == "│"),
        "expected clean border without scrollbar on short pane, got {short_border:?}"
    );

    // Overflowing pane: 40 warnings => renders scrollbar thumb styled Cyan when focused.
    app.status.warnings = (0..40).map(|i| format!("warning-item-{i:02}")).collect();
    let focused_buf = draw_buffer(&app, 100, 24);
    let focused_thumbs: Vec<_> = (4..20)
        .filter(|&y| focused_buf[(99, y)].symbol() == "█")
        .collect();
    assert!(
        !focused_thumbs.is_empty(),
        "expected scrollbar thumb on overflowing detail pane"
    );
    assert_eq!(
        focused_buf[(99, focused_thumbs[0])].fg,
        Color::Cyan,
        "focused detail scrollbar should use Color::Cyan"
    );

    // Unfocused detail pane uses Color::DarkGray for the scrollbar.
    app.focused_pane = PaneFocus::Left;
    let unfocused_buf = draw_buffer(&app, 100, 24);
    let unfocused_thumbs: Vec<_> = (4..20)
        .filter(|&y| unfocused_buf[(99, y)].symbol() == "█")
        .collect();
    assert!(!unfocused_thumbs.is_empty());
    assert_eq!(
        unfocused_buf[(99, unfocused_thumbs[0])].fg,
        Color::DarkGray,
        "unfocused detail scrollbar should use Color::DarkGray"
    );

    // Render-time clamping: stale oversized scroll still shows final content line, not blank space.
    app.status_scroll = 500;
    let screen = buffer_to_string(&draw_buffer(&app, 120, 32));
    assert!(
        screen.contains("warning-item-39"),
        "oversized scroll must be clamped during render so last line remains visible"
    );

    // Tiny terminal height must render safely without panicking.
    let _ = draw_buffer(&app, 40, 8);
}
