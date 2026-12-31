//! Unit tests for `Tab::Log` per-lane graph styles, semantic glyphs, sanitized
//! release tags, and agent badges in `crate::ui_log`.

use std::path::PathBuf;

use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use ratatui::Terminal;

use crate::app::{App, Tab};
use crate::client::OrdClient;
use crate::graph::{render_graph_prefixes, GraphCell, GraphRow, NodeKind};
use crate::model::{LogData, LogRevision};
use crate::sanitize::is_unsafe_display_char;
use crate::theme::Theme;
use crate::ui;
use crate::ui_log::build_log_row_spans;

fn sample_rev(id: &str) -> LogRevision {
    LogRevision {
        change_id: format!("chg_{id}1234"),
        revision: format!("rev_{id}5678"),
        parents: Vec::new(),
        effective_parents: Vec::new(),
        time: 0,
        timestamp: String::new(),
        signer: "alice".to_owned(),
        agent_run: None,
        tag: None,
        description: format!("commit {id}"),
        working_copy: false,
        has_conflict: false,
        branches: Vec::new(),
        remotes: Vec::new(),
        tags: Vec::new(),
    }
}

#[test]
fn six_color_lane_palette_cycles_across_seven_lanes() {
    let theme = Theme::dark();
    let rev = sample_rev("wide");
    let row = GraphRow {
        cells: vec![
            GraphCell::PassThrough { lane: 0 },
            GraphCell::PassThrough { lane: 1 },
            GraphCell::PassThrough { lane: 2 },
            GraphCell::PassThrough { lane: 3 },
            GraphCell::PassThrough { lane: 4 },
            GraphCell::PassThrough { lane: 5 },
            GraphCell::Node {
                lane: 6,
                kind: NodeKind::Regular,
                has_conflict: false,
            },
        ],
    };

    let spans = build_log_row_spans(&rev, Some(&row), &theme);
    let expected_colors = [
        Color::Cyan,
        Color::Green,
        Color::Yellow,
        Color::Magenta,
        Color::Blue,
        Color::LightCyan,
        Color::Cyan,
    ];
    for (lane, expected_fg) in expected_colors.iter().enumerate() {
        assert_eq!(spans[lane].style.fg, Some(*expected_fg), "lane {lane}");
        if lane < 6 {
            assert_eq!(spans[lane].content.as_ref(), "│ ");
            assert!(!spans[lane].style.add_modifier.contains(Modifier::BOLD));
        } else {
            assert_eq!(spans[lane].content.as_ref(), "○ ");
            assert!(spans[lane].style.add_modifier.contains(Modifier::BOLD));
        }
    }
}

#[test]
fn conflicted_working_copy_keeps_at_glyph_in_bold_red() {
    let theme = Theme::dark();
    let mut rev = sample_rev("wc");
    rev.working_copy = true;
    rev.has_conflict = true;

    let rows = render_graph_prefixes(std::slice::from_ref(&rev));
    let spans = build_log_row_spans(&rev, rows.first(), &theme);

    assert_eq!(spans[0].content.as_ref(), "@ ");
    assert_eq!(spans[0].style.fg, Some(Color::Red));
    assert!(spans[0].style.add_modifier.contains(Modifier::BOLD));

    // Clean working copy uses bold green '@ '.
    rev.has_conflict = false;
    let clean_rows = render_graph_prefixes(std::slice::from_ref(&rev));
    let clean_spans = build_log_row_spans(&rev, clean_rows.first(), &theme);
    assert_eq!(clean_spans[0].content.as_ref(), "@ ");
    assert_eq!(clean_spans[0].style.fg, Some(Color::Green));
    assert!(clean_spans[0].style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn agent_node_renders_bold_magenta_diamond_and_agent_badge() {
    let theme = Theme::dark();
    let mut rev = sample_rev("ag");
    rev.agent_run = Some("run-42".to_owned());

    let rows = render_graph_prefixes(std::slice::from_ref(&rev));
    let spans = build_log_row_spans(&rev, rows.first(), &theme);

    assert_eq!(spans[0].content.as_ref(), "◆ ");
    assert_eq!(spans[0].style.fg, Some(Color::Magenta));
    assert!(spans[0].style.add_modifier.contains(Modifier::BOLD));

    let agent_badge = spans
        .iter()
        .find(|s| s.content.as_ref() == "[agent] ")
        .expect("expected [agent] badge span");
    assert_eq!(agent_badge.style.fg, Some(Color::Magenta));
    assert!(agent_badge.style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn release_tags_are_yellow_and_sanitized_against_control_chars() {
    let theme = Theme::dark();
    let mut rev = sample_rev("rel");
    rev.tags = vec!["v1.2.3".to_owned(), "evil\x1b[31m\n\u{202e}tag".to_owned()];

    let rows = render_graph_prefixes(std::slice::from_ref(&rev));
    let spans = build_log_row_spans(&rev, rows.first(), &theme);

    let clean_tag = spans
        .iter()
        .find(|s| s.content.as_ref() == "[tag:v1.2.3] ")
        .expect("expected clean [tag:v1.2.3] span");
    assert_eq!(clean_tag.style.fg, Some(Color::Yellow));

    let sanitized_tag = spans
        .iter()
        .find(|s| s.content.starts_with("[tag:evil"))
        .expect("expected sanitized tag span");
    assert_eq!(sanitized_tag.style.fg, Some(Color::Yellow));
    assert!(
        !sanitized_tag.content.chars().any(is_unsafe_display_char),
        "sanitized tag must contain no unsafe terminal control characters: {:?}",
        sanitized_tag.content
    );
    assert!(sanitized_tag.content.contains("\\x1b"));
    assert!(sanitized_tag.content.contains("\\x0a"));
}

#[test]
fn missing_graph_prefix_falls_back_to_regular_circle_span() {
    let theme = Theme::dark();
    let rev = sample_rev("filtered");
    let spans = build_log_row_spans(&rev, None, &theme);

    assert_eq!(spans[0].content.as_ref(), "○ ");
    assert_eq!(spans[0].style.fg, Some(Color::Cyan));
    assert!(spans[0].style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn render_log_paints_semantic_cells_tags_and_agent_badge_to_buffer() {
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.active_tab = Tab::Log;

    let mut wc_conflict = sample_rev("a");
    wc_conflict.working_copy = true;
    wc_conflict.has_conflict = true;
    wc_conflict.tags = vec!["v2.0.0".to_owned()];

    let mut agent_rev = sample_rev("b");
    agent_rev.agent_run = Some("agent-run-99".to_owned());

    let mut conflicted_rev = sample_rev("c");
    conflicted_rev.has_conflict = true;

    app.log = LogData {
        schema: String::new(),
        mode: String::new(),
        revisions: vec![wc_conflict, agent_rev, conflicted_rev],
    };
    app.log_graph_prefixes = render_graph_prefixes(&app.log.revisions);

    let backend = TestBackend::new(120, 16);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, &app))
        .expect("draw log tab");

    let buf = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            rendered.push_str(buf[(x, y)].symbol());
        }
        rendered.push('\n');
    }

    assert!(rendered.contains("[tag:v2.0.0]"), "rendered:\n{rendered}");
    assert!(rendered.contains("[agent]"), "rendered:\n{rendered}");
    assert!(rendered.contains('◆'), "rendered:\n{rendered}");
    assert!(rendered.contains('×'), "rendered:\n{rendered}");
    assert!(rendered.contains('@'), "rendered:\n{rendered}");
}
