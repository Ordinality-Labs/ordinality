//! Color-coded signer-kind and trust indicators for the `Tab::Blame` pane.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::model::{BlameLine, BlameProvenance};
use crate::sanitize::{sanitize_code_line, sanitize_display};

/// Formats one blamed line with change ID, color-coded provenance indicator,
/// signer, line number, and code content.
pub(crate) fn render_blame_line<'a>(
    l: &'a BlameLine,
    short_change: &str,
    short_signer: &str,
) -> Line<'a> {
    let (badge, badge_style, signer_style) = blame_provenance_badge(l.provenance.as_ref());
    Line::from(vec![
        Span::styled(
            format!("{} ", sanitize_display(short_change)),
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(format!("{badge:<6} "), badge_style),
        Span::styled(
            format!("{:<16} ", sanitize_display(short_signer)),
            signer_style,
        ),
        Span::styled(
            format!("{:>4}: ", l.line_number),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(sanitize_code_line(&l.content)),
    ])
}

/// Returns `(compact_badge, badge_style, signer_style)` for one blamed line.
pub(crate) fn blame_provenance_badge(
    prov: Option<&BlameProvenance>,
) -> (&'static str, Style, Style) {
    let default_signer = Style::default().fg(Color::Yellow);
    let Some(p) = prov else {
        return (
            "[?:?]",
            Style::default().fg(Color::DarkGray),
            default_signer,
        );
    };
    let kind = p.signer_kind.as_str();
    let status = p.trust_status.as_str();
    if kind == "working_copy" || status == "unsaved" {
        return (
            "[WC]",
            Style::default().fg(Color::Blue),
            Style::default().fg(Color::Blue),
        );
    }
    if p.revoked || status == "revoked" {
        let tag = if kind == "agent" { "[A:!]" } else { "[H:!]" };
        let err_style = Style::default().fg(Color::Red).add_modifier(Modifier::BOLD);
        return (tag, err_style, err_style);
    }
    match (kind, p.trusted || status == "trusted") {
        ("human", true) => ("[H:ok]", Style::default().fg(Color::Green), default_signer),
        ("human", false) => ("[H:?]", Style::default().fg(Color::Yellow), default_signer),
        ("agent", true) => (
            "[A:ok]",
            Style::default().fg(Color::Cyan),
            Style::default().fg(Color::Cyan),
        ),
        ("agent", false) => ("[A:?]", Style::default().fg(Color::Yellow), default_signer),
        _ => (
            "[?:?]",
            Style::default().fg(Color::DarkGray),
            default_signer,
        ),
    }
}
