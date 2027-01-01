//! Color-coded signer-kind and trust indicators for the `Tab::Blame` pane.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::app::{App, PaneFocus};
use crate::model::{short_id, BlameData, BlameLine, BlameProvenance};
use crate::sanitize::{sanitize_code_line, sanitize_display};
use crate::theme::Theme;
use crate::ui_syntax::{detect_language, highlight_code_spans, Language};

/// Renders all blamed lines for a file, detecting syntax language once from
/// `blame.path` and optionally highlighting `selected_line`.
pub(crate) fn render_blame_lines(
    blame: &BlameData,
    selected_line: Option<usize>,
    theme: &Theme,
) -> Vec<Line<'static>> {
    let language = detect_language(blame.path.as_bytes());
    blame
        .lines
        .iter()
        .enumerate()
        .map(|(idx, l)| {
            render_blame_line(
                l,
                short_id(&l.change_id, 8),
                short_id(&l.signer, 16),
                language,
                selected_line == Some(idx),
                theme,
            )
        })
        .collect()
}

/// Builds all sanitized lines for the `Tab::Blame` right-hand code pane.
pub(crate) fn build_blame_lines<'a>(app: &'a App, theme: &Theme) -> Vec<Line<'a>> {
    if app.blame.lines.is_empty() {
        let msg = if app.is_blame_loading() {
            "Loading blame..."
        } else {
            "Select a file to inspect blame."
        };
        vec![Line::from(msg)]
    } else {
        let selected_line = (app.focused_pane == PaneFocus::Right).then_some(
            app.blame_line_selected
                .min(app.blame.lines.len().saturating_sub(1)),
        );
        render_blame_lines(&app.blame, selected_line, theme)
    }
}

/// Formats one blamed line with change ID, color-coded provenance indicator,
/// signer, line number, and syntax-highlighted code content.
pub(crate) fn render_blame_line(
    l: &BlameLine,
    short_change: &str,
    short_signer: &str,
    language: Option<Language>,
    is_selected: bool,
    theme: &Theme,
) -> Line<'static> {
    let (badge, badge_style, signer_style) = blame_provenance_badge(l.provenance.as_ref(), theme);
    let sanitized = sanitize_code_line(&l.content);
    let mut spans = vec![
        Span::styled(
            format!("{} ", sanitize_display(short_change)),
            Style::default().fg(theme.accent),
        ),
        Span::styled(format!("{badge:<6} "), badge_style),
        Span::styled(
            format!("{:<16} ", sanitize_display(short_signer)),
            signer_style,
        ),
        Span::styled(
            format!("{:>4}: ", l.line_number),
            Style::default().fg(theme.muted),
        ),
    ];
    spans.extend(highlight_code_spans(&sanitized, language, theme));
    if is_selected {
        let selected_style = Style::default()
            .bg(theme.highlight_bg)
            .fg(theme.highlight_fg);
        for span in &mut spans {
            span.style = span.style.bg(theme.highlight_bg);
            if theme.highlight_fg != Color::Reset {
                span.style = span.style.fg(theme.highlight_fg);
            }
        }
        Line::from(spans).style(selected_style)
    } else {
        Line::from(spans)
    }
}

/// Returns `(compact_badge, badge_style, signer_style)` for one blamed line.
pub(crate) fn blame_provenance_badge(
    prov: Option<&BlameProvenance>,
    theme: &Theme,
) -> (&'static str, Style, Style) {
    let default_signer = Style::default().fg(theme.warning);
    let Some(p) = prov else {
        return ("[?:?]", Style::default().fg(theme.muted), default_signer);
    };
    let kind = p.signer_kind.as_str();
    let status = p.trust_status.as_str();
    if kind == "working_copy" || status == "unsaved" {
        return (
            "[WC]",
            Style::default().fg(theme.revision_id),
            Style::default().fg(theme.revision_id),
        );
    }
    if p.revoked || status == "revoked" {
        let tag = if kind == "agent" { "[A:!]" } else { "[H:!]" };
        let err_style = Style::default()
            .fg(theme.error)
            .add_modifier(Modifier::BOLD);
        return (tag, err_style, err_style);
    }
    match (kind, p.trusted || status == "trusted") {
        ("human", true) => ("[H:ok]", Style::default().fg(theme.success), default_signer),
        ("human", false) => ("[H:?]", Style::default().fg(theme.warning), default_signer),
        ("agent", true) => (
            "[A:ok]",
            Style::default().fg(theme.accent),
            Style::default().fg(theme.accent),
        ),
        ("agent", false) => ("[A:?]", Style::default().fg(theme.warning), default_signer),
        _ => ("[?:?]", Style::default().fg(theme.muted), default_signer),
    }
}
