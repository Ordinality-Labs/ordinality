//! Unified patch styling and bounded intraline emphasis for `Tab::Diff`.
//!
//! All untrusted patch lines are sanitized with [`sanitize_code_line`] before
//! tokenization, span slicing, or widget construction.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, PaneFocus, Tab, TabLoadState};
use crate::config::DiffLayout;
use crate::pane_search::{append_search_title, highlight_lines_for_search, PaneSearchState};
use crate::sanitize::{sanitize_code_line, sanitize_display};
use crate::theme::Theme;
use crate::ui::{clamp_scroll_offset, pane_block, pane_max_scroll, render_vertical_scrollbar};
use crate::ui_diff_split::{project_patch_lines, EffectiveDiffLayout, ProjectedDiff};
use crate::ui_modals::wrapped_lines_rows;
use crate::ui_syntax::{highlight_intraline_line, Language};

/// Formats an optional hunk selection badge (e.g., ` [2 sel]` or ` [2 hunk(s)]`).
pub(crate) fn format_hunk_badge(count: usize, suffix: &str) -> String {
    if count > 0 {
        format!(" [{count} {suffix}]")
    } else {
        String::new()
    }
}

/// Builds the left-hand diff file list items including per-file hunk selection badges.
pub(crate) fn build_diff_list_items(app: &App, filtered: &[usize]) -> Vec<ListItem<'static>> {
    if app.diff.files.is_empty() {
        let msg = if app.tab_states[Tab::Diff.index()] == TabLoadState::Loading {
            "Loading diff..."
        } else {
            "No diff entries"
        };
        vec![ListItem::new(msg)]
    } else if filtered.is_empty() {
        vec![ListItem::new("No matching diff files")]
    } else {
        filtered
            .iter()
            .map(|&idx| {
                let f = &app.diff.files[idx];
                let stats = if f.binary {
                    "Bin".to_owned()
                } else {
                    format!(
                        "+{}/-{}",
                        f.insertions.unwrap_or(0),
                        f.deletions.unwrap_or(0)
                    )
                };
                let sel_badge = format_hunk_badge(
                    app.diff_selected_hunks.get(&f.path).map_or(0, |s| s.len()),
                    "sel",
                );
                ListItem::new(format!(
                    "[{}] {} ({stats}){sel_badge}",
                    sanitize_display(&f.change),
                    sanitize_display(&f.path)
                ))
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PatchFingerprint {
    len: usize,
    hash: u64,
}

fn fingerprint_patch(patch: &str) -> PatchFingerprint {
    let mut hasher = DefaultHasher::new();
    patch.hash(&mut hasher);
    PatchFingerprint {
        len: patch.len(),
        hash: hasher.finish(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DiffSelectionKey {
    None,
    Placeholder {
        path: String,
        binary: bool,
    },
    Patch {
        path: String,
        binary: bool,
        fingerprint: PatchFingerprint,
    },
}

impl DiffSelectionKey {
    fn matches(
        &self,
        file: Option<&crate::model::DiffFile>,
        fingerprint: Option<PatchFingerprint>,
    ) -> bool {
        match (self, file, fingerprint) {
            (Self::None, None, None) => true,
            (Self::Placeholder { path, binary }, Some(f), None) => {
                f.patch.is_none() && *binary == f.binary && path == &f.path
            }
            (
                Self::Patch {
                    path,
                    binary,
                    fingerprint: cached_fp,
                },
                Some(f),
                Some(fp),
            ) => *binary == f.binary && *cached_fp == fp && path == &f.path,
            _ => false,
        }
    }

    fn from_selection(
        file: Option<&crate::model::DiffFile>,
        fingerprint: Option<PatchFingerprint>,
    ) -> Self {
        match (file, fingerprint) {
            (None, _) => Self::None,
            (Some(f), None) => Self::Placeholder {
                path: f.path.clone(),
                binary: f.binary,
            },
            (Some(f), Some(fp)) => Self::Patch {
                path: f.path.clone(),
                binary: f.binary,
                fingerprint: fp,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffProjectionKey {
    selection: DiffSelectionKey,
    diff_layout: DiffLayout,
    inner_width: u16,
    wrap_code: bool,
    diff_hscroll: u16,
    theme: Theme,
    focused_hunk: Option<usize>,
    selected_hunks: BTreeSet<usize>,
}

impl DiffProjectionKey {
    #[allow(clippy::too_many_arguments)]
    fn matches_geometry(
        &self,
        file: Option<&crate::model::DiffFile>,
        fingerprint: Option<PatchFingerprint>,
        diff_layout: DiffLayout,
        inner_width: u16,
        wrap_code: bool,
        diff_hscroll: u16,
        theme: &Theme,
    ) -> bool {
        self.diff_layout == diff_layout
            && self.inner_width == inner_width
            && self.wrap_code == wrap_code
            && self.diff_hscroll == diff_hscroll
            && self.theme == *theme
            && self.selection.matches(file, fingerprint)
    }

    fn matches_hunk_state(
        &self,
        focused_hunk: Option<usize>,
        selected_hunks: Option<&BTreeSet<usize>>,
    ) -> bool {
        self.focused_hunk == focused_hunk
            && match selected_hunks {
                Some(set) => self.selected_hunks == *set,
                None => self.selected_hunks.is_empty(),
            }
    }
}

/// Cached diff projection stored on [`App`] to avoid re-running full-file syntax
/// highlighting and intraline LCS diffing across scroll, hunk-offset, and render calls.
#[derive(Debug)]
pub(crate) struct CachedDiffProjection {
    key: DiffProjectionKey,
    projected: Arc<ProjectedDiff>,
}

fn effective_placeholder_layout(layout: DiffLayout, inner_width: u16) -> EffectiveDiffLayout {
    match layout {
        DiffLayout::Unified => EffectiveDiffLayout::Unified,
        DiffLayout::SideBySide => {
            if inner_width < crate::ui_diff_split::MIN_SPLIT_PANE_WIDTH {
                EffectiveDiffLayout::UnifiedNarrowFallback
            } else {
                EffectiveDiffLayout::SideBySide
            }
        }
    }
}

fn project_selected_diff_impl(
    app: &App,
    theme: &Theme,
    inner_width: u16,
    geometry_only: bool,
) -> Arc<ProjectedDiff> {
    let selected_file = app.selected_diff_file();
    let fingerprint = selected_file
        .and_then(|f| f.patch.as_deref())
        .map(fingerprint_patch);
    let (focused_hunk, selected_hunks) = if let Some(file) = selected_file
        && file.patch.is_some()
    {
        if geometry_only {
            (None, None)
        } else {
            (
                app.focused_diff_hunk_number(),
                app.diff_selected_hunks.get(&file.path),
            )
        }
    } else {
        (None, None)
    };

    if let Some(cached) = app.diff_projection_cache.borrow().as_ref()
        && cached.key.matches_geometry(
            selected_file,
            fingerprint,
            app.diff_layout,
            inner_width,
            app.wrap_code,
            app.diff_hscroll,
            theme,
        )
        && (geometry_only || cached.key.matches_hunk_state(focused_hunk, selected_hunks))
    {
        return Arc::clone(&cached.projected);
    }

    let (focused_hunk, selected_hunks) = if let Some(file) = selected_file
        && file.patch.is_some()
    {
        if geometry_only {
            (
                app.focused_diff_hunk_number(),
                app.diff_selected_hunks.get(&file.path),
            )
        } else {
            (focused_hunk, selected_hunks)
        }
    } else {
        (None, None)
    };

    let projected = match selected_file {
        Some(file) => match &file.patch {
            Some(patch) => {
                let state = HunkRenderState {
                    focused_hunk,
                    selected_hunks,
                };
                project_patch_lines(
                    patch,
                    Some(file.path.as_str()),
                    theme,
                    state,
                    app.diff_layout,
                    inner_width,
                    app.wrap_code,
                    app.diff_hscroll,
                )
            }
            None => ProjectedDiff {
                lines: vec![Line::from(if file.binary {
                    "Binary file changed"
                } else {
                    "(no textual patch)"
                })],
                hunk_row_offsets: Vec::new(),
                effective_layout: effective_placeholder_layout(app.diff_layout, inner_width),
                paragraph_wrap: app.wrap_code,
                paragraph_hscroll: 0,
            },
        },
        None => ProjectedDiff {
            lines: vec![Line::from("No diff selected.")],
            hunk_row_offsets: Vec::new(),
            effective_layout: effective_placeholder_layout(app.diff_layout, inner_width),
            paragraph_wrap: app.wrap_code,
            paragraph_hscroll: 0,
        },
    };

    let projected = Arc::new(projected);
    let key = DiffProjectionKey {
        selection: DiffSelectionKey::from_selection(selected_file, fingerprint),
        diff_layout: app.diff_layout,
        inner_width,
        wrap_code: app.wrap_code,
        diff_hscroll: app.diff_hscroll,
        theme: theme.clone(),
        focused_hunk,
        selected_hunks: selected_hunks.cloned().unwrap_or_default(),
    };
    *app.diff_projection_cache.borrow_mut() = Some(CachedDiffProjection {
        key,
        projected: Arc::clone(&projected),
    });
    projected
}

/// Projects the currently selected diff file into styled Ratatui lines and exact
/// hunk visual row offsets for `inner_width` and the active [`crate::config::DiffLayout`],
/// reusing the cached projection on [`App`] when all inputs match.
pub(crate) fn project_selected_diff_patch(
    app: &App,
    theme: &Theme,
    inner_width: u16,
) -> Arc<ProjectedDiff> {
    project_selected_diff_impl(app, theme, inner_width, false)
}

/// Returns a cached projection for geometry-only consumers (line counts, hunk row offsets,
/// and scroll bounds), reusing the cached entry even when only hunk focus or selection
/// changed because hunk header prefix widths are invariant.
pub(crate) fn project_selected_diff_geometry(
    app: &App,
    theme: &Theme,
    inner_width: u16,
) -> Arc<ProjectedDiff> {
    project_selected_diff_impl(app, theme, inner_width, true)
}

/// Builds borrowed Ratatui [`Line`] views from cached owned lines without cloning
/// underlying span strings.
pub(crate) fn borrow_lines<'a>(lines: &'a [Line<'static>]) -> Vec<Line<'a>> {
    lines
        .iter()
        .map(|line| {
            let spans = line
                .spans
                .iter()
                .map(|span| Span::styled(span.content.as_ref(), span.style))
                .collect::<Vec<Span<'a>>>();
            let mut borrowed = Line::from(spans).style(line.style);
            borrowed.alignment = line.alignment;
            borrowed
        })
        .collect()
}

/// Builds the styled patch lines for the currently selected diff file.
pub(crate) fn build_selected_diff_patch_lines(app: &App, theme: &Theme) -> Vec<Line<'static>> {
    project_selected_diff_patch(app, theme, app.diff_right_pane_inner_width())
        .lines
        .clone()
}

/// Formats the active wrap or horizontal-scroll indicator for diff/blame pane titles.
pub(crate) fn code_view_mode_indicator(wrap_code: bool, hscroll: u16) -> String {
    if wrap_code {
        " [Wrap]".to_owned()
    } else if hscroll > 0 {
        format!(" [Col +{hscroll}]")
    } else {
        String::new()
    }
}

/// Builds a scrollable code [`Paragraph`] with either wrapping or horizontal panning.
pub(crate) fn build_code_paragraph<'a>(
    lines: Vec<Line<'a>>,
    block: Block<'a>,
    vscroll: u16,
    hscroll: u16,
    wrap_code: bool,
) -> Paragraph<'a> {
    let paragraph = Paragraph::new(lines).block(block);
    if wrap_code {
        paragraph.wrap(Wrap { trim: false }).scroll((vscroll, 0))
    } else {
        paragraph.scroll((vscroll, hscroll))
    }
}

/// Renders a scrollable code pane with clamped vertical scroll, optional search
/// match highlighting, and a vertical scrollbar.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_code_pane<'a>(
    frame: &mut Frame<'_>,
    app: &App,
    pane: PaneFocus,
    area: Rect,
    title: impl Into<Line<'a>>,
    lines: Vec<Line<'a>>,
    scroll: (u16, u16),
    wrap_code: bool,
    search: Option<&PaneSearchState>,
) {
    let focused = app.focused_pane == pane;
    let theme = &app.theme;
    let lines = highlight_lines_for_search(lines, search, theme);
    let title = append_search_title(title, search, theme);
    let content_len = if wrap_code {
        let inner_width = area.width.saturating_sub(2).max(1);
        wrapped_lines_rows(&lines, inner_width)
    } else {
        lines.len()
    };
    let max_scroll = pane_max_scroll(content_len, area);
    app.set_cached_pane_max_scroll(pane, max_scroll);
    let vscroll = clamp_scroll_offset(scroll.0, content_len, area);
    let widget = build_code_paragraph(
        lines,
        pane_block(title, focused, theme),
        vscroll,
        scroll.1,
        wrap_code,
    );
    frame.render_widget(widget, area);
    render_vertical_scrollbar(frame, area, content_len, vscroll, focused, theme);
}

/// Maximum number of lines on either side of a paired `-`/`+` run eligible for
/// intraline token emphasis (matches `pqvcs-cli-engine`).
pub(crate) const MAX_INTRALINE_RUN_LINES: usize = 64;

/// Maximum sanitized byte length of a line eligible for intraline token
/// emphasis (matches `pqvcs-cli-engine`).
pub(crate) const MAX_INTRALINE_LINE_BYTES: usize = 1024;

/// Maximum DP cell budget (`old_mid.len() * new_mid.len()`) for token LCS
/// matching after stripping common prefix/suffix tokens.
const MAX_INTRALINE_LCS_CELLS: usize = 65_536;

/// Per-file hunk focus & selection state used when rendering `@@` hunk headers.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HunkRenderState<'a> {
    pub focused_hunk: Option<usize>,
    pub selected_hunks: Option<&'a BTreeSet<usize>>,
}

pub(crate) fn file_header_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.diff_file_header)
        .add_modifier(Modifier::BOLD)
}

pub(crate) fn meta_header_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.diff_meta)
        .add_modifier(Modifier::DIM)
}

fn hunk_header_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.diff_hunk_header)
        .add_modifier(Modifier::BOLD)
}

pub(crate) fn no_newline_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.diff_meta)
        .add_modifier(Modifier::DIM | Modifier::ITALIC)
}

pub(crate) fn deleted_base_style(theme: &Theme) -> Style {
    Style::default().fg(theme.diff_deleted)
}

fn deleted_emphasis_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.diff_deleted)
        .add_modifier(Modifier::REVERSED | Modifier::BOLD)
}

pub(crate) fn added_base_style(theme: &Theme) -> Style {
    Style::default().fg(theme.diff_added)
}

fn added_emphasis_style(theme: &Theme) -> Style {
    Style::default()
        .fg(theme.diff_added)
        .add_modifier(Modifier::REVERSED | Modifier::BOLD)
}

pub(crate) fn render_hunk_header_line(
    line: &str,
    hunk_index_1based: usize,
    hunk_state: HunkRenderState<'_>,
    theme: &Theme,
) -> Line<'static> {
    let is_selected = hunk_state
        .selected_hunks
        .is_some_and(|set| set.contains(&hunk_index_1based));
    let is_focused = hunk_state.focused_hunk == Some(hunk_index_1based);
    let checkbox = if is_selected { "[x]" } else { "[ ]" };
    let cursor = if is_focused { ">" } else { " " };
    let prefix = format!("{cursor}{checkbox} #{hunk_index_1based} ");

    let checkbox_style = if is_focused {
        Style::default()
            .bg(theme.diff_hunk_focused_bg)
            .fg(theme.diff_hunk_focused_fg)
            .add_modifier(Modifier::BOLD)
    } else if is_selected {
        Style::default()
            .fg(theme.diff_hunk_selected)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.muted)
    };
    let header_style = if is_focused {
        hunk_header_style(theme).bg(theme.diff_hunk_focused_bg)
    } else {
        hunk_header_style(theme)
    };
    Line::from(vec![
        Span::styled(prefix, checkbox_style),
        Span::styled(sanitize_code_line(line).into_owned(), header_style),
    ])
}

pub(crate) fn is_file_diff_header(line: &str) -> bool {
    line.starts_with("diff --ord ")
        || line.starts_with("diff --git ")
        || line == "diff --ord"
        || line == "diff --git"
}

pub(crate) fn is_meta_header(line: &str) -> bool {
    line.starts_with("index ")
        || line.starts_with("new file mode ")
        || line.starts_with("deleted file mode ")
        || line.starts_with("old mode ")
        || line.starts_with("new mode ")
        || line.starts_with("Binary files ")
        || line.starts_with("similarity index ")
        || line.starts_with("dissimilarity index ")
        || line.starts_with("rename from ")
        || line.starts_with("rename to ")
        || line.starts_with("copy from ")
        || line.starts_with("copy to ")
}

/// Returns the 0-based line indices of `@@` hunk headers in `patch`, clamped
/// to `u16::MAX` for direct use with `Paragraph::scroll`.
pub(crate) fn hunk_line_offsets(patch: &str) -> Vec<u16> {
    patch
        .lines()
        .enumerate()
        .filter(|(_, line)| line.starts_with("@@"))
        .map(|(idx, _)| idx.min(usize::from(u16::MAX)) as u16)
        .collect()
}

/// Splits an already-sanitized line body into word, whitespace, and single-char
/// punctuation tokens whose concatenation equals `text`.
fn tokenize_intraline(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut iter = text.char_indices().peekable();
    while let Some((start, ch)) = iter.next() {
        if ch.is_alphanumeric() || ch == '_' {
            let mut end = start.saturating_add(ch.len_utf8());
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_alphanumeric() || next_ch == '_' {
                    end = next_idx.saturating_add(next_ch.len_utf8());
                    iter.next();
                } else {
                    break;
                }
            }
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        } else if ch.is_whitespace() {
            let mut end = start.saturating_add(ch.len_utf8());
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_whitespace() {
                    end = next_idx.saturating_add(next_ch.len_utf8());
                    iter.next();
                } else {
                    break;
                }
            }
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        } else {
            let end = start.saturating_add(ch.len_utf8());
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        }
    }
    tokens
}

fn match_tokens(old_tokens: &[&str], new_tokens: &[&str]) -> (Vec<bool>, Vec<bool>) {
    let old_len = old_tokens.len();
    let new_len = new_tokens.len();
    let mut old_matched = vec![false; old_len];
    let mut new_matched = vec![false; new_len];

    let mut prefix = 0;
    while prefix < old_len && prefix < new_len && old_tokens[prefix] == new_tokens[prefix] {
        old_matched[prefix] = true;
        new_matched[prefix] = true;
        prefix += 1;
    }

    let mut suffix = 0;
    while prefix + suffix < old_len
        && prefix + suffix < new_len
        && old_tokens[old_len - 1 - suffix] == new_tokens[new_len - 1 - suffix]
    {
        old_matched[old_len - 1 - suffix] = true;
        new_matched[new_len - 1 - suffix] = true;
        suffix += 1;
    }

    let old_mid_len = old_len.saturating_sub(prefix + suffix);
    let new_mid_len = new_len.saturating_sub(prefix + suffix);
    if old_mid_len == 0
        || new_mid_len == 0
        || old_mid_len.saturating_mul(new_mid_len) > MAX_INTRALINE_LCS_CELLS
    {
        return (old_matched, new_matched);
    }

    let old_mid = &old_tokens[prefix..old_len - suffix];
    let new_mid = &new_tokens[prefix..new_len - suffix];
    let cols = new_mid_len + 1;
    let mut dp = vec![0u16; (old_mid_len + 1) * cols];

    for i in (0..old_mid_len).rev() {
        for j in (0..new_mid_len).rev() {
            dp[i * cols + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * cols + (j + 1)].saturating_add(1)
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }

    let mut i = 0;
    let mut j = 0;
    while i < old_mid_len && j < new_mid_len {
        if old_mid[i] == new_mid[j] {
            old_matched[prefix + i] = true;
            new_matched[prefix + j] = true;
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }

    (old_matched, new_matched)
}

pub(crate) fn render_intraline_pair(
    old_sanitized: &str,
    new_sanitized: &str,
    language: Option<Language>,
    theme: &Theme,
) -> (Line<'static>, Line<'static>) {
    let old_tokens = tokenize_intraline(old_sanitized);
    let new_tokens = tokenize_intraline(new_sanitized);
    let (old_matched, new_matched) = match_tokens(&old_tokens, &new_tokens);

    let (del_line, add_line) = if let Some(lang) = language {
        (
            highlight_intraline_line(
                '-',
                old_sanitized,
                &old_tokens,
                &old_matched,
                lang,
                deleted_base_style(theme),
                deleted_emphasis_style(theme),
                theme,
            ),
            highlight_intraline_line(
                '+',
                new_sanitized,
                &new_tokens,
                &new_matched,
                lang,
                added_base_style(theme),
                added_emphasis_style(theme),
                theme,
            ),
        )
    } else {
        (
            build_intraline_line(
                '-',
                &old_tokens,
                &old_matched,
                deleted_base_style(theme),
                deleted_emphasis_style(theme),
            ),
            build_intraline_line(
                '+',
                &new_tokens,
                &new_matched,
                added_base_style(theme),
                added_emphasis_style(theme),
            ),
        )
    };
    (del_line, add_line)
}

fn build_intraline_line(
    prefix: char,
    tokens: &[&str],
    matched: &[bool],
    base_style: Style,
    emph_style: Style,
) -> Line<'static> {
    let mut spans = Vec::new();
    let mut buf = String::new();
    buf.push(prefix);
    let mut in_emph = false;

    for (tok, &is_matched) in tokens.iter().zip(matched.iter()) {
        let tok_emph = !is_matched;
        if tok_emph != in_emph {
            if !buf.is_empty() {
                let style = if in_emph { emph_style } else { base_style };
                spans.push(Span::styled(std::mem::take(&mut buf), style));
            }
            in_emph = tok_emph;
        }
        buf.push_str(tok);
    }

    if !buf.is_empty() {
        let style = if in_emph { emph_style } else { base_style };
        spans.push(Span::styled(buf, style));
    }

    Line::from(spans)
}
