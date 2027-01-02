//! Unified self-contained offline HTML5 viewer for `ord rehearse pairs --format html`
//! and `ord rehearse plan --format html`.
//!
//! Zero external runtime dependencies (no CDN scripts, external fonts, or
//! external stylesheets). Embeds the structured `pqvcs/rehearsal/v1` JSON
//! payload, inline CSS, inline SVG graph view, interactive Matrix view with
//! viewport windowing up to 1,024 candidates, and full-stage Waves view.

use std::fmt::Write as _;

use super::pairs_render::short;
use super::pairs_types::{Completion, PairClass, Rehearsal};

mod payload;
mod script_core;
mod script_details;
mod script_hash;
mod script_views;
mod script_waves;
mod styles;
#[cfg(test)]
mod tests;

use payload::{build_json_payload, is_plan_stage};
use script_core::JS_CORE;
use script_details::JS_DETAILS;
use script_hash::JS_HASH;
use script_views::JS_VIEWS;
use script_waves::JS_WAVES;
use styles::CSS;

/// Escapes untrusted text for HTML attributes and HTML text nodes.
pub(super) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes untrusted text as a JSON string literal (without surrounding quotes)
/// that is safe inside an HTML `<script>` element (`<`, `>`, `&`, `\u{2028}`,
/// and `\u{2029}` are unicode-escaped so `</script>` and `<!--` can never appear).
pub(super) fn escape_json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn short_topbar_head(id: &str) -> &str {
    let start = id.find(':').map_or(0, |colon| colon.saturating_add(1));
    let tail = id.get(start..).unwrap_or(id);
    tail.get(..8).unwrap_or(tail)
}

/// Renders a `Rehearsal` (`stage: "pairs"` or `stage: "plan"`) as a
/// deterministic, self-contained offline HTML5 document.
pub(crate) fn render_html(result: &Rehearsal) -> String {
    let is_plan = is_plan_stage(result);
    let has_waves = is_plan && result.waves.is_some();
    let cand_count = result.candidates.len();
    let cand_word = if cand_count == 1 {
        "candidate"
    } else {
        "candidates"
    };
    let conflict_count = result
        .count(PairClass::Conflict)
        .saturating_add(result.count(PairClass::Error));
    let conflict_word = if conflict_count == 1 {
        "conflict"
    } else {
        "conflicts"
    };
    let overlap_count = result.count(PairClass::CleanOverlap);
    let overlap_word = if overlap_count == 1 {
        "overlap"
    } else {
        "overlaps"
    };
    let base_short = escape_html(short_topbar_head(&result.base.head));
    let base_full_short = escape_html(short(&result.base.head));
    let json_payload = build_json_payload(result);

    let default_matrix_selected = if has_waves { "false" } else { "true" };
    let default_waves_selected = if has_waves { "true" } else { "false" };
    let waves_tab_hidden = if has_waves { "" } else { " hidden" };
    let matrix_panel_hidden = if has_waves { " hidden" } else { "" };
    let waves_panel_hidden = if has_waves { "" } else { " hidden" };

    let mut out = String::with_capacity(
        CSS.len()
            .saturating_add(JS_HASH.len())
            .saturating_add(JS_CORE.len())
            .saturating_add(JS_DETAILS.len())
            .saturating_add(JS_WAVES.len())
            .saturating_add(JS_VIEWS.len())
            .saturating_add(json_payload.len())
            .saturating_add(4096),
    );

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>Ordinality Merge Rehearsal</title>\n");
    out.push_str("<style>");
    out.push_str(CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    // Responsive flat topbar (single-row at 1280px, wraps cleanly at 320px)
    out.push_str("<header class=\"topbar\">\n");
    out.push_str("  <div class=\"topbar-left\">\n");
    out.push_str("    <h1 class=\"brand-title\">Ordinality Merge Rehearsal</h1>\n");
    let _ = writeln!(
        out,
        "    <span class=\"meta-pill\" title=\"Pinned base: {base_full_short} ({cand_count} {cand_word})\">base: {base_short} &middot; {cand_count}</span>"
    );
    if let Completion::Incomplete(reason) = &result.completion {
        let escaped_reason = escape_html(reason);
        let _ = writeln!(
            out,
            "    <span class=\"incomplete-pill\" title=\"{escaped_reason}\">Incomplete</span>"
        );
    }
    let _ = writeln!(
        out,
        "    <button id=\"conflict-filter-btn\" type=\"button\" class=\"filter-chip conflict-chip\" aria-pressed=\"false\"><span class=\"dot\"></span><span id=\"conflict-chip-label\">{conflict_count} {conflict_word}</span></button>"
    );
    if overlap_count > 0 {
        let _ = writeln!(
            out,
            "    <button id=\"overlap-filter-btn\" type=\"button\" class=\"filter-chip overlap-chip\" aria-pressed=\"false\"><span class=\"dot\"></span><span id=\"overlap-chip-label\">{overlap_count} {overlap_word}</span></button>"
        );
    }
    out.push_str(
        "    <span id=\"deferred-pill\" class=\"deferred-pill\" hidden><span id=\"deferred-count\">0 deferred</span><button id=\"clear-deferred-btn\" type=\"button\" class=\"deferred-clear-btn\" aria-label=\"Clear all deferred candidates\">Clear</button></span>\n",
    );
    out.push_str("  </div>\n");

    // Center segmented mode switcher
    out.push_str("  <nav class=\"mode-nav\" role=\"tablist\" aria-label=\"Viewer mode\">\n");
    let _ = writeln!(
        out,
        "    <button type=\"button\" role=\"tab\" class=\"mode-tab\" data-mode=\"matrix\" aria-selected=\"{default_matrix_selected}\">Matrix</button>"
    );
    out.push_str(
        "    <button type=\"button\" role=\"tab\" class=\"mode-tab\" data-mode=\"graph\" aria-selected=\"false\">Graph</button>\n",
    );
    let _ = writeln!(
        out,
        "    <button type=\"button\" role=\"tab\" class=\"mode-tab\" data-mode=\"waves\" aria-selected=\"{default_waves_selected}\"{waves_tab_hidden}>Waves</button>"
    );
    out.push_str("  </nav>\n");

    // Right controls: search, match count, zoom/fit, shortcuts toggle, theme, help
    out.push_str("  <div class=\"topbar-right\">\n");
    out.push_str("    <div class=\"search-wrap\">\n");
    out.push_str("      <input id=\"candidate-search\" class=\"search-input\" type=\"search\" placeholder=\"Filter...\" title=\"Press / to focus search\" aria-label=\"Filter candidate or path\">\n");
    out.push_str("    </div>\n");
    let _ = writeln!(
        out,
        "    <span id=\"match-count\" class=\"match-count\" aria-live=\"polite\" title=\"Matching candidates\">{cand_count}/{cand_count}</span>"
    );
    out.push_str("    <div class=\"zoom-group\" role=\"group\" aria-label=\"Zoom controls\">\n");
    out.push_str("      <button id=\"zoom-out\" type=\"button\" class=\"ctrl-btn\" title=\"Zoom out (-)\" aria-label=\"Zoom out\">-</button>\n");
    out.push_str("      <button id=\"zoom-reset\" type=\"button\" class=\"ctrl-btn\" title=\"Reset zoom (0)\" aria-label=\"Reset zoom\"><span id=\"zoom-label\">100%</span></button>\n");
    out.push_str("      <button id=\"zoom-in\" type=\"button\" class=\"ctrl-btn\" title=\"Zoom in (+)\" aria-label=\"Zoom in\">+</button>\n");
    out.push_str("      <button id=\"zoom-fit\" type=\"button\" class=\"ctrl-btn\" title=\"Fit to viewport (f)\" aria-label=\"Fit to viewport\">Fit</button>\n");
    out.push_str("    </div>\n");
    let export_svg_disabled = if cand_count == 0 { " disabled" } else { "" };
    out.push_str("    <button id=\"shortcuts-toggle\" type=\"button\" class=\"ctrl-btn\" title=\"Toggle single-key shortcuts\" aria-pressed=\"true\" aria-label=\"Keys: single-key shortcuts on\">Keys</button>\n");
    out.push_str("    <button id=\"copy-link-btn\" type=\"button\" class=\"ctrl-btn\" title=\"Copy shareable link to current view\" aria-label=\"Copy link to current view\">Link</button>\n");
    let _ = writeln!(
        out,
        "    <button id=\"export-svg\" type=\"button\" class=\"ctrl-btn\" title=\"Download standalone SVG\" aria-label=\"Download standalone SVG\"{export_svg_disabled}>SVG</button>"
    );
    out.push_str("    <button id=\"theme-toggle\" type=\"button\" class=\"ctrl-btn\" title=\"Cycle theme (auto, light, dark)\" aria-label=\"Theme: auto\">Theme</button>\n");
    out.push_str("    <button id=\"help-toggle\" type=\"button\" class=\"ctrl-btn\" title=\"Keyboard shortcuts (?)\" aria-label=\"Keyboard shortcuts\" aria-expanded=\"false\" aria-controls=\"shortcut-guide\">?</button>\n");
    out.push_str("  </div>\n");
    out.push_str("</header>\n");

    // 1fr 340px desktop split workspace
    out.push_str("<main class=\"workspace\">\n");
    out.push_str("  <section class=\"canvas-pane\">\n");
    out.push_str("    <div id=\"hotspot-strip\" class=\"hotspot-strip\" role=\"region\" aria-label=\"Conflict hotspots\" hidden>\n");
    out.push_str("      <span class=\"hotspot-label\">Hotspots</span>\n");
    out.push_str("      <div id=\"hotspot-list\" class=\"hotspot-list\"></div>\n");
    out.push_str("    </div>\n");

    // Matrix panel
    let _ = writeln!(
        out,
        "    <div class=\"view-panel\" data-view=\"matrix\"{matrix_panel_hidden}>"
    );
    out.push_str("      <div class=\"matrix-toolbar\">\n");
    out.push_str("        <div class=\"matrix-toolbar-group\">\n");
    out.push_str("          <label for=\"matrix-sort\">Sort:</label>\n");
    out.push_str("          <select id=\"matrix-sort\" class=\"matrix-select\" aria-label=\"Sort candidates\">\n");
    out.push_str("            <option value=\"index\">Default order</option>\n");
    out.push_str("            <option value=\"name\">Candidate name</option>\n");
    out.push_str("            <option value=\"conflicts\">Conflict count</option>\n");
    if has_waves {
        out.push_str("            <option value=\"wave\">Wave number</option>\n");
    }
    out.push_str("          </select>\n");
    out.push_str("        </div>\n");
    out.push_str("        <span id=\"matrix-window-info\" class=\"legend-hint\"></span>\n");
    out.push_str("      </div>\n");
    out.push_str("      <div id=\"matrix-stage\" class=\"matrix-stage\"></div>\n");
    out.push_str("    </div>\n");

    // Graph panel
    out.push_str("    <div class=\"view-panel\" data-view=\"graph\" hidden>\n");
    out.push_str("      <div id=\"graph-viewport\" class=\"graph-viewport\"></div>\n");
    out.push_str("    </div>\n");

    // Waves panel
    let _ = writeln!(
        out,
        "    <div class=\"view-panel\" data-view=\"waves\"{waves_panel_hidden}>"
    );
    out.push_str("      <div id=\"waves-scroll\" class=\"waves-scroll\"></div>\n");
    out.push_str("    </div>\n");

    // Bottom legend bar
    out.push_str("    <div class=\"legend-bar\">\n");
    out.push_str("      <div id=\"legend-pill\" class=\"legend-pill\"></div>\n");
    out.push_str("      <span id=\"legend-hint\" class=\"legend-hint\"></span>\n");
    out.push_str("    </div>\n");

    // Keyboard shortcut guide dialog
    out.push_str("    <div id=\"shortcut-guide\" class=\"shortcut-guide\" role=\"dialog\" aria-label=\"Keyboard shortcuts\" hidden>\n");
    out.push_str("      <div class=\"shortcut-guide-hdr\">\n");
    out.push_str("        <h3>Keyboard Shortcuts</h3>\n");
    out.push_str("        <button id=\"help-close\" type=\"button\" class=\"copy-btn\" aria-label=\"Close shortcuts\">Close</button>\n");
    out.push_str("      </div>\n");
    out.push_str("      <dl class=\"shortcut-list\">\n");
    out.push_str("        <div><dt><kbd>/</kbd></dt><dd>Focus search</dd></div>\n");
    out.push_str("        <div><dt><kbd>j</kbd> / <kbd>k</kbd></dt><dd>Next / previous candidate</dd></div>\n");
    out.push_str("        <div><dt><kbd>+</kbd> / <kbd>-</kbd> / <kbd>0</kbd></dt><dd>Zoom in / out / reset</dd></div>\n");
    out.push_str("        <div><dt><kbd>f</kbd></dt><dd>Fit view to viewport</dd></div>\n");
    out.push_str("        <div><dt><kbd>1</kbd> / <kbd>2</kbd> / <kbd>3</kbd></dt><dd>Switch Matrix / Graph / Waves</dd></div>\n");
    out.push_str("        <div><dt><kbd>?</kbd></dt><dd>Toggle shortcut guide</dd></div>\n");
    out.push_str(
        "        <div><dt><kbd>Escape</kbd></dt><dd>Close guide or clear filters</dd></div>\n",
    );
    out.push_str("      </dl>\n");
    out.push_str("    </div>\n");
    out.push_str("  </section>\n");

    // Resizable vertical splitter between canvas and detail sidebar
    out.push_str(
        "  <div id=\"sidebar-splitter\" class=\"splitter\" role=\"separator\" aria-orientation=\"vertical\" aria-label=\"Resize details sidebar\" aria-controls=\"detail-panel\" aria-valuemin=\"280\" aria-valuemax=\"640\" aria-valuenow=\"340\" tabindex=\"0\"></div>\n",
    );

    // Persistent resizable right detail sidebar
    out.push_str(
        "  <aside id=\"detail-panel\" class=\"sidebar\" aria-label=\"Selection details\">\n",
    );
    out.push_str("    <div class=\"sidebar-hdr\">\n");
    out.push_str("      <h2 id=\"detail-heading\" tabindex=\"-1\">Details</h2>\n");
    out.push_str("      <span id=\"detail-status-badge\" class=\"badge\">idle</span>\n");
    out.push_str("    </div>\n");
    out.push_str("    <div id=\"detail-body\" class=\"sidebar-body\"></div>\n");
    out.push_str("    <div class=\"cli-footer\">\n");
    out.push_str("      <div class=\"cli-footer-hdr\">\n");
    out.push_str("        <span id=\"cli-footer-label\" class=\"cli-footer-label\">Rehearsal Command</span>\n");
    out.push_str("        <span id=\"cli-preview-badge\" class=\"badge preview-badge\" hidden>Client-side preview</span>\n");
    out.push_str("      </div>\n");
    out.push_str("      <p id=\"cli-preview-note\" class=\"cli-preview-note\" hidden>Client-side conflict preview only; run this command to verify merges.</p>\n");
    out.push_str("      <div class=\"cli-box\">\n");
    out.push_str("        <code id=\"cli-command\" class=\"cli-code\">ord rehearse package --candidate &lt;name&gt;</code>\n");
    out.push_str(
        "        <button id=\"copy-cli-btn\" type=\"button\" class=\"copy-btn\">Copy</button>\n",
    );
    out.push_str("      </div>\n");
    out.push_str("    </div>\n");
    out.push_str("  </aside>\n");
    out.push_str("</main>\n");
    out.push_str("<div id=\"viewer-status\" class=\"sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></div>\n");

    out.push_str("<script type=\"application/json\" id=\"ord-rehearsal-data\">");
    out.push_str(&json_payload);
    out.push_str("</script>\n<script>");
    out.push_str(JS_HASH);
    out.push('\n');
    out.push_str(JS_CORE);
    out.push('\n');
    out.push_str(JS_DETAILS);
    out.push('\n');
    out.push_str(JS_WAVES);
    out.push('\n');
    out.push_str(JS_VIEWS);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}
