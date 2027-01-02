//! Pure-Rust self-contained offline HTML5 operation timeline viewer for
//! `ord op log --format html` and `ord log --ops --format html`.
//!
//! Zero external Cargo dependencies and zero external network assets (scripts,
//! stylesheets, or fonts) so exported HTML works completely offline.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::log_export_html::{escape_html, escape_json_string};
use super::op_export::{build_op_node_ids, build_op_run_clusters, ExportOp};

mod hash_state;
mod payload;
mod range_summary;
mod script;
mod styles;
#[cfg(test)]
mod tests;

use hash_state::JS_HASH;
use payload::build_json_payload;
use range_summary::JS_RANGE;
use script::JS;
use styles::CSS;

/// Renders `ops` as a deterministic, self-contained offline HTML5 operation
/// timeline viewer with inline SVG causal rail, actor/type/run/undone filters,
/// search, theme toggle, keyboard navigation, and copyable `ord` CLI recovery
/// commands.
pub(crate) fn render_html(ops: &[ExportOp]) -> String {
    let clusters = build_op_run_clusters(ops);
    let undone_count = ops.iter().filter(|op| op.undone).count();
    let op_word = if ops.len() == 1 {
        "operation"
    } else {
        "operations"
    };
    let run_word = if clusters.len() == 1 {
        "agent run"
    } else {
        "agent runs"
    };

    let mut op_types: BTreeSet<&str> = BTreeSet::new();
    for op in ops {
        op_types.insert(op.op_type.as_str());
    }

    let mut out = String::with_capacity(
        CSS.len()
            .saturating_add(JS_HASH.len())
            .saturating_add(JS_RANGE.len())
            .saturating_add(JS.len())
            .saturating_add(ops.len().saturating_mul(384))
            .saturating_add(4096),
    );

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>Ordinality Operation Timeline</title>\n");
    out.push_str("<style>");
    out.push_str(CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    out.push_str("<header class=\"topbar\">\n");
    out.push_str("  <div class=\"brand\">\n");
    out.push_str("    <h1 class=\"brand-title\">Ordinality Operation Timeline</h1>\n");
    let _ = writeln!(
        out,
        "    <span class=\"stats\">{} {op_word} &middot; {} {run_word}</span>",
        ops.len(),
        clusters.len()
    );
    if undone_count > 0 {
        let _ = writeln!(
            out,
            "    <button id=\"undone-chip\" type=\"button\" class=\"undone-chip\" aria-pressed=\"false\" aria-label=\"{undone_count} undone, filter undone operations\">{undone_count} undone</button>"
        );
    }
    out.push_str("  </div>\n");

    if ops.is_empty() {
        out.push_str("</header>\n");
        out.push_str("<main class=\"empty-state\">\n");
        out.push_str("  <h2>No operations to display</h2>\n");
        out.push_str("  <p>The selected operation query or filters matched zero operations.</p>\n");
        out.push_str("</main>\n</body>\n</html>\n");
        return out;
    }

    out.push_str("  <div class=\"controls\">\n");
    out.push_str("    <select id=\"actor-filter\" aria-label=\"Filter by actor\">\n");
    out.push_str("      <option value=\"all\">All actors</option>\n");
    out.push_str("      <option value=\"human\">Human</option>\n");
    out.push_str("      <option value=\"agent\">Agent</option>\n");
    out.push_str("      <option value=\"bridge\">Bridge</option>\n");
    out.push_str("    </select>\n");

    out.push_str("    <select id=\"type-filter\" aria-label=\"Filter by operation type\">\n");
    out.push_str("      <option value=\"all\">All types</option>\n");
    for ty in &op_types {
        let esc = escape_html(ty);
        let _ = writeln!(out, "      <option value=\"{esc}\">{esc}</option>");
    }
    out.push_str("    </select>\n");

    out.push_str("    <select id=\"run-filter\" aria-label=\"Filter by agent run\">\n");
    out.push_str("      <option value=\"all\">All runs</option>\n");
    for cluster in &clusters {
        let esc_prefix = escape_html(&cluster.run_prefix);
        let esc_full = escape_html(&cluster.run_full);
        let _ = writeln!(
            out,
            "      <option value=\"{esc_full}\">Run {esc_prefix} ({})</option>",
            cluster.op_indices.len()
        );
    }
    out.push_str("    </select>\n");

    out.push_str("    <button id=\"hide-undone-toggle\" type=\"button\" class=\"filter-pill\" aria-pressed=\"false\" title=\"Hide undone operations\">Hide undone</button>\n");
    out.push_str(
        "    <input id=\"search-input\" type=\"search\" placeholder=\"Search op, type, signer, branch...\" title=\"Press / to focus search\" aria-label=\"Search operations\">\n",
    );
    let _ = writeln!(
        out,
        "    <span id=\"match-count\" class=\"match-count\" aria-live=\"polite\">{} / {} shown</span>",
        ops.len(),
        ops.len()
    );
    out.push_str("    <button id=\"shortcuts-toggle\" type=\"button\" title=\"Toggle single-key shortcuts\" aria-pressed=\"true\" aria-label=\"Keys: single-key shortcuts on\">Keys</button>\n");
    out.push_str("    <button id=\"export-svg\" type=\"button\" title=\"Download standalone SVG\" aria-label=\"Download standalone SVG\">SVG</button>\n");
    out.push_str("    <button id=\"copy-link\" type=\"button\" title=\"Copy shareable link to current view\" aria-label=\"Copy link to current view\">Link</button>\n");
    out.push_str("    <button id=\"theme-toggle\" type=\"button\" title=\"Cycle theme (auto, light, dark)\" aria-label=\"Theme: Auto\">Theme</button>\n");
    out.push_str("    <button id=\"help-toggle\" type=\"button\" title=\"Keyboard shortcuts (?)\" aria-label=\"Keyboard shortcuts\" aria-expanded=\"false\" aria-controls=\"shortcut-guide\">?</button>\n");
    out.push_str("  </div>\n");
    out.push_str("</header>\n");

    let node_ids = build_op_node_ids(ops);
    let index_by_id: HashMap<&ObjectId, usize> = ops
        .iter()
        .enumerate()
        .map(|(idx, op)| (&op.op_id, idx))
        .collect();
    let json = build_json_payload(ops, &node_ids, &index_by_id, &clusters);

    out.push_str("<main class=\"workspace\">\n");
    out.push_str("  <section id=\"timeline-pane\" class=\"timeline-pane\" aria-label=\"Operation timeline\">\n");
    out.push_str("    <div id=\"timeline-scroll\" class=\"timeline-scroll\">\n");
    out.push_str("      <div id=\"timeline-stage\" class=\"timeline-stage\">\n");
    out.push_str("        <svg id=\"op-rail-svg\" class=\"op-rail-svg\" xmlns=\"http://www.w3.org/2000/svg\" role=\"group\" aria-label=\"Ordinality operation timeline causal rail\"></svg>\n");
    out.push_str("        <div id=\"op-stream\" class=\"op-stream\" role=\"list\" aria-label=\"Chronological operations\"></div>\n");
    out.push_str("      </div>\n");
    out.push_str("      <div id=\"empty-filter-state\" class=\"empty-filter-state\" hidden>\n");
    out.push_str("        <p>No operations match the active filters.</p>\n");
    out.push_str("        <button id=\"reset-filters-btn\" type=\"button\" class=\"copy-btn\">Reset filters</button>\n");
    out.push_str("      </div>\n");
    out.push_str("    </div>\n");
    out.push_str("    <div id=\"shortcut-guide\" class=\"shortcut-guide\" role=\"dialog\" aria-modal=\"true\" aria-label=\"Keyboard shortcuts\" hidden>\n");
    out.push_str("      <div class=\"shortcut-guide-header\">\n");
    out.push_str("        <h2 class=\"shortcut-guide-title\">Keyboard Shortcuts</h2>\n");
    out.push_str("        <button id=\"help-close\" type=\"button\" class=\"copy-btn\" aria-label=\"Close keyboard shortcuts\">Close</button>\n");
    out.push_str("      </div>\n");
    out.push_str("      <dl class=\"shortcut-list\">\n");
    out.push_str("        <div><dt><kbd>/</kbd></dt><dd>Focus search</dd></div>\n");
    out.push_str("        <div><dt><kbd>j</kbd> / <kbd>ArrowDown</kbd></dt><dd>Select next operation</dd></div>\n");
    out.push_str("        <div><dt><kbd>k</kbd> / <kbd>ArrowUp</kbd></dt><dd>Select previous operation</dd></div>\n");
    out.push_str("        <div><dt><kbd>u</kbd></dt><dd>Toggle hide undone</dd></div>\n");
    out.push_str("        <div><dt><kbd>Shift+Click</kbd> / <kbd>Shift+Enter</kbd></dt><dd>Compare operation range</dd></div>\n");
    out.push_str("        <div><dt><kbd>?</kbd></dt><dd>Toggle shortcut guide</dd></div>\n");
    out.push_str(
        "        <div><dt><kbd>Escape</kbd></dt><dd>Close guide, exit compare, or clear search</dd></div>\n",
    );
    out.push_str("      </dl>\n");
    out.push_str("    </div>\n");
    out.push_str("  </section>\n");
    out.push_str("  <div id=\"sidebar-splitter\" class=\"splitter\" role=\"separator\" aria-orientation=\"vertical\" aria-label=\"Resize operation details sidebar\" aria-controls=\"detail-panel\" aria-valuemin=\"320\" aria-valuemax=\"640\" aria-valuenow=\"380\" tabindex=\"0\"></div>\n");
    out.push_str(
        "  <aside id=\"detail-panel\" class=\"sidebar\" aria-label=\"Operation details\">\n",
    );
    out.push_str("    <div id=\"range-panel\" class=\"range-panel\" hidden></div>\n");
    out.push_str("    <h2 id=\"detail-heading\" tabindex=\"-1\">Operation Details</h2>\n");
    out.push_str("    <div id=\"detail-body\" class=\"detail-empty\">Select an operation from the timeline to inspect metadata, causal links, created revisions, branch deltas, and copyable recovery commands.</div>\n");
    out.push_str("  </aside>\n");
    out.push_str("</main>\n");
    out.push_str("<div id=\"op-status\" class=\"sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></div>\n");

    out.push_str("<script type=\"application/json\" id=\"ord-op-data\">");
    out.push_str(&json);
    out.push_str("</script>\n");
    out.push_str("<script>");
    out.push_str(JS_HASH);
    out.push_str(JS_RANGE);
    out.push_str(JS);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}

pub(super) fn escape_json_str(text: &str) -> String {
    escape_json_string(text)
}
