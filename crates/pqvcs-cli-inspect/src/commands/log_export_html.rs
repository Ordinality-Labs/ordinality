//! Pure-Rust self-contained HTML + inline SVG DAG viewer for `ord log --format html`.
//!
//! Zero external Cargo dependencies and zero external network assets (scripts,
//! stylesheets, or fonts) so the exported file works completely offline and
//! under strict Content Security Policy rules.
//!
//! All untrusted text fields (`description`, `signer`, `branches`, `tags`,
//! `remotes`, `run_id`) must already be passed through [`crate::display::escape`]
//! before reaching this module; this module additionally applies strict HTML/SVG
//! and script-safe JSON escaping.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::log_export::{build_node_ids, build_run_clusters, ExportNode, RunCluster};
use super::log_graph::NodeKind;

mod assets;
#[cfg(test)]
mod tests;

use assets::{CSS, JS};

const LANE_WIDTH: usize = 44;
const ROW_HEIGHT: usize = 74;
const PAD_X: usize = 44;
const PAD_Y: usize = 52;
const CARD_WIDTH: usize = 560;
const CARD_HEIGHT: usize = 52;
const MAX_SVG_DESC_CHARS: usize = 70;
const MAX_SVG_REFS_CHARS: usize = 52;

const LANE_COLOR_COUNT: usize = 6;
const RUN_ACCENT_COUNT: usize = 6;

fn lane_color_index(col: usize) -> usize {
    col.checked_rem(LANE_COLOR_COUNT).unwrap_or(0)
}

fn run_accent_index(cluster_idx: usize) -> usize {
    cluster_idx.checked_rem(RUN_ACCENT_COUNT).unwrap_or(0)
}

/// Escapes untrusted text for HTML attributes, HTML text nodes, and SVG `<text>` nodes.
pub(crate) fn escape_html(text: &str) -> String {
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
/// that is also safe inside an HTML `<script>` element (`<`, `>`, `&` are
/// unicode-escaped so `</script>` and `<!--` can never appear).
pub(crate) fn escape_json_string(text: &str) -> String {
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

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

/// Deterministic topological lane assignment for `nodes` (children before parents).
/// Returns `(lane_by_index, total_lanes)`.
fn assign_lanes(nodes: &[ExportNode]) -> (Vec<usize>, usize) {
    let mut active_lanes: Vec<Option<ObjectId>> = Vec::new();
    let mut node_lanes: Vec<usize> = Vec::with_capacity(nodes.len());
    let mut max_lanes: usize = 0;

    for node in nodes {
        let existing_col = active_lanes
            .iter()
            .position(|slot| slot.as_ref() == Some(&node.id));
        let col = if let Some(col) = existing_col {
            // Clear any duplicate expectations for the same node.
            for (idx, slot) in active_lanes.iter_mut().enumerate() {
                if idx != col && slot.as_ref() == Some(&node.id) {
                    *slot = None;
                }
            }
            col
        } else if let Some(free) = active_lanes.iter().position(Option::is_none) {
            free
        } else {
            let idx = active_lanes.len();
            active_lanes.push(None);
            idx
        };

        node_lanes.push(col);
        max_lanes = max_lanes.max(active_lanes.len());

        if let Some(first_parent) = node.parents.first() {
            let already_tracked = active_lanes
                .iter()
                .enumerate()
                .any(|(i, slot)| i != col && slot.as_ref() == Some(first_parent));
            if let Some(slot) = active_lanes.get_mut(col) {
                if already_tracked {
                    *slot = None;
                } else {
                    *slot = Some(first_parent.clone());
                }
            }
        } else if let Some(slot) = active_lanes.get_mut(col) {
            *slot = None;
        }

        for extra_parent in node.parents.iter().skip(1) {
            let already_tracked = active_lanes
                .iter()
                .any(|slot| slot.as_ref() == Some(extra_parent));
            if !already_tracked {
                if let Some(free) = active_lanes.iter_mut().find(|slot| slot.is_none()) {
                    *free = Some(extra_parent.clone());
                } else {
                    active_lanes.push(Some(extra_parent.clone()));
                }
            }
        }

        while active_lanes.last().is_some_and(Option::is_none) {
            active_lanes.pop();
        }
        max_lanes = max_lanes.max(active_lanes.len());
    }

    (node_lanes, max_lanes.max(1))
}

fn kind_label(kind: NodeKind, has_conflict: bool) -> &'static str {
    match kind {
        NodeKind::WorkingCopy if has_conflict => "Working copy (conflicted)",
        NodeKind::WorkingCopy => "Working copy",
        NodeKind::Conflicted => "Conflicted",
        NodeKind::Agent => "Agent",
        NodeKind::Regular => "Regular",
    }
}

fn kind_class(kind: NodeKind, has_conflict: bool) -> &'static str {
    match kind {
        NodeKind::WorkingCopy if has_conflict => "conflicted",
        NodeKind::WorkingCopy => "working-copy",
        NodeKind::Conflicted => "conflicted",
        NodeKind::Agent => "agent",
        NodeKind::Regular => "regular",
    }
}

fn node_center_x(col: usize) -> usize {
    PAD_X.saturating_add(col.saturating_mul(LANE_WIDTH))
}

fn node_center_y(row: usize) -> usize {
    PAD_Y.saturating_add(row.saturating_mul(ROW_HEIGHT))
}

fn format_refs_summary(node: &ExportNode) -> String {
    let mut parts: Vec<String> = Vec::new();
    if node.has_conflict {
        parts.push("[conflict]".to_owned());
    }
    for b in &node.branches {
        parts.push(format!("[{b}]"));
    }
    for t in &node.tags {
        parts.push(format!("[tag:{t}]"));
    }
    for r in &node.remotes {
        parts.push(format!("[{r}]"));
    }
    if let Some(run_id) = &node.run_id {
        parts.push(format!("[run:{run_id}]"));
    }
    parts.join(" ")
}

fn write_json_string_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&escape_json_string(item));
        out.push('"');
    }
    out.push(']');
}

fn build_json_payload(
    nodes: &[ExportNode],
    node_ids: &HashMap<ObjectId, String>,
    index_by_id: &HashMap<&ObjectId, usize>,
    clusters: &[RunCluster],
    lanes: &[usize],
    card_x: usize,
) -> String {
    let mut children_by_idx: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (idx, node) in nodes.iter().enumerate() {
        for parent in &node.parents {
            if let Some(&p_idx) = index_by_id.get(parent)
                && let Some(children) = children_by_idx.get_mut(p_idx)
            {
                children.push(idx);
            }
        }
    }

    let mut out = String::from("{\"nodes\":[");
    for (idx, node) in nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let dom_id = node_ids.get(&node.id).map_or("", String::as_str);
        let col = lanes.get(idx).copied().unwrap_or(0);
        let cx = node_center_x(col);
        let cy = node_center_y(idx);
        let center_x = cx.saturating_add(card_x.saturating_add(CARD_WIDTH)) / 2;
        let _ = write!(
            out,
            "{{\"idx\":{idx},\"id\":\"{}\",\"x\":{center_x},\"y\":{cy},\"change\":\"{}\",\"rev\":\"{}\",\"kind\":\"{}\",\"kindClass\":\"{}\",\"hasConflict\":{},\"description\":\"{}\",\"signer\":\"{}\",\"timestamp\":\"{}\",\"runId\":",
            escape_json_string(dom_id),
            escape_json_string(&node.change_prefix),
            escape_json_string(&node.rev_prefix),
            escape_json_string(kind_label(node.kind, node.has_conflict)),
            escape_json_string(kind_class(node.kind, node.has_conflict)),
            node.has_conflict,
            escape_json_string(&node.description),
            escape_json_string(&node.signer),
            escape_json_string(&node.timestamp),
        );
        match &node.run_id {
            Some(run_id) => {
                out.push('"');
                out.push_str(&escape_json_string(run_id));
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"branches\":");
        write_json_string_array(&mut out, &node.branches);
        out.push_str(",\"tags\":");
        write_json_string_array(&mut out, &node.tags);
        out.push_str(",\"remotes\":");
        write_json_string_array(&mut out, &node.remotes);
        out.push_str(",\"parents\":[");
        let mut first_parent = true;
        for parent in &node.parents {
            if let Some(&p_idx) = index_by_id.get(parent) {
                if !first_parent {
                    out.push(',');
                }
                first_parent = false;
                let p_rev = nodes.get(p_idx).map_or("", |n| n.rev_prefix.as_str());
                let p_change = nodes.get(p_idx).map_or("", |n| n.change_prefix.as_str());
                let _ = write!(
                    out,
                    "{{\"idx\":{p_idx},\"change\":\"{}\",\"rev\":\"{}\"}}",
                    escape_json_string(p_change),
                    escape_json_string(p_rev)
                );
            }
        }
        out.push_str("],\"children\":[");
        if let Some(children) = children_by_idx.get(idx) {
            for (c_pos, &c_idx) in children.iter().enumerate() {
                if c_pos > 0 {
                    out.push(',');
                }
                let c_rev = nodes.get(c_idx).map_or("", |n| n.rev_prefix.as_str());
                let c_change = nodes.get(c_idx).map_or("", |n| n.change_prefix.as_str());
                let _ = write!(
                    out,
                    "{{\"idx\":{c_idx},\"change\":\"{}\",\"rev\":\"{}\"}}",
                    escape_json_string(c_change),
                    escape_json_string(c_rev)
                );
            }
        }
        out.push_str("],\"files\":[");
        for (f_pos, file) in node.files.iter().enumerate() {
            if f_pos > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"path\":\"{}\",\"status\":\"{}\",\"stat\":",
                escape_json_string(&file.path),
                escape_json_string(&file.status),
            );
            match &file.stat {
                Some(stat) => {
                    out.push('"');
                    out.push_str(&escape_json_string(stat));
                    out.push('"');
                }
                None => out.push_str("null"),
            }
            out.push('}');
        }
        let _ = write!(out, "],\"filesOverflow\":{}}}", node.files_overflow);
    }
    out.push_str("],\"runs\":[");
    for (c_idx, cluster) in clusters.iter().enumerate() {
        if c_idx > 0 {
            out.push(',');
        }
        let accent_idx = run_accent_index(c_idx);
        let _ = write!(
            out,
            "{{\"runId\":\"{}\",\"safeId\":\"{}\",\"count\":{},\"accent\":\"var(--run-accent-{accent_idx})\"}}",
            escape_json_string(&cluster.run_id),
            escape_json_string(&cluster.safe_id),
            cluster.node_indices.len(),
        );
    }
    out.push_str("]}");
    out
}

fn render_svg(
    nodes: &[ExportNode],
    node_ids: &HashMap<ObjectId, String>,
    index_by_id: &HashMap<&ObjectId, usize>,
    clusters: &[RunCluster],
    lanes: &[usize],
    card_x: usize,
) -> String {
    let svg_width = card_x.saturating_add(CARD_WIDTH).saturating_add(44);
    let svg_height = PAD_Y
        .saturating_add(nodes.len().saturating_mul(ROW_HEIGHT))
        .saturating_add(36);

    let mut run_accent_idx_by_id: HashMap<&str, usize> = HashMap::new();
    for (c_idx, cluster) in clusters.iter().enumerate() {
        run_accent_idx_by_id.insert(cluster.run_id.as_str(), run_accent_index(c_idx));
    }

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg id=\"dag-svg\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {svg_width} {svg_height}\" width=\"{svg_width}\" height=\"{svg_height}\" role=\"group\" aria-label=\"Ordinality revision DAG\">"
    );
    svg.push_str("<g id=\"dag-canvas\">\n");

    // 1. Agent run cluster frames (drawn behind edges and nodes).
    svg.push_str("<g id=\"dag-clusters\">\n");
    for (c_idx, cluster) in clusters.iter().enumerate() {
        let Some(&min_row) = cluster.node_indices.iter().min() else {
            continue;
        };
        let Some(&max_row) = cluster.node_indices.iter().max() else {
            continue;
        };
        let min_col = cluster
            .node_indices
            .iter()
            .filter_map(|&i| lanes.get(i).copied())
            .min()
            .unwrap_or(0);
        let accent_idx = run_accent_index(c_idx);
        let frame_x = node_center_x(min_col).saturating_sub(24);
        let frame_y = node_center_y(min_row).saturating_sub(34);
        let frame_bottom = node_center_y(max_row).saturating_add(34);
        let frame_h = frame_bottom.saturating_sub(frame_y);
        let frame_right = card_x.saturating_add(CARD_WIDTH).saturating_add(14);
        let frame_w = frame_right.saturating_sub(frame_x);
        let escaped_run = escape_html(&cluster.run_id);
        let count = cluster.node_indices.len();
        let rev_word = if count == 1 { "rev" } else { "revs" };
        let pill_text = format!("Agent run {} ({count} {rev_word})", cluster.run_id);
        let pill_w = pill_text
            .chars()
            .count()
            .saturating_mul(7)
            .saturating_add(20)
            .max(120);
        let pill_x = frame_right.saturating_sub(pill_w).saturating_sub(10);
        let pill_y = frame_y.saturating_sub(11);

        let _ = writeln!(
            svg,
            "  <g class=\"run-cluster\" data-run=\"{escaped_run}\" data-cluster-id=\"run_{}\">",
            escape_html(&cluster.safe_id)
        );
        let _ = writeln!(
            svg,
            "    <rect class=\"run-cluster-frame run-accent-{accent_idx}\" x=\"{frame_x}\" y=\"{frame_y}\" width=\"{frame_w}\" height=\"{frame_h}\" rx=\"4\" fill=\"none\" stroke-width=\"1.5\" stroke-dasharray=\"6 4\"/>"
        );
        let _ = writeln!(
            svg,
            "    <rect class=\"run-cluster-pill run-accent-{accent_idx}\" x=\"{pill_x}\" y=\"{pill_y}\" width=\"{pill_w}\" height=\"20\" rx=\"2\"/>"
        );
        let _ = writeln!(
            svg,
            "    <text class=\"run-cluster-pill-text\" x=\"{}\" y=\"{}\" font-size=\"11\" font-weight=\"600\" font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\">{}</text>",
            pill_x.saturating_add(10),
            pill_y.saturating_add(14),
            escape_html(&pill_text)
        );
        svg.push_str("  </g>\n");
    }
    svg.push_str("</g>\n");

    // 2. Parent edges (cubic Bezier curves from child to parent).
    svg.push_str("<g id=\"dag-edges\" fill=\"none\">\n");
    for (row, node) in nodes.iter().enumerate() {
        let col = lanes.get(row).copied().unwrap_or(0);
        let x1 = node_center_x(col);
        let y1 = node_center_y(row);
        let color_class = node
            .run_id
            .as_deref()
            .and_then(|r| run_accent_idx_by_id.get(r).copied())
            .map_or_else(
                || format!("lane-color-{}", lane_color_index(col)),
                |idx| format!("run-accent-{idx}"),
            );
        let run_attr = node.run_id.as_deref().map(escape_html).unwrap_or_default();
        for parent in &node.parents {
            let Some(&p_row) = index_by_id.get(parent) else {
                continue;
            };
            let p_col = lanes.get(p_row).copied().unwrap_or(0);
            let x2 = node_center_x(p_col);
            let y2 = node_center_y(p_row);
            let path = if x1 == x2 {
                format!("M {x1} {y1} L {x2} {y2}")
            } else {
                let mid_y = y1.saturating_add(y2) / 2;
                format!("M {x1} {y1} C {x1} {mid_y}, {x2} {mid_y}, {x2} {y2}")
            };
            let _ = writeln!(
                svg,
                "  <path class=\"dag-edge {color_class}\" data-from=\"{row}\" data-to=\"{p_row}\" data-run=\"{run_attr}\" d=\"{path}\" stroke-width=\"2.2\" stroke-linecap=\"round\"/>"
            );
        }
    }
    svg.push_str("</g>\n");

    // 3. Revision nodes and info cards.
    svg.push_str("<g id=\"dag-nodes\">\n");
    for (row, node) in nodes.iter().enumerate() {
        let col = lanes.get(row).copied().unwrap_or(0);
        let cx = node_center_x(col);
        let cy = node_center_y(row);
        let dom_id = node_ids.get(&node.id).map_or("", String::as_str);
        let run_attr = node.run_id.as_deref().map(escape_html).unwrap_or_default();
        let k_class = kind_class(node.kind, node.has_conflict);
        let color_class = node
            .run_id
            .as_deref()
            .and_then(|r| run_accent_idx_by_id.get(r).copied())
            .map_or_else(
                || format!("lane-color-{}", lane_color_index(col)),
                |idx| format!("run-accent-{idx}"),
            );
        let refs_summary = truncate_chars(&format_refs_summary(node), MAX_SVG_REFS_CHARS);
        let rendered_desc = if node.description.is_empty() {
            "(no description)".to_owned()
        } else {
            truncate_chars(&node.description, MAX_SVG_DESC_CHARS)
        };
        let aria_raw = if refs_summary.is_empty() {
            format!(
                "{} {} {}",
                node.change_prefix, node.rev_prefix, rendered_desc
            )
        } else {
            format!(
                "{} {} {} {}",
                node.change_prefix, node.rev_prefix, refs_summary, rendered_desc
            )
        };
        let aria = escape_html(&aria_raw);

        let _ = writeln!(
            svg,
            "  <g class=\"dag-node kind-{k_class}\" data-idx=\"{row}\" data-id=\"{}\" data-run=\"{run_attr}\" data-kind=\"{k_class}\" data-conflict=\"{}\" tabindex=\"0\" role=\"button\" aria-pressed=\"false\" aria-label=\"{aria}\">",
            escape_html(dom_id),
            node.has_conflict
        );

        // Connector stub from node glyph to its revision card.
        let stub_start = cx.saturating_add(13);
        let _ = writeln!(
            svg,
            "    <line class=\"card-link\" x1=\"{stub_start}\" y1=\"{cy}\" x2=\"{card_x}\" y2=\"{cy}\" stroke-width=\"1.2\" stroke-dasharray=\"3 3\"/>"
        );

        // Semantic node glyph.
        match node.kind {
            NodeKind::WorkingCopy if node.has_conflict => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph glyph-conflict\" cx=\"{cx}\" cy=\"{cy}\" r=\"12\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <text class=\"glyph-text glyph-text-conflict\" aria-hidden=\"true\" x=\"{cx}\" y=\"{}\" text-anchor=\"middle\" font-size=\"13\" font-weight=\"700\" font-family=\"ui-monospace, monospace\">@</text>",
                    cy.saturating_add(4)
                );
            }
            NodeKind::WorkingCopy => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph glyph-wc\" cx=\"{cx}\" cy=\"{cy}\" r=\"12\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <text class=\"glyph-text glyph-text-wc\" aria-hidden=\"true\" x=\"{cx}\" y=\"{}\" text-anchor=\"middle\" font-size=\"13\" font-weight=\"700\" font-family=\"ui-monospace, monospace\">@</text>",
                    cy.saturating_add(4)
                );
            }
            NodeKind::Conflicted => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph glyph-conflict\" cx=\"{cx}\" cy=\"{cy}\" r=\"12\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <text class=\"glyph-text glyph-text-conflict\" aria-hidden=\"true\" x=\"{cx}\" y=\"{}\" text-anchor=\"middle\" font-size=\"14\" font-weight=\"700\" font-family=\"ui-monospace, monospace\">!</text>",
                    cy.saturating_add(5)
                );
            }
            NodeKind::Agent => {
                let top = cy.saturating_sub(13);
                let bottom = cy.saturating_add(13);
                let left = cx.saturating_sub(13);
                let right = cx.saturating_add(13);
                let _ = writeln!(
                    svg,
                    "    <polygon class=\"node-glyph glyph-agent {color_class}\" points=\"{cx},{top} {right},{cy} {cx},{bottom} {left},{cy}\" stroke-width=\"2.3\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <circle class=\"glyph-dot {color_class}\" cx=\"{cx}\" cy=\"{cy}\" r=\"3.5\"/>"
                );
            }
            NodeKind::Regular => {
                let _ = writeln!(
                    svg,
                    "    <circle class=\"node-glyph glyph-regular {color_class}\" cx=\"{cx}\" cy=\"{cy}\" r=\"9.5\" stroke-width=\"2.5\"/>"
                );
                let _ = writeln!(
                    svg,
                    "    <circle class=\"glyph-dot {color_class}\" cx=\"{cx}\" cy=\"{cy}\" r=\"3\"/>"
                );
            }
        }

        // Revision card and dedicated SVG outer focus ring.
        let card_y = cy.saturating_sub(CARD_HEIGHT / 2);
        let ring_x = card_x.saturating_sub(3);
        let ring_y = card_y.saturating_sub(3);
        let ring_w = CARD_WIDTH.saturating_add(6);
        let ring_h = CARD_HEIGHT.saturating_add(6);
        let _ = writeln!(
            svg,
            "    <rect class=\"node-focus-ring\" x=\"{ring_x}\" y=\"{ring_y}\" width=\"{ring_w}\" height=\"{ring_h}\" rx=\"4\"/>"
        );
        let _ = writeln!(
            svg,
            "    <rect class=\"node-card\" x=\"{card_x}\" y=\"{card_y}\" width=\"{CARD_WIDTH}\" height=\"{CARD_HEIGHT}\" rx=\"4\" stroke-width=\"1.4\"/>"
        );

        let text_x = card_x.saturating_add(14);
        let line1_y = card_y.saturating_add(21);
        let line2_y = card_y.saturating_add(40);

        let _ = write!(
            svg,
            "    <text x=\"{text_x}\" y=\"{line1_y}\" font-size=\"12.5\" font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\">"
        );
        let _ = write!(
            svg,
            "<tspan class=\"card-change\" font-weight=\"700\">{}</tspan> ",
            escape_html(&node.change_prefix)
        );
        let _ = write!(
            svg,
            "<tspan class=\"card-rev\">{}</tspan>",
            escape_html(&node.rev_prefix)
        );
        if !refs_summary.is_empty() {
            if node.has_conflict {
                let _ = write!(
                    svg,
                    " <tspan class=\"card-refs card-refs-conflict\" font-weight=\"600\">{}</tspan>",
                    escape_html(&refs_summary)
                );
            } else if let Some(run_id) = &node.run_id {
                let accent_idx = run_accent_idx_by_id
                    .get(run_id.as_str())
                    .copied()
                    .unwrap_or(0);
                let _ = write!(
                    svg,
                    " <tspan class=\"card-refs card-refs-agent run-accent-{accent_idx}\" font-weight=\"600\">{}</tspan>",
                    escape_html(&refs_summary)
                );
            } else {
                let _ = write!(
                    svg,
                    " <tspan class=\"card-refs card-refs-default\" font-weight=\"600\">{}</tspan>",
                    escape_html(&refs_summary)
                );
            }
        }
        svg.push_str("</text>\n");

        if node.description.is_empty() {
            let _ = writeln!(
                svg,
                "    <text class=\"card-desc-empty\" x=\"{text_x}\" y=\"{line2_y}\" font-size=\"12\" font-style=\"italic\" font-family=\"system-ui, -apple-system, sans-serif\">(no description)</text>"
            );
        } else {
            let _ = writeln!(
                svg,
                "    <text class=\"card-desc\" x=\"{text_x}\" y=\"{line2_y}\" font-size=\"12.5\" font-family=\"system-ui, -apple-system, sans-serif\">{}</text>",
                escape_html(&rendered_desc)
            );
        }
        svg.push_str("  </g>\n");
    }
    svg.push_str("</g>\n");
    svg.push_str("</g>\n</svg>\n");
    svg
}

/// Renders `nodes` (in topological order, children before parents) as a
/// self-contained, offline HTML5 document with an inline SVG DAG, agent run
/// clusters, pan/zoom controls, run filtering, and a node detail panel.
pub(crate) fn render_html(nodes: &[ExportNode]) -> String {
    let clusters = build_run_clusters(nodes);
    let conflict_count = nodes.iter().filter(|n| n.has_conflict).count();
    let has_working_copy = nodes.iter().any(|n| n.kind == NodeKind::WorkingCopy);
    let rev_word = if nodes.len() == 1 {
        "revision"
    } else {
        "revisions"
    };
    let run_word = if clusters.len() == 1 {
        "agent run"
    } else {
        "agent runs"
    };

    let mut out = String::from("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>Ordinality DAG Viewer</title>\n");
    out.push_str("<style>");
    out.push_str(CSS);
    out.push_str("</style>\n</head>\n<body>\n");

    // Top bar.
    out.push_str("<header class=\"topbar\">\n");
    out.push_str("  <div class=\"brand\"><h1 class=\"brand-title\">Ordinality DAG Viewer</h1>");
    let _ = write!(
        out,
        "<span class=\"stats\">{} {rev_word} &middot; {} {run_word}</span>",
        nodes.len(),
        clusters.len()
    );
    if conflict_count > 0 {
        let conflict_word = if conflict_count == 1 {
            "conflict"
        } else {
            "conflicts"
        };
        let _ = write!(
            out,
            "<button id=\"conflict-filter\" type=\"button\" class=\"conflict-chip\" aria-pressed=\"false\" aria-label=\"{conflict_count} {conflict_word}, filter conflicted revisions\">{conflict_count} {conflict_word}</button>"
        );
    }
    out.push_str("</div>\n");

    if nodes.is_empty() {
        out.push_str("</header>\n");
        out.push_str("<main class=\"empty-state\">\n");
        out.push_str("  <h2>No revisions to display</h2>\n");
        out.push_str("  <p>The selected revset or filter matched zero revisions.</p>\n");
        out.push_str("</main>\n</body>\n</html>\n");
        return out;
    }

    // Interactive toolbar controls.
    out.push_str("  <div class=\"controls\">\n");
    out.push_str("    <select id=\"run-filter\" aria-label=\"Filter by agent run or status\">\n");
    out.push_str("      <option value=\"all\">All revisions</option>\n");
    out.push_str("      <option value=\"agents\">Agent runs only</option>\n");
    out.push_str("      <option value=\"human\">Non-agent only</option>\n");
    out.push_str("      <option value=\"conflicts\">Conflicts only</option>\n");
    for cluster in &clusters {
        let escaped_run = escape_html(&cluster.run_id);
        let _ = writeln!(
            out,
            "      <option value=\"run:{escaped_run}\">Agent run {escaped_run} ({})</option>",
            cluster.node_indices.len()
        );
    }
    out.push_str("    </select>\n");
    out.push_str(
        "    <input id=\"search-input\" type=\"search\" placeholder=\"Search rev, ref, file, signer, description...\" title=\"Press / to focus search\" aria-label=\"Search revisions\">\n",
    );
    let _ = writeln!(
        out,
        "    <span id=\"match-count\" class=\"match-count\" aria-live=\"polite\">{} / {} shown</span>",
        nodes.len(),
        nodes.len()
    );
    out.push_str("    <button id=\"zoom-out\" type=\"button\" title=\"Zoom out (-)\" aria-label=\"Zoom out\">-</button>\n");
    out.push_str("    <button id=\"zoom-reset\" type=\"button\" title=\"Reset zoom (0)\" aria-label=\"Reset zoom, 100%\"><span id=\"zoom-label\">100%</span></button>\n");
    out.push_str("    <button id=\"zoom-in\" type=\"button\" title=\"Zoom in (+)\" aria-label=\"Zoom in\">+</button>\n");
    out.push_str("    <button id=\"zoom-fit\" type=\"button\" title=\"Fit graph to viewport (f)\" aria-label=\"Fit graph to viewport\">Fit</button>\n");
    if has_working_copy {
        out.push_str("    <button id=\"jump-wc\" type=\"button\" title=\"Jump to working copy (@)\" aria-label=\"Jump to working copy\">@</button>\n");
    }
    out.push_str("    <button id=\"shortcuts-toggle\" type=\"button\" title=\"Toggle single-key shortcuts\" aria-pressed=\"true\">Keys: On</button>\n");
    out.push_str("    <button id=\"theme-toggle\" type=\"button\" title=\"Cycle theme (auto, light, dark)\" aria-label=\"Theme: Auto\">Theme: Auto</button>\n");
    out.push_str("    <button id=\"help-toggle\" type=\"button\" title=\"Keyboard shortcuts (?)\" aria-label=\"Keyboard shortcuts\" aria-expanded=\"false\" aria-controls=\"shortcut-guide\">?</button>\n");
    out.push_str("  </div>\n");
    out.push_str("</header>\n");

    let node_ids = build_node_ids(nodes);
    let index_by_id: HashMap<&ObjectId, usize> = nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| (&n.id, idx))
        .collect();
    let (lanes, num_lanes) = assign_lanes(nodes);
    let card_x = PAD_X
        .saturating_add(num_lanes.saturating_mul(LANE_WIDTH))
        .saturating_add(16);
    let svg = render_svg(nodes, &node_ids, &index_by_id, &clusters, &lanes, card_x);
    let json = build_json_payload(nodes, &node_ids, &index_by_id, &clusters, &lanes, card_x);

    out.push_str("<main class=\"workspace\">\n");
    out.push_str("  <section id=\"dag-viewport\" class=\"viewport\">\n");
    out.push_str(&svg);
    out.push_str(
        "    <div class=\"legend\" role=\"group\" aria-label=\"Filter by revision kind\">\n",
    );
    out.push_str("      <button type=\"button\" class=\"legend-btn\" data-kind=\"working-copy\" aria-pressed=\"false\"><i class=\"dot wc\"></i>Working copy (@)</button>\n");
    out.push_str("      <button type=\"button\" class=\"legend-btn\" data-kind=\"agent\" aria-pressed=\"false\"><i class=\"dot agent\"></i>Agent run</button>\n");
    out.push_str("      <button type=\"button\" class=\"legend-btn\" data-kind=\"conflicted\" aria-pressed=\"false\"><i class=\"dot conflict\"></i>Conflicted (!)</button>\n");
    out.push_str("      <button type=\"button\" class=\"legend-btn\" data-kind=\"regular\" aria-pressed=\"false\"><i class=\"dot regular\"></i>Regular</button>\n");
    out.push_str("    </div>\n");
    out.push_str("    <div id=\"shortcut-guide\" class=\"shortcut-guide\" role=\"dialog\" aria-label=\"Keyboard shortcuts\" hidden>\n      <div class=\"shortcut-guide-header\">\n        <h2 class=\"shortcut-guide-title\">Keyboard Shortcuts</h2>\n        <button id=\"help-close\" type=\"button\" class=\"copy-btn\" aria-label=\"Close keyboard shortcuts\">Close</button>\n      </div>\n      <dl class=\"shortcut-list\">\n        <div><dt><kbd>/</kbd></dt><dd>Focus search</dd></div>\n        <div><dt><kbd>j</kbd> / <kbd>ArrowDown</kbd></dt><dd>Select next revision</dd></div>\n        <div><dt><kbd>k</kbd> / <kbd>ArrowUp</kbd></dt><dd>Select previous revision</dd></div>\n        <div><dt><kbd>+</kbd> / <kbd>=</kbd></dt><dd>Zoom in</dd></div>\n        <div><dt><kbd>-</kbd> / <kbd>_</kbd></dt><dd>Zoom out</dd></div>\n        <div><dt><kbd>0</kbd></dt><dd>Reset zoom</dd></div>\n        <div><dt><kbd>f</kbd> / <kbd>F</kbd></dt><dd>Fit graph to viewport</dd></div>\n        <div><dt><kbd>?</kbd></dt><dd>Toggle shortcut guide</dd></div>\n        <div><dt><kbd>Escape</kbd></dt><dd>Close guide or clear search</dd></div>\n        <div><dt><kbd>Enter</kbd> / <kbd>Shift+Enter</kbd></dt><dd>Next / previous search match</dd></div>\n        <div><dt><kbd>Shift+Click</kbd> / <kbd>Shift+Enter</kbd></dt><dd>Compare revision range</dd></div>\n        <div><dt><kbd>@</kbd></dt><dd>Jump to working copy</dd></div>\n      </dl>\n    </div>\n");
    out.push_str("  </section>\n");
    out.push_str("  <aside id=\"detail-panel\" class=\"sidebar\">\n");
    out.push_str("    <h2 id=\"detail-heading\" tabindex=\"-1\">Revision Details</h2>\n");
    out.push_str("    <div id=\"detail-body\" class=\"detail-empty\">Click any revision node in the graph to inspect its metadata, changed files, refs, parents, and children. Use Compare with... or Shift+Click another node to compare a revision range.</div>\n");
    out.push_str("  </aside>\n</main>\n");
    out.push_str("<div id=\"dag-status\" class=\"sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></div>\n");

    out.push_str("<script type=\"application/json\" id=\"ord-dag-data\">");
    out.push_str(&json);
    out.push_str("</script>\n");
    out.push_str("<script>");
    out.push_str(JS);
    out.push_str("</script>\n</body>\n</html>\n");
    out
}
