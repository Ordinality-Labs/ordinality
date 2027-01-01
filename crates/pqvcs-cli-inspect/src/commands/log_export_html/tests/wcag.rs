use super::{id, rich_nodes};
use crate::commands::log_export::ExportNode;
use crate::commands::log_export_html::render_html;
use crate::commands::log_graph::NodeKind;

#[test]
fn html_satisfies_wcag_aria_heading_shortcut_and_reflow_invariants() {
    // Empty state must render <h1> before <h2>.
    let empty_html = render_html(&[]);
    let empty_h1 = empty_html
        .find("<h1 class=\"brand-title\">Ordinality DAG Viewer</h1>")
        .expect("empty state must include <h1 class=\"brand-title\">");
    let empty_h2 = empty_html
        .find("<h2>No revisions to display</h2>")
        .expect("empty state must include <h2>");
    assert!(empty_h1 < empty_h2, "<h1> must precede <h2> in empty state");

    // Populated state including truncated long description (> MAX_SVG_DESC_CHARS).
    let mut nodes = rich_nodes();
    let long_desc = "a".repeat(90);
    nodes.push(ExportNode {
        id: id(b"long_desc_node"),
        parents: vec![],
        change_prefix: "pppppppp".to_owned(),
        rev_prefix: "1234567890ab".to_owned(),
        description: long_desc,
        signer: "you 1234567890ab".to_owned(),
        timestamp: "2025-06-15T10:00:00Z".to_owned(),
        branches: vec![],
        tags: vec![],
        remotes: vec![],
        run_id: None,
        kind: NodeKind::Regular,
        has_conflict: false,
        files: vec![],
        files_overflow: 0,
        op_type: None,
        op_tag: None,
    });
    let html = render_html(&nodes);

    // SC 1.3.1: <h1> precedes <h2> in populated state.
    let h1_pos = html
        .find("<h1 class=\"brand-title\">Ordinality DAG Viewer</h1>")
        .expect("populated state must include <h1 class=\"brand-title\">");
    let h2_pos = html
        .find("<h2 id=\"detail-heading\" tabindex=\"-1\">Revision Details</h2>")
        .expect("populated state must include <h2 id=\"detail-heading\" tabindex=\"-1\">");
    assert!(h1_pos < h2_pos, "<h1> must precede <h2> in populated state");

    // SC 2.5.3: #conflict-filter accessible name starts with visible text.
    assert!(html.contains(
        "id=\"conflict-filter\" type=\"button\" class=\"conflict-chip\" aria-pressed=\"false\" aria-label=\"1 conflict, filter conflicted revisions\">1 conflict</button>"
    ));
    assert!(!html.contains("aria-label=\"Filter conflicted revisions ("));

    // SC 2.4.3 / SC 2.1.1: detail focus restoration, scoped arrow keys, and node focus sync.
    assert!(html.contains("detailBody.contains(document.activeElement)"));
    assert!(html.contains("if (restoreDetailFocus && detailHeading) detailHeading.focus();"));
    assert!(html.contains("detailPanel.contains(target)"));
    assert!(html.contains("shortcutGuide.contains(target)"));
    assert!(html.contains("targetEl.focus({ preventScroll: true })"));
    assert!(html.contains("el.addEventListener('focus', function () {"));

    // SC 4.1.3 / SC 4.1.2: polite live status region and full file-status labels.
    assert!(html.contains(
        "<div id=\"dag-status\" class=\"sr-only\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"></div>"
    ));
    assert!(html.contains(".sr-only { position: absolute;"));
    assert!(html.contains("function announceStatus(msg)"));
    assert!(html.contains(
        "FILE_STATUS_LABELS = { A: 'Added', M: 'Modified', D: 'Deleted', C: 'Conflicted' }"
    ));
    assert!(html.contains("vis.setAttribute('aria-hidden', 'true')"));
    assert!(html.contains("sr.className = 'sr-only'"));

    // SC 4.1.2: #dag-svg uses role="group" (never role="img") around focusable .dag-node buttons.
    assert!(
        html.contains("id=\"dag-svg\"")
            && html.contains("role=\"group\" aria-label=\"Ordinality revision DAG\"")
    );
    assert!(!html.contains("role=\"img\" aria-label=\"Ordinality revision DAG\""));

    // SC 4.1.2: .dag-node buttons expose aria-pressed and selectNode updates it.
    assert!(html.contains("role=\"button\" aria-pressed=\"false\""));
    assert!(
        html.contains("allNodes[i].setAttribute('aria-pressed', isSelected ? 'true' : 'false');")
    );

    // SC 2.5.3: decorative @ and ! glyphs are aria-hidden="true", and .dag-node aria-label matches exact visible card text.
    assert!(html.contains("class=\"glyph-text glyph-text-wc\" aria-hidden=\"true\""));
    assert!(html.contains("class=\"glyph-text glyph-text-conflict\" aria-hidden=\"true\""));
    assert!(html.contains(
        "aria-label=\"kkkkkkkk aaaaaaaaaaaa [main] [tag:v2.0] [origin/main] merge parallel agent runs\""
    ));
    assert!(html.contains("aria-label=\"nnnnnnnn eeeeeeeeeeee [tag:v1.0] (no description)\""));
    let expected_trunc = format!("{}…", "a".repeat(69));
    assert!(html.contains(&format!(
        "aria-label=\"pppppppp 1234567890ab {expected_trunc}\""
    )));

    // SC 4.1.2 / SC 2.4.6 / SC 2.5.3 / SC 2.5.8: descriptive zoom button aria-labels, dynamic sync, and non-overlapping target size.
    assert!(html.contains(
        "id=\"zoom-out\" type=\"button\" title=\"Zoom out (-)\" aria-label=\"Zoom out\""
    ));
    assert!(html
        .contains("id=\"zoom-in\" type=\"button\" title=\"Zoom in (+)\" aria-label=\"Zoom in\""));
    assert!(html.contains("id=\"zoom-reset\" type=\"button\" title=\"Reset zoom (0)\" aria-label=\"Reset zoom, 100%\""));
    assert!(html.contains("btnReset.setAttribute('aria-label', 'Reset zoom, ' + pct);"));
    assert!(html.contains(".zoom-group button + button { border-left: 0; }"));
    assert!(!html.contains(".zoom-group button + button { margin-left: -1px; }"));

    // SC 2.1.4 / SC 2.5.3: #shortcuts-toggle button gates single-character shortcuts and prefixes visible "Keys" text in aria-label.
    assert!(html.contains("id=\"shortcuts-toggle\" type=\"button\" title=\"Toggle single-key shortcuts\" aria-pressed=\"true\" aria-label=\"Keys: single-key shortcuts on\">Keys</button>"));
    assert!(html.contains("shortcutsToggle.setAttribute('aria-label', shortcutsEnabled ? 'Keys: single-key shortcuts on' : 'Keys: single-key shortcuts off');"));
    assert!(!html.contains("Single-key shortcuts:"));
    assert!(html.contains("if (!shortcutsEnabled) return;"));
    assert!(html.contains("e.key === 'ArrowDown'"));
    assert!(html.contains("e.key === 'ArrowUp'"));

    // SC 2.5.3: sidebar buttons prefix their visible text in aria-label.
    assert!(html.contains(
        "confPill.textContent = 'conflict'; confPill.setAttribute('aria-label', 'Conflict, filter conflicted revisions');"
    ));
    assert!(!html.contains("confPill.setAttribute('aria-label', 'Filter conflicted revisions')"));
    assert!(html.contains("patchBtn.setAttribute('aria-label', 'Diff for ' + f.path);"));
    assert!(!html.contains("Toggle patch for "));
    assert!(html.contains("expBtn.setAttribute('data-patch-path', targetPath);"));
    assert!(html.contains("expBtn.setAttribute('aria-label', (patchExpanded ? 'Collapse' : 'Expand') + ' patch width for ' + targetPath);"));
    assert!(html
        .contains("allExp[b].setAttribute('aria-label', bAction + ' patch width for ' + bPath);"));
    assert!(!html.contains("Toggle expanded patch width for "));

    // SC 1.4.10: 320px header reflow CSS rules.
    assert!(html.contains(".brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; flex-wrap: wrap; min-width: 0; max-width: 100%; }"));
    assert!(html.contains(".controls input { width: min(230px, 100%); max-width: 100%; }"));
    assert!(!html.contains(".stats, .match-count {\n  font-size: 12px; font-weight: 500; color: var(--muted); background: var(--surface-subtle);\n  border: 1px solid var(--border); padding: 3px 9px; border-radius: var(--radius-sm); white-space: nowrap;"));

    // SC 4.1.2 / SC 4.1.3: #export-svg accessible name, screen-reader announcement, and print unclipping.
    assert!(html.contains(
        "id=\"export-svg\" type=\"button\" title=\"Download standalone SVG\" aria-label=\"Download standalone SVG\">SVG</button>"
    ));
    assert!(html.contains("announceStatus('Downloaded ' + filename);"));
    assert!(html.contains("@media print {"));
    assert!(html.contains(
        ".controls, .legend, .shortcut-guide, .cli-actions, .conflict-chip { display: none; }"
    ));
}

fn extract_svg_rect_y_height(svg: &str, class_name: &str) -> Vec<(usize, usize)> {
    let needle = format!("<rect class=\"{class_name}\"");
    let mut rects = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = svg.get(offset..).and_then(|rest| rest.find(&needle)) {
        let start = offset.saturating_add(rel);
        let Some(end_rel) = svg.get(start..).and_then(|rest| rest.find("/>")) else {
            break;
        };
        let tag = svg.get(start..start.saturating_add(end_rel)).unwrap_or("");
        let parse_attr = |attr: &str| -> Option<usize> {
            let pat = format!("{attr}=\"");
            let idx = tag.find(&pat)?;
            let after = tag.get(idx.saturating_add(pat.len())..)?;
            let end = after.find('"')?;
            after.get(..end)?.parse::<usize>().ok()
        };
        if let (Some(y), Some(h)) = (parse_attr("y"), parse_attr("height")) {
            rects.push((y, h));
        }
        offset = start.saturating_add(end_rel).saturating_add(2);
    }
    rects
}

#[test]
fn html_satisfies_scrollable_region_placeholder_pill_spacing_and_dialog_focus_trap() {
    let html = render_html(&rich_nodes());

    // SC 2.1.1: scrollable .cli-cmd and .range-delta-list are keyboard-focusable regions with focus rings.
    assert!(html.contains("code.className = 'cli-cmd'; code.setAttribute('tabindex', '0'); code.setAttribute('role', 'region'); code.setAttribute('aria-label', ariaLabel ? ariaLabel.replace(/^Copy\\s+/i, 'CLI ') : 'CLI command');"));
    assert!(html.contains("list.className = 'range-delta-list'; list.setAttribute('tabindex', '0'); list.setAttribute('role', 'region'); list.setAttribute('aria-label', 'Range file delta list');"));
    assert!(html.contains(".cli-cmd:focus-visible, .range-delta-list:focus-visible"));

    // SC 1.4.3: color-scheme declarations and high-contrast #search-input::placeholder with opacity: 1.
    assert!(html.contains(":root {\n  color-scheme: light dark;"));
    assert!(html.contains(":root[data-theme=\"light\"] { color-scheme: light; }"));
    assert!(html.contains(":root:not([data-theme=\"light\"]) {\n    color-scheme: dark;"));
    assert!(html.contains(":root[data-theme=\"dark\"] {\n  color-scheme: dark;"));
    assert!(html.contains("#search-input::placeholder { color: var(--muted); opacity: 1; }"));

    // SC 2.4.3: #shortcut-guide declares aria-modal="true", traps Tab/Shift+Tab, and unconditionally restores focus on close.
    assert!(html.contains(
        "<div id=\"shortcut-guide\" class=\"shortcut-guide\" role=\"dialog\" aria-modal=\"true\" aria-label=\"Keyboard shortcuts\" hidden>"
    ));
    assert!(html.contains("if (e.key === 'Tab' && shortcutGuide && !shortcutGuide.hidden)"));
    assert!(html.contains("else if (!open && helpToggle) helpToggle.focus();"));
    assert!(!html.contains(
        "else if (!open && helpToggle && shortcutGuide.contains(document.activeElement)) helpToggle.focus();"
    ));

    // SC 2.5.8: run cluster pills clear .node-focus-ring and .node-card on both row 0 and lower rows.
    let mut top_and_lower = rich_nodes();
    if let Some(first) = top_and_lower.first_mut() {
        first.run_id = Some("top00001".to_owned());
        first.kind = NodeKind::Agent;
    }
    let cluster_html = render_html(&top_and_lower);
    let pills = extract_svg_rect_y_height(&cluster_html, "run-cluster-pill-bg");
    let rings = extract_svg_rect_y_height(&cluster_html, "node-focus-ring");
    let cards = extract_svg_rect_y_height(&cluster_html, "node-card");

    // Clusters start at row 0 (top00001), row 1 (aabbccdd), and row 2 (11223344).
    assert_eq!(pills.len(), 3, "expected 3 run cluster pills");
    assert_eq!(rings.len(), top_and_lower.len());
    assert_eq!(cards.len(), top_and_lower.len());

    // Row 0 cluster pill stays inside viewport (y > 0) and clears row 0 focus ring and card.
    let (pill0_y, pill0_h) = *pills.first().expect("row 0 pill");
    let (ring0_y, ring0_h) = *rings.first().expect("row 0 focus ring");
    let (card0_y, card0_h) = *cards.first().expect("row 0 card");
    assert!(pill0_y > 0, "top-row pill must not be clipped at y=0");
    assert!(pill0_h >= 24, "pill height must be at least 24px");
    assert!(
        pill0_y.saturating_add(pill0_h) <= ring0_y,
        "row 0 pill bottom ({}) must clear row 0 focus ring top ({ring0_y})",
        pill0_y.saturating_add(pill0_h)
    );
    assert!(
        pill0_y.saturating_add(pill0_h) <= card0_y,
        "row 0 pill bottom ({}) must clear row 0 card top ({card0_y})",
        pill0_y.saturating_add(pill0_h)
    );

    // Lower-row cluster pills (row 1 and row 2) clear both the previous row and their own row.
    for (cluster_idx, row_idx) in [(1usize, 1usize), (2usize, 2usize)] {
        let (pill_y, pill_h) = *pills.get(cluster_idx).expect("lower-row pill");
        let (prev_ring_y, prev_ring_h) = *rings
            .get(row_idx.saturating_sub(1))
            .expect("previous focus ring");
        let (prev_card_y, prev_card_h) =
            *cards.get(row_idx.saturating_sub(1)).expect("previous card");
        let (curr_ring_y, _) = *rings.get(row_idx).expect("current focus ring");
        let (curr_card_y, _) = *cards.get(row_idx).expect("current card");

        assert!(pill_h >= 24, "lower-row pill height must be at least 24px");
        assert!(
            pill_y >= prev_ring_y.saturating_add(prev_ring_h),
            "row {row_idx} pill top ({pill_y}) must clear previous focus ring bottom ({})",
            prev_ring_y.saturating_add(prev_ring_h)
        );
        assert!(
            pill_y >= prev_card_y.saturating_add(prev_card_h),
            "row {row_idx} pill top ({pill_y}) must clear previous card bottom ({})",
            prev_card_y.saturating_add(prev_card_h)
        );
        assert!(
            pill_y.saturating_add(pill_h) <= curr_ring_y,
            "row {row_idx} pill bottom ({}) must clear current focus ring top ({curr_ring_y})",
            pill_y.saturating_add(pill_h)
        );
        assert!(
            pill_y.saturating_add(pill_h) <= curr_card_y,
            "row {row_idx} pill bottom ({}) must clear current card top ({curr_card_y})",
            pill_y.saturating_add(pill_h)
        );
    }

    // Also keep row 0 bottom coordinates referenced cleanly.
    assert!(ring0_y.saturating_add(ring0_h) >= card0_y.saturating_add(card0_h));
}
