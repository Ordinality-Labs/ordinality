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
