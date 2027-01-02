use super::rich_nodes;
use crate::commands::log_export::ExportNode;
use crate::commands::log_export_html::render_html;
use crate::commands::log_graph::NodeKind;
use crate::display::escape;

#[test]
fn html_supports_search_stepping_compare_trigger_theme_persistence_and_wc_jump() {
    let nodes = rich_nodes();
    let html = render_html(&nodes);

    // 1. Search match stepping from #search-input and blur-only first Escape.
    assert!(html.contains("if (target === searchInput) {\n      if (e.key === 'Enter') { e.preventDefault(); stepSelection(e.shiftKey ? -1 : 1, true); return; }"));
    assert!(html.contains(
        "if (e.key === 'ArrowDown') { e.preventDefault(); stepSelection(1, true); return; }"
    ));
    assert!(html.contains(
        "if (e.key === 'ArrowUp') { e.preventDefault(); stepSelection(-1, true); return; }"
    ));
    assert!(html.contains(
        "if (target === searchInput) {\n        e.preventDefault(); searchInput.blur();"
    ));
    assert!(!html.contains("if (searchInput.value) { searchInput.value = ''; applyFilters(); }\n        searchInput.blur();"));

    // 2. Sidebar compare trigger, inline prompt, focus ring, and Escape cancellation before compareIdx.
    assert!(html.contains("pickBtn.id = 'compare-pick-btn'"));
    assert!(html.contains("'Compare with...'"));
    assert!(html.contains("pickHint.id = 'compare-pick-hint'"));
    assert!(html.contains(".compare-pick-btn:focus-visible"));
    assert!(html.contains("function setComparePicking("));
    assert!(html.contains(
        "if ((shiftKey || comparePicking) && selectedIdx !== -1 && idx !== selectedIdx)"
    ));
    let esc_pick = html
        .find("if (comparePicking) { e.preventDefault(); setComparePicking(false); return; }")
        .expect("Escape must cancel comparePicking");
    let esc_cmp = html
        .find("if (compareIdx !== -1) { clearCompare(); return; }")
        .expect("Escape must clear compareIdx");
    assert!(
        esc_pick < esc_cmp,
        "Escape must cancel comparePicking before clearing compareIdx"
    );

    // 3. Updated #shortcut-guide entries and #detail-body empty text.
    for binding in [
        "<kbd>Enter</kbd> / <kbd>Shift+Enter</kbd>",
        "<kbd>Shift+Click</kbd> / <kbd>Shift+Enter</kbd>",
        "<kbd>@</kbd>",
    ] {
        assert!(
            html.contains(binding),
            "missing new shortcut guide binding {binding}"
        );
    }
    assert!(html
        .contains("Use Compare with... or Shift+Click another node to compare a revision range."));

    // 4. Theme localStorage persistence under ord-dag-theme.
    assert!(html.contains("var THEME_STORAGE_KEY = 'ord-dag-theme'"));
    assert!(html.contains("window.localStorage.getItem(THEME_STORAGE_KEY)"));
    assert!(html.contains("window.localStorage.setItem(THEME_STORAGE_KEY, themeModes[themeIdx])"));

    // 5. Working-copy jump toolbar button and @ shortcut gated behind shortcutsEnabled.
    assert!(html.contains(
        "id=\"jump-wc\" type=\"button\" title=\"Jump to working copy (@)\" aria-label=\"Jump to working copy\">@</button>"
    ));
    assert!(html.contains("function jumpToWorkingCopy()"));
    let gate_pos = html
        .find("if (!shortcutsEnabled) return;")
        .expect("missing shortcutsEnabled gate");
    let at_pos = html
        .find("else if (e.key === '@') { e.preventDefault(); jumpToWorkingCopy(); }")
        .expect("missing @ working-copy jump shortcut");
    assert!(
        at_pos > gate_pos,
        "@ shortcut must be gated behind shortcutsEnabled"
    );

    // When no working-copy node exists, #jump-wc must be omitted.
    let no_wc_nodes: Vec<ExportNode> = nodes
        .into_iter()
        .filter(|n| n.kind != NodeKind::WorkingCopy)
        .collect();
    let no_wc_html = render_html(&no_wc_nodes);
    assert!(
        !no_wc_html.contains("id=\"jump-wc\""),
        "#jump-wc must be omitted when no working-copy node is present"
    );
}

#[test]
fn html_supports_range_swap_summary_copy_patch_splitter_and_kind_conflict_pills() {
    let html = render_html(&rich_nodes());

    // Range Compare banner wraps cleanly and provides Swap + Clear + A-vs-B summary with partial delta note.
    assert!(html.contains(".range-banner-label { font-family: var(--mono); font-weight: 600; flex: 1 1 180px; min-width: 0; overflow-wrap: anywhere;"));
    assert!(html.contains("swapBtn.id = 'swap-compare-btn'"));
    assert!(html.contains("function swapCompare()"));
    assert!(html.contains("function buildRangeSummary(nodeA, nodeB)"));
    assert!(html.contains("card.id = 'range-summary-card'"));
    assert!(html.contains("'RANGE SUMMARY (A VS B)'"));
    assert!(html.contains("'Partial file delta (some files omitted from export)'"));

    // Splitter drag, keyboard arrows, and window resize clamp.
    assert!(html.contains("function setSidebarWidth(px)"));
    assert!(html.contains("e.key === 'ArrowLeft'"));
    assert!(html.contains("e.key === 'ArrowRight'"));
    assert!(html.contains("window.addEventListener('resize'"));

    // Copy Patch and Expand width toggle in buildPatchView.
    assert!(html.contains("copyBtn.textContent = 'Copy Patch'"));
    assert!(html.contains("expBtn.className = 'patch-expand-btn'"));
    assert!(html.contains("copyText(String(patchText || ''), copyBtn)"));

    // Interactive kind and conflict filter pills synchronized with legend and topbar conflict chip.
    assert!(html.contains("kind-filter-pill"));
    assert!(html.contains("conflict-filter-pill"));
    assert!(html.contains("function toggleKindFilter(kind)"));
    assert!(html.contains("function toggleConflictFilter()"));
    assert!(!html.contains("function makeBadge("));
}

#[test]
fn html_isolates_range_path_and_lca_with_svg_export_parity() {
    let html = render_html(&rich_nodes());

    // Flat hex tokens for range path and LCA in light and dark themes.
    for token in [
        "--range-path: #0369a1;",
        "--range-path-bg: #f0f9ff;",
        "--range-lca: #6d28d9;",
        "--range-lca-bg: #f5f3ff;",
        "--range-path: #38bdf8;",
        "--range-path-bg: #082f49;",
        "--range-lca: #c4b5fd;",
        "--range-lca-bg: #2e1065;",
    ] {
        assert!(html.contains(token), "missing range CSS token: {token}");
    }

    // Interactive CSS rules and standalone SVG export CSS parity.
    assert!(html.contains(".dag-node.range-path .node-card { stroke: var(--range-path);"));
    assert!(html.contains(".dag-node.range-lca .node-card { stroke: var(--range-lca);"));
    assert!(html.contains(".dag-edge.range-path { stroke: var(--range-path);"));
    assert!(html.contains("'.dag-node.range-path .node-card{stroke:' + tok('--range-path')"));
    assert!(html.contains(".dag-node.range-lca .node-card{stroke:' + tok('--range-lca')"));
    assert!(html.contains(".dag-edge.range-path{stroke:' + tok('--range-path')"));

    // Deterministic range topology helper, range-mode selectNode branching, and LCA jump controls.
    assert!(html.contains("function computeRangeTopology(idxA, idxB)"));
    assert!(html.contains("((distA[x] + distB[x]) - (distA[y] + distB[y])) || (x - y)"));
    assert!(html.contains("var rangeMode = compareIdx !== -1 && compareIdx !== idx"));
    assert!(html.contains("allNodes[i].classList.toggle('range-path', isRPath);"));
    assert!(html.contains("allNodes[i].classList.toggle('range-lca', isLca);"));
    assert!(html.contains("allEdges[e].classList.toggle('range-path', isRangeEdge);"));
    assert!(html.contains("Direct ancestry: "));
    assert!(html.contains("Diverged branches ("));
    assert!(html.contains("No common ancestor in exported graph"));
    assert!(html.contains("className = 'parent-btn range-lca-btn'"));
    assert!(html.contains("selectNode(lcaIdx, false); centerNode(lcaIdx);"));
}

#[test]
fn html_syncs_state_with_url_hash_and_exposes_copy_link_button() {
    let nodes = rich_nodes();
    let html1 = render_html(&nodes);
    let html2 = render_html(&nodes);
    assert_eq!(html1, html2, "DAG HTML output must remain deterministic");
    assert_eq!(
        html1.matches("</script>").count(),
        2,
        "DAG viewer must keep exactly 2 script tags (JSON + inline JS)"
    );

    // Topbar #copy-link button uses existing .controls button tokens and accessible name.
    assert!(html1.contains(
        "id=\"copy-link\" type=\"button\" title=\"Copy shareable link to current view\" aria-label=\"Copy link to current view\">Link</button>"
    ));
    assert!(html1.contains(".copy-btn.copied, .controls button.copied"));

    // URL hash read/write helpers, non-default params, history.replaceState, and hashchange guard.
    for needle in [
        "function readHashState(",
        "function writeHashState(",
        "new URLSearchParams(",
        "window.history.replaceState(",
        "window.addEventListener('hashchange'",
        "isHydratingHash",
        "params.set('rev'",
        "params.set('cmp'",
        "params.set('q'",
        "params.set('run'",
        "params.set('kind'",
        "params.set('conflicts'",
        "copyLinkBtn = $('copy-link')",
        "copyText(window.location.href, copyLinkBtn)",
        "hydrateFromHash(true)",
    ] {
        assert!(
            html1.contains(needle),
            "missing URL hash sync marker: {needle}"
        );
    }

    // Offline and flat-token invariants remain intact.
    assert!(!html1.contains("rgba("));
    assert!(!html1.contains("box-shadow:"));
    assert!(!html1.contains("<script src="));
    assert!(!html1.contains("https://"));
}

#[test]
fn html_clips_svg_card_text_docks_legend_and_emits_resizable_splitter() {
    let mut nodes = rich_nodes();
    if let Some(first) = nodes.first_mut() {
        first.branches = vec![
            escape(b"main"),
            escape(b"feat/interactive-dag-viewer-v2-overflow-check"),
        ];
    }
    let html = render_html(&nodes);

    // SVG <clipPath id="card-text-clip"> wraps card text groups and truncates refs at 42 chars.
    assert!(
        html.contains("<defs><clipPath id=\"card-text-clip\"><rect "),
        "SVG must define #card-text-clip inside <defs>"
    );
    assert!(
        html.contains("<g class=\"card-text-group\" clip-path=\"url(#card-text-clip)\">"),
        "SVG card text groups must apply clip-path=\"url(#card-text-clip)\""
    );
    assert!(
        !html.contains("[feat/interactive-dag-viewer-v2-overflow-check]"),
        "overlong ref lists must be truncated at MAX_SVG_REFS_CHARS (42)"
    );

    // Docked legend bar, flex-column viewport, #dag-svg bounds measurement, and 1240px breakpoint.
    assert!(html.contains("@media (min-width: 1240px)"));
    assert!(!html.contains("@media (min-width: 1120px)"));
    assert!(html.contains(".viewport { position: relative; display: flex; flex-direction: column;"));
    assert!(html.contains(".legend { flex-shrink: 0;"));
    assert!(
        !html.contains(".legend { position: absolute;"),
        ".legend must be docked outside the SVG canvas rather than position: absolute"
    );
    assert!(html.contains("var rect = svg.getBoundingClientRect();"));

    // Draggable and keyboard-accessible sidebar splitter.
    assert!(html.contains(
        "id=\"sidebar-splitter\" class=\"splitter\" role=\"separator\" aria-orientation=\"vertical\" aria-label=\"Resize revision details sidebar\" aria-controls=\"detail-panel\" aria-valuemin=\"320\" aria-valuemax=\"640\""
    ));
    assert!(html.contains("tabindex=\"0\"></div>"));
    assert!(html.contains(".splitter { display: none; }"));
}
