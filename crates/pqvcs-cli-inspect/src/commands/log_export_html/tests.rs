use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::render_html;
use crate::commands::log_export::{ExportFile, ExportNode};
use crate::commands::log_graph::NodeKind;
use crate::display::escape;

fn id(name: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, name)
}

fn rich_nodes() -> Vec<ExportNode> {
    let (r0, a1, a2, b1, wc) = (id(b"r0"), id(b"a1"), id(b"a2"), id(b"b1"), id(b"wc"));
    vec![
        ExportNode {
            id: wc,
            parents: vec![a2.clone(), b1.clone()],
            change_prefix: "kkkkkkkk".to_owned(),
            rev_prefix: "aaaaaaaaaaaa".to_owned(),
            description: escape(b"merge parallel agent runs"),
            signer: "you 1234567890ab".to_owned(),
            timestamp: "2025-06-15T12:00:00Z".to_owned(),
            branches: vec![escape(b"main")],
            tags: vec![escape(b"v2.0")],
            remotes: vec![escape(b"origin/main")],
            run_id: None,
            kind: NodeKind::WorkingCopy,
            has_conflict: false,
            files: vec![
                ExportFile {
                    path: escape(b"src/merge.rs"),
                    status: "M".to_owned(),
                    stat: Some("+14 -2".to_owned()),
                },
                ExportFile {
                    path: escape(b"README.md"),
                    status: "A".to_owned(),
                    stat: Some("+8 -0".to_owned()),
                },
            ],
            files_overflow: 3,
            op_type: None,
            op_tag: None,
        },
        ExportNode {
            id: a2,
            parents: vec![a1.clone()],
            change_prefix: "jjjjjjjj".to_owned(),
            rev_prefix: "bbbbbbbbbbbb".to_owned(),
            description: escape(b"agent A step 2"),
            signer: "agent aabbccdd local:agent-a".to_owned(),
            timestamp: "2025-06-15T11:55:00Z".to_owned(),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("aabbccdd".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
            files: vec![ExportFile {
                path: escape(b"src/agent_a.rs"),
                status: "M".to_owned(),
                stat: None,
            }],
            files_overflow: 0,
            op_type: None,
            op_tag: None,
        },
        ExportNode {
            id: b1,
            parents: vec![r0.clone()],
            change_prefix: "mmmmmmmm".to_owned(),
            rev_prefix: "cccccccccccc".to_owned(),
            description: escape(b"agent B conflict"),
            signer: "agent 11223344 local:agent-b".to_owned(),
            timestamp: "2025-06-15T11:50:00Z".to_owned(),
            branches: vec![escape(b"agent-b")],
            tags: vec![],
            remotes: vec![],
            run_id: Some("11223344".to_owned()),
            kind: NodeKind::Conflicted,
            has_conflict: true,
            files: vec![ExportFile {
                path: escape(b"src/conflict.rs"),
                status: "C".to_owned(),
                stat: Some("Bin".to_owned()),
            }],
            files_overflow: 0,
            op_type: None,
            op_tag: None,
        },
        ExportNode {
            id: a1,
            parents: vec![r0.clone()],
            change_prefix: "llllllll".to_owned(),
            rev_prefix: "dddddddddddd".to_owned(),
            description: escape(b"agent A step 1"),
            signer: "agent aabbccdd local:agent-a".to_owned(),
            timestamp: "2025-06-15T11:45:00Z".to_owned(),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("aabbccdd".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
            files: vec![ExportFile {
                path: escape(b"src/legacy.rs"),
                status: "D".to_owned(),
                stat: None,
            }],
            files_overflow: 0,
            op_type: None,
            op_tag: None,
        },
        ExportNode {
            id: r0,
            parents: vec![],
            change_prefix: "nnnnnnnn".to_owned(),
            rev_prefix: "eeeeeeeeeeee".to_owned(),
            description: String::new(),
            signer: "you 1234567890ab".to_owned(),
            timestamp: "2025-06-15T11:00:00Z".to_owned(),
            branches: vec![],
            tags: vec![escape(b"v1.0")],
            remotes: vec![],
            run_id: None,
            kind: NodeKind::Regular,
            has_conflict: false,
            files: vec![],
            files_overflow: 0,
            op_type: None,
            op_tag: None,
        },
    ]
}

#[test]
fn html_empty_state_is_valid_self_contained_document() {
    let html = render_html(&[]);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.ends_with("</html>\n"));
    assert!(html.contains("No revisions to display"));
    assert!(!html.contains("<svg"));
}

#[test]
fn html_renders_svg_clusters_edges_controls_and_is_deterministic() {
    let nodes = rich_nodes();
    let (html1, html2) = (render_html(&nodes), render_html(&nodes));
    assert_eq!(html1, html2, "HTML output must be deterministic");

    assert!(html1.contains("<svg id=\"dag-svg\""));
    assert!(html1.contains("class=\"run-cluster\" data-run=\"aabbccdd\""));
    assert!(html1.contains("class=\"run-cluster\" data-run=\"11223344\""));
    assert!(html1.contains("Agent run aabbccdd (2 revs)"));
    assert!(html1.contains("Agent run 11223344 (1 rev)"));
    assert!(html1.contains("class=\"dag-edge "));
    assert!(html1.contains("class=\"dag-edge lane-color-0\""));
    assert!(html1.contains("class=\"dag-edge run-accent-0\""));
    assert!(html1.contains("id=\"run-filter\""));
    assert!(html1.contains("id=\"match-count\""));
    assert!(html1.contains("5 / 5 shown"));
    assert!(html1.contains("id=\"zoom-in\""));
    assert!(html1.contains("id=\"theme-toggle\""));
    assert!(html1.contains("id=\"detail-panel\""));
    assert!(html1.contains("[main]"));
    assert!(html1.contains("[tag:v2.0]"));
    assert!(html1.contains("[origin/main]"));

    // Provenance metadata is serialized in embedded JSON payload.
    assert!(html1.contains("\"signer\":\"you 1234567890ab\""));
    assert!(html1.contains("\"signer\":\"agent aabbccdd local:agent-a\""));
    assert!(html1.contains("\"timestamp\":\"2025-06-15T12:00:00Z\""));

    // Interactive controls, copy fallback, centering, and dark theme styles.
    assert!(html1.contains("prefers-color-scheme: dark"));
    assert!(html1.contains(":root[data-theme=\"dark\"]"));
    assert!(html1.contains("class=\"node-card\""));
    assert!(!html1.contains("fill=\"#ffffff\" stroke=\""));
    assert!(html1.contains("function centerNode("));
    assert!(html1.contains("navigator.clipboard"));
    assert!(html1.contains("execCommand('copy')"));
    assert!(html1.contains("Copy Change ID"));
    assert!(html1.contains("Copy Revision"));

    // Zero external scripts, stylesheets, or font URLs.
    assert!(!html1.contains("<script src="));
    assert!(!html1.contains("<link "));
    assert!(!html1.contains("https://"));
}

#[test]
fn html_escapes_adversarial_markup_and_script_breakout() {
    let payload = b"</script><img src=x onerror=\"alert('xss')\">&<b>bold</b>";
    let nodes = vec![ExportNode {
        id: id(b"adv"),
        parents: vec![],
        change_prefix: "kkkkkkkk".to_owned(),
        rev_prefix: "ffffffffffff".to_owned(),
        description: escape(payload),
        signer: escape(b"you (</script><svg onload=alert(1)>&\"') 1234567890ab"),
        timestamp: "2025-06-15T12:00:00Z".to_owned(),
        branches: vec![escape(b"br\"<script>&'")],
        tags: vec![escape(b"tag</script>&")],
        remotes: vec![escape(b"origin/<img&>")],
        run_id: Some("run</script>\"".to_owned()),
        kind: NodeKind::Agent,
        has_conflict: false,
        files: vec![ExportFile {
            path: escape(b"src/</script><svg onload=alert(1)>&\"'.rs"),
            status: "A".to_owned(),
            stat: Some("+1 -0</script>".to_owned()),
        }],
        files_overflow: 0,
        op_type: None,
        op_tag: None,
    }];
    let html = render_html(&nodes);

    // No unescaped closing script tag anywhere except the two real closing script tags.
    assert_eq!(html.matches("</script>").count(), 2, "{html}");
    // No unescaped adversarial HTML tags.
    assert!(!html.contains("<img "), "{html}");
    assert!(!html.contains("<svg onload="), "{html}");
    assert!(!html.contains("<b>bold</b>"), "{html}");
    // Escaped forms must be present in SVG/HTML and JSON blocks.
    assert!(html.contains("&lt;/script&gt;"), "{html}");
    assert!(html.contains("\\u003c/script\\u003e"), "{html}");
    assert!(html.contains("\\u003csvg onload=alert(1)\\u003e"), "{html}");
    assert!(html.contains("&quot;"), "{html}");
    assert!(html.contains("&amp;"), "{html}");
}

#[test]
fn html_uses_one_to_one_svg_viewport_and_css_pixel_camera() {
    let nodes = rich_nodes();
    let html = render_html(&nodes);

    // Static SVG retains explicit viewBox for non-JS/standalone extraction.
    assert!(
        html.contains("<svg id=\"dag-svg\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 "),
        "static SVG markup must retain viewBox attribute"
    );
    assert!(html.contains("#dag-svg { display: block; width: 100%; height: 100%; }"));

    // Runtime JS captures natural dimensions, removes viewBox for 1:1 CSS pixels,
    // and initializes at scale 1 via resetView().
    assert!(html.contains("svg.removeAttribute('viewBox');"));
    assert!(html.contains("function computeFitScale("));
    assert!(html.contains("function minScale("));
    assert!(html.contains("function zoomAt("));
    assert!(html.contains("resetView();\n})();"));

    // Drag panning must translate in direct 1:1 CSS pixels without width-ratio scaling.
    assert!(html.contains("tx = startTx + (e.clientX - startX);"));
    assert!(html.contains("ty = startTy + (e.clientY - startY);"));
    assert!(!html.contains("naturalW / rect.width"));

    // centerNode must center within viewport.getBoundingClientRect(), not naturalW/naturalH.
    assert!(html.contains("var viewW = rect.width || naturalW;"));
    assert!(html.contains("var viewH = rect.height || naturalH;"));
    assert!(html.contains("tx = viewW / 2 - nx * scale;"));
    assert!(html.contains("ty = viewH / 2 - ny * scale;"));
}

#[test]
fn html_enforces_flat_cobalt_tokens_focus_visible_and_cli_actions() {
    let nodes = rich_nodes();
    let html = render_html(&nodes);

    // Zero decorative clutter, translucent overlays, off-brand indigo, or focus suppression.
    assert!(
        !html.contains("radial-gradient("),
        "must not render dot-grid gradient"
    );
    assert!(
        !html.contains("linear-gradient("),
        "must not render linear gradients"
    );
    assert!(
        !html.contains("box-shadow:"),
        "must not render drop shadows"
    );
    assert!(
        !html.contains("backdrop-filter:"),
        "must not render backdrop blur"
    );
    assert!(
        !html.contains("rgba("),
        "must not use translucent rgba() tokens"
    );
    assert!(
        !html.contains("#4f46e5"),
        "must not use off-brand indigo accent"
    );
    assert!(
        !html.contains("outline: none"),
        "must not suppress keyboard focus rings"
    );
    assert!(
        !html.contains("fill-opacity="),
        "must not use translucent cluster fills"
    );

    // Flat Cobalt palette, minimum target size, and sharp SVG radii.
    assert!(html.contains("--cobalt: #2151da;"));
    assert!(html.contains("--accent: var(--cobalt);"));
    assert!(html.contains("--target-size-min: 24px;"));
    assert!(
        html.contains("rx=\"4\""),
        "cards and cluster frames must use sharp 4px radii"
    );
    assert!(
        html.contains("rx=\"2\""),
        "cluster pills must use sharp 2px radii"
    );
    assert!(!html.contains("rx=\"8\""));
    assert!(!html.contains("rx=\"10\""));
    assert!(!html.contains("rx=\"12\""));

    // Explicit :focus-visible rules for DAG nodes and all interactive controls.
    assert!(html.contains(".dag-node:focus-visible"));
    assert!(html.contains(".controls button:focus-visible"));
    assert!(html.contains(".copy-btn:focus-visible"));
    assert!(html.contains(".parent-btn:focus-visible"));
    assert!(html.contains(".cli-copy-btn:focus-visible"));

    // Ready-to-copy CLI Actions previews and shell-safe argument escaping.
    assert!(html.contains("function shellSafeArg("));
    assert!(html.contains("'ord diff -r '"));
    assert!(html.contains("'ord evolog -r '"));
    assert!(html.contains("'ord rebase -s '"));
    assert!(html.contains("'ord proof show '"));
    assert!(html.contains("'ord undo --run '"));
}

fn parse_css_custom_properties(
    css: &str,
    selector: &str,
) -> std::collections::HashMap<String, String> {
    let mut props = std::collections::HashMap::new();
    let Some(start) = css.find(selector) else {
        panic!("missing CSS selector block: {selector}");
    };
    let rest = css.get(start..).unwrap_or("");
    let Some(open_brace) = rest.find('{') else {
        panic!("missing opening brace for selector: {selector}");
    };
    let after_open = rest.get(open_brace.saturating_add(1)..).unwrap_or("");
    let Some(close_brace) = after_open.find('}') else {
        panic!("missing closing brace for selector: {selector}");
    };
    let body = after_open.get(..close_brace).unwrap_or("");
    for decl in body.split(';') {
        let trimmed = decl.trim();
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim();
            if key.starts_with("--") {
                props.insert(key.to_owned(), value.trim().to_owned());
            }
        }
    }
    props
}

fn resolve_css_hex(token: &str, tokens: &std::collections::HashMap<String, String>) -> String {
    let mut current = token.to_owned();
    for _ in 0..8 {
        let Some(raw) = tokens.get(&current) else {
            panic!("missing CSS token: {current}");
        };
        let val = raw.trim();
        if let Some(inner) = val.strip_prefix("var(").and_then(|s| s.strip_suffix(')')) {
            current = inner.trim().to_owned();
            continue;
        }
        assert!(
            val.starts_with('#') && val.len() == 7,
            "expected 6-digit hex color for {token}, got {val}"
        );
        return val.to_owned();
    }
    panic!("cyclic var() reference for CSS token: {token}");
}

fn relative_luminance(hex: &str) -> f64 {
    let digits = hex.strip_prefix('#').unwrap_or(hex);
    let r = u8::from_str_radix(digits.get(0..2).unwrap_or("00"), 16).unwrap_or(0);
    let g = u8::from_str_radix(digits.get(2..4).unwrap_or("00"), 16).unwrap_or(0);
    let b = u8::from_str_radix(digits.get(4..6).unwrap_or("00"), 16).unwrap_or(0);
    let linearize = |channel: u8| -> f64 {
        let srgb = f64::from(channel) / 255.0;
        if srgb <= 0.04045 {
            srgb / 12.92
        } else {
            ((srgb + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b)
}

fn contrast_ratio(fg_hex: &str, bg_hex: &str) -> f64 {
    let (l1, l2) = (relative_luminance(fg_hex), relative_luminance(bg_hex));
    let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (lighter + 0.05) / (darker + 0.05)
}

#[test]
fn html_meets_wcag_aa_contrast_and_theme_aware_accents_in_both_themes() {
    let css = super::assets::CSS;
    let light = parse_css_custom_properties(css, ":root {");
    let media_dark = parse_css_custom_properties(css, ":root:not([data-theme=\"light\"]) {");
    let explicit_dark = parse_css_custom_properties(css, ":root[data-theme=\"dark\"] {");

    assert_eq!(
        media_dark, explicit_dark,
        "@media (prefers-color-scheme: dark) and :root[data-theme=\"dark\"] must stay synchronized"
    );

    let mut dark = light.clone();
    dark.extend(explicit_dark);

    let text_pairs: &[(&str, &str)] = &[
        ("--run-accent-0", "--card-bg"),
        ("--run-accent-1", "--card-bg"),
        ("--run-accent-2", "--card-bg"),
        ("--run-accent-3", "--card-bg"),
        ("--run-accent-4", "--card-bg"),
        ("--run-accent-5", "--card-bg"),
        ("--run-accent-0", "--card-selected-bg"),
        ("--run-accent-1", "--card-selected-bg"),
        ("--run-accent-2", "--card-selected-bg"),
        ("--run-accent-3", "--card-selected-bg"),
        ("--run-accent-4", "--card-selected-bg"),
        ("--run-accent-5", "--card-selected-bg"),
        ("--run-pill-fg", "--run-pill-bg-0"),
        ("--run-pill-fg", "--run-pill-bg-1"),
        ("--run-pill-fg", "--run-pill-bg-2"),
        ("--run-pill-fg", "--run-pill-bg-3"),
        ("--run-pill-fg", "--run-pill-bg-4"),
        ("--run-pill-fg", "--run-pill-bg-5"),
        ("--desc-empty", "--card-bg"),
        ("--desc-empty", "--card-selected-bg"),
        ("--desc-empty", "--surface-subtle"),
        ("--muted", "--card-bg"),
        ("--muted", "--card-selected-bg"),
        ("--muted", "--surface-subtle"),
        ("--text", "--lineage-ancestor-bg"),
        ("--text", "--lineage-descendant-bg"),
        ("--muted", "--lineage-ancestor-bg"),
        ("--muted", "--lineage-descendant-bg"),
    ];

    let non_text_pairs: &[(&str, &str)] = &[
        ("--lineage-ancestor", "--bg"),
        ("--lineage-ancestor", "--card-bg"),
        ("--lineage-descendant", "--bg"),
        ("--lineage-descendant", "--card-bg"),
        ("--run-accent-0", "--bg"),
        ("--run-accent-1", "--bg"),
        ("--run-accent-2", "--bg"),
        ("--run-accent-3", "--bg"),
        ("--run-accent-4", "--bg"),
        ("--run-accent-5", "--bg"),
        ("--run-pill-bg-0", "--bg"),
        ("--run-pill-bg-1", "--bg"),
        ("--run-pill-bg-2", "--bg"),
        ("--run-pill-bg-3", "--bg"),
        ("--run-pill-bg-4", "--bg"),
        ("--run-pill-bg-5", "--bg"),
        ("--lane-color-0", "--bg"),
        ("--lane-color-1", "--bg"),
        ("--lane-color-2", "--bg"),
        ("--lane-color-3", "--bg"),
        ("--lane-color-4", "--bg"),
        ("--lane-color-5", "--bg"),
        ("--compare-accent", "--bg"),
        ("--compare-accent", "--compare-bg"),
        ("--card-link", "--bg"),
        ("--card-border-regular", "--bg"),
        ("--card-border-regular", "--card-bg"),
        ("--border", "--bg"),
        ("--border", "--surface"),
        ("--border", "--surface-subtle"),
        ("--control-border", "--surface"),
        ("--control-border", "--surface-subtle"),
        ("--focus-ring", "--bg"),
        ("--focus-ring", "--surface"),
        ("--focus-ring", "--surface-subtle"),
        ("--focus-ring", "--card-bg"),
        ("--focus-ring", "--card-selected-bg"),
    ];

    for (theme_name, tokens) in [("light", &light), ("dark", &dark)] {
        for &(fg, bg) in text_pairs {
            let fg_hex = resolve_css_hex(fg, tokens);
            let bg_hex = resolve_css_hex(bg, tokens);
            let ratio = contrast_ratio(&fg_hex, &bg_hex);
            assert!(
                ratio >= 4.5,
                "{theme_name} text contrast {fg} ({fg_hex}) on {bg} ({bg_hex}) is {ratio:.2}:1 (< 4.5:1)"
            );
        }
        for &(fg, bg) in non_text_pairs {
            let fg_hex = resolve_css_hex(fg, tokens);
            let bg_hex = resolve_css_hex(bg, tokens);
            let ratio = contrast_ratio(&fg_hex, &bg_hex);
            assert!(
                ratio >= 3.0,
                "{theme_name} non-text contrast {fg} ({fg_hex}) on {bg} ({bg_hex}) is {ratio:.2}:1 (< 3.0:1)"
            );
        }
    }

    // Verify all required :focus-visible selectors and SVG focus ring rules exist.
    for selector in [
        ".dag-node:focus-visible",
        ".dag-node:focus-visible .node-card",
        ".dag-node:focus-visible .node-focus-ring",
        ".controls select:focus-visible",
        ".controls input:focus-visible",
        ".controls button:focus-visible",
        ".conflict-chip:focus-visible",
        ".legend-btn:focus-visible",
        ".filter-pill:focus-visible",
        ".range-clear-btn:focus-visible",
        ".copy-btn:focus-visible",
        ".parent-btn:focus-visible",
        ".file-btn:focus-visible",
        ".badge.run:focus-visible",
        ".cli-copy-btn:focus-visible",
    ] {
        assert!(
            css.contains(selector),
            "missing required :focus-visible selector: {selector}"
        );
    }

    // Verify rendered SVG uses indexed theme-aware accent classes and dedicated outer focus ring.
    let html = render_html(&rich_nodes());
    assert!(html.contains("class=\"run-cluster-frame run-accent-0\""));
    assert!(html.contains("class=\"run-cluster-pill run-accent-0\""));
    assert!(html.contains("class=\"run-cluster-frame run-accent-1\""));
    assert!(html.contains("class=\"run-cluster-pill run-accent-1\""));
    assert!(html.contains("class=\"run-cluster-pill-text\""));
    assert!(html.contains("class=\"card-refs card-refs-agent run-accent-0\""));
    assert!(html.contains("class=\"node-focus-ring\""));
    assert!(
        !html.contains("fill=\"#ffffff\""),
        "SVG must not hardcode inline white fills on run-cluster pills"
    );
    assert!(
        !html.contains("stroke=\"#"),
        "SVG edges and glyphs must use theme-aware CSS classes instead of literal hex stroke attributes"
    );
    assert!(
        !html.contains("fill=\"#"),
        "SVG glyphs and pills must use theme-aware CSS classes instead of literal hex fill attributes"
    );
}

#[test]
fn html_exposes_accessible_svg_interactive_filters_range_compare_and_resolve_action() {
    let nodes = rich_nodes();
    let html = render_html(&nodes);

    // Requirement 1 & 2: accessible SVG group, node aria-pressed, and zoom aria-labels.
    assert!(
        html.contains("role=\"group\" aria-label=\"Ordinality revision DAG\""),
        "#dag-svg must use role=\"group\" so screen readers can reach child node buttons"
    );
    assert!(
        !html.contains("role=\"img\""),
        "#dag-svg must not hide interactive child buttons behind role=\"img\""
    );
    assert!(html.contains("role=\"button\" aria-pressed=\"false\""));
    assert!(html.contains("setAttribute('aria-pressed', isSelected ? 'true' : 'false')"));
    assert!(html.contains(
        "id=\"zoom-out\" type=\"button\" title=\"Zoom out (-)\" aria-label=\"Zoom out\""
    ));
    assert!(html.contains(
        "id=\"zoom-reset\" type=\"button\" title=\"Reset zoom (0)\" aria-label=\"Reset zoom, 100%\""
    ));
    assert!(html
        .contains("id=\"zoom-in\" type=\"button\" title=\"Zoom in (+)\" aria-label=\"Zoom in\""));
    assert!(html.contains("id=\"zoom-fit\" type=\"button\" title=\"Fit graph to viewport (f)\" aria-label=\"Fit graph to viewport\""));

    // Requirement 3: interactive topbar conflict toggle, #run-filter conflicts option, and legend toggles.
    assert!(html.contains(
        "id=\"conflict-filter\" type=\"button\" class=\"conflict-chip\" aria-pressed=\"false\""
    ));
    assert!(html.contains("1 conflict</button>"));
    assert!(html.contains("<option value=\"conflicts\">Conflicts only</option>"));
    for kind in ["working-copy", "agent", "conflicted", "regular"] {
        assert!(
            html.contains(&format!(
                "class=\"legend-btn\" data-kind=\"{kind}\" aria-pressed=\"false\""
            )),
            "missing interactive legend toggle for {kind}"
        );
    }

    // Requirement 4: clickable signer and ref filter pills in detail panel.
    assert!(html.contains("function makeFilterPill("));
    assert!(html.contains("'Filter by signer '"));
    assert!(html.contains("'Filter by branch '"));
    assert!(html.contains("'Filter by tag '"));
    assert!(html.contains("'Filter by remote '"));

    // Requirement 5 & 6: Shift+click/keyboard range comparison and ord resolve --show action.
    assert!(html.contains("function handleNodeActivate("));
    assert!(html.contains("e.shiftKey"));
    assert!(html.contains("id = 'range-compare-banner'"));
    assert!(html.contains("'Range Compare: '"));
    assert!(html.contains("'ord resolve --show '"));
    assert!(html.contains("'ord range-diff '"));
    assert!(html.contains("'ord rebase -s ' + safeChange + ' -d ' + safeChangeB"));
    assert!(html.contains("function clearCompare("));
}

#[test]
fn html_embeds_files_children_lineage_highlighting_and_shortcut_guide() {
    let html = render_html(&rich_nodes());

    // Embedded JSON payload carries changed files, overflow count, and precomputed children.
    assert!(
        html.contains(
            "\"files\":[{\"path\":\"src/merge.rs\",\"status\":\"M\",\"stat\":\"+14 -2\"},{\"path\":\"README.md\",\"status\":\"A\",\"stat\":\"+8 -0\"}],\"filesOverflow\":3"
        ),
        "wc node must serialize files, stat summaries, and overflow count"
    );
    assert!(
        html.contains(
            "\"files\":[{\"path\":\"src/agent_a.rs\",\"status\":\"M\",\"stat\":null}],\"filesOverflow\":0"
        ),
        "node without --stat must serialize null stat"
    );
    // Root r0 (idx 4) has children b1 (idx 2) and a1 (idx 3); a2 (idx 1) has child wc (idx 0).
    assert!(
        html.contains(
            "\"children\":[{\"idx\":0,\"change\":\"kkkkkkkk\",\"rev\":\"aaaaaaaaaaaa\"}]"
        ),
        "a2 must list wc as child"
    );
    assert!(
        html.contains(
            "\"children\":[{\"idx\":2,\"change\":\"mmmmmmmm\",\"rev\":\"cccccccccccc\"},{\"idx\":3,\"change\":\"llllllll\",\"rev\":\"dddddddddddd\"}]"
        ),
        "r0 must list b1 and a1 as children"
    );

    // Lineage highlighting, Children buttons, Changed Files sidebar, and file-path search.
    assert!(html.contains("function collectLineage("));
    assert!(html.contains("lineage-ancestor"));
    assert!(html.contains("lineage-descendant"));
    assert!(html.contains("lineage-dimmed"));
    assert!(html.contains("addKv(detailBody, 'Children'"));
    assert!(html.contains("addKv(detailBody, 'Changed Files'"));
    assert!(html.contains("var filePaths = (n.files || []).map("));

    // Toolbar ? button and keyboard shortcut guide with all 9 active bindings.
    assert!(html.contains("id=\"help-toggle\""));
    assert!(html.contains("id=\"shortcut-guide\""));
    assert!(html.contains("id=\"help-close\""));
    for binding in [
        "<kbd>/</kbd>",
        "<kbd>j</kbd>",
        "<kbd>ArrowDown</kbd>",
        "<kbd>k</kbd>",
        "<kbd>ArrowUp</kbd>",
        "<kbd>+</kbd>",
        "<kbd>=</kbd>",
        "<kbd>-</kbd>",
        "<kbd>_</kbd>",
        "<kbd>0</kbd>",
        "<kbd>f</kbd>",
        "<kbd>F</kbd>",
        "<kbd>?</kbd>",
        "<kbd>Escape</kbd>",
    ] {
        assert!(html.contains(binding), "missing shortcut binding {binding}");
    }
    assert!(html.contains("e.key === '?'"));
}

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

    // SC 4.1.2 / SC 2.4.6 / SC 2.5.3: descriptive zoom button aria-labels and dynamic sync.
    assert!(html.contains(
        "id=\"zoom-out\" type=\"button\" title=\"Zoom out (-)\" aria-label=\"Zoom out\""
    ));
    assert!(html
        .contains("id=\"zoom-in\" type=\"button\" title=\"Zoom in (+)\" aria-label=\"Zoom in\""));
    assert!(html.contains("id=\"zoom-reset\" type=\"button\" title=\"Reset zoom (0)\" aria-label=\"Reset zoom, 100%\""));
    assert!(html.contains("btnReset.setAttribute('aria-label', 'Reset zoom, ' + pct);"));

    // SC 2.1.4: #shortcuts-toggle button gates single-character shortcuts while keeping arrows/Escape active.
    assert!(html.contains("id=\"shortcuts-toggle\" type=\"button\" title=\"Toggle single-key shortcuts\" aria-pressed=\"true\">Keys: On</button>"));
    assert!(html.contains("if (!shortcutsEnabled) return;"));
    assert!(html.contains("e.key === 'ArrowDown'"));
    assert!(html.contains("e.key === 'ArrowUp'"));

    // SC 1.4.10: 320px header reflow CSS rules.
    assert!(html.contains(".brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; flex-wrap: wrap; min-width: 0; max-width: 100%; }"));
    assert!(html.contains(".controls input { width: min(230px, 100%); max-width: 100%; }"));
    assert!(!html.contains(".stats, .match-count {\n  font-size: 12px; font-weight: 500; color: var(--muted); background: var(--surface-subtle);\n  border: 1px solid var(--border); padding: 3px 9px; border-radius: var(--radius-sm); white-space: nowrap;"));
}
