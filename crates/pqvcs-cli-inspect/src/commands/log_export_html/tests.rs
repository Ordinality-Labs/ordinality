use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::render_html;
use crate::commands::log_export::ExportNode;
use crate::commands::log_graph::NodeKind;
use crate::display::escape;

fn id(name: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, name)
}

fn rich_nodes() -> Vec<ExportNode> {
    let r0 = id(b"r0");
    let a1 = id(b"a1");
    let a2 = id(b"a2");
    let b1 = id(b"b1");
    let wc = id(b"wc");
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
    let html1 = render_html(&nodes);
    let html2 = render_html(&nodes);
    assert_eq!(html1, html2, "HTML output must be deterministic");

    assert!(html1.contains("<svg id=\"dag-svg\""));
    assert!(html1.contains("class=\"run-cluster\" data-run=\"aabbccdd\""));
    assert!(html1.contains("class=\"run-cluster\" data-run=\"11223344\""));
    assert!(html1.contains("Agent run aabbccdd (2 revs)"));
    assert!(html1.contains("Agent run 11223344 (1 rev)"));
    assert!(html1.contains("class=\"dag-edge\""));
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
