//! Unit tests for the offline HTML5 operation timeline viewer.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::op_type;

use super::super::op_export::{
    second_input_relationship, ExportBranchDelta, ExportOp, ExportOpRevision, OpActorKind,
};
use super::render_html;
use crate::display::escape;

fn oid(label: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, label)
}

fn sample_op(
    position: usize,
    op_prefix: &str,
    op_type_label: &str,
    actor: OpActorKind,
) -> ExportOp {
    let op_id = oid(format!("html-op-{position}-{op_prefix}").as_bytes());
    ExportOp {
        op_id_full: op_id.render(),
        op_id,
        op_prefix: op_prefix.to_owned(),
        position,
        time_ms: 1_750_000_000_000u64.saturating_add(u64::try_from(position).unwrap_or(0)),
        timestamp: "2026-06-15T12:00:00Z".to_owned(),
        op_type: op_type_label.to_owned(),
        actor,
        signer: "you <7f05f2e8>".to_owned(),
        agent_run: None,
        agent_run_prefix: None,
        workload: None,
        undone: false,
        second_input_id: None,
        second_input_full: None,
        second_input_prefix: None,
        second_input_label: None,
        created: Vec::new(),
        created_overflow: 0,
        git_sync: None,
        branch_deltas: Vec::new(),
        branch_deltas_overflow: 0,
    }
}

#[test]
fn empty_ops_render_accessible_html_empty_state() {
    let html = render_html(&[]);
    assert!(html.starts_with("<!DOCTYPE html>\n"));
    assert!(html.contains("<h1 class=\"brand-title\">Ordinality Operation Timeline</h1>"));
    assert!(html.contains("No operations to display"));
    assert!(html.contains("0 operations &middot; 0 agent runs"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));
}

#[test]
fn html_contains_filters_causal_rail_branch_deltas_and_cli_recovery_commands() {
    let mut op0 = sample_op(0, "a1b2c3d4", "save", OpActorKind::Agent);
    op0.agent_run = Some("ab448baf0a2f36173dba134322695475".to_owned());
    op0.agent_run_prefix = Some("ab448baf".to_owned());
    op0.workload = Some("local:coder".to_owned());
    op0.undone = true;
    op0.created.push(ExportOpRevision {
        change_prefix: "xqxyoqxz".to_owned(),
        rev_prefix: "99887766".to_owned(),
        description: "add helper".to_owned(),
    });
    op0.branch_deltas.push(ExportBranchDelta {
        name: "main".to_owned(),
        kind: "moved",
        before: Some("11112222".to_owned()),
        after: Some("99887766".to_owned()),
    });

    let mut op1 = sample_op(1, "e5f60718", "undo", OpActorKind::Human);
    op1.second_input_id = Some(op0.op_id.clone());
    op1.second_input_full = Some(op0.op_id_full.clone());
    op1.second_input_prefix = Some(op0.op_prefix.clone());
    op1.second_input_label = Some(second_input_relationship(op_type::UNDO));

    let html = render_html(&[op1, op0]);
    assert!(html.contains("id=\"op-rail-svg\""));
    assert!(
        html.contains("role=\"group\" aria-label=\"Ordinality operation timeline causal rail\"")
    );
    assert!(html.contains("id=\"actor-filter\""));
    assert!(html.contains("<option value=\"human\">Human</option>"));
    assert!(html.contains("<option value=\"agent\">Agent</option>"));
    assert!(html.contains("<option value=\"bridge\">Bridge</option>"));
    assert!(html.contains("id=\"type-filter\""));
    assert!(html.contains("id=\"run-filter\""));
    assert!(html.contains("id=\"hide-undone-toggle\""));
    assert!(html.contains("id=\"undone-chip\""));
    assert!(html.contains("id=\"export-svg\""));
    assert!(html.contains("id=\"copy-link\""));
    assert!(html.contains("id=\"sidebar-splitter\""));
    assert!(html.contains("role=\"separator\""));
    assert!(html.contains("aria-valuemin=\"320\" aria-valuemax=\"640\""));
    assert!(html.contains("@media (min-width: 1240px)"));
    assert!(html.contains("range-compare-banner"));
    assert!(html.contains("compare-pick-btn"));
    assert!(html.contains("exportStandaloneSvg"));
    assert!(html.contains("readHashState"));
    assert!(html.contains("ord op show "));
    assert!(html.contains("ord op diff --from "));
    assert!(html.contains("ord op restore "));
    assert!(html.contains("ord undo --run "));
    assert!(html.contains("\"secondInputLabel\":\"undo target\""));
    assert!(html.contains("\"secondInputIdx\":1"));
    assert!(html.contains("\"name\":\"main\",\"kind\":\"moved\""));
    assert!(!html.contains("https://"));
    assert!(!html.contains("<link "));
    assert!(!html.contains("<script src="));
}

#[test]
fn html_escapes_script_breakout_and_xss_payloads_in_branch_and_description() {
    let mut op = sample_op(0, "cafe0001", "save", OpActorKind::Agent);
    op.agent_run = Some("0123456789abcdef0123456789abcdef".to_owned());
    op.agent_run_prefix = Some("01234567".to_owned());
    op.signer = escape(b"<b>mallory</b></script><img src=x onerror=alert(1)>");
    op.workload = Some(escape(b"agent</script><svg onload=alert(2)>"));
    op.created.push(ExportOpRevision {
        change_prefix: "zzzzzzzz".to_owned(),
        rev_prefix: "12345678".to_owned(),
        description: escape(b"fix </script><script>alert(3)</script>"),
    });
    op.branch_deltas.push(ExportBranchDelta {
        name: escape(b"feat/</script><img src=x onerror=alert(4)>"),
        kind: "added",
        before: None,
        after: Some("12345678".to_owned()),
    });

    let html = render_html(&[op]);
    // Only the two legitimate closing script tags (JSON payload + inline JS) may appear.
    assert_eq!(
        html.matches("</script>").count(),
        2,
        "unexpected </script> injection in HTML"
    );
    assert!(!html.contains("<img src=x"), "raw HTML injection in HTML");
    assert!(!html.contains("<svg onload="), "raw SVG injection in HTML");
    assert!(
        html.contains("\\u003c/script\\u003e"),
        "expected unicode-escaped </script> in JSON"
    );
}

#[test]
fn html_includes_link_button_hash_state_and_range_compare_hooks() {
    let op0 = sample_op(0, "a1b2c3d4", "save", OpActorKind::Human);
    let mut op1 = sample_op(1, "e5f60718", "save", OpActorKind::Agent);
    op1.agent_run = Some("ab448baf0a2f36173dba134322695475".to_owned());
    op1.agent_run_prefix = Some("ab448baf".to_owned());

    let html = render_html(&[op1, op0]);

    // Toolbar Link button & shortcut guide updates.
    assert!(html.contains("id=\"copy-link\""));
    assert!(html.contains(">Link</button>"));
    assert!(html.contains("Shift+Click"));
    assert!(html.contains("Shift+Enter"));

    // Hash state helper & hydration hooks inside the single inline script.
    assert!(html.contains("window.__ordOpHash"));
    assert!(html.contains("readHashState"));
    assert!(html.contains("writeHashState"));
    assert!(html.contains("isHydratingHash"));
    assert!(html.contains("hashchange"));
    assert!(html.contains("URLSearchParams"));
    assert!(html.contains("replaceState"));

    // Compare mode, causal rail span, Range Summary, and two-op CLI diff variants.
    assert!(html.contains("compareIdx"));
    assert!(html.contains("comparePicking"));
    assert!(html.contains("Compare with..."));
    assert!(html.contains("Cancel compare"));
    assert!(html.contains("swap-compare-btn"));
    assert!(html.contains("clear-compare-btn"));
    assert!(html.contains("range-compare-banner"));
    assert!(html.contains("range-summary-card"));
    assert!(html.contains("rail-range-span"));
    assert!(html.contains("rail-node-compare"));
    assert!(html.contains(".op-row.compare"));
    assert!(html.contains(" --stat"));
    assert!(html.contains(" --patch"));

    // Two </script> tags invariant still holds with JS_HASH + JS concatenated.
    assert_eq!(html.matches("</script>").count(), 2);
}

#[test]
fn html_preserves_flat_cobalt_css_and_offline_determinism() {
    let op0 = sample_op(0, "1111aaaa", "save", OpActorKind::Human);
    let op1 = sample_op(1, "2222bbbb", "save", OpActorKind::Agent);
    let ops = [op1, op0];

    let html1 = render_html(&ops);
    let html2 = render_html(&ops);
    assert_eq!(html1, html2, "render_html output must be deterministic");

    let style_start = html1.find("<style>").expect("missing <style>");
    let style_end = html1.find("</style>").expect("missing </style>");
    let css = &html1[style_start..style_end];

    assert!(!css.contains("rgba("), "flat Cobalt CSS forbids rgba()");
    assert!(
        !css.contains("gradient("),
        "flat Cobalt CSS forbids gradients"
    );
    assert!(
        !css.contains("box-shadow"),
        "flat Cobalt CSS forbids box-shadow"
    );
    assert!(css.contains(".range-swap-btn:focus-visible"));
    assert!(css.contains(".range-clear-btn:focus-visible"));
    assert!(css.contains(".compare-pick-btn:focus-visible"));
    assert!(css.contains("--compare-accent"));
    assert!(css.contains("--compare-bg"));

    assert!(!html1
        .replace("http://www.w3.org/2000/svg", "")
        .contains("http://"));
    assert!(!html1.contains("https://"));
    assert!(!html1.contains("<link "));
    assert!(!html1.contains("<script src="));
}
