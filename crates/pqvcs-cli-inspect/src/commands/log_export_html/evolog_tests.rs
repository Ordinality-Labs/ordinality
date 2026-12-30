use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::render_html_with_mode;
use crate::commands::log_export::{ExportFile, ExportMode, ExportNode};
use crate::commands::log_graph::NodeKind;
use crate::display::escape;

fn id(name: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, name)
}

fn evolog_nodes() -> Vec<ExportNode> {
    let r0 = id(b"evo-r0");
    let r1 = id(b"evo-r1");
    let r2 = id(b"evo-r2");
    vec![
        ExportNode {
            id: r2,
            parents: vec![r1.clone()],
            change_prefix: "kkkkkkkk".to_owned(),
            rev_prefix: "222222222222".to_owned(),
            description: escape(b"rescue after amend"),
            signer: "you 1234567890ab".to_owned(),
            timestamp: "2025-06-15T12:05:00Z".to_owned(),
            branches: vec![escape(b"main")],
            tags: vec![],
            remotes: vec![],
            run_id: None,
            kind: NodeKind::WorkingCopy,
            has_conflict: false,
            files: vec![
                ExportFile {
                    path: escape(b"src/lib.rs"),
                    status: "M".to_owned(),
                    stat: Some("+5 -2".to_owned()),
                },
                ExportFile {
                    path: escape(b"assets/logo.bin"),
                    status: "A".to_owned(),
                    stat: Some("Bin".to_owned()),
                },
            ],
            files_overflow: 4,
            op_type: Some("rescue".to_owned()),
            op_tag: Some("rescue".to_owned()),
        },
        ExportNode {
            id: r1,
            parents: vec![r0.clone()],
            change_prefix: "kkkkkkkk".to_owned(),
            rev_prefix: "111111111111".to_owned(),
            description: escape(b"agent edit"),
            signer: "agent aabbccdd local:agent".to_owned(),
            timestamp: "2025-06-15T12:02:00Z".to_owned(),
            branches: vec![],
            tags: vec![],
            remotes: vec![],
            run_id: Some("aabbccdd".to_owned()),
            kind: NodeKind::Agent,
            has_conflict: false,
            files: vec![ExportFile {
                path: escape(b"src/lib.rs"),
                status: "M".to_owned(),
                stat: None,
            }],
            files_overflow: 0,
            op_type: Some("run closed".to_owned()),
            op_tag: Some("run closed".to_owned()),
        },
        ExportNode {
            id: r0,
            parents: vec![],
            change_prefix: "kkkkkkkk".to_owned(),
            rev_prefix: "000000000000".to_owned(),
            description: escape(b"initial revision"),
            signer: "unknown signer".to_owned(),
            timestamp: "2025-06-15T12:00:00Z".to_owned(),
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
        },
    ]
}

#[test]
fn evolog_empty_html_renders_evolution_heading_and_empty_state() {
    let html = render_html_with_mode(&[], ExportMode::Evolog);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.ends_with("</html>\n"));
    assert!(html.contains("<title>Ordinality Evolution DAG Viewer</title>"));
    assert!(html.contains("<h1 class=\"brand-title\">Ordinality Evolution DAG Viewer</h1>"));
    assert!(html.contains("<h2>No revisions to display</h2>"));
    assert!(!html.contains("<svg"));
}

#[test]
fn evolog_html_emits_mode_op_metadata_files_and_evolution_labels() {
    let nodes = evolog_nodes();
    let html1 = render_html_with_mode(&nodes, ExportMode::Evolog);
    let html2 = render_html_with_mode(&nodes, ExportMode::Evolog);
    assert_eq!(html1, html2, "evolog HTML output must be deterministic");

    assert!(html1.contains("<title>Ordinality Evolution DAG Viewer</title>"));
    assert!(html1.contains("<h1 class=\"brand-title\">Ordinality Evolution DAG Viewer</h1>"));
    assert!(html1.contains("\"mode\":\"evolog\""));
    assert!(html1.contains("\"opType\":\"rescue\",\"opTag\":\"rescue\""));
    assert!(html1.contains("\"opType\":\"run closed\",\"opTag\":\"run closed\""));
    assert!(html1.contains("\"opType\":null,\"opTag\":null"));
    assert!(html1.contains(
        "\"files\":[{\"path\":\"src/lib.rs\",\"status\":\"M\",\"stat\":\"+5 -2\"},{\"path\":\"assets/logo.bin\",\"status\":\"A\",\"stat\":\"Bin\"}],\"filesOverflow\":4"
    ));
    assert!(html1.contains(
        "\"files\":[{\"path\":\"src/lib.rs\",\"status\":\"M\",\"stat\":null}],\"filesOverflow\":0"
    ));

    // Evolog detail labels and badges.
    assert!(html1.contains("addKv(detailBody, 'Predecessors'"));
    assert!(html1.contains("Initial revision (no displayed predecessors)"));
    assert!(html1.contains("addKv(detailBody, 'Successors'"));
    assert!(html1.contains("Latest revision (no displayed successors)"));
    assert!(html1.contains(".badge.op-type"));
    assert!(html1.contains(".badge.op-tag"));
    assert!(
        html1.contains("if (node.opType) badges.appendChild(makeBadge(node.opType, 'op-type'));")
    );
    assert!(html1.contains("if (node.opTag) badges.appendChild(makeBadge(node.opTag, 'op-tag'));"));

    // Flat token and offline guarantees still hold.
    assert!(!html1.contains("rgba("));
    assert!(!html1.contains("box-shadow:"));
    assert!(!html1.contains("linear-gradient("));
    assert!(!html1.contains("radial-gradient("));
    assert!(!html1.contains("<script src="));
    assert!(!html1.contains("https://"));
}

#[test]
fn evolog_html_escapes_adversarial_op_metadata_and_keeps_log_mode_invariant() {
    let nodes = vec![ExportNode {
        id: id(b"adv-evo"),
        parents: vec![],
        change_prefix: "kkkkkkkk".to_owned(),
        rev_prefix: "ffffffffffff".to_owned(),
        description: escape(b"desc"),
        signer: "you 1234567890ab".to_owned(),
        timestamp: "2025-06-15T12:00:00Z".to_owned(),
        branches: vec![],
        tags: vec![],
        remotes: vec![],
        run_id: None,
        kind: NodeKind::Regular,
        has_conflict: false,
        files: vec![],
        files_overflow: 0,
        op_type: Some("</script><img src=x>".to_owned()),
        op_tag: Some("tag&<script>".to_owned()),
    }];
    let html = render_html_with_mode(&nodes, ExportMode::Evolog);
    assert_eq!(html.matches("</script>").count(), 2, "{html}");
    assert!(html.contains("\\u003c/script\\u003e\\u003cimg src=x\\u003e"));
    assert!(html.contains("tag\\u0026\\u003cscript\\u003e"));

    let log_html = render_html_with_mode(&[], ExportMode::Log);
    assert!(log_html.contains("<title>Ordinality DAG Viewer</title>"));
    assert!(log_html.contains("<h1 class=\"brand-title\">Ordinality DAG Viewer</h1>"));
    assert!(!log_html.contains("Ordinality Evolution DAG Viewer"));
}
