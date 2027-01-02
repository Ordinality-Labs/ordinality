//! Unit tests for operation timeline DOT and Mermaid exporters.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::record::op_type;

use super::{
    build_op_run_clusters, render_dot, render_mermaid, second_input_relationship,
    ExportBranchDelta, ExportOp, ExportOpRevision, OpActorKind,
};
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
    let op_id = oid(format!("op-{position}-{op_prefix}").as_bytes());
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
fn empty_ops_render_valid_dot_and_mermaid() {
    let dot = render_dot(&[]);
    assert_eq!(dot, "digraph ord_op_log {\n  rankdir=TB;\n}\n");

    let mermaid = render_mermaid(&[]);
    assert_eq!(mermaid, "flowchart TD\n");
}

#[test]
fn dot_and_mermaid_render_spine_agent_clusters_and_second_input_edges() {
    let mut op0 = sample_op(0, "aaaa1111", "save", OpActorKind::Agent);
    op0.agent_run = Some("deadbeef00000000deadbeef00000000".to_owned());
    op0.agent_run_prefix = Some("deadbeef".to_owned());
    op0.workload = Some("local:coder".to_owned());
    op0.undone = true;
    op0.created.push(ExportOpRevision {
        change_prefix: "xqxyoqxz".to_owned(),
        rev_prefix: "11223344".to_owned(),
        description: "add helper".to_owned(),
    });

    let mut op1 = sample_op(1, "bbbb2222", "undo", OpActorKind::Human);
    op1.second_input_id = Some(op0.op_id.clone());
    op1.second_input_full = Some(op0.op_id_full.clone());
    op1.second_input_prefix = Some(op0.op_prefix.clone());
    op1.second_input_label = Some(second_input_relationship(op_type::UNDO));

    let mut op2 = sample_op(2, "cccc3333", "op restore", OpActorKind::Human);
    op2.second_input_id = Some(op0.op_id.clone());
    op2.second_input_full = Some(op0.op_id_full.clone());
    op2.second_input_prefix = Some(op0.op_prefix.clone());
    op2.second_input_label = Some(second_input_relationship(op_type::OP_RESTORE));

    // Newest-first display order.
    let ops = vec![op2, op1, op0];

    let clusters = build_op_run_clusters(&ops);
    assert_eq!(clusters.len(), 1);
    assert_eq!(
        clusters.first().map(|c| c.run_prefix.as_str()),
        Some("deadbeef")
    );

    let dot = render_dot(&ops);
    assert!(dot.contains("subgraph cluster_run_deadbeef {"), "{dot}");
    assert!(dot.contains("[undone]"), "{dot}");
    assert!(dot.contains("op_cccc3333 -> op_bbbb2222;"), "{dot}");
    assert!(dot.contains("op_bbbb2222 -> op_aaaa1111;"), "{dot}");
    assert!(
        dot.contains("op_bbbb2222 -> op_aaaa1111 [style=dashed, label=\"undo target\""),
        "{dot}"
    );
    assert!(
        dot.contains("op_cccc3333 -> op_aaaa1111 [style=dashed, label=\"restored op\""),
        "{dot}"
    );

    let mermaid = render_mermaid(&ops);
    assert!(
        mermaid.contains("subgraph run_deadbeef [\"Agent run deadbeef\"]"),
        "{mermaid}"
    );
    assert!(mermaid.contains("op_cccc3333 --> op_bbbb2222"), "{mermaid}");
    assert!(
        mermaid.contains("op_bbbb2222 -. \"undo target\" .-> op_aaaa1111"),
        "{mermaid}"
    );
    assert!(
        mermaid.contains("op_cccc3333 -. \"restored op\" .-> op_aaaa1111"),
        "{mermaid}"
    );
    assert!(mermaid.contains("class op_aaaa1111 opUndone"), "{mermaid}");
}

#[test]
fn second_input_relationship_labels_match_op_types() {
    assert_eq!(second_input_relationship(op_type::UNDO), "undo target");
    assert_eq!(
        second_input_relationship(op_type::UNDO_SELECTIVE),
        "undo target"
    );
    assert_eq!(
        second_input_relationship(op_type::OP_RESTORE),
        "restored op"
    );
    assert_eq!(second_input_relationship(op_type::UNDO_RUN), "run start");
    assert_eq!(second_input_relationship(op_type::RUN_CLOSED), "run start");
    assert_eq!(second_input_relationship(op_type::SAVE), "target");
}

#[test]
fn dot_and_mermaid_escape_untrusted_injection_payloads() {
    let mut op = sample_op(0, "dead0001", "branch", OpActorKind::Human);
    op.signer = escape(b"alice \"]; evil -> node [label=\"x");
    op.branch_deltas.push(ExportBranchDelta {
        name: escape(b"feat/<script>alert(1)</script>\"];"),
        kind: "added",
        before: None,
        after: Some("12345678".to_owned()),
    });

    let dot = render_dot(&[op.clone()]);
    assert!(
        !dot.contains("alice \"];"),
        "unescaped quote breakout in DOT: {dot}"
    );
    assert!(
        dot.contains("\\\"];"),
        "quotes must be escaped in DOT: {dot}"
    );

    let mermaid = render_mermaid(&[op]);
    assert!(
        !mermaid.contains("<script>"),
        "raw HTML tag must be escaped in Mermaid: {mermaid}"
    );
}
