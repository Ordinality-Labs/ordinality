//! Integration tests for `ord log --format={dot,mermaid,html}` agent run clusters
//! and self-contained HTML DAG viewer output.

use crate::in_process_runner::OrdHarnessInProcessExt;
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{Built, By};
use pqvcs_cli_test_support::{ok_output as ok, stdout as text};

const T0: u64 = 1_750_000_000_000;

fn make_change(
    b: &Built,
    parents: Vec<ObjectId>,
    tree: &ObjectId,
    desc: &[u8],
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: vec![],
        tree: tree.clone(),
        description: desc.to_vec(),
        time,
    };
    b.repo.store().put(&change.encode().unwrap()).unwrap()
}

#[test]
fn log_export_dot_mermaid_html_clusters_and_empty_state() {
    let mut b = Built::new("log-export-html", Profile::Default, true);
    let blob_root = b.put(&Blob {
        content: b"root\n".to_vec(),
    });
    let blob_agent = b.put(&Blob {
        content: b"agent\n".to_vec(),
    });

    let t_root = b.tree(&[(b"f", EntryKind::File, &blob_root)]);
    let t_agent = b.tree(&[(b"f", EntryKind::File, &blob_agent)]);

    let r0 = make_change(&b, Vec::new(), &t_root, b"root", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);

    let run = b.agent([0xd4; 16], b"local:agent");
    b.record(run, op_type::RUN_START, &r0, &[], None);
    let a1 = make_change(
        &b,
        vec![r0.clone()],
        &t_agent,
        b"agent <edit> & fix",
        T0 + 1000,
    );
    b.record(run, op_type::SNAPSHOT, &a1, std::slice::from_ref(&a1), None);
    b.record(run, op_type::RUN_END, &a1, &[], None);

    let wc = make_change(&b, vec![a1.clone()], &t_agent, b"wc follow-up", T0 + 2000);
    let v = View::new(wc.clone(), vec![(b"main".to_vec(), wc.clone())]).unwrap();
    b.record_view(
        By::You,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&wc),
        None,
    );

    let ord = b.finish();

    // DOT includes agent run cluster and matches `--no-graph` output.
    let dot = text(&ok(ord.run_in_process(["log", "--all", "--format=dot"])));
    assert!(dot.contains("subgraph cluster_run_"), "{dot}");
    assert!(!dot.contains('\x1b'), "{dot}");
    assert_eq!(
        text(&ok(ord.run_in_process([
            "log",
            "--all",
            "--no-graph",
            "--format=dot"
        ]))),
        dot
    );

    // Mermaid includes agent run cluster subgraph.
    let mermaid = text(&ok(ord.run_in_process([
        "log",
        "--all",
        "--format=mermaid",
    ])));
    assert!(mermaid.contains("subgraph run_"), "{mermaid}");
    assert!(!mermaid.contains('\x1b'), "{mermaid}");

    // HTML emits a self-contained DAG viewer with run clusters, provenance, and escaped descriptions.
    let html = text(&ok(ord.run_in_process(["log", "--all", "--format=html"])));
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(html.contains("<svg id=\"dag-svg\""), "{html}");
    assert!(html.contains("class=\"run-cluster\""), "{html}");
    assert!(html.contains("agent &lt;edit&gt; &amp; fix"), "{html}");
    assert!(html.contains("id=\"run-filter\""), "{html}");
    assert!(html.contains("id=\"match-count\""), "{html}");
    assert!(html.contains("id=\"theme-toggle\""), "{html}");
    assert!(html.contains("id=\"help-toggle\""), "{html}");
    assert!(html.contains("id=\"shortcut-guide\""), "{html}");
    assert!(html.contains("id=\"detail-panel\""), "{html}");
    assert!(
        html.contains("\"files\":[{\"path\":\"f\",\"status\":\"A\",\"stat\":null}]"),
        "default HTML export must embed root added file without --stat: {html}"
    );
    assert!(
        html.contains("\"files\":[{\"path\":\"f\",\"status\":\"M\",\"stat\":null}]"),
        "default HTML export must embed modified file without --stat: {html}"
    );
    assert!(html.contains("\"children\":[{"), "{html}");
    assert!(html.contains("\"signer\":\"you "), "{html}");
    assert!(html.contains("local:agent\""), "{html}");
    assert!(
        html.contains("\"timestamp\":\"2025-06-15T15:06:40Z\""),
        "{html}"
    );
    assert!(!html.contains("<script src="), "{html}");
    assert!(!html.contains('\x1b'), "{html}");
    assert_eq!(
        text(&ok(ord.run_in_process([
            "log",
            "--all",
            "--no-graph",
            "--format=html"
        ]))),
        html
    );

    // Passing --stat enriches embedded changed files with line stat summaries.
    let html_stat = text(&ok(ord.run_in_process([
        "log",
        "--all",
        "--format=html",
        "--stat",
    ])));
    assert!(
        html_stat.contains("\"files\":[{\"path\":\"f\",\"status\":\"A\",\"stat\":\"+1 -0\"}]"),
        "HTML --stat must include added line counts: {html_stat}"
    );
    assert!(
        html_stat.contains("\"files\":[{\"path\":\"f\",\"status\":\"M\",\"stat\":\"+1 -1\"}]"),
        "HTML --stat must include modified line counts: {html_stat}"
    );

    // Empty-state HTML renders cleanly when zero revisions match.
    let empty_html = text(&ok(ord.run_in_process([
        "log",
        "--all",
        "--grep=no_such_revision_match",
        "--format=html",
    ])));
    assert!(empty_html.starts_with("<!DOCTYPE html>"), "{empty_html}");
    assert!(
        empty_html.contains("No revisions to display"),
        "{empty_html}"
    );
}
