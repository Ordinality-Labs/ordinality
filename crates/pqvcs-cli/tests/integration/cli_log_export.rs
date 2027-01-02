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

#[test]
fn log_export_html_inline_patches_root_binary_stat_and_default_omission() {
    let mut b = Built::new("log-export-html-patch", Profile::Default, true);
    let blob_root_txt = b.put(&Blob {
        content: b"alpha <1>\nbeta & 2\n".to_vec(),
    });
    let blob_mod_txt = b.put(&Blob {
        content: b"alpha <1>\nbeta & updated\n".to_vec(),
    });
    let blob_bin_v1 = b.put(&Blob {
        content: vec![0x00, 0x01, 0x02, 0xff, 0xfe],
    });
    let blob_bin_v2 = b.put(&Blob {
        content: vec![0x00, 0x01, 0x03, 0xee, 0xdd],
    });

    let t_root = b.tree(&[
        (b"bin.dat", EntryKind::File, &blob_bin_v1),
        (b"notes.txt", EntryKind::File, &blob_root_txt),
    ]);
    let t_mod = b.tree(&[
        (b"bin.dat", EntryKind::File, &blob_bin_v2),
        (b"notes.txt", EntryKind::File, &blob_mod_txt),
    ]);

    let r0 = make_change(&b, Vec::new(), &t_root, b"root commit", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);

    let r1 = make_change(
        &b,
        vec![r0.clone()],
        &t_mod,
        b"edit text and bin",
        T0 + 1000,
    );
    let v = View::new(r1.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
    b.record_view(
        By::You,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&r1),
        None,
    );

    let ord = b.finish();

    // Default output without -p omits "patch" completely.
    let html_default = text(&ok(ord.run_in_process(["log", "--all", "--format=html"])));
    assert!(
        !html_default.contains("\"patch\":"),
        "default HTML export without -p must omit patch field: {html_default}"
    );

    // `-p` embeds unified patches for root commit and modified files, with script-safe JSON escaping.
    let html_patch = text(&ok(ord.run_in_process([
        "log",
        "--all",
        "--format=html",
        "-p",
    ])));
    assert!(
        html_patch.contains("\"path\":\"notes.txt\",\"status\":\"A\",\"stat\":null,\"patch\":"),
        "root commit added file must embed patch with stat:null: {html_patch}"
    );
    assert!(
        html_patch.contains("--- /dev/null\\n+++ b/notes.txt\\n"),
        "root commit patch must diff against /dev/null: {html_patch}"
    );
    assert!(
        html_patch.contains("+alpha \\u003c1\\u003e\\n+beta \\u0026 2\\n"),
        "patch JSON must escape <, >, and & safely: {html_patch}"
    );
    assert!(
        html_patch.contains("\"path\":\"notes.txt\",\"status\":\"M\",\"stat\":null,\"patch\":"),
        "modified text file must embed patch: {html_patch}"
    );
    assert!(
        html_patch.contains("-beta \\u0026 2\\n+beta \\u0026 updated\\n"),
        "modified text patch must contain unified diff hunk: {html_patch}"
    );
    assert!(
        html_patch.contains("Binary files /dev/null and b/bin.dat differ"),
        "root binary file must emit safe binary marker: {html_patch}"
    );
    assert!(
        html_patch.contains("Binary files a/bin.dat and b/bin.dat differ"),
        "modified binary file must emit safe binary marker: {html_patch}"
    );
    assert!(
        !html_patch.contains('\0'),
        "HTML export must never embed raw NUL bytes from binary files"
    );

    // `--stat -p` embeds both diffstat summaries and unified patches.
    let html_stat_patch = text(&ok(ord.run_in_process([
        "log",
        "--all",
        "--format=html",
        "--stat",
        "-p",
    ])));
    assert!(
        html_stat_patch
            .contains("\"path\":\"notes.txt\",\"status\":\"A\",\"stat\":\"+2 -0\",\"patch\":"),
        "HTML --stat -p must include added stat and patch: {html_stat_patch}"
    );
    assert!(
        html_stat_patch
            .contains("\"path\":\"notes.txt\",\"status\":\"M\",\"stat\":\"+1 -1\",\"patch\":"),
        "HTML --stat -p must include modified stat and patch: {html_stat_patch}"
    );
    assert!(
        html_stat_patch
            .contains("\"path\":\"bin.dat\",\"status\":\"M\",\"stat\":\"Bin\",\"patch\":"),
        "HTML --stat -p must include Bin stat and binary patch marker: {html_stat_patch}"
    );
}

#[test]
fn log_export_html_patch_truncation_overflow_and_whitespace() {
    let mut b = Built::new("log-export-html-bounds", Profile::Default, true);

    // 1. Large file (> 16 KiB) with multi-byte UTF-8 characters to verify bounded truncation.
    let mut large_content = String::new();
    for i in 0..450 {
        large_content.push_str(&format!(
            "line-{i:04}-payload-é-0123456789abcdef0123456789\n"
        ));
    }
    let blob_large = b.put(&Blob {
        content: large_content.into_bytes(),
    });
    let blob_ws_v1 = b.put(&Blob {
        content: b"hello world\n".to_vec(),
    });
    let blob_ws_v2 = b.put(&Blob {
        content: b"hello    world\n".to_vec(),
    });

    let t0 = b.tree(&[
        (b"big.txt", EntryKind::File, &blob_large),
        (b"ws.txt", EntryKind::File, &blob_ws_v1),
    ]);
    let r0 = make_change(&b, Vec::new(), &t0, b"large root", T0);
    b.record(By::You, op_type::INIT, &r0, std::slice::from_ref(&r0), None);

    // 2. Pure-whitespace modification in r1 (should be suppressed with `-w -p`).
    let t1 = b.tree(&[
        (b"big.txt", EntryKind::File, &blob_large),
        (b"ws.txt", EntryKind::File, &blob_ws_v2),
    ]);
    let r1 = make_change(&b, vec![r0.clone()], &t1, b"whitespace only", T0 + 1000);
    b.record(
        By::You,
        op_type::SNAPSHOT,
        &r1,
        std::slice::from_ref(&r1),
        None,
    );

    // 3. Revision with 53 changed files (> MAX_EXPORT_FILES_PER_REV = 50) to verify capping.
    let blob_small = b.put(&Blob {
        content: b"small\n".to_vec(),
    });
    let names: Vec<Vec<u8>> = (0..53)
        .map(|i| format!("many_f{i:02}.txt").into_bytes())
        .collect();
    let entries: Vec<(&[u8], EntryKind, &ObjectId)> = names
        .iter()
        .map(|n| (n.as_slice(), EntryKind::File, &blob_small))
        .collect();
    let t2 = b.tree(&entries);
    let r2 = make_change(&b, vec![r1.clone()], &t2, b"many files", T0 + 2000);
    let v = View::new(r2.clone(), vec![(b"main".to_vec(), r2.clone())]).unwrap();
    b.record_view(
        By::You,
        op_type::SNAPSHOT,
        &v,
        std::slice::from_ref(&r2),
        None,
    );

    let ord = b.finish();

    let html = text(&ok(ord.run_in_process([
        "log",
        "--all",
        "--format=html",
        "-p",
        "-w",
    ])));
    assert!(
        html.contains("... (patch truncated)"),
        "patches over 16 KiB must be truncated with notice: {html}"
    );
    assert!(
        html.contains("\"filesOverflow\":5"),
        "revision changing 55 entries (2 deleted + 53 added) must retain 50 and report 5 overflow: {html}"
    );
    assert!(
        html.contains("\"description\":\"whitespace only\"")
            && html.contains("\"files\":[],\"filesOverflow\":0"),
        "pure-whitespace edit with -w -p must not emit empty patch or unchanged entry: {html}"
    );
}
