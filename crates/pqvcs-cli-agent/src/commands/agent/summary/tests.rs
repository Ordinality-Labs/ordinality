use std::path::PathBuf;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{render_stderr_summary, RunSummary};
use crate::commands::agent::RunStatus;

fn sample_summary(status: RunStatus, exit_code: Option<i32>) -> RunSummary {
    let alg = HashAlgorithm::default();
    RunSummary {
        run_id: "ab448baf0123456789abcdef01234567".to_owned(),
        workload: Some(b"local:agent".to_vec()),
        status,
        started_at: 1_700_000_000_000,
        ended_at: (status == RunStatus::Ended).then_some(1_700_000_002_000),
        duration_secs: (status == RunStatus::Ended).then_some(2),
        start_op: ObjectId::of_encoded(alg, b"start"),
        end_op: (status == RunStatus::Ended).then(|| ObjectId::of_encoded(alg, b"end")),
        operations: 2,
        undone: false,
        description: None,
        command: Some(vec!["echo".to_owned(), "hi".to_owned()]),
        exit_code,
        sandbox_mode: Some("off".to_owned()),
        sandbox_backend: Some("none".to_owned()),
        network_policy: Some("off".to_owned()),
    }
}

#[test]
fn render_stderr_summary_for_normal_and_failed_runs() {
    let ok_summary = sample_summary(RunStatus::Ended, Some(0));
    let rendered = render_stderr_summary(
        &ok_summary,
        "ab448baf",
        "ord agent show ab448baf",
        "ord agent diff ab448baf",
        "ord undo --run ab448baf",
        None,
        None,
        crate::term::Style::plain(),
    );
    assert!(rendered.contains("agent run ab448baf (ended)"));
    assert!(rendered.contains("ord agent show ab448baf"));
    assert!(rendered.contains("ord agent diff ab448baf"));
    assert!(rendered.contains("ord undo --run ab448baf"));
    assert!(!rendered.contains("promote:"));

    let fail_summary = sample_summary(RunStatus::Ended, Some(7));
    let fail_rendered = render_stderr_summary(
        &fail_summary,
        "ab448baf",
        "ord agent show ab448baf",
        "ord agent diff ab448baf",
        "ord undo --run ab448baf",
        None,
        None,
        crate::term::Style::plain(),
    );
    assert!(fail_rendered.contains("agent run ab448baf (failed(7))"));
}

#[test]
fn render_stderr_summary_includes_promote_for_isolated_runs() {
    let summary = sample_summary(RunStatus::Ended, Some(0));
    let isolated = (
        "agent-ab448baf".to_owned(),
        PathBuf::from("/tmp/repo/.ord/agent-workspaces/agent-ab448baf"),
    );
    let rendered = render_stderr_summary(
        &summary,
        "ab448baf",
        "ord agent show ab448baf",
        "ord agent diff ab448baf",
        "ord undo --run ab448baf",
        Some("ord agent promote ab448baf"),
        Some(&isolated),
        crate::term::Style::plain(),
    );
    assert!(rendered.contains("workspace: agent-ab448baf"));
    assert!(rendered.contains("promote: ord agent promote ab448baf"));
}
