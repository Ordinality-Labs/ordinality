//! Unit tests for paused interactive rebase banner and JSON output in `ord status`.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{rebase, revision_full, revision_prefix, status_json, status_render, StatusReport};
use crate::term::Style;

fn render_status_json(report: &StatusReport) -> String {
    let mut buf = Vec::new();
    status_json::write_status_json(&mut buf, report).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn status_renders_paused_rebase_banner_and_json_fields() {
    let head = ObjectId::of_encoded(HashAlgorithm::Sha384, b"rebase-head");
    let orig_view = ObjectId::of_encoded(HashAlgorithm::Sha384, b"orig-view");

    let base_report = |rebase_status: Option<rebase::RebaseStatus>| StatusReport {
        branch: None,
        working_copy: "ord-change:abcd1234ef567890".to_owned(),
        working_copy_prefix: "ord-chan".to_owned(),
        working_copy_description: Vec::new(),
        parent: Some(revision_full(&head)),
        parent_prefix: Some(revision_prefix(&head)),
        parent_description: Some(Vec::new()),
        git: None,
        bisect: None,
        rebase: rebase_status,
        changes: vec![],
        conflicts: vec![],
        unmaterialized: vec![],
        pending: vec![],
        too_large: vec![],
        submodules: vec![],
        lfs_missing: vec![],
        rescues: vec![],
        portability: vec![],
        warnings: vec![],
    };

    // Inactive rebase emits `"rebase":null` and no rebase banner.
    let inactive = base_report(None);
    let inactive_text = status_render::render_status_text(&inactive, Style::plain());
    assert!(!inactive_text.contains("rebase:"), "{inactive_text}");
    let inactive_json = render_status_json(&inactive);
    assert!(inactive_json.contains("\"rebase\":null"), "{inactive_json}");

    // Active paused rebase renders head, remaining count, continue/abort hint, and JSON object.
    let active = base_report(Some(rebase::RebaseStatus {
        state: "paused",
        current_head: revision_full(&head),
        current_head_prefix: revision_prefix(&head),
        original_view: revision_full(&orig_view),
        original_view_prefix: revision_prefix(&orig_view),
        remaining_steps: 2,
    }));
    let text = status_render::render_status_text(&active, Style::plain());
    assert!(
        text.contains(&format!(
            "rebase: paused (head {}, 2 remaining steps)",
            revision_prefix(&head)
        )),
        "{text}"
    );
    assert!(text.contains("ord rebase --continue"), "{text}");
    assert!(text.contains("ord rebase --abort"), "{text}");

    let json = render_status_json(&active);
    assert!(json.contains("\"rebase\":{\"state\":\"paused\""), "{json}");
    assert!(
        json.contains(&format!("\"current_head\":\"{}\"", revision_full(&head))),
        "{json}"
    );
    assert!(json.contains("\"remaining_steps\":2"), "{json}");
    assert!(
        json.contains("\"continue_command\":\"ord rebase --continue\""),
        "{json}"
    );
    assert!(
        json.contains("\"abort_command\":\"ord rebase --abort\""),
        "{json}"
    );
}
