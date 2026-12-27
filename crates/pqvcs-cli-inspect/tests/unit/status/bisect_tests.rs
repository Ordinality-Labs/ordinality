use pqvcs_cli_core::ops::test_support::fixture;
use pqvcs_cli_inspect::commands::status::{
    bisect, revision_full, revision_prefix, status_json, status_render, StatusReport,
};
use pqvcs_cli_runtime::term::Style;
use pqvcs_kernel::hash::ObjectId;

#[test]
fn status_renders_bisect_banner_and_json_fields() {
    let f = fixture();
    let alg = f.repo.config().hash;
    let orig = ObjectId::of_encoded(alg, b"orig-rev");
    let bad = ObjectId::of_encoded(alg, b"bad-rev");
    let cand = ObjectId::of_encoded(alg, b"cand-rev");
    let culprit = ObjectId::of_encoded(alg, b"culprit-rev");
    let tree = ObjectId::of_encoded(alg, b"checked-out-tree");

    let base_report = |bisect: Option<bisect::BisectStatus>| StatusReport {
        working_copy: "ord-change:abcd1234ef567890".to_owned(),
        working_copy_prefix: "ord-chan".to_owned(),
        parent: Some(revision_full(&orig)),
        parent_prefix: Some(revision_prefix(&orig)),
        git: None,
        bisect,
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

    // Inactive bisect emits `"bisect":null` and no bisect banner.
    let inactive = base_report(None);
    let inactive_text = status_render::render_status_text(&inactive, Style::plain());
    assert!(!inactive_text.contains("bisect:"), "{inactive_text}");
    let inactive_json = status_json::render_status_json(&inactive);
    assert!(inactive_json.contains("\"bisect\":null"), "{inactive_json}");

    // Active in-progress bisect renders candidate + original + reset hint and JSON object.
    let in_progress = base_report(Some(bisect::BisectStatus {
        state: "in_progress",
        original_revision: revision_full(&orig),
        original_revision_prefix: revision_prefix(&orig),
        checked_out_tree: tree.clone(),
        bad: revision_full(&bad),
        bad_prefix: revision_prefix(&bad),
        good_count: 1,
        skipped_count: 0,
        steps_count: 2,
        current: Some(revision_full(&cand)),
        current_prefix: Some(revision_prefix(&cand)),
        culprit: None,
        culprit_prefix: None,
    }));
    let text = status_render::render_status_text(&in_progress, Style::plain());
    assert!(
        text.contains(&format!(
            "bisect: in progress (testing {}, original {})",
            revision_prefix(&cand),
            revision_prefix(&orig)
        )),
        "{text}"
    );
    assert!(text.contains("ord bisect status"), "{text}");
    assert!(text.contains("ord bisect reset"), "{text}");
    let json = status_json::render_status_json(&in_progress);
    assert!(
        json.contains("\"bisect\":{\"state\":\"in_progress\""),
        "{json}"
    );
    assert!(
        json.contains(&format!("\"current\":\"{}\"", revision_full(&cand))),
        "{json}"
    );
    assert!(json.contains("\"culprit\":null"), "{json}");
    assert!(json.contains("\"steps_count\":2"), "{json}");

    // Isolated culprit renders culprit banner and JSON fields.
    let isolated = base_report(Some(bisect::BisectStatus {
        state: "isolated",
        original_revision: revision_full(&orig),
        original_revision_prefix: revision_prefix(&orig),
        checked_out_tree: tree,
        bad: revision_full(&bad),
        bad_prefix: revision_prefix(&bad),
        good_count: 2,
        skipped_count: 1,
        steps_count: 3,
        current: None,
        current_prefix: None,
        culprit: Some(revision_full(&culprit)),
        culprit_prefix: Some(revision_prefix(&culprit)),
    }));
    let iso_text = status_render::render_status_text(&isolated, Style::plain());
    assert!(
        iso_text.contains(&format!(
            "bisect: culprit isolated (culprit {}, original {})",
            revision_prefix(&culprit),
            revision_prefix(&orig)
        )),
        "{iso_text}"
    );
    let iso_json = status_json::render_status_json(&isolated);
    assert!(
        iso_json.contains("\"bisect\":{\"state\":\"isolated\""),
        "{iso_json}"
    );
    assert!(
        iso_json.contains(&format!("\"culprit\":\"{}\"", revision_full(&culprit))),
        "{iso_json}"
    );
    assert!(iso_json.contains("\"current\":null"), "{iso_json}");
}
