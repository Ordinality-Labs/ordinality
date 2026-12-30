//! Unit tests for stack status check summaries, stack merge `--upto` slicing,
//! fail-closed preflight gating, and proof block detection.

use super::proof::has_proof_block;
use super::stack_merge::{
    preflight_blockers, preflight_blockers_with_options, resolve_upto_index, PreflightOptions,
    StackMergeNode,
};
use super::stack_status::CheckBucketSummary;
use crate::forge::{ChangeRequestView, CheckStatus, ReviewFeedback};

fn sample_view(number: u64, state: &str, is_draft: bool) -> ChangeRequestView {
    ChangeRequestView {
        number,
        title: format!("PR #{number}"),
        state: state.to_owned(),
        author: "alice".to_owned(),
        base_ref: "main".to_owned(),
        head_ref: format!("feat/{number}"),
        head_oid: "abcd1234".to_owned(),
        url: format!("https://github.com/acme/widgets/pull/{number}"),
        body: String::new(),
        is_draft,
    }
}

fn check(name: &str, bucket: &str) -> CheckStatus {
    CheckStatus {
        name: name.to_owned(),
        state: bucket.to_ascii_uppercase(),
        bucket: bucket.to_owned(),
        url: String::new(),
        job_id: None,
        run_id: None,
        required: None,
    }
}

#[test]
fn summarizes_ci_check_buckets_and_blocking_state() {
    let empty = CheckBucketSummary::from_checks(&[]);
    assert_eq!(empty.overall_status(), "none");
    assert!(!empty.has_blocking_checks());

    let passing =
        CheckBucketSummary::from_checks(&[check("ci/build", "pass"), check("ci/lint", "skipping")]);
    assert_eq!(passing.overall_status(), "pass");
    assert!(!passing.has_blocking_checks());
    assert_eq!(passing.pass, 1);
    assert_eq!(passing.skipping, 1);

    let pending =
        CheckBucketSummary::from_checks(&[check("ci/build", "pass"), check("ci/test", "pending")]);
    assert_eq!(pending.overall_status(), "pending");
    assert!(pending.has_blocking_checks());

    let failing = CheckBucketSummary::from_checks(&[
        check("ci/build", "pass"),
        check("ci/test", "fail"),
        check("ci/lint", "pending"),
    ]);
    assert_eq!(failing.overall_status(), "fail");
    assert!(failing.has_blocking_checks());
}

#[test]
fn resolves_upto_by_branch_name_or_pr_number() {
    let nodes = vec![
        ("feat/one".to_owned(), Some(10)),
        ("feat/two".to_owned(), Some(11)),
        ("feat/three".to_owned(), Some(12)),
    ];
    assert_eq!(resolve_upto_index(&nodes, None).unwrap(), 2);
    assert_eq!(resolve_upto_index(&nodes, Some("feat/two")).unwrap(), 1);
    assert_eq!(resolve_upto_index(&nodes, Some("11")).unwrap(), 1);
    assert_eq!(resolve_upto_index(&nodes, Some("#10")).unwrap(), 0);
    assert!(resolve_upto_index(&nodes, Some("feat/missing")).is_err());
    assert!(resolve_upto_index(&nodes, Some("999")).is_err());
    assert!(resolve_upto_index(&[], None).is_err());
}

#[test]
fn preflight_fails_closed_on_draft_closed_unapproved_and_blocking_ci() {
    let ready = StackMergeNode {
        head_ref: "feat/10".to_owned(),
        base_ref: "main".to_owned(),
        pr: Some(sample_view(10, "OPEN", false)),
        checks: vec![check("ci/test", "pass")],
        reviews: Some(ReviewFeedback {
            review_decision: Some("APPROVED".to_owned()),
            ..ReviewFeedback::default()
        }),
    };
    assert!(preflight_blockers(&ready).is_empty());

    let draft_unapproved_failing = StackMergeNode {
        head_ref: "feat/11".to_owned(),
        base_ref: "feat/10".to_owned(),
        pr: Some(sample_view(11, "OPEN", true)),
        checks: vec![check("ci/test", "fail"), check("ci/lint", "pending")],
        reviews: Some(ReviewFeedback {
            review_decision: Some("CHANGES_REQUESTED".to_owned()),
            ..ReviewFeedback::default()
        }),
    };
    let blockers = preflight_blockers(&draft_unapproved_failing);
    assert_eq!(blockers.len(), 4);
    assert!(blockers.iter().any(|b| b.contains("draft")));
    assert!(blockers.iter().any(|b| b.contains("CHANGES_REQUESTED")));
    assert!(blockers.iter().any(|b| b.contains("failing CI checks")));
    assert!(blockers.iter().any(|b| b.contains("pending CI checks")));

    let closed = StackMergeNode {
        head_ref: "feat/12".to_owned(),
        base_ref: "feat/11".to_owned(),
        pr: Some(sample_view(12, "CLOSED", false)),
        checks: Vec::new(),
        reviews: Some(ReviewFeedback {
            review_decision: Some("APPROVED".to_owned()),
            ..ReviewFeedback::default()
        }),
    };
    assert!(preflight_blockers(&closed)
        .iter()
        .any(|b| b.contains("CLOSED")));

    let missing_pr = StackMergeNode {
        head_ref: "feat/13".to_owned(),
        base_ref: "feat/12".to_owned(),
        pr: None,
        checks: Vec::new(),
        reviews: None,
    };
    assert!(preflight_blockers(&missing_pr)
        .iter()
        .any(|b| b.contains("no linked pull/merge request")));
}

#[test]
fn preflight_fails_closed_when_checks_or_reviews_unsupported_unless_skipped() {
    let node = StackMergeNode {
        head_ref: "feat/14".to_owned(),
        base_ref: "main".to_owned(),
        pr: Some(sample_view(14, "OPEN", false)),
        checks: Vec::new(),
        reviews: None,
    };

    let default_blockers = preflight_blockers_with_options(
        &node,
        PreflightOptions {
            checks_supported: false,
            reviews_supported: false,
            skip_checks: false,
            skip_reviews: false,
        },
    );
    assert_eq!(default_blockers.len(), 2);
    assert!(default_blockers.iter().any(
        |b| b.contains("CI check verification is not supported") && b.contains("--skip-checks")
    ));
    assert!(default_blockers.iter().any(|b| b
        .contains("review approval verification is not supported")
        && b.contains("--skip-reviews")));

    let skip_checks_only = preflight_blockers_with_options(
        &node,
        PreflightOptions {
            checks_supported: false,
            reviews_supported: false,
            skip_checks: true,
            skip_reviews: false,
        },
    );
    assert_eq!(skip_checks_only.len(), 1);
    assert!(skip_checks_only
        .iter()
        .any(|b| b.contains("--skip-reviews")));

    let skip_both = preflight_blockers_with_options(
        &node,
        PreflightOptions {
            checks_supported: false,
            reviews_supported: false,
            skip_checks: true,
            skip_reviews: true,
        },
    );
    assert!(skip_both.is_empty());

    // Even when reviews are supported and approved, unsupported checks still block without --skip-checks.
    let approved_without_checks = StackMergeNode {
        reviews: Some(ReviewFeedback {
            review_decision: Some("APPROVED".to_owned()),
            ..ReviewFeedback::default()
        }),
        ..node
    };
    let check_only_blocker = preflight_blockers_with_options(
        &approved_without_checks,
        PreflightOptions {
            checks_supported: false,
            reviews_supported: true,
            skip_checks: false,
            skip_reviews: false,
        },
    );
    assert_eq!(check_only_blocker.len(), 1);
    assert!(check_only_blocker
        .iter()
        .any(|b| b.contains("--skip-checks")));
    assert!(preflight_blockers_with_options(
        &approved_without_checks,
        PreflightOptions {
            checks_supported: false,
            reviews_supported: true,
            skip_checks: true,
            skip_reviews: false,
        },
    )
    .is_empty());
}

#[test]
fn detects_marker_and_legacy_proof_blocks() {
    assert!(!has_proof_block("Regular description without proof"));
    assert!(has_proof_block(
        "Desc\n\n<!-- ord-proof:begin -->\nbody\n<!-- ord-proof:end -->"
    ));
    assert!(has_proof_block(
        "Desc\n\n---\nOrdinality Proof Receipt (.ocp)\nStatus: verified offline"
    ));
}
