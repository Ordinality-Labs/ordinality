//! Unit tests for `ord pr review` CLI argument parsing, `--comments-file` JSON parsing,
//! validation guardrails, and `--dry-run` human/JSON output.

use clap::{Args as _, Command, FromArgMatches as _};
use pqvcs_cli_runtime::RunContext;

use super::review::{parse_comments_json, parse_inline_comment_spec, resolve_review_inputs};
use super::{review, PrReviewArgs};
use crate::forge::{ReviewAction, ReviewComment};
use crate::term::Presentation;

fn parse_review_args(argv: &[&str]) -> Result<PrReviewArgs, clap::Error> {
    let cmd = PrReviewArgs::augment_args(Command::new("review"));
    let mut full = vec!["review"];
    full.extend_from_slice(argv);
    let matches = cmd.try_get_matches_from(full)?;
    PrReviewArgs::from_arg_matches(&matches)
}

#[test]
fn parses_bare_comment_with_body_for_backward_compatibility() {
    let args = parse_review_args(&["42", "--comment", "--body", "Looks good"]).unwrap();
    assert_eq!(args.number, Some(42));
    assert!(args.comment);
    assert!(args.comments.is_empty());
    assert_eq!(args.body.as_deref(), Some("Looks good"));

    let resolved = resolve_review_inputs(&args).unwrap();
    assert_eq!(resolved.action, ReviewAction::Comment);
    assert_eq!(resolved.summary_body.as_deref(), Some("Looks good"));
    assert!(resolved.comments.is_empty());
}

#[test]
fn normalizes_legacy_path_line_with_approve_into_single_comment() {
    let args = parse_review_args(&[
        "42",
        "--approve",
        "--path",
        "src/lib.rs",
        "--line",
        "10",
        "--body",
        "Nit: rename variable",
    ])
    .unwrap();
    let resolved = resolve_review_inputs(&args).unwrap();
    assert_eq!(resolved.action, ReviewAction::Approve);
    assert_eq!(resolved.summary_body, None);
    assert_eq!(
        resolved.comments,
        vec![ReviewComment {
            path: "src/lib.rs".to_owned(),
            line: 10,
            body: "Nit: rename variable".to_owned(),
        }]
    );
}

#[test]
fn preserves_legacy_bare_comment_with_path_and_line() {
    let args = parse_review_args(&[
        "42",
        "--comment",
        "--path",
        "src/lib.rs",
        "--line",
        "10",
        "--body",
        "Nit",
    ])
    .unwrap();
    let resolved = resolve_review_inputs(&args).unwrap();
    assert_eq!(resolved.action, ReviewAction::Comment);
    assert_eq!(resolved.summary_body, None);
    assert_eq!(resolved.comments.len(), 1);
    assert_eq!(resolved.comments[0].path, "src/lib.rs");
    assert_eq!(resolved.comments[0].line, 10);
    assert_eq!(resolved.comments[0].body, "Nit");
}

#[test]
fn parses_repeatable_inline_comments_with_request_changes_and_summary() {
    let args = parse_review_args(&[
        "42",
        "--request-changes",
        "--body",
        "Please address two items",
        "--comment",
        "src/lib.rs:12:Check error path",
        "--comment",
        "src/main.rs:45:Avoid unwrap: handle None",
    ])
    .unwrap();
    assert!(!args.comment);
    assert_eq!(args.comments.len(), 2);

    let resolved = resolve_review_inputs(&args).unwrap();
    assert_eq!(resolved.action, ReviewAction::RequestChanges);
    assert_eq!(
        resolved.summary_body.as_deref(),
        Some("Please address two items")
    );
    assert_eq!(
        resolved.comments,
        vec![
            ReviewComment {
                path: "src/lib.rs".to_owned(),
                line: 12,
                body: "Check error path".to_owned(),
            },
            ReviewComment {
                path: "src/main.rs".to_owned(),
                line: 45,
                body: "Avoid unwrap: handle None".to_owned(),
            },
        ]
    );
}

#[test]
fn parses_comments_file_json_and_combines_with_cli_comments() {
    let file = std::env::temp_dir().join(format!(
        "ord-pr-review-comments-file-{}.json",
        std::process::id()
    ));
    std::fs::write(
        &file,
        r#"[
            {"path": "src/a.rs", "line": 7, "body": "First note"},
            {"path": "src/b.rs", "line": 21, "body": "Second note"}
        ]"#,
    )
    .unwrap();

    let args = parse_review_args(&[
        "42",
        "--approve",
        "--body",
        "LGTM with nits",
        "--comments-file",
        file.to_str().unwrap(),
        "--comment",
        "src/c.rs:99:Third note",
    ])
    .unwrap();
    let resolved = resolve_review_inputs(&args).unwrap();
    let _ = std::fs::remove_file(&file);
    assert_eq!(resolved.action, ReviewAction::Approve);
    assert_eq!(resolved.summary_body.as_deref(), Some("LGTM with nits"));
    assert_eq!(resolved.comments.len(), 3);
    assert_eq!(resolved.comments[0].path, "src/a.rs");
    assert_eq!(resolved.comments[1].line, 21);
    assert_eq!(resolved.comments[2].body, "Third note");
}

#[test]
fn rejects_malformed_inline_specs_and_invalid_comments_json() {
    for bad in [
        "src/lib.rs",
        "src/lib.rs:12",
        "src/lib.rs:abc:body",
        "src/lib.rs:0:body",
        "../escape.rs:10:body",
        "src/lib.rs:10:   ",
    ] {
        assert!(
            parse_inline_comment_spec(bad).is_err(),
            "expected spec '{bad}' to be rejected"
        );
    }

    for bad_json in [
        "not json",
        "{}",
        r#"["not-an-object"]"#,
        r#"[{"line": 1, "body": "x"}]"#,
        r#"[{"path": "a.rs", "body": "x"}]"#,
        r#"[{"path": "a.rs", "line": "1", "body": "x"}]"#,
        r#"[{"path": "a.rs", "line": 0, "body": "x"}]"#,
        r#"[{"path": "a.rs", "line": -2, "body": "x"}]"#,
        r#"[{"path": "a.rs", "line": 5}]"#,
        r#"[{"path": "a.rs", "line": 5, "body": "   "}]"#,
        r#"[{"path": "../bad.rs", "line": 5, "body": "x"}]"#,
    ] {
        assert!(
            parse_comments_json(bad_json).is_err(),
            "expected JSON '{bad_json}' to be rejected"
        );
    }
}

#[test]
fn rejects_conflicting_flag_combinations() {
    // Bare --comment + --approve
    let bare_approve =
        parse_review_args(&["42", "--approve", "--comment", "--body", "hi"]).unwrap();
    let err = resolve_review_inputs(&bare_approve).unwrap_err();
    assert!(err.to_string().contains("bare --comment"), "{err}");

    // Bare --comment + --request-changes
    let bare_rc =
        parse_review_args(&["42", "--request-changes", "--comment", "--body", "hi"]).unwrap();
    assert!(resolve_review_inputs(&bare_rc).is_err());

    // Mixing legacy --path/--line with --comment PATH:LINE:BODY
    let mixed = parse_review_args(&[
        "42",
        "--path",
        "src/a.rs",
        "--line",
        "1",
        "--body",
        "hi",
        "--comment",
        "src/b.rs:2:bye",
    ])
    .unwrap();
    let err = resolve_review_inputs(&mixed).unwrap_err();
    assert!(err.to_string().contains("--path/--line"), "{err}");

    // Mixing legacy --path/--line with --comments-file
    let mixed_file = parse_review_args(&[
        "42",
        "--path",
        "src/a.rs",
        "--line",
        "1",
        "--body",
        "hi",
        "--comments-file",
        "missing.json",
    ])
    .unwrap();
    assert!(resolve_review_inputs(&mixed_file).is_err());

    // Mixing thread actions with --comment or --comments-file
    let thread_comment = parse_review_args(&[
        "42",
        "--reply-to",
        "T1",
        "--body",
        "reply",
        "--comment",
        "src/a.rs:1:inline",
    ])
    .unwrap();
    let err = resolve_review_inputs(&thread_comment).unwrap_err();
    assert!(err.to_string().contains("thread actions"), "{err}");

    let thread_resolve =
        parse_review_args(&["42", "--resolve", "T1", "--comments-file", "missing.json"]).unwrap();
    assert!(resolve_review_inputs(&thread_resolve).is_err());
}

#[test]
fn dry_run_outputs_comment_count_and_legacy_single_comment_fields() {
    // Single comment dry-run JSON includes comment_count, path, and line.
    let single_args = parse_review_args(&[
        "42",
        "--approve",
        "--comment",
        "src/lib.rs:12:Looks clean",
        "--dry-run",
        "--forge",
        "github",
        "--repo",
        "acme/app",
    ])
    .unwrap();
    let ctx = RunContext::without_directory(Presentation::json()).without_agent_credentials();
    review(&single_args, &ctx).expect("single-comment dry-run succeeds");

    // Multi-comment dry-run human output succeeds without network.
    let multi_args = parse_review_args(&[
        "42",
        "--request-changes",
        "--body",
        "Summary",
        "--comment",
        "src/a.rs:1:First",
        "--comment",
        "src/b.rs:2:Second",
        "--dry-run",
        "--forge",
        "github",
        "--repo",
        "acme/app",
    ])
    .unwrap();
    let ctx_human =
        RunContext::without_directory(Presentation::plain()).without_agent_credentials();
    review(&multi_args, &ctx_human).expect("multi-comment dry-run succeeds");
}
