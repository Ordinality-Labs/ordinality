use pqvcs_cli_rehearse::rehearse::github::{
    parse_pr_view_tsv, validate_pr_number, validate_repo, PullRequestView,
};

#[test]
fn validates_repo_and_pr_number() {
    assert!(validate_repo("Ordinality-Labs/ordinality").is_ok());
    assert!(validate_repo("--flag/repo").is_err());
    assert!(validate_repo("owner").is_err());
    assert!(validate_repo("owner/repo/extra").is_err());
    assert!(validate_pr_number(0).is_err());
    assert!(validate_pr_number(42).is_ok());
}

#[test]
fn parses_tsv_pr_view_with_escaped_body() {
    let line = "42\tAdd native show\tOPEN\talice\tmain\tfeat/show\tABCDEF1234\thttps://github.com/o/r/pull/42\tLine 1\\nLine 2\\tindented\\\\slash";
    let view: PullRequestView = parse_pr_view_tsv(line).unwrap();
    assert_eq!(view.number, 42);
    assert_eq!(view.title, "Add native show");
    assert_eq!(view.state, "OPEN");
    assert_eq!(view.author, "alice");
    assert_eq!(view.base_ref, "main");
    assert_eq!(view.head_ref, "feat/show");
    assert_eq!(view.head_oid, "abcdef1234");
    assert_eq!(view.url, "https://github.com/o/r/pull/42");
    assert_eq!(view.body, "Line 1\nLine 2\tindented\\slash");
}
