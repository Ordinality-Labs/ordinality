//! Unit tests for forge path, branch, host, remote, and review validation helpers.

use super::{
    validate_branch_name, validate_host, validate_label_name, validate_line_number,
    validate_pr_number, validate_remote_name, validate_repo_path, validate_review_path,
    ChangeRequestSummary, ForgeKind, ListChangeRequestFilters, SummaryFilterOptions,
};

#[test]
fn validates_repo_paths_and_rejects_flag_injection() {
    assert!(validate_repo_path(ForgeKind::GitHub, "Ordinality-Labs/ordinality").is_ok());
    assert!(validate_repo_path(ForgeKind::GitHub, "a/b/c").is_err());
    assert!(validate_repo_path(ForgeKind::GitHub, "--flag/repo").is_err());
    assert!(validate_repo_path(ForgeKind::GitHub, "owner/-repo").is_err());
    assert!(validate_repo_path(ForgeKind::GitHub, "owner/..").is_err());

    assert!(validate_repo_path(ForgeKind::GitLab, "group/project").is_ok());
    assert!(validate_repo_path(ForgeKind::GitLab, "group/sub/project").is_ok());
    assert!(validate_repo_path(ForgeKind::GitLab, "--flag/project").is_err());
    assert!(validate_repo_path(ForgeKind::GitLab, "group").is_err());
}

#[test]
fn validates_branch_host_remote_and_number() {
    assert!(validate_branch_name("feat/stack-1").is_ok());
    assert!(validate_branch_name("main").is_ok());
    assert!(validate_branch_name("--base").is_err());
    assert!(validate_branch_name("feat..bad").is_err());
    assert!(validate_branch_name("feat bad").is_err());
    assert!(validate_branch_name("feat.lock").is_err());

    assert!(validate_host("github.com").is_ok());
    assert!(validate_host("gitlab.corp.example:8443").is_ok());
    assert!(validate_host("--evil").is_err());
    assert!(validate_host("host/path").is_err());

    assert!(validate_remote_name("origin").is_ok());
    assert!(validate_remote_name("--upload-pack=evil").is_err());

    assert!(validate_pr_number(0).is_err());
    assert!(validate_pr_number(42).is_ok());

    assert!(validate_review_path("src/main.rs").is_ok());
    assert!(validate_review_path("README.md").is_ok());
    assert!(validate_review_path("").is_err());
    assert!(validate_review_path("--evil").is_err());
    assert!(validate_review_path("/etc/passwd").is_err());
    assert!(validate_review_path("../secret").is_err());
    assert!(validate_review_path("src/../secret").is_err());
    assert!(validate_review_path("src\\main.rs").is_err());

    assert!(validate_line_number(0).is_err());
    assert!(validate_line_number(12).is_ok());

    assert!(validate_label_name("bug").is_ok());
    assert!(validate_label_name("needs review").is_ok());
    assert!(validate_label_name("").is_err());
    assert!(validate_label_name("--evil").is_err());
}

fn sample_summary(
    number: u64,
    author: &str,
    base_ref: &str,
    head_ref: &str,
    title: &str,
    body: Option<&str>,
) -> ChangeRequestSummary {
    ChangeRequestSummary {
        number,
        title: title.to_owned(),
        state: "OPEN".to_owned(),
        author: author.to_owned(),
        base_ref: base_ref.to_owned(),
        head_ref: head_ref.to_owned(),
        head_oid: String::new(),
        url: format!("https://example.invalid/pr/{number}"),
        body: body.map(str::to_owned),
    }
}

fn summary_numbers(items: &[ChangeRequestSummary]) -> Vec<u64> {
    items.iter().map(|item| item.number).collect()
}

#[test]
fn apply_to_summaries_matches_author_case_insensitively_and_strips_at_optionally() {
    let base_items = vec![
        sample_summary(1, "Alice", "main", "feat/a", "Title A", None),
        sample_summary(2, "bob", "main", "feat/b", "Title B", None),
    ];

    let plain_filter = ListChangeRequestFilters {
        author: Some("aLiCe".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut standard_plain = base_items.clone();
    plain_filter.apply_to_summaries(&mut standard_plain, SummaryFilterOptions::STANDARD);
    assert_eq!(summary_numbers(&standard_plain), vec![1]);

    let at_filter = ListChangeRequestFilters {
        author: Some("@ALICE".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut standard_at = base_items.clone();
    at_filter.apply_to_summaries(&mut standard_at, SummaryFilterOptions::STANDARD);
    assert!(standard_at.is_empty());

    let mut tea_at = base_items.clone();
    at_filter.apply_to_summaries(&mut tea_at, SummaryFilterOptions::TEA_CLI);
    assert_eq!(summary_numbers(&tea_at), vec![1]);

    let double_at_filter = ListChangeRequestFilters {
        author: Some("@@alice".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut tea_double_at = base_items;
    double_at_filter.apply_to_summaries(&mut tea_double_at, SummaryFilterOptions::TEA_CLI);
    assert_eq!(summary_numbers(&tea_double_at), vec![1]);
}

#[test]
fn apply_to_summaries_filters_base_and_head_according_to_options() {
    let base_items = vec![
        sample_summary(1, "alice", "main", "feat/one", "One", None),
        sample_summary(2, "alice", "release", "feat/one", "Two", None),
        sample_summary(3, "alice", "main", "feat/two", "Three", None),
    ];

    let filters = ListChangeRequestFilters {
        base: Some("main".to_owned()),
        head: Some("feat/one".to_owned()),
        ..ListChangeRequestFilters::default()
    };

    let mut standard = base_items.clone();
    filters.apply_to_summaries(&mut standard, SummaryFilterOptions::STANDARD);
    assert_eq!(summary_numbers(&standard), vec![1]);

    let mut without_base = base_items.clone();
    filters.apply_to_summaries(&mut without_base, SummaryFilterOptions::WITHOUT_BASE);
    assert_eq!(summary_numbers(&without_base), vec![1, 2]);

    let mut tea = base_items;
    filters.apply_to_summaries(&mut tea, SummaryFilterOptions::TEA_CLI);
    assert_eq!(summary_numbers(&tea), vec![1]);
}

#[test]
fn apply_to_summaries_handles_combined_vs_split_search_and_missing_body() {
    let base_items = vec![
        sample_summary(
            1,
            "alice",
            "main",
            "feat/a",
            "Fix parser",
            Some("edge case"),
        ),
        sample_summary(
            2,
            "alice",
            "main",
            "feat/b",
            "Refactor",
            Some("PARSER details"),
        ),
        sample_summary(3, "alice", "main", "feat/c", "Docs update", None),
    ];

    // Cross-boundary match ("parser edge") only matches in combined mode.
    let cross_boundary = ListChangeRequestFilters {
        search: Some("PARSER EDGE".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut combined = base_items.clone();
    cross_boundary.apply_to_summaries(&mut combined, SummaryFilterOptions::STANDARD);
    assert_eq!(summary_numbers(&combined), vec![1]);

    let mut split = base_items.clone();
    cross_boundary.apply_to_summaries(&mut split, SummaryFilterOptions::TEA_CLI);
    assert!(split.is_empty());

    // Single-field case-insensitive match works in both modes (title and body).
    let single_word = ListChangeRequestFilters {
        search: Some("parser".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut combined_word = base_items.clone();
    single_word.apply_to_summaries(&mut combined_word, SummaryFilterOptions::STANDARD);
    assert_eq!(summary_numbers(&combined_word), vec![1, 2]);

    let mut split_word = base_items.clone();
    single_word.apply_to_summaries(&mut split_word, SummaryFilterOptions::TEA_CLI);
    assert_eq!(summary_numbers(&split_word), vec![1, 2]);

    // Missing body (`None`) matches title in both modes and does not panic or match body-only text.
    let docs_filter = ListChangeRequestFilters {
        search: Some("docs".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut combined_docs = base_items.clone();
    docs_filter.apply_to_summaries(&mut combined_docs, SummaryFilterOptions::STANDARD);
    assert_eq!(summary_numbers(&combined_docs), vec![3]);

    let mut split_docs = base_items.clone();
    docs_filter.apply_to_summaries(&mut split_docs, SummaryFilterOptions::TEA_CLI);
    assert_eq!(summary_numbers(&split_docs), vec![3]);

    // Trailing space after title with `body: None` matches combined `"{title} "` but not split mode.
    let trailing_space = ListChangeRequestFilters {
        search: Some("update ".to_owned()),
        ..ListChangeRequestFilters::default()
    };
    let mut combined_space = base_items.clone();
    trailing_space.apply_to_summaries(&mut combined_space, SummaryFilterOptions::STANDARD);
    assert_eq!(summary_numbers(&combined_space), vec![3]);

    let mut split_space = base_items;
    trailing_space.apply_to_summaries(&mut split_space, SummaryFilterOptions::TEA_CLI);
    assert!(split_space.is_empty());
}

#[test]
fn apply_to_summaries_preserves_all_items_when_filters_are_default() {
    let base_items = vec![
        sample_summary(1, "alice", "main", "feat/a", "One", None),
        sample_summary(2, "bob", "dev", "feat/b", "Two", Some("Body")),
    ];
    let filters = ListChangeRequestFilters::default();

    for options in [
        SummaryFilterOptions::STANDARD,
        SummaryFilterOptions::WITHOUT_BASE,
        SummaryFilterOptions::TEA_CLI,
    ] {
        let mut items = base_items.clone();
        filters.apply_to_summaries(&mut items, options);
        assert_eq!(summary_numbers(&items), vec![1, 2]);
    }
}
