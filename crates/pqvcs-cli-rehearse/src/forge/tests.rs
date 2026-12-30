//! Unit tests for forge path, branch, host, remote, and review validation helpers.

use super::{
    validate_branch_name, validate_host, validate_label_name, validate_line_number,
    validate_pr_number, validate_remote_name, validate_repo_path, validate_review_path, ForgeKind,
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
