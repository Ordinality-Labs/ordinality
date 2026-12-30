use super::{format_forge_diagnostic, FALLBACK_HINT};

#[test]
fn classifies_missing_binary() {
    let diag =
        format_forge_diagnostic("gh could not be started: No such file or directory (os error 2)");
    let hint = diag.hint.as_deref().unwrap_or("");
    assert!(hint.contains("install the forge CLI"), "{hint}");
    assert!(hint.contains("ORD_GH"), "{hint}");
}

#[test]
fn classifies_auth_failure() {
    let diag = format_forge_diagnostic(
        "gh failed (exit status 4): To get started with GitHub CLI, please run: gh auth login",
    );
    let hint = diag.hint.as_deref().unwrap_or("");
    assert!(hint.contains("gh auth login"), "{hint}");
    assert!(hint.contains("glab auth login"), "{hint}");

    let diag_401 = format_forge_diagnostic("glab failed (exit status 1): HTTP 401 Unauthorized");
    assert!(
        diag_401
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("authenticate"),
        "{diag_401:?}"
    );
}

#[test]
fn classifies_rate_limit() {
    let diag = format_forge_diagnostic(
        "gh failed (exit status 1): API rate limit exceeded for user (HTTP 429)",
    );
    let hint = diag.hint.as_deref().unwrap_or("");
    assert!(hint.contains("rate limit"), "{hint}");
}

#[test]
fn classifies_merge_conflict_and_branch_protection() {
    let conflict = format_forge_diagnostic(
        "gh failed (exit status 1): Pull request #42 is not mergeable: merge conflict on src/lib.rs",
    );
    let hint = conflict.hint.as_deref().unwrap_or("");
    assert!(hint.contains("merge conflicts"), "{hint}");

    let protected = format_forge_diagnostic(
        "glab failed (exit status 1): Cannot merge into protected branch 'main'",
    );
    assert!(
        protected
            .hint
            .as_deref()
            .unwrap_or("")
            .contains("branch protection"),
        "{protected:?}"
    );
}

#[test]
fn classifies_not_found() {
    let diag = format_forge_diagnostic(
        "gh failed (exit status 1): GraphQL: Could not resolve to a PullRequest with the number of 999",
    );
    let hint = diag.hint.as_deref().unwrap_or("");
    assert!(hint.contains("verify the request number"), "{hint}");
}

#[test]
fn classifies_invalid_usage() {
    let diag = format_forge_diagnostic(
        "specify at least one of --title, --body, --base, --add-label, or --remove-label",
    );
    let hint = diag.hint.as_deref().unwrap_or("");
    assert!(hint.contains("ord pr --help"), "{hint}");
}

#[test]
fn falls_back_for_unclassified_errors() {
    let diag = format_forge_diagnostic("gh failed (exit status 1): unexpected internal error");
    assert_eq!(diag.hint.as_deref(), Some(FALLBACK_HINT));
}
