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

#[test]
fn classifies_missing_binaries_and_credentials_across_forges() {
    let glab_missing =
        format_forge_diagnostic("glab could not be started: No such file or directory");
    let glab_hint = glab_missing.hint.as_deref().unwrap_or("");
    assert!(glab_hint.contains("GITLAB_TOKEN"), "{glab_hint}");
    assert!(glab_hint.contains("ORD_GLAB"), "{glab_hint}");

    let tea_missing = format_forge_diagnostic("tea could not be started: program not found");
    let tea_hint = tea_missing.hint.as_deref().unwrap_or("");
    assert!(tea_hint.contains("GITEA_TOKEN"), "{tea_hint}");
    assert!(tea_hint.contains("ORD_TEA"), "{tea_hint}");

    let az_missing = format_forge_diagnostic("az could not be started: not found in PATH");
    let az_hint = az_missing.hint.as_deref().unwrap_or("");
    assert!(az_hint.contains("AZURE_DEVOPS_EXT_PAT"), "{az_hint}");
    assert!(az_hint.contains("ORD_AZ"), "{az_hint}");

    let bb_auth = format_forge_diagnostic(
        "no credentials found for Bitbucket Cloud (bitbucket.org): set BITBUCKET_TOKEN",
    );
    let bb_hint = bb_auth.hint.as_deref().unwrap_or("");
    assert!(bb_hint.contains("BITBUCKET_TOKEN"), "{bb_hint}");

    let bbdc_auth = format_forge_diagnostic(
        "no credentials found for Bitbucket Data Center (bitbucket.internal): set BITBUCKET_DC_TOKEN",
    );
    let bbdc_hint = bbdc_auth.hint.as_deref().unwrap_or("");
    assert!(bbdc_hint.contains("BITBUCKET_DC_TOKEN"), "{bbdc_hint}");

    let gitea_auth = format_forge_diagnostic("Gitea HTTP 401 Unauthorized");
    let gitea_hint = gitea_auth.hint.as_deref().unwrap_or("");
    assert!(gitea_hint.contains("GITEA_TOKEN"), "{gitea_hint}");

    let forgejo_auth = format_forge_diagnostic("Forgejo HTTP 401 Unauthorized");
    let forgejo_hint = forgejo_auth.hint.as_deref().unwrap_or("");
    assert!(forgejo_hint.contains("FORGEJO_TOKEN"), "{forgejo_hint}");

    let az_auth = format_forge_diagnostic("Azure DevOps HTTP 401 Unauthorized");
    let az_auth_hint = az_auth.hint.as_deref().unwrap_or("");
    assert!(
        az_auth_hint.contains("AZURE_DEVOPS_EXT_PAT"),
        "{az_auth_hint}"
    );
}
