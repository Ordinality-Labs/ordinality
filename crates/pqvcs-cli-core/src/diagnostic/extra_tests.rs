use std::time::Duration;

use super::CliError;
use crate::error::ScopeViolationDisposition;

#[test]
fn path_conflicted_diagnostic_shell_quotes_escaped_path_in_hint() {
    let plain = CliError::PathConflicted(b"conflict.txt".to_vec()).diagnostic();
    assert_eq!(plain.summary, "path is conflicted: conflict.txt");
    assert_eq!(
        plain.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> conflict.txt` to inspect conflict sides"
        )
    );

    let spaced = CliError::PathConflicted(b"dir/my file.txt".to_vec()).diagnostic();
    assert_eq!(spaced.summary, "path is conflicted: dir/my file.txt");
    assert_eq!(
        spaced.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> 'dir/my file.txt'` to inspect conflict sides"
        )
    );

    let hostile = CliError::PathConflicted(b"src/app\x1b[31m\n.rs".to_vec()).diagnostic();
    assert_eq!(
        hostile.summary,
        "path is conflicted: src/app\\x1b[31m\\x0a.rs"
    );
    assert_eq!(
        hostile.hint.as_deref(),
        Some(
            "run `ord resolve --list` or `ord resolve --extract <dest> --side <side> 'src/app\\x1b[31m\\x0a.rs'` to inspect conflict sides"
        )
    );
    assert!(!hostile.render_terminal().contains('\x1b'));
}

#[test]
fn locked_diagnostic_explains_automatic_os_lock_release_and_never_suggests_stale_lock() {
    let with_holder = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: Some(4242),
        holder_command: Some("save".to_owned()),
        holder_timestamp: Some(1_735_030_000),
    }
    .diagnostic();
    let hint = with_holder.hint.as_deref().expect("locked hint");
    assert!(
        hint.contains("OS file locks release automatically"),
        "{hint}"
    );
    assert!(hint.contains("do not delete '.ord/lock'"), "{hint}");
    assert!(hint.contains("pid 4242"), "{hint}");
    assert!(hint.contains("--lock-timeout"), "{hint}");
    assert!(!hint.to_ascii_lowercase().contains("stale"), "{hint}");
    assert!(!hint.to_ascii_lowercase().contains("remove"), "{hint}");

    let without_holder = CliError::Locked {
        waited: Duration::from_millis(250),
        holder_pid: None,
        holder_command: None,
        holder_timestamp: None,
    }
    .diagnostic();
    let bare_hint = without_holder.hint.as_deref().expect("locked hint");
    assert!(
        bare_hint.contains("OS file locks release automatically"),
        "{bare_hint}"
    );
    assert!(
        bare_hint.contains("do not delete '.ord/lock'"),
        "{bare_hint}"
    );
    assert!(bare_hint.contains("--lock-timeout"), "{bare_hint}");
    assert!(
        !bare_hint.to_ascii_lowercase().contains("stale"),
        "{bare_hint}"
    );
    assert!(
        !bare_hint.to_ascii_lowercase().contains("remove"),
        "{bare_hint}"
    );
}

#[test]
fn config_error_diagnostic_does_not_recommend_config_list() {
    let diag = CliError::Config {
        key: "profile".to_owned(),
        value: "corrupt".to_owned(),
    }
    .diagnostic();
    let hint = diag.hint.as_deref().expect("Config error should have hint");
    assert!(
        !hint.contains("ord config list"),
        "Config error hint must not suggest failing 'ord config list': {hint}"
    );
    assert!(
        hint.contains(".ord/config"),
        "Config error hint should mention '.ord/config': {hint}"
    );
    assert!(
        hint.contains("ord config path"),
        "Config error hint should mention 'ord config path': {hint}"
    );
}

#[test]
fn agent_scope_violation_diagnostic_hints_match_disposition() {
    let kept = CliError::AgentScopeViolation {
        paths: vec!["src/secrets/key.txt".to_owned()],
        allow_patterns: vec!["src/**".to_owned()],
        deny_patterns: vec!["src/secrets/**".to_owned()],
        disposition: ScopeViolationDisposition::Kept,
    }
    .diagnostic();
    let kept_hint = kept.hint.as_deref().expect("kept hint");
    assert_eq!(
        kept_hint,
        "rejected path(s) were kept on disk; run 'ord restore src/secrets/key.txt'"
    );

    let pending = CliError::AgentScopeViolation {
        paths: vec!["src/secrets/key.txt".to_owned()],
        allow_patterns: vec!["src/**".to_owned()],
        deny_patterns: vec!["src/secrets/**".to_owned()],
        disposition: ScopeViolationDisposition::PendingRevert,
    }
    .diagnostic();
    let pending_hint = pending.hint.as_deref().expect("pending hint");
    assert!(
        pending_hint.contains("ord agent will automatically revert rejected path(s)"),
        "{pending_hint}"
    );
    assert!(
        pending_hint.contains("--on-scope-violation keep"),
        "{pending_hint}"
    );
    assert!(!pending_hint.contains("kept on disk"), "{pending_hint}");
    assert!(!pending_hint.contains("ord restore"), "{pending_hint}");

    let reverted = CliError::AgentScopeViolation {
        paths: vec!["src/secrets/key.txt".to_owned()],
        allow_patterns: vec!["src/**".to_owned()],
        deny_patterns: vec!["src/secrets/**".to_owned()],
        disposition: ScopeViolationDisposition::Reverted,
    }
    .diagnostic();
    let reverted_hint = reverted.hint.as_deref().expect("reverted hint");
    assert!(
        reverted_hint.contains("automatically reverted on disk"),
        "{reverted_hint}"
    );
    assert!(
        reverted_hint.contains("--on-scope-violation keep"),
        "{reverted_hint}"
    );
    assert!(!reverted_hint.contains("kept on disk"), "{reverted_hint}");
    assert!(!reverted_hint.contains("ord restore"), "{reverted_hint}");
}
