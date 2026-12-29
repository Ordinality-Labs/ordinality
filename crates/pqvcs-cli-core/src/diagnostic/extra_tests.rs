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

pub(super) fn find_diagnostic_leak(text: &str) -> Option<String> {
    for forbidden in [
        "LockMode::Write",
        "PQVCS_KEY_DIR",
        "reopen the log",
        "KeyId(",
        "NotYetAdded",
        "Profile::",
        "ArtifactError::",
        "ProtectedEvidenceError",
        "OfflineBundleError",
        "MissingDependency",
        "MalformedEvidence",
        "MalformedDescriptor",
        "ObjectDigestMismatch",
        "MissingTrustAnchors",
        "UntrustedAnchor",
        "QuorumMismatch",
        "PolicyChainMismatch",
        "TransitionMismatch",
        "WitnessMismatch",
        "InvalidSignature",
        "CapsuleSection(",
        "ProofComposition(",
        "WireError {",
        "PccRefusal {",
        "ResourceLimit {",
        "IncompleteEvidence {",
        "ObjectFormat::",
        "Origin::",
    ] {
        if text.contains(forbidden) {
            return Some(format!("internal jargon {forbidden:?}"));
        }
    }
    let bytes = text.as_bytes();
    for (idx, window) in bytes.windows(2).enumerate() {
        if window == b"::"
            && idx > 0
            && bytes.get(idx - 1).is_some_and(u8::is_ascii_alphanumeric)
            && bytes.get(idx + 2).is_some_and(u8::is_ascii_alphanumeric)
        {
            return Some("Rust path/enum Debug syntax (`::`)".to_owned());
        }
    }
    if let Some(brace_pos) = text.find(" { ") {
        let before = text[..brace_pos].trim_end();
        let ident = before
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        let after = text[brace_pos + 3..].trim_start();
        let field_end = after
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(0);
        if ident.starts_with(|c: char| c.is_ascii_uppercase())
            && field_end > 0
            && after[field_end..].starts_with(':')
        {
            return Some(format!("Rust struct Debug syntax (`{ident} {{ ... }}`)"));
        }
    }
    None
}

#[test]
fn typed_proof_diagnostics_never_mislabel_as_proof_creation() {
    let cases = [
        (
            "WitnessTrustAnchors",
            CliError::WitnessTrustAnchors(
                "invalid witness trust anchors: witness evidence data is structurally malformed"
                    .to_owned(),
            ),
            "--witness-trust-anchors",
        ),
        (
            "ProofVerification",
            CliError::ProofVerification("bundle could not be verified".to_owned()),
            "ord proof verify <path>",
        ),
        (
            "ProofProtect",
            CliError::ProofProtect(
                "source proof is not verified: incomplete evidence (witness-evidence)".to_owned(),
            ),
            "ord proof protect --help",
        ),
    ];
    for (label, err, expected_hint) in cases {
        let diag = err.diagnostic();
        super::tests::assert_plain_user_diagnostic(label, &diag, true);
        assert!(
            !diag.summary.contains("proof creation failed"),
            "{label} summary mislabeled: {}",
            diag.summary
        );
        let hint = diag.hint.as_deref().unwrap_or("");
        assert!(
            !hint.contains("ord proof create"),
            "{label} hint misdirected to proof create: {hint}"
        );
        assert!(
            hint.contains(expected_hint),
            "{label} hint should contain {expected_hint:?}, got {hint:?}"
        );
    }
}

#[test]
fn diagnostic_leak_detector_rejects_proof_and_rust_debug_syntax() {
    for leaked in [
        "invalid witness trust anchors: MalformedEvidence",
        "invalid `.ocp` proof bundle: Wire(WireError { kind: Truncated, offset: 0, field: \"tag\" })",
        "source proof is not verified: incomplete evidence (CapsuleSection(11))",
        "ProtectedEvidenceError::MalformedEvidence",
        "OfflineBundleError::ResourceLimit",
        "MissingDependency::WitnessEvidence",
        "git commit record abc has origin Observed instead of Origin::Exported",
        "ObjectFormat::Sha256 mismatch",
        "unexpected FooBar { field: 42 }",
    ] {
        assert!(
            find_diagnostic_leak(leaked).is_some(),
            "expected leak detector to reject {leaked:?}"
        );
    }
    for clean in [
        "invalid witness trust anchors: witness evidence data is structurally malformed",
        "invalid `.ocp` proof bundle: ERR_WIRE_TRUNCATED in envelope.tag at byte 0",
        "source proof is not verified: incomplete evidence (capsule-section 11, witness-evidence)",
        "git commit record abc has origin observed instead of exported",
    ] {
        assert_eq!(
            find_diagnostic_leak(clean),
            None,
            "unexpected leak reported for clean diagnostic {clean:?}"
        );
    }
}

#[test]
fn protected_evidence_error_display_is_plain_language_for_all_variants() {
    use pqvcs_wire_proofs::protected_proof::ProtectedEvidenceError;

    for err in [
        ProtectedEvidenceError::MalformedDescriptor,
        ProtectedEvidenceError::MissingObject,
        ProtectedEvidenceError::ObjectDigestMismatch,
        ProtectedEvidenceError::MissingEvidence,
        ProtectedEvidenceError::MalformedEvidence,
        ProtectedEvidenceError::WitnessMismatch,
        ProtectedEvidenceError::PolicyChainMismatch,
        ProtectedEvidenceError::TransitionMismatch,
        ProtectedEvidenceError::QuorumMismatch,
        ProtectedEvidenceError::MissingTrustAnchors,
        ProtectedEvidenceError::UntrustedAnchor,
        ProtectedEvidenceError::InvalidSignature,
    ] {
        let rendered = err.to_string();
        assert!(!rendered.is_empty(), "empty display for {err:?}");
        assert_eq!(
            find_diagnostic_leak(&rendered),
            None,
            "ProtectedEvidenceError::{err:?} leaked internal syntax: {rendered:?}"
        );
    }
}
