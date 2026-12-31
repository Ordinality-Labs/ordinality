use ord_sentry_sidecar::redact::scrub_text;

#[test]
fn scrubs_mixed_case_url_schemes_and_auth_headers_with_ascii_folding() {
    assert_eq!(
        scrub_text("HTTPS://alice:secret@example.invalid/path"),
        "HTTPS://[redacted]@example.invalid/path"
    );
    assert_eq!(
        scrub_text("HtTpS://bob@example.invalid/path ReDiS://:pw@example.invalid/0"),
        "HtTpS://[redacted]@example.invalid/path ReDiS://[redacted]@example.invalid/0"
    );
    assert_eq!(
        scrub_text("Authorization: BEARER tok_123456"),
        "Authorization: BEARER [redacted]"
    );
    assert_eq!(
        scrub_text("Authorization: bEaReR tok_654321 and BaSiC dXNlcjpwYXNz"),
        "Authorization: bEaReR [redacted] and BaSiC [redacted]"
    );
}
