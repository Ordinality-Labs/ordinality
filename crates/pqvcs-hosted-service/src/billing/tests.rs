use aws_lc_rs::hmac;
use serde_json::{json, Value};

use super::portal_token::{sign_portal_token, verify_portal_token};
use super::{validate_email, validate_public_redirect_url, BillingError};

const SECRET: &str = "portal_test_hmac_secret";
const TENANT_A: &str = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
const TENANT_B: &str = "9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b";

fn sign_raw_payload(secret: &str, payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let sig = hmac::sign(&key, payload);
    format!("{}.{}", hex::encode(payload), hex::encode(sig.as_ref()))
}

#[test]
fn validate_email_accepts_standard_and_plus_addresses() {
    assert_eq!(
        validate_email("  Alice.Smith+billing@Sub.Acme-Corp.Example  ", true),
        Ok("alice.smith+billing@sub.acme-corp.example".to_owned())
    );
    assert_eq!(
        validate_email("ops_team-1%prod@acme.example", true),
        Ok("ops_team-1%prod@acme.example".to_owned())
    );
    assert_eq!(
        validate_email("user+tag@mailinator.com", false),
        Ok("user+tag@mailinator.com".to_owned())
    );
}

#[test]
fn validate_email_rejects_pipes_delimiters_and_multiple_at() {
    let invalid = [
        "attacker|4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a|9999999999@acme.example",
        "alice@acme|evil.example",
        "a@b@acme.example",
        "alice;bob@acme.example",
        "alice,bob@acme.example",
        "alice:bob@acme.example",
        "\"alice\"@acme.example",
        "alice/bob@acme.example",
        "alice\\bob@acme.example",
        "ali ce@acme.example",
    ];
    for addr in invalid {
        assert!(
            matches!(
                validate_email(addr, false),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected `{addr}` to be rejected"
        );
    }
}

#[test]
fn validate_email_rejects_control_characters() {
    let invalid = [
        "alice\0@acme.example",
        "alice\r\n@acme.example",
        "alice@acme.example\n",
        "\talice@acme.example",
        "alice\x1f@acme.example",
        "alice\x7f@acme.example",
    ];
    for addr in invalid {
        assert!(
            matches!(
                validate_email(addr, false),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected control-char email `{addr:?}` to be rejected"
        );
    }
}

#[test]
fn validate_email_rejects_invalid_local_and_domain_labels() {
    let invalid = [
        "@acme.example",
        "alice@",
        "alice@localhost",
        ".alice@acme.example",
        "alice.@acme.example",
        "alice..bob@acme.example",
        "alice@.acme.example",
        "alice@acme.example.",
        "alice@acme..example",
        "alice@-acme.example",
        "alice@acme-.example",
        "alice@acme_corp.example",
        "alice@acme.ex!mple",
    ];
    for addr in invalid {
        assert!(
            matches!(
                validate_email(addr, false),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected malformed email `{addr}` to be rejected"
        );
    }
}

#[test]
fn validate_email_enforces_length_limits_and_work_domain() {
    let long_local = format!("{}@acme.example", "a".repeat(65));
    assert!(matches!(
        validate_email(&long_local, false),
        Err(BillingError::InvalidRequest(_))
    ));

    let long_label = format!("alice@{}.example", "a".repeat(64));
    assert!(matches!(
        validate_email(&long_label, false),
        Err(BillingError::InvalidRequest(_))
    ));

    let long_total = format!(
        "alice@{}.{}.{}.{}.{}.example",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50),
        "d".repeat(50),
        "e".repeat(50)
    );
    assert!(long_total.len() > 254);
    assert!(matches!(
        validate_email(&long_total, false),
        Err(BillingError::InvalidRequest(_))
    ));

    assert!(matches!(
        validate_email("dev@mailinator.com", true),
        Err(BillingError::InvalidRequest(_))
    ));
}

#[test]
fn portal_token_round_trips_structured_json_claims() {
    let token = sign_portal_token(
        SECRET,
        "billing+ops@acme.example",
        TENANT_A,
        1_700_003_600,
        7,
    );
    let (payload_hex, _) = token.split_once('.').expect("dot separator");
    let payload_json: Value =
        serde_json::from_slice(&hex::decode(payload_hex).expect("hex payload"))
            .expect("JSON payload");
    assert_eq!(
        payload_json,
        json!({
            "email": "billing+ops@acme.example",
            "tenant_id_hex": TENANT_A,
            "exp_secs": 1_700_003_600u64,
            "session_version": 7u64,
        })
    );

    let verified = verify_portal_token(SECRET, &token, 1_700_000_000).expect("verify raw token");
    assert_eq!(
        verified,
        (
            "billing+ops@acme.example".to_owned(),
            TENANT_A.to_owned(),
            7
        )
    );

    let verified_bearer = verify_portal_token(SECRET, &format!("Bearer {token}"), 1_700_003_600)
        .expect("verify Bearer token at exact expiry");
    assert_eq!(verified_bearer, verified);
}

#[test]
fn portal_token_rejects_expired_tampered_and_wrong_secret() {
    let token = sign_portal_token(SECRET, "ops@acme.example", TENANT_A, 1_000, 0);
    assert!(matches!(
        verify_portal_token(SECRET, &token, 1_001),
        Err(BillingError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_portal_token("wrong_secret", &token, 999),
        Err(BillingError::Unauthorized(_))
    ));

    let (payload_hex, sig_hex) = token.split_once('.').unwrap();
    let mut tampered_payload = hex::decode(payload_hex).unwrap();
    tampered_payload[0] ^= 0xff;
    let tampered = format!("{}.{sig_hex}", hex::encode(tampered_payload));
    assert!(matches!(
        verify_portal_token(SECRET, &tampered, 999),
        Err(BillingError::Unauthorized(_))
    ));
}

#[test]
fn portal_token_rejects_legacy_pipe_delimited_payloads() {
    let legacy_payload = format!("ops@acme.example|{TENANT_A}|9999999999");
    let legacy_token = sign_raw_payload(SECRET, legacy_payload.as_bytes());
    assert!(matches!(
        verify_portal_token(SECRET, &legacy_token, 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    // Even if a pipe-containing email is passed directly to sign_portal_token,
    // structured JSON prevents field shifting and verify_portal_token rejects it.
    let injected_email = format!("attacker|{TENANT_B}|9999999999@acme.example");
    let injected_token = sign_portal_token(SECRET, &injected_email, TENANT_A, 2_000, 0);
    assert!(matches!(
        verify_portal_token(SECRET, &injected_token, 1_000),
        Err(BillingError::Unauthorized(_))
    ));
}

#[test]
fn portal_token_rejects_unknown_missing_duplicate_or_malformed_claims() {
    let unknown_field = serde_json::to_vec(&json!({
        "email": "ops@acme.example",
        "tenant_id_hex": TENANT_A,
        "exp_secs": 2_000u64,
        "session_version": 0u64,
        "role": "admin"
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &unknown_field), 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    let missing_field = serde_json::to_vec(&json!({
        "email": "ops@acme.example",
        "tenant_id_hex": TENANT_A,
        "exp_secs": 2_000u64
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &missing_field), 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    let duplicate_field = format!(
        r#"{{"email":"ops@acme.example","tenant_id_hex":"{TENANT_A}","tenant_id_hex":"{TENANT_B}","exp_secs":2000,"session_version":0}}"#
    );
    assert!(matches!(
        verify_portal_token(
            SECRET,
            &sign_raw_payload(SECRET, duplicate_field.as_bytes()),
            1_000
        ),
        Err(BillingError::Unauthorized(_))
    ));

    let bad_tenant = serde_json::to_vec(&json!({
        "email": "ops@acme.example",
        "tenant_id_hex": "00000000000000000000000000000000",
        "exp_secs": 2_000u64,
        "session_version": 0u64
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &bad_tenant), 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    let empty_email = serde_json::to_vec(&json!({
        "email": "",
        "tenant_id_hex": TENANT_A,
        "exp_secs": 2_000u64,
        "session_version": 0u64
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &empty_email), 1_000),
        Err(BillingError::Unauthorized(_))
    ));
}

#[test]
fn validate_public_redirect_url_accepts_same_origin_and_relative_paths() {
    assert_eq!(
        validate_public_redirect_url(
            "https://ordinality.dev/portal/?checkout=success",
            "https://ordinality.dev",
        ),
        Ok("https://ordinality.dev/portal/?checkout=success".to_owned())
    );
    assert_eq!(
        validate_public_redirect_url(
            "  HTTPS://ORDINALITY.DEV:443/pricing/?checkout=cancelled#top  ",
            "https://ordinality.dev/",
        ),
        Ok("https://ordinality.dev/pricing/?checkout=cancelled#top".to_owned())
    );
    assert_eq!(
        validate_public_redirect_url("/portal/?checkout=success", "https://ordinality.dev"),
        Ok("https://ordinality.dev/portal/?checkout=success".to_owned())
    );
    assert_eq!(
        validate_public_redirect_url("http://localhost:8788/portal/", "http://localhost:8788"),
        Ok("http://localhost:8788/portal/".to_owned())
    );
    assert_eq!(
        validate_public_redirect_url("http://localhost:80/portal/", "http://localhost"),
        Ok("http://localhost/portal/".to_owned())
    );
    assert_eq!(
        validate_public_redirect_url("http://[::1]:8080/portal/", "http://[::1]:8080"),
        Ok("http://[::1]:8080/portal/".to_owned())
    );
}

#[test]
fn validate_public_redirect_url_rejects_untrusted_and_malformed_urls() {
    let invalid = [
        "",
        "   ",
        "https://example.invalid/after-checkout",
        "https://ordinality.dev.example.invalid/portal/",
        "https://ordinality.dev@example.invalid/portal/",
        "https://user:pass@ordinality.dev/portal/",
        r"https://ordinality.dev\@example.invalid/portal/",
        r"https://ordinality.dev/portal\next",
        "https://ordinality.dev:8443/portal/",
        "https://ordinality.dev:0/portal/",
        "https://ordinality.dev:/portal/",
        "http://ordinality.dev/portal/",
        "ftp://ordinality.dev/portal/",
        "javascript:alert(1)",
        "javascript://ordinality.dev/%0aalert(1)",
        "data:text/html,<script>alert(1)</script>",
        "//example.invalid/portal/",
        "///example.invalid/portal/",
        "portal/relative-without-slash",
        "https://ordinality.dev",
        "https://ordinality.dev?checkout=success",
        "https://ordinality.dev#section",
        "https://ordinality.dev/portal/ with space",
        "https://ordinality.dev/portal/\r\nX-Injected: 1",
        "\thttps://ordinality.dev/portal/",
        "https://ordinality.dev/portal/\0",
    ];
    for candidate in invalid {
        assert!(
            matches!(
                validate_public_redirect_url(candidate, "https://ordinality.dev"),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected `{candidate:?}` to be rejected"
        );
    }

    // Misconfigured allowed_origin fails closed.
    for bad_origin in [
        "",
        "*",
        "ftp://ordinality.dev",
        "https://ordinality.dev/subpath",
        "https://user@ordinality.dev",
    ] {
        assert!(
            matches!(
                validate_public_redirect_url("https://ordinality.dev/portal/", bad_origin),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected bad allowed_origin `{bad_origin:?}` to be rejected"
        );
    }
}
