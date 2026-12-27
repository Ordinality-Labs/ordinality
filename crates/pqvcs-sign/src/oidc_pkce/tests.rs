use pqvcs_kernel::crypto::jws::sha256_digest;

use crate::base64::encode_url;
use crate::https::HttpsUrl;

use super::{
    build_authorize_url, parse_callback_request, parse_oidc_discovery_endpoints, PkcePair,
};

#[test]
fn pkce_pair_generates_s256_challenge() {
    let pkce = PkcePair::generate().unwrap();
    assert!(pkce.verifier.len() >= 43);
    let recomputed = encode_url(&sha256_digest(pkce.verifier.as_bytes()));
    assert_eq!(pkce.challenge, recomputed);
}

#[test]
fn parse_callback_request_extracts_code_and_state() {
    let (code, state) =
        parse_callback_request("GET /callback?code=abc123&state=xyz%2D9 HTTP/1.1").unwrap();
    assert_eq!(code, "abc123");
    assert_eq!(state, "xyz-9");
    assert!(parse_callback_request("GET /callback?error=access_denied HTTP/1.1").is_err());
}

#[test]
fn discovery_trims_and_accepts_valid_oauth2_endpoints() {
    let doc = r#"{
        "authorization_endpoint": "  https://idp.example.com/oauth2/authorize?tenant=dev&prompt=login  ",
        "token_endpoint": "  https://idp.example.com/oauth2/token  "
    }"#;
    let endpoints = parse_oidc_discovery_endpoints(doc).unwrap();
    assert_eq!(
        endpoints.authorization_endpoint,
        "https://idp.example.com/oauth2/authorize?tenant=dev&prompt=login"
    );
    assert_eq!(
        endpoints.token_endpoint,
        "https://idp.example.com/oauth2/token"
    );

    let auth_url = build_authorize_url(
        &endpoints.authorization_endpoint,
        "pqvcs-cli",
        "http://127.0.0.1:43210/callback",
        "state_123",
        "nonce_456",
        "challenge_789",
    );
    assert!(HttpsUrl::parse(&auth_url).is_ok(), "auth_url={auth_url}");
}

#[test]
fn discovery_rejects_malicious_authorization_endpoints() {
    for bad_auth in [
        r#"https://idp.example.com/auth\"&calc.exe"#,
        "https://idp.example.com/auth|calc",
        "https://idp.example.com/auth^&calc",
        "https://idp.example.com/auth<script>",
        "https://idp.example.com/auth>out.txt",
        "https://idp.example.com/auth#frag",
        "https://idp.example.com/auth with space",
        "https://idp.example.com/auth?a=%ZZ",
        "https://idp.example.com/auth?a=%2",
        "http://idp.example.com/auth",
    ] {
        let doc = format!(
            r#"{{"authorization_endpoint": "{bad_auth}", "token_endpoint": "https://idp.example.com/token"}}"#
        );
        assert!(
            parse_oidc_discovery_endpoints(&doc).is_err(),
            "expected discovery to reject authorization_endpoint {bad_auth:?}"
        );
    }
}
