use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_sign::base64::encode_url;
use pqvcs_sign::oidc_pkce::{parse_callback_request, PkcePair};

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
