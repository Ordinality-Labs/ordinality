use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyUsagePurpose, SerialNumber};
use serde_json::json;

use super::oidc::OidcGroupBinding;
use super::saml::{
    build_sp_login_redirect, sign_saml_response_ecdsa_p256, verify_saml_response, SamlConfig,
};
use super::saml_request_id::PENDING_AUTHN_REQUEST_TTL_SECS;
use super::saml_xml::base64_encode_standard;
use super::{ApplianceCa, AwsLcKey};

fn test_idp_material() -> (Vec<u8>, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate P-256 PKCS#8");
    let pkcs8 = pkcs8_doc.as_ref().to_vec();
    let key = AwsLcKey::from_pkcs8(&pkcs8).expect("parse P-256 key");
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "idp.example.com");
    params.serial_number = Some(SerialNumber::from_slice(&[1]));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let cert = params.self_signed(&key).expect("self-sign IdP cert");
    (pkcs8, cert.der().to_vec())
}

fn test_saml_config(idp_cert_der: Vec<u8>) -> SamlConfig {
    SamlConfig {
        sp_entity_id: "https://appliance.example.com/v1/saml/metadata".to_owned(),
        acs_url: "https://appliance.example.com/v1/saml/acs".to_owned(),
        idp_entity_id: "https://idp.example.com/saml/metadata".to_owned(),
        idp_sso_url: "https://idp.example.com/saml/sso".to_owned(),
        idp_signing_certs_der: vec![idp_cert_der],
        groups_attribute: "groups".to_owned(),
        email_attribute: "email".to_owned(),
        cert_ttl_secs: 3600,
        clock_skew_secs: 60,
        allow_idp_initiated: false,
        group_bindings: vec![OidcGroupBinding {
            group: "eng".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    }
}

fn test_cert_der() -> Vec<u8> {
    let ca = ApplianceCa::generate("idp.example.test").expect("generate test CA");
    let (cert_der, _, _) = ca
        .mint_leaf(
            "idp.example.test",
            &[],
            2,
            ExtendedKeyUsagePurpose::ServerAuth,
        )
        .expect("mint test leaf cert");
    cert_der
}

fn valid_saml_config(cert_der: Vec<u8>) -> SamlConfig {
    SamlConfig {
        sp_entity_id: "https://appliance.example.test/v1/saml/metadata".to_owned(),
        acs_url: "https://appliance.example.test:8448/v1/saml/acs".to_owned(),
        idp_entity_id: "https://idp.example.test/saml/metadata".to_owned(),
        idp_sso_url: "https://idp.example.test/sso?tenant=acme".to_owned(),
        idp_signing_certs_der: vec![cert_der],
        groups_attribute: "groups".to_owned(),
        email_attribute: "email".to_owned(),
        cert_ttl_secs: 3600,
        clock_skew_secs: 60,
        allow_idp_initiated: true,
        group_bindings: vec![OidcGroupBinding {
            group: "eng".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    }
}

fn sign_test_response(
    pkcs8: &[u8],
    cert_der: &[u8],
    cfg: &SamlConfig,
    assertion_id: &str,
    in_response_to: Option<&str>,
    now_secs: u64,
) -> String {
    sign_saml_response_ecdsa_p256(
        pkcs8,
        cert_der,
        &cfg.idp_entity_id,
        &cfg.sp_entity_id,
        &cfg.acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        assertion_id,
        in_response_to,
        now_secs,
        true,
    )
    .expect("sign test SAMLResponse")
}

const TEST_NOW_SECS: u64 = 1_750_000_000;

#[test]
fn sp_login_request_id_is_xml_ncname_compliant_and_under_128_chars() {
    let (_pkcs8, cert_der) = test_idp_material();
    let cfg = test_saml_config(cert_der);
    let (req_id, location) =
        build_sp_login_redirect(&cfg, Some("relay-1"), TEST_NOW_SECS).expect("redirect");

    assert!(req_id.starts_with("_ord_"), "unexpected prefix: {req_id}");
    assert!(
        req_id.len() < 128,
        "req_id must be under 128 chars, got {}",
        req_id.len()
    );
    assert!(
        req_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z' | b'_')),
        "req_id must be strictly XML NCName-safe ASCII lowercase/digits/underscores: {req_id}"
    );
    assert!(location.contains("SAMLRequest="));
    assert!(location.contains("RelayState=relay-1"));
}

#[test]
fn flood_of_5000_sp_login_redirects_does_not_evict_earlier_request_id() {
    let (pkcs8, cert_der) = test_idp_material();
    let cfg = test_saml_config(cert_der.clone());
    let victim_issued_at = TEST_NOW_SECS - 20;

    let (victim_req_id, _) =
        build_sp_login_redirect(&cfg, None, victim_issued_at).expect("victim redirect");

    // Issue 5,000 subsequent unauthenticated login requests (exceeding the old
    // 4,096-entry cache limit) at later timestamps.
    for i in 0..5_000u64 {
        let (_, _) = build_sp_login_redirect(&cfg, None, victim_issued_at + 2 + (i % 10))
            .expect("flood redirect");
    }

    let resp_b64 = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_flood_victim_001",
        Some(&victim_req_id),
        TEST_NOW_SECS,
    );
    let claims = verify_saml_response(&resp_b64, &cfg, TEST_NOW_SECS)
        .expect("victim AuthnRequest must survive 5,000 login flood requests");
    assert_eq!(claims.subject, "alice@example.com");
}

#[test]
fn tampered_in_response_to_ids_are_rejected() {
    let (pkcs8, cert_der) = test_idp_material();
    let cfg = test_saml_config(cert_der.clone());

    let (valid_id, _) = build_sp_login_redirect(&cfg, None, TEST_NOW_SECS).expect("redirect");

    // Flip the last hex nibble of the HMAC tag.
    let mut flipped_tag = valid_id.clone();
    let last = flipped_tag.pop().expect("non-empty");
    flipped_tag.push(if last == '0' { '1' } else { '0' });

    // Tamper with the issued_at timestamp portion.
    let mut ts_bytes = valid_id.clone().into_bytes();
    ts_bytes[20] = if ts_bytes[20] == b'0' { b'1' } else { b'0' };
    let flipped_ts = String::from_utf8(ts_bytes).expect("valid utf8");

    // Uppercase hex variant (non-canonical).
    let upper_variant = format!("_ord_{}", valid_id["_ord_".len()..].to_ascii_uppercase());

    for (idx, bad_id) in [
        flipped_tag,
        flipped_ts,
        upper_variant,
        format!("{valid_id}_extra"),
        "_ord_short".to_owned(),
        "_unknown_req_id".to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        let resp_b64 = sign_test_response(
            &pkcs8,
            &cert_der,
            &cfg,
            &format!("_assert_tamper_{idx}"),
            Some(&bad_id),
            TEST_NOW_SECS,
        );
        let err = verify_saml_response(&resp_b64, &cfg, TEST_NOW_SECS)
            .expect_err("tampered InResponseTo must be rejected");
        assert!(
            err.contains("does not match an active SP AuthnRequest"),
            "unexpected error for `{bad_id}`: {err}"
        );
    }
}

#[test]
fn expired_and_future_in_response_to_ids_enforce_ttl_and_clock_skew() {
    let (pkcs8, cert_der) = test_idp_material();
    let cfg = test_saml_config(cert_der.clone());

    // 1. Expired beyond PENDING_AUTHN_REQUEST_TTL_SECS -> rejected.
    let expired_issued_at = TEST_NOW_SECS - PENDING_AUTHN_REQUEST_TTL_SECS - 1;
    let (expired_id, _) = build_sp_login_redirect(&cfg, None, expired_issued_at).expect("redirect");
    let expired_resp = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_expired_irt_001",
        Some(&expired_id),
        TEST_NOW_SECS,
    );
    let err = verify_saml_response(&expired_resp, &cfg, TEST_NOW_SECS)
        .expect_err("expired InResponseTo must be rejected");
    assert!(err.contains("does not match an active SP AuthnRequest"));

    // 2. Future-issued beyond clock_skew_secs -> rejected.
    let future_issued_at = TEST_NOW_SECS + cfg.clock_skew_secs + 1;
    let (future_id, _) = build_sp_login_redirect(&cfg, None, future_issued_at).expect("redirect");
    let future_resp = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_future_irt_002",
        Some(&future_id),
        TEST_NOW_SECS,
    );
    let err = verify_saml_response(&future_resp, &cfg, TEST_NOW_SECS)
        .expect_err("future InResponseTo beyond clock skew must be rejected");
    assert!(err.contains("does not match an active SP AuthnRequest"));

    // 3. Exact TTL boundary -> accepted once, then rejected on replay at same boundary second.
    let boundary_issued_at = TEST_NOW_SECS - PENDING_AUTHN_REQUEST_TTL_SECS;
    let (boundary_id, _) =
        build_sp_login_redirect(&cfg, None, boundary_issued_at).expect("redirect");
    let boundary_resp_1 = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_boundary_irt_003",
        Some(&boundary_id),
        TEST_NOW_SECS,
    );
    verify_saml_response(&boundary_resp_1, &cfg, TEST_NOW_SECS)
        .expect("InResponseTo at exact TTL boundary should succeed");

    let boundary_resp_2 = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_boundary_irt_004",
        Some(&boundary_id),
        TEST_NOW_SECS,
    );
    let err = verify_saml_response(&boundary_resp_2, &cfg, TEST_NOW_SECS)
        .expect_err("replayed InResponseTo at exact TTL boundary must be rejected");
    assert!(err.contains("already been consumed"));

    // 4. Within clock skew in the future -> accepted.
    let skew_issued_at = TEST_NOW_SECS + cfg.clock_skew_secs;
    let (skew_id, _) = build_sp_login_redirect(&cfg, None, skew_issued_at).expect("redirect");
    let skew_resp = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_skew_irt_005",
        Some(&skew_id),
        TEST_NOW_SECS,
    );
    verify_saml_response(&skew_resp, &cfg, TEST_NOW_SECS)
        .expect("InResponseTo within clock_skew_secs should succeed");
}

#[test]
fn in_response_to_is_single_use_and_not_consumed_by_invalid_signatures() {
    let (pkcs8, cert_der) = test_idp_material();
    let (rogue_pkcs8, rogue_cert_der) = test_idp_material();
    let cfg = test_saml_config(cert_der.clone());

    let (req_id, _) = build_sp_login_redirect(&cfg, None, TEST_NOW_SECS).expect("redirect");

    // An unauthenticated caller presenting an assertion signed by a rogue key
    // referencing the victim's req_id must fail XML-DSig and NOT consume req_id.
    let rogue_resp = sign_test_response(
        &rogue_pkcs8,
        &rogue_cert_der,
        &cfg,
        "_assert_rogue_001",
        Some(&req_id),
        TEST_NOW_SECS,
    );
    verify_saml_response(&rogue_resp, &cfg, TEST_NOW_SECS)
        .expect_err("rogue-signed response must fail XML-DSig");

    // Legitimate IdP-signed response referencing the same req_id still succeeds.
    let legit_resp = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_legit_single_use_001",
        Some(&req_id),
        TEST_NOW_SECS,
    );
    verify_saml_response(&legit_resp, &cfg, TEST_NOW_SECS)
        .expect("legitimate response must succeed after rogue attempt");

    // A second IdP-signed response with a DIFFERENT Assertion/@ID but the same
    // InResponseTo must be rejected because req_id was already consumed.
    let replay_irt_resp = sign_test_response(
        &pkcs8,
        &cert_der,
        &cfg,
        "_assert_legit_single_use_002",
        Some(&req_id),
        TEST_NOW_SECS,
    );
    let err = verify_saml_response(&replay_irt_resp, &cfg, TEST_NOW_SECS)
        .expect_err("reused InResponseTo must be rejected");
    assert!(err.contains("already been consumed"));
}

#[test]
fn saml_config_validate_and_from_json_accept_valid_urls() {
    let cert_der = test_cert_der();
    for url in [
        "https://idp.example.test/sso",
        "http://127.0.0.1:8080/sso?foo=bar&baz=1",
        "https://[::1]:8448/v1/saml/acs",
    ] {
        let mut cfg = valid_saml_config(cert_der.clone());
        cfg.idp_sso_url = url.to_owned();
        cfg.acs_url = url.to_owned();
        assert!(cfg.validate().is_ok(), "expected valid URL `{url}`");
        let parsed = SamlConfig::from_json(&cfg.to_json());
        assert!(
            parsed.is_ok(),
            "expected from_json to accept valid URL `{url}`: {parsed:?}"
        );
    }
}

#[test]
fn saml_config_rejects_control_chars_whitespace_and_empty_host_in_urls() {
    let cert_der = test_cert_der();
    let bad_urls = [
        "https://idp.example.test/sso\r\nX-Injected-Header: canary",
        "https://idp.example.test/sso\rX-Injected: 1",
        "https://idp.example.test/sso\nX-Injected: 1",
        "https://idp.example.test/sso\n",
        "https://idp.example.test/sso\0",
        "https://idp.example.test/sso\x1f",
        "https://idp.example.test/sso extra",
        "https://idp.example.test/sso\tmore",
        "https://",
        "http://",
        "https:///sso",
        "https://?query=1",
        "https://:8448/sso",
        "https://user@/sso",
        "https://[]/sso",
        "ftp://idp.example.test/sso",
    ];

    for bad in bad_urls {
        let mut cfg_sso = valid_saml_config(cert_der.clone());
        cfg_sso.idp_sso_url = bad.to_owned();
        let err = cfg_sso
            .validate()
            .expect_err("validate must reject bad idp_sso_url");
        assert!(
            err.contains("idp_sso_url"),
            "unexpected error for `{bad:?}`: {err}"
        );

        let mut cfg_acs = valid_saml_config(cert_der.clone());
        cfg_acs.acs_url = bad.to_owned();
        let err = cfg_acs
            .validate()
            .expect_err("validate must reject bad acs_url");
        assert!(
            err.contains("acs_url"),
            "unexpected error for `{bad:?}`: {err}"
        );

        let cert_b64 = base64_encode_standard(&cert_der);
        let json_sso = json!({
            "sp_entity_id": "https://appliance.example.test/v1/saml/metadata",
            "acs_url": "https://appliance.example.test/v1/saml/acs",
            "idp_entity_id": "https://idp.example.test/metadata",
            "idp_sso_url": bad,
            "idp_signing_certs_b64": [cert_b64],
            "group_bindings": [{"group": "eng", "grants": ["enrolled-reader"]}]
        });
        assert!(
            SamlConfig::from_json(&json_sso).is_err(),
            "from_json must reject bad idp_sso_url `{bad:?}`"
        );

        let json_acs = json!({
            "sp_entity_id": "https://appliance.example.test/v1/saml/metadata",
            "acs_url": bad,
            "idp_entity_id": "https://idp.example.test/metadata",
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_signing_certs_b64": [base64_encode_standard(&cert_der)],
            "group_bindings": [{"group": "eng", "grants": ["enrolled-reader"]}]
        });
        assert!(
            SamlConfig::from_json(&json_acs).is_err(),
            "from_json must reject bad acs_url `{bad:?}`"
        );
    }
}

#[test]
fn saml_config_rejects_control_chars_in_entity_ids() {
    let cert_der = test_cert_der();
    for bad in [
        "https://entity.example.test\r\nX-Injected: 1",
        "https://entity.example.test\n",
        "https://entity.example.test\r",
        "https://entity.example.test\0",
    ] {
        let mut cfg_sp = valid_saml_config(cert_der.clone());
        cfg_sp.sp_entity_id = bad.to_owned();
        let err = cfg_sp
            .validate()
            .expect_err("validate must reject control chars in sp_entity_id");
        assert!(err.contains("sp_entity_id"), "unexpected error: {err}");
        assert!(
            SamlConfig::from_json(&cfg_sp.to_json()).is_err(),
            "from_json must reject control chars in sp_entity_id `{bad:?}`"
        );

        let mut cfg_idp = valid_saml_config(cert_der.clone());
        cfg_idp.idp_entity_id = bad.to_owned();
        let err = cfg_idp
            .validate()
            .expect_err("validate must reject control chars in idp_entity_id");
        assert!(err.contains("idp_entity_id"), "unexpected error: {err}");
        assert!(
            SamlConfig::from_json(&cfg_idp.to_json()).is_err(),
            "from_json must reject control chars in idp_entity_id `{bad:?}`"
        );
    }
}

#[test]
fn build_sp_login_redirect_rejects_malformed_legacy_idp_sso_url() {
    let mut cfg = valid_saml_config(test_cert_der());
    cfg.idp_sso_url = "https://idp.example.test/sso\r\nX-Injected-Header: canary".to_owned();
    let err = build_sp_login_redirect(&cfg, None, 1_750_000_000)
        .expect_err("build_sp_login_redirect must reject CRLF in legacy idp_sso_url");
    assert!(err.contains("idp_sso_url"), "unexpected error: {err}");
}
