use rcgen::ExtendedKeyUsagePurpose;
use serde_json::json;

use super::oidc::OidcGroupBinding;
use super::saml::{build_sp_login_redirect, SamlConfig};
use super::saml_xml::base64_encode_standard;
use super::ApplianceCa;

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
