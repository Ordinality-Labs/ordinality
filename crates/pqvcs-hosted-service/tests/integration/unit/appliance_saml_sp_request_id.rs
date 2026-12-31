use std::fs;
use std::net::SocketAddr;

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_saml, sign_saml_response_ecdsa_p256, BootstrapOptions,
    OidcExchangeServer, OidcGroupBinding, SamlConfig,
};

use super::appliance::random_bytes;
use super::appliance_saml_sp::{
    load_p256_cert_and_key_from_creds, now_ms, post_saml_acs_form, tls13_raw_http_request,
};

#[test]
fn saml_sp_login_request_id_is_single_use_and_stateless_under_unauthenticated_requests() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-saml-stateless-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let (idp_pkcs8, idp_cert_der) = load_p256_cert_and_key_from_creds(&out.client_credentials);
    let (rogue_pkcs8, rogue_cert_der) =
        load_p256_cert_and_key_from_creds(&out.operator_credentials);
    let sp_entity_id = "https://appliance.ordinality.local/v1/saml/metadata";
    let acs_url = "https://appliance.ordinality.local:8448/v1/saml/acs";
    let idp_entity_id = "https://idp.example.com/saml/metadata";

    configure_saml(
        &dir,
        SamlConfig {
            sp_entity_id: sp_entity_id.to_owned(),
            acs_url: acs_url.to_owned(),
            idp_entity_id: idp_entity_id.to_owned(),
            idp_sso_url: "https://idp.example.com/saml/sso".to_owned(),
            idp_signing_certs_der: vec![idp_cert_der.clone()],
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
        },
        now_ms(),
    )
    .expect("configure saml");

    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // 1. Capture a legitimate SP-initiated request ID.
    let (st_login, head_login, _) = tls13_raw_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /v1/saml/login HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_login, 302);
    let req_legit = head_login
        .lines()
        .find_map(|l| {
            l.strip_prefix("X-SAML-Request-ID: ")
                .or_else(|| l.strip_prefix("x-saml-request-id: "))
        })
        .expect("X-SAML-Request-ID header")
        .trim()
        .to_owned();
    assert!(req_legit.starts_with("_ord_"));
    assert!(req_legit.len() < 128);

    // 2. An unauthenticated caller submitting a rogue-signed assertion with
    //    req_legit must be rejected and must NOT consume req_legit.
    let now_s = now_ms() / 1000;
    let rogue_resp = sign_saml_response_ecdsa_p256(
        &rogue_pkcs8,
        &rogue_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_http_rogue_001",
        Some(&req_legit),
        now_s,
        true,
    )
    .expect("sign rogue");
    let (st_rogue, _) = post_saml_acs_form(server.addr(), &ca_der, &rogue_resp);
    assert!(st_rogue == 401 || st_rogue == 403);

    // 3. Valid IdP-signed SAMLResponse referencing req_legit succeeds with HTTP 200.
    let legit_resp = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_http_legit_001",
        Some(&req_legit),
        now_s,
        true,
    )
    .expect("sign legit");
    let (st_ok, body_ok) = post_saml_acs_form(server.addr(), &ca_der, &legit_resp);
    assert_eq!(
        st_ok, 200,
        "expected 200 for valid SP-initiated ACS: {body_ok}"
    );

    // 4. Reusing req_legit with a fresh Assertion/@ID is rejected as already consumed.
    let replay_irt = sign_saml_response_ecdsa_p256(
        &idp_pkcs8,
        &idp_cert_der,
        idp_entity_id,
        sp_entity_id,
        acs_url,
        "alice@example.com",
        Some("alice@example.com"),
        &["eng"],
        "_assert_http_legit_002",
        Some(&req_legit),
        now_s,
        true,
    )
    .expect("sign replay irt");
    let (st_replay, body_replay) = post_saml_acs_form(server.addr(), &ca_der, &replay_irt);
    assert!(
        st_replay == 401 || st_replay == 403,
        "reused InResponseTo must be rejected: {st_replay} {body_replay}"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
