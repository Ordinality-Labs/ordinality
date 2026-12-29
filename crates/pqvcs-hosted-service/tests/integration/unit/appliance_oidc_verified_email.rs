use std::fs;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, load_iam_state,
    revoke_user_credential, sign_es256_jwt, verify_oidc_jwt, AdminAuthConfig, BootstrapOptions,
    OidcConfig, OidcExchangeServer, OidcGroupBinding,
};
use serde_json::{json, Value};

use super::appliance::{random_bytes, tls13_http_request};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn scim_req(
    addr: SocketAddr,
    ca_der: &[u8],
    method: &str,
    path: &str,
    token: &str,
    body: Option<&Value>,
) -> (u16, Value) {
    let body_str = body.map(Value::to_string).unwrap_or_default();
    let raw = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer {token}\r\nContent-Type: application/scim+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        )
    };
    let (status, resp_body) = tls13_http_request(addr, ca_der, "appliance.ordinality.local", &raw);
    let parsed = if resp_body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({ "raw": resp_body }))
    };
    (status, parsed)
}

fn exchange_token(addr: SocketAddr, ca_der: &[u8], id_token: &str) -> (u16, Value) {
    let body = serde_json::to_string(&json!({ "id_token": id_token })).expect("exchange body");
    let raw = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let (status, resp_body) = tls13_http_request(addr, ca_der, "appliance.ordinality.local", &raw);
    let parsed = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({ "raw": resp_body }));
    (status, parsed)
}

#[test]
fn verify_oidc_jwt_requires_email_verified_true_and_trims_non_empty_email() {
    let key = generate_es256_signing_key().expect("es256 key");
    let now_secs = now_ms() / 1000;

    let (verified_jwt, jwk) = sign_es256_jwt(
        &key,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-test",
            "sub": "user-verified",
            "email": "  verified@example.test  ",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign verified jwt");

    let cfg = OidcConfig {
        issuer: "https://idp.example.test".to_owned(),
        audience: "ordinality-test".to_owned(),
        groups_claim: "groups".to_owned(),
        cert_ttl_secs: 3600,
        jwks: vec![jwk],
        jwks_uri: None,
        jwks_refresh_secs: 300,
        jwks_ca_cert_file: None,
        group_bindings: vec![OidcGroupBinding {
            group: "engineering".to_owned(),
            grants: vec!["enrolled-reader".to_owned()],
            repository_ids: Vec::new(),
        }],
    };

    let verified_claims = verify_oidc_jwt(&verified_jwt, &cfg, now_secs).expect("verify");
    assert_eq!(
        verified_claims.email.as_deref(),
        Some("verified@example.test")
    );

    // email_verified: false -> email must be None.
    let (false_jwt, _) = sign_es256_jwt(
        &key,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-test",
            "sub": "user-false",
            "email": "unverified@example.test",
            "email_verified": false,
            "groups": ["engineering"],
            "exp": now_secs + 600,
        }),
    )
    .expect("sign false jwt");
    let false_claims = verify_oidc_jwt(&false_jwt, &cfg, now_secs).expect("verify");
    assert_eq!(false_claims.email, None);

    // Omitted email_verified -> email must be None.
    let (omitted_jwt, _) = sign_es256_jwt(
        &key,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-test",
            "sub": "user-omitted",
            "email": "omitted@example.test",
            "groups": ["engineering"],
            "exp": now_secs + 600,
        }),
    )
    .expect("sign omitted jwt");
    let omitted_claims = verify_oidc_jwt(&omitted_jwt, &cfg, now_secs).expect("verify");
    assert_eq!(omitted_claims.email, None);

    // Non-boolean email_verified ("true") -> email must be None.
    let (string_bool_jwt, _) = sign_es256_jwt(
        &key,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-test",
            "sub": "user-string-bool",
            "email": "stringbool@example.test",
            "email_verified": "true",
            "groups": ["engineering"],
            "exp": now_secs + 600,
        }),
    )
    .expect("sign string bool jwt");
    let string_bool_claims = verify_oidc_jwt(&string_bool_jwt, &cfg, now_secs).expect("verify");
    assert_eq!(string_bool_claims.email, None);

    // Blank email with email_verified: true -> email must be None.
    let (blank_jwt, _) = sign_es256_jwt(
        &key,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-test",
            "sub": "user-blank",
            "email": "   ",
            "email_verified": true,
            "groups": ["engineering"],
            "exp": now_secs + 600,
        }),
    )
    .expect("sign blank jwt");
    let blank_claims = verify_oidc_jwt(&blank_jwt, &cfg, now_secs).expect("verify");
    assert_eq!(blank_claims.email, None);
}

#[test]
fn unverified_oidc_email_cannot_shadow_verified_user_in_scim_patch_or_delete() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-oidc-verified-email-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let signing_pkcs8 = generate_es256_signing_key().expect("key");
    let now_secs = now_ms() / 1000;

    let (unverified_tok, jwk) = sign_es256_jwt(
        &signing_pkcs8,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-scim",
            "sub": "000-user-a",
            "email": "shared@example.test",
            "email_verified": false,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign unverified jwt");

    let (verified_tok, _) = sign_es256_jwt(
        &signing_pkcs8,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-scim",
            "sub": "zzz-user-b",
            "email": "shared@example.test",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign verified jwt");

    configure_oidc(
        &dir,
        OidcConfig {
            issuer: "https://idp.example.test".to_owned(),
            audience: "ordinality-scim".to_owned(),
            groups_claim: "groups".to_owned(),
            cert_ttl_secs: 3600,
            jwks: vec![jwk],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_ca_cert_file: None,
            group_bindings: vec![OidcGroupBinding {
                group: "engineering".to_owned(),
                grants: vec!["enrolled-reader".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms(),
    )
    .expect("configure oidc");

    let auth = AdminAuthConfig::default()
        .with_scim_token("okta-scim", "scim-secret")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    let (st_a, _) = exchange_token(server.addr(), &ca_der, &unverified_tok);
    assert_eq!(st_a, 200);

    // 000-user-a has email_verified: false, so it cannot be looked up by email via SCIM.
    let (st_unverified_lookup, _) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        None,
    );
    assert_eq!(st_unverified_lookup, 404);

    let (st_b, _) = exchange_token(server.addr(), &ca_der, &verified_tok);
    assert_eq!(st_b, 200);

    // iam-state.json must store no email for 000-user-a and verified email for zzz-user-b.
    let state = load_iam_state(&dir).expect("load iam state");
    let cred_a = state
        .issued_credentials
        .iter()
        .find(|c| c.subject == "000-user-a")
        .expect("cred a");
    let cred_b = state
        .issued_credentials
        .iter()
        .find(|c| c.subject == "zzz-user-b")
        .expect("cred b");
    assert_eq!(cred_a.email, None);
    assert_eq!(cred_b.email.as_deref(), Some("shared@example.test"));

    // 000-user-a appears in SCIM with userName == subject and no email.
    let (st_get_a, user_a) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/000-user-a",
        "scim-secret",
        None,
    );
    assert_eq!(st_get_a, 200);
    assert_eq!(user_a["userName"], "000-user-a");
    assert_eq!(user_a["emails"], json!([]));

    // PATCH by shared@example.test deactivates zzz-user-b, not 000-user-a.
    let (st_patch, patch_val) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "replace", "path": "active", "value": false }
            ]
        })),
    );
    assert_eq!(st_patch, 200, "PATCH failed: {patch_val}");
    assert_eq!(patch_val["id"], "zzz-user-b");
    assert_eq!(patch_val["active"], Value::Bool(false));

    let (st_get_b, user_b) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/zzz-user-b",
        "scim-secret",
        None,
    );
    assert_eq!(st_get_b, 200);
    assert_eq!(user_b["active"], Value::Bool(false));

    let (st_get_a_after, user_a_after) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/000-user-a",
        "scim-secret",
        None,
    );
    assert_eq!(st_get_a_after, 200);
    assert_eq!(user_a_after["active"], Value::Bool(true));

    // DELETE by shared@example.test targets zzz-user-b and leaves 000-user-a active.
    let (st_del, _) = scim_req(
        server.addr(),
        &ca_der,
        "DELETE",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        None,
    );
    assert_eq!(st_del, 204);

    let (st_get_a_final, user_a_final) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/000-user-a",
        "scim-secret",
        None,
    );
    assert_eq!(st_get_a_final, 200);
    assert_eq!(user_a_final["active"], Value::Bool(true));

    let (st_lookup_after_del, lookup_after_del) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        None,
    );
    assert_eq!(st_lookup_after_del, 200);
    assert_eq!(lookup_after_del["id"], "zzz-user-b");
    assert_eq!(lookup_after_del["active"], Value::Bool(false));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_colliding_emails_in_iam_state_return_scim_conflict_and_guard_revocation() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-legacy-email-collision-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let signing_pkcs8 = generate_es256_signing_key().expect("key");
    let now_secs = now_ms() / 1000;

    let (tok_a, jwk) = sign_es256_jwt(
        &signing_pkcs8,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-scim",
            "sub": "000-user-a",
            "email": "shared@example.test",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign tok a");

    let (tok_b, _) = sign_es256_jwt(
        &signing_pkcs8,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-scim",
            "sub": "zzz-user-b",
            "email": "shared@example.test",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign tok b");

    let (tok_c, _) = sign_es256_jwt(
        &signing_pkcs8,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-scim",
            "sub": "exact@example.test",
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign tok c");

    let (tok_d, _) = sign_es256_jwt(
        &signing_pkcs8,
        "k1",
        &json!({
            "iss": "https://idp.example.test",
            "aud": "ordinality-scim",
            "sub": "user-d",
            "email": "exact@example.test",
            "email_verified": true,
            "groups": ["engineering"],
            "iat": now_secs,
            "exp": now_secs + 600,
        }),
    )
    .expect("sign tok d");

    configure_oidc(
        &dir,
        OidcConfig {
            issuer: "https://idp.example.test".to_owned(),
            audience: "ordinality-scim".to_owned(),
            groups_claim: "groups".to_owned(),
            cert_ttl_secs: 3600,
            jwks: vec![jwk],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_ca_cert_file: None,
            group_bindings: vec![OidcGroupBinding {
                group: "engineering".to_owned(),
                grants: vec!["enrolled-reader".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms(),
    )
    .expect("configure oidc");

    let auth = AdminAuthConfig::default()
        .with_scim_token("okta-scim", "scim-secret")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    for tok in [&tok_a, &tok_b, &tok_c, &tok_d] {
        let (st, _) = exchange_token(server.addr(), &ca_der, tok);
        assert_eq!(st, 200);
    }

    // Ambiguous SCIM GET, PUT, PATCH, DELETE by colliding email must return 409 Conflict.
    let (st_get, get_err) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        None,
    );
    assert_eq!(st_get, 409, "GET conflict expected: {get_err}");
    assert_eq!(get_err["scimType"], "uniqueness");

    let (st_patch, patch_err) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }]
        })),
    );
    assert_eq!(st_patch, 409, "PATCH conflict expected: {patch_err}");

    let (st_put, put_err) = scim_req(
        server.addr(),
        &ca_der,
        "PUT",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        Some(&json!({
            "userName": "shared@example.test",
            "active": false
        })),
    );
    assert_eq!(st_put, 409, "PUT conflict expected: {put_err}");

    let (st_del, del_err) = scim_req(
        server.addr(),
        &ca_der,
        "DELETE",
        "/scim/v2/Users/shared%40example.test",
        "scim-secret",
        None,
    );
    assert_eq!(st_del, 409, "DELETE conflict expected: {del_err}");

    // Ambiguous email revocation via IAM must error without revoking either subject.
    let rev_err = revoke_user_credential(&dir, "shared@example.test", now_ms())
        .expect_err("ambiguous email revocation must fail");
    assert!(
        rev_err.contains("ambiguous email"),
        "unexpected error: {rev_err}"
    );
    let state = load_iam_state(&dir).expect("load iam state");
    assert!(state
        .issued_credentials
        .iter()
        .filter(|c| c.subject == "000-user-a" || c.subject == "zzz-user-b")
        .all(|c| !c.revoked));

    // Exact id lookup and PATCH still works for zzz-user-b and only revokes zzz-user-b.
    let (st_exact_patch, exact_val) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        "/scim/v2/Users/zzz-user-b",
        "scim-secret",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }]
        })),
    );
    assert_eq!(st_exact_patch, 200, "exact PATCH failed: {exact_val}");
    assert_eq!(exact_val["id"], "zzz-user-b");
    assert_eq!(exact_val["active"], Value::Bool(false));

    let state_after_patch = load_iam_state(&dir).expect("load iam state");
    let cred_a = state_after_patch
        .issued_credentials
        .iter()
        .find(|c| c.subject == "000-user-a")
        .expect("cred a");
    let cred_b = state_after_patch
        .issued_credentials
        .iter()
        .find(|c| c.subject == "zzz-user-b")
        .expect("cred b");
    assert!(!cred_a.revoked, "000-user-a must remain active");
    assert!(cred_b.revoked, "zzz-user-b must be revoked");

    // Direct subject match takes precedence over email match in revoke_user_credential.
    let rev_exact =
        revoke_user_credential(&dir, "exact@example.test", now_ms()).expect("exact subject revoke");
    assert_eq!(rev_exact.revoked_identities.len(), 1);
    let state_after_exact = load_iam_state(&dir).expect("load iam state");
    let cred_c = state_after_exact
        .issued_credentials
        .iter()
        .find(|c| c.subject == "exact@example.test")
        .expect("cred c");
    let cred_d = state_after_exact
        .issued_credentials
        .iter()
        .find(|c| c.subject == "user-d")
        .expect("cred d");
    assert!(cred_c.revoked, "exact@example.test subject must be revoked");
    assert!(
        !cred_d.revoked,
        "user-d sharing email exact@example.test must not be revoked"
    );

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
