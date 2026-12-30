use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, configure_oidc, generate_es256_signing_key, load_iam_state,
    sign_es256_jwt, AdminAuthConfig, BootstrapOptions, OidcConfig, OidcExchangeServer,
    OidcGroupBinding,
};
use serde_json::{json, Value};

use super::appliance::{random_bytes, tls13_http_request};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn verify_audit_chain(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).expect("read audit jsonl");
    let records: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit jsonl line"))
        .collect();
    assert!(!records.is_empty(), "expected non-empty audit log");
    let mut prev_digest = "0".repeat(96);
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(rec["revision"].as_u64(), Some((idx + 1) as u64));
        assert_eq!(rec["prev_digest"].as_str(), Some(prev_digest.as_str()));
        prev_digest = rec["event_digest"]
            .as_str()
            .expect("event_digest")
            .to_owned();
        assert_eq!(prev_digest.len(), 96);
    }
    records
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

#[test]
fn scim_v2_discovery_endpoints_return_rfc7644_metadata() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-discovery-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let auth = AdminAuthConfig::default()
        .with_scim_token("okta-scim", "scim-discovery-tok")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Unauthenticated discovery must fail closed with 401.
    let (st_unauth, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        "GET /scim/v2/ServiceProviderConfig HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_unauth, 401);

    let (st_spc, spc) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/ServiceProviderConfig",
        "scim-discovery-tok",
        None,
    );
    assert_eq!(st_spc, 200);
    assert_eq!(spc["patch"]["supported"], Value::Bool(true));
    assert_eq!(spc["filter"]["supported"], Value::Bool(true));

    let (st_rt, rt) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/ResourceTypes",
        "scim-discovery-tok",
        None,
    );
    assert_eq!(st_rt, 200);
    assert_eq!(rt["totalResults"], json!(2));

    let (st_sch, sch) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Schemas",
        "scim-discovery-tok",
        None,
    );
    assert_eq!(st_sch, 200);
    assert_eq!(sch["totalResults"], json!(2));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scim_v2_users_full_crud_reactivation_conflict_and_login_enforcement() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-users-crud-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let pkcs8 = generate_es256_signing_key().expect("es256 key");
    let now_s = now_ms() / 1000;
    let (alice_jwt, jwk) = sign_es256_jwt(
        &pkcs8,
        "kid-scim-users",
        &json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": "alice@example.com",
            "email": "alice@example.com",
            "groups": ["eng"],
            "iat": now_s.saturating_sub(10),
            "exp": now_s + 300
        }),
    )
    .expect("sign jwt");
    configure_oidc(
        &dir,
        OidcConfig {
            issuer: "https://idp.example.com".to_owned(),
            audience: "ordinality-appliance".to_owned(),
            groups_claim: "groups".to_owned(),
            cert_ttl_secs: 3600,
            jwks: vec![jwk],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_ca_cert_file: None,
            group_bindings: vec![OidcGroupBinding {
                group: "eng".to_owned(),
                grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms(),
    )
    .expect("configure oidc");

    let auth = AdminAuthConfig::default()
        .with_scim_token("okta-scim", "scim-users-tok")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // 1. Pre-provision Alice before her first login (POST /scim/v2/Users -> 201).
    let (st_create, created) = scim_req(
        server.addr(),
        &ca_der,
        "POST",
        "/scim/v2/Users",
        "scim-users-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "alice@example.com",
            "externalId": "ext-alice-001",
            "displayName": "Alice Example",
            "emails": [{"value": "alice@example.com", "primary": true}],
            "active": true
        })),
    );
    assert_eq!(st_create, 201, "create user response: {created}");
    let alice_id = created["id"].as_str().expect("alice id").to_owned();
    assert_eq!(created["userName"], "alice@example.com");
    assert_eq!(created["active"], Value::Bool(true));

    // 2. Duplicate userName -> 409 Conflict.
    let (st_dup, _) = scim_req(
        server.addr(),
        &ca_der,
        "POST",
        "/scim/v2/Users",
        "scim-users-tok",
        Some(&json!({
            "userName": "alice@example.com",
            "active": true
        })),
    );
    assert_eq!(st_dup, 409);

    // 3. Create Bob and verify pagination + filter on GET /scim/v2/Users.
    let (st_bob, _) = scim_req(
        server.addr(),
        &ca_der,
        "POST",
        "/scim/v2/Users",
        "scim-users-tok",
        Some(&json!({
            "userName": "bob@example.com",
            "displayName": "Bob Example",
            "active": true
        })),
    );
    assert_eq!(st_bob, 201);

    let (st_page, page) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users?startIndex=1&count=1",
        "scim-users-tok",
        None,
    );
    assert_eq!(st_page, 200);
    assert_eq!(page["totalResults"], json!(2));
    assert_eq!(page["itemsPerPage"], json!(1));
    assert_eq!(page["Resources"].as_array().expect("resources").len(), 1);

    // 4. PUT /scim/v2/Users/{id} replaces profile fields.
    let (st_put, put_val) = scim_req(
        server.addr(),
        &ca_der,
        "PUT",
        &format!("/scim/v2/Users/{alice_id}"),
        "scim-users-tok",
        Some(&json!({
            "userName": "alice@example.com",
            "externalId": "ext-alice-002",
            "displayName": "Alice Updated",
            "emails": [{"value": "alice.updated@example.com", "primary": true}],
            "active": true
        })),
    );
    assert_eq!(st_put, 200);
    assert_eq!(put_val["displayName"], "Alice Updated");
    assert_eq!(put_val["externalId"], "ext-alice-002");

    // 5. Alice logs in via OIDC successfully while active.
    let login_body = json!({ "id_token": alice_jwt }).to_string();
    let login_req = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
        login_body.len()
    );
    let (st_login1, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &login_req,
    );
    assert_eq!(st_login1, 200, "active pre-provisioned user should log in");

    // 6. PATCH active=false revokes credentials AND blocks fresh OIDC login.
    let (st_deact, deact) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        &format!("/scim/v2/Users/{alice_id}"),
        "scim-users-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "displayName", "value": "Alice Suspended"},
                {"op": "replace", "path": "active", "value": false}
            ]
        })),
    );
    assert_eq!(st_deact, 200);
    assert_eq!(deact["active"], Value::Bool(false));
    assert_eq!(deact["displayName"], "Alice Suspended");

    let (st_login_blocked, blocked_body) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &login_req,
    );
    assert_eq!(
        st_login_blocked, 403,
        "deactivated SCIM user must be blocked from OIDC login: {blocked_body}"
    );

    // 7. PATCH active=true reactivates Alice and permits a fresh OIDC login.
    let (st_react, react) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        &format!("/scim/v2/Users/{alice_id}"),
        "scim-users-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": true}]
        })),
    );
    assert_eq!(st_react, 200);
    assert_eq!(react["active"], Value::Bool(true));

    let (st_login_restored, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &login_req,
    );
    assert_eq!(
        st_login_restored, 200,
        "reactivated SCIM user must be permitted to log in again"
    );

    // 8. DELETE /scim/v2/Users/{id} -> 204 and removes user from directory.
    let (st_del, _) = scim_req(
        server.addr(),
        &ca_der,
        "DELETE",
        &format!("/scim/v2/Users/{alice_id}"),
        "scim-users-tok",
        None,
    );
    assert_eq!(st_del, 204);

    let (st_missing, _) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        &format!("/scim/v2/Users/{alice_id}"),
        "scim-users-tok",
        None,
    );
    assert_eq!(st_missing, 404);

    // Verify chained SIEM audit log recorded SCIM events cleanly.
    let events = verify_audit_chain(&dir.join("data/audit/events.jsonl"));
    assert!(events.iter().any(|e| e["action"] == "scim-user-create"));
    assert!(events.iter().any(|e| e["action"] == "scim-user-replace"));
    assert!(events.iter().any(|e| e["action"] == "scim-user-patch"));
    assert!(events
        .iter()
        .any(|e| e["action"] == "grant-revoke" || e["action"] == "scim-user-delete"));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scim_v2_groups_crud_merges_rbac_grants_for_oidc_login() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-groups-rbac-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let pkcs8 = generate_es256_signing_key().expect("es256 key");
    let now_s = now_ms() / 1000;
    let (carol_jwt, jwk) = sign_es256_jwt(
        &pkcs8,
        "kid-scim-groups",
        &json!({
            "iss": "https://idp.example.com",
            "aud": "ordinality-appliance",
            "sub": "carol@example.com",
            "groups": [],
            "iat": now_s.saturating_sub(10),
            "exp": now_s + 300
        }),
    )
    .expect("sign jwt");
    configure_oidc(
        &dir,
        OidcConfig {
            issuer: "https://idp.example.com".to_owned(),
            audience: "ordinality-appliance".to_owned(),
            groups_claim: "groups".to_owned(),
            cert_ttl_secs: 3600,
            jwks: vec![jwk],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_ca_cert_file: None,
            group_bindings: vec![OidcGroupBinding {
                group: "scim-engineers".to_owned(),
                grants: vec!["enrolled-reader".to_owned(), "evidence-writer".to_owned()],
                repository_ids: Vec::new(),
            }],
        },
        now_ms(),
    )
    .expect("configure oidc");

    let auth = AdminAuthConfig::default()
        .with_scim_token("entra-scim", "scim-groups-tok")
        .expect("scim token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    // Pre-provision Carol via SCIM (no groups yet).
    let (st_u, user_val) = scim_req(
        server.addr(),
        &ca_der,
        "POST",
        "/scim/v2/Users",
        "scim-groups-tok",
        Some(&json!({
            "userName": "carol@example.com",
            "active": true
        })),
    );
    assert_eq!(st_u, 201);
    let carol_id = user_val["id"].as_str().expect("carol id").to_owned();

    // Carol's OIDC JWT has empty groups -> login must fail with 403 before SCIM group membership.
    let login_body = json!({ "id_token": carol_jwt }).to_string();
    let login_req = format!(
        "POST /v1/oidc/exchange HTTP/1.1\r\nHost: appliance.ordinality.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
        login_body.len()
    );
    let (st_before, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &login_req,
    );
    assert_eq!(st_before, 403, "expected 403 without group membership");

    // Create SCIM group `scim-engineers` with Carol as a member.
    let (st_g, group_val) = scim_req(
        server.addr(),
        &ca_der,
        "POST",
        "/scim/v2/Groups",
        "scim-groups-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "scim-engineers",
            "members": [{"value": carol_id, "display": "carol@example.com"}]
        })),
    );
    assert_eq!(st_g, 201, "create group: {group_val}");
    let group_id = group_val["id"].as_str().expect("group id").to_owned();

    // Now Carol's OIDC login succeeds because SCIM group `scim-engineers` is merged into RBAC!
    let (st_after, body_after) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &login_req,
    );
    assert_eq!(
        st_after, 200,
        "SCIM group membership should grant OIDC RBAC access: {body_after}"
    );
    let login_json: Value = serde_json::from_str(&body_after).expect("json");
    let grants = login_json["grants"].as_array().expect("grants");
    assert!(grants.iter().any(|g| g == "evidence-writer"));

    // PATCH remove Carol via SCIM filter path `members[value eq "..."]`.
    let (st_patch, patched_group) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        &format!("/scim/v2/Groups/{group_id}"),
        "scim-groups-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "remove", "path": format!("members[value eq \"{carol_id}\"]")}
            ]
        })),
    );
    assert_eq!(st_patch, 200);
    assert!(patched_group["members"]
        .as_array()
        .expect("members")
        .is_empty());

    // After removal from SCIM group, Carol's fresh login fails closed again.
    let (st_removed, _) = tls13_http_request(
        server.addr(),
        &ca_der,
        "appliance.ordinality.local",
        &login_req,
    );
    assert_eq!(st_removed, 403);

    // DELETE /scim/v2/Groups/{id} -> 204.
    let (st_del, _) = scim_req(
        server.addr(),
        &ca_der,
        "DELETE",
        &format!("/scim/v2/Groups/{group_id}"),
        "scim-groups-tok",
        None,
    );
    assert_eq!(st_del, 204);

    let events = verify_audit_chain(&dir.join("data/audit/events.jsonl"));
    assert!(events.iter().any(|e| e["action"] == "scim-group-create"));
    assert!(events.iter().any(|e| e["action"] == "scim-group-patch"));
    assert!(events.iter().any(|e| e["action"] == "scim-group-delete"));

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_iam_state_without_scim_or_saml_fields_loads_cleanly() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-legacy-iam-{}",
        hex::encode(random_bytes::<8>())
    ));
    let _ = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let state_path = dir.join("iam-state.json");
    let mut val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read iam-state")).expect("json");
    let obj = val.as_object_mut().expect("object");
    obj.remove("scim_users");
    obj.remove("scim_groups");
    obj.remove("saml");
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&val).expect("serialize"),
    )
    .expect("write legacy iam-state");

    let loaded = load_iam_state(&dir).expect("load legacy iam-state");
    assert!(loaded.scim_users.is_empty());
    assert!(loaded.scim_groups.is_empty());
    assert!(loaded.saml.is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scim_indexed_users_exact_id_fast_path_ambiguity_and_audit_chain() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-indexed-scale-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let now = now_ms();
    let state_path = dir.join("iam-state.json");
    let mut state_val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read iam-state")).expect("json");

    let user_json = |id: &str, ext: &str, uname: &str, email: &str| {
        json!({
            "id": id, "external_id": ext, "user_name": uname, "display_name": id,
            "email": email, "active": true, "created_at_ms": now, "updated_at_ms": now
        })
    };
    let cred_json = |subject: &str, email: Option<&str>, peer: &str, byte: &str| {
        json!({
            "subject": subject, "email": email, "peer_identity": peer,
            "leaf_digest_hex": byte.repeat(48), "secret_file": format!("secrets/{peer}.key"),
            "grants": ["enrolled-reader"], "repository_ids": [], "issued_at_ms": now,
            "expires_at_ms": now + 60_000, "revoked": false, "revoked_at_ms": null
        })
    };
    let mut scim_users = vec![
        user_json(
            "usr-CaseId-01",
            "Ext-Exact-01",
            "Alice.Case@Example.COM",
            "Shared.Email@Example.COM",
        ),
        user_json(
            "usr-CaseId-02",
            "Ext-Exact-02",
            "Bob.Case@Example.COM",
            "shared.email@example.com",
        ),
    ];
    let mut issued_creds = vec![
        // Should deduplicate against usr-CaseId-01 via case-insensitive userName / exact externalId.
        cred_json("alice.case@example.com", None, "peer-alice-1", "aa"),
        cred_json("Ext-Exact-01", None, "peer-alice-2", "bb"),
        // Case-mismatched externalId must NOT match SCIM user -> exposed as legacy user.
        cred_json(
            "ext-exact-01",
            Some("legacy.case@example.com"),
            "peer-legacy-case",
            "cc",
        ),
    ];

    let bulk_count = 400usize;
    for i in 0..bulk_count {
        scim_users.push(user_json(
            &format!("usr-bulk-{i:04}"),
            &format!("ext-bulk-{i:04}"),
            &format!("Bulk.{i:04}@Example.COM"),
            &format!("bulk.mail.{i:04}@example.com"),
        ));
        issued_creds.push(cred_json(
            &format!("oidc-bulk-{i:04}"),
            Some(&format!("BULK.MAIL.{i:04}@EXAMPLE.COM")),
            &format!("peer-bulk-{i:04}"),
            "dd",
        ));
    }

    let obj = state_val.as_object_mut().expect("object");
    obj.insert("scim_users".to_owned(), Value::Array(scim_users));
    obj.insert("issued_credentials".to_owned(), Value::Array(issued_creds));
    obj.insert(
        "scim_groups".to_owned(),
        json!([{
            "id": "grp-eng-01", "external_id": "ext-grp-01", "display_name": "eng",
            "members": ["usr-CaseId-01"], "created_at_ms": now, "updated_at_ms": now
        }]),
    );
    fs::write(
        &state_path,
        serde_json::to_vec(&state_val).expect("serialize state"),
    )
    .expect("write state");

    let auth = AdminAuthConfig::default()
        .with_admin_token("ops-admin", "admin-scale-tok")
        .expect("admin token");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");
    let get = |path: &str| scim_req(server.addr(), &ca_der, "GET", path, "admin-scale-tok", None);

    // 1. GET /scim/v2/Users returns 2 + bulk_count SCIM users + 1 legacy user (ext-exact-01).
    let (st_list, list_val) = get("/scim/v2/Users?startIndex=1&count=5");
    assert_eq!(st_list, 200);
    assert_eq!(list_val["totalResults"], json!(bulk_count + 3));

    // 2. Exact SCIM user ID fast path succeeds even when email is shared.
    let exact_id = "usr-CaseId-01";
    let (st_get_exact, exact_val) = get(&format!("/scim/v2/Users/{exact_id}"));
    assert_eq!(st_get_exact, 200);
    assert_eq!(exact_val["id"], exact_id);

    // 3. Fallback path still finds legacy credential user.
    let legacy_id = "ext-exact-01";
    let (st_get_legacy, legacy_val) = get(&format!("/scim/v2/Users/{legacy_id}"));
    assert_eq!(st_get_legacy, 200);
    assert_eq!(legacy_val["id"], legacy_id);

    // 4. Shared email lookup still triggers 409 Conflict ambiguity check.
    let ambig_email = "shared.email%40example.com";
    assert_eq!(get(&format!("/scim/v2/Users/{ambig_email}")).0, 409);

    // 5. Group GET/LIST and Admin repo LIST reuse loaded state for governance audit logging.
    assert_eq!(get("/scim/v2/Groups").0, 200);
    assert_eq!(get("/scim/v2/Groups/grp-eng-01").0, 200);
    assert_eq!(get("/v1/admin/repos").0, 200);

    // Verify chained SIEM audit log preserved all governance events cleanly.
    let events = verify_audit_chain(&dir.join("data/audit/events.jsonl"));
    for expected_action in [
        "scim-user-list",
        "scim-user-get",
        "scim-group-list",
        "scim-group-get",
        "repo-list",
    ] {
        assert!(
            events.iter().any(|e| e["action"] == expected_action),
            "missing audit action {expected_action}"
        );
    }

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
