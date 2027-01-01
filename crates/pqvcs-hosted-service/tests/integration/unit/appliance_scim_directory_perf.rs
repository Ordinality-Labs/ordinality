use std::fs;
use std::net::SocketAddr;
use std::time::Instant;

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, AdminAuthConfig, BootstrapOptions, OidcExchangeServer,
};
use serde_json::{json, Value};

use super::appliance::random_bytes;
use super::appliance_scim_directory::{now_ms, scim_req, verify_audit_chain};

pub(super) fn synth_user(
    id: &str,
    ext: Option<&str>,
    name: &str,
    email: Option<&str>,
    now: u64,
) -> Value {
    json!({"id": id, "external_id": ext, "user_name": name, "display_name": name, "email": email, "active": true, "created_at_ms": now, "updated_at_ms": now})
}

pub(super) fn synth_cred(
    sub: &str,
    email: Option<&str>,
    idx: usize,
    exp: u64,
    revoked: bool,
    now: u64,
) -> Value {
    json!({"subject": sub, "email": email, "peer_identity": format!("peer-{idx}.ordinality.local"), "leaf_digest_hex": format!("{idx:096x}"), "secret_file": format!("secrets/peer-{idx}.key"), "grants": ["enrolled-reader"], "repository_ids": [], "issued_at_ms": now, "expires_at_ms": exp, "revoked": revoked, "revoked_at_ms": revoked.then_some(now)})
}

#[test]
fn scim_v2_large_directory_scaling_and_single_pass_audit_chain() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-scaling-{}",
        hex::encode(random_bytes::<8>())
    ));
    let out = bootstrap_appliance(&BootstrapOptions {
        output_dir: dir.clone(),
        skip_db: true,
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap");

    let (now, future, n_users, n_legacy) = (now_ms(), now_ms() + 3_600_000, 2_000usize, 50usize);
    let scim_users: Vec<Value> = (0..n_users)
        .map(|i| {
            synth_user(
                &format!("usr-scale-{i:04}"),
                Some(&format!("ext-scale-{i:04}")),
                &format!("User.{i:04}@Example.COM"),
                Some(&format!("mail.{i:04}@Example.COM")),
                now,
            )
        })
        .collect();
    let mut creds: Vec<Value> = (0..n_users)
        .map(|i| match i % 3 {
            0 => synth_cred(&format!("usr-scale-{i:04}"), None, i, future, false, now),
            1 => synth_cred(
                &format!("user.{i:04}@example.com"),
                None,
                i,
                future,
                false,
                now,
            ),
            _ => synth_cred(
                &format!("oidc-sub-{i:04}"),
                Some(&format!("MAIL.{i:04}@example.com")),
                i,
                future,
                false,
                now,
            ),
        })
        .collect();
    creds.extend((0..n_legacy).map(|j| {
        synth_cred(
            &format!("legacy-scale-{j:04}"),
            Some(&format!("legacy.{j:04}@example.com")),
            n_users + j,
            future,
            false,
            now,
        )
    }));
    let groups: Vec<Value> = (0..20usize)
        .map(|g| {
            json!({
                "id": format!("grp-scale-{g:04}"),
                "external_id": format!("ext-grp-{g:04}"),
                "display_name": format!("team-{g:04}"),
                "members": [format!("usr-scale-{g:04}")],
                "created_at_ms": now,
                "updated_at_ms": now,
            })
        })
        .collect();

    let state_path = dir.join("iam-state.json");
    let mut val: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read")).expect("json");
    let obj = val.as_object_mut().expect("object");
    obj.insert("scim_users".to_owned(), Value::Array(scim_users));
    obj.insert("issued_credentials".to_owned(), Value::Array(creds));
    obj.insert("scim_groups".to_owned(), Value::Array(groups));
    fs::write(&state_path, serde_json::to_vec(&val).expect("ser")).expect("write");

    let auth = AdminAuthConfig::default()
        .with_admin_token("ops-admin", "adm-tok")
        .expect("adm")
        .with_scim_token("okta-scim", "scim-tok")
        .expect("scim");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    let t0 = Instant::now();
    let (st_l, list) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        "/scim/v2/Users?startIndex=1&count=25",
        "scim-tok",
        None,
    );
    assert_eq!(
        (st_l, list["totalResults"].as_u64()),
        (200, Some((n_users + n_legacy) as u64))
    );
    assert!(t0.elapsed().as_secs() < 5, "slow list: {:?}", t0.elapsed());

    let target_id = "usr-scale-1500";
    let t1 = Instant::now();
    let (st_g, got) = scim_req(
        server.addr(),
        &ca_der,
        "GET",
        &format!("/scim/v2/Users/{target_id}"),
        "scim-tok",
        None,
    );
    assert_eq!((st_g, got["id"].as_str()), (200, Some(target_id)));
    assert!(t1.elapsed().as_secs() < 5, "slow get: {:?}", t1.elapsed());

    assert_eq!(
        scim_req(
            server.addr(),
            &ca_der,
            "GET",
            "/scim/v2/Groups?startIndex=1&count=10",
            "scim-tok",
            None
        )
        .0,
        200
    );
    assert_eq!(
        scim_req(
            server.addr(),
            &ca_der,
            "GET",
            "/scim/v2/Groups/grp-scale-0010",
            "scim-tok",
            None
        )
        .0,
        200
    );
    assert_eq!(
        scim_req(
            server.addr(),
            &ca_der,
            "GET",
            "/v1/admin/repos",
            "adm-tok",
            None
        )
        .0,
        200
    );

    let events = verify_audit_chain(&dir.join("data/audit/events.jsonl"));
    for act in [
        "scim-user-list",
        "scim-user-get",
        "scim-group-list",
        "scim-group-get",
        "repo-list",
    ] {
        assert!(events.iter().any(|e| e["action"] == act), "missing {act}");
    }
    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scim_v2_large_group_member_operations_scale_linearly() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-scim-group-scaling-{}",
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
        .with_scim_token("okta-scim", "scim-grp-tok")
        .expect("scim");
    let server = OidcExchangeServer::bind(dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind")
        .with_admin_auth(auth)
        .spawn()
        .expect("spawn");
    let ca_der = fs::read(&out.ca_cert_der).expect("ca.der");

    let member_count = 10_000usize;
    let mut create_members: Vec<Value> = (0..member_count)
        .map(|i| json!({ "value": format!("usr-grp-{i:05}") }))
        .collect();
    // Append a handful of duplicates (with surrounding whitespace) to verify order preservation.
    create_members.push(json!({ "value": " usr-grp-00000 " }));
    create_members.push(json!({ "value": "usr-grp-09999" }));

    let t_post = Instant::now();
    let (st_post, created) = scim_req(
        server.addr(),
        &ca_der,
        "POST",
        "/scim/v2/Groups",
        "scim-grp-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "large-eng",
            "externalId": "ext-large-eng",
            "members": create_members
        })),
    );
    let post_elapsed = t_post.elapsed();
    assert_eq!(st_post, 201, "POST large group failed: {created}");
    let group_id = created["id"].as_str().expect("group id").to_owned();
    let created_members = created["members"].as_array().expect("members");
    assert_eq!(created_members.len(), member_count);
    assert_eq!(created_members[0]["value"].as_str(), Some("usr-grp-00000"));
    assert_eq!(
        created_members[member_count - 1]["value"].as_str(),
        Some("usr-grp-09999")
    );

    // PUT replaces the group with 10,000 members (shifted range).
    let put_members: Vec<Value> = (0..member_count)
        .map(|i| json!({ "value": format!("usr-put-{i:05}") }))
        .collect();
    let t_put = Instant::now();
    let (st_put, replaced) = scim_req(
        server.addr(),
        &ca_der,
        "PUT",
        &format!("/scim/v2/Groups/{group_id}"),
        "scim-grp-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "large-eng",
            "members": put_members
        })),
    );
    let put_elapsed = t_put.elapsed();
    assert_eq!(st_put, 200, "PUT large group failed: {replaced}");
    assert_eq!(
        replaced["members"].as_array().expect("put members").len(),
        member_count
    );

    // PATCH adds 5,000 overlapping + 5,000 new members, then removes 5,000 members + 1 via filter.
    let add_members: Vec<Value> = (5_000..(member_count + 5_000))
        .map(|i| json!({ "value": format!("usr-put-{i:05}") }))
        .collect();
    let remove_members: Vec<Value> = (0..5_000)
        .map(|i| json!({ "value": format!("usr-put-{i:05}") }))
        .collect();
    let t_patch = Instant::now();
    let (st_patch, patched) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        &format!("/scim/v2/Groups/{group_id}"),
        "scim-grp-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "add", "path": "members", "value": add_members },
                { "op": "remove", "path": "members", "value": remove_members },
                { "op": "remove", "path": "members[value eq \"usr-put-05000\"]" }
            ]
        })),
    );
    let patch_elapsed = t_patch.elapsed();
    assert_eq!(st_patch, 200, "PATCH large group failed: {patched}");
    let patched_members = patched["members"].as_array().expect("patched members");
    assert_eq!(patched_members.len(), member_count - 1);
    assert_eq!(patched_members[0]["value"].as_str(), Some("usr-put-05001"));
    assert_eq!(
        patched_members[patched_members.len() - 1]["value"].as_str(),
        Some("usr-put-14999")
    );

    eprintln!(
        "[scim_v2_groups bench n={member_count}] POST={post_elapsed:?} PUT={put_elapsed:?} PATCH={patch_elapsed:?}"
    );
    assert!(
        post_elapsed.as_secs() < 5,
        "slow large-group POST: {post_elapsed:?}"
    );
    assert!(
        put_elapsed.as_secs() < 5,
        "slow large-group PUT: {put_elapsed:?}"
    );
    assert!(
        patch_elapsed.as_secs() < 5,
        "slow large-group PATCH: {patch_elapsed:?}"
    );

    // Pre-parsed PATCH operations fail with 400 before acquiring the IAM state lock / 404 lookup.
    let (st_bad_missing, _) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        "/scim/v2/Groups/nonexistent-group",
        "scim-grp-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": ["not-an-object"]
        })),
    );
    assert_eq!(st_bad_missing, 400);

    // Valid PATCH operation on a missing group still returns 404.
    let (st_missing, _) = scim_req(
        server.addr(),
        &ca_der,
        "PATCH",
        "/scim/v2/Groups/nonexistent-group",
        "scim-grp-tok",
        Some(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                { "op": "add", "path": "members", "value": [{ "value": "u1" }] }
            ]
        })),
    );
    assert_eq!(st_missing, 404);

    let events = verify_audit_chain(&dir.join("data/audit/events.jsonl"));
    for act in [
        "scim-group-create",
        "scim-group-replace",
        "scim-group-patch",
    ] {
        assert!(events.iter().any(|e| e["action"] == act), "missing {act}");
    }

    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
