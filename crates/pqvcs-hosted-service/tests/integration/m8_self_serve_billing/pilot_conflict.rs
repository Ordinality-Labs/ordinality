//! Regression tests ensuring unauthenticated `POST /v1/billing/pilot` rejects
//! tenants that already have a customer record in `BillingStore`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingHttpServer, BillingService,
    PilotChallengeRequest, PilotTrialRequest, PortalAuthRequest, PortalEmailSender, WebhookOutcome,
};
use pqvcs_hosted_service::license::current_time_ms;
use serde_json::{json, Value};

use super::{ml_dsa_keypair, CaptureEmailSender, MockStripeClient, TENANT_A_HEX, TENANT_B};

fn plain_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).expect("connect HTTP");
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes()).expect("write head");
    if !body.is_empty() {
        tcp.write_all(body).expect("write body");
    }
    tcp.flush().expect("flush");
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    let text = String::from_utf8(raw).expect("utf8 response");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("http status");
    (status, resp_body.to_owned())
}

#[test]
fn pilot_issuance_rejects_existing_paid_team_tenant_without_overwriting_owner() {
    let issuer = ml_dsa_keypair();
    let cfg = BillingConfig::new("whsec_team_protect", "price_team", "portal_secret_protect");
    let emails = Arc::new(CaptureEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        issuer,
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    // Seed an existing paid Team tenant via signed checkout.session.completed webhook.
    let completed_body = serde_json::to_vec(&json!({
        "id": "evt_team_seed_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_seed_01",
                "subscription": "sub_seed_01",
                "customer_email": "owner@corp.example",
                "metadata": {
                    "tenant_id_hex": TENANT_A_HEX,
                    "max_seats": "20",
                    "max_repos": "30"
                }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_team_protect", now_secs, &completed_body);
    let team_license = match svc
        .handle_stripe_webhook(&sig, &completed_body, now_ms)
        .expect("seed team tenant")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind billing http")
    .spawn()
    .expect("spawn billing http");

    // Unauthenticated POST /v1/billing/pilot/challenge and POST /v1/billing/pilot for the
    // existing Team tenant must fail with HTTP 409 without sending email or overwriting owner.
    let pilot_challenge_body = serde_json::to_vec(&json!({
        "work_email": "other@othercorp.example",
        "tenant_id_hex": TENANT_A_HEX,
        "organization": "OtherCorp"
    }))
    .unwrap();
    let (status, challenge_err_resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/pilot/challenge",
        &[("Content-Type", "application/json")],
        &pilot_challenge_body,
    );
    assert_eq!(status, 409);
    let challenge_err_json: Value = serde_json::from_str(&challenge_err_resp).unwrap();
    assert_eq!(challenge_err_json["code"], "ERR_BILLING_CONFLICT");

    let pilot_body = serde_json::to_vec(&json!({
        "work_email": "other@othercorp.example",
        "tenant_id_hex": TENANT_A_HEX,
        "organization": "OtherCorp",
        "max_seats": 1,
        "max_repos": 1,
        "challenge_code": "00000000000000000000000000000000"
    }))
    .unwrap();
    let (status, pilot_resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/pilot",
        &[("Content-Type", "application/json")],
        &pilot_body,
    );
    assert_eq!(status, 409);
    let err_json: Value = serde_json::from_str(&pilot_resp).unwrap();
    assert_eq!(err_json["code"], "ERR_BILLING_CONFLICT");
    assert!(!pilot_resp.contains("owner@corp.example"));
    assert!(!pilot_resp.contains("cus_seed_01"));

    // Second email must be rejected on portal auth (HTTP 401).
    let attacker_auth_body = serde_json::to_vec(&json!({
        "email": "other@othercorp.example",
        "tenant_id_hex": TENANT_A_HEX,
        "challenge_code": "00000000000000000000000000000000"
    }))
    .unwrap();
    let (status, _) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &attacker_auth_body,
    );
    assert_eq!(status, 401);

    // Original owner must retain portal auth (HTTP 200), Stripe portal access, and Team license state.
    let owner_challenge_body = serde_json::to_vec(&json!({
        "email": "owner@corp.example",
        "tenant_id_hex": TENANT_A_HEX
    }))
    .unwrap();
    let (status, _) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth/challenge",
        &[("Content-Type", "application/json")],
        &owner_challenge_body,
    );
    assert_eq!(status, 202);
    let owner_code = emails.last_code();
    let owner_auth_body = serde_json::to_vec(&json!({
        "email": "owner@corp.example",
        "tenant_id_hex": TENANT_A_HEX,
        "challenge_code": owner_code
    }))
    .unwrap();
    let (status, owner_auth_resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &owner_auth_body,
    );
    assert_eq!(status, 200);
    let owner_auth_json: Value = serde_json::from_str(&owner_auth_resp).unwrap();
    let bearer = format!(
        "Bearer {}",
        owner_auth_json["access_token"].as_str().unwrap()
    );

    let (status, list_resp) = plain_http_request(
        handle.addr(),
        "GET",
        "/v1/billing/portal/licenses",
        &[("Authorization", &bearer)],
        &[],
    );
    assert_eq!(status, 200);
    let list_json: Value = serde_json::from_str(&list_resp).unwrap();
    let licenses = list_json["licenses"].as_array().unwrap();
    assert_eq!(licenses.len(), 1);
    assert_eq!(licenses[0]["license_id"], team_license.license_id);
    assert_eq!(licenses[0]["billing_email"], "owner@corp.example");
    assert_eq!(licenses[0]["tier"], "team");
    assert_eq!(licenses[0]["max_seats"], 20);
    assert_eq!(licenses[0]["max_repos"], 30);

    let (status, portal_resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/session",
        &[
            ("Authorization", &bearer),
            ("Content-Type", "application/json"),
        ],
        b"{}",
    );
    assert_eq!(status, 200);
    let portal_json: Value = serde_json::from_str(&portal_resp).unwrap();
    assert_eq!(
        portal_json["portal_url"],
        "https://billing.stripe.com/p/session/cus_seed_01"
    );

    handle.shutdown();
}

#[test]
fn pilot_issuance_rejects_existing_pilot_tenant_after_cooldown_expiry() {
    let issuer = ml_dsa_keypair();
    let mut cfg = BillingConfig::new("whsec_pilot_protect", "price_x", "portal_pilot_protect");
    cfg.pilot_rate_limit_ms = 10_000;
    let emails = Arc::new(CaptureEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        issuer,
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    // First-time Pilot issuance for TENANT_A succeeds after email verification.
    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "owner@corp.example".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            organization: "Corp".to_owned(),
        },
        now_secs,
    )
    .expect("initial pilot challenge");
    let initial_code = emails.last_code();
    let initial = svc
        .issue_pilot_license(
            PilotTrialRequest {
                work_email: "owner@corp.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                max_seats: 15,
                max_repos: 20,
                organization: "Corp".to_owned(),
                challenge_code: initial_code,
            },
            now_ms,
        )
        .expect("initial pilot");
    assert_eq!(initial.tier, "enterprise-pilot");
    assert_eq!(initial.max_seats, 15);
    assert_eq!(initial.max_repos, 20);

    // After the pilot cooldown window elapses, a second Pilot request for TENANT_A must return Conflict (409).
    let after_cooldown_ms = now_ms + 20_000;
    let conflict = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "other@othercorp.example".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            max_seats: 1,
            max_repos: 1,
            organization: "OtherCorp".to_owned(),
            challenge_code: "00000000000000000000000000000000".to_owned(),
        },
        after_cooldown_ms,
    );
    assert!(matches!(conflict, Err(BillingError::Conflict(_))));
    assert_eq!(conflict.as_ref().unwrap_err().http_status().0, 409);
    assert_eq!(
        conflict.as_ref().unwrap_err().code(),
        "ERR_BILLING_CONFLICT"
    );

    // Second email cannot authenticate to the portal for TENANT_A.
    let attacker_auth = svc.authenticate_portal_owner(
        PortalAuthRequest {
            email: "other@othercorp.example".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            challenge_code: "00000000000000000000000000000000".to_owned(),
        },
        now_secs,
    );
    assert!(matches!(attacker_auth, Err(BillingError::Unauthorized(_))));

    // Original owner retains portal access and unmodified Pilot license state.
    svc.request_portal_challenge("owner@corp.example", TENANT_A_HEX, now_secs)
        .expect("original owner challenge");
    let owner_code = emails.last_code();
    let owner_auth = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@corp.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                challenge_code: owner_code,
            },
            now_secs,
        )
        .expect("original owner auth");
    let licenses = svc
        .list_portal_licenses(&owner_auth.access_token, now_secs)
        .expect("list licenses");
    assert_eq!(licenses.len(), 1);
    assert_eq!(licenses[0].license_id, initial.license_id);
    assert_eq!(licenses[0].billing_email, "owner@corp.example");
    assert_eq!(licenses[0].tier, "enterprise-pilot");
    assert_eq!(licenses[0].max_seats, 15);
    assert_eq!(licenses[0].max_repos, 20);

    // First-time Pilot issuance for a different unregistered tenant still succeeds.
    let other_tenant_hex = hex::encode(TENANT_B);
    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "other@othercorp.example".to_owned(),
            tenant_id_hex: other_tenant_hex.clone(),
            organization: "OtherCorp".to_owned(),
        },
        after_cooldown_ms / 1000,
    )
    .expect("fresh tenant pilot challenge");
    let fresh_code = emails.last_code();
    let fresh = svc
        .issue_pilot_license(
            PilotTrialRequest {
                work_email: "other@othercorp.example".to_owned(),
                tenant_id_hex: other_tenant_hex,
                max_seats: 5,
                max_repos: 5,
                organization: "OtherCorp".to_owned(),
                challenge_code: fresh_code,
            },
            after_cooldown_ms,
        )
        .expect("fresh unregistered tenant pilot");
    assert_eq!(fresh.tier, "enterprise-pilot");
    assert_eq!(fresh.max_seats, 5);
}
