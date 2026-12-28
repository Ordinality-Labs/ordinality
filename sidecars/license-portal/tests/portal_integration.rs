//! End-to-end integration tests for the external Ordinality self-serve
//! licensing portal, payment processor webhook verification, Pilot trial rate
//! limiting, Team checkout & seat-expansion renewals, and ML-DSA-87 license
//! verification in `self-hosted-single-tenant` mode.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use ordinality_license_portal::billing::StripeCompatibleProcessor;
use ordinality_license_portal::server::LicensePortalServer;
use ordinality_license_portal::signing_enclave::{
    IsolatedSigningService, LocalKeyEnclave, PilotRateLimitPolicy,
};
use pqvcs_hosted_service::license::{
    EnterpriseEntitlement, LicenseError, LicenseTier, SignedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use serde_json::{json, Value};

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).expect("connect portal");
    let body_bytes = body.unwrap_or(&[]);
    let mut headers = String::new();
    for (k, v) in extra_headers {
        headers.push_str(&format!("{k}: {v}\r\n"));
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
        body_bytes.len()
    );
    tcp.write_all(req.as_bytes()).expect("write headers");
    tcp.write_all(body_bytes).expect("write body");
    tcp.flush().expect("flush");
    let mut resp = Vec::new();
    let _ = tcp.read_to_end(&mut resp);
    let text = String::from_utf8(resp).expect("utf8");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("HTTP framing");
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp_body.to_owned())
}

#[test]
fn portal_issues_pilot_and_team_licenses_verified_by_pinned_roots() {
    let (vendor_kp, _) = KeyPair::generate_exportable(Profile::Strict).expect("ML-DSA-87 keygen");
    let vendor_pub = vendor_kp.public().clone();
    let enclave = LocalKeyEnclave::new(vendor_kp).expect("enclave");
    let signer = Arc::new(IsolatedSigningService::new(
        enclave,
        PilotRateLimitPolicy {
            max_per_tenant: 1,
            max_per_client: 3,
            window_ms: 60_000,
        },
    ));
    let payments = Arc::new(StripeCompatibleProcessor::new(
        b"whsec_test_ordinality_portal".to_vec(),
        "https://billing.ordinality-labs.example",
    ));
    let server = LicensePortalServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&signer),
        Arc::clone(&payments),
    )
    .expect("bind portal");
    let handle = server.spawn().expect("spawn portal");

    // 1. Web UI loads cleanly at GET /.
    let (status, html) = http_request(handle.addr(), "GET", "/", &[], None);
    assert_eq!(status, 200);
    assert!(html.contains("Ordinality Self-Serve Offline Licensing"));

    // 2. Instant 30-day Pilot trial issuance bound to tenant_id_hex.
    let tenant_hex = "0123456789abcdef0123456789abcdef";
    let pilot_req = serde_json::to_vec(&json!({
        "tenant_id_hex": tenant_hex,
        "client_key": "lead@example.com",
        "max_seats": 15,
        "max_repos": 20,
    }))
    .unwrap();
    let (status, body) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/pilot/issue",
        &[],
        Some(&pilot_req),
    );
    assert_eq!(status, 200);
    let pilot_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pilot_json["tier"], "enterprise-pilot");
    let pilot_signed =
        SignedApplianceLicense::decode_text(pilot_json["license_text"].as_str().unwrap())
            .expect("decode pilot license");
    let pilot_verified = pilot_signed
        .verify_against_pinned_roots(std::slice::from_ref(&vendor_pub))
        .expect("verify pilot against pinned vendor root");
    assert_eq!(pilot_verified.payload().tier, LicenseTier::EnterprisePilot);
    assert_eq!(pilot_verified.payload().max_seats, 15);
    assert_eq!(pilot_verified.payload().max_repos, 20);

    // 3. Second Pilot trial for the same tenant within the window is rate-limited (429).
    let (status, body) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/pilot/issue",
        &[],
        Some(&pilot_req),
    );
    assert_eq!(status, 429);
    assert!(body.contains("ERR_PORTAL_RATE_LIMITED"));

    // 4. Paid Team checkout ($49/seat/month annual) + webhook verification + Team license issuance.
    let checkout_req = serde_json::to_vec(&json!({
        "tenant_id_hex": tenant_hex,
        "customer_email": "lead@example.com",
        "max_seats": 20,
        "max_repos": 30,
        "is_renewal": false,
        "extra_quotas": {"max_witnesses": 5}
    }))
    .unwrap();
    let (status, body) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/checkout/team",
        &[],
        Some(&checkout_req),
    );
    assert_eq!(status, 200);
    let checkout_json: Value = serde_json::from_str(&body).unwrap();
    let session_id = checkout_json["session_id"].as_str().unwrap().to_owned();
    assert_eq!(checkout_json["amount_cents_usd"], 20 * 4900 * 12);

    // Issuing before payment confirmation must fail with 402 Payment Required.
    let issue_req = serde_json::to_vec(&json!({"session_id": session_id})).unwrap();
    let (status, _) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/licenses/issue",
        &[],
        Some(&issue_req),
    );
    assert_eq!(status, 402);

    // Forged webhook signature must be rejected with 401 Unauthorized.
    let webhook_body = serde_json::to_vec(&json!({"session_id": session_id})).unwrap();
    let (status, _) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/webhooks/payment",
        &[("Stripe-Signature", "t=1760000000,v1=deadbeef")],
        Some(&webhook_body),
    );
    assert_eq!(status, 401);

    // Valid HMAC-SHA256 webhook marks session paid.
    let valid_sig = payments.sign_webhook_payload(1_760_000_000, &webhook_body);
    let (status, _) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/webhooks/payment",
        &[("Stripe-Signature", &valid_sig)],
        Some(&webhook_body),
    );
    assert_eq!(status, 200);

    // Now Team license issuance succeeds and verifies against pinned vendor roots.
    let (status, body) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/licenses/issue",
        &[],
        Some(&issue_req),
    );
    assert_eq!(status, 200);
    let team_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(team_json["tier"], "team");
    let team_signed =
        SignedApplianceLicense::decode_text(team_json["license_text"].as_str().unwrap())
            .expect("decode team license");
    let team_verified = team_signed
        .verify_against_pinned_roots(std::slice::from_ref(&vendor_pub))
        .expect("verify team against pinned vendor root");
    assert_eq!(team_verified.payload().tier, LicenseTier::Team);
    assert_eq!(team_verified.payload().max_seats, 20);
    assert_eq!(team_verified.payload().max_repos, 30);
    assert_eq!(
        team_verified.payload().entitlements,
        EnterpriseEntitlement::team_set()
    );
    assert_eq!(
        team_verified.payload().extra_quotas,
        BTreeMap::from([("max_witnesses".to_owned(), 5)])
    );
    assert_eq!(
        team_verified.authorize_entitlement_at(
            Some(team_verified.payload().tenant_id),
            EnterpriseEntitlement::EnterpriseSlaSupport,
            team_verified.payload().issued_at_ms + 1_000
        ),
        Err(LicenseError::EntitlementMissing(
            EnterpriseEntitlement::EnterpriseSlaSupport
        ))
    );

    // 5. Seat-expansion renewal for the same tenant expands to 45 seats / 50 repos.
    let renewal_req = serde_json::to_vec(&json!({
        "tenant_id_hex": tenant_hex,
        "customer_email": "lead@example.com",
        "max_seats": 45,
        "max_repos": 50,
        "is_renewal": true,
    }))
    .unwrap();
    let (status, body) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/checkout/team",
        &[],
        Some(&renewal_req),
    );
    assert_eq!(status, 200);
    let renewal_session_id = serde_json::from_str::<Value>(&body).unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let renewal_wh = serde_json::to_vec(&json!({"session_id": renewal_session_id})).unwrap();
    let renewal_sig = payments.sign_webhook_payload(1_760_000_005, &renewal_wh);
    let (status, _) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/webhooks/payment",
        &[("Stripe-Signature", &renewal_sig)],
        Some(&renewal_wh),
    );
    assert_eq!(status, 200);
    let (status, body) = http_request(
        handle.addr(),
        "POST",
        "/api/v1/licenses/issue",
        &[],
        Some(&renewal_wh),
    );
    assert_eq!(status, 200);
    let renewed_signed = SignedApplianceLicense::decode_text(
        serde_json::from_str::<Value>(&body).unwrap()["license_text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let renewed_verified = renewed_signed
        .verify_against_pinned_roots(std::slice::from_ref(&vendor_pub))
        .expect("verify renewed team license");
    assert_eq!(renewed_verified.payload().max_seats, 45);
    assert_eq!(renewed_verified.payload().max_repos, 50);

    handle.shutdown();
}
