//! Integration tests for self-serve Stripe billing, idempotent webhook
//! ML-DSA-87 license signing, automated 30-day Pilot issuance, customer portal
//! downloads, authenticated `PUT /v1/admin/license` zero-downtime hot reload,
//! and `pqvcs-appliance license-install --promote-production`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::appliance::{
    bootstrap_appliance, install_appliance_license_with_roots, remote_install_license,
    AdminAuthConfig, BootstrapOptions, OidcExchangeServer, RemoteAdminClientConfig,
};
use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingHttpServer, BillingService,
    CheckoutRequest, CheckoutSessionResult, IssuedLicenseRecord, PilotTrialRequest,
    PortalAuthRequest, PortalAuthResult, PortalSessionResult, StripeCheckoutParams, StripeClient,
    WebhookOutcome, TEAM_PRICE_PER_SEAT_MONTHLY_USD,
};
use pqvcs_hosted_service::license::{
    current_time_ms, ApplianceLicensePayload, EnterpriseEntitlement, LicenseError, LicenseTier,
    SignedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};

const TENANT_A: [u8; 16] = [0x4a; 16];
const TENANT_A_HEX: &str = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
const TENANT_B: [u8; 16] = [0x9b; 16];

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-self-serve-billing-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

struct MockStripeClient;

impl StripeClient for MockStripeClient {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        let sid = format!("cs_test_{}_{}", params.tenant_id_hex, params.quantity);
        let url = format!("https://checkout.stripe.com/c/pay/{sid}");
        Ok((sid, url))
    }

    fn create_billing_portal_session(
        &self,
        customer_id: &str,
        _return_url: &str,
    ) -> Result<String, BillingError> {
        Ok(format!(
            "https://billing.stripe.com/p/session/{customer_id}"
        ))
    }
}

fn https_request(
    addr: SocketAddr,
    ca_der: &[u8],
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    body: Option<&[u8]>,
) -> (u16, String, String) {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .expect("add appliance CA");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from("appliance.ordinality.local".to_owned()).expect("sni");
    let tcp = TcpStream::connect(addr).expect("connect HTTPS");
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let conn = ClientConnection::new(Arc::new(cfg), server_name).expect("tls client");
    let mut tls = StreamOwned::new(conn, tcp);

    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: appliance.ordinality.local\r\nConnection: close\r\n"
    );
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    if let Some(auth) = auth_header {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).expect("write head");
    if !payload.is_empty() {
        tls.write_all(payload).expect("write body");
    }
    tls.flush().expect("flush");
    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw);
    let text = String::from_utf8(raw).expect("utf8 response");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("http status");
    (status, head.to_owned(), resp_body.to_owned())
}

fn plain_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).expect("connect billing HTTP");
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
    let text = String::from_utf8(raw).expect("utf8");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("status");
    (status, resp_body.to_owned())
}

#[test]
fn stripe_checkout_webhooks_seat_expansion_and_idempotency() {
    let dir = unique_temp_dir("stripe-flow");
    let issuer = ml_dsa_keypair();
    let issuer_pub = issuer.public().clone();
    let mut cfg = BillingConfig::new(
        "whsec_test_secret_12345",
        "price_team_annual_v1",
        "portal_hmac_secret_67890",
    );
    cfg.state_file = Some(dir.join("billing-state.json"));
    let svc = BillingService::new(cfg, issuer, MockStripeClient).expect("init service");

    // 1. Create Team checkout session (20 seats, 30 repos).
    let checkout: CheckoutSessionResult = svc
        .create_team_checkout(CheckoutRequest {
            email: "lead@acme.example".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            max_seats: 20,
            max_repos: 30,
            success_url: None,
            cancel_url: None,
        })
        .expect("create checkout");
    assert_eq!(
        checkout.annual_total_usd,
        20 * TEAM_PRICE_PER_SEAT_MONTHLY_USD * 12
    );
    assert!(checkout
        .checkout_url
        .starts_with("https://checkout.stripe.com/"));

    // Over-limit seats (>50) rejected.
    let over_limit = svc.create_team_checkout(CheckoutRequest {
        email: "lead@acme.example".to_owned(),
        tenant_id_hex: TENANT_A_HEX.to_owned(),
        max_seats: 51,
        max_repos: 50,
        success_url: None,
        cancel_url: None,
    });
    assert!(matches!(over_limit, Err(BillingError::InvalidRequest(_))));

    // 2. Signed Stripe checkout.session.completed webhook mints ML-DSA-87 Team license.
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    let completed_body = serde_json::to_vec(&json!({
        "id": "evt_checkout_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_acme_01",
                "subscription": "sub_acme_01",
                "customer_email": "lead@acme.example",
                "metadata": {
                    "tenant_id_hex": TENANT_A_HEX,
                    "max_seats": "20",
                    "max_repos": "30"
                }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_test_secret_12345", now_secs, &completed_body);

    // Tampered signature must fail with Unauthorized.
    assert!(matches!(
        svc.handle_stripe_webhook("t=1,v1=deadbeef", &completed_body, now_ms),
        Err(BillingError::Unauthorized(_))
    ));

    let issued: IssuedLicenseRecord = match svc
        .handle_stripe_webhook(&sig, &completed_body, now_ms)
        .expect("process checkout.session.completed")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };
    assert_eq!(issued.tier, "team");
    assert_eq!(issued.max_seats, 20);
    assert_eq!(issued.max_repos, 30);

    // Verify minted license offline with ML-DSA-87 public key.
    let decoded = SignedApplianceLicense::decode_text(&issued.license_text).expect("decode");
    let verified = decoded.verify(&issuer_pub).expect("verify ML-DSA-87");
    assert_eq!(verified.payload().tenant_id, TENANT_A);
    assert_eq!(verified.payload().tier, LicenseTier::Team);
    assert_eq!(verified.payload().max_seats, 20);
    assert_eq!(verified.payload().max_repos, 30);

    // Idempotent retry of the same event ID must NOT mint a duplicate license.
    let dup = svc
        .handle_stripe_webhook(&sig, &completed_body, now_ms)
        .expect("idempotent retry");
    assert_eq!(
        dup,
        WebhookOutcome::Duplicate {
            event_id: "evt_checkout_001".to_owned(),
            license_id: issued.license_id.clone(),
        }
    );

    // 3. Seat expansion via Stripe Customer Portal -> customer.subscription.updated (30 seats).
    let update_body = serde_json::to_vec(&json!({
        "id": "evt_sub_update_002",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_acme_01",
                "customer": "cus_acme_01",
                "status": "active",
                "current_period_end": now_secs + 365 * 86400,
                "items": { "data": [{ "quantity": 30 }] },
                "metadata": { "tenant_id_hex": TENANT_A_HEX, "max_repos": "30" }
            }
        }
    }))
    .unwrap();
    let update_sig = compute_stripe_signature("whsec_test_secret_12345", now_secs, &update_body);
    let expanded = match svc
        .handle_stripe_webhook(&update_sig, &update_body, now_ms + 1000)
        .expect("process subscription.updated")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };
    assert_eq!(expanded.max_seats, 30);
    let expanded_verified = SignedApplianceLicense::decode_text(&expanded.license_text)
        .unwrap()
        .verify(&issuer_pub)
        .unwrap();
    assert_eq!(expanded_verified.payload().max_seats, 30);

    // 4. Renewal via invoice.paid extends expiry.
    let renew_end = now_secs + 730 * 86400;
    let invoice_body = serde_json::to_vec(&json!({
        "id": "evt_inv_paid_003",
        "type": "invoice.paid",
        "data": {
            "object": {
                "customer": "cus_acme_01",
                "subscription": "sub_acme_01",
                "lines": { "data": [{ "period": { "end": renew_end } }] }
            }
        }
    }))
    .unwrap();
    let inv_sig = compute_stripe_signature("whsec_test_secret_12345", now_secs, &invoice_body);
    let renewed = match svc
        .handle_stripe_webhook(&inv_sig, &invoice_body, now_ms + 2000)
        .expect("process invoice.paid")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };
    assert_eq!(renewed.expires_at_ms, renew_end * 1000);
    assert_eq!(renewed.max_seats, 30);

    // 5. Customer portal auth, Stripe Customer Portal URL, and license list/download.
    let auth: PortalAuthResult = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "lead@acme.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
            },
            now_secs,
        )
        .expect("portal auth");
    let portal: PortalSessionResult = svc
        .create_portal_session(&auth.access_token, None, now_secs)
        .expect("create portal session");
    assert_eq!(
        portal.portal_url,
        "https://billing.stripe.com/p/session/cus_acme_01"
    );
    let list = svc
        .list_portal_licenses(&auth.access_token, now_secs)
        .expect("list licenses");
    assert_eq!(list.len(), 3);
    let dl = svc
        .download_portal_license(&auth.access_token, &expanded.license_id, now_secs)
        .expect("download license");
    assert_eq!(dl.license_text, expanded.license_text);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn automated_pilot_work_email_validation_and_rate_limiting() {
    let issuer = ml_dsa_keypair();
    let issuer_pub = issuer.public().clone();
    let cfg = BillingConfig::new("whsec_x", "price_x", "portal_x");
    let svc = BillingService::new(cfg, issuer, MockStripeClient).expect("init service");
    let now_ms = current_time_ms();

    // Consumer email domains rejected for automated Pilot issuance.
    let rejected = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "dev@mailinator.com".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
        },
        now_ms,
    );
    assert!(matches!(rejected, Err(BillingError::InvalidRequest(_))));

    // Valid work email receives a 30-day ML-DSA-87 Pilot license.
    let pilot = svc
        .issue_pilot_license(
            PilotTrialRequest {
                work_email: "ops@acme.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                max_seats: 15,
                max_repos: 20,
                organization: "Acme Corp".to_owned(),
            },
            now_ms,
        )
        .expect("issue pilot");
    assert_eq!(pilot.tier, "enterprise-pilot");
    assert_eq!(pilot.max_seats, 15);
    assert_eq!(pilot.max_repos, 20);
    let verified = SignedApplianceLicense::decode_text(&pilot.license_text)
        .unwrap()
        .verify(&issuer_pub)
        .unwrap();
    assert_eq!(verified.payload().tier, LicenseTier::EnterprisePilot);

    // Immediate second Pilot request for same email or tenant is rate-limited (HTTP 429).
    let limited = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "ops@acme.example".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme Corp".to_owned(),
        },
        now_ms + 5000,
    );
    assert!(matches!(limited, Err(BillingError::RateLimited(_))));
}

#[test]
fn billing_http_server_end_to_end_pilot_and_portal_download() {
    let issuer = ml_dsa_keypair();
    let issuer_pub = issuer.public().clone();
    let cfg = BillingConfig::new("whsec_http", "price_http", "portal_http_secret");
    let svc = BillingService::new(cfg, issuer, MockStripeClient).expect("init service");
    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind billing http")
    .spawn()
    .expect("spawn billing http");

    let (status, health) = plain_http_request(handle.addr(), "GET", "/healthz", &[], &[]);
    assert_eq!(status, 200);
    assert!(health.contains("\"ok\""));

    let pilot_body = serde_json::to_vec(&json!({
        "work_email": "platform@contoso.example",
        "tenant_id_hex": TENANT_A_HEX,
        "max_seats": 12,
        "max_repos": 12,
        "organization": "Contoso"
    }))
    .unwrap();
    let (status, pilot_resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/pilot",
        &[("Content-Type", "application/json")],
        &pilot_body,
    );
    assert_eq!(status, 200);
    let pilot_json: Value = serde_json::from_str(&pilot_resp).unwrap();
    let license_id = pilot_json["license_id"].as_str().unwrap().to_owned();

    let auth_body = serde_json::to_vec(&json!({
        "email": "platform@contoso.example",
        "tenant_id_hex": TENANT_A_HEX
    }))
    .unwrap();
    for prefix in ["/v1/billing/portal", "/v1/portal"] {
        let (status, auth_resp) = plain_http_request(
            handle.addr(),
            "POST",
            &format!("{prefix}/auth"),
            &[("Content-Type", "application/json")],
            &auth_body,
        );
        assert_eq!(status, 200);
        let auth_json: Value = serde_json::from_str(&auth_resp).unwrap();
        let bearer = format!("Bearer {}", auth_json["access_token"].as_str().unwrap());

        let (status, list_resp) = plain_http_request(
            handle.addr(),
            "GET",
            &format!("{prefix}/licenses"),
            &[("Authorization", &bearer)],
            &[],
        );
        assert_eq!(status, 200);
        let list_json: Value = serde_json::from_str(&list_resp).unwrap();
        assert_eq!(list_json["licenses"].as_array().unwrap().len(), 1);

        let dl_path = format!("{prefix}/licenses/{license_id}/download");
        let (status, dl_text) = plain_http_request(
            handle.addr(),
            "GET",
            &dl_path,
            &[("Authorization", &bearer)],
            &[],
        );
        assert_eq!(status, 200);
        let verified = SignedApplianceLicense::decode_text(&dl_text)
            .expect("decode downloaded license")
            .verify(&issuer_pub)
            .expect("verify downloaded ML-DSA-87");
        assert_eq!(verified.payload().max_seats, 12);
    }

    handle.shutdown();
}

mod pilot_conflict;

#[test]
fn put_admin_license_validates_atomically_swaps_and_rejects_bad_candidates() {
    let dir = unique_temp_dir("put-admin-license");
    let issuer = ml_dsa_keypair();
    let now_ms = current_time_ms();

    let initial_payload = ApplianceLicensePayload {
        tenant_id: TENANT_A,
        tier: LicenseTier::Team,
        max_seats: 10,
        max_repos: 10,
        issued_at_ms: now_ms - 60_000,
        expires_at_ms: now_ms + 30 * 86_400_000,
        grace_window_ms: 7 * 86_400_000,
        entitlements: EnterpriseEntitlement::team_set(),
        extra_quotas: BTreeMap::new(),
    };
    let initial_lic_path = dir.join("initial-license.txt");
    let issuer_pub_path = dir.join("issuer.pub");
    fs::write(
        &initial_lic_path,
        SignedApplianceLicense::sign(initial_payload, &issuer)
            .unwrap()
            .encode_text()
            .unwrap(),
    )
    .unwrap();
    fs::write(
        &issuer_pub_path,
        PublicKeyFile {
            key: issuer.public().clone(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();

    let appliance_dir = dir.join("appliance");
    let boot = bootstrap_appliance(&BootstrapOptions {
        output_dir: appliance_dir.clone(),
        skip_db: true,
        team_id: Some(TENANT_A),
        license_file: Some(initial_lic_path),
        license_issuer_public_key: Some(issuer_pub_path),
        local_evaluation_pilot: true,
        ..BootstrapOptions::default()
    })
    .expect("bootstrap appliance");

    let ca_der = fs::read(&boot.ca_cert_der).unwrap();
    let operator_secret_hex =
        hex::encode(fs::read(appliance_dir.join("secrets").join("operator.secret")).unwrap());
    let operator_auth = format!("Bearer {operator_secret_hex}");

    let auth_cfg = AdminAuthConfig::default()
        .with_admin_token("ops", "scoped-admin-tok-xyz")
        .unwrap();
    let server =
        OidcExchangeServer::bind(appliance_dir.clone(), SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("bind oidc server")
            .with_admin_auth(auth_cfg)
            .spawn()
            .expect("spawn oidc server");

    // 1. Unauthenticated PUT /v1/admin/license -> 401.
    let (status, _, _) = https_request(
        server.addr(),
        &ca_der,
        "PUT",
        "/v1/admin/license",
        None,
        Some(br#"{"license_text":"invalid"}"#),
    );
    assert_eq!(status, 401);

    // 2. Non-PUT method -> 405 with Allow: PUT.
    let (status, head, _) = https_request(
        server.addr(),
        &ca_der,
        "POST",
        "/v1/admin/license",
        Some(&operator_auth),
        None,
    );
    assert_eq!(status, 405);
    assert!(head.contains("Allow: PUT"));

    // 3. Tampered license -> 400 ERR_LICENSE_INVALID_SIGNATURE, active license untouched (10 seats).
    let mut tampered = fs::read_to_string(&boot.license_file).unwrap();
    tampered = tampered.replace("max_seats = 10", "max_seats = 99");
    let tampered_body = serde_json::to_vec(&json!({"license_text": tampered})).unwrap();
    let (status, _, resp) = https_request(
        server.addr(),
        &ca_der,
        "PUT",
        "/v1/admin/license",
        Some(&operator_auth),
        Some(&tampered_body),
    );
    assert_eq!(status, 400);
    let err_json: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(err_json["code"], "ERR_LICENSE_INVALID_SIGNATURE");

    // 4. Wrong-tenant license -> 400 ERR_LICENSE_TENANT_MISMATCH.
    let wrong_tenant_text = SignedApplianceLicense::sign(
        ApplianceLicensePayload {
            tenant_id: TENANT_B,
            tier: LicenseTier::Team,
            max_seats: 25,
            max_repos: 25,
            issued_at_ms: now_ms - 60_000,
            expires_at_ms: now_ms + 30 * 86_400_000,
            grace_window_ms: 7 * 86_400_000,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: BTreeMap::new(),
        },
        &issuer,
    )
    .unwrap()
    .encode_text()
    .unwrap();
    let (status, _, resp) = https_request(
        server.addr(),
        &ca_der,
        "PUT",
        "/v1/admin/license",
        Some(&operator_auth),
        Some(&serde_json::to_vec(&json!({"license_text": wrong_tenant_text})).unwrap()),
    );
    assert_eq!(status, 400);
    let err_json: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(err_json["code"], "ERR_LICENSE_TENANT_MISMATCH");

    // 5. Expired license (past grace) -> 400 ERR_LICENSE_EXPIRED.
    let expired_text = SignedApplianceLicense::sign(
        ApplianceLicensePayload {
            tenant_id: TENANT_A,
            tier: LicenseTier::Team,
            max_seats: 25,
            max_repos: 25,
            issued_at_ms: 1_000_000,
            expires_at_ms: 2_000_000,
            grace_window_ms: 1_000,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: BTreeMap::new(),
        },
        &issuer,
    )
    .unwrap()
    .encode_text()
    .unwrap();
    let (status, _, resp) = https_request(
        server.addr(),
        &ca_der,
        "PUT",
        "/v1/admin/license",
        Some(&operator_auth),
        Some(&serde_json::to_vec(&json!({"license_text": expired_text})).unwrap()),
    );
    assert_eq!(status, 400);
    let err_json: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(err_json["code"], "ERR_LICENSE_EXPIRED");

    // Confirm active license is still 10 seats via GET /v1/admin/license-status.
    let (status, _, status_resp) = https_request(
        server.addr(),
        &ca_der,
        "GET",
        "/v1/admin/license-status",
        Some(&operator_auth),
        None,
    );
    assert_eq!(status, 200);
    let status_json: Value = serde_json::from_str(&status_resp).unwrap();
    assert_eq!(status_json["maxSeats"], 10);

    // 6. Valid upgraded license (30 seats) installed remotely via remote_install_license (PUT /v1/admin/license).
    let upgraded_text = SignedApplianceLicense::sign(
        ApplianceLicensePayload {
            tenant_id: TENANT_A,
            tier: LicenseTier::Team,
            max_seats: 30,
            max_repos: 35,
            issued_at_ms: now_ms - 60_000,
            expires_at_ms: now_ms + 365 * 86_400_000,
            grace_window_ms: 7 * 86_400_000,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: BTreeMap::new(),
        },
        &issuer,
    )
    .unwrap()
    .encode_text()
    .unwrap();

    let remote_cfg = RemoteAdminClientConfig {
        admin_endpoint: format!("https://127.0.0.1:{}", server.addr().port()),
        ca_cert_file: Some(boot.ca_cert_der.clone()),
        operator_credentials_file: None,
        admin_token: Some("scoped-admin-tok-xyz".to_owned()),
        server_name: Some("appliance.ordinality.local".to_owned()),
    };
    let installed =
        remote_install_license(&remote_cfg, &upgraded_text, false).expect("remote_install_license");
    assert_eq!(installed["installed"], true);
    assert_eq!(installed["maxSeats"], 30);
    assert_eq!(installed["maxRepos"], 35);

    // Subsequent GET /v1/admin/license-status reflects 30 seats with zero restarts!
    let (status, _, status_resp) = https_request(
        server.addr(),
        &ca_der,
        "GET",
        "/v1/admin/license-status",
        Some(&operator_auth),
        None,
    );
    assert_eq!(status, 200);
    let status_json: Value = serde_json::from_str(&status_resp).unwrap();
    assert_eq!(status_json["maxSeats"], 30);
    assert_eq!(status_json["maxRepos"], 35);

    server.shutdown();

    // 7. Promote from local-evaluation to self-hosted-single-tenant using pinned vendor root.
    let vendor_root = ml_dsa_keypair();
    let prod_license_text = SignedApplianceLicense::sign(
        ApplianceLicensePayload {
            tenant_id: TENANT_A,
            tier: LicenseTier::Team,
            max_seats: 40,
            max_repos: 40,
            issued_at_ms: now_ms - 60_000,
            expires_at_ms: now_ms + 365 * 86_400_000,
            grace_window_ms: 7 * 86_400_000,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: BTreeMap::new(),
        },
        &vendor_root,
    )
    .unwrap()
    .encode_text()
    .unwrap();

    // Self-signed local key must be rejected when promoting to production.
    let bad_promote = install_appliance_license_with_roots(
        &appliance_dir,
        &upgraded_text,
        true,
        now_ms,
        Some(&[vendor_root.public().clone()]),
    );
    assert!(matches!(bad_promote, Err(LicenseError::IssuerKeyMismatch)));

    // Vendor-signed license succeeds and switches service-config.json + daemons/*.conf to self-hosted-single-tenant.
    let promoted = install_appliance_license_with_roots(
        &appliance_dir,
        &prod_license_text,
        true,
        now_ms,
        Some(&[vendor_root.public().clone()]),
    )
    .expect("promote to production");
    assert!(promoted.promoted_to_production);
    assert_eq!(
        promoted.report.deployment_mode.as_deref(),
        Some("self-hosted-single-tenant")
    );
    assert_eq!(promoted.report.max_seats, Some(40));

    let svc_cfg: Value =
        serde_json::from_slice(&fs::read(appliance_dir.join("service-config.json")).unwrap())
            .unwrap();
    assert_eq!(svc_cfg["deploymentMode"], "self-hosted-single-tenant");
    let w1 = fs::read_to_string(appliance_dir.join("daemons").join("witness-1.conf")).unwrap();
    assert!(w1.contains("deployment_mode = self-hosted-single-tenant"));

    let _ = fs::remove_dir_all(&dir);
}
