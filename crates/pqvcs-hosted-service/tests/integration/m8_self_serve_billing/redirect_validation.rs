//! Integration tests verifying that `POST /v1/billing/checkout`,
//! `POST /v1/billing/portal/session`, and `POST /v1/portal/session` reject
//! untrusted or malformed redirect URLs with HTTP 400 (`ERR_BILLING_INVALID_REQUEST`)
//! before invoking `StripeClient`, while allowing same-origin storefront URLs.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingHttpServer, BillingService,
    CheckoutRequest, PortalAuthRequest, PortalEmailSender, StripeCheckoutParams, StripeClient,
    WebhookOutcome,
};
use pqvcs_hosted_service::license::current_time_ms;
use serde_json::{json, Value};

use super::{ml_dsa_keypair, CaptureEmailSender, TENANT_A_HEX};

#[derive(Clone, Default)]
struct RecordingStripeClient {
    inner: Arc<RecordingStripeState>,
}

#[derive(Default)]
struct RecordingStripeState {
    checkout_calls: AtomicUsize,
    portal_calls: AtomicUsize,
    last_checkout_urls: Mutex<Option<(String, String)>>,
    last_portal_return_url: Mutex<Option<String>>,
}

impl StripeClient for RecordingStripeClient {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        self.inner.checkout_calls.fetch_add(1, Ordering::SeqCst);
        *self.inner.last_checkout_urls.lock().unwrap() =
            Some((params.success_url.clone(), params.cancel_url.clone()));
        let sid = format!("cs_test_{}_{}", params.tenant_id_hex, params.quantity);
        Ok((
            sid.clone(),
            format!("https://checkout.stripe.com/c/pay/{sid}"),
        ))
    }

    fn create_billing_portal_session(
        &self,
        customer_id: &str,
        return_url: &str,
    ) -> Result<String, BillingError> {
        self.inner.portal_calls.fetch_add(1, Ordering::SeqCst);
        *self.inner.last_portal_return_url.lock().unwrap() = Some(return_url.to_owned());
        Ok(format!(
            "https://billing.stripe.com/p/session/{customer_id}"
        ))
    }
}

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

const UNTRUSTED_REDIRECT_URLS: &[&str] = &[
    "https://example.invalid/after-checkout",
    "https://ordinality.dev.example.invalid/portal/?checkout=success",
    "https://ordinality.dev@example.invalid/portal/",
    r"https://ordinality.dev\@example.invalid/portal/",
    "https://ordinality.dev:8443/portal/",
    "http://ordinality.dev/portal/",
    "//example.invalid/portal/",
    "javascript:alert(1)",
    "data:text/html,<h1>phish</h1>",
    "",
    "   ",
];

#[test]
fn checkout_and_portal_reject_untrusted_redirect_urls_over_http() {
    let issuer = ml_dsa_keypair();
    let cfg = BillingConfig::new(
        "whsec_redirect_guard",
        "price_team_redirect",
        "portal_secret_redirect",
    );
    let stripe = RecordingStripeClient::default();
    let emails = Arc::new(CaptureEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        issuer,
        stripe.clone(),
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    // Seed a paid Team tenant so portal session creation has a Stripe customer.
    let completed_body = serde_json::to_vec(&json!({
        "id": "evt_redirect_seed_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_redirect_01",
                "subscription": "sub_redirect_01",
                "customer_email": "lead@acme.example",
                "metadata": {
                    "tenant_id_hex": TENANT_A_HEX,
                    "max_seats": "5",
                    "max_repos": "10"
                }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_redirect_guard", now_secs, &completed_body);
    assert!(matches!(
        svc.handle_stripe_webhook(&sig, &completed_body, now_ms),
        Ok(WebhookOutcome::Issued(_))
    ));

    // Obtain a valid portal bearer token.
    svc.request_portal_challenge("lead@acme.example", TENANT_A_HEX, now_secs)
        .expect("portal challenge");
    let code = emails.last_code();
    let auth = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "lead@acme.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                challenge_code: code,
            },
            now_secs,
        )
        .expect("portal auth");
    let auth_header = format!("Bearer {}", auth.access_token);

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind billing http")
    .spawn()
    .expect("spawn billing http");

    // 1. All untrusted URLs must be rejected on POST /v1/billing/checkout (both success_url and cancel_url).
    for bad_url in UNTRUSTED_REDIRECT_URLS {
        let bad_success = serde_json::to_vec(&json!({
            "email": "lead@acme.example",
            "tenant_id_hex": TENANT_A_HEX,
            "max_seats": 1,
            "max_repos": 1,
            "success_url": bad_url,
            "cancel_url": "https://ordinality.dev/pricing/?checkout=cancelled"
        }))
        .unwrap();
        let (status, resp) = plain_http_request(
            handle.addr(),
            "POST",
            "/v1/billing/checkout",
            &[("Content-Type", "application/json")],
            &bad_success,
        );
        assert_eq!(status, 400, "expected 400 for success_url `{bad_url}`");
        let parsed: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed["code"], "ERR_BILLING_INVALID_REQUEST");

        let bad_cancel = serde_json::to_vec(&json!({
            "email": "lead@acme.example",
            "tenant_id_hex": TENANT_A_HEX,
            "max_seats": 1,
            "max_repos": 1,
            "success_url": "https://ordinality.dev/portal/?checkout=success",
            "cancel_url": bad_url
        }))
        .unwrap();
        let (status, resp) = plain_http_request(
            handle.addr(),
            "POST",
            "/v1/billing/checkout",
            &[("Content-Type", "application/json")],
            &bad_cancel,
        );
        assert_eq!(status, 400, "expected 400 for cancel_url `{bad_url}`");
        let parsed: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed["code"], "ERR_BILLING_INVALID_REQUEST");
    }
    assert_eq!(stripe.inner.checkout_calls.load(Ordering::SeqCst), 0);

    // 2. All untrusted URLs must be rejected on both portal session aliases without calling Stripe.
    for path in ["/v1/billing/portal/session", "/v1/portal/session"] {
        for bad_url in UNTRUSTED_REDIRECT_URLS {
            let body = serde_json::to_vec(&json!({ "return_url": bad_url })).unwrap();
            let (status, resp) = plain_http_request(
                handle.addr(),
                "POST",
                path,
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", &auth_header),
                ],
                &body,
            );
            assert_eq!(status, 400, "expected 400 on {path} for `{bad_url}`");
            let parsed: Value = serde_json::from_str(&resp).unwrap();
            assert_eq!(parsed["code"], "ERR_BILLING_INVALID_REQUEST");
        }
    }
    assert_eq!(stripe.inner.portal_calls.load(Ordering::SeqCst), 0);

    // 3. Same-origin storefront URLs matching site/site-billing.js succeed (HTTP 200).
    let valid_checkout = serde_json::to_vec(&json!({
        "email": "lead@acme.example",
        "tenant_id_hex": TENANT_A_HEX,
        "max_seats": 2,
        "max_repos": 5,
        "success_url": "https://ordinality.dev/portal/?checkout=success",
        "cancel_url": "https://ordinality.dev/pricing/?checkout=cancelled"
    }))
    .unwrap();
    let (status, resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/checkout",
        &[("Content-Type", "application/json")],
        &valid_checkout,
    );
    assert_eq!(status, 200, "same-origin checkout failed: {resp}");
    assert_eq!(stripe.inner.checkout_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        *stripe.inner.last_checkout_urls.lock().unwrap(),
        Some((
            "https://ordinality.dev/portal/?checkout=success".to_owned(),
            "https://ordinality.dev/pricing/?checkout=cancelled".to_owned(),
        ))
    );

    let valid_portal = serde_json::to_vec(&json!({
        "return_url": "https://ordinality.dev/portal/?tab=licenses"
    }))
    .unwrap();
    let (status, resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/session",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", &auth_header),
        ],
        &valid_portal,
    );
    assert_eq!(status, 200, "same-origin portal session failed: {resp}");
    assert_eq!(stripe.inner.portal_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        stripe
            .inner
            .last_portal_return_url
            .lock()
            .unwrap()
            .as_deref(),
        Some("https://ordinality.dev/portal/?tab=licenses")
    );
}

#[test]
fn service_methods_reject_untrusted_redirects_directly() {
    let issuer = ml_dsa_keypair();
    let mut cfg = BillingConfig::new("whsec_direct", "price_direct", "portal_direct");
    cfg.public_site_origin = "http://localhost:8788".to_owned();
    let stripe = RecordingStripeClient::default();
    let svc = BillingService::new(cfg, issuer, stripe.clone()).expect("init service");

    // Different port on localhost must be rejected.
    let err = svc.create_team_checkout(CheckoutRequest {
        email: "lead@acme.example".to_owned(),
        tenant_id_hex: TENANT_A_HEX.to_owned(),
        max_seats: 1,
        max_repos: 1,
        success_url: Some("http://localhost:9999/portal/".to_owned()),
        cancel_url: None,
    });
    assert!(matches!(err, Err(BillingError::InvalidRequest(_))));
    assert_eq!(stripe.inner.checkout_calls.load(Ordering::SeqCst), 0);

    // Matching localhost:8788 origin and relative path both succeed.
    let ok = svc.create_team_checkout(CheckoutRequest {
        email: "lead@acme.example".to_owned(),
        tenant_id_hex: TENANT_A_HEX.to_owned(),
        max_seats: 1,
        max_repos: 1,
        success_url: Some("http://LOCALHOST:8788/portal/?checkout=success".to_owned()),
        cancel_url: Some("/pricing/?checkout=cancelled".to_owned()),
    });
    assert!(
        ok.is_ok(),
        "expected matching localhost checkout to succeed"
    );
    assert_eq!(
        *stripe.inner.last_checkout_urls.lock().unwrap(),
        Some((
            "http://localhost:8788/portal/?checkout=success".to_owned(),
            "http://localhost:8788/pricing/?checkout=cancelled".to_owned(),
        ))
    );
}
