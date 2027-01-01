//! Integration tests for hardened Stripe TLS 1.3 transport (trusted CA / test
//! CA override, chunked transfer decoding, upstream error handling), Stripe
//! subscription lifecycle enforcement (all 8 statuses, deletion & payment
//! failure idempotency, no 365-day fallback), durable GCS billing persistence
//! with `ifGenerationMatch` CAS retries, and portal endpoint path alignment.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingService, GcsStoreConfig,
    HttpStripeClient, PortalAuthRequest, PortalEmailSender, StripeCheckoutParams, StripeClient,
    WebhookOutcome,
};
use pqvcs_hosted_service::license::{current_time_ms, SignedApplianceLicense};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;

const TENANT_A_HEX: &str = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";

struct TestEcdsaKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    pkcs8: Vec<u8>,
}

impl TestEcdsaKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate P-256 key");
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).expect("kp");
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
            pkcs8: pkcs8.as_ref().to_vec(),
        }
    }
}

impl PublicKeyData for TestEcdsaKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for TestEcdsaKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let rng = SystemRandom::new();
        self.key_pair
            .sign(&rng, msg)
            .map(|sig| sig.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RingUnspecified)
    }
}

struct TestTlsBundle {
    ca_pem: Vec<u8>,
    server_config: Arc<ServerConfig>,
}

fn generate_local_tls13_bundle() -> TestTlsBundle {
    let ca_key = TestEcdsaKey::generate();
    let mut ca_params = CertificateParams::default();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Ordinality Billing Test CA");
    ca_params.serial_number = Some(SerialNumber::from_slice(&[1]));
    ca_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    ca_params.not_after = rcgen::date_time_ymd(2039, 12, 31);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_pem = der_to_pem_cert(ca_cert.der()).into_bytes();

    let leaf_key = TestEcdsaKey::generate();
    let mut leaf_params =
        CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    leaf_params.serial_number = Some(SerialNumber::from_slice(&[2]));
    leaf_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2039, 12, 31);
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server")
        .with_no_client_auth()
        .with_single_cert(
            vec![
                CertificateDer::from(leaf_cert.der().to_vec()),
                CertificateDer::from(ca_cert.der().to_vec()),
            ],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.pkcs8)),
        )
        .expect("server cert");

    TestTlsBundle {
        ca_pem,
        server_config: Arc::new(server_config),
    }
}

fn spawn_one_shot_tls_server(
    server_config: Arc<ServerConfig>,
    raw_http_response: Vec<u8>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind tls");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = ServerConnection::new(server_config).expect("server conn");
            let mut tls = StreamOwned::new(conn, stream);
            let mut req_buf = [0u8; 4096];
            let _ = tls.read(&mut req_buf);
            let _ = tls.write_all(&raw_http_response);
            let _ = tls.flush();
        }
    });
    (port, handle)
}

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

struct MockStripeClient;

impl StripeClient for MockStripeClient {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        let sid = format!("cs_test_{}", params.quantity);
        Ok((
            sid.clone(),
            format!("https://checkout.stripe.com/c/pay/{sid}"),
        ))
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

#[test]
fn http_stripe_client_tls13_content_length_chunked_errors_and_untrusted_ca() {
    let tls = generate_local_tls13_bundle();

    // 1. Content-Length JSON response over TLS 1.3.
    let cl_body =
        r#"{"id":"cs_live_cl_01","url":"https://checkout.stripe.com/c/pay/cs_live_cl_01"}"#;
    let cl_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cl_body}",
        cl_body.len()
    );
    let (port, handle) =
        spawn_one_shot_tls_server(Arc::clone(&tls.server_config), cl_resp.into_bytes());
    let client = HttpStripeClient::new("sk_test_123")
        .with_endpoint("127.0.0.1", port)
        .with_ca_cert_pem(tls.ca_pem.clone());
    let (sid, url) = client
        .create_checkout_session(&StripeCheckoutParams {
            customer_email: "admin@acme.example".to_owned(),
            price_id: "price_team".to_owned(),
            quantity: 5,
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            max_repos: 10,
            success_url: "https://ordinality.dev/portal/".to_owned(),
            cancel_url: "https://ordinality.dev/pricing/".to_owned(),
        })
        .expect("content-length checkout");
    assert_eq!(sid, "cs_live_cl_01");
    assert_eq!(url, "https://checkout.stripe.com/c/pay/cs_live_cl_01");
    handle.join().unwrap();

    // 2. Transfer-Encoding: chunked JSON response (multi-chunk + chunk extension).
    let chunk1 = br#"{"url":"https://billing.stripe.com/p/ses"#;
    let chunk2 = br#"sion/bps_chunked_01"}"#;
    let mut chunked_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    chunked_resp.extend_from_slice(format!("{:x};ext=1\r\n", chunk1.len()).as_bytes());
    chunked_resp.extend_from_slice(chunk1);
    chunked_resp.extend_from_slice(b"\r\n");
    chunked_resp.extend_from_slice(format!("{:x}\r\n", chunk2.len()).as_bytes());
    chunked_resp.extend_from_slice(chunk2);
    chunked_resp.extend_from_slice(b"\r\n0\r\n\r\n");

    let (port, handle) = spawn_one_shot_tls_server(Arc::clone(&tls.server_config), chunked_resp);
    let client = HttpStripeClient::new("sk_test_123")
        .with_endpoint("127.0.0.1", port)
        .with_ca_cert_pem(tls.ca_pem.clone());
    let portal_url = client
        .create_billing_portal_session("cus_123", "https://ordinality.dev/portal/")
        .expect("chunked portal session");
    assert_eq!(
        portal_url,
        "https://billing.stripe.com/p/session/bps_chunked_01"
    );
    handle.join().unwrap();

    // 3. Upstream non-2xx error (chunked JSON + non-JSON HTML 502) handled cleanly.
    let err_chunk = br#"{"error":{"message":"Invalid API Key provided"}}"#;
    let mut err_resp = b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    err_resp.extend_from_slice(format!("{:x}\r\n", err_chunk.len()).as_bytes());
    err_resp.extend_from_slice(err_chunk);
    err_resp.extend_from_slice(b"\r\n0\r\n\r\n");
    let (port, handle) = spawn_one_shot_tls_server(Arc::clone(&tls.server_config), err_resp);
    let client = HttpStripeClient::new("sk_bad")
        .with_endpoint("127.0.0.1", port)
        .with_ca_cert_pem(tls.ca_pem.clone());
    let err = client
        .create_billing_portal_session("cus_123", "https://ordinality.dev/portal/")
        .expect_err("expected 401 upstream error");
    assert!(
        matches!(err, BillingError::Upstream(ref m) if m.contains("401") && m.contains("Invalid API Key"))
    );
    handle.join().unwrap();

    let html_502 =
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 19\r\n\r\n<html>gateway</html>".to_vec();
    let (port, handle) = spawn_one_shot_tls_server(Arc::clone(&tls.server_config), html_502);
    let client = HttpStripeClient::new("sk_test_123")
        .with_endpoint("127.0.0.1", port)
        .with_ca_cert_pem(tls.ca_pem.clone());
    let err = client
        .create_billing_portal_session("cus_123", "https://ordinality.dev/portal/")
        .expect_err("expected 502 upstream error");
    assert!(matches!(err, BillingError::Upstream(ref m) if m.contains("502")));
    handle.join().unwrap();

    // 4. Untrusted server certificate must be rejected by TLS 1.3 verification.
    let other_tls = generate_local_tls13_bundle();
    let (port, handle) = spawn_one_shot_tls_server(
        Arc::clone(&tls.server_config),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
    );
    let untrusted_client = HttpStripeClient::new("sk_test_123")
        .with_endpoint("127.0.0.1", port)
        .with_ca_cert_pem(other_tls.ca_pem);
    let err = untrusted_client
        .create_billing_portal_session("cus_123", "https://ordinality.dev/portal/")
        .expect_err("untrusted cert must fail TLS verification");
    assert!(matches!(err, BillingError::Upstream(_)));
    handle.join().unwrap();
}

#[derive(Default)]
struct RecordingEmailSender {
    codes: Mutex<Vec<String>>,
}

impl RecordingEmailSender {
    fn take_last(&self) -> String {
        self.codes.lock().unwrap().pop().expect("challenge code")
    }
}

impl PortalEmailSender for RecordingEmailSender {
    fn send_portal_challenge(
        &self,
        _to_email: &str,
        _tenant_id_hex: &str,
        verification_code: &str,
        _expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        self.codes
            .lock()
            .unwrap()
            .push(verification_code.to_owned());
        Ok(())
    }
}

#[test]
fn stripe_subscription_lifecycle_states_deletion_payment_failure_and_no_fallback() {
    let issuer = ml_dsa_keypair();
    let issuer_pub = issuer.public().clone();
    let cfg = BillingConfig::new("whsec_lifecycle", "price_team", "portal_secret");
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        issuer,
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    // Seed an active customer via checkout.session.completed.
    let checkout_body = serde_json::to_vec(&json!({
        "id": "evt_seed_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_life_01",
                "subscription": "sub_life_01",
                "customer_email": "owner@acme.example",
                "metadata": { "tenant_id_hex": TENANT_A_HEX, "max_seats": "10", "max_repos": "10" }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_lifecycle", now_secs, &checkout_body);
    assert!(matches!(
        svc.handle_stripe_webhook(&sig, &checkout_body, now_ms)
            .unwrap(),
        WebhookOutcome::Issued(_)
    ));

    svc.request_portal_challenge("owner@acme.example", TENANT_A_HEX, now_secs)
        .unwrap();
    let auth = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@acme.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                challenge_code: emails.take_last(),
            },
            now_secs,
        )
        .unwrap();

    // All 6 non-entitled Stripe Subscription API statuses MUST NOT mint a license,
    // MUST update stored status, and MUST be idempotent on retry.
    for (idx, bad_status) in [
        "canceled",
        "past_due",
        "unpaid",
        "incomplete",
        "incomplete_expired",
        "paused",
    ]
    .iter()
    .enumerate()
    {
        let event_id = format!("evt_non_active_{idx}");
        let body = serde_json::to_vec(&json!({
            "id": event_id,
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_life_01",
                    "customer": "cus_life_01",
                    "status": bad_status,
                    "current_period_end": now_secs + 365 * 86400,
                    "items": { "data": [{ "quantity": 50 }] },
                    "metadata": { "tenant_id_hex": TENANT_A_HEX, "max_repos": "50" }
                }
            }
        }))
        .unwrap();
        let sig = compute_stripe_signature("whsec_lifecycle", now_secs, &body);
        let outcome = svc
            .handle_stripe_webhook(&sig, &body, now_ms + 1000)
            .expect("non-active status handled");
        assert_eq!(
            outcome,
            WebhookOutcome::StatusUpdated {
                event_type: "customer.subscription.updated".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                subscription_status: (*bad_status).to_owned(),
            }
        );
        assert_eq!(
            svc.portal_subscription_status(&auth.access_token, now_secs)
                .unwrap()
                .as_deref(),
            Some(*bad_status)
        );
        // Retry with same event ID is idempotent.
        assert!(matches!(
            svc.handle_stripe_webhook(&sig, &body, now_ms + 1000)
                .unwrap(),
            WebhookOutcome::Duplicate { .. }
        ));
    }
    // Still only the 1 initial license — none of the 6 non-active updates minted anything!
    assert_eq!(
        svc.list_portal_licenses(&auth.access_token, now_secs)
            .unwrap()
            .len(),
        1
    );

    // Active update with missing or expired current_period_end MUST fail (no 365-day fallback).
    for (idx, period_end) in [None, Some(now_secs.saturating_sub(10))]
        .into_iter()
        .enumerate()
    {
        let mut obj = json!({
            "id": "sub_life_01",
            "customer": "cus_life_01",
            "status": "active",
            "items": { "data": [{ "quantity": 25 }] },
            "metadata": { "tenant_id_hex": TENANT_A_HEX }
        });
        if let Some(end) = period_end {
            obj["current_period_end"] = json!(end);
        }
        let body = serde_json::to_vec(&json!({
            "id": format!("evt_no_fallback_{idx}"),
            "type": "customer.subscription.updated",
            "data": { "object": obj }
        }))
        .unwrap();
        let sig = compute_stripe_signature("whsec_lifecycle", now_secs, &body);
        assert!(matches!(
            svc.handle_stripe_webhook(&sig, &body, now_ms),
            Err(BillingError::InvalidRequest(_))
        ));
    }
    assert_eq!(
        svc.list_portal_licenses(&auth.access_token, now_secs)
            .unwrap()
            .len(),
        1
    );

    // Trialing with future current_period_end DOES mint a Team license with exact period_end.
    let future_end = now_secs + 14 * 86400;
    let trialing_body = serde_json::to_vec(&json!({
        "id": "evt_trialing_001",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_life_01",
                "customer": "cus_life_01",
                "status": "trialing",
                "current_period_end": future_end,
                "items": { "data": [{ "quantity": 15 }] },
                "metadata": { "tenant_id_hex": TENANT_A_HEX, "max_repos": "20" }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_lifecycle", now_secs, &trialing_body);
    let rec = match svc
        .handle_stripe_webhook(&sig, &trialing_body, now_ms)
        .unwrap()
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued for trialing, got {other:?}"),
    };
    assert_eq!(rec.expires_at_ms, future_end * 1000);
    let verified = SignedApplianceLicense::decode_text(&rec.license_text)
        .unwrap()
        .verify(&issuer_pub)
        .unwrap();
    assert_eq!(verified.payload().max_seats, 15);

    // invoice.payment_failed sets status to past_due idempotently without minting.
    let fail_body = serde_json::to_vec(&json!({
        "id": "evt_pay_failed_001",
        "type": "invoice.payment_failed",
        "data": { "object": { "customer": "cus_life_01", "subscription": "sub_life_01" } }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_lifecycle", now_secs, &fail_body);
    assert_eq!(
        svc.handle_stripe_webhook(&sig, &fail_body, now_ms).unwrap(),
        WebhookOutcome::StatusUpdated {
            event_type: "invoice.payment_failed".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            subscription_status: "past_due".to_owned(),
        }
    );
    assert_eq!(
        svc.portal_subscription_status(&auth.access_token, now_secs)
            .unwrap()
            .as_deref(),
        Some("past_due")
    );
    assert!(matches!(
        svc.handle_stripe_webhook(&sig, &fail_body, now_ms).unwrap(),
        WebhookOutcome::Duplicate { .. }
    ));

    // customer.subscription.deleted sets status to canceled idempotently without minting.
    let del_body = serde_json::to_vec(&json!({
        "id": "evt_sub_deleted_001",
        "type": "customer.subscription.deleted",
        "data": { "object": { "id": "sub_life_01", "customer": "cus_life_01" } }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_lifecycle", now_secs, &del_body);
    assert_eq!(
        svc.handle_stripe_webhook(&sig, &del_body, now_ms).unwrap(),
        WebhookOutcome::StatusUpdated {
            event_type: "customer.subscription.deleted".to_owned(),
            tenant_id_hex: TENANT_A_HEX.to_owned(),
            subscription_status: "canceled".to_owned(),
        }
    );
    assert_eq!(
        svc.portal_subscription_status(&auth.access_token, now_secs)
            .unwrap()
            .as_deref(),
        Some("canceled")
    );
    assert!(matches!(
        svc.handle_stripe_webhook(&sig, &del_body, now_ms).unwrap(),
        WebhookOutcome::Duplicate { .. }
    ));
    // Total licenses remains 2 (seed + trialing).
    assert_eq!(
        svc.list_portal_licenses(&auth.access_token, now_secs)
            .unwrap()
            .len(),
        2
    );
}

#[derive(Default)]
struct MockGcsState {
    object: Option<Vec<u8>>,
    generation: u64,
    inject_one_412: bool,
}

#[test]
fn durable_gcs_store_survives_restarts_and_retries_412_cas_conflict() {
    let tls = generate_local_tls13_bundle();
    let gcs_state = Arc::new(Mutex::new(MockGcsState {
        object: None,
        generation: 0,
        inject_one_412: true,
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind gcs");
    let addr = listener.local_addr().unwrap();

    let server_cfg = Arc::clone(&tls.server_config);
    let state_clone = Arc::clone(&gcs_state);
    let stop_clone = Arc::clone(&stop);
    let gcs_thread = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).expect("gcs server conn");
            let mut tls_stream = StreamOwned::new(conn, stream);

            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = match tls_stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos);
                    let head_str = String::from_utf8_lossy(&buf[..pos]);
                    for line in head_str.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + 4 + content_len
                {
                    break;
                }
            }
            let Some(end) = header_end else { continue };
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let body = buf[end + 4..buf.len().min(end + 4 + content_len)].to_vec();
            let req_line = head.lines().next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");

            let mut guard = state_clone.lock().unwrap();
            let resp = if method == "GET" {
                if let Some(obj) = &guard.object {
                    let mut r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-goog-generation: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        guard.generation,
                        obj.len()
                    )
                    .into_bytes();
                    r.extend_from_slice(obj);
                    r
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                }
            } else if method == "POST" {
                let expected_gen: u64 = target
                    .split("ifGenerationMatch=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(u64::MAX);
                if guard.inject_one_412 || expected_gen != guard.generation {
                    guard.inject_one_412 = false;
                    b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                } else {
                    guard.generation += 1;
                    guard.object = Some(body);
                    let resp_body = format!(r#"{{"generation":"{}"}}"#, guard.generation);
                    format!(
                        "HTTP/1.1 200 OK\r\nx-goog-generation: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        guard.generation,
                        resp_body.len()
                    )
                    .into_bytes()
                }
            } else {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            };
            let _ = tls_stream.write_all(&resp);
            let _ = tls_stream.flush();
        }
    });

    let mut gcs_cfg = GcsStoreConfig::new("ordinality-test-billing-state");
    gcs_cfg.api_host = "127.0.0.1".to_owned();
    gcs_cfg.api_port = addr.port();
    gcs_cfg.ca_cert_pem = Some(tls.ca_pem.clone());
    gcs_cfg.bearer_token_override = Some("ya29.test_token".to_owned());

    let issuer_1 = ml_dsa_keypair();
    let mut cfg1 = BillingConfig::new("whsec_gcs", "price_team", "portal_gcs");
    cfg1.gcs_store = Some(gcs_cfg.clone());
    let svc1 = BillingService::new(cfg1, issuer_1, MockStripeClient).expect("init svc1");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    let body = serde_json::to_vec(&json!({
        "id": "evt_gcs_001",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_gcs_01",
                "subscription": "sub_gcs_01",
                "customer_email": "ops@acme.example",
                "metadata": { "tenant_id_hex": TENANT_A_HEX, "max_seats": "8", "max_repos": "12" }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_gcs", now_secs, &body);
    // First write encounters injected 412 Precondition Failed and retries cleanly!
    let issued = match svc1.handle_stripe_webhook(&sig, &body, now_ms).unwrap() {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued after CAS retry, got {other:?}"),
    };

    // Simulate Cloud Run container restart / second instance: fresh BillingService pointing to same GCS store.
    let issuer_2 = ml_dsa_keypair();
    let mut cfg2 = BillingConfig::new("whsec_gcs", "price_team", "portal_gcs");
    cfg2.gcs_store = Some(gcs_cfg);
    let emails2 = Arc::new(RecordingEmailSender::default());
    let svc2 = BillingService::with_email_sender(
        cfg2,
        issuer_2,
        MockStripeClient,
        Arc::clone(&emails2) as Arc<dyn PortalEmailSender>,
    )
    .expect("init svc2");

    // Processed event ID survives restart (idempotent duplicate).
    assert_eq!(
        svc2.handle_stripe_webhook(&sig, &body, now_ms).unwrap(),
        WebhookOutcome::Duplicate {
            event_id: "evt_gcs_001".to_owned(),
            license_id: issued.license_id.clone(),
        }
    );
    // Customer record and downloadable license survive restart.
    svc2.request_portal_challenge("ops@acme.example", TENANT_A_HEX, now_secs)
        .expect("portal challenge after restart");
    let auth = svc2
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "ops@acme.example".to_owned(),
                tenant_id_hex: TENANT_A_HEX.to_owned(),
                challenge_code: emails2.take_last(),
            },
            now_secs,
        )
        .expect("portal auth after restart");
    let dl = svc2
        .download_portal_license(&auth.access_token, &issued.license_id, now_secs)
        .expect("download license after restart");
    assert_eq!(dl.license_text, issued.license_text);

    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    gcs_thread.join().unwrap();
}

fn der_to_pem_cert(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        b64.push(TABLE[(b0 >> 2) as usize] as char);
        b64.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            b64.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}
