//! Security regression tests for billing portal two-step email challenge
//! authentication, constant-time verification, replay/expiry/attempt limits,
//! per-email and per-tenant rate limiting, and non-enumerating error responses.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::billing::{
    BillingConfig, BillingError, BillingHttpServer, BillingService, PilotChallengeRequest,
    PilotTrialRequest, PortalAuthRequest, PortalEmailSender, StripeCheckoutParams, StripeClient,
};
use pqvcs_hosted_service::license::{current_time_ms, SignedApplianceLicense};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use serde_json::{json, Value};

const TENANT_KNOWN: &str = "11111111111111111111111111111111";
const TENANT_UNKNOWN: &str = "22222222222222222222222222222222";
const TENANT_OTHER: &str = "33333333333333333333333333333333";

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
        "pqvcs-portal-auth-{tag}-{}-{nanos}",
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
        Ok((
            format!("cs_test_{}", params.tenant_id_hex),
            "https://checkout.stripe.com/c/pay/cs_test".to_owned(),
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

#[derive(Default)]
struct RecordingEmailSender {
    sent: Mutex<Vec<(String, String)>>,
    fail_delivery: Mutex<bool>,
}

impl RecordingEmailSender {
    fn take_messages(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    fn set_fail(&self, fail: bool) {
        *self.fail_delivery.lock().unwrap() = fail;
    }
}

impl PortalEmailSender for RecordingEmailSender {
    fn send_portal_challenge(
        &self,
        to_email: &str,
        _tenant_id_hex: &str,
        verification_code: &str,
        _expires_in_secs: u64,
    ) -> Result<(), BillingError> {
        if *self.fail_delivery.lock().unwrap() {
            return Err(BillingError::Upstream("simulated SMTP outage".to_owned()));
        }
        self.sent
            .lock()
            .unwrap()
            .push((to_email.to_owned(), verification_code.to_owned()));
        Ok(())
    }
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

fn seed_pilot_tenant(
    svc: &BillingService<MockStripeClient>,
    emails: &RecordingEmailSender,
    email: &str,
    tenant: &str,
    now_ms: u64,
) {
    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: email.to_owned(),
            tenant_id_hex: tenant.to_owned(),
            organization: "Acme".to_owned(),
        },
        now_ms / 1000,
    )
    .expect("seed pilot challenge");
    let code = emails
        .take_messages()
        .pop()
        .expect("pilot challenge email")
        .1;
    svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: email.to_owned(),
            tenant_id_hex: tenant.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: code,
        },
        now_ms,
    )
    .expect("seed pilot");
}

#[test]
fn portal_challenge_rejects_missing_wrong_expired_replayed_and_max_attempt_codes() {
    let dir = unique_temp_dir("service-checks");
    let state_path = dir.join("billing-state.json");
    let mut cfg = BillingConfig::new("whsec_t", "price_t", "portal_secret_t");
    cfg.state_file = Some(state_path.clone());
    cfg.portal_challenge_ttl_secs = 600;
    cfg.portal_challenge_max_attempts = 5;
    cfg.portal_auth_max_attempts_per_window = 20;

    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");

    let now_secs = 1_700_000_000u64;
    seed_pilot_tenant(
        &svc,
        &emails,
        "owner@acme.example",
        TENANT_KNOWN,
        now_secs * 1000,
    );

    // 1. Missing/empty challenge code is rejected with InvalidRequest (HTTP 400).
    let missing = svc.authenticate_portal_owner(
        PortalAuthRequest {
            email: "owner@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            challenge_code: "   ".to_owned(),
        },
        now_secs,
    );
    assert!(matches!(missing, Err(BillingError::InvalidRequest(_))));

    // 2. Request a valid challenge; confirm email sent only to stored billing_email and
    //    plaintext code is NEVER persisted in billing-state.json.
    let (msg, ttl) = svc
        .request_portal_challenge("owner@acme.example", TENANT_KNOWN, now_secs)
        .expect("request challenge");
    assert!(!msg.is_empty());
    assert_eq!(ttl, 600);
    let sent = emails.take_messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "owner@acme.example");
    let code = sent[0].1.clone();
    assert_eq!(code.len(), 32);

    let persisted = fs::read_to_string(&state_path).expect("read state json");
    assert!(
        !persisted.contains(&code),
        "plaintext challenge code must never be stored in billing-state.json"
    );

    // 3. Wrong code is rejected with Unauthorized.
    let wrong_err = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: "00000000000000000000000000000000".to_owned(),
            },
            now_secs + 1,
        )
        .expect_err("wrong code must fail");
    assert!(matches!(wrong_err, BillingError::Unauthorized(_)));

    // 4. Valid code succeeds once, and replaying the same code fails with identical Unauthorized error.
    let auth = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: code.clone(),
            },
            now_secs + 2,
        )
        .expect("valid code succeeds");
    assert_eq!(auth.email, "owner@acme.example");
    assert_eq!(auth.tenant_id_hex, TENANT_KNOWN);

    let replay_err = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: code,
            },
            now_secs + 3,
        )
        .expect_err("replayed code must fail");
    assert_eq!(replay_err, wrong_err);

    // 5. Expired challenge is rejected and purged from persisted state.
    svc.request_portal_challenge("owner@acme.example", TENANT_KNOWN, now_secs + 10)
        .expect("request expiring challenge");
    let exp_code = emails.take_messages()[0].1.clone();
    let expired_err = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: exp_code,
            },
            now_secs + 10 + 601,
        )
        .expect_err("expired code must fail");
    assert_eq!(expired_err, wrong_err);
    let state_after_expiry: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(
        state_after_expiry["portal_challenges"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "expired challenges must be purged from BillingStore"
    );

    // 6. Cap failed verification attempts (5 wrong attempts invalidate the challenge so
    //    even the previously valid code is rejected afterwards).
    let t2 = now_secs + 2000;
    svc.request_portal_challenge("owner@acme.example", TENANT_KNOWN, t2)
        .expect("request challenge for attempt cap");
    let valid_code = emails.take_messages()[0].1.clone();
    for i in 0..5 {
        let err = svc
            .authenticate_portal_owner(
                PortalAuthRequest {
                    email: "owner@acme.example".to_owned(),
                    tenant_id_hex: TENANT_KNOWN.to_owned(),
                    challenge_code: format!("deadbeefdeadbeefdeadbeefdeadbee{i}"),
                },
                t2 + 1 + i,
            )
            .expect_err("wrong attempt must fail");
        assert_eq!(err, wrong_err);
    }
    let invalidated_err = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: valid_code,
            },
            t2 + 10,
        )
        .expect_err("challenge must be invalidated after 5 failed attempts");
    assert_eq!(invalidated_err, wrong_err);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portal_challenge_rate_limits_per_email_and_per_tenant_and_hides_delivery_errors() {
    let mut cfg = BillingConfig::new("whsec_r", "price_r", "portal_secret_r");
    cfg.portal_challenge_rate_limit_window_secs = 600;
    cfg.portal_challenge_max_requests_per_window = 2;
    cfg.portal_auth_max_attempts_per_window = 3;

    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");

    let now_secs = 1_700_100_000u64;
    seed_pilot_tenant(
        &svc,
        &emails,
        "owner@acme.example",
        TENANT_KNOWN,
        (now_secs - 3600) * 1000,
    );

    // Delivery failure must return the exact same generic accepted response as a normal request.
    emails.set_fail(true);
    let failed_delivery_res = svc
        .request_portal_challenge("owner@acme.example", TENANT_KNOWN, now_secs)
        .expect("delivery failure must not leak tenant existence");
    emails.set_fail(false);

    let unknown_res = svc
        .request_portal_challenge("nobody@unknown.example", TENANT_UNKNOWN, now_secs)
        .expect("unknown tenant returns identical accepted response");
    assert_eq!(failed_delivery_res, unknown_res);

    // Second request for TENANT_KNOWN succeeds; third within window is rate-limited (429).
    svc.request_portal_challenge("owner@acme.example", TENANT_KNOWN, now_secs + 1)
        .expect("second challenge request allowed");

    // Per-email limit: same email against a different tenant is still rate-limited.
    let email_limited =
        svc.request_portal_challenge("owner@acme.example", TENANT_OTHER, now_secs + 2);
    assert!(matches!(email_limited, Err(BillingError::RateLimited(_))));

    // Per-tenant limit: different email against the same tenant is also rate-limited.
    let tenant_limited =
        svc.request_portal_challenge("other@acme.example", TENANT_KNOWN, now_secs + 3);
    assert!(matches!(tenant_limited, Err(BillingError::RateLimited(_))));

    // Auth verification rate limit (3 attempts allowed, 4th returns RateLimited).
    for i in 0..3 {
        let err = svc
            .authenticate_portal_owner(
                PortalAuthRequest {
                    email: "attacker@unknown.example".to_owned(),
                    tenant_id_hex: TENANT_OTHER.to_owned(),
                    challenge_code: format!("0000000000000000000000000000000{i}"),
                },
                now_secs + i,
            )
            .expect_err("invalid auth must fail");
        assert!(matches!(err, BillingError::Unauthorized(_)));
    }
    let auth_limited = svc.authenticate_portal_owner(
        PortalAuthRequest {
            email: "attacker@unknown.example".to_owned(),
            tenant_id_hex: TENANT_OTHER.to_owned(),
            challenge_code: "00000000000000000000000000000009".to_owned(),
        },
        now_secs + 4,
    );
    assert!(matches!(auth_limited, Err(BillingError::RateLimited(_))));
}

#[test]
fn portal_http_endpoints_prevent_enumeration_and_unauthenticated_token_minting() {
    let cfg = BillingConfig::new("whsec_http_sec", "price_http_sec", "portal_http_sec");
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
    seed_pilot_tenant(
        &svc,
        &emails,
        "owner@acme.example",
        TENANT_KNOWN,
        current_time_ms(),
    );

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind")
    .spawn()
    .expect("spawn");

    // 1. Unauthenticated POST /v1/billing/portal/auth without challenge_code -> HTTP 400,
    //    no access_token, identical body for known vs. unknown vs. mismatched email.
    let known_no_code = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_KNOWN
    }))
    .unwrap();
    let unknown_no_code = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_UNKNOWN
    }))
    .unwrap();
    let mismatch_no_code = serde_json::to_vec(&json!({
        "email": "wrong@acme.example",
        "tenant_id_hex": TENANT_KNOWN
    }))
    .unwrap();

    let (s1, b1) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &known_no_code,
    );
    let (s2, b2) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &unknown_no_code,
    );
    let (s3, b3) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &mismatch_no_code,
    );
    assert_eq!(s1, 400);
    assert_eq!(s2, 400);
    assert_eq!(s3, 400);
    assert!(!b1.contains("access_token"));
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);

    // 2. Challenge initiation returns identical HTTP 202 Accepted for known, unknown, and mismatched.
    let (cs1, cb1) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth/challenge",
        &[("Content-Type", "application/json")],
        &known_no_code,
    );
    let (cs2, cb2) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth/challenge",
        &[("Content-Type", "application/json")],
        &unknown_no_code,
    );
    let (cs3, cb3) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth/challenge",
        &[("Content-Type", "application/json")],
        &mismatch_no_code,
    );
    assert_eq!(cs1, 202);
    assert_eq!(cs2, 202);
    assert_eq!(cs3, 202);
    assert_eq!(cb1, cb2);
    assert_eq!(cb2, cb3);

    // Only the matching known tenant actually triggered an email send.
    let sent = emails.take_messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "owner@acme.example");
    let valid_code = sent[0].1.clone();

    // 3. Wrong challenge code returns identical HTTP 401 for unknown tenant vs. mismatched email vs. wrong code.
    let wrong_known = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_KNOWN,
        "challenge_code": "ffffffffffffffffffffffffffffffff"
    }))
    .unwrap();
    let wrong_unknown = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_UNKNOWN,
        "challenge_code": "ffffffffffffffffffffffffffffffff"
    }))
    .unwrap();
    let wrong_mismatch = serde_json::to_vec(&json!({
        "email": "wrong@acme.example",
        "tenant_id_hex": TENANT_KNOWN,
        "challenge_code": "ffffffffffffffffffffffffffffffff"
    }))
    .unwrap();

    let (u1, ub1) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &wrong_known,
    );
    let (u2, ub2) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &wrong_unknown,
    );
    let (u3, ub3) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &wrong_mismatch,
    );
    assert_eq!(u1, 401);
    assert_eq!(u2, 401);
    assert_eq!(u3, 401);
    assert_eq!(ub1, ub2);
    assert_eq!(ub2, ub3);

    // 4. Valid code mints a bearer token once, and replay returns the same 401 body.
    let valid_body = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_KNOWN,
        "challenge_code": valid_code
    }))
    .unwrap();
    let (ok_status, ok_body) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &valid_body,
    );
    assert_eq!(ok_status, 200);
    let ok_json: Value = serde_json::from_str(&ok_body).unwrap();
    assert!(ok_json["access_token"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    let (rep_status, rep_body) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &valid_body,
    );
    assert_eq!(rep_status, 401);
    assert_eq!(rep_body, ub1);

    handle.shutdown();
}

#[test]
fn billing_http_server_end_to_end_pilot_and_portal_download() {
    let issuer = ml_dsa_keypair();
    let issuer_pub = issuer.public().clone();
    let cfg = BillingConfig::new("whsec_http", "price_http", "portal_http_secret");
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        issuer,
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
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

    let pilot_challenge_body = serde_json::to_vec(&json!({
        "work_email": "platform@contoso.example",
        "tenant_id_hex": TENANT_KNOWN,
        "organization": "Contoso"
    }))
    .unwrap();
    let (status, _) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/pilot/challenge",
        &[("Content-Type", "application/json")],
        &pilot_challenge_body,
    );
    assert_eq!(status, 202);
    let pilot_code = emails.take_messages()[0].1.clone();

    let pilot_body = serde_json::to_vec(&json!({
        "work_email": "platform@contoso.example",
        "tenant_id_hex": TENANT_KNOWN,
        "max_seats": 12,
        "max_repos": 12,
        "organization": "Contoso",
        "challenge_code": pilot_code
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

    let challenge_body = serde_json::to_vec(&json!({
        "email": "platform@contoso.example",
        "tenant_id_hex": TENANT_KNOWN
    }))
    .unwrap();
    for prefix in ["/v1/billing/portal", "/v1/portal"] {
        let (status, _) = plain_http_request(
            handle.addr(),
            "POST",
            &format!("{prefix}/auth/challenge"),
            &[("Content-Type", "application/json")],
            &challenge_body,
        );
        assert_eq!(status, 202);
        let code = emails.take_messages()[0].1.clone();

        let auth_body = serde_json::to_vec(&json!({
            "email": "platform@contoso.example",
            "tenant_id_hex": TENANT_KNOWN,
            "challenge_code": code
        }))
        .unwrap();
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

mod security_guards;
