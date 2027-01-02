use aws_lc_rs::hmac;
use serde_json::{json, Value};

use super::portal_token::{sign_portal_token, verify_portal_token};
use super::{validate_email, BillingError};

const SECRET: &str = "portal_test_hmac_secret";
const TENANT_A: &str = "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
const TENANT_B: &str = "9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b";

fn sign_raw_payload(secret: &str, payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let sig = hmac::sign(&key, payload);
    format!("{}.{}", hex::encode(payload), hex::encode(sig.as_ref()))
}

#[test]
fn validate_email_accepts_standard_and_plus_addresses() {
    assert_eq!(
        validate_email("  Alice.Smith+billing@Sub.Acme-Corp.Example  ", true),
        Ok("alice.smith+billing@sub.acme-corp.example".to_owned())
    );
    assert_eq!(
        validate_email("ops_team-1%prod@acme.example", true),
        Ok("ops_team-1%prod@acme.example".to_owned())
    );
    assert_eq!(
        validate_email("user+tag@mailinator.com", false),
        Ok("user+tag@mailinator.com".to_owned())
    );
}

#[test]
fn validate_email_rejects_pipes_delimiters_and_multiple_at() {
    let invalid = [
        "attacker|4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a|9999999999@acme.example",
        "alice@acme|evil.example",
        "a@b@acme.example",
        "alice;bob@acme.example",
        "alice,bob@acme.example",
        "alice:bob@acme.example",
        "\"alice\"@acme.example",
        "alice/bob@acme.example",
        "alice\\bob@acme.example",
        "ali ce@acme.example",
    ];
    for addr in invalid {
        assert!(
            matches!(
                validate_email(addr, false),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected `{addr}` to be rejected"
        );
    }
}

#[test]
fn validate_email_rejects_control_characters() {
    let invalid = [
        "alice\0@acme.example",
        "alice\r\n@acme.example",
        "alice@acme.example\n",
        "\talice@acme.example",
        "alice\x1f@acme.example",
        "alice\x7f@acme.example",
    ];
    for addr in invalid {
        assert!(
            matches!(
                validate_email(addr, false),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected control-char email `{addr:?}` to be rejected"
        );
    }
}

#[test]
fn validate_email_rejects_invalid_local_and_domain_labels() {
    let invalid = [
        "@acme.example",
        "alice@",
        "alice@localhost",
        ".alice@acme.example",
        "alice.@acme.example",
        "alice..bob@acme.example",
        "alice@.acme.example",
        "alice@acme.example.",
        "alice@acme..example",
        "alice@-acme.example",
        "alice@acme-.example",
        "alice@acme_corp.example",
        "alice@acme.ex!mple",
    ];
    for addr in invalid {
        assert!(
            matches!(
                validate_email(addr, false),
                Err(BillingError::InvalidRequest(_))
            ),
            "expected malformed email `{addr}` to be rejected"
        );
    }
}

#[test]
fn validate_email_enforces_length_limits_and_work_domain() {
    let long_local = format!("{}@acme.example", "a".repeat(65));
    assert!(matches!(
        validate_email(&long_local, false),
        Err(BillingError::InvalidRequest(_))
    ));

    let long_label = format!("alice@{}.example", "a".repeat(64));
    assert!(matches!(
        validate_email(&long_label, false),
        Err(BillingError::InvalidRequest(_))
    ));

    let long_total = format!(
        "alice@{}.{}.{}.{}.{}.example",
        "a".repeat(50),
        "b".repeat(50),
        "c".repeat(50),
        "d".repeat(50),
        "e".repeat(50)
    );
    assert!(long_total.len() > 254);
    assert!(matches!(
        validate_email(&long_total, false),
        Err(BillingError::InvalidRequest(_))
    ));

    assert!(matches!(
        validate_email("dev@mailinator.com", true),
        Err(BillingError::InvalidRequest(_))
    ));
}

#[test]
fn portal_token_round_trips_structured_json_claims() {
    let token = sign_portal_token(
        SECRET,
        "billing+ops@acme.example",
        TENANT_A,
        1_700_003_600,
        7,
    );
    let (payload_hex, _) = token.split_once('.').expect("dot separator");
    let payload_json: Value =
        serde_json::from_slice(&hex::decode(payload_hex).expect("hex payload"))
            .expect("JSON payload");
    assert_eq!(
        payload_json,
        json!({
            "email": "billing+ops@acme.example",
            "tenant_id_hex": TENANT_A,
            "exp_secs": 1_700_003_600u64,
            "session_version": 7u64,
        })
    );

    let verified = verify_portal_token(SECRET, &token, 1_700_000_000).expect("verify raw token");
    assert_eq!(
        verified,
        (
            "billing+ops@acme.example".to_owned(),
            TENANT_A.to_owned(),
            7
        )
    );

    let verified_bearer = verify_portal_token(SECRET, &format!("Bearer {token}"), 1_700_003_600)
        .expect("verify Bearer token at exact expiry");
    assert_eq!(verified_bearer, verified);
}

#[test]
fn portal_token_rejects_expired_tampered_and_wrong_secret() {
    let token = sign_portal_token(SECRET, "ops@acme.example", TENANT_A, 1_000, 0);
    assert!(matches!(
        verify_portal_token(SECRET, &token, 1_001),
        Err(BillingError::Unauthorized(_))
    ));
    assert!(matches!(
        verify_portal_token("wrong_secret", &token, 999),
        Err(BillingError::Unauthorized(_))
    ));

    let (payload_hex, sig_hex) = token.split_once('.').unwrap();
    let mut tampered_payload = hex::decode(payload_hex).unwrap();
    tampered_payload[0] ^= 0xff;
    let tampered = format!("{}.{sig_hex}", hex::encode(tampered_payload));
    assert!(matches!(
        verify_portal_token(SECRET, &tampered, 999),
        Err(BillingError::Unauthorized(_))
    ));
}

#[test]
fn portal_token_rejects_legacy_pipe_delimited_payloads() {
    let legacy_payload = format!("ops@acme.example|{TENANT_A}|9999999999");
    let legacy_token = sign_raw_payload(SECRET, legacy_payload.as_bytes());
    assert!(matches!(
        verify_portal_token(SECRET, &legacy_token, 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    // Even if a pipe-containing email is passed directly to sign_portal_token,
    // structured JSON prevents field shifting and verify_portal_token rejects it.
    let injected_email = format!("attacker|{TENANT_B}|9999999999@acme.example");
    let injected_token = sign_portal_token(SECRET, &injected_email, TENANT_A, 2_000, 0);
    assert!(matches!(
        verify_portal_token(SECRET, &injected_token, 1_000),
        Err(BillingError::Unauthorized(_))
    ));
}

#[test]
fn portal_token_rejects_unknown_missing_duplicate_or_malformed_claims() {
    let unknown_field = serde_json::to_vec(&json!({
        "email": "ops@acme.example",
        "tenant_id_hex": TENANT_A,
        "exp_secs": 2_000u64,
        "session_version": 0u64,
        "role": "admin"
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &unknown_field), 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    let missing_field = serde_json::to_vec(&json!({
        "email": "ops@acme.example",
        "tenant_id_hex": TENANT_A,
        "exp_secs": 2_000u64
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &missing_field), 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    let duplicate_field = format!(
        r#"{{"email":"ops@acme.example","tenant_id_hex":"{TENANT_A}","tenant_id_hex":"{TENANT_B}","exp_secs":2000,"session_version":0}}"#
    );
    assert!(matches!(
        verify_portal_token(
            SECRET,
            &sign_raw_payload(SECRET, duplicate_field.as_bytes()),
            1_000
        ),
        Err(BillingError::Unauthorized(_))
    ));

    let bad_tenant = serde_json::to_vec(&json!({
        "email": "ops@acme.example",
        "tenant_id_hex": "00000000000000000000000000000000",
        "exp_secs": 2_000u64,
        "session_version": 0u64
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &bad_tenant), 1_000),
        Err(BillingError::Unauthorized(_))
    ));

    let empty_email = serde_json::to_vec(&json!({
        "email": "",
        "tenant_id_hex": TENANT_A,
        "exp_secs": 2_000u64,
        "session_version": 0u64
    }))
    .unwrap();
    assert!(matches!(
        verify_portal_token(SECRET, &sign_raw_payload(SECRET, &empty_email), 1_000),
        Err(BillingError::Unauthorized(_))
    ));
}

mod tenant_ownership {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use serde_json::{json, Value};

    use super::super::journal::JournalRecord;
    use super::super::store::BillingState;
    use super::super::{
        compute_stripe_signature, BillingConfig, BillingError, BillingHttpServer, BillingService,
        CheckoutRequest, IssuedLicenseRecord, PilotTrialRequest, PortalAuthRequest,
        PortalEmailSender, StripeCheckoutParams, StripeClient, WebhookOutcome,
    };

    const VICTIM_TENANT: &str = "00000000000000000000000000000001";
    const PILOT_TENANT: &str = "00000000000000000000000000000002";

    #[derive(Clone, Default)]
    struct CountingStripeClient {
        checkout_calls: Arc<AtomicUsize>,
    }

    impl CountingStripeClient {
        fn calls(&self) -> usize {
            self.checkout_calls.load(Ordering::SeqCst)
        }
    }

    impl StripeClient for CountingStripeClient {
        fn create_checkout_session(
            &self,
            params: &StripeCheckoutParams,
        ) -> Result<(String, String), BillingError> {
            let n = self.checkout_calls.fetch_add(1, Ordering::SeqCst) + 1;
            Ok((
                format!("cs_test_{n}"),
                format!(
                    "https://checkout.stripe.test/c/pay/cs_test_{n}?email={}",
                    params.customer_email
                ),
            ))
        }

        fn create_billing_portal_session(
            &self,
            stripe_customer_id: &str,
            return_url: &str,
        ) -> Result<String, BillingError> {
            Ok(format!(
                "https://billing.stripe.test/session/{stripe_customer_id}?return={return_url}"
            ))
        }
    }

    #[derive(Default)]
    struct RecordingEmailSender {
        sent: Mutex<Vec<(String, String)>>,
    }

    impl RecordingEmailSender {
        fn take_codes(&self) -> Vec<(String, String)> {
            std::mem::take(&mut *self.sent.lock().expect("lock emails"))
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
            self.sent
                .lock()
                .expect("lock emails")
                .push((to_email.to_owned(), verification_code.to_owned()));
            Ok(())
        }

        fn send_pilot_challenge(
            &self,
            to_email: &str,
            _tenant_id_hex: &str,
            verification_code: &str,
            _expires_in_secs: u64,
        ) -> Result<(), BillingError> {
            self.sent
                .lock()
                .expect("lock emails")
                .push((to_email.to_owned(), verification_code.to_owned()));
            Ok(())
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_millis() as u64
    }

    fn ml_dsa_key() -> KeyPair {
        KeyPair::generate(Profile::Strict).expect("generate ML-DSA-87 keypair")
    }

    fn http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect billing server");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .expect("write request head");
        stream.write_all(body).expect("write request body");
        stream.flush().expect("flush request");

        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read response");
        let (head, resp_body) = resp.split_once("\r\n\r\n").expect("HTTP response split");
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("HTTP status code");
        (status, resp_body.to_owned())
    }

    fn checkout_completed_event(
        event_id: &str,
        customer_id: &str,
        subscription_id: &str,
        email: &str,
        tenant_id_hex: &str,
    ) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": event_id,
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "customer": customer_id,
                    "subscription": subscription_id,
                    "customer_email": email,
                    "metadata": {
                        "tenant_id_hex": tenant_id_hex,
                        "max_seats": "5",
                        "max_repos": "5"
                    }
                }
            }
        }))
        .expect("serialize checkout event")
    }

    #[test]
    fn http_rejects_mismatched_checkout_and_webhook_while_preserving_victim_session() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-billing-ownership-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let state_file = dir.join("billing-state.json");

        let mut cfg = BillingConfig::new("whsec_owner", "price_team", "portal_secret_owner");
        cfg.state_file = Some(state_file.clone());
        let emails = Arc::new(RecordingEmailSender::default());
        let stripe = CountingStripeClient::default();
        let service = BillingService::with_email_sender(
            cfg.clone(),
            ml_dsa_key(),
            stripe.clone(),
            Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
        )
        .expect("init billing service");

        let ts_ms = now_ms();
        let ts_secs = ts_ms / 1000;

        // Seed victim tenant owned by owner@victim.example with lic_team_000001.
        let seed_body = checkout_completed_event(
            "evt_seed_victim",
            "cus_victim",
            "sub_victim",
            "owner@victim.example",
            VICTIM_TENANT,
        );
        let seed_sig = compute_stripe_signature("whsec_owner", ts_secs, &seed_body);
        let seeded = match service
            .handle_stripe_webhook(&seed_sig, &seed_body, ts_ms)
            .expect("seed victim tenant")
        {
            WebhookOutcome::Issued(rec) => rec,
            other => panic!("expected Issued, got {other:?}"),
        };
        assert_eq!(seeded.license_id, "lic_team_000001");

        // Authenticate victim to obtain a portal bearer token.
        service
            .request_portal_challenge("owner@victim.example", VICTIM_TENANT, ts_secs)
            .expect("victim challenge");
        let victim_code = emails.take_codes()[0].1.clone();
        let victim_auth = service
            .authenticate_portal_owner(
                PortalAuthRequest {
                    email: "owner@victim.example".to_owned(),
                    tenant_id_hex: VICTIM_TENANT.to_owned(),
                    challenge_code: victim_code,
                },
                ts_secs,
            )
            .expect("victim auth");
        let victim_bearer = format!("Bearer {}", victim_auth.access_token);

        let handle = BillingHttpServer::bind(
            "127.0.0.1:0".parse().expect("loopback addr"),
            service,
            "https://ordinality.dev",
        )
        .expect("bind billing HTTP server")
        .spawn()
        .expect("spawn billing HTTP server");

        // 1. Mismatched POST /v1/billing/checkout must return HTTP 409 without calling Stripe.
        let attack_checkout = serde_json::to_vec(&json!({
            "email": "other@attacker.example",
            "tenant_id_hex": VICTIM_TENANT,
            "max_seats": 1,
            "max_repos": 1
        }))
        .expect("serialize checkout req");
        let (status, body) = http_request(
            handle.addr(),
            "POST",
            "/v1/billing/checkout",
            &[("Content-Type", "application/json")],
            &attack_checkout,
        );
        assert_eq!(
            status, 409,
            "expected HTTP 409 on mismatched checkout: {body}"
        );
        assert!(body.contains("ERR_BILLING_CONFLICT"));
        assert_eq!(stripe.calls(), 0);

        // 2. Signed mismatched checkout.session.completed webhook must return HTTP 409.
        let attack_webhook = checkout_completed_event(
            "evt_attack_takeover",
            "cus_attacker",
            "sub_attacker",
            "other@attacker.example",
            VICTIM_TENANT,
        );
        let attack_sig = compute_stripe_signature("whsec_owner", ts_secs, &attack_webhook);
        let (status, body) = http_request(
            handle.addr(),
            "POST",
            "/v1/billing/webhook/stripe",
            &[
                ("Content-Type", "application/json"),
                ("Stripe-Signature", &attack_sig),
            ],
            &attack_webhook,
        );
        assert_eq!(
            status, 409,
            "expected HTTP 409 on mismatched webhook: {body}"
        );
        assert!(body.contains("ERR_BILLING_CONFLICT"));

        // 3. Victim's existing portal token must still receive HTTP 200 and only see victim's license.
        let (status, body) = http_request(
            handle.addr(),
            "GET",
            "/v1/billing/portal/licenses",
            &[("Authorization", &victim_bearer)],
            &[],
        );
        assert_eq!(status, 200, "victim portal token must remain valid: {body}");
        let parsed: Value = serde_json::from_str(&body).expect("parse licenses JSON");
        let licenses = parsed["licenses"].as_array().expect("licenses array");
        assert_eq!(licenses.len(), 1);
        assert_eq!(licenses[0]["license_id"], "lic_team_000001");
        assert_eq!(licenses[0]["billing_email"], "owner@victim.example");

        // 4. Attacker cannot receive a portal challenge email for victim's tenant.
        let attack_challenge = serde_json::to_vec(&json!({
            "email": "other@attacker.example",
            "tenant_id_hex": VICTIM_TENANT
        }))
        .expect("serialize challenge req");
        let (status, _) = http_request(
            handle.addr(),
            "POST",
            "/v1/billing/portal/auth/challenge",
            &[("Content-Type", "application/json")],
            &attack_challenge,
        );
        assert_eq!(status, 202);
        assert!(emails.take_codes().is_empty());

        handle.shutdown();

        // 5. Reopening the file-backed store succeeds and preserves victim ownership.
        let reopened = BillingService::new(cfg, ml_dsa_key(), CountingStripeClient::default())
            .expect("reopen file-backed service");
        let reopened_licenses = reopened
            .list_portal_licenses(&victim_auth.access_token, ts_secs + 2)
            .expect("victim token valid after reload");
        assert_eq!(reopened_licenses.len(), 1);
        assert_eq!(reopened_licenses[0].license_id, "lic_team_000001");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_email_pilot_to_team_upgrade_and_subscription_updates_succeed() {
        let cfg = BillingConfig::new("whsec_upgrade", "price_team", "portal_secret_upgrade");
        let emails = Arc::new(RecordingEmailSender::default());
        let service = BillingService::with_email_sender(
            cfg,
            ml_dsa_key(),
            CountingStripeClient::default(),
            Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
        )
        .expect("init billing service");

        let ts_ms = now_ms();
        let ts_secs = ts_ms / 1000;

        // 1. Issue a Pilot license to owner@acme.example.
        service
            .request_pilot_challenge("owner@acme.example", PILOT_TENANT, "Acme Corp", ts_secs)
            .expect("pilot challenge");
        let pilot_code = emails.take_codes()[0].1.clone();
        let pilot_lic = service
            .issue_pilot_license(
                PilotTrialRequest {
                    work_email: "owner@acme.example".to_owned(),
                    tenant_id_hex: PILOT_TENANT.to_owned(),
                    max_seats: 5,
                    max_repos: 5,
                    organization: "Acme Corp".to_owned(),
                    challenge_code: pilot_code,
                },
                ts_ms,
            )
            .expect("issue pilot license");
        assert_eq!(pilot_lic.tier, "enterprise-pilot");

        // 2. Different email attempting Team checkout for the Pilot tenant is rejected.
        let conflict = service.create_team_checkout(CheckoutRequest {
            email: "intruder@other.example".to_owned(),
            tenant_id_hex: PILOT_TENANT.to_owned(),
            max_seats: 5,
            max_repos: 5,
            success_url: None,
            cancel_url: None,
        });
        assert!(matches!(conflict, Err(BillingError::Conflict(_))));
        assert_eq!(service.stripe.checkout_calls.load(Ordering::SeqCst), 0);

        // 3. Same owner (case-insensitive) can upgrade Pilot -> Team.
        let session = service
            .create_team_checkout(CheckoutRequest {
                email: "Owner@Acme.Example".to_owned(),
                tenant_id_hex: PILOT_TENANT.to_owned(),
                max_seats: 10,
                max_repos: 10,
                success_url: None,
                cancel_url: None,
            })
            .expect("same-email Pilot-to-Team checkout allowed");
        assert_eq!(session.session_id, "cs_test_1");
        assert_eq!(service.stripe.checkout_calls.load(Ordering::SeqCst), 1);

        let team_body = checkout_completed_event(
            "evt_upgrade_team",
            "cus_acme",
            "sub_acme",
            "owner@acme.example",
            PILOT_TENANT,
        );
        let team_sig = compute_stripe_signature("whsec_upgrade", ts_secs + 1, &team_body);
        assert!(matches!(
            service
                .handle_stripe_webhook(&team_sig, &team_body, ts_ms + 1000)
                .expect("same-email upgrade webhook"),
            WebhookOutcome::Issued(_)
        ));

        // 4. customer.subscription.updated (empty-email fallback for unknown or existing) succeeds.
        let sub_update = serde_json::to_vec(&json!({
            "id": "evt_sub_updated",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_acme",
                    "customer": "cus_acme",
                    "status": "active",
                    "current_period_end": ts_secs + 86_400 * 30,
                    "items": { "data": [{ "quantity": 12 }] },
                    "metadata": { "tenant_id_hex": PILOT_TENANT, "max_repos": "15" }
                }
            }
        }))
        .expect("serialize subscription update");
        let sub_sig = compute_stripe_signature("whsec_upgrade", ts_secs + 2, &sub_update);
        assert!(matches!(
            service
                .handle_stripe_webhook(&sub_sig, &sub_update, ts_ms + 2000)
                .expect("subscription updated webhook"),
            WebhookOutcome::Issued(_)
        ));
    }

    #[test]
    fn apply_stripe_issuance_rejects_mismatch_and_preserves_empty_email_fallback() {
        let make_record = |id: &str, email: &str, seats: u64, source: &str| IssuedLicenseRecord {
            license_id: id.to_owned(),
            tenant_id_hex: VICTIM_TENANT.to_owned(),
            billing_email: email.to_owned(),
            tier: "team".to_owned(),
            max_seats: seats,
            max_repos: seats,
            issued_at_ms: 1_000,
            expires_at_ms: 2_000,
            source_event: source.to_owned(),
            license_text: format!("text-{id}"),
        };
        let mut state = BillingState::default();
        state
            .apply_journal_record(JournalRecord::StripeIssuance {
                next_seq: 1,
                event_id: "evt_1".to_owned(),
                stripe_customer_id: Some("cus_1".to_owned()),
                stripe_subscription_id: Some("sub_1".to_owned()),
                subscription_status: "active".to_owned(),
                record: make_record(
                    "lic_team_000001",
                    "owner@victim.example",
                    5,
                    "checkout.session.completed",
                ),
            })
            .expect("initial issuance succeeds");

        // Mismatched non-empty billing_email must fail with Conflict without mutating state.
        let err = state.apply_journal_record(JournalRecord::StripeIssuance {
            next_seq: 2,
            event_id: "evt_2".to_owned(),
            stripe_customer_id: Some("cus_2".to_owned()),
            stripe_subscription_id: Some("sub_2".to_owned()),
            subscription_status: "active".to_owned(),
            record: make_record(
                "lic_team_000002",
                "other@attacker.example",
                1,
                "checkout.session.completed",
            ),
        });
        assert!(matches!(err, Err(BillingError::Conflict(_))));
        assert_eq!(
            state.customers[VICTIM_TENANT].billing_email,
            "owner@victim.example"
        );
        assert_eq!(state.customers[VICTIM_TENANT].session_version, 0);
        assert!(!state.processed_events.contains_key("evt_2"));
        assert!(!state.licenses.contains_key("lic_team_000002"));

        // Empty billing_email fallback (e.g. subscription update) must still succeed and keep owner email.
        state
            .apply_journal_record(JournalRecord::StripeIssuance {
                next_seq: 3,
                event_id: "evt_3".to_owned(),
                stripe_customer_id: Some("cus_1".to_owned()),
                stripe_subscription_id: Some("sub_1".to_owned()),
                subscription_status: "active".to_owned(),
                record: make_record("lic_team_000003", "", 8, "customer.subscription.updated"),
            })
            .expect("empty-email fallback succeeds");
        assert_eq!(
            state.customers[VICTIM_TENANT].billing_email,
            "owner@victim.example"
        );
        assert_eq!(state.customers[VICTIM_TENANT].session_version, 0);
        assert_eq!(state.customers[VICTIM_TENANT].max_seats, 8);
    }
}
