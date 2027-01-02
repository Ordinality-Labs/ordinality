//! Security regression tests for Pilot work-email verification, server-side
//! portal session revocation (logout + ownership change), and per-IP rate limits.

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;

use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingHttpServer, BillingService,
    PilotChallengeRequest, PilotTrialRequest, PortalAuthRequest, PortalEmailSender, WebhookOutcome,
};
use pqvcs_hosted_service::license::current_time_ms;
use serde_json::{json, Value};

use super::{
    ml_dsa_keypair, plain_http_request, unique_temp_dir, MockStripeClient, RecordingEmailSender,
    TENANT_KNOWN, TENANT_OTHER, TENANT_UNKNOWN,
};

#[test]
fn pilot_email_verification_rejects_missing_wrong_expired_and_max_attempt_codes() {
    let dir = unique_temp_dir("pilot-verify");
    let state_path = dir.join("billing-state.json");
    let mut cfg = BillingConfig::new("whsec_pv", "price_pv", "portal_secret_pv");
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

    let now_secs = 1_700_200_000u64;

    // 1. Missing/blank challenge_code is rejected with InvalidRequest (400).
    let missing = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "sec@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: "   ".to_owned(),
        },
        now_secs * 1000,
    );
    assert!(matches!(missing, Err(BillingError::InvalidRequest(_))));

    // 2. Request a valid Pilot verification challenge.
    let (msg, ttl) = svc
        .request_pilot_challenge(
            PilotChallengeRequest {
                work_email: "sec@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                organization: "Acme".to_owned(),
            },
            now_secs,
        )
        .expect("request pilot challenge");
    assert!(!msg.is_empty());
    assert_eq!(ttl, 600);
    let sent = emails.take_messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "sec@acme.example");
    let code = sent[0].1.clone();
    assert_eq!(code.len(), 32);

    // 3. Wrong code is rejected with Unauthorized (401).
    let wrong = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "sec@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: "00000000000000000000000000000000".to_owned(),
        },
        (now_secs + 1) * 1000,
    );
    assert!(matches!(wrong, Err(BillingError::Unauthorized(_))));

    // 4. Expired code is rejected with Unauthorized (401).
    let expired = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "sec@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: code,
        },
        (now_secs + 601) * 1000,
    );
    assert!(matches!(expired, Err(BillingError::Unauthorized(_))));

    // 5. 5 failed attempts invalidate the challenge so even the valid code is rejected afterwards.
    let t2 = now_secs + 2000;
    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "sec@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            organization: "Acme".to_owned(),
        },
        t2,
    )
    .expect("request second pilot challenge");
    let valid_code = emails.take_messages()[0].1.clone();
    for i in 0..5 {
        let err = svc
            .issue_pilot_license(
                PilotTrialRequest {
                    work_email: "sec@acme.example".to_owned(),
                    tenant_id_hex: TENANT_KNOWN.to_owned(),
                    max_seats: 10,
                    max_repos: 10,
                    organization: "Acme".to_owned(),
                    challenge_code: format!("deadbeefdeadbeefdeadbeefdeadbee{i}"),
                },
                (t2 + 1 + i) * 1000,
            )
            .expect_err("wrong pilot code must fail");
        assert!(matches!(err, BillingError::Unauthorized(_)));
    }
    let locked_out = svc.issue_pilot_license(
        PilotTrialRequest {
            work_email: "sec@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            max_seats: 10,
            max_repos: 10,
            organization: "Acme".to_owned(),
            challenge_code: valid_code,
        },
        (t2 + 10) * 1000,
    );
    assert!(matches!(locked_out, Err(BillingError::Unauthorized(_))));

    // 6. Fresh challenge succeeds once, and plaintext code is never persisted to disk.
    let t3 = t2 + 1000;
    svc.request_pilot_challenge(
        PilotChallengeRequest {
            work_email: "sec@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            organization: "Acme".to_owned(),
        },
        t3,
    )
    .expect("request third pilot challenge");
    let good_code = emails.take_messages()[0].1.clone();
    let issued = svc
        .issue_pilot_license(
            PilotTrialRequest {
                work_email: "sec@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                max_seats: 12,
                max_repos: 12,
                organization: "Acme".to_owned(),
                challenge_code: good_code.clone(),
            },
            (t3 + 1) * 1000,
        )
        .expect("valid pilot code succeeds");
    assert_eq!(issued.tier, "enterprise-pilot");
    if state_path.exists() {
        let persisted = fs::read_to_string(&state_path).unwrap();
        assert!(!persisted.contains(&good_code));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portal_logout_revokes_active_tokens_across_endpoints_and_restarts() {
    let dir = unique_temp_dir("portal-logout");
    let state_path = dir.join("billing-state.json");
    let mut cfg = BillingConfig::new("whsec_lo", "price_lo", "portal_secret_lo");
    cfg.state_file = Some(state_path.clone());
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg.clone(),
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    let checkout_body = serde_json::to_vec(&json!({
        "id": "evt_lo_seed",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_lo_01",
                "subscription": "sub_lo_01",
                "customer_email": "owner@acme.example",
                "metadata": {
                    "tenant_id_hex": TENANT_KNOWN,
                    "max_seats": "10",
                    "max_repos": "10"
                }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature("whsec_lo", now_secs, &checkout_body);
    let license = match svc
        .handle_stripe_webhook(&sig, &checkout_body, now_ms)
        .expect("seed team")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind")
    .spawn()
    .expect("spawn");

    // Sign in and obtain tok1.
    let challenge_body = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_KNOWN
    }))
    .unwrap();
    let (status, _) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth/challenge",
        &[("Content-Type", "application/json")],
        &challenge_body,
    );
    assert_eq!(status, 202);
    let code1 = emails.take_messages()[0].1.clone();
    let auth_body1 = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_KNOWN,
        "challenge_code": code1
    }))
    .unwrap();
    let (status, auth_resp1) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &auth_body1,
    );
    assert_eq!(status, 200);
    let tok1 = serde_json::from_str::<Value>(&auth_resp1).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let bearer1 = format!("Bearer {tok1}");

    // Confirm tok1 works before logout.
    let (status, _) = plain_http_request(
        handle.addr(),
        "GET",
        "/v1/billing/portal/licenses",
        &[("Authorization", &bearer1)],
        &[],
    );
    assert_eq!(status, 200);

    // Call POST /v1/billing/portal/logout to revoke tok1 server-side.
    let (status, logout_resp) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/logout",
        &[("Authorization", &bearer1)],
        &[],
    );
    assert_eq!(status, 200);
    assert!(logout_resp.contains("signed_out"));

    // All portal endpoints must immediately reject tok1 with HTTP 401.
    for (method, path, body) in [
        ("GET", "/v1/billing/portal/licenses".to_owned(), &b""[..]),
        (
            "GET",
            format!(
                "/v1/billing/portal/licenses/{}/download",
                license.license_id
            ),
            &b""[..],
        ),
        ("POST", "/v1/billing/portal/session".to_owned(), &b"{}"[..]),
        ("POST", "/v1/billing/portal/logout".to_owned(), &b""[..]),
    ] {
        let (s, _) = plain_http_request(
            handle.addr(),
            method,
            &path,
            &[
                ("Authorization", &bearer1),
                ("Content-Type", "application/json"),
            ],
            body,
        );
        assert_eq!(s, 401, "expected 401 after logout for {method} {path}");
    }

    // Re-authenticating issues tok2 with incremented session_version that succeeds.
    let (status, _) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth/challenge",
        &[("Content-Type", "application/json")],
        &challenge_body,
    );
    assert_eq!(status, 202);
    let code2 = emails.take_messages()[0].1.clone();
    let auth_body2 = serde_json::to_vec(&json!({
        "email": "owner@acme.example",
        "tenant_id_hex": TENANT_KNOWN,
        "challenge_code": code2
    }))
    .unwrap();
    let (status, auth_resp2) = plain_http_request(
        handle.addr(),
        "POST",
        "/v1/billing/portal/auth",
        &[("Content-Type", "application/json")],
        &auth_body2,
    );
    assert_eq!(status, 200);
    let tok2 = serde_json::from_str::<Value>(&auth_resp2).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let bearer2 = format!("Bearer {tok2}");
    let (status, _) = plain_http_request(
        handle.addr(),
        "GET",
        "/v1/billing/portal/licenses",
        &[("Authorization", &bearer2)],
        &[],
    );
    assert_eq!(status, 200);

    handle.shutdown();

    // Persistence across restart: tok1 must remain revoked while tok2 remains valid.
    let reopened =
        BillingService::new(cfg, ml_dsa_keypair(), MockStripeClient).expect("reopen service");
    assert!(matches!(
        reopened.list_portal_licenses(&tok1, now_secs + 10),
        Err(BillingError::Unauthorized(_))
    ));
    assert_eq!(
        reopened
            .list_portal_licenses(&tok2, now_secs + 10)
            .expect("tok2 valid after restart")
            .len(),
        1
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portal_tokens_revoked_immediately_when_billing_owner_email_changes() {
    let cfg = BillingConfig::new("whsec_own", "price_own", "portal_secret_own");
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;

    // Seed tenant with owner1@acme.example.
    let body1 = serde_json::to_vec(&json!({
        "id": "evt_own_1",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_own_1",
                "subscription": "sub_own_1",
                "customer_email": "owner1@acme.example",
                "metadata": {
                    "tenant_id_hex": TENANT_KNOWN,
                    "max_seats": "10",
                    "max_repos": "10"
                }
            }
        }
    }))
    .unwrap();
    let sig1 = compute_stripe_signature("whsec_own", now_secs, &body1);
    let lic1 = match svc
        .handle_stripe_webhook(&sig1, &body1, now_ms)
        .expect("seed owner1")
    {
        WebhookOutcome::Issued(rec) => rec,
        other => panic!("expected Issued, got {other:?}"),
    };

    // Authenticate owner1.
    svc.request_portal_challenge("owner1@acme.example", TENANT_KNOWN, now_secs)
        .expect("owner1 challenge");
    let code1 = emails.take_messages()[0].1.clone();
    let auth1 = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner1@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: code1,
            },
            now_secs,
        )
        .expect("owner1 auth");
    assert_eq!(
        svc.list_portal_licenses(&auth1.access_token, now_secs)
            .expect("owner1 list")
            .len(),
        1
    );

    // Billing owner email changes via signed Stripe webhook.
    let body2 = serde_json::to_vec(&json!({
        "id": "evt_own_2",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_own_2",
                "subscription": "sub_own_2",
                "customer_email": "owner2@acme.example",
                "metadata": {
                    "tenant_id_hex": TENANT_KNOWN,
                    "max_seats": "15",
                    "max_repos": "15"
                }
            }
        }
    }))
    .unwrap();
    let sig2 = compute_stripe_signature("whsec_own", now_secs + 1, &body2);
    svc.handle_stripe_webhook(&sig2, &body2, now_ms + 1000)
        .expect("update owner2");

    // owner1's previously issued token must immediately fail on every portal endpoint.
    assert!(matches!(
        svc.list_portal_licenses(&auth1.access_token, now_secs + 2),
        Err(BillingError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.download_portal_license(&auth1.access_token, &lic1.license_id, now_secs + 2),
        Err(BillingError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.create_portal_session(&auth1.access_token, None, now_secs + 2),
        Err(BillingError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.portal_subscription_status(&auth1.access_token, now_secs + 2),
        Err(BillingError::Unauthorized(_))
    ));

    // owner2 can authenticate and access the portal.
    svc.request_portal_challenge("owner2@acme.example", TENANT_KNOWN, now_secs + 2)
        .expect("owner2 challenge");
    let code2 = emails.take_messages()[0].1.clone();
    let auth2 = svc
        .authenticate_portal_owner(
            PortalAuthRequest {
                email: "owner2@acme.example".to_owned(),
                tenant_id_hex: TENANT_KNOWN.to_owned(),
                challenge_code: code2,
            },
            now_secs + 2,
        )
        .expect("owner2 auth");
    assert_eq!(
        svc.list_portal_licenses(&auth2.access_token, now_secs + 2)
            .expect("owner2 list")
            .len(),
        2
    );
}

#[test]
fn per_ip_rate_limiting_blocks_challenge_floods_and_auth_brute_force() {
    let mut cfg = BillingConfig::new("whsec_ip", "price_ip", "portal_secret_ip");
    cfg.portal_challenge_rate_limit_window_secs = 600;
    cfg.portal_challenge_max_requests_per_window = 10;
    cfg.portal_challenge_max_requests_per_ip_window = 2;
    cfg.portal_auth_max_attempts_per_window = 10;
    cfg.portal_auth_max_attempts_per_ip_window = 3;

    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("init service");
    let now_secs = 1_700_300_000u64;

    // 2 challenge requests from the same IP across distinct emails/tenants succeed; 3rd is blocked.
    svc.request_portal_challenge_from_ip(
        "a@acme.example",
        TENANT_KNOWN,
        Some("203.0.113.10"),
        now_secs,
    )
    .expect("ip req 1");
    svc.request_portal_challenge_from_ip(
        "b@acme.example",
        TENANT_UNKNOWN,
        Some("203.0.113.10"),
        now_secs + 1,
    )
    .expect("ip req 2");
    let ip_limited = svc.request_portal_challenge_from_ip(
        "c@acme.example",
        TENANT_OTHER,
        Some("203.0.113.10"),
        now_secs + 2,
    );
    assert!(matches!(ip_limited, Err(BillingError::RateLimited(_))));

    // Different IP is unaffected.
    svc.request_portal_challenge_from_ip(
        "c@acme.example",
        TENANT_OTHER,
        Some("203.0.113.11"),
        now_secs + 2,
    )
    .expect("other ip allowed");

    // 3 auth attempts from the same IP across distinct emails/tenants return 401; 4th returns 429.
    for (i, (email, tenant)) in [
        ("u1@acme.example", TENANT_KNOWN),
        ("u2@acme.example", TENANT_UNKNOWN),
        ("u3@acme.example", TENANT_OTHER),
    ]
    .into_iter()
    .enumerate()
    {
        let err = svc
            .authenticate_portal_owner_from_ip(
                PortalAuthRequest {
                    email: email.to_owned(),
                    tenant_id_hex: tenant.to_owned(),
                    challenge_code: "00000000000000000000000000000000".to_owned(),
                },
                Some("203.0.113.10"),
                now_secs + i as u64,
            )
            .expect_err("invalid auth");
        assert!(matches!(err, BillingError::Unauthorized(_)));
    }
    let auth_ip_limited = svc.authenticate_portal_owner_from_ip(
        PortalAuthRequest {
            email: "u4@acme.example".to_owned(),
            tenant_id_hex: TENANT_KNOWN.to_owned(),
            challenge_code: "00000000000000000000000000000000".to_owned(),
        },
        Some("203.0.113.10"),
        now_secs + 5,
    );
    assert!(matches!(auth_ip_limited, Err(BillingError::RateLimited(_))));
}
