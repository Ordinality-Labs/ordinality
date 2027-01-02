//! Integration benchmarks and regression tests for cached TLS 1.3 config,
//! GCE metadata OAuth2 token caching, keep-alive pooling, conditional
//! `If-None-Match` (HTTP 304) reads, and consolidated atomic GCS CAS
//! operations in `BillingService` / `BillingStore`.

mod mock_server;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingService, GcsStoreConfig,
    PilotTrialRequest, PortalAuthRequest, PortalEmailSender, StripeCheckoutParams, StripeClient,
    WebhookOutcome,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use serde_json::json;

use self::mock_server::MockGcsAndMetadataEnv;

const WEBHOOK_SECRET: &str = "whsec_gcs_perf_test_secret";
const PORTAL_SECRET: &str = "portal_gcs_perf_test_secret";
const TENANT_PILOT: &str = "11111111111111111111111111111111";
const TENANT_STRIPE: &str = "22222222222222222222222222222222";
const TENANT_RACE_A: &str = "33333333333333333333333333333333";
const TENANT_RACE_B: &str = "44444444444444444444444444444444";

static METADATA_ENV_LOCK: Mutex<()> = Mutex::new(());

struct NoopStripe;

impl StripeClient for NoopStripe {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        Ok((
            format!("cs_{}", params.quantity),
            "https://checkout.stripe.com/test".to_owned(),
        ))
    }

    fn create_billing_portal_session(
        &self,
        customer_id: &str,
        _return_url: &str,
    ) -> Result<String, BillingError> {
        Ok(format!("https://billing.stripe.com/p/{customer_id}"))
    }
}

#[derive(Default)]
struct RecordingEmailSender {
    last_pilot_code: Mutex<Option<String>>,
    last_portal_code: Mutex<Option<String>>,
}

impl RecordingEmailSender {
    fn take_pilot_code(&self) -> String {
        self.last_pilot_code
            .lock()
            .unwrap()
            .take()
            .expect("pilot challenge code recorded")
    }

    fn take_portal_code(&self) -> String {
        self.last_portal_code
            .lock()
            .unwrap()
            .take()
            .expect("portal challenge code recorded")
    }
}

impl PortalEmailSender for RecordingEmailSender {
    fn send_portal_challenge(
        &self,
        _to_email: &str,
        _tenant_id_hex: &str,
        verification_code: &str,
        _ttl_secs: u64,
    ) -> Result<(), BillingError> {
        *self.last_portal_code.lock().unwrap() = Some(verification_code.to_owned());
        Ok(())
    }

    fn send_pilot_challenge(
        &self,
        _to_email: &str,
        _tenant_id_hex: &str,
        verification_code: &str,
        _ttl_secs: u64,
    ) -> Result<(), BillingError> {
        *self.last_pilot_code.lock().unwrap() = Some(verification_code.to_owned());
        Ok(())
    }
}

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

fn build_service(
    env: &MockGcsAndMetadataEnv,
    issuer_key: KeyPair,
    email_sender: Arc<RecordingEmailSender>,
) -> BillingService<NoopStripe> {
    let mut cfg = BillingConfig::new(WEBHOOK_SECRET, "price_team", PORTAL_SECRET);
    cfg.portal_challenge_max_attempts = 3;
    let mut gcs = GcsStoreConfig::new("test-billing-bucket");
    gcs.api_host = "127.0.0.1".to_owned();
    gcs.api_port = env.gcs_port;
    gcs.ca_cert_pem = Some(env.ca_pem.clone());
    // Leave bearer_token_override = None so GcsStateClient exercises the mock GCE metadata server.
    gcs.bearer_token_override = None;
    cfg.gcs_store = Some(gcs);

    let _env_guard = METADATA_ENV_LOCK.lock().unwrap();
    let prev = std::env::var_os("GCE_METADATA_HOST");
    // SAFETY: Serialized by `METADATA_ENV_LOCK` for the duration of `BillingService::with_email_sender`,
    // which parses `GCE_METADATA_HOST` once inside `GcsStateClient::new`.
    unsafe {
        std::env::set_var(
            "GCE_METADATA_HOST",
            format!("127.0.0.1:{}", env.metadata_port),
        );
    }
    let service = BillingService::with_email_sender(cfg, issuer_key, NoopStripe, email_sender)
        .expect("open GCS-backed BillingService");
    unsafe {
        match prev {
            Some(val) => std::env::set_var("GCE_METADATA_HOST", val),
            None => std::env::remove_var("GCE_METADATA_HOST"),
        }
    }
    service
}

/// Builds a realistic ~2 MiB `pqvcs/billing-state/v1` JSON document with
/// hundreds of existing customers and ML-DSA-87-sized license artifacts.
fn build_multi_megabyte_billing_state() -> Vec<u8> {
    let fake_license_text = "A".repeat(4096);
    let mut customers = Vec::with_capacity(420);
    let mut licenses = Vec::with_capacity(420);
    for i in 1u64..=420 {
        let tenant = format!("{i:032x}");
        let lic_id = format!("lic_team_{i:06}");
        customers.push(json!({
            "tenant_id_hex": tenant,
            "billing_email": format!("owner{i}@corp{i}.example"),
            "stripe_customer_id": format!("cus_seed_{i:06}"),
            "stripe_subscription_id": format!("sub_seed_{i:06}"),
            "tier": "team",
            "subscription_status": "active",
            "max_seats": 10,
            "max_repos": 10,
            "latest_license_id": lic_id,
            "session_version": 0,
        }));
        licenses.push(json!({
            "license_id": lic_id,
            "tenant_id_hex": tenant,
            "billing_email": format!("owner{i}@corp{i}.example"),
            "tier": "team",
            "max_seats": 10,
            "max_repos": 10,
            "issued_at_ms": 1_700_000_000_000u64 + i,
            "expires_at_ms": 1_731_536_000_000u64 + i,
            "source_event": "checkout.session.completed",
            "license_text": fake_license_text,
        }));
    }
    let state = json!({
        "schema": "pqvcs/billing-state/v1",
        "next_seq": 420u64,
        "processed_events": {},
        "pilot_by_email_ms": {},
        "pilot_by_tenant_ms": {},
        "customers": customers,
        "licenses": licenses,
        "portal_challenges": [],
        "pilot_challenges": [],
    });
    let bytes = serde_json::to_vec(&state).expect("encode multi-MiB state");
    assert!(
        bytes.len() >= 1_500_000 && bytes.len() <= 4_000_000,
        "expected realistic multi-MiB state, got {} bytes",
        bytes.len()
    );
    bytes
}

fn signed_checkout_webhook(
    event_id: &str,
    tenant_id_hex: &str,
    email: &str,
    now_ms: u64,
) -> (String, Vec<u8>) {
    let body = serde_json::to_vec(&json!({
        "id": event_id,
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": format!("cus_{event_id}"),
                "subscription": format!("sub_{event_id}"),
                "customer_email": email,
                "metadata": {
                    "tenant_id_hex": tenant_id_hex,
                    "max_seats": "5",
                    "max_repos": "10"
                }
            }
        }
    }))
    .unwrap();
    let sig = compute_stripe_signature(WEBHOOK_SECRET, now_ms / 1000, &body);
    (sig, body)
}

#[test]
fn warm_gcs_round_trip_and_latency_benchmarks_on_multi_megabyte_state() {
    let seed_state = build_multi_megabyte_billing_state();
    let env = MockGcsAndMetadataEnv::start(Some(seed_state));
    let email_sender = Arc::new(RecordingEmailSender::default());
    let service = build_service(&env, ml_dsa_keypair(), Arc::clone(&email_sender));

    // Initial open() performs 1 TLS handshake, 1 metadata fetch, and 1 full GET.
    let init = env.counters();
    assert_eq!(init.tls_handshakes, 1, "single TLS handshake on startup");
    assert_eq!(init.metadata_fetches, 1, "single metadata fetch on startup");
    assert_eq!(init.gcs_gets_200, 1, "single initial full GET on startup");

    let now_secs = 1_750_000_000u64;
    let now_ms = now_secs * 1000;

    // Step 1: Request Pilot challenge so it exists in GCS state.
    service
        .request_pilot_challenge_from_ip(
            "pilot@acme-corp.example",
            TENANT_PILOT,
            "Acme Corp",
            Some("203.0.113.10"),
            now_secs,
        )
        .expect("request pilot challenge");
    let pilot_code = email_sender.take_pilot_code();

    // Benchmark warm `issue_pilot_license_from_ip`:
    // Before fix: 4 full GETs + 2 CAS POSTs, 6 metadata calls, 6 TLS handshakes.
    // After fix: <= 1 conditional GET (304), 1 CAS POST, 0 metadata calls, 0 new TLS handshakes.
    env.reset_counters();
    let t0 = Instant::now();
    let issued_pilot = service
        .issue_pilot_license_from_ip(
            PilotTrialRequest {
                work_email: "pilot@acme-corp.example".to_owned(),
                tenant_id_hex: TENANT_PILOT.to_owned(),
                max_seats: 10,
                max_repos: 5,
                organization: "Acme Corp".to_owned(),
                challenge_code: pilot_code,
            },
            Some("203.0.113.10"),
            now_ms + 1_000,
        )
        .expect("issue pilot license");
    let pilot_elapsed = t0.elapsed();
    let pilot_counts = env.counters();
    assert_eq!(
        pilot_counts.gcs_gets_total, 1,
        "warm pilot issuance: 1 conditional GET"
    );
    assert_eq!(
        pilot_counts.gcs_gets_304, 1,
        "warm pilot issuance: HTTP 304 Not Modified"
    );
    assert_eq!(
        pilot_counts.gcs_gets_200, 0,
        "warm pilot issuance: 0 full-state downloads"
    );
    assert_eq!(
        pilot_counts.gcs_posts_total, 1,
        "warm pilot issuance: 1 atomic CAS POST"
    );
    assert_eq!(pilot_counts.gcs_posts_200, 1);
    assert_eq!(
        pilot_counts.metadata_fetches, 0,
        "warm pilot issuance: 0 metadata fetches"
    );
    assert_eq!(
        pilot_counts.tls_handshakes, 0,
        "warm pilot issuance: 0 new TLS handshakes"
    );
    assert!(
        pilot_counts.gcs_response_body_bytes < 4096,
        "warm pilot issuance should not transfer multi-MiB body; got {} bytes",
        pilot_counts.gcs_response_body_bytes
    );

    // Authenticate portal owner so we can benchmark `list_portal_licenses`, `download_portal_license`,
    // and `revoke_portal_session`.
    service
        .request_portal_challenge_from_ip(
            "pilot@acme-corp.example",
            TENANT_PILOT,
            Some("203.0.113.10"),
            now_secs + 10,
        )
        .expect("request portal challenge");
    let portal_code = email_sender.take_portal_code();
    let auth = service
        .authenticate_portal_owner_from_ip(
            PortalAuthRequest {
                email: "pilot@acme-corp.example".to_owned(),
                tenant_id_hex: TENANT_PILOT.to_owned(),
                challenge_code: portal_code,
            },
            Some("203.0.113.10"),
            now_secs + 11,
        )
        .expect("authenticate portal owner");

    // Benchmark warm `list_portal_licenses` (10 iterations to verify p95 latency & zero full downloads).
    env.reset_counters();
    let mut list_latencies = Vec::with_capacity(10);
    for _ in 0..10 {
        let start = Instant::now();
        let list = service
            .list_portal_licenses(&auth.access_token, now_secs + 12)
            .expect("list portal licenses");
        list_latencies.push(start.elapsed());
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].license_id, issued_pilot.license_id);
    }
    list_latencies.sort();
    let list_counts = env.counters();
    assert_eq!(
        list_counts.gcs_gets_total, 10,
        "1 conditional GET per list_portal_licenses"
    );
    assert_eq!(
        list_counts.gcs_gets_304, 10,
        "all 10 list reads returned HTTP 304"
    );
    assert_eq!(
        list_counts.gcs_gets_200, 0,
        "0 full downloads on warm list_portal_licenses"
    );
    assert_eq!(list_counts.gcs_posts_total, 0);
    assert_eq!(list_counts.metadata_fetches, 0);
    assert_eq!(list_counts.tls_handshakes, 0);
    assert_eq!(list_counts.gcs_response_body_bytes, 0);

    // Benchmark warm `download_portal_license`.
    env.reset_counters();
    let downloaded = service
        .download_portal_license(&auth.access_token, &issued_pilot.license_id, now_secs + 13)
        .expect("download portal license");
    assert_eq!(downloaded.license_id, issued_pilot.license_id);
    let dl_counts = env.counters();
    assert_eq!(
        dl_counts.gcs_gets_total, 1,
        "1 conditional GET for download_portal_license"
    );
    assert_eq!(
        dl_counts.gcs_gets_304, 1,
        "HTTP 304 on warm download_portal_license"
    );
    assert_eq!(
        dl_counts.gcs_gets_200, 0,
        "0 full downloads on warm download_portal_license"
    );
    assert_eq!(dl_counts.metadata_fetches, 0);
    assert_eq!(dl_counts.tls_handshakes, 0);
    assert_eq!(dl_counts.gcs_response_body_bytes, 0);

    // Benchmark warm `revoke_portal_session`.
    env.reset_counters();
    service
        .revoke_portal_session(&auth.access_token, now_secs + 14)
        .expect("revoke portal session");
    let revoke_counts = env.counters();
    assert_eq!(
        revoke_counts.gcs_gets_total, 1,
        "1 conditional GET for revoke_portal_session"
    );
    assert_eq!(revoke_counts.gcs_gets_304, 1);
    assert_eq!(revoke_counts.gcs_gets_200, 0);
    assert_eq!(
        revoke_counts.gcs_posts_total, 1,
        "1 CAS POST for revoke_portal_session"
    );
    assert_eq!(revoke_counts.metadata_fetches, 0);
    assert_eq!(revoke_counts.tls_handshakes, 0);

    // Benchmark warm `handle_stripe_webhook` (`checkout.session.completed`).
    env.reset_counters();
    let (sig, body) = signed_checkout_webhook(
        "evt_checkout_bench_1",
        TENANT_STRIPE,
        "buy@acme.example",
        now_ms + 20_000,
    );
    let outcome = service
        .handle_stripe_webhook(&sig, &body, now_ms + 20_000)
        .expect("handle stripe checkout webhook");
    assert!(matches!(outcome, WebhookOutcome::Issued(_)));
    let stripe_counts = env.counters();
    assert_eq!(
        stripe_counts.gcs_gets_total, 1,
        "1 conditional GET for handle_stripe_webhook"
    );
    assert_eq!(stripe_counts.gcs_gets_304, 1);
    assert_eq!(stripe_counts.gcs_gets_200, 0);
    assert_eq!(
        stripe_counts.gcs_posts_total, 1,
        "1 CAS POST for handle_stripe_webhook"
    );
    assert_eq!(stripe_counts.gcs_posts_200, 1);
    assert_eq!(stripe_counts.metadata_fetches, 0);
    assert_eq!(stripe_counts.tls_handshakes, 0);

    // Sanity check that loopback warm p95 latency is fast even on ~2 MiB state.
    assert!(
        list_latencies[9].as_millis() < 500 && pilot_elapsed.as_millis() < 2_000,
        "unexpectedly slow warm latency: list_p95={:?}, pilot={:?}",
        list_latencies[9],
        pilot_elapsed
    );
}

#[test]
fn gcs_412_cas_conflict_retry_across_two_instances_preserves_all_updates() {
    let env = MockGcsAndMetadataEnv::start(None);
    let email_a = Arc::new(RecordingEmailSender::default());
    let email_b = Arc::new(RecordingEmailSender::default());
    let instance_a = build_service(&env, ml_dsa_keypair(), Arc::clone(&email_a));
    let instance_b = build_service(&env, ml_dsa_keypair(), Arc::clone(&email_b));

    let now_ms = 1_750_001_000_000u64;

    // Seed generation 1 via instance_a so both instances can observe a shared baseline.
    let (sig_seed, body_seed) =
        signed_checkout_webhook("evt_seed_412", TENANT_STRIPE, "seed@acme.example", now_ms);
    let seed_out = instance_a
        .handle_stripe_webhook(&sig_seed, &body_seed, now_ms)
        .expect("seed checkout");
    assert!(matches!(seed_out, WebhookOutcome::Issued(_)));

    // Bring instance_b up to generation 1 via a read (now both cache generation 1).
    let _ = instance_b.request_portal_challenge("seed@acme.example", TENANT_STRIPE, now_ms / 1000);
    let _ = email_b.take_portal_code();
    // Refresh instance_a to generation 2 as well.
    let (sig_a, body_a) = signed_checkout_webhook(
        "evt_race_a",
        TENANT_RACE_A,
        "a@acme.example",
        now_ms + 1_000,
    );
    let out_a = instance_a
        .handle_stripe_webhook(&sig_a, &body_a, now_ms + 1_000)
        .expect("instance_a checkout");
    let lic_a = match out_a {
        WebhookOutcome::Issued(r) => r,
        other => panic!("expected Issued, got {other:?}"),
    };

    // Deterministically force an HTTP 412 Precondition Failed on instance_b's next CAS write
    // (simulating a concurrent writer bumping GCS generation between refresh and POST)
    // and verify instance_b reloads the new generation and retries cleanly.
    env.reset_counters();
    env.force_next_post_412();
    let (sig_b, body_b) = signed_checkout_webhook(
        "evt_race_b",
        TENANT_RACE_B,
        "b@acme.example",
        now_ms + 2_000,
    );
    let out_b = instance_b
        .handle_stripe_webhook(&sig_b, &body_b, now_ms + 2_000)
        .expect("instance_b checkout retries cleanly after HTTP 412");
    let lic_b = match out_b {
        WebhookOutcome::Issued(r) => r,
        other => panic!("expected Issued, got {other:?}"),
    };
    let c412 = env.counters();
    assert_eq!(c412.gcs_posts_412, 1, "expected 1 HTTP 412 CAS conflict");
    assert_eq!(
        c412.gcs_posts_200, 1,
        "expected 1 successful retry POST after 412"
    );
    assert_ne!(
        lic_a.license_id, lic_b.license_id,
        "unique license IDs across instances"
    );

    // Duplicate event_id submitted to instance_b must be detected as Duplicate.
    let dup_out = instance_b
        .handle_stripe_webhook(&sig_a, &body_a, now_ms + 3_000)
        .expect("duplicate webhook");
    assert_eq!(
        dup_out,
        WebhookOutcome::Duplicate {
            event_id: "evt_race_a".to_owned(),
            license_id: lic_a.license_id.clone(),
        }
    );

    // Concurrent thread race on two instances forcing genuine HTTP 412 retries:
    env.reset_counters();
    let inst_a = Arc::new(instance_a);
    let inst_b = Arc::new(instance_b);
    let a_clone = Arc::clone(&inst_a);
    let b_clone = Arc::clone(&inst_b);
    let t1 = std::thread::spawn(move || {
        for i in 0..6u64 {
            let tenant = format!("a0{:030x}", i + 1);
            let (sig, body) = signed_checkout_webhook(
                &format!("evt_conc_a_{i}"),
                &tenant,
                &format!("ca{i}@acme.example"),
                now_ms + 10_000 + i * 1000,
            );
            let res = a_clone
                .handle_stripe_webhook(&sig, &body, now_ms + 10_000 + i * 1000)
                .expect("concurrent a webhook");
            assert!(matches!(res, WebhookOutcome::Issued(_)));
        }
    });
    let t2 = std::thread::spawn(move || {
        for i in 0..6u64 {
            let tenant = format!("b0{:030x}", i + 1);
            let (sig, body) = signed_checkout_webhook(
                &format!("evt_conc_b_{i}"),
                &tenant,
                &format!("cb{i}@acme.example"),
                now_ms + 10_000 + i * 1000,
            );
            let res = b_clone
                .handle_stripe_webhook(&sig, &body, now_ms + 10_000 + i * 1000)
                .expect("concurrent b webhook");
            assert!(matches!(res, WebhookOutcome::Issued(_)));
        }
    });
    t1.join().unwrap();
    t2.join().unwrap();
    let race_counts = env.counters();
    assert_eq!(
        race_counts.gcs_posts_200, 12,
        "all 12 concurrent writes committed cleanly"
    );
}

#[test]
fn gcs_401_token_refresh_stale_keepalive_recovery_and_chunked_reuse() {
    let env = MockGcsAndMetadataEnv::start(None);
    let email_sender = Arc::new(RecordingEmailSender::default());
    let service = build_service(&env, ml_dsa_keypair(), Arc::clone(&email_sender));

    let now_ms = 1_750_002_000_000u64;
    let (sig1, body1) =
        signed_checkout_webhook("evt_tok_1", TENANT_STRIPE, "tok@acme.example", now_ms);
    service
        .handle_stripe_webhook(&sig1, &body1, now_ms)
        .expect("initial checkout");

    // 1. Rotate required GCS token -> next call hits HTTP 401, refreshes from metadata server, and succeeds.
    env.reset_counters();
    env.rotate_token("meta_tok_v2");
    let (sig2, body2) = signed_checkout_webhook(
        "evt_tok_2",
        TENANT_RACE_A,
        "tok2@acme.example",
        now_ms + 1_000,
    );
    let out2 = service
        .handle_stripe_webhook(&sig2, &body2, now_ms + 1_000)
        .expect("checkout succeeds after 401 token refresh");
    assert!(matches!(out2, WebhookOutcome::Issued(_)));
    let c401 = env.counters();
    assert_eq!(
        c401.gcs_401s, 1,
        "expected 1 HTTP 401 triggering token refresh"
    );
    assert_eq!(
        c401.metadata_fetches, 1,
        "expected 1 metadata token refresh"
    );
    assert_eq!(
        c401.tls_handshakes, 0,
        "keep-alive connection reused across 401 retry"
    );

    // 2. Stale keep-alive socket recovery: server closes idle socket before response bytes arrive.
    env.reset_counters();
    env.drop_next_reused_connection();
    let (sig3, body3) = signed_checkout_webhook(
        "evt_stale_3",
        TENANT_RACE_B,
        "tok3@acme.example",
        now_ms + 2_000,
    );
    let out3 = service
        .handle_stripe_webhook(&sig3, &body3, now_ms + 2_000)
        .expect("checkout recovers seamlessly from stale keep-alive socket");
    assert!(matches!(out3, WebhookOutcome::Issued(_)));
    let c_stale = env.counters();
    assert_eq!(
        c_stale.tls_handshakes, 1,
        "dialed 1 fresh TLS connection after stale socket"
    );
    assert_eq!(
        c_stale.metadata_fetches, 0,
        "token stayed cached across reconnect"
    );

    // 3. Chunked transfer encoding over keep-alive reuse.
    env.set_chunked(true);
    env.reset_counters();
    let (sig4, body4) = signed_checkout_webhook(
        "evt_chunked_4",
        TENANT_PILOT,
        "chunk@acme.example",
        now_ms + 3_000,
    );
    let out4 = service
        .handle_stripe_webhook(&sig4, &body4, now_ms + 3_000)
        .expect("chunked POST over keep-alive");
    assert!(matches!(out4, WebhookOutcome::Issued(_)));
    // Follow-up duplicate check reuses the same keep-alive connection after chunked response!
    let dup4 = service
        .handle_stripe_webhook(&sig4, &body4, now_ms + 4_000)
        .expect("follow-up conditional GET after chunked response");
    assert!(matches!(dup4, WebhookOutcome::Duplicate { .. }));
    let c_chunk = env.counters();
    assert_eq!(
        c_chunk.tls_handshakes, 0,
        "keep-alive reused cleanly after chunked response"
    );
    assert_eq!(
        c_chunk.gcs_gets_304, 2,
        "both conditional GETs returned 304"
    );
}

#[test]
fn pilot_challenge_failure_accounting_persists_across_gcs_instances() {
    let env = MockGcsAndMetadataEnv::start(None);
    let email_a = Arc::new(RecordingEmailSender::default());
    let email_b = Arc::new(RecordingEmailSender::default());
    let instance_a = build_service(&env, ml_dsa_keypair(), Arc::clone(&email_a));
    let instance_b = build_service(&env, ml_dsa_keypair(), Arc::clone(&email_b));

    let now_secs = 1_750_003_000u64;
    let now_ms = now_secs * 1000;

    instance_a
        .request_pilot_challenge_from_ip(
            "failtest@acme-corp.example",
            TENANT_PILOT,
            "Acme Corp",
            Some("198.51.100.7"),
            now_secs,
        )
        .expect("request pilot challenge");
    let valid_code = email_a.take_pilot_code();

    // 2 wrong attempts on instance_a + 1 wrong attempt on instance_b = 3 (max_attempts = 3).
    for (idx, svc) in [&instance_a, &instance_a, &instance_b].iter().enumerate() {
        let err = svc
            .issue_pilot_license_from_ip(
                PilotTrialRequest {
                    work_email: "failtest@acme-corp.example".to_owned(),
                    tenant_id_hex: TENANT_PILOT.to_owned(),
                    max_seats: 5,
                    max_repos: 5,
                    organization: "Acme Corp".to_owned(),
                    challenge_code: format!("deadbeef{idx:024}"),
                },
                Some("198.51.100.7"),
                now_ms + ((idx as u64) + 1) * 1000,
            )
            .expect_err("wrong pilot code must fail");
        assert!(matches!(err, BillingError::Unauthorized(_)));
    }

    // Challenge must now be invalidated across instances even with the originally valid code.
    let err = instance_a
        .issue_pilot_license_from_ip(
            PilotTrialRequest {
                work_email: "failtest@acme-corp.example".to_owned(),
                tenant_id_hex: TENANT_PILOT.to_owned(),
                max_seats: 5,
                max_repos: 5,
                organization: "Acme Corp".to_owned(),
                challenge_code: valid_code,
            },
            Some("198.51.100.7"),
            now_ms + 5_000,
        )
        .expect_err("challenge must be invalidated after max failed attempts");
    assert!(matches!(err, BillingError::Unauthorized(_)));
}
