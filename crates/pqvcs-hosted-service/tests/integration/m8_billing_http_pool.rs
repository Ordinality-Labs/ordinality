//! Concurrency and worker-pool regression tests for `BillingHttpServer` and
//! `BillingStore`'s non-blocking read path during disk persistence.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
#[cfg(unix)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_hosted_service::billing::{
    compute_stripe_signature, BillingConfig, BillingError, BillingHttpServer, BillingService,
    PortalAuthRequest, PortalAuthResult, PortalEmailSender, StripeCheckoutParams, StripeClient,
};
use pqvcs_hosted_service::license::current_time_ms;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use serde_json::{json, Value};

const TENANT_1: &str = "11111111111111111111111111111111";

struct MockStripeClient;

impl StripeClient for MockStripeClient {
    fn create_checkout_session(
        &self,
        params: &StripeCheckoutParams,
    ) -> Result<(String, String), BillingError> {
        let sid = format!("cs_test_{}_{}", params.tenant_id_hex, params.quantity);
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

#[derive(Default)]
struct RecordingEmailSender {
    codes: Mutex<Vec<String>>,
}

impl RecordingEmailSender {
    fn take_last_code(&self) -> String {
        self.codes
            .lock()
            .unwrap()
            .pop()
            .expect("expected portal verification code email")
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

fn auth_portal(
    svc: &BillingService<MockStripeClient>,
    emails: &RecordingEmailSender,
    email: &str,
    tenant_id_hex: &str,
    now_secs: u64,
) -> PortalAuthResult {
    svc.request_portal_challenge(email, tenant_id_hex, now_secs)
        .expect("request challenge");
    let code = emails.take_last_code();
    svc.authenticate_portal_owner(
        PortalAuthRequest {
            email: email.to_owned(),
            tenant_id_hex: tenant_id_hex.to_owned(),
            challenge_code: code,
        },
        now_secs,
    )
    .expect("auth")
}

fn ml_dsa_keypair() -> KeyPair {
    KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-billing-http-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

fn journal_path(state_file: &Path) -> PathBuf {
    let mut os = state_file.as_os_str().to_os_string();
    os.push(".journal");
    PathBuf::from(os)
}

fn checkout_webhook_body(
    event_id: &str,
    tenant: &str,
    email: &str,
    customer: &str,
    subscription: &str,
    seats: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": event_id,
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": customer,
                "subscription": subscription,
                "customer_email": email,
                "metadata": {
                    "tenant_id_hex": tenant,
                    "max_seats": seats.to_string(),
                    "max_repos": "25"
                }
            }
        }
    }))
    .expect("encode checkout webhook")
}

fn invoice_paid_webhook_body(
    event_id: &str,
    customer: &str,
    subscription: &str,
    period_end_secs: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": event_id,
        "type": "invoice.paid",
        "data": {
            "object": {
                "customer": customer,
                "subscription": subscription,
                "lines": { "data": [{ "period": { "end": period_end_secs } }] }
            }
        }
    }))
    .expect("encode invoice webhook")
}

fn plain_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).expect("connect billing HTTP");
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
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
fn concurrent_http_reads_and_writes_with_clean_shutdown() {
    let dir = unique_temp_dir("http-concurrent");
    let state_file = dir.join("billing-state.json");
    let mut cfg = BillingConfig::new("whsec_conc", "price_conc", "portal_conc");
    cfg.state_file = Some(state_file);
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("open");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    let init_body = checkout_webhook_body(
        "evt_conc_init",
        TENANT_1,
        "owner@acme.example",
        "cus_conc_1",
        "sub_conc_1",
        10,
    );
    let init_sig = compute_stripe_signature("whsec_conc", now_secs, &init_body);
    svc.handle_stripe_webhook(&init_sig, &init_body, now_ms)
        .expect("seed customer");

    let auth = auth_portal(&svc, &emails, "owner@acme.example", TENANT_1, now_secs);
    let bearer = format!("Bearer {}", auth.access_token);

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind")
    .spawn()
    .expect("spawn");
    let addr = handle.addr();

    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for _ in 0..4 {
        let stop_r = Arc::clone(&stop);
        let bearer_r = bearer.clone();
        readers.push(thread::spawn(move || {
            let mut count = 0usize;
            while !stop_r.load(Ordering::Relaxed) {
                let (status, body) = plain_http_request(
                    addr,
                    "GET",
                    "/v1/billing/portal/licenses",
                    &[("Authorization", &bearer_r)],
                    &[],
                );
                assert_eq!(status, 200);
                assert!(body.contains("\"licenses\""));
                count += 1;
            }
            count
        }));
    }

    for i in 0..10u64 {
        let body = invoice_paid_webhook_body(
            &format!("evt_conc_w_{i}"),
            "cus_conc_1",
            "sub_conc_1",
            now_secs + (365 + i) * 86400,
        );
        let sig = compute_stripe_signature("whsec_conc", now_secs, &body);
        let (status, _) = plain_http_request(
            addr,
            "POST",
            "/v1/billing/webhook/stripe",
            &[
                ("Content-Type", "application/json"),
                ("Stripe-Signature", &sig),
            ],
            &body,
        );
        assert_eq!(status, 200);
    }

    stop.store(true, Ordering::Relaxed);
    let total_reads: usize = readers.into_iter().map(|h| h.join().expect("reader")).sum();
    assert!(total_reads > 0, "concurrent readers should complete");

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn blocked_persistence_write_does_not_stall_concurrent_http_reads() {
    let dir = unique_temp_dir("blocked-write");
    let state_file = dir.join("billing-state.json");
    let jpath = journal_path(&state_file);

    let mut cfg = BillingConfig::new("whsec_blk", "price_blk", "portal_blk");
    cfg.state_file = Some(state_file.clone());
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("open");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    let init_body = checkout_webhook_body(
        "evt_blk_init",
        TENANT_1,
        "owner@acme.example",
        "cus_blk_1",
        "sub_blk_1",
        10,
    );
    let init_sig = compute_stripe_signature("whsec_blk", now_secs, &init_body);
    svc.handle_stripe_webhook(&init_sig, &init_body, now_ms)
        .expect("seed initial customer");

    let auth = auth_portal(&svc, &emails, "owner@acme.example", TENANT_1, now_secs);
    let bearer = format!("Bearer {}", auth.access_token);

    fs::remove_file(&jpath).expect("remove initial journal");
    let mkfifo_status = std::process::Command::new("mkfifo")
        .arg(&jpath)
        .status()
        .expect("run mkfifo");
    assert!(mkfifo_status.success(), "mkfifo should succeed");

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind")
    .spawn()
    .expect("spawn");
    let addr = handle.addr();

    let blocked_body = invoice_paid_webhook_body(
        "evt_blk_stalled",
        "cus_blk_1",
        "sub_blk_1",
        now_secs + 400 * 86400,
    );
    let blocked_sig = compute_stripe_signature("whsec_blk", now_secs, &blocked_body);
    let writer_done = Arc::new(AtomicBool::new(false));
    let writer_done_flag = Arc::clone(&writer_done);
    let writer_thread = thread::spawn(move || {
        let res = plain_http_request(
            addr,
            "POST",
            "/v1/billing/webhook/stripe",
            &[
                ("Content-Type", "application/json"),
                ("Stripe-Signature", &blocked_sig),
            ],
            &blocked_body,
        );
        writer_done_flag.store(true, Ordering::SeqCst);
        res
    });

    thread::sleep(Duration::from_millis(50));
    assert!(
        !writer_done.load(Ordering::SeqCst),
        "writer request should still be blocked in persistence"
    );

    let read_start = Instant::now();
    let mut read_handles = Vec::new();
    for _ in 0..8 {
        let bearer_r = bearer.clone();
        read_handles.push(thread::spawn(move || {
            let (status, body) = plain_http_request(
                addr,
                "GET",
                "/v1/billing/portal/licenses",
                &[("Authorization", &bearer_r)],
                &[],
            );
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_str(&body).expect("parse licenses");
            assert_eq!(
                parsed["licenses"].as_array().expect("licenses").len(),
                1,
                "blocked/uncommitted write must not be visible to readers"
            );
        }));
    }
    for rh in read_handles {
        rh.join().expect("concurrent read succeeded");
    }
    assert!(
        read_start.elapsed() < Duration::from_secs(2),
        "concurrent reads stalled behind blocked persistence write"
    );
    assert!(!writer_done.load(Ordering::SeqCst));

    // Opening the FIFO read end unblocks `open(O_WRONLY | O_APPEND)` in
    // `append_journal_line`, which then rejects the non-regular FIFO file
    // descriptor deterministically on both Linux and macOS (returning HTTP 502
    // without writing the record or mutating in-memory state).
    let mut fifo_reader = fs::File::open(&jpath).expect("open FIFO read end");
    let mut sink = Vec::new();
    let _ = fifo_reader.read_to_end(&mut sink);
    assert!(
        sink.is_empty(),
        "journal persistence must not write license records to a FIFO"
    );
    let (write_status, _) = writer_thread.join().expect("writer finished");
    assert_eq!(write_status, 502);

    let (status, body) = plain_http_request(
        addr,
        "GET",
        "/v1/billing/portal/licenses",
        &[("Authorization", &bearer)],
        &[],
    );
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("parse licenses");
    assert_eq!(parsed["licenses"].as_array().expect("licenses").len(), 1);

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn persistence_write_failure_returns_502_without_mutating_state() {
    let dir = unique_temp_dir("persist-fail");
    let state_file = dir.join("billing-state.json");
    let jpath = journal_path(&state_file);

    let mut cfg = BillingConfig::new("whsec_fail", "price_fail", "portal_fail");
    cfg.state_file = Some(state_file);
    let emails = Arc::new(RecordingEmailSender::default());
    let svc = BillingService::with_email_sender(
        cfg,
        ml_dsa_keypair(),
        MockStripeClient,
        Arc::clone(&emails) as Arc<dyn PortalEmailSender>,
    )
    .expect("open");

    let now_ms = current_time_ms();
    let now_secs = now_ms / 1000;
    let init_body = checkout_webhook_body(
        "evt_fail_init",
        TENANT_1,
        "owner@acme.example",
        "cus_fail_1",
        "sub_fail_1",
        10,
    );
    let init_sig = compute_stripe_signature("whsec_fail", now_secs, &init_body);
    svc.handle_stripe_webhook(&init_sig, &init_body, now_ms)
        .expect("seed initial customer");

    let auth = auth_portal(&svc, &emails, "owner@acme.example", TENANT_1, now_secs);
    let bearer = format!("Bearer {}", auth.access_token);

    // Replacing the journal path with a directory causes `open_journal_append`
    // to fail deterministically across Linux, macOS, and Windows (EISDIR / access denied).
    fs::remove_file(&jpath).expect("remove initial journal");
    fs::create_dir(&jpath).expect("create directory at journal path");

    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind")
    .spawn()
    .expect("spawn");
    let addr = handle.addr();

    let failing_body = invoice_paid_webhook_body(
        "evt_fail_write",
        "cus_fail_1",
        "sub_fail_1",
        now_secs + 400 * 86400,
    );
    let failing_sig = compute_stripe_signature("whsec_fail", now_secs, &failing_body);
    let (write_status, _) = plain_http_request(
        addr,
        "POST",
        "/v1/billing/webhook/stripe",
        &[
            ("Content-Type", "application/json"),
            ("Stripe-Signature", &failing_sig),
        ],
        &failing_body,
    );
    assert_eq!(
        write_status, 502,
        "journal persistence failure must return HTTP 502"
    );

    let (status, body) = plain_http_request(
        addr,
        "GET",
        "/v1/billing/portal/licenses",
        &[("Authorization", &bearer)],
        &[],
    );
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_str(&body).expect("parse licenses");
    assert_eq!(
        parsed["licenses"].as_array().expect("licenses").len(),
        1,
        "failed persistence write must not mutate in-memory license state"
    );

    handle.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
