//! Concurrency, slow-client deadline, and bounded-pool regression tests for
//! [`pqvcs_hosted_service::billing::BillingHttpServer`].

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_hosted_service::billing::{
    BillingConfig, BillingError, BillingHttpServer, BillingService, StripeCheckoutParams,
    StripeClient,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};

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

fn new_test_billing_service() -> BillingService<MockStripeClient> {
    let issuer = KeyPair::generate_exportable(Profile::Strict)
        .expect("strict ML-DSA-87 keygen")
        .0;
    let cfg = BillingConfig::new("whsec_conc", "price_conc", "portal_conc");
    BillingService::new(cfg, issuer, MockStripeClient).expect("init billing service")
}

fn http_get_healthz(addr: SocketAddr, timeout: Duration) -> (String, Duration) {
    let started = Instant::now();
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).expect("connect healthz");
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write healthz request");
    tcp.flush().expect("flush healthz request");
    let mut raw = Vec::new();
    let _ = tcp.read_to_end(&mut raw);
    let resp = String::from_utf8(raw).expect("utf8 healthz response");
    (resp, started.elapsed())
}

#[test]
fn incomplete_client_does_not_stall_concurrent_healthz_and_shutdown_is_prompt() {
    let svc = new_test_billing_service();
    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind billing http")
    .spawn()
    .expect("spawn billing http");

    // Hold an incomplete HTTP request open without `\r\n\r\n`.
    let mut blocker = TcpStream::connect_timeout(&handle.addr(), Duration::from_secs(5))
        .expect("connect blocker");
    blocker
        .write_all(b"GET /healthz ")
        .expect("write incomplete request");
    blocker.flush().expect("flush incomplete request");
    thread::sleep(Duration::from_millis(200));

    // A concurrent GET /healthz must complete promptly without waiting for the blocker.
    let (resp, elapsed) = http_get_healthz(handle.addr(), Duration::from_secs(5));
    assert!(
        resp.contains("200 OK"),
        "expected 200 OK from concurrent /healthz, got: {resp:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "concurrent /healthz stalled behind incomplete client: {elapsed:?}"
    );

    // Shutdown must cancel active slow/incomplete workers cleanly without waiting
    // for the 10-second request deadline.
    let shutdown_started = Instant::now();
    handle.shutdown();
    let shutdown_elapsed = shutdown_started.elapsed();
    assert!(
        shutdown_elapsed < Duration::from_secs(2),
        "shutdown stalled while incomplete client was connected: {shutdown_elapsed:?}"
    );
    drop(blocker);
}

#[test]
fn slow_drip_client_terminates_with_408_at_total_deadline() {
    let svc = new_test_billing_service();
    let total_timeout = Duration::from_millis(500);
    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind billing http")
    .with_request_timeout(total_timeout)
    .spawn()
    .expect("spawn billing http");

    let mut slow = TcpStream::connect_timeout(&handle.addr(), Duration::from_secs(5))
        .expect("connect slow-drip client");
    let _ = slow.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = slow.set_write_timeout(Some(Duration::from_secs(1)));

    // Drip one byte every 40ms across ~2.4s (well past the 500ms total deadline).
    // A per-read timeout would keep resetting; the wall-clock deadline must cut it off.
    let started = Instant::now();
    let drip_payload = b"POST /v1/billing/pilot HTTP/1.1\r\nHost: localhost\r\nX-Slow: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut drip_writer = slow.try_clone().expect("clone slow tcp stream");
    let writer_thread = thread::spawn(move || {
        for byte in drip_payload {
            if drip_writer.write_all(&[*byte]).is_err() {
                break;
            }
            let _ = drip_writer.flush();
            thread::sleep(Duration::from_millis(40));
        }
    });

    let mut raw = Vec::new();
    let _ = slow.read_to_end(&mut raw);
    let elapsed = started.elapsed();
    let _ = writer_thread.join();

    let resp = String::from_utf8_lossy(&raw);
    assert!(
        resp.contains("408 Request Timeout"),
        "expected 408 Request Timeout for slow-drip client, got: {resp:?}"
    );
    assert!(
        elapsed >= total_timeout.saturating_sub(Duration::from_millis(50))
            && elapsed < Duration::from_secs(2),
        "expected slow-drip client to terminate near {total_timeout:?}, took {elapsed:?}"
    );

    handle.shutdown();
}

#[test]
fn saturated_pool_and_queue_drops_excess_connections_and_shuts_down_cleanly() {
    let svc = new_test_billing_service();
    let handle = BillingHttpServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        svc,
        "https://ordinality.dev",
    )
    .expect("bind billing http")
    .with_worker_pool(2, 2)
    .with_request_timeout(Duration::from_millis(400))
    .spawn()
    .expect("spawn billing http");

    // Open more stalled connections than workers (2) + bounded queue (2).
    let mut stalled = Vec::new();
    for _ in 0..8 {
        if let Ok(mut conn) = TcpStream::connect_timeout(&handle.addr(), Duration::from_secs(2)) {
            let _ = conn.write_all(b"GET /healthz ");
            stalled.push(conn);
        }
    }
    thread::sleep(Duration::from_millis(100));

    // Once the stalled connections time out after 400ms, the bounded pool recovers
    // and serves healthy requests normally.
    thread::sleep(Duration::from_millis(500));
    let (resp, elapsed) = http_get_healthz(handle.addr(), Duration::from_secs(3));
    assert!(
        resp.contains("200 OK"),
        "expected pool recovery after stalled connections expire, got: {resp:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "healthz after recovery took too long: {elapsed:?}"
    );

    let shutdown_started = Instant::now();
    handle.shutdown();
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(2),
        "shutdown hung after saturation test"
    );
    drop(stalled);
}
