use super::{credential, request};
use crate::{
    AuthenticatedClient, CancellationToken, ClientPoolConfig, Deadline, HostedRequest,
    HostedResponse, HostedTransport, KeepAliveConfig, ServiceConfig, ServiceListener,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn reactor_parks_idle_plain_connections_beyond_worker_count() {
    let peer = credential();
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dispatch_count);
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            move |_, r: HostedRequest| {
                counter.fetch_add(1, Ordering::SeqCst);
                HostedResponse::accepted(r.request_id, b"ok".to_vec())
            },
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 64,
            max_lifetime: Duration::from_secs(60),
        }),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server =
        std::thread::spawn(move || server_service.serve_until_with_pool(&server_cancel, 4, 16));

    let pool_cfg = ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(10),
        max_age: Duration::from_secs(60),
    };
    let mut idle_clients = Vec::with_capacity(24);
    for idx in 0..24usize {
        let client = AuthenticatedClient::new(addr, peer.clone()).with_pool_config(pool_cfg);
        let mut req = request();
        req.request_id = format!("plain-idle-init-{idx}").into_bytes();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        assert_eq!(client.idle_pool_len(), 1);
        idle_clients.push(client);
    }
    assert_eq!(service.accepted_connections(), 24);

    // All 24 connections are parked in the reactor; a new client must succeed immediately.
    let started = Instant::now();
    let newcomer = AuthenticatedClient::new(addr, peer).with_pool_config(pool_cfg);
    let mut new_req = request();
    new_req.request_id = b"plain-newcomer".to_vec();
    let resp = newcomer
        .exchange(
            new_req,
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(resp.outcome, "host-accepted");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "new client stalled behind parked idle connections: {:?}",
        started.elapsed()
    );
    assert_eq!(service.accepted_connections(), 25);

    // All 24 parked idle clients still reuse their existing connections.
    for (idx, client) in idle_clients.iter().enumerate() {
        let mut req = request();
        req.request_id = format!("plain-idle-reuse-{idx}").into_bytes();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    assert_eq!(service.accepted_connections(), 25);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 49);

    drop(idle_clients);
    drop(newcomer);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[test]
fn reactor_closes_parked_connections_on_max_lifetime_max_requests_and_eof() {
    let peer = credential();

    // 1. max_requests closes cleanly after N requests so the (N+1)th opens a new socket.
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(5),
            max_requests: 2,
            max_lifetime: Duration::from_secs(30),
        }),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server =
        std::thread::spawn(move || server_service.serve_until_with_pool(&server_cancel, 2, 8));

    let client = AuthenticatedClient::new(addr, peer.clone());
    for i in 0..3usize {
        let mut req = request();
        req.request_id = format!("max-req-{i}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .is_ok());
    }
    assert_eq!(service.accepted_connections(), 2);

    // Dropping the client triggers peer EOF on its parked socket cleanly.
    drop(client);
    std::thread::sleep(Duration::from_millis(40));
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    // 2. max_lifetime closes parked connections even when idle_timeout is longer.
    let service_lt = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(5),
            max_requests: 16,
            max_lifetime: Duration::from_millis(120),
        }),
    );
    let addr_lt = service_lt.local_addr().unwrap();
    let cancel_lt = CancellationToken::new();
    let server_cancel_lt = cancel_lt.clone();
    let server_service_lt = Arc::clone(&service_lt);
    let server_lt = std::thread::spawn(move || {
        server_service_lt.serve_until_with_pool(&server_cancel_lt, 2, 8)
    });

    let client_lt = AuthenticatedClient::new(addr_lt, peer).with_pool_config(ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(5),
        max_age: Duration::from_secs(30),
    });
    assert!(client_lt
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert_eq!(service_lt.accepted_connections(), 1);

    std::thread::sleep(Duration::from_millis(220));
    let mut req2 = request();
    req2.request_id = b"after-max-lifetime".to_vec();
    assert!(client_lt
        .exchange(
            req2,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert_eq!(service_lt.accepted_connections(), 2);

    drop(client_lt);
    cancel_lt.cancel();
    assert!(server_lt.join().unwrap().is_ok());
}

#[test]
fn reactor_evicts_oldest_idle_connection_at_max_idle_capacity() {
    let peer = credential();
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 32,
            max_lifetime: Duration::from_secs(60),
        })
        .with_max_idle_connections(3),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server =
        std::thread::spawn(move || server_service.serve_until_with_pool(&server_cancel, 2, 8));

    let pool_cfg = ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(10),
        max_age: Duration::from_secs(60),
    };
    let mut clients = Vec::with_capacity(5);
    for idx in 0..5usize {
        let client = AuthenticatedClient::new(addr, peer.clone()).with_pool_config(pool_cfg);
        let mut req = request();
        req.request_id = format!("evict-init-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .is_ok());
        // Small gap so each session parks in deterministic FIFO order.
        std::thread::sleep(Duration::from_millis(15));
        clients.push(client);
    }
    assert_eq!(service.accepted_connections(), 5);

    // Clients 2, 3, 4 (newest 3) must still be parked and reuse their sockets.
    for (idx, client) in clients.iter().enumerate().skip(2) {
        let mut req = request();
        req.request_id = format!("evict-kept-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .is_ok());
    }
    assert_eq!(
        service.accepted_connections(),
        5,
        "newest 3 idle connections must remain parked without reconnect"
    );

    // Clients 0 and 1 (oldest 2) were evicted, so their next RPC retries on a fresh socket.
    for (idx, client) in clients.iter().enumerate().take(2) {
        let mut req = request();
        req.request_id = format!("evict-reopen-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .is_ok());
    }
    assert_eq!(
        service.accepted_connections(),
        7,
        "evicted oldest 2 connections must have been closed by the reactor"
    );

    drop(clients);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn reactor_idle_keep_alive_generates_zero_worker_wakeups_on_linux() {
    const REACTOR_THREAD_NAME: &str = "pqvcs-ka-react";

    fn find_tids_by_prefix(prefix: &str) -> Vec<String> {
        let mut tids = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
            return tids;
        };
        for entry in entries.flatten() {
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm"))
                && comm.trim().starts_with(prefix)
            {
                tids.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        tids
    }

    fn voluntary_ctxt_switches(tid: &str) -> Option<u64> {
        let status = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("voluntary_ctxt_switches:") {
                return rest.trim().parse::<u64>().ok();
            }
        }
        None
    }

    let peer = credential();
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_secs(5),
            max_requests: 32,
            max_lifetime: Duration::from_secs(30),
        }),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server = std::thread::Builder::new()
        .name(REACTOR_THREAD_NAME.to_string())
        .spawn(move || server_service.serve_until_with_pool(&server_cancel, 4, 16))
        .unwrap();

    let mut clients = Vec::with_capacity(12);
    for idx in 0..12usize {
        let client = AuthenticatedClient::new(addr, peer.clone());
        let mut req = request();
        req.request_id = format!("zero-wake-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .is_ok());
        clients.push(client);
    }

    // Allow all 12 sessions to park and threads to settle into poll(2) / recv().
    std::thread::sleep(Duration::from_millis(30));

    let reactor_tids = find_tids_by_prefix(REACTOR_THREAD_NAME);
    assert_eq!(reactor_tids.len(), 1, "reactor thread must be visible");
    let worker_tids = find_tids_by_prefix("pqvcs-net-work");
    assert!(
        worker_tids.len() >= 4,
        "worker threads must be visible in /proc/self/task"
    );

    let reactor_before = voluntary_ctxt_switches(&reactor_tids[0]).unwrap();
    let workers_before: Vec<(String, u64)> = worker_tids
        .iter()
        .filter_map(|tid| voluntary_ctxt_switches(tid).map(|v| (tid.clone(), v)))
        .collect();

    // Sleep 250ms (5x the old 50ms IO_POLL_INTERVAL).
    std::thread::sleep(Duration::from_millis(250));

    let reactor_after = voluntary_ctxt_switches(&reactor_tids[0]).unwrap();
    let max_worker_delta = workers_before
        .iter()
        .filter_map(|(tid, before)| {
            voluntary_ctxt_switches(tid).map(|after| after.saturating_sub(*before))
        })
        .max()
        .unwrap_or(0);

    drop(clients);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    let reactor_delta = reactor_after.saturating_sub(reactor_before);
    assert!(
        reactor_delta <= 1,
        "idle reactor should generate zero periodic wakeups over 250ms (got {reactor_delta})"
    );
    assert!(
        max_worker_delta <= 1,
        "idle workers should generate zero 50ms wakeups over 250ms (max delta {max_worker_delta})"
    );
}
