use super::{
    client_credential, client_for, operator_credential, raw_connect, request, world, World, CLIENT,
    SERVICE,
};
use crate::tls::{TlsServiceConfig, TlsServiceListener, TlsTrust, DEFAULT_OBSERVATION_CAPACITY};
use crate::{
    auth_material, decode_challenge, descriptor, encode_auth_frame, encode_hello, read_frame,
    sign_bytes, write_frame, CancellationToken, ClientPoolConfig, Deadline, HostedRequest,
    HostedResponse, HostedTransport, KeepAliveConfig, PeerRole, ServiceConfig, ServiceHandler,
};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn build_tls_listener(
    world: &World,
    trust: TlsTrust,
    keep_alive: KeepAliveConfig,
    max_idle_connections: usize,
) -> (
    Arc<TlsServiceListener<Box<dyn ServiceHandler>>>,
    Arc<AtomicUsize>,
) {
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dispatch_count);
    let handler: Box<dyn ServiceHandler> =
        Box::new(move |_role: PeerRole, request: HostedRequest| {
            counter.fetch_add(1, Ordering::SeqCst);
            HostedResponse::accepted(request.request_id, b"ok".to_vec())
        });
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![client_credential(), operator_credential()],
    };
    let listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: world.service_material.clone(),
                trust,
                framed,
            },
            handler,
        )
        .unwrap()
        .with_observation_capacity(DEFAULT_OBSERVATION_CAPACITY)
        .with_keep_alive(keep_alive)
        .with_max_idle_connections(max_idle_connections),
    );
    (listener, dispatch_count)
}

#[test]
fn m8_tls_reactor_serves_new_client_with_8_workers_and_32_idle_clients() {
    let world = world();
    let trust = world.trust();
    let (listener, dispatch_count) = build_tls_listener(
        &world,
        trust.clone(),
        KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 64,
            max_lifetime: Duration::from_secs(60),
        },
        128,
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server =
        std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 8, 32));

    let pool_cfg = ClientPoolConfig {
        max_idle: 8,
        idle_ttl: Duration::from_secs(10),
        max_age: Duration::from_secs(60),
    };
    let mut idle_clients = Vec::with_capacity(32);
    for idx in 0..32usize {
        let client = client_for(&world, trust.clone(), addr).with_pool_config(pool_cfg);
        let mut req = request();
        req.request_id = format!("tls-idle-32-{idx}").into_bytes();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        assert_eq!(client.idle_pool_len(), 1);
        idle_clients.push(client);
    }
    assert_eq!(listener.accepted_connections(), 32);

    // With 32 idle TLS connections parked on an 8-worker server, a new client
    // completes immediately with no stall or dropped connection.
    let started = Instant::now();
    let newcomer = client_for(&world, trust, addr).with_pool_config(pool_cfg);
    let mut new_req = request();
    new_req.request_id = b"tls-newcomer".to_vec();
    let resp = newcomer
        .exchange(
            new_req,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(resp.outcome, "host-accepted");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "new TLS client stalled behind 32 idle connections: {:?}",
        started.elapsed()
    );
    assert_eq!(listener.accepted_connections(), 33);

    // All 32 parked TLS clients still reuse their established TLS 1.3 sessions.
    for (idx, client) in idle_clients.iter().enumerate() {
        let mut req = request();
        req.request_id = format!("tls-idle-reuse-{idx}").into_bytes();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    assert_eq!(listener.accepted_connections(), 33);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 65);

    drop(idle_clients);
    drop(newcomer);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    let records = listener.observations().records();
    assert_eq!(records.len(), 33);
    assert!(records.iter().all(|r| r.failure_phase.is_none()));
}

#[test]
fn m8_tls_reactor_holds_over_64_idle_connections_on_8_workers() {
    let world = world();
    let trust = world.trust();
    let (listener, dispatch_count) = build_tls_listener(
        &world,
        trust.clone(),
        KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 64,
            max_lifetime: Duration::from_secs(60),
        },
        128,
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server =
        std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 8, 32));

    let pool_cfg = ClientPoolConfig {
        max_idle: 8,
        idle_ttl: Duration::from_secs(10),
        max_age: Duration::from_secs(60),
    };
    let mut idle_clients = Vec::with_capacity(68);
    for idx in 0..68usize {
        let client = client_for(&world, trust.clone(), addr).with_pool_config(pool_cfg);
        let mut req = request();
        req.request_id = format!("tls-idle-68-{idx}").into_bytes();
        let resp = client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        idle_clients.push(client);
    }
    assert_eq!(listener.accepted_connections(), 68);

    // Active newcomer requests succeed without drops while 68 idle sockets are parked.
    let active = client_for(&world, trust, addr).with_pool_config(pool_cfg);
    for idx in 0..4usize {
        let mut req = request();
        req.request_id = format!("tls-active-{idx}").into_bytes();
        let resp = active
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    assert_eq!(listener.accepted_connections(), 69);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 72);

    drop(idle_clients);
    drop(active);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[test]
fn m8_tls_reactor_evicts_oldest_idle_session_at_capacity_and_records_observations() {
    let world = world();
    let trust = world.trust();
    let (listener, _) = build_tls_listener(
        &world,
        trust.clone(),
        KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 32,
            max_lifetime: Duration::from_secs(60),
        },
        3,
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server =
        std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 2, 8));

    let pool_cfg = ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(10),
        max_age: Duration::from_secs(60),
    };
    let mut clients = Vec::with_capacity(5);
    for idx in 0..5usize {
        let client = client_for(&world, trust.clone(), addr).with_pool_config(pool_cfg);
        let mut req = request();
        req.request_id = format!("tls-evict-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .is_ok());
        std::thread::sleep(Duration::from_millis(15));
        clients.push(client);
    }
    assert_eq!(listener.accepted_connections(), 5);

    // Wait briefly for eviction observations to be pushed for the oldest 2 sessions.
    let deadline = Instant::now() + Duration::from_secs(1);
    while listener.observations().records().len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let evicted_records = listener.observations().records();
    assert_eq!(
        evicted_records.len(),
        2,
        "oldest 2 evicted TLS sessions must record clean observations immediately"
    );
    assert!(evicted_records.iter().all(|r| r.failure_phase.is_none()));

    // Newest 3 clients must still be parked and reuse their TLS connections.
    for (idx, client) in clients.iter().enumerate().skip(2) {
        let mut req = request();
        req.request_id = format!("tls-kept-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .is_ok());
    }
    assert_eq!(listener.accepted_connections(), 5);

    // Oldest 2 clients were evicted and reconnect transparently via pre-request retry.
    for (idx, client) in clients.iter().enumerate().take(2) {
        let mut req = request();
        req.request_id = format!("tls-reopen-{idx}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .is_ok());
    }
    assert_eq!(listener.accepted_connections(), 7);

    drop(clients);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    let final_records = listener.observations().records();
    assert_eq!(final_records.len(), 7);
    assert!(final_records.iter().all(|r| r.failure_phase.is_none()));
}

#[test]
fn m8_tls_reactor_closes_cleanly_on_max_lifetime_max_requests_and_eof() {
    let world = world();
    let trust = world.trust();
    let (listener, _) = build_tls_listener(
        &world,
        trust.clone(),
        KeepAliveConfig {
            idle_timeout: Duration::from_secs(5),
            max_requests: 2,
            max_lifetime: Duration::from_millis(140),
        },
        16,
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server =
        std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 2, 8));

    let pool_cfg = ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(5),
        max_age: Duration::from_secs(30),
    };
    let client = client_for(&world, trust.clone(), addr).with_pool_config(pool_cfg);

    // 2 requests hit max_requests=2 cleanly; 3rd opens a 2nd connection.
    for i in 0..3usize {
        let mut req = request();
        req.request_id = format!("tls-maxreq-{i}").into_bytes();
        assert!(client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .is_ok());
    }
    assert_eq!(listener.accepted_connections(), 2);

    // Wait past max_lifetime=140ms so connection 2 expires while parked.
    std::thread::sleep(Duration::from_millis(240));
    let mut req4 = request();
    req4.request_id = b"tls-after-lifetime".to_vec();
    assert!(client
        .exchange(
            req4,
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert_eq!(listener.accepted_connections(), 3);

    // Drop client to trigger peer EOF on connection 3 while parked.
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(1);
    while listener.observations().records().len() < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    let records = listener.observations().records();
    assert_eq!(records.len(), 3);
    assert!(records.iter().all(|r| r.failure_phase.is_none()));
}

#[test]
fn m8_tls_reactor_serves_buffered_plaintext_immediately() {
    let world = world();
    let trust = world.trust();
    let (listener, dispatch_count) = build_tls_listener(
        &world,
        trust.clone(),
        KeepAliveConfig {
            idle_timeout: Duration::from_secs(10),
            max_requests: 16,
            max_lifetime: Duration::from_secs(60),
        },
        16,
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server =
        std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 2, 8));

    let dl = Deadline::after(Duration::from_secs(5));
    let cn = CancellationToken::new();
    let (mut stream, mut conn) = raw_connect(&world, &trust, addr);
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);

    let req1 = request();
    let desc1 = descriptor(&req1).unwrap();
    let mut req2 = request();
    req2.request_id = b"pipelined-req-2".to_vec();
    let desc2 = descriptor(&req2).unwrap();

    // Send HELLO 1 and read CHALLENGE 1.
    write_frame(
        &mut tls,
        &encode_hello(CLIENT, &req1, desc1).unwrap(),
        dl,
        &cn,
    )
    .unwrap();
    let ch1 = read_frame(&mut tls, dl, &cn).unwrap();
    let (_, tok1, ses1, _) = decode_challenge(&ch1).unwrap();
    let nonce1 = [0x41; 16];
    let sig1 = sign_bytes(
        b"test-peer-secret-32-bytes-long!!!!",
        &auth_material(&req1, tok1, nonce1, ses1).unwrap(),
    );
    let auth1 = encode_auth_frame(&req1, tok1, nonce1, &sig1).unwrap();
    let hello2 = encode_hello(CLIENT, &req2, desc2).unwrap();

    // Coalesce AUTH 1 and HELLO 2 into a single TLS application-data write so the
    // server's rustls::ServerConnection decrypts and buffers HELLO 2 in plaintext
    // while reading AUTH 1.
    let mut coalesced = Vec::with_capacity(8 + auth1.len() + hello2.len());
    coalesced.extend_from_slice(&(auth1.len() as u32).to_be_bytes());
    coalesced.extend_from_slice(&auth1);
    coalesced.extend_from_slice(&(hello2.len() as u32).to_be_bytes());
    coalesced.extend_from_slice(&hello2);
    tls.write_all(&coalesced).unwrap();
    tls.flush().unwrap();

    // Response 1 and Challenge 2 must both arrive promptly without stalling in poll(2).
    let resp1 = read_frame(&mut tls, dl, &cn).unwrap();
    assert!(resp1.starts_with(crate::RESPONSE_TAG));
    let ch2 = read_frame(&mut tls, dl, &cn).unwrap();
    let (_, tok2, ses2, _) = decode_challenge(&ch2).unwrap();

    let nonce2 = [0x42; 16];
    let sig2 = sign_bytes(
        b"test-peer-secret-32-bytes-long!!!!",
        &auth_material(&req2, tok2, nonce2, ses2).unwrap(),
    );
    write_frame(
        &mut tls,
        &encode_auth_frame(&req2, tok2, nonce2, &sig2).unwrap(),
        dl,
        &cn,
    )
    .unwrap();
    let resp2 = read_frame(&mut tls, dl, &cn).unwrap();
    assert!(resp2.starts_with(crate::RESPONSE_TAG));

    drop(stream);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    assert_eq!(listener.accepted_connections(), 1);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);
}
