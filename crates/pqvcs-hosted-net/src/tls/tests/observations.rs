use super::*;

fn numbered_record(n: usize) -> EndpointRecord {
    EndpointRecord {
        end: TransportEnd::Client,
        protocol: TLS13_PROTOCOL.into(),
        alpn_match: true,
        role: Some(PeerRole::Client),
        peer_identity: Some(format!("peer-{n}")),
        pin_match: true,
        reached: TlsPhase::FrameExchange,
        failure_phase: None,
        detail: format!("seq-{n}"),
    }
}

#[test]
fn endpoint_log_disabled_is_noop_and_returns_empty() {
    let log = EndpointLog::disabled();
    assert!(!log.is_enabled());
    assert_eq!(log.capacity(), 0);
    for i in 0..32 {
        log.push(numbered_record(i));
    }
    assert!(log.records().is_empty());
    log.clear();
    assert!(log.records().is_empty());

    // Default and zero-capacity constructors are also disabled.
    let default_log = EndpointLog::default();
    assert!(!default_log.is_enabled());
    assert_eq!(default_log.capacity(), 0);
    default_log.push(numbered_record(1));
    assert!(default_log.records().is_empty());

    let zero_log = EndpointLog::with_capacity(0);
    assert!(!zero_log.is_enabled());
    assert_eq!(zero_log.capacity(), 0);
    zero_log.push(numbered_record(2));
    assert!(zero_log.records().is_empty());
}

#[test]
fn endpoint_log_ring_buffer_evicts_oldest_in_fifo_order_and_clears() {
    let log = EndpointLog::with_capacity(4);
    assert!(log.is_enabled());
    assert_eq!(log.capacity(), 4);

    for i in 0..10 {
        log.push(numbered_record(i));
    }
    let records = log.records();
    assert_eq!(records.len(), 4);
    let details: Vec<&str> = records.iter().map(|r| r.detail.as_str()).collect();
    assert_eq!(details, vec!["seq-6", "seq-7", "seq-8", "seq-9"]);

    log.clear();
    assert!(log.records().is_empty());
    assert!(log.is_enabled());

    log.push(numbered_record(42));
    let after_clear = log.records();
    assert_eq!(after_clear.len(), 1);
    assert_eq!(after_clear[0].detail, "seq-42");
}

#[test]
fn tls_endpoints_default_to_disabled_observations_and_bound_opt_in_ring_buffers() {
    let world = world();
    let trust = world.trust();
    let framed_cfg = || ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![client_credential(), operator_credential()],
    };

    // 1. Default TlsServiceListener::bind and TlsClient::new have disabled observations.
    let default_listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: world.service_material.clone(),
                trust: trust.clone(),
                framed: framed_cfg(),
            },
            echo_handler(),
        )
        .unwrap(),
    );
    assert!(!default_listener.observations().is_enabled());
    let default_addr = default_listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let srv_listener = Arc::clone(&default_listener);
    let server = std::thread::spawn(move || srv_listener.serve_until(&srv_cancel));

    let default_client = TlsClient::new(
        default_addr,
        client_credential(),
        &world.client_material,
        trust.clone(),
        SERVICE,
    )
    .unwrap();
    assert!(!default_client.observations().is_enabled());
    for i in 0..8usize {
        let mut req = request();
        req.request_id = format!("default-disabled-{i}").into_bytes();
        let resp = default_client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    assert!(default_client.observations().records().is_empty());

    // with_fresh_observations enables bounded capture while sharing the connection pool.
    let fresh_client = default_client.with_fresh_observations();
    assert!(fresh_client.observations().is_enabled());
    assert_eq!(
        fresh_client.observations().capacity(),
        DEFAULT_OBSERVATION_CAPACITY
    );
    let mut fresh_req = request();
    fresh_req.request_id = b"fresh-obs-1".to_vec();
    let resp = fresh_client
        .exchange(
            fresh_req,
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(resp.outcome, "host-accepted");
    assert_eq!(fresh_client.observations().records().len(), 1);
    assert!(default_client.observations().records().is_empty());

    drop(fresh_client);
    drop(default_client);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
    assert!(default_listener.observations().records().is_empty());

    // 2. Opt-in bounded ring buffer evicts oldest records when connections and RPCs exceed capacity.
    let ring_capacity = 3usize;
    let total_connections = 7usize;
    let bounded_listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: world.service_material.clone(),
                trust: trust.clone(),
                framed: framed_cfg(),
            },
            echo_handler(),
        )
        .unwrap()
        .with_observation_capacity(ring_capacity)
        .with_keep_alive(KeepAliveConfig::single_request()),
    );
    assert!(bounded_listener.observations().is_enabled());
    assert_eq!(bounded_listener.observations().capacity(), ring_capacity);
    let bounded_addr = bounded_listener.local_addr().unwrap();
    let bounded_cancel = CancellationToken::new();
    let bounded_srv_cancel = bounded_cancel.clone();
    let bounded_srv_listener = Arc::clone(&bounded_listener);
    let bounded_server =
        std::thread::spawn(move || bounded_srv_listener.serve_until(&bounded_srv_cancel));

    let shared_client_log = EndpointLog::with_capacity(ring_capacity);
    let bounded_client = TlsClient::new(
        bounded_addr,
        client_credential(),
        &world.client_material,
        trust,
        SERVICE,
    )
    .unwrap()
    .with_observations(shared_client_log.clone())
    .with_pool_config(ClientPoolConfig::disabled());

    for i in 0..total_connections {
        let mut req = request();
        req.request_id = format!("bounded-rpc-{i}").into_bytes();
        let resp = bounded_client
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }

    drop(bounded_client);
    bounded_cancel.cancel();
    assert!(bounded_server.join().unwrap().is_ok());

    assert_eq!(bounded_listener.accepted_connections(), total_connections);
    let server_records = bounded_listener.observations().records();
    assert_eq!(server_records.len(), ring_capacity);
    assert!(server_records
        .iter()
        .all(|r| r.protocol == TLS13_PROTOCOL && r.pin_match && r.failure_phase.is_none()));

    let client_records = shared_client_log.records();
    assert_eq!(client_records.len(), ring_capacity);
    assert!(client_records.iter().all(|r| r.protocol == TLS13_PROTOCOL
        && r.pin_match
        && r.reached == TlsPhase::FrameExchange
        && r.failure_phase.is_none()));
}
